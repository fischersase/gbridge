//! End-to-end POSIX benchmark suite for Spike S1 (`ADR-0003` / Issue #2).
//!
//! Runs real OS filesystem syscalls (`std::fs::read_dir`, `metadata`, `File::read`, `File::seek`)
//! through a live mounted FUSE3 filesystem backed by QUIC/mTLS 1.3 and a simulated Pixel server.

use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use tempfile::TempDir;
use tokio::runtime::Handle;

use crate::engine::{VfsConfig, VfsEngine};
use crate::server::{DatasetConfig, MockPhoneServer, VIDEO_INO, expected_byte};
use crate::transport::{
    UdpFaultProxy, build_client_config, build_server_config, generate_mtls_bundle,
    make_client_endpoint,
};

#[cfg(target_os = "linux")]
use crate::fuse_adapter::MountedFuse;

/// Measured results for a single network profile (`0 ms` loopback or simulated Wi-Fi 6 RTT).
#[derive(Debug, Clone, Serialize)]
pub struct ProfileMetrics {
    pub profile_name: String,
    pub simulated_rtt_ms: u64,
    pub num_photos: usize,
    pub dir_cold_ms: f64,
    pub dir_cold_server_readdir_rpcs: u64,
    pub dir_cold_server_getattr_rpcs: u64,
    pub dir_warm_ms: f64,
    pub seq_read_bytes: u64,
    pub seq_read_secs: f64,
    pub seq_read_mb_per_sec: f64,
    pub seek_count: usize,
    pub seek_min_ms: f64,
    pub seek_p50_ms: f64,
    pub seek_p95_ms: f64,
    pub seek_max_ms: f64,
    pub seek_integrity_verified: bool,
}

/// Measured results for the 20-run abrupt Airplane-Mode disconnect stability suite.
#[derive(Debug, Clone, Serialize)]
pub struct DisconnectMetrics {
    pub runs: usize,
    pub freezes_over_3s: usize,
    pub error_min_ms: f64,
    pub error_p50_ms: f64,
    pub error_p95_ms: f64,
    pub error_max_ms: f64,
    pub unmount_max_ms: f64,
    pub all_runs_returned_io_error: bool,
}

/// Complete Spike S1 benchmark report emitted in both human-readable and JSON forms.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Serialize)]
pub struct SpikeReport {
    pub os: String,
    pub arch: String,
    pub mtls_rogue_peer_rejected: bool,
    pub profiles: Vec<ProfileMetrics>,
    pub disconnect_suite: DisconnectMetrics,
    pub ac1_pass: bool,
    pub ac2_pass: bool,
    pub ac3_pass: bool,
}

/// Run the complete Spike S1 benchmark suite on Linux FUSE3.
///
/// # Errors
/// Returns an error if mounting FUSE3 or executing the benchmark harness fails.
#[cfg(target_os = "linux")]
pub async fn run_full_suite(disconnect_runs: usize) -> io::Result<SpikeReport> {
    let mtls_rogue_peer_rejected = verify_mtls_rejection().await?;

    let p500_loopback = run_profile("loopback-500-photos", 0, 500).await?;
    let p500_wifi6 = run_profile("wifi6-3ms-rtt-500-photos", 3, 500).await?;
    let p1000_wifi6 = run_profile("wifi6-3ms-rtt-1000-photos", 3, 1000).await?;

    let disconnect_suite = run_disconnect_suite(disconnect_runs, 3).await?;

    let ac1_pass = p500_loopback.dir_cold_ms <= 150.0
        && p500_loopback.dir_warm_ms <= 20.0
        && p500_wifi6.dir_cold_ms <= 150.0
        && p500_wifi6.dir_warm_ms <= 20.0;
    let ac2_pass = p500_wifi6.seq_read_mb_per_sec >= 40.0
        && p500_wifi6.seek_max_ms < 500.0
        && p500_wifi6.seek_integrity_verified
        && p500_loopback.seq_read_mb_per_sec >= 40.0
        && p500_loopback.seek_max_ms < 500.0
        && p500_loopback.seek_integrity_verified;
    let ac3_pass = disconnect_suite.freezes_over_3s == 0
        && disconnect_suite.error_max_ms <= 3000.0
        && disconnect_suite.all_runs_returned_io_error;

    Ok(SpikeReport {
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        mtls_rogue_peer_rejected,
        profiles: vec![p500_loopback, p500_wifi6, p1000_wifi6],
        disconnect_suite,
        ac1_pass,
        ac2_pass,
        ac3_pass,
    })
}

/// Non-Linux stub explaining that WinFsp benchmarks require a Windows host.
///
/// # Errors
/// Always returns `Unsupported` on non-Linux hosts until the MIT WinFsp FFI adapter is added.
#[cfg(not(target_os = "linux"))]
pub async fn run_full_suite(_disconnect_runs: usize) -> io::Result<SpikeReport> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Spike S1 FUSE3 harness runs on Linux; see spikes/s1-vfs/REPORT.md for Windows WinFsp licensing & harness plan",
    ))
}

async fn verify_mtls_rejection() -> io::Result<bool> {
    let bundle = generate_mtls_bundle()?;
    let server_cfg =
        build_server_config(&bundle, Duration::from_secs(5), Duration::from_millis(500))?;
    let server = MockPhoneServer::spawn(server_cfg, DatasetConfig::default())?;

    let rogue_cfg = build_client_config(
        &bundle.ca_cert,
        &bundle.rogue_client_cert,
        &bundle.rogue_client_key,
        Duration::from_secs(5),
        Duration::from_millis(500),
    )?;
    let rogue_ep = make_client_endpoint(rogue_cfg)?;
    let rogue_rejected = match rogue_ep
        .connect(server.local_addr(), "localhost")
        .map_err(io::Error::other)?
        .await
    {
        Err(_) => true,
        Ok(conn) => match conn.open_bi().await {
            Err(_) => true,
            Ok((mut send, mut recv)) => {
                let _ = send.finish();
                recv.read_to_end(16).await.is_err()
            }
        },
    };
    Ok(rogue_rejected)
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_lines)]
async fn run_profile(
    profile_name: &str,
    rtt_ms: u64,
    num_photos: usize,
) -> io::Result<ProfileMetrics> {
    let rt = Handle::current();
    let bundle = generate_mtls_bundle()?;
    let idle = Duration::from_secs(10);
    let keepalive = Duration::from_millis(500);
    let server_cfg = build_server_config(&bundle, idle, keepalive)?;
    let dataset_cfg = DatasetConfig {
        num_photos,
        ..DatasetConfig::default()
    };
    let server = MockPhoneServer::spawn(server_cfg, dataset_cfg)?;
    let stats = server.stats();

    let proxy = if rtt_ms > 0 {
        Some(UdpFaultProxy::spawn(server.local_addr(), Duration::from_millis(rtt_ms)).await?)
    } else {
        None
    };
    let connect_addr = proxy
        .as_ref()
        .map_or_else(|| server.local_addr(), UdpFaultProxy::listen_addr);

    let client_cfg = build_client_config(
        &bundle.ca_cert,
        &bundle.client_cert,
        &bundle.client_key,
        idle,
        keepalive,
    )?;
    let client_ep = make_client_endpoint(client_cfg)?;
    let conn = client_ep
        .connect(connect_addr, "localhost")
        .map_err(io::Error::other)?
        .await
        .map_err(io::Error::other)?;

    let engine = VfsEngine::new(conn, &rt, VfsConfig::default());
    let mount_dir = TempDir::new()?;
    let mount_path = mount_dir.path().to_path_buf();
    let mounted = MountedFuse::mount(Arc::clone(&engine), &mount_path)?;

    // Ensure mount is ready before timing benchmarks.
    wait_until_mounted(&mount_path).await?;

    // 1. Cold directory listing (read_dir + metadata on every file, like `ls -la` / Nautilus).
    engine.clear_caches();
    stats.reset();
    let cam_path = mount_path.join("DCIM/Camera");
    let (dir_cold_ms, listed_count) = tokio::task::spawn_blocking({
        let p = cam_path.clone();
        move || measure_dir_list_with_stat(&p)
    })
    .await
    .map_err(io::Error::other)??;
    if listed_count != num_photos {
        return Err(io::Error::other(format!(
            "expected {num_photos} photos in DCIM/Camera, got {listed_count}"
        )));
    }
    let dir_cold_server_readdir_rpcs = stats
        .readdir_rpcs
        .load(std::sync::atomic::Ordering::Relaxed);
    let dir_cold_server_getattr_rpcs = stats
        .getattr_rpcs
        .load(std::sync::atomic::Ordering::Relaxed);

    // 2. Warm directory listing (served from kernel + VfsEngine LRU cache).
    let (dir_warm_ms, _) = tokio::task::spawn_blocking({
        let p = cam_path.clone();
        move || measure_dir_list_with_stat(&p)
    })
    .await
    .map_err(io::Error::other)??;

    // 3. Random-access seek benchmark on 200 MiB MP4 (performed BEFORE full sequential read so blocks are cold!).
    engine.clear_caches();
    let video_path = mount_path.join("Movies/sample-4k-200mb.mp4");
    let (seek_latencies_ms, seek_integrity_verified) = tokio::task::spawn_blocking({
        let p = video_path.clone();
        move || measure_video_seeks(&p, dataset_cfg.video_size_bytes)
    })
    .await
    .map_err(io::Error::other)??;

    // 4. Full 200 MiB sequential read benchmark (cold block cache).
    engine.clear_caches();
    let (seq_read_bytes, seq_read_secs) = tokio::task::spawn_blocking({
        let p = video_path.clone();
        move || measure_sequential_read(&p)
    })
    .await
    .map_err(io::Error::other)??;

    mounted.unmount();
    drop(proxy);
    drop(server);

    let seq_read_mb_per_sec = (seq_read_bytes as f64 / (1024.0 * 1024.0)) / seq_read_secs;

    Ok(ProfileMetrics {
        profile_name: profile_name.to_owned(),
        simulated_rtt_ms: rtt_ms,
        num_photos,
        dir_cold_ms,
        dir_cold_server_readdir_rpcs,
        dir_cold_server_getattr_rpcs,
        dir_warm_ms,
        seq_read_bytes,
        seq_read_secs,
        seq_read_mb_per_sec,
        seek_count: seek_latencies_ms.len(),
        seek_min_ms: percentile(&seek_latencies_ms, 0.0),
        seek_p50_ms: percentile(&seek_latencies_ms, 50.0),
        seek_p95_ms: percentile(&seek_latencies_ms, 95.0),
        seek_max_ms: percentile(&seek_latencies_ms, 100.0),
        seek_integrity_verified,
    })
}

#[cfg(target_os = "linux")]
async fn run_disconnect_suite(runs: usize, rtt_ms: u64) -> io::Result<DisconnectMetrics> {
    let rt = Handle::current();
    let mut error_latencies_ms = Vec::with_capacity(runs);
    let mut unmount_latencies_ms = Vec::with_capacity(runs);
    let mut freezes_over_3s = 0usize;
    let mut all_returned_err = true;

    for run_idx in 0..runs {
        let bundle = generate_mtls_bundle()?;
        let idle = Duration::from_millis(2200);
        let keepalive = Duration::from_millis(400);
        let server_cfg = build_server_config(&bundle, idle, keepalive)?;
        let server = MockPhoneServer::spawn(server_cfg, DatasetConfig::default())?;
        let proxy =
            UdpFaultProxy::spawn(server.local_addr(), Duration::from_millis(rtt_ms)).await?;

        let client_cfg = build_client_config(
            &bundle.ca_cert,
            &bundle.client_cert,
            &bundle.client_key,
            idle,
            keepalive,
        )?;
        let client_ep = make_client_endpoint(client_cfg)?;
        let conn = client_ep
            .connect(proxy.listen_addr(), "localhost")
            .map_err(io::Error::other)?
            .await
            .map_err(io::Error::other)?;

        let vfs_cfg = VfsConfig {
            metadata_ttl: Duration::from_millis(1),
            metadata_rpc_timeout: Duration::from_millis(1800),
            data_rpc_timeout: Duration::from_millis(2000),
            ..VfsConfig::default()
        };
        let engine = VfsEngine::new(conn, &rt, vfs_cfg);
        let mount_dir = TempDir::new()?;
        let mount_path = mount_dir.path().to_path_buf();
        let mounted = MountedFuse::mount(Arc::clone(&engine), &mount_path)?;
        wait_until_mounted(&mount_path).await?;

        // Open a real file handle on the mounted FUSE drive before Airplane Mode hits.
        let video_path = mount_path.join("Movies/sample-4k-200mb.mp4");
        let cam_path = mount_path.join("DCIM/Camera");

        // Trigger true Airplane-Mode UDP blackhole mid-session and clear caches so reads must hit wire.
        engine.clear_caches();
        let cutoff = Instant::now();
        proxy.trigger_airplane_mode();

        // Spawn two concurrent threads simulating Nautilus browsing + VLC reading right as link drops.
        let reader_task = tokio::task::spawn_blocking({
            let p = video_path.clone();
            let seek_off = ((run_idx as u64 + 1) * 4 * 1024 * 1024) % (180 * 1024 * 1024);
            move || -> io::Result<usize> {
                let mut f = File::open(&p)?;
                f.seek(SeekFrom::Start(seek_off))?;
                let mut buf = vec![0u8; 128 * 1024];
                f.read(&mut buf)
            }
        });
        let browser_task = tokio::task::spawn_blocking({
            let p = cam_path.clone();
            move || -> io::Result<usize> {
                let mut n = 0usize;
                for entry in fs::read_dir(&p)? {
                    let e = entry?;
                    let _ = e.metadata()?;
                    n += 1;
                }
                Ok(n)
            }
        });

        let (r_res, b_res) = tokio::join!(reader_task, browser_task);
        let elapsed_ms = cutoff.elapsed().as_secs_f64() * 1000.0;

        let reader_errored = matches!(r_res, Ok(Err(_)));
        let browser_errored = matches!(b_res, Ok(Err(_)));
        if !(reader_errored && browser_errored) {
            all_returned_err = false;
        }
        if elapsed_ms > 3000.0 {
            freezes_over_3s += 1;
        }
        error_latencies_ms.push(elapsed_ms);

        let umount_start = Instant::now();
        mounted.unmount();
        unmount_latencies_ms.push(umount_start.elapsed().as_secs_f64() * 1000.0);

        drop(proxy);
        drop(server);
    }

    Ok(DisconnectMetrics {
        runs,
        freezes_over_3s,
        error_min_ms: percentile(&error_latencies_ms, 0.0),
        error_p50_ms: percentile(&error_latencies_ms, 50.0),
        error_p95_ms: percentile(&error_latencies_ms, 95.0),
        error_max_ms: percentile(&error_latencies_ms, 100.0),
        unmount_max_ms: percentile(&unmount_latencies_ms, 100.0),
        all_runs_returned_io_error: all_returned_err,
    })
}

async fn wait_until_mounted(mountpoint: &Path) -> io::Result<()> {
    let probe = mountpoint.join("Documents/readme.txt");
    for _ in 0..100 {
        if fs::metadata(&probe).is_ok() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!(
            "FUSE mount did not become ready at {}",
            mountpoint.display()
        ),
    ))
}

fn measure_dir_list_with_stat(dir: &Path) -> io::Result<(f64, usize)> {
    let start = Instant::now();
    let mut count = 0usize;
    for entry in fs::read_dir(dir)? {
        let e = entry?;
        let meta = e.metadata()?;
        if meta.is_file() {
            count += 1;
        }
    }
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    Ok((elapsed_ms, count))
}

fn measure_video_seeks(video_path: &Path, total_size: u64) -> io::Result<(Vec<f64>, bool)> {
    let mut file = File::open(video_path)?;
    // 20 spread-out seek targets mirroring VLC opening an MP4 (`moov` atom at tail + scrubbing).
    let read_size = 256 * 1024usize;
    let offsets: Vec<u64> = vec![
        total_size - 512 * 1024, // MP4 moov atom near EOF
        0,
        12 * 1024 * 1024 + 4096,
        100 * 1024 * 1024 + 131_072,
        175 * 1024 * 1024 + 8192,
        25 * 1024 * 1024,
        150 * 1024 * 1024 + 65_536,
        50 * 1024 * 1024 + 12_288,
        190 * 1024 * 1024,
        75 * 1024 * 1024 + 32_768,
        18 * 1024 * 1024,
        120 * 1024 * 1024 + 16_384,
        160 * 1024 * 1024,
        40 * 1024 * 1024 + 512,
        140 * 1024 * 1024,
        88 * 1024 * 1024 + 4096,
        195 * 1024 * 1024,
        62 * 1024 * 1024,
        112 * 1024 * 1024 + 2048,
        5 * 1024 * 1024,
    ];

    let mut latencies_ms = Vec::with_capacity(offsets.len());
    let mut buf = vec![0u8; read_size];
    let mut all_valid = true;

    for off in offsets {
        let start = Instant::now();
        file.seek(SeekFrom::Start(off))?;
        file.read_exact(&mut buf)?;
        latencies_ms.push(start.elapsed().as_secs_f64() * 1000.0);

        // Spot-check start, middle, and end bytes against deterministic server formula.
        for sample_idx in [0usize, 1, 4096, read_size / 2, read_size - 1] {
            let expected = expected_byte(VIDEO_INO, off + sample_idx as u64);
            if buf[sample_idx] != expected {
                all_valid = false;
            }
        }
    }

    Ok((latencies_ms, all_valid))
}

fn measure_sequential_read(video_path: &Path) -> io::Result<(u64, f64)> {
    let mut file = File::open(video_path)?;
    let mut buf = vec![0u8; 512 * 1024];
    let mut total = 0u64;

    let start = Instant::now();
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
    }
    let elapsed_secs = start.elapsed().as_secs_f64();
    Ok((total, elapsed_secs))
}

fn percentile(values: &[f64], p: f64) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    if p <= 0.0 {
        return sorted[0];
    }
    if p >= 100.0 {
        return *sorted.last().unwrap_or(&0.0);
    }
    #[allow(clippy::cast_sign_loss)]
    let rank = ((p / 100.0) * (sorted.len() - 1) as f64).round() as usize;
    sorted[rank.min(sorted.len() - 1)]
}
