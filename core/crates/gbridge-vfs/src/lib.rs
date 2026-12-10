//! Cross-platform Real-Time Virtual Phone Drive (`gbridge-vfs`).
//!
//! Shared across Windows (`WinFsp`) and Linux (`FUSE3`) adapters per `ADR-0003`:
//! - [`PathSandbox`] & [`LocalSandboxBackend`]: strict canonicalization & traversal containment.
//! - [`DriveLayout`]: curated virtual root (`Internal Storage`, `Photos & Camera`, `Screenshots`,
//!   `Downloads`, `Documents`) or direct root mapping.
//! - [`QuicVfsBackend`] & [`serve_vfs_connection`]: multiplexed QUIC/mTLS 1.3 VFS RPCs with
//!   strict deadlines and shared disconnect cancellation.
//! - [`VfsEngine`]: TTL-bounded LRU metadata/dentry cache hydrated on `ReadDir`, push
//!   `FsWatchEvent` invalidation, aligned chunked reads with 4-block read-ahead, and safe writes.

pub mod bookmarks;
pub mod engine;
pub mod error;
#[cfg(target_os = "linux")]
pub mod fuse_adapter;
pub mod layout;
pub mod rpc;
pub mod sandbox;

pub use bookmarks::{
    default_gtk_bookmarks_path, default_linux_mountpoint, path_to_file_uri, register_gtk_bookmark,
    register_kde_place, sanitize_mount_label, unregister_gtk_bookmark,
};
pub use engine::{VfsEngine, VfsEngineConfig, VfsStats};
pub use error::VfsError;
#[cfg(target_os = "linux")]
pub use fuse_adapter::{GbridgeFuseFs, MountedFuse};
pub use layout::{CURATED_FOLDERS, CuratedFolder, DriveLayout, LayoutMode, ResolvedVirtualPath};
pub use rpc::{QuicVfsBackend, VfsBackend, VfsRpcConfig, serve_vfs_connection};
pub use sandbox::{LocalSandboxBackend, MAX_SANDBOX_CHUNK_BYTES, PathSandbox};

#[cfg(test)]
mod tests {
    use std::fs;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use gbridge_crypto::{DeviceIdentity, PairedPeer, PinnedPeerStore};
    use gbridge_proto::{DevicePlatform, v1};
    use gbridge_transport::{LocalNodeConfig, TransportClient, TransportServer};

    use super::*;

    async fn setup_quic_vfs_pair(
        root: &std::path::Path,
        cfg: VfsEngineConfig,
    ) -> (
        Arc<VfsEngine>,
        Arc<LocalSandboxBackend>,
        gbridge_transport::TransportSession,
        gbridge_transport::TransportSession,
        tokio::task::JoinHandle<()>,
    ) {
        let desktop = DeviceIdentity::generate().expect("desktop id");
        let pixel = DeviceIdentity::generate().expect("pixel id");

        let server_trust = Arc::new(PinnedPeerStore::new());
        server_trust.add_peer(PairedPeer::new(*desktop.public_key(), "Desktop"));
        let client_trust = Arc::new(PinnedPeerStore::new());
        client_trust.add_peer(PairedPeer::new(*pixel.public_key(), "Google Pixel"));

        let server = TransportServer::bind(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            &pixel,
            server_trust,
            LocalNodeConfig::new("Google Pixel", DevicePlatform::Android),
        )
        .expect("bind server");
        let addr = server.local_addr().expect("local addr");

        let backend = Arc::new(LocalSandboxBackend::new(root, "Google Pixel").expect("sandbox"));
        let be_for_srv = Arc::clone(&backend);

        let accept_task = tokio::spawn(async move {
            let sess = server
                .accept_session()
                .await
                .expect("accept ok")
                .expect("session");
            let conn = sess.connection().clone();
            let vfs_task = tokio::spawn(serve_vfs_connection(conn, be_for_srv));
            (sess, vfs_task, server)
        });

        let client = TransportClient::new(
            &desktop,
            client_trust,
            LocalNodeConfig::new("Desktop", DevicePlatform::Linux),
        )
        .expect("client");
        let client_sess = client.connect(addr).await.expect("connect");
        let (server_sess, vfs_task, _server) = accept_task.await.expect("join accept");

        let rpc_client = QuicVfsBackend::new(
            client_sess.connection().clone(),
            &tokio::runtime::Handle::current(),
            VfsRpcConfig::default(),
        );
        let engine = VfsEngine::new(rpc_client, &tokio::runtime::Handle::current(), cfg);

        (engine, backend, client_sess, server_sess, vfs_task)
    }

    #[tokio::test]
    async fn batched_500_photo_readdir_hydrates_cache_with_zero_followup_stat_rpcs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let camera = dir.path().join("DCIM/Camera");
        fs::create_dir_all(&camera).expect("mkdir camera");
        for i in 0..500u32 {
            fs::write(camera.join(format!("IMG_{i:04}.jpg")), b"jpeg-stub").expect("write photo");
        }

        let (engine, _be, client_sess, server_sess, vfs_task) =
            setup_quic_vfs_pair(dir.path(), VfsEngineConfig::default()).await;

        // 1. Curated root lists the 5 shortcuts without any remote RPC.
        let root_entries = engine.read_dir("/").await.expect("read curated root");
        assert_eq!(root_entries.len(), CURATED_FOLDERS.len());
        assert_eq!(engine.stats().readdir_rpcs, 0);

        // 2. Listing `Photos & Camera` resolves to `DCIM/Camera` in ONE ReadDir RPC.
        let photos = engine
            .read_dir("Photos & Camera")
            .await
            .expect("list 500 photos");
        assert_eq!(photos.len(), 500);
        assert_eq!(engine.stats().readdir_rpcs, 1);

        // 3. Stating all 500 photos hits the hydrated LRU attr cache -> ZERO Stat RPCs!
        for entry in &photos {
            let st = engine.stat(&entry.path).await.expect("cached stat");
            assert_eq!(st.size, 9);
        }
        assert_eq!(
            engine.stats().stat_rpcs,
            0,
            "ReadDir hydration must eliminate follow-up Stat RPCs"
        );

        // 4. Recent media query returns photos sorted cleanly.
        let recent = engine.list_recent_media(10).await.expect("recent media");
        assert_eq!(recent.len(), 10);

        client_sess.close(b"test done");
        server_sess.close(b"test done");
        let _ = vfs_task.await;
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn full_read_write_seek_watch_invalidation_and_readonly_over_quic_mtls() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("Documents")).expect("mkdir docs");
        fs::create_dir_all(dir.path().join("DCIM/Camera")).expect("mkdir camera");

        // Create a 3 MiB patterned video file to verify chunked prefetch & random seeks.
        let video_size = 3 * 1024 * 1024usize;
        let video_bytes: Vec<u8> = (0..video_size)
            .map(|i| u8::try_from((i * 31) & 0xFF).expect("masked byte"))
            .collect();
        fs::write(dir.path().join("DCIM/Camera/clip.mp4"), &video_bytes).expect("write video");

        let (engine, _be, client_sess, server_sess, vfs_task) =
            setup_quic_vfs_pair(dir.path(), VfsEngineConfig::default()).await;

        // 1. Random-access seek and sequential read verify 100% byte integrity.
        for offset in [0u64, 512 * 1024 - 7, 1_500_000, (video_size - 4096) as u64] {
            let len = 4096usize;
            let got = engine
                .read_range("Photos & Camera/clip.mp4", offset, len)
                .await
                .expect("read video range");
            let off = usize::try_from(offset).expect("usize");
            assert_eq!(got.as_slice(), &video_bytes[off..off + len]);
        }

        // 2. Create, write, truncate, rename, mkdir, rmdir, unlink over QUIC/mTLS.
        engine
            .mkdir("Documents/Project", 0o755)
            .await
            .expect("mkdir");
        let created = engine
            .create_file("Documents/Project/notes.txt", true, 0o644)
            .await
            .expect("create");
        assert_eq!(created.size, 0);

        let (written, new_size) = engine
            .write_range(
                "Documents/Project/notes.txt",
                0,
                b"Hello Pixel World!",
                true,
            )
            .await
            .expect("write");
        assert_eq!(written, 18);
        assert_eq!(new_size, 18);

        let read_back = engine
            .read_range("Documents/Project/notes.txt", 0, 64)
            .await
            .expect("read back");
        assert_eq!(read_back, b"Hello Pixel World!");

        engine
            .truncate("Documents/Project/notes.txt", 11)
            .await
            .expect("truncate");
        assert_eq!(
            engine
                .read_range("Documents/Project/notes.txt", 0, 64)
                .await
                .expect("read truncated"),
            b"Hello Pixel"
        );

        engine
            .rename(
                "Documents/Project/notes.txt",
                "Documents/Project/final.txt",
                true,
            )
            .await
            .expect("rename");
        assert_eq!(
            engine.stat("Documents/Project/notes.txt").await,
            Err(VfsError::NotFound)
        );
        assert_eq!(
            engine
                .stat("Documents/Project/final.txt")
                .await
                .expect("stat renamed")
                .size,
            11
        );

        // 3. Push FsWatchEvent invalidates cached directory immediately without waiting for TTL.
        let initial_docs = engine
            .read_dir("Documents/Project")
            .await
            .expect("cached dir");
        assert_eq!(initial_docs.len(), 1);
        fs::write(
            dir.path().join("Documents/Project/from_phone.txt"),
            b"captured on phone",
        )
        .expect("phone side write");
        // Still cached before watch event:
        assert_eq!(
            engine
                .read_dir("Documents/Project")
                .await
                .expect("still cached")
                .len(),
            1
        );
        // Apply push FsWatchEvent -> immediately visible!
        engine.apply_watch_event(&v1::FsWatchEvent {
            seq: 1,
            kind: v1::FsWatchKind::Created as i32,
            path: "Documents/Project/from_phone.txt".to_owned(),
            old_path: String::new(),
            observed_unix_ns: 0,
        });
        let refreshed_docs = engine
            .read_dir("Documents/Project")
            .await
            .expect("refreshed dir");
        assert_eq!(refreshed_docs.len(), 2);

        // 4. Read-only mode blocks writes/deletes while keeping reads operational.
        engine.set_read_only(true);
        assert_eq!(
            engine.unlink("Documents/Project/final.txt").await,
            Err(VfsError::ReadOnly)
        );
        assert_eq!(
            engine
                .read_range("Documents/Project/final.txt", 0, 11)
                .await
                .expect("read still allowed"),
            b"Hello Pixel"
        );

        // Re-enable writes and clean up.
        engine.set_read_only(false);
        engine
            .unlink("Documents/Project/final.txt")
            .await
            .expect("unlink 1");
        engine
            .unlink("Documents/Project/from_phone.txt")
            .await
            .expect("unlink 2");
        engine.rmdir("Documents/Project").await.expect("rmdir");

        // Volume stats work for Explorer capacity bars.
        let fs_info = engine.stat_fs().await.expect("stat_fs");
        assert_eq!(fs_info.volume_label, "Google Pixel");
        assert!(fs_info.total_bytes > 0);

        client_sess.close(b"done");
        server_sess.close(b"done");
        let _ = vfs_task.await;
    }

    #[tokio::test]
    async fn abrupt_disconnect_aborts_operations_immediately_with_zero_hangs() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("Documents")).expect("mkdir");
        fs::write(dir.path().join("Documents/a.txt"), b"data").expect("write");

        let (engine, _be, client_sess, server_sess, vfs_task) =
            setup_quic_vfs_pair(dir.path(), VfsEngineConfig::default()).await;

        // Warm call succeeds
        assert!(engine.stat("Documents/a.txt").await.is_ok());

        // Simulate abrupt link loss (Airplane Mode): close server connection immediately.
        let started = Instant::now();
        server_sess.close(b"airplane mode");
        engine.clear_caches();
        tokio::time::sleep(Duration::from_millis(20)).await;

        let err = engine
            .stat("Documents/a.txt")
            .await
            .expect_err("must fail after disconnect");
        assert_eq!(err, VfsError::Disconnected);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "disconnect error must return rapidly without stalling Explorer/Nautilus"
        );
        assert_eq!(err.to_posix_errno(), 107); // ENOTCONN
        assert_eq!(err.to_ntstatus(), 0xC000_009D); // STATUS_DEVICE_NOT_CONNECTED

        client_sess.close(b"cleanup");
        let _ = vfs_task.await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn vfs_blocking_methods_never_panic_inside_active_multithread_tokio_runtime() {
        gbridge_crypto::install_default_crypto_provider();
        gbridge_crypto::install_default_crypto_provider();

        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("Download")).expect("mkdir");
        fs::write(dir.path().join("Download/hello.txt"), b"hello windows").expect("write");

        let sandbox = Arc::new(
            LocalSandboxBackend::new(dir.path(), "Google Pixel 10 Pro").expect("sandbox backend"),
        );
        let cfg = VfsEngineConfig {
            layout_mode: LayoutMode::DirectRoot,
            ..VfsEngineConfig::default()
        };
        let handle = tokio::runtime::Handle::current();
        let engine = VfsEngine::new(sandbox, &handle, cfg);

        // Calling `*_blocking` directly on a thread inside an active multi-thread Tokio runtime
        // used to panic (`"Cannot start a runtime from within a runtime"`). Verify zero panics:
        let entries = engine.read_dir_blocking("/").expect("read_dir_blocking");
        assert_eq!(entries.len(), 1);
        let st = engine
            .stat_blocking("Download/hello.txt")
            .expect("stat_blocking");
        assert_eq!(st.size, 13);
        let bytes = engine
            .read_range_blocking("Download/hello.txt", 0, 64)
            .expect("read_range_blocking");
        assert_eq!(bytes, b"hello windows");
    }
}
