use std::process::ExitCode;

use gbridge_spike_s1_vfs::benchmark::{SpikeReport, run_full_suite};

fn print_human_report(report: &SpikeReport) {
    println!(
        "=== gbridge Phase-0 Spike S1 (VFS / ADR-0003) [{}-{}] ===",
        report.os, report.arch
    );
    println!(
        "mTLS unpaired peer rejection: {}",
        if report.mtls_rogue_peer_rejected {
            "PASS"
        } else {
            "FAIL"
        }
    );
    println!();

    for p in &report.profiles {
        println!(
            "Profile: {} (RTT = {} ms, {} photos)",
            p.profile_name, p.simulated_rtt_ms, p.num_photos
        );
        println!(
            "  Dir listing cold (ls -la): {:7.2} ms  (server ReadDir RPCs={}, GetAttr RPCs={})",
            p.dir_cold_ms, p.dir_cold_server_readdir_rpcs, p.dir_cold_server_getattr_rpcs
        );
        println!("  Dir listing warm (cached): {:7.2} ms", p.dir_warm_ms);
        println!(
            "  200 MiB sequential read:   {:7.2} MB/s ({:.3} s for {} MiB)",
            p.seq_read_mb_per_sec,
            p.seq_read_secs,
            p.seq_read_bytes / (1024 * 1024)
        );
        println!(
            "  200 MiB random seek ({}x): min={:.2} ms  p50={:.2} ms  p95={:.2} ms  max={:.2} ms  integrity={}",
            p.seek_count,
            p.seek_min_ms,
            p.seek_p50_ms,
            p.seek_p95_ms,
            p.seek_max_ms,
            if p.seek_integrity_verified {
                "OK"
            } else {
                "MISMATCH"
            }
        );
        println!();
    }

    let d = &report.disconnect_suite;
    println!(
        "Abrupt Airplane-Mode Disconnect Suite ({} runs, 3 ms RTT):",
        d.runs
    );
    println!(
        "  Error latency: min={:.1} ms  p50={:.1} ms  p95={:.1} ms  max={:.1} ms",
        d.error_min_ms, d.error_p50_ms, d.error_p95_ms, d.error_max_ms
    );
    println!(
        "  Freezes > 3 s: {}   Clean unmount max: {:.1} ms   All errored cleanly: {}",
        d.freezes_over_3s, d.unmount_max_ms, d.all_runs_returned_io_error
    );
    println!();
    println!(
        "Gate Summary: AC1(dir)={}  AC2(read/seek)={}  AC3(disconnect)={}",
        pass_fail(report.ac1_pass),
        pass_fail(report.ac2_pass),
        pass_fail(report.ac3_pass)
    );
}

const fn pass_fail(ok: bool) -> &'static str {
    if ok { "PASS" } else { "FAIL" }
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let emit_json = args.iter().any(|a| a == "--json");
    let runs = args
        .windows(2)
        .find(|w| w[0] == "--disconnect-runs")
        .and_then(|w| w[1].parse::<usize>().ok())
        .unwrap_or(20);

    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "Usage: gbridge-spike-s1-vfs [benchmark] [--json] [--disconnect-runs N]\n\nRuns the live Linux FUSE3 + QUIC/mTLS Spike S1 benchmark suite."
        );
        return ExitCode::SUCCESS;
    }

    match run_full_suite(runs).await {
        Ok(report) => {
            if emit_json {
                match serde_json::to_string_pretty(&report) {
                    Ok(json) => println!("{json}"),
                    Err(err) => {
                        eprintln!("error serializing report: {err}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                print_human_report(&report);
            }
            if report.mtls_rogue_peer_rejected
                && report.ac1_pass
                && report.ac2_pass
                && report.ac3_pass
            {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            eprintln!("spike benchmark failed: {err}");
            ExitCode::FAILURE
        }
    }
}
