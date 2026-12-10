use std::process::ExitCode;
use std::sync::Arc;

use gbridge_crypto::OsKeyringStore;
use gbridge_daemon::{DaemonState, IpcServer, default_ipc_endpoint};

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--version" | "-V") => {
            println!("gbridge-daemon {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("--selftest") => match gbridge_daemon::run_selftest() {
            Ok(report) => {
                println!(
                    "gbridge-daemon selftest ok (platform={}, protocol=v{}, checks={})",
                    report.platform,
                    report.protocol_version,
                    report.checks.len()
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("gbridge-daemon selftest failed: {err}");
                ExitCode::FAILURE
            }
        },
        Some("serve") => {
            let endpoint = args
                .windows(2)
                .find(|w| w[0] == "--socket")
                .map_or_else(default_ipc_endpoint, |w| w[1].clone());

            let keyring = OsKeyringStore::default();
            let state = match DaemonState::initialize(&keyring) {
                Ok(st) => Arc::new(st),
                Err(err) => {
                    eprintln!(
                        "warning: OS keyring unavailable ({err}); starting with ephemeral session identity"
                    );
                    match DaemonState::initialize_ephemeral() {
                        Ok(st) => Arc::new(st),
                        Err(gen_err) => {
                            eprintln!("error: failed to initialize daemon identity: {gen_err}");
                            return ExitCode::FAILURE;
                        }
                    }
                }
            };

            match IpcServer::start(&endpoint, Arc::clone(&state)) {
                Ok(server) => {
                    println!(
                        "gbridge-daemon {} listening on {} (device_id={})",
                        env!("CARGO_PKG_VERSION"),
                        server.endpoint(),
                        state.device_id()
                    );
                    server.wait_stopped().await;
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: failed to start authenticated IPC on {endpoint}: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        _ => {
            println!(
                "Usage: gbridge-daemon <command>\n\nCommands:\n  serve [--socket <path>]   Start authenticated local IPC daemon\n  --selftest                Run non-interactive self-test\n  --version                 Print version information"
            );
            ExitCode::SUCCESS
        }
    }
}
