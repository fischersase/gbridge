use std::process::ExitCode;

use gbridge_daemon::{
    CheckStatus, DiagnosticCheck, DoctorReport, IpcRequest, IpcResponse, VisibilityMode,
    default_ipc_endpoint, send_ipc_request,
};

fn format_doctor_text(report: &DoctorReport) -> String {
    let mut lines = vec![
        format!("gbridge {} ({})", report.app_version, report.milestone),
        format!("Platform: {}", report.platform),
        format!("Protocol: v{}", report.protocol_version),
        format!("mDNS service: {}", report.mdns_service_type),
        String::new(),
        "Checks:".to_owned(),
    ];
    for check in &report.checks {
        lines.push(format!(
            "  - [{}] {}: {}",
            check.status_label(),
            check.id,
            check.detail
        ));
        if let Some(hint) = &check.remediation {
            lines.push(format!("      Fix: {hint}"));
        }
    }
    lines.join("\n")
}

trait CheckStatusLabel {
    fn status_label(&self) -> &'static str;
}

impl CheckStatusLabel for DiagnosticCheck {
    fn status_label(&self) -> &'static str {
        match self.status {
            CheckStatus::Ok => "OK",
            CheckStatus::Warn => "WARN",
            CheckStatus::Error => "ERROR",
            CheckStatus::Pending => "PENDING",
        }
    }
}

fn find_flag_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

#[allow(clippy::too_many_lines)]
async fn dispatch(args: &[String]) -> Result<String, String> {
    let json_output = has_flag(args, "--json");
    let endpoint = find_flag_value(args, "--socket").unwrap_or_else(default_ipc_endpoint);

    match args.first().map(String::as_str) {
        Some("--version" | "-V") => Ok(format!("gbridge {}", env!("CARGO_PKG_VERSION"))),
        Some("--selftest") => {
            let report = gbridge_daemon::run_selftest()?;
            serde_json::to_string_pretty(&report)
                .map_err(|err| format!("failed to format selftest JSON: {err}"))
        }
        Some("doctor") => {
            if let Some(bundle_path) = find_flag_value(args, "--export-bundle") {
                let bundle = gbridge_daemon::export_redacted_diagnostics_bundle(
                    std::path::Path::new(&bundle_path),
                )?;
                if json_output {
                    serde_json::to_string_pretty(&bundle)
                        .map_err(|err| format!("failed to format bundle JSON: {err}"))
                } else {
                    Ok(format!(
                        "Exported redacted diagnostics bundle to {bundle_path} (policy: {})",
                        bundle.redaction_policy
                    ))
                }
            } else {
                let report = gbridge_daemon::run_doctor();
                if json_output {
                    serde_json::to_string_pretty(&report)
                        .map_err(|err| format!("failed to format doctor JSON: {err}"))
                } else {
                    Ok(format_doctor_text(&report))
                }
            }
        }
        Some("status") => {
            let resp = send_ipc_request(&endpoint, &IpcRequest::GetStatus)
                .await
                .map_err(|err| format!("daemon unreachable at {endpoint}: {err}"))?;
            match resp {
                IpcResponse::Status(status) => {
                    if json_output {
                        serde_json::to_string_pretty(&status)
                            .map_err(|err| format!("failed to format status JSON: {err}"))
                    } else {
                        Ok(format!(
                            "gbridge {} ({})\nDevice ID: {}\nProtocol: v{}\nPaired devices: {}\nPairing active: {}",
                            status.app_version,
                            status.platform,
                            status.device_id,
                            status.protocol_version,
                            status.paired_peers.len(),
                            status.pairing_in_progress
                        ))
                    }
                }
                IpcResponse::Error { message } => Err(message),
                other => Err(format!("unexpected daemon response: {other:?}")),
            }
        }
        Some("peers") => {
            let resp = send_ipc_request(&endpoint, &IpcRequest::ListPairedPeers)
                .await
                .map_err(|err| format!("daemon unreachable at {endpoint}: {err}"))?;
            match resp {
                IpcResponse::PairedPeers { peers } => {
                    if json_output {
                        serde_json::to_string_pretty(&peers)
                            .map_err(|err| format!("failed to format peers JSON: {err}"))
                    } else if peers.is_empty() {
                        Ok("No paired devices.".to_owned())
                    } else {
                        let lines: Vec<String> = peers
                            .iter()
                            .map(|p| {
                                format!(
                                    "- {} (id={}, fp={})",
                                    p.display_name, p.device_id, p.fingerprint_hex
                                )
                            })
                            .collect();
                        Ok(lines.join("\n"))
                    }
                }
                IpcResponse::Error { message } => Err(message),
                other => Err(format!("unexpected daemon response: {other:?}")),
            }
        }
        Some("pair") if args.get(1).map(String::as_str) == Some("start") => {
            let resp = send_ipc_request(&endpoint, &IpcRequest::StartPairing { endpoint_hint: None })
                .await
                .map_err(|err| format!("daemon unreachable at {endpoint}: {err}"))?;
            match resp {
                IpcResponse::PairingStarted(info) => {
                    if json_output {
                        serde_json::to_string_pretty(&info)
                            .map_err(|err| format!("failed to format pairing JSON: {err}"))
                    } else {
                        Ok(format!(
                            "Pairing started (device_id={})\nQR URI: {}",
                            info.device_id, info.qr_uri
                        ))
                    }
                }
                IpcResponse::Error { message } => Err(message),
                other => Err(format!("unexpected daemon response: {other:?}")),
            }
        }
        Some("pair") if args.get(1).map(String::as_str) == Some("enhanced") => {
            let (Some(target), Some(code)) = (args.get(2), args.get(3)) else {
                return Err("usage: gbridge pair enhanced <host:port> <6-digit-code>".to_owned());
            };
            let resp = send_ipc_request(
                &endpoint,
                &IpcRequest::PairEnhancedMode {
                    endpoint: target.clone(),
                    pairing_code: code.clone(),
                },
            )
            .await
            .map_err(|err| format!("daemon unreachable at {endpoint}: {err}"))?;
            format_enhanced_response(resp, json_output)
        }
        Some("unpair") => {
            let Some(fp) = args.get(1) else {
                return Err("usage: gbridge unpair <64-char-fingerprint>".to_owned());
            };
            let resp = send_ipc_request(
                &endpoint,
                &IpcRequest::RevokePeer {
                    fingerprint_hex: fp.clone(),
                },
            )
            .await
            .map_err(|err| format!("daemon unreachable at {endpoint}: {err}"))?;
            match resp {
                IpcResponse::PeerRevoked { revoked } => Ok(if revoked {
                    format!("Revoked peer {fp}")
                } else {
                    format!("Peer {fp} was not paired")
                }),
                IpcResponse::Error { message } => Err(message),
                other => Err(format!("unexpected daemon response: {other:?}")),
            }
        }
        Some("mount") => {
            let mount_point = find_flag_value(args, "--at");
            let volume_label = find_flag_value(args, "--label");
            let resp = send_ipc_request(
                &endpoint,
                &IpcRequest::MountDrive {
                    mount_point,
                    volume_label,
                },
            )
            .await
            .map_err(|err| format!("daemon unreachable at {endpoint}: {err}"))?;
            format_drive_response(resp, json_output)
        }
        Some("unmount") => {
            let resp = send_ipc_request(&endpoint, &IpcRequest::UnmountDrive)
                .await
                .map_err(|err| format!("daemon unreachable at {endpoint}: {err}"))?;
            format_drive_response(resp, json_output)
        }
        Some("drive") => match args.get(1).map(String::as_str) {
            Some("status") | None => {
                let resp = send_ipc_request(&endpoint, &IpcRequest::GetDriveStatus)
                    .await
                    .map_err(|err| format!("daemon unreachable at {endpoint}: {err}"))?;
                format_drive_response(resp, json_output)
            }
            Some("readonly") => {
                let read_only = match args.get(2).map(String::as_str) {
                    Some("on" | "true" | "1") => true,
                    Some("off" | "false" | "0") => false,
                    _ => return Err("usage: gbridge drive readonly <on|off>".to_owned()),
                };
                let resp =
                    send_ipc_request(&endpoint, &IpcRequest::SetDriveReadOnly { read_only })
                        .await
                        .map_err(|err| format!("daemon unreachable at {endpoint}: {err}"))?;
                format_drive_response(resp, json_output)
            }
            Some(sub) => Err(format!("unknown drive subcommand: {sub}")),
        },
        Some("clip") => dispatch_clip(args, &endpoint, json_output).await,
        Some("notif") => dispatch_notif(args, &endpoint, json_output).await,
        Some("hub") => dispatch_hub(args, &endpoint, json_output).await,
        Some("apps") => dispatch_apps(args, &endpoint, json_output).await,
        Some("launch") => dispatch_launch(args, &endpoint, json_output).await,
        Some("mirror") => dispatch_mirror(args, &endpoint, json_output).await,
        Some("stream") => dispatch_stream(args, &endpoint, json_output).await,
        Some("send") => dispatch_send(args, &endpoint, json_output).await,
        Some("qshare") => dispatch_qshare(args, &endpoint, json_output).await,
        Some("continue") => dispatch_continue_on(args, &endpoint, json_output).await,
        Some("transport") => dispatch_transport(args, &endpoint, json_output).await,
        Some("--help" | "-h") | None => Ok(
            "Usage: gbridge <command>\n\nCommands:\n  doctor [--json]                              Run live environment diagnostics\n  status [--json] [--socket <path>]            Query running daemon status over authenticated IPC\n  pair start [--json]                          Initiate QR + SAS pairing session\n  pair enhanced <host:port> <code> [--json]    Pair Android Wireless Debugging (ADB-over-TLS)\n  peers [--json]                               List paired devices\n  unpair <fingerprint>                         Revoke a paired device immediately\n  mount [--at <P:|path>] [--label <n>]         Mount Virtual Phone Drive\n  unmount [--json]                             Unmount Virtual Phone Drive cleanly\n  drive status [--json]                        Show Virtual Drive status\n  drive readonly <on|off> [--json]             Toggle Read-Only Drive Mode\n  clip status|pause|resume|send <text>         Control Universal Clipboard sync\n  notif list|dismiss|reply|mute-app|redact     Manage 2-way Android notifications\n  hub status|ring <on|off>|dnd <on|off>        Phone Hub telemetry, Ring Phone & DND controls\n  apps [query] | apps pin <pkg> <on|off>       List, search, or pin installed Android apps\n  launch <pkg> [--width W] [--height H]        Launch Android app in resizable window\n  mirror [--screen-on]                         Mirror full phone screen on demand\n  stream list|rotate|pause|mute|close          Control active Cast My Apps stream windows\n  send <file> [--to <peer>]                    Send a file to your phone via Quick Share\n  qshare status|visibility|accept|decline      Manage Quick Share receiver and transfers\n  continue [dismiss]                           Show or dismiss Continue On phone handoff\n  transport status|usb <on|off>                Show or test USB 3 Auto-Boost transport\n  --selftest                                   Run non-interactive self-test\n  --version                                    Print version information"
                .to_owned(),
        ),
        Some(other) => Err(format!("unknown argument: {other}")),
    }
}

async fn dispatch_clip(
    args: &[String],
    endpoint: &str,
    json_output: bool,
) -> Result<String, String> {
    let req = match args.get(1).map(String::as_str) {
        Some("status") | None => IpcRequest::GetClipboardStatus,
        Some("pause") => IpcRequest::SetClipboardPaused { paused: true },
        Some("resume") => IpcRequest::SetClipboardPaused { paused: false },
        Some("send") => {
            let Some(text) = args.get(2) else {
                return Err("usage: gbridge clip send <text> [--sensitive]".to_owned());
            };
            IpcRequest::PushClipboardText {
                text: text.clone(),
                sensitive: has_flag(args, "--sensitive"),
            }
        }
        Some(sub) => return Err(format!("unknown clip subcommand: {sub}")),
    };
    let resp = send_ipc_request(endpoint, &req)
        .await
        .map_err(|err| format!("daemon unreachable at {endpoint}: {err}"))?;
    match resp {
        IpcResponse::ClipboardStatus(clip) => {
            if json_output {
                serde_json::to_string_pretty(&clip)
                    .map_err(|err| format!("failed to format clip JSON: {err}"))
            } else {
                Ok(format!(
                    "Clipboard: {}\nSent: {} | Received: {} | Sensitive blocked: {} | Loops suppressed: {}",
                    if clip.paused { "paused" } else { "active" },
                    clip.sent_count,
                    clip.received_count,
                    clip.suppressed_sensitive_count,
                    clip.suppressed_loop_count
                ))
            }
        }
        IpcResponse::ClipboardPushResult { outcome, status } => {
            if json_output {
                serde_json::to_string_pretty(&serde_json::json!({
                    "outcome": outcome,
                    "status": status
                }))
                .map_err(|err| format!("failed to format clip push JSON: {err}"))
            } else {
                Ok(format!(
                    "Clipboard push: {outcome} (sent={}, sensitive_blocked={})",
                    status.sent_count, status.suppressed_sensitive_count
                ))
            }
        }
        IpcResponse::Error { message } => Err(message),
        other => Err(format!("unexpected daemon response: {other:?}")),
    }
}

async fn dispatch_notif(
    args: &[String],
    endpoint: &str,
    json_output: bool,
) -> Result<String, String> {
    let req = match args.get(1).map(String::as_str) {
        Some("list") | None => IpcRequest::ListNotifications,
        Some("dismiss") => {
            let Some(key) = args.get(2) else {
                return Err("usage: gbridge notif dismiss <key>".to_owned());
            };
            IpcRequest::DismissNotification { key: key.clone() }
        }
        Some("reply") => {
            let (Some(key), Some(text)) = (args.get(2), args.get(3)) else {
                return Err("usage: gbridge notif reply <key> <text>".to_owned());
            };
            IpcRequest::ReplyNotification {
                key: key.clone(),
                action_id: find_flag_value(args, "--action"),
                reply_text: text.clone(),
            }
        }
        Some("mute-app") => {
            let Some(pkg) = args.get(2) else {
                return Err("usage: gbridge notif mute-app <package> <on|off>".to_owned());
            };
            let muted = parse_on_off(
                args.get(3).map(String::as_str),
                "usage: gbridge notif mute-app <package> <on|off>",
            )?;
            IpcRequest::MuteNotificationApp {
                package_name: pkg.clone(),
                muted,
            }
        }
        Some("redact") => {
            let redacted = parse_on_off(
                args.get(2).map(String::as_str),
                "usage: gbridge notif redact <on|off>",
            )?;
            IpcRequest::SetPresentationMode { redacted }
        }
        Some(sub) => return Err(format!("unknown notif subcommand: {sub}")),
    };
    let resp = send_ipc_request(endpoint, &req)
        .await
        .map_err(|err| format!("daemon unreachable at {endpoint}: {err}"))?;
    match resp {
        IpcResponse::Notifications { items } => {
            if json_output {
                serde_json::to_string_pretty(&items)
                    .map_err(|err| format!("failed to format notifications JSON: {err}"))
            } else if items.is_empty() {
                Ok("No active phone notifications.".to_owned())
            } else {
                let lines: Vec<String> = items
                    .iter()
                    .map(|n| {
                        let otp = n
                            .detected_otp
                            .as_deref()
                            .map(|c| format!(" [2FA: {c}]"))
                            .unwrap_or_default();
                        format!(
                            "- [{}] {}: {} ({}){otp}",
                            n.app_label, n.title, n.body, n.key
                        )
                    })
                    .collect();
                Ok(lines.join("\n"))
            }
        }
        IpcResponse::NotificationDismissed { dismissed } => {
            if json_output {
                serde_json::to_string_pretty(&serde_json::json!({ "dismissed": dismissed }))
                    .map_err(|err| format!("failed to format dismiss JSON: {err}"))
            } else {
                Ok(format!("Notification dismissed: {dismissed}"))
            }
        }
        IpcResponse::NotificationReplyQueued { request_id } => {
            if json_output {
                serde_json::to_string_pretty(&serde_json::json!({ "request_id": request_id }))
                    .map_err(|err| format!("failed to format reply JSON: {err}"))
            } else {
                Ok(format!("Inline reply queued (request_id={request_id})"))
            }
        }
        IpcResponse::Error { message } => Err(message),
        other => Err(format!("unexpected daemon response: {other:?}")),
    }
}

async fn dispatch_hub(
    args: &[String],
    endpoint: &str,
    json_output: bool,
) -> Result<String, String> {
    let req = match args.get(1).map(String::as_str) {
        Some("status") | None => IpcRequest::GetHubSnapshot,
        Some("ring") => {
            let active = parse_on_off(
                args.get(2).map(String::as_str),
                "usage: gbridge hub ring <on|off>",
            )?;
            IpcRequest::SetRingPhone {
                active,
                max_duration_secs: None,
            }
        }
        Some("dnd") => {
            let enabled = parse_on_off(
                args.get(2).map(String::as_str),
                "usage: gbridge hub dnd <on|off>",
            )?;
            IpcRequest::SetDndEnabled { enabled }
        }
        Some(sub) => return Err(format!("unknown hub subcommand: {sub}")),
    };
    let resp = send_ipc_request(endpoint, &req)
        .await
        .map_err(|err| format!("daemon unreachable at {endpoint}: {err}"))?;
    match resp {
        IpcResponse::HubSnapshot(hub) => {
            if json_output {
                serde_json::to_string_pretty(&hub)
                    .map_err(|err| format!("failed to format hub JSON: {err}"))
            } else {
                let bat = hub.battery.as_ref().map_or_else(
                    || "unknown".to_owned(),
                    |b| format!("{}% (charging={})", b.percent, b.charging),
                );
                let net = hub
                    .network
                    .as_ref()
                    .map_or_else(|| "unknown".to_owned(), |n| n.transport_label.clone());
                Ok(format!(
                    "Battery: {bat}\nNetwork: {net}\nDND: {}\nRing active: {}",
                    hub.dnd_enabled, hub.ring_active
                ))
            }
        }
        IpcResponse::Error { message } => Err(message),
        other => Err(format!("unexpected daemon response: {other:?}")),
    }
}

fn format_enhanced_response(resp: IpcResponse, json_output: bool) -> Result<String, String> {
    match resp {
        IpcResponse::EnhancedModeStatus(status) => {
            if json_output {
                serde_json::to_string_pretty(&status)
                    .map_err(|err| format!("failed to format enhanced mode JSON: {err}"))
            } else {
                Ok(format!(
                    "Enhanced Mode: {:?} (auto_clipboard={})",
                    status.state, status.clipboard_auto_sync_available
                ))
            }
        }
        IpcResponse::Error { message } => Err(message),
        other => Err(format!("unexpected daemon response: {other:?}")),
    }
}

fn parse_on_off(val: Option<&str>, usage: &str) -> Result<bool, String> {
    match val {
        Some("on" | "true" | "1") => Ok(true),
        Some("off" | "false" | "0") => Ok(false),
        _ => Err(usage.to_owned()),
    }
}

async fn dispatch_apps(
    args: &[String],
    endpoint: &str,
    json_output: bool,
) -> Result<String, String> {
    let req = if args.get(1).map(String::as_str) == Some("pin") {
        let Some(pkg) = args.get(2) else {
            return Err("usage: gbridge apps pin <package> <on|off>".to_owned());
        };
        let pinned = parse_on_off(
            args.get(3).map(String::as_str),
            "usage: gbridge apps pin <package> <on|off>",
        )?;
        IpcRequest::SetAppPinned {
            package_name: pkg.clone(),
            pinned,
        }
    } else {
        let query = args.get(1).filter(|a| !a.starts_with("--")).cloned();
        IpcRequest::ListApps { query }
    };
    let resp = send_ipc_request(endpoint, &req)
        .await
        .map_err(|err| format!("daemon unreachable at {endpoint}: {err}"))?;
    match resp {
        IpcResponse::AppCatalog { apps } => {
            if json_output {
                serde_json::to_string_pretty(&apps)
                    .map_err(|err| format!("failed to format apps JSON: {err}"))
            } else if apps.is_empty() {
                Ok("No matching Android apps.".to_owned())
            } else {
                let lines: Vec<String> = apps
                    .iter()
                    .map(|a| {
                        let pin = if a.pinned { " [pinned]" } else { "" };
                        format!("- {} ({}){pin}", a.label, a.package_name)
                    })
                    .collect();
                Ok(lines.join("\n"))
            }
        }
        IpcResponse::Error { message } => Err(message),
        other => Err(format!("unexpected daemon response: {other:?}")),
    }
}

async fn dispatch_launch(
    args: &[String],
    endpoint: &str,
    json_output: bool,
) -> Result<String, String> {
    let Some(pkg) = args.get(1).filter(|a| !a.starts_with("--")) else {
        return Err("usage: gbridge launch <package> [--width W] [--height H]".to_owned());
    };
    let width_px = find_flag_value(args, "--width")
        .map(|s| {
            s.parse::<u32>()
                .map_err(|_| format!("invalid --width: {s}"))
        })
        .transpose()?;
    let height_px = find_flag_value(args, "--height")
        .map(|s| {
            s.parse::<u32>()
                .map_err(|_| format!("invalid --height: {s}"))
        })
        .transpose()?;
    let resp = send_ipc_request(
        endpoint,
        &IpcRequest::LaunchApp {
            package_name: pkg.clone(),
            app_label: None,
            width_px,
            height_px,
            dpi: None,
        },
    )
    .await
    .map_err(|err| format!("daemon unreachable at {endpoint}: {err}"))?;
    format_stream_response(resp, json_output)
}

async fn dispatch_mirror(
    args: &[String],
    endpoint: &str,
    json_output: bool,
) -> Result<String, String> {
    let turn_phone_screen_off = !has_flag(args, "--screen-on");
    let resp = send_ipc_request(
        endpoint,
        &IpcRequest::MirrorPhone {
            turn_phone_screen_off,
        },
    )
    .await
    .map_err(|err| format!("daemon unreachable at {endpoint}: {err}"))?;
    format_stream_response(resp, json_output)
}

async fn dispatch_stream(
    args: &[String],
    endpoint: &str,
    json_output: bool,
) -> Result<String, String> {
    let req = match args.get(1).map(String::as_str) {
        Some("list") | None => IpcRequest::ListStreamSessions,
        Some("rotate") => {
            let Some(id) = args.get(2) else {
                return Err("usage: gbridge stream rotate <session_id>".to_owned());
            };
            IpcRequest::RotateStream {
                session_id: id.clone(),
            }
        }
        Some("pause") => {
            let Some(id) = args.get(2) else {
                return Err("usage: gbridge stream pause <session_id> <on|off>".to_owned());
            };
            let paused = parse_on_off(
                args.get(3).map(String::as_str),
                "usage: gbridge stream pause <session_id> <on|off>",
            )?;
            IpcRequest::SetStreamPaused {
                session_id: id.clone(),
                paused,
            }
        }
        Some("mute") => {
            let Some(id) = args.get(2) else {
                return Err("usage: gbridge stream mute <session_id> <on|off>".to_owned());
            };
            let muted = parse_on_off(
                args.get(3).map(String::as_str),
                "usage: gbridge stream mute <session_id> <on|off>",
            )?;
            IpcRequest::SetStreamAudio {
                session_id: id.clone(),
                muted,
                volume_percent: None,
                mic_forwarding: None,
            }
        }
        Some("close") => {
            let Some(id) = args.get(2) else {
                return Err("usage: gbridge stream close <session_id>".to_owned());
            };
            IpcRequest::CloseStream {
                session_id: id.clone(),
            }
        }
        Some(sub) => return Err(format!("unknown stream subcommand: {sub}")),
    };
    let resp = send_ipc_request(endpoint, &req)
        .await
        .map_err(|err| format!("daemon unreachable at {endpoint}: {err}"))?;
    format_stream_response(resp, json_output)
}

fn format_stream_response(resp: IpcResponse, json_output: bool) -> Result<String, String> {
    match resp {
        IpcResponse::StreamSession(sess) => {
            if json_output {
                serde_json::to_string_pretty(&sess)
                    .map_err(|err| format!("failed to format stream JSON: {err}"))
            } else {
                Ok(format!(
                    "Stream {}: {} ({}) {}x{} {:?} muted={}",
                    sess.session_id,
                    sess.app_label,
                    sess.package_name,
                    sess.width_px,
                    sess.height_px,
                    sess.state,
                    sess.audio_muted
                ))
            }
        }
        IpcResponse::StreamSessions { sessions } => {
            if json_output {
                serde_json::to_string_pretty(&sessions)
                    .map_err(|err| format!("failed to format streams JSON: {err}"))
            } else if sessions.is_empty() {
                Ok("No active Cast My Apps windows.".to_owned())
            } else {
                let lines: Vec<String> = sessions
                    .iter()
                    .map(|s| {
                        format!(
                            "- {} [{}] {}x{} {:?}",
                            s.session_id, s.app_label, s.width_px, s.height_px, s.state
                        )
                    })
                    .collect();
                Ok(lines.join("\n"))
            }
        }
        IpcResponse::StreamClosed { closed } => {
            if json_output {
                serde_json::to_string_pretty(&serde_json::json!({ "closed": closed }))
                    .map_err(|err| format!("failed to format stream close JSON: {err}"))
            } else {
                Ok(format!("Stream closed: {closed}"))
            }
        }
        IpcResponse::Error { message } => Err(message),
        other => Err(format!("unexpected daemon response: {other:?}")),
    }
}

fn format_drive_response(resp: IpcResponse, json_output: bool) -> Result<String, String> {
    match resp {
        IpcResponse::DriveStatus(drive) => {
            if json_output {
                serde_json::to_string_pretty(&drive)
                    .map_err(|err| format!("failed to format drive JSON: {err}"))
            } else {
                Ok(format!(
                    "Virtual Drive: {}\nMount point: {}\nVolume label: {}\nDriver: {} (ready={})\nRead-only: {}",
                    if drive.mounted {
                        "mounted"
                    } else {
                        "unmounted"
                    },
                    drive.mount_point,
                    drive.volume_label,
                    drive.driver_name,
                    drive.driver_ready,
                    drive.read_only
                ))
            }
        }
        IpcResponse::Error { message } => Err(message),
        other => Err(format!("unexpected daemon response: {other:?}")),
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match dispatch(&args).await {
        Ok(output) => {
            println!("{output}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn dispatch_send(
    args: &[String],
    endpoint: &str,
    json_output: bool,
) -> Result<String, String> {
    let Some(file) = args.get(1) else {
        return Err("usage: gbridge send <file> [--to <peer>]".to_owned());
    };
    let target_peer = find_flag_value(args, "--to").unwrap_or_else(|| "Google Pixel".to_owned());
    let total_bytes = std::fs::metadata(file).map_or(0, |m| m.len());
    let basename = std::path::Path::new(file)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(file.as_str())
        .to_owned();
    let resp = send_ipc_request(
        endpoint,
        &IpcRequest::SendQuickShareFiles {
            target_peer,
            filenames: vec![basename],
            total_bytes,
        },
    )
    .await
    .map_err(|err| format!("daemon unreachable at {endpoint}: {err}"))?;
    match resp {
        IpcResponse::QuickShareTransfer(transfer) => {
            if json_output {
                serde_json::to_string_pretty(&transfer)
                    .map_err(|err| format!("failed to format transfer JSON: {err}"))
            } else {
                Ok(format!(
                    "Queued Quick Share {} to {} ({:?})",
                    transfer.transfer_id, transfer.peer_name, transfer.state
                ))
            }
        }
        IpcResponse::Error { message } => Err(message),
        other => Err(format!("unexpected daemon response: {other:?}")),
    }
}

async fn dispatch_qshare(
    args: &[String],
    endpoint: &str,
    json_output: bool,
) -> Result<String, String> {
    let req = match args.get(1).map(String::as_str) {
        Some("status") | None => IpcRequest::GetQuickShareStatus,
        Some("visibility") => {
            let mode = match args.get(2).map(String::as_str) {
                Some("off") => VisibilityMode::Off,
                Some("paired") => VisibilityMode::PairedDevicesOnly,
                Some("everyone") => VisibilityMode::EveryoneFor10Min,
                _ => {
                    return Err("usage: gbridge qshare visibility <off|paired|everyone>".to_owned());
                }
            };
            IpcRequest::SetQuickShareVisibility { mode }
        }
        Some("accept" | "decline") => {
            let accept = args.get(1).map(String::as_str) == Some("accept");
            let Some(transfer_id) = args.get(2) else {
                return Err("usage: gbridge qshare <accept|decline> <transfer-id>".to_owned());
            };
            IpcRequest::RespondQuickShareTransfer {
                transfer_id: transfer_id.clone(),
                accept,
            }
        }
        Some(sub) => return Err(format!("unknown qshare subcommand: {sub}")),
    };
    let resp = send_ipc_request(endpoint, &req)
        .await
        .map_err(|err| format!("daemon unreachable at {endpoint}: {err}"))?;
    match resp {
        IpcResponse::QuickShareStatus(status) => {
            if json_output {
                serde_json::to_string_pretty(&status)
                    .map_err(|err| format!("failed to format qshare JSON: {err}"))
            } else {
                Ok(format!(
                    "Quick Share visibility: {:?} (transfers: {})",
                    status.visibility,
                    status.transfers.len()
                ))
            }
        }
        IpcResponse::QuickShareTransfer(transfer) => {
            if json_output {
                serde_json::to_string_pretty(&transfer)
                    .map_err(|err| format!("failed to format transfer JSON: {err}"))
            } else {
                Ok(format!(
                    "Transfer {}: {:?}",
                    transfer.transfer_id, transfer.state
                ))
            }
        }
        IpcResponse::Error { message } => Err(message),
        other => Err(format!("unexpected daemon response: {other:?}")),
    }
}

async fn dispatch_continue_on(
    args: &[String],
    endpoint: &str,
    json_output: bool,
) -> Result<String, String> {
    if args.get(1).map(String::as_str) == Some("dismiss") {
        let _ = send_ipc_request(endpoint, &IpcRequest::DismissContinueOn)
            .await
            .map_err(|err| format!("daemon unreachable at {endpoint}: {err}"))?;
        return Ok("Continue On dismissed.".to_owned());
    }
    let resp = send_ipc_request(endpoint, &IpcRequest::GetContinueOn)
        .await
        .map_err(|err| format!("daemon unreachable at {endpoint}: {err}"))?;
    match resp {
        IpcResponse::ContinueOn { item } => {
            if json_output {
                serde_json::to_string_pretty(&item)
                    .map_err(|err| format!("failed to format continue-on JSON: {err}"))
            } else if let Some(item) = item {
                Ok(format!("Continue On: {} — {}", item.app_label, item.title))
            } else {
                Ok("No active Continue On handoff.".to_owned())
            }
        }
        IpcResponse::Error { message } => Err(message),
        other => Err(format!("unexpected daemon response: {other:?}")),
    }
}

async fn dispatch_transport(
    args: &[String],
    endpoint: &str,
    json_output: bool,
) -> Result<String, String> {
    let req = match args.get(1).map(String::as_str) {
        Some("status") | None => IpcRequest::GetTransportBoostStatus,
        Some("usb") => {
            let connected = match args.get(2).map(String::as_str) {
                Some("on" | "true" | "1") => true,
                Some("off" | "false" | "0") => false,
                _ => return Err("usage: gbridge transport usb <on|off>".to_owned()),
            };
            IpcRequest::SetUsbCableAttached {
                connected,
                usb_serial: None,
            }
        }
        Some(sub) => return Err(format!("unknown transport subcommand: {sub}")),
    };
    let resp = send_ipc_request(endpoint, &req)
        .await
        .map_err(|err| format!("daemon unreachable at {endpoint}: {err}"))?;
    match resp {
        IpcResponse::TransportBoostStatus(status) => {
            if json_output {
                serde_json::to_string_pretty(&status)
                    .map_err(|err| format!("failed to format transport JSON: {err}"))
            } else {
                Ok(format!(
                    "Transport: {:?} (migrations: {})",
                    status.active_mode, status.migrations_count
                ))
            }
        }
        IpcResponse::Error { message } => Err(message),
        other => Err(format!("unexpected daemon response: {other:?}")),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use gbridge_daemon::{DaemonState, IpcServer};

    use super::*;

    #[tokio::test]
    async fn doctor_json_outputs_valid_json() {
        let args = vec!["doctor".to_owned(), "--json".to_owned()];
        let out = dispatch(&args).await.expect("doctor --json should succeed");
        let parsed: serde_json::Value =
            serde_json::from_str(&out).expect("output should be valid JSON");
        assert_eq!(parsed["protocol_version"], 1);
        assert_eq!(parsed["milestone"], "M6");
    }

    #[tokio::test]
    async fn selftest_command_succeeds() {
        let args = vec!["--selftest".to_owned()];
        let out = dispatch(&args).await.expect("--selftest should succeed");
        assert!(out.contains("\"milestone\": \"M6\""));
    }

    #[tokio::test]
    async fn doctor_export_bundle_writes_redacted_json() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("diag.json");
        let args = vec![
            "doctor".to_owned(),
            "--export-bundle".to_owned(),
            path.to_string_lossy().into_owned(),
            "--json".to_owned(),
        ];
        let out = dispatch(&args).await.expect("export bundle");
        assert!(out.contains("strict-zero-pii-zero-secrets"));
        assert!(path.is_file());
    }

    #[tokio::test]
    async fn rejects_unknown_command() {
        let args = vec!["bogus".to_owned()];
        assert!(dispatch(&args).await.is_err());
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn status_and_pair_start_talk_to_live_daemon_over_authenticated_ipc() {
        #[cfg(unix)]
        let dir = tempfile::tempdir().expect("tempdir");
        #[cfg(unix)]
        let endpoint = dir
            .path()
            .join("cli-test.sock")
            .to_string_lossy()
            .into_owned();
        #[cfg(windows)]
        let endpoint = format!(r"\\.\pipe\gbridge-cli-test-{}", std::process::id());

        let state = Arc::new(DaemonState::initialize_ephemeral().expect("state"));
        let server = IpcServer::start(endpoint.clone(), Arc::clone(&state)).expect("start ipc");

        let status_args = vec![
            "status".to_owned(),
            "--json".to_owned(),
            "--socket".to_owned(),
            endpoint.clone(),
        ];
        let out = dispatch(&status_args).await.expect("status --json");
        let parsed: serde_json::Value = serde_json::from_str(&out).expect("valid json");
        assert_eq!(parsed["device_id"], state.device_id());

        let pair_args = vec![
            "pair".to_owned(),
            "start".to_owned(),
            "--json".to_owned(),
            "--socket".to_owned(),
            endpoint.clone(),
        ];
        let pair_out = dispatch(&pair_args).await.expect("pair start --json");
        let pair_json: serde_json::Value = serde_json::from_str(&pair_out).expect("valid json");
        assert!(
            pair_json["qr_uri"]
                .as_str()
                .is_some_and(|u| u.starts_with("gbridge://pair/v1?"))
        );

        let mount_args = vec![
            "mount".to_owned(),
            "--json".to_owned(),
            "--socket".to_owned(),
            endpoint.clone(),
        ];
        let mount_out = dispatch(&mount_args).await.expect("mount --json");
        let mount_json: serde_json::Value = serde_json::from_str(&mount_out).expect("valid json");
        assert_eq!(mount_json["mounted"], true);

        let ro_args = vec![
            "drive".to_owned(),
            "readonly".to_owned(),
            "on".to_owned(),
            "--json".to_owned(),
            "--socket".to_owned(),
            endpoint.clone(),
        ];
        let ro_out = dispatch(&ro_args).await.expect("readonly on");
        let ro_json: serde_json::Value = serde_json::from_str(&ro_out).expect("valid json");
        assert_eq!(ro_json["read_only"], true);

        let unmount_args = vec![
            "unmount".to_owned(),
            "--json".to_owned(),
            "--socket".to_owned(),
            endpoint.clone(),
        ];
        let unmount_out = dispatch(&unmount_args).await.expect("unmount --json");
        let unmount_json: serde_json::Value =
            serde_json::from_str(&unmount_out).expect("valid json");
        assert_eq!(unmount_json["mounted"], false);

        // M3 CLI commands over authenticated IPC: clip, hub, enhanced pairing
        let clip_pause = dispatch(&[
            "clip".to_owned(),
            "pause".to_owned(),
            "--json".to_owned(),
            "--socket".to_owned(),
            endpoint.clone(),
        ])
        .await
        .expect("clip pause");
        let clip_json: serde_json::Value = serde_json::from_str(&clip_pause).expect("valid json");
        assert_eq!(clip_json["paused"], true);

        let hub_ring = dispatch(&[
            "hub".to_owned(),
            "ring".to_owned(),
            "on".to_owned(),
            "--json".to_owned(),
            "--socket".to_owned(),
            endpoint.clone(),
        ])
        .await
        .expect("hub ring on");
        let hub_json: serde_json::Value = serde_json::from_str(&hub_ring).expect("valid json");
        assert_eq!(hub_json["ring_active"], true);

        let enhanced_ok = dispatch(&[
            "pair".to_owned(),
            "enhanced".to_owned(),
            "192.168.1.42:39481".to_owned(),
            "482917".to_owned(),
            "--json".to_owned(),
            "--socket".to_owned(),
            endpoint.clone(),
        ])
        .await
        .expect("pair enhanced");
        let enhanced_json: serde_json::Value =
            serde_json::from_str(&enhanced_ok).expect("valid json");
        assert_eq!(enhanced_json["clipboard_auto_sync_available"], true);

        // M4 CLI commands: launch app, mirror phone, list streams, close stream
        let launch_out = dispatch(&[
            "launch".to_owned(),
            "com.whatsapp".to_owned(),
            "--json".to_owned(),
            "--socket".to_owned(),
            endpoint.clone(),
        ])
        .await
        .expect("launch whatsapp");
        let launch_json: serde_json::Value = serde_json::from_str(&launch_out).expect("valid json");
        let session_id = launch_json["session_id"]
            .as_str()
            .expect("session_id")
            .to_owned();

        let close_out = dispatch(&[
            "stream".to_owned(),
            "close".to_owned(),
            session_id,
            "--json".to_owned(),
            "--socket".to_owned(),
            endpoint.clone(),
        ])
        .await
        .expect("close stream");
        let close_json: serde_json::Value = serde_json::from_str(&close_out).expect("valid json");
        assert_eq!(close_json["closed"], true);

        // M5 CLI commands: qshare status/visibility, send file, transport USB Auto-Boost
        let qs_out = dispatch(&[
            "qshare".to_owned(),
            "visibility".to_owned(),
            "everyone".to_owned(),
            "--json".to_owned(),
            "--socket".to_owned(),
            endpoint.clone(),
        ])
        .await
        .expect("qshare visibility");
        let qs_json: serde_json::Value = serde_json::from_str(&qs_out).expect("valid json");
        assert_eq!(qs_json["visibility"], "everyone_for10_min");

        let send_out = dispatch(&[
            "send".to_owned(),
            "report.pdf".to_owned(),
            "--json".to_owned(),
            "--socket".to_owned(),
            endpoint.clone(),
        ])
        .await
        .expect("send file");
        let send_json: serde_json::Value = serde_json::from_str(&send_out).expect("valid json");
        assert_eq!(send_json["direction"], "outbound");

        let usb_out = dispatch(&[
            "transport".to_owned(),
            "usb".to_owned(),
            "on".to_owned(),
            "--json".to_owned(),
            "--socket".to_owned(),
            endpoint,
        ])
        .await
        .expect("transport usb on");
        let usb_json: serde_json::Value = serde_json::from_str(&usb_out).expect("valid json");
        assert_eq!(usb_json["active_mode"], "usb3_boost");
        assert_eq!(usb_json["migrations_count"], 1);

        server.stop();
    }
}
