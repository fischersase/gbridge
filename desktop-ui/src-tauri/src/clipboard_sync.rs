//! Automatic background 2-way OS Clipboard synchronization (`Windows 11 <-> Google Pixel` over
//! `LanBridgeV2`), bidirectional app file & link transfer (`"Send to Windows PC"` -> `Downloads`
//! & direct browser open; Explorer Drag-and-Drop -> `Pixel Downloads`), Windows Lock-Screen
//! auto-lock (`Win+L`), and automatic Pixel Drive (`P:`) mount heartbeat.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arboard::Clipboard;
use gbridge_daemon::{DaemonState, LanPhoneClient, RemotePcInboxEntry, lan_bridge::to_hex};
use ring::digest::{SHA256, digest};
use serde::Serialize;

use crate::lan_stream::LanStreamEngine;

const MAX_SYNC_TEXT_BYTES: usize = 64 * 1024;
const TRANSFER_CHUNK_BYTES: usize = 256 * 1024;
const MAX_TRANSFER_FILE_BYTES: u64 = 128 * 1024 * 1024;

/// Process-wide mutex serializing all `arboard::Clipboard` operations (`OpenClipboard` /
/// `EmptyClipboard` / `CloseClipboard` on Windows 11) so concurrent text polling (320 ms),
/// screenshot polling (180 ms), and user paste/copy actions never collide on Win32 clipboard ownership.
static OS_CLIPBOARD_LOCK: Mutex<()> = Mutex::new(());

pub fn with_os_clipboard<T, F>(op: F) -> Option<T>
where
    F: FnOnce(&mut Clipboard) -> Option<T>,
{
    let _guard = OS_CLIPBOARD_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut cb = Clipboard::new().ok()?;
    op(&mut cb)
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct UiTransferNotice {
    pub seq: u64,
    pub kind: String,
    pub label: String,
    pub url: Option<String>,
    pub saved_path: Option<String>,
}

pub struct SharedClipboardHistory {
    last_sha256_hex: Mutex<String>,
    next_notice_seq: AtomicU64,
    latest_notice: Mutex<Option<UiTransferNotice>>,
}

impl Default for SharedClipboardHistory {
    fn default() -> Self {
        Self {
            last_sha256_hex: Mutex::new(String::new()),
            next_notice_seq: AtomicU64::new(1),
            latest_notice: Mutex::new(None),
        }
    }
}

impl SharedClipboardHistory {
    #[must_use]
    pub fn sha256_hex(bytes: &[u8]) -> String {
        let d = digest(&SHA256, bytes);
        to_hex(d.as_ref())
    }

    #[must_use]
    pub fn is_new(&self, sha_hex: &str) -> bool {
        self.last_sha256_hex
            .lock()
            .map(|g| g.as_str() != sha_hex)
            .unwrap_or(false)
    }

    pub fn commit(&self, sha_hex: &str) {
        if let Ok(mut g) = self.last_sha256_hex.lock() {
            g.clear();
            g.push_str(sha_hex);
        }
    }

    pub fn record_notice(
        &self,
        kind: &str,
        label: String,
        url: Option<String>,
        saved_path: Option<String>,
    ) {
        let seq = self.next_notice_seq.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut guard) = self.latest_notice.lock() {
            *guard = Some(UiTransferNotice {
                seq,
                kind: kind.to_owned(),
                label,
                url,
                saved_path,
            });
        }
    }

    #[must_use]
    pub fn latest_notice(&self) -> Option<UiTransferNotice> {
        self.latest_notice.lock().ok().and_then(|g| g.clone())
    }
}

/// Extracts and strictly validates the first `https://` or `http://` URL inside `raw`, rejecting
/// non-HTTP schemes (`file:`, `javascript:`, `cmd:`), missing hosts, whitespace, or shell chars.
#[must_use]
pub fn extract_safe_http_url(raw: &str) -> Option<String> {
    for token in raw.split_whitespace() {
        let lower = token.to_ascii_lowercase();
        let rest = if lower.starts_with("https://") {
            &token[8..]
        } else if lower.starts_with("http://") {
            &token[7..]
        } else {
            continue;
        };
        if rest.is_empty() {
            continue;
        }
        let cleaned = token.trim_end_matches(['.', ',', ';', ')', ']', '!']);
        if cleaned.len() > 4096 {
            continue;
        }
        let has_unsafe = cleaned.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(c, '"' | '\'' | '<' | '>' | '`' | '|' | '\\')
        });
        if has_unsafe {
            continue;
        }
        let after_scheme = cleaned
            .split_once("://")
            .map(|(_, r)| r)
            .unwrap_or_default();
        let host = after_scheme
            .split(['/', '?', '#'])
            .next()
            .unwrap_or_default();
        if host.is_empty()
            || !host
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric())
        {
            continue;
        }
        return Some(cleaned.to_owned());
    }
    None
}

/// Sanitizes an untrusted incoming filename for cross-platform `Downloads` storage, blocking
/// directory traversal (`..`, `/`, `\`), NTFS ADS (`:`), and Windows reserved device names.
#[must_use]
pub fn sanitize_incoming_filename(raw: &str) -> String {
    let base = raw
        .trim()
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("shared_file");
    let mut cleaned = String::with_capacity(base.len().min(180));
    for ch in base.chars() {
        if cleaned.chars().count() >= 180 {
            break;
        }
        let bad =
            ch.is_control() || matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|');
        cleaned.push(if bad { '_' } else { ch });
    }
    let trimmed = cleaned
        .trim()
        .trim_start_matches('.')
        .trim_end_matches(['.', ' ']);
    if trimmed.is_empty() {
        return "shared_file.bin".to_owned();
    }
    let stem = trimmed
        .split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase();
    let reserved = matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    );
    if reserved {
        format!("_{trimmed}")
    } else {
        trimmed.to_owned()
    }
}

#[must_use]
pub fn resolve_downloads_dir() -> Option<PathBuf> {
    let profile = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"))?;
    let dir = PathBuf::from(profile).join("Downloads");
    let _ = fs::create_dir_all(&dir);
    Some(dir)
}

#[must_use]
fn pick_collision_free_path(dir: &Path, clean_name: &str) -> PathBuf {
    let direct = dir.join(clean_name);
    if !direct.exists() {
        return direct;
    }
    let (stem, ext) = match clean_name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && !e.is_empty() => (s, Some(e)),
        _ => (clean_name, None),
    };
    for idx in 1..=999 {
        let candidate_name = match ext {
            Some(e) => format!("{stem} ({idx}).{e}"),
            None => format!("{stem} ({idx})"),
        };
        let candidate = dir.join(candidate_name);
        if !candidate.exists() {
            return candidate;
        }
    }
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    dir.join(format!("{ts}_{clean_name}"))
}

/// Opens a strictly validated `https://` or `http://` URL in the user's default OS browser
/// without invoking `cmd.exe` (immune to shell metacharacter injection).
pub fn open_url_in_default_browser(raw_url: &str) -> Result<bool, String> {
    let trimmed = raw_url.trim();
    let Some(clean) = extract_safe_http_url(trimmed) else {
        return Err("Invalid or non-HTTP URL rejected".to_owned());
    };
    if clean != trimmed {
        return Err("URL contains trailing unexpected tokens".to_owned());
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        const CREATE_NO_WINDOW_FLAG: u32 = 0x0800_0000;
        Command::new("rundll32.exe")
            .args(["url.dll,FileProtocolHandler", &clean])
            .creation_flags(CREATE_NO_WINDOW_FLAG)
            .spawn()
            .map_err(|e| format!("Failed to launch browser: {e}"))?;
        Ok(true)
    }
    #[cfg(not(windows))]
    {
        Command::new("xdg-open")
            .arg(&clean)
            .spawn()
            .map_err(|e| format!("Failed to launch browser: {e}"))?;
        Ok(true)
    }
}

/// Opens a downloaded file or selects it in Windows Explorer / Linux file manager, enforcing that
/// `saved_path` resides strictly inside the user's `Downloads` directory.
pub fn open_or_reveal_downloaded_file(
    saved_path: &str,
    reveal_in_folder: bool,
) -> Result<bool, String> {
    let downloads =
        resolve_downloads_dir().ok_or_else(|| "Downloads folder unavailable".to_owned())?;
    let canon_downloads =
        fs::canonicalize(&downloads).map_err(|e| format!("Downloads canonicalize failed: {e}"))?;
    let canon_target = fs::canonicalize(Path::new(saved_path))
        .map_err(|e| format!("Target file not found: {e}"))?;
    if !canon_target.starts_with(&canon_downloads) || !canon_target.is_file() {
        return Err("Access outside Downloads directory denied".to_owned());
    }
    #[cfg(windows)]
    {
        let mut cmd = Command::new("explorer.exe");
        if reveal_in_folder {
            cmd.arg(format!("/select,{}", canon_target.display()));
        } else {
            cmd.arg(canon_target.as_os_str());
        }
        cmd.spawn()
            .map_err(|e| format!("Failed to open Explorer: {e}"))?;
        Ok(true)
    }
    #[cfg(not(windows))]
    {
        let target = if reveal_in_folder {
            canon_target.parent().unwrap_or(&canon_downloads)
        } else {
            canon_target.as_path()
        };
        Command::new("xdg-open")
            .arg(target.as_os_str())
            .spawn()
            .map_err(|e| format!("Failed to open file: {e}"))?;
        Ok(true)
    }
}

/// Apply incoming Android clipboard text from the paired Google Pixel to the Windows 11 OS
/// clipboard while recording its SHA-256 digest in `history` so the watcher never echoes it.
/// Returns `true` when new remote text was applied.
pub fn apply_remote_clipboard_to_os(history: &SharedClipboardHistory, text: String) -> bool {
    if text.is_empty() || text.len() > MAX_SYNC_TEXT_BYTES {
        return false;
    }
    let sha = SharedClipboardHistory::sha256_hex(text.as_bytes());
    if !history.is_new(&sha) {
        return false;
    }
    let applied = with_os_clipboard(|cb| {
        #[cfg(windows)]
        let ok = {
            use arboard::SetExtWindows as _;
            cb.set().exclude_from_monitoring().text(text).is_ok()
        };
        #[cfg(not(windows))]
        let ok = cb.set_text(text).is_ok();

        ok.then_some(true)
    })
    .unwrap_or(false);
    if applied {
        history.commit(&sha);
        return true;
    }
    false
}

/// Streams local files (dropped onto the gbridge window from Windows Explorer) directly into the
/// paired Android phone's `Downloads` folder (`MediaStore.Downloads`) in `256 KB` encrypted chunks.
pub async fn upload_local_files_to_phone_downloads(
    client: &LanPhoneClient,
    history: &SharedClipboardHistory,
    paths: &[PathBuf],
) -> Result<usize, String> {
    let mut uploaded = 0usize;
    let mut last_name = String::new();
    let ts_base = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();

    for (idx, path) in paths.iter().take(16).enumerate() {
        let Ok(meta) = fs::metadata(path) else {
            continue;
        };
        if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_TRANSFER_FILE_BYTES {
            continue;
        }
        let raw_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("shared_file");
        let clean_name = sanitize_incoming_filename(raw_name);
        let transfer_id = format!("pc_{ts_base}_{idx}");
        let file_path = path.clone();
        let total_len = meta.len();

        let mut offset = 0u64;
        loop {
            let read_offset = offset;
            let fp = file_path.clone();
            let chunk = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, String> {
                use std::io::Seek as _;
                let mut f = File::open(&fp).map_err(|e| e.to_string())?;
                f.seek(std::io::SeekFrom::Start(read_offset))
                    .map_err(|e| e.to_string())?;
                let mut buf = vec![0u8; TRANSFER_CHUNK_BYTES];
                let n = f.read(&mut buf).map_err(|e| e.to_string())?;
                buf.truncate(n);
                Ok(buf)
            })
            .await
            .map_err(|e| e.to_string())??;

            let next_offset = offset + (chunk.len() as u64);
            let is_final = chunk.is_empty() || next_offset >= total_len;
            let saved_name = client
                .phone_downloads_write_chunk(
                    &transfer_id,
                    &clean_name,
                    "application/octet-stream",
                    offset,
                    is_final,
                    &chunk,
                )
                .await?;
            offset = next_offset;
            if is_final {
                uploaded += 1;
                last_name = saved_name;
                break;
            }
        }
    }

    if uploaded > 0 {
        let label = if uploaded == 1 {
            last_name
        } else {
            format!("{uploaded} files")
        };
        history.record_notice("sent_to_phone", label, None, None);
    }
    Ok(uploaded)
}

async fn process_pending_pc_inbox_entry(
    client: &LanPhoneClient,
    history: &Arc<SharedClipboardHistory>,
    entry: RemotePcInboxEntry,
) {
    match entry.kind.as_str() {
        "url" => {
            if !entry.text.is_empty() {
                let hist_ref = Arc::clone(history);
                let txt = entry.text.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    apply_remote_clipboard_to_os(&hist_ref, txt);
                })
                .await;
            }
            if let Some(safe_url) = extract_safe_http_url(&entry.url) {
                let url_for_open = safe_url.clone();
                let opened = tokio::task::spawn_blocking(move || {
                    open_url_in_default_browser(&url_for_open).is_ok()
                })
                .await
                .unwrap_or(false);
                history.record_notice(
                    if opened { "opened_url" } else { "copied_url" },
                    safe_url.clone(),
                    Some(safe_url),
                    None,
                );
            }
            let _ = client.pc_inbox_ack(entry.id).await;
        }
        "text" => {
            if !entry.text.is_empty() {
                let hist_ref = Arc::clone(history);
                let txt = entry.text.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    apply_remote_clipboard_to_os(&hist_ref, txt);
                })
                .await;
            }
            let _ = client.pc_inbox_ack(entry.id).await;
        }
        "file" => {
            if entry.byte_size == 0 || entry.byte_size > MAX_TRANSFER_FILE_BYTES {
                let _ = client.pc_inbox_ack(entry.id).await;
                return;
            }
            let Some(downloads_dir) = resolve_downloads_dir() else {
                return;
            };
            let clean_name = sanitize_incoming_filename(&entry.file_name);
            let part_path = downloads_dir.join(format!(".gbridge_transfer_{}.part", entry.id));
            let _ = fs::remove_file(&part_path);

            let mut offset = 0u64;
            let mut failed = false;
            while offset < entry.byte_size {
                let want =
                    u32::try_from((entry.byte_size - offset).min(TRANSFER_CHUNK_BYTES as u64))
                        .unwrap_or(262_144);
                let Ok(chunk) = client.pc_inbox_read_chunk(entry.id, offset, want).await else {
                    failed = true;
                    break;
                };
                if chunk.is_empty() {
                    break;
                }
                let pp = part_path.clone();
                let append = offset > 0;
                let chunk_len = chunk.len() as u64;
                let wrote = tokio::task::spawn_blocking(move || -> bool {
                    let res = fs::OpenOptions::new()
                        .create(true)
                        .write(true)
                        .append(append)
                        .truncate(!append)
                        .open(&pp)
                        .and_then(|mut f| f.write_all(&chunk));
                    res.is_ok()
                })
                .await
                .unwrap_or(false);
                if !wrote {
                    failed = true;
                    break;
                }
                offset += chunk_len;
            }

            if failed || offset == 0 {
                let _ = fs::remove_file(&part_path);
                return;
            }

            let final_path = pick_collision_free_path(&downloads_dir, &clean_name);
            if fs::rename(&part_path, &final_path).is_ok() {
                let final_label = final_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(&clean_name)
                    .to_owned();
                let final_str = final_path.to_string_lossy().into_owned();
                history.record_notice("saved_file", final_label, None, Some(final_str));
                let _ = client.pc_inbox_ack(entry.id).await;
            } else {
                let _ = fs::remove_file(&part_path);
            }
        }
        _ => {
            let _ = client.pc_inbox_ack(entry.id).await;
        }
    }
}

#[must_use]
pub fn is_permanent_auth_rejection(err: &str) -> bool {
    err.contains("AUTH_REVOKED_OR_UNPAIRED") || err.contains("Ed25519 key mismatch")
}

/// Safe (`#![forbid(unsafe_code)]`) check whether the Windows 11 lock screen (`LogonUI.exe`) is
/// currently active (`Win+L` or idle lock).
fn is_workstation_locked() -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW_FLAG: u32 = 0x0800_0000;
        let mut cmd = Command::new("tasklist.exe");
        cmd.args(["/FI", "IMAGENAME eq LogonUI.exe", "/NH"]);
        cmd.creation_flags(CREATE_NO_WINDOW_FLAG);
        if let Ok(out) = cmd.output() {
            let stdout = String::from_utf8_lossy(&out.stdout);
            return stdout.to_ascii_lowercase().contains("logonui.exe");
        }
        false
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Spawn the 24/7 zero-ADB background loop synchronizing:
/// 1. `Windows 11 -> Google Pixel` clipboard
/// 2. `Google Pixel -> Windows 11` clipboard + automatic HTTP(S) URL detection (`Open in Browser`)
/// 3. `"Send to Windows PC"` file downloads (`-> Downloads`) & direct browser URL launches
/// 4. Windows Lock-Screen (`Win+L`) -> immediate phone lock + PC session heartbeat
/// 5. Live Pixel Drive (`P:`) mount and auth-revocation self-heal.
pub fn spawn_background_automation<F, R>(
    rt: &tokio::runtime::Handle,
    daemon: Arc<DaemonState>,
    lan_stream: Arc<LanStreamEngine>,
    history: Arc<SharedClipboardHistory>,
    get_active_client: F,
    on_auth_revoked: R,
) where
    F: Fn() -> Option<(Arc<LanPhoneClient>, String)> + Send + Sync + 'static,
    R: Fn() + Send + Sync + 'static,
{
    let getter = Arc::new(get_active_client);
    let revoker = Arc::new(on_auth_revoked);

    rt.spawn(async move {
        if let Ok(Some(seed_text)) =
            tokio::task::spawn_blocking(|| with_os_clipboard(|cb| cb.get_text().ok())).await
            && !seed_text.is_empty()
            && seed_text.len() <= MAX_SYNC_TEXT_BYTES
        {
            history.commit(&SharedClipboardHistory::sha256_hex(seed_text.as_bytes()));
        }

        let mut tick_count: u64 = 0;
        let mut was_locked = false;
        loop {
            tokio::time::sleep(Duration::from_millis(320)).await;
            tick_count = tick_count.wrapping_add(1);

            let Some((client, model_name)) = getter() else {
                was_locked = false;
                continue;
            };

            // Every ~3.2s, check Windows workstation lock state (`Win+L`) and send PC session heartbeat
            if tick_count.is_multiple_of(10) {
                let locked_now = tokio::task::spawn_blocking(is_workstation_locked)
                    .await
                    .unwrap_or(false);
                if locked_now {
                    if !was_locked {
                        was_locked = true;
                        lan_stream.stop_session_async(false).await;
                        let _ = client.lock_phone().await;
                    }
                    continue;
                }
                was_locked = false;
                let _ = client.session_heartbeat().await;
            }

            let paused = daemon.clipboard_status().paused;

            if !paused {
                let local_text =
                    tokio::task::spawn_blocking(|| with_os_clipboard(|cb| cb.get_text().ok()))
                        .await
                        .ok()
                        .flatten();

                if let Some(text) = local_text
                    && !text.is_empty()
                    && text.len() <= MAX_SYNC_TEXT_BYTES
                {
                    let sha = SharedClipboardHistory::sha256_hex(text.as_bytes());
                    if history.is_new(&sha)
                        && matches!(
                            client
                                .clipboard_set("text", "text/plain;charset=utf-8", text.as_bytes())
                                .await,
                            Ok(true)
                        )
                    {
                        history.commit(&sha);
                    }
                }
            }

            if !paused
                && let Ok(Some(remote)) = client.clipboard_get().await
                && remote.kind == "text"
                && !remote.bytes.is_empty()
                && remote.bytes.len() <= MAX_SYNC_TEXT_BYTES
                && let Ok(text) = String::from_utf8(remote.bytes)
            {
                let sha = SharedClipboardHistory::sha256_hex(text.as_bytes());
                if history.is_new(&sha) {
                    let extracted_url = extract_safe_http_url(&text);
                    let hist_ref = Arc::clone(&history);
                    let applied = tokio::task::spawn_blocking(move || {
                        apply_remote_clipboard_to_os(&hist_ref, text)
                    })
                    .await
                    .unwrap_or(false);
                    if applied && let Some(url) = extracted_url {
                        history.record_notice("copied_url", url.clone(), Some(url), None);
                    }
                }
            }

            if tick_count.is_multiple_of(2)
                && let Ok(inbox_items) = client.pc_inbox_list().await
                && !inbox_items.is_empty()
            {
                for entry in inbox_items {
                    process_pending_pc_inbox_entry(&client, &history, entry).await;
                }
            }

            if tick_count.is_multiple_of(10) {
                match client.get_info().await {
                    Ok(info) => {
                        if !daemon.drive_status().mounted && info.storage_granted {
                            let daemon_for_mount = Arc::clone(&daemon);
                            let label_for_mount = model_name.clone();
                            let _ = tokio::task::spawn_blocking(move || {
                                let _ =
                                    daemon_for_mount.mount_live_phone_drive(None, &label_for_mount);
                            })
                            .await;
                        }
                    }
                    Err(err) if is_permanent_auth_rejection(&err) => {
                        revoker();
                    }
                    Err(_) => {}
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_clean_amazon_http_urls_and_rejects_dangerous_schemes_or_shell_chars() {
        assert_eq!(
            extract_safe_http_url("Look at this on Amazon: https://amzn.eu/d/abc1234!"),
            Some("https://amzn.eu/d/abc1234".to_owned()),
        );
        assert_eq!(
            extract_safe_http_url("https://www.amazon.de/dp/B09V3KXJPB?th=1"),
            Some("https://www.amazon.de/dp/B09V3KXJPB?th=1".to_owned()),
        );
        assert_eq!(extract_safe_http_url("javascript:alert(1)"), None);
        assert_eq!(
            extract_safe_http_url("file:///C:/Windows/System32/calc.exe"),
            None
        );
        assert_eq!(extract_safe_http_url("https://evil.example/a\"|calc"), None);
    }

    #[test]
    fn sanitizes_incoming_filenames_against_traversal_ads_and_reserved_names() {
        assert_eq!(
            sanitize_incoming_filename(r"..\..\Windows\System32\report.pdf"),
            "report.pdf",
        );
        assert_eq!(sanitize_incoming_filename("CON.txt"), "_CON.txt");
        assert_eq!(
            sanitize_incoming_filename("invoice:hidden_stream.pdf"),
            "invoice_hidden_stream.pdf",
        );
    }
}
