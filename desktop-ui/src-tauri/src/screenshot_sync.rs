//! Ultra-low-latency bidirectional Screenshot Synchronization (`Google Pixel <-> Windows 11`, `v5.3.0`):
//!
//! 1. **`Google Pixel -> Windows 11` (`< 150–300 ms` via `push_conn` long-polling):**
//!    - Waits on `LanPhoneClient::screenshot_wait_next` (`0` network packets while idle; `< 1 ms`
//!      wakeup on the Pixel when `FileObserver` / `ContentObserver` / `SystemUI` detects a screenshot).
//!    - Immediately places the decoded RGBA bitmap into the **Windows 11 OS Clipboard** so the user
//!      can press **`Strg+V`** directly inside any AI chat (ChatGPT, Claude, Gemini, Antigravity,
//!      Browser, Slack, Discord) AND writes `Screenshot_Pixel_<name>` into `Pictures\Screenshots`.
//!
//! 2. **`Windows 11 -> Google Pixel` (`< 180–350 ms` via OS Clipboard + `Pictures\Screenshots`):**
//!    - Detects both **`Win+Shift+S` / `PrintScreen` clipboard images** (`arboard::Clipboard::get_image`)
//!      AND new screenshot files saved into Windows `Pictures\Screenshots` (including OneDrive).
//!    - Deduplicates by canonical `(width, height, raw_rgba8)` SHA-256 so `Win+Shift+S` writing to
//!      both Clipboard and `Pictures\Screenshots` transfers **once** on whichever triggers first
//!      and never echoes back!

use std::borrow::Cow;
use std::collections::{HashSet, VecDeque};
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arboard::ImageData;
use gbridge_daemon::{DaemonState, LanPhoneClient, RemoteScreenshotItem, lan_bridge::to_hex};
use image::{
    ColorType, ImageEncoder, ImageReader, Limits, RgbaImage,
    codecs::png::{CompressionType, FilterType, PngEncoder},
};
use ring::digest::{Context as ShaContext, SHA256, digest};

use crate::clipboard_sync::{is_permanent_auth_rejection, with_os_clipboard};

const MIN_SCREENSHOT_BYTES: usize = 256;
const MAX_SCREENSHOT_BYTES: usize = 16 * 1024 * 1024;
const MIN_SCREENSHOT_DIMENSION: usize = 48;
const MAX_SCREENSHOT_DIMENSION: u32 = 8192;
const MAX_DECODED_ALLOC_BYTES: u64 = 128 * 1024 * 1024;
const MAX_HISTORY_ENTRIES: usize = 96;

/// SEC-05: Decode untrusted PNG/JPEG/WEBP bytes strictly within `8192 x 8192` and `128 MB` RAM
/// bounds to defeat crafted PNG/ZIP decompression bombs ("Pixel Flood") before allocating RGBA buffers.
#[must_use]
pub fn decode_screenshot_bounded(bytes: &[u8]) -> Option<RgbaImage> {
    if bytes.len() < 24 || bytes.len() > MAX_SCREENSHOT_BYTES {
        return None;
    }
    let mut reader = ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .ok()?;
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_SCREENSHOT_DIMENSION);
    limits.max_image_height = Some(MAX_SCREENSHOT_DIMENSION);
    limits.max_alloc = Some(MAX_DECODED_ALLOC_BYTES);
    reader.limits(limits);
    reader.decode().ok().map(|img| img.into_rgba8())
}

pub struct ScreenshotHistory {
    hashes: Mutex<VecDeque<String>>,
}

impl Default for ScreenshotHistory {
    fn default() -> Self {
        Self {
            hashes: Mutex::new(VecDeque::with_capacity(MAX_HISTORY_ENTRIES)),
        }
    }
}

impl ScreenshotHistory {
    #[must_use]
    pub fn bytes_sha256_hex(bytes: &[u8]) -> String {
        to_hex(digest(&SHA256, bytes).as_ref())
    }

    #[must_use]
    pub fn rgba_sha256_hex(width: u32, height: u32, rgba: &[u8]) -> String {
        let mut ctx = ShaContext::new(&SHA256);
        ctx.update(&width.to_be_bytes());
        ctx.update(&height.to_be_bytes());
        ctx.update(rgba);
        to_hex(ctx.finish().as_ref())
    }

    #[must_use]
    pub fn is_known(&self, sha_hex: &str) -> bool {
        let clean = sha_hex.trim().to_ascii_lowercase();
        if clean.is_empty() {
            return false;
        }
        self.hashes
            .lock()
            .map(|q| q.iter().any(|h| h == &clean))
            .unwrap_or(false)
    }

    pub fn remember(&self, sha_hex: &str) {
        let clean = sha_hex.trim().to_ascii_lowercase();
        if clean.is_empty() {
            return;
        }
        if let Ok(mut q) = self.hashes.lock() {
            if q.iter().any(|h| h == &clean) {
                return;
            }
            while q.len() >= MAX_HISTORY_ENTRIES {
                q.pop_front();
            }
            q.push_back(clean);
        }
    }
}

#[must_use]
pub fn is_remote_generated_screenshot_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower.starts_with("screenshot_pixel_")
        || lower.starts_with("screenshot_pc_")
        || lower.starts_with('.')
}

#[must_use]
pub fn sanitize_screenshot_filename(raw: &str) -> String {
    let base = raw
        .trim()
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("Screenshot.png");
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ' ') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.trim().is_empty() {
        "Screenshot.png".to_owned()
    } else {
        cleaned
    }
}

#[must_use]
fn is_supported_image_extension(path: &Path) -> Option<&'static str> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    match ext.as_str() {
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "webp" => Some("image/webp"),
        _ => None,
    }
}

fn candidate_windows_screenshot_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    };

    for env_key in ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"] {
        if let Some(od) = std::env::var_os(env_key) {
            let base = PathBuf::from(od);
            let en = base.join("Pictures").join("Screenshots");
            if en.is_dir() {
                push_unique(en);
            }
            let de = base.join("Bilder").join("Screenshots");
            if de.is_dir() {
                push_unique(de);
            }
        }
    }

    if let Some(profile) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
        let base = PathBuf::from(profile);
        push_unique(base.join("Pictures").join("Screenshots"));
        let de = base.join("Bilder").join("Screenshots");
        if de.is_dir() {
            push_unique(de);
        }
    }

    dirs
}

fn resolve_primary_screenshots_output_dir() -> Option<PathBuf> {
    let candidates = candidate_windows_screenshot_dirs();
    if let Some(existing) = candidates.iter().find(|d| d.is_dir()) {
        return Some(existing.clone());
    }
    let first = candidates.into_iter().next()?;
    let _ = fs::create_dir_all(&first);
    Some(first)
}

fn encode_rgba_fast_png(width: u32, height: u32, rgba: &[u8]) -> Option<Vec<u8>> {
    let expected = usize::try_from(width)
        .ok()?
        .checked_mul(usize::try_from(height).ok()?)?
        .checked_mul(4)?;
    if rgba.len() != expected {
        return None;
    }
    let mut out = Vec::with_capacity((expected / 4).clamp(4096, 4 * 1024 * 1024));
    let encoder =
        PngEncoder::new_with_quality(&mut out, CompressionType::Fast, FilterType::Adaptive);
    encoder
        .write_image(rgba, width, height, ColorType::Rgba8.into())
        .ok()?;
    Some(out)
}

fn apply_incoming_pixel_screenshot_blocking(
    history: &ScreenshotHistory,
    item: &RemoteScreenshotItem,
) {
    if item.bytes.len() < MIN_SCREENSHOT_BYTES || item.bytes.len() > MAX_SCREENSHOT_BYTES {
        return;
    }
    let file_sha = ScreenshotHistory::bytes_sha256_hex(&item.bytes);
    history.remember(&file_sha);
    if !item.sha256_hex.is_empty() {
        history.remember(&item.sha256_hex);
    }

    // 1. SEC-05: Decode with strict decompression-bomb limits before touching OS clipboard or disk!
    let Some(rgba) = decode_screenshot_bounded(&item.bytes) else {
        return;
    };
    let (w, h) = rgba.dimensions();
    if w > 0 && h > 0 {
        let rgba_sha = ScreenshotHistory::rgba_sha256_hex(w, h, rgba.as_raw());
        history.remember(&rgba_sha);

        let _ = with_os_clipboard(|cb| {
            let img_data = ImageData {
                width: w as usize,
                height: h as usize,
                bytes: Cow::Borrowed(rgba.as_raw()),
            };
            #[cfg(windows)]
            {
                use arboard::SetExtWindows as _;
                let _ = cb.set().exclude_from_monitoring().image(img_data);
            }
            #[cfg(not(windows))]
            {
                let _ = cb.set_image(img_data);
            }
            Some(())
        });
    }

    // 2. Save original file into Windows `Pictures\Screenshots\Screenshot_Pixel_<name>`
    if let Some(dir) = resolve_primary_screenshots_output_dir() {
        let clean = sanitize_screenshot_filename(&item.file_name);
        let stripped = clean
            .trim_start_matches("Screenshot_Pixel_")
            .trim_start_matches("Screenshot_PC_");
        let has_ext = Path::new(stripped)
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| {
                matches!(
                    e.to_ascii_lowercase().as_str(),
                    "png" | "jpg" | "jpeg" | "webp"
                )
            });
        let final_name = if has_ext {
            format!("Screenshot_Pixel_{stripped}")
        } else if item.mime_type.contains("jpeg") || item.mime_type.contains("jpg") {
            format!("Screenshot_Pixel_{stripped}.jpg")
        } else {
            format!("Screenshot_Pixel_{stripped}.png")
        };
        let dst = dir.join(final_name);
        let _ = fs::write(dst, &item.bytes);
    }
}

struct OutgoingScreenshotCandidate {
    file_name: String,
    mime_type: String,
    rgba_sha: Option<String>,
    file_sha: String,
    bytes: Vec<u8>,
}

fn probe_windows_clipboard_image(
    history: &ScreenshotHistory,
) -> Option<OutgoingScreenshotCandidate> {
    let img = with_os_clipboard(|cb| cb.get_image().ok())?;
    if img.width < MIN_SCREENSHOT_DIMENSION
        || img.height < MIN_SCREENSHOT_DIMENSION
        || img.width > MAX_SCREENSHOT_DIMENSION as usize
        || img.height > MAX_SCREENSHOT_DIMENSION as usize
        || img.bytes.len() > MAX_DECODED_ALLOC_BYTES as usize
    {
        return None;
    }
    let w = u32::try_from(img.width).ok()?;
    let h = u32::try_from(img.height).ok()?;
    let rgba_sha = ScreenshotHistory::rgba_sha256_hex(w, h, &img.bytes);
    if history.is_known(&rgba_sha) {
        return None;
    }
    let png_bytes = encode_rgba_fast_png(w, h, &img.bytes)?;
    if png_bytes.len() < MIN_SCREENSHOT_BYTES || png_bytes.len() > MAX_SCREENSHOT_BYTES {
        return None;
    }
    let file_sha = ScreenshotHistory::bytes_sha256_hex(&png_bytes);
    if history.is_known(&file_sha) {
        history.remember(&rgba_sha);
        return None;
    }
    let unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    Some(OutgoingScreenshotCandidate {
        file_name: format!("Screenshot_PC_{unix_ms}.png"),
        mime_type: "image/png".to_owned(),
        rgba_sha: Some(rgba_sha),
        file_sha,
        bytes: png_bytes,
    })
}

fn scan_windows_screenshot_folders(
    history: &ScreenshotHistory,
    seen_files: &mut HashSet<String>,
    startup_cutoff: SystemTime,
) -> Vec<OutgoingScreenshotCandidate> {
    let mut found = Vec::new();
    for dir in candidate_windows_screenshot_dirs() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(mime) = is_supported_image_extension(&path) else {
                continue;
            };
            let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if is_remote_generated_screenshot_name(file_name) {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let len = meta.len();
            if len < MIN_SCREENSHOT_BYTES as u64 || len > MAX_SCREENSHOT_BYTES as u64 {
                continue;
            }
            let Ok(modified) = meta.modified() else {
                continue;
            };
            if modified < startup_cutoff {
                continue;
            }
            let mod_ns = modified
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let file_key = format!("{}:{len}:{mod_ns}", path.display());
            if seen_files.contains(&file_key) {
                continue;
            }
            let Ok(bytes) = fs::read(&path) else {
                continue;
            };
            if bytes.len() < MIN_SCREENSHOT_BYTES || bytes.len() > MAX_SCREENSHOT_BYTES {
                continue;
            }
            seen_files.insert(file_key);

            let file_sha = ScreenshotHistory::bytes_sha256_hex(&bytes);
            if history.is_known(&file_sha) {
                continue;
            }
            let Some(rgba) = decode_screenshot_bounded(&bytes) else {
                continue;
            };
            let (w, h) = rgba.dimensions();
            let r_sha = ScreenshotHistory::rgba_sha256_hex(w, h, rgba.as_raw());
            if history.is_known(&r_sha) {
                history.remember(&file_sha);
                continue;
            }
            let rgba_sha = Some(r_sha);
            found.push(OutgoingScreenshotCandidate {
                file_name: sanitize_screenshot_filename(file_name),
                mime_type: mime.to_owned(),
                rgba_sha,
                file_sha,
                bytes,
            });
        }
    }
    found
}

/// Spawns both low-latency bidirectional screenshot sync workers (`Pixel -> Windows` long-poll
/// receiver and `Windows -> Pixel` 180ms clipboard + `Pictures\Screenshots` watcher).
pub fn spawn_screenshot_sync_loops<F, R>(
    rt: &tokio::runtime::Handle,
    daemon: Arc<DaemonState>,
    get_active_client: F,
    on_auth_revoked: R,
) where
    F: Fn() -> Option<(Arc<LanPhoneClient>, String)> + Send + Sync + 'static,
    R: Fn() + Send + Sync + 'static,
{
    let history = Arc::new(ScreenshotHistory::default());
    let getter_rx = Arc::new(get_active_client);
    let getter_tx = Arc::clone(&getter_rx);
    let revoker_rx = Arc::new(on_auth_revoked);
    let daemon_rx = Arc::clone(&daemon);
    let history_rx = Arc::clone(&history);

    // Worker 1: Zero-idle-traffic long-poll receiver (`Google Pixel -> Windows 11`)
    rt.spawn(async move {
        let mut active_phone_id = String::new();
        let mut after_seq: u64 = 0;

        loop {
            let Some((client, _)) = getter_rx() else {
                active_phone_id.clear();
                after_seq = 0;
                tokio::time::sleep(Duration::from_millis(500)).await;
                continue;
            };

            if active_phone_id != client.phone_id() {
                active_phone_id.clear();
                active_phone_id.push_str(client.phone_id());
                after_seq = 0;
            }

            match client.screenshot_wait_next(after_seq, 8_000).await {
                Ok(res) => {
                    if res.latest_seq > after_seq {
                        after_seq = res.latest_seq;
                    }
                    if let Some(item) = res.item {
                        if item.seq > after_seq {
                            after_seq = item.seq;
                        }
                        if !daemon_rx.clipboard_status().paused {
                            let file_sha = ScreenshotHistory::bytes_sha256_hex(&item.bytes);
                            if !history_rx.is_known(&file_sha) {
                                let hist_clone = Arc::clone(&history_rx);
                                let _ = tokio::task::spawn_blocking(move || {
                                    apply_incoming_pixel_screenshot_blocking(&hist_clone, &item);
                                })
                                .await;
                            }
                        }
                    }
                }
                Err(err) if is_permanent_auth_rejection(&err) => {
                    revoker_rx();
                    tokio::time::sleep(Duration::from_millis(800)).await;
                }
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(650)).await;
                }
            }
        }
    });

    // Worker 2: Fast 180ms local Windows screenshot watcher (`Windows 11 -> Google Pixel`)
    rt.spawn(async move {
        let startup_cutoff = SystemTime::now();
        let seed_hist = Arc::clone(&history);
        let _ = tokio::task::spawn_blocking(move || {
            if let Some(img) = with_os_clipboard(|cb| cb.get_image().ok())
                && let (Ok(w), Ok(h)) = (u32::try_from(img.width), u32::try_from(img.height))
            {
                let sha = ScreenshotHistory::rgba_sha256_hex(w, h, &img.bytes);
                seed_hist.remember(&sha);
            }
        })
        .await;

        let seen_files = Arc::new(Mutex::new(HashSet::<String>::new()));
        let mut tick: u64 = 0;

        loop {
            tokio::time::sleep(Duration::from_millis(180)).await;
            tick = tick.wrapping_add(1);

            if daemon.clipboard_status().paused {
                continue;
            }
            let Some((client, _)) = getter_tx() else {
                continue;
            };

            let hist_for_probe = Arc::clone(&history);
            let seen_for_probe = Arc::clone(&seen_files);
            let scan_dirs_now = tick.is_multiple_of(2);

            let candidates = tokio::task::spawn_blocking(move || {
                let mut batch = Vec::new();
                if let Some(clip_cand) = probe_windows_clipboard_image(&hist_for_probe) {
                    batch.push(clip_cand);
                }
                if scan_dirs_now && let Ok(mut guard) = seen_for_probe.lock() {
                    let mut dir_cands = scan_windows_screenshot_folders(
                        &hist_for_probe,
                        &mut guard,
                        startup_cutoff,
                    );
                    batch.append(&mut dir_cands);
                }
                batch
            })
            .await
            .unwrap_or_default();

            for cand in candidates {
                if history.is_known(&cand.file_sha) {
                    continue;
                }
                if let Some(ref r_sha) = cand.rgba_sha
                    && history.is_known(r_sha)
                {
                    history.remember(&cand.file_sha);
                    continue;
                }
                if matches!(
                    client
                        .screenshot_push(&cand.file_name, &cand.mime_type, &cand.bytes)
                        .await,
                    Ok(true)
                ) {
                    history.remember(&cand.file_sha);
                    if let Some(ref r_sha) = cand.rgba_sha {
                        history.remember(r_sha);
                    }
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_rgba_hash_deduplicates_clipboard_and_saved_png_without_echo() {
        let hist = ScreenshotHistory::default();
        let w = 64u32;
        let h = 64u32;
        let mut rgba = vec![0u8; (w * h * 4) as usize];
        for (idx, b) in rgba.iter_mut().enumerate() {
            *b = u8::try_from((idx * 7 + 13) % 251).unwrap_or(0);
        }

        let rgba_sha = ScreenshotHistory::rgba_sha256_hex(w, h, &rgba);
        let png = encode_rgba_fast_png(w, h, &rgba).expect("encode fast png");
        let decoded = image::load_from_memory(&png)
            .expect("decode png")
            .into_rgba8();
        let decoded_sha =
            ScreenshotHistory::rgba_sha256_hex(decoded.width(), decoded.height(), decoded.as_raw());
        assert_eq!(rgba_sha, decoded_sha);

        assert!(!hist.is_known(&rgba_sha));
        hist.remember(&rgba_sha);
        assert!(hist.is_known(&decoded_sha));
        assert!(is_remote_generated_screenshot_name(
            "Screenshot_Pixel_20261209.png"
        ));
        assert!(is_remote_generated_screenshot_name(
            "Screenshot_PC_173374.png"
        ));
        assert!(!is_remote_generated_screenshot_name(
            "Screenshot 2026-12-09 110500.png"
        ));
    }
}
