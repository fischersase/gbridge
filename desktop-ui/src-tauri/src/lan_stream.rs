//! Lightweight Zero-Click Single-Window `LanBridgeV2` App Stream Engine (`gbridge v5.0.0`).
//!
//! Apps run directly on the user's paired Google Pixel (already installed and logged in, `< 50 MB`
//! RAM & `< 2%` CPU on Windows 11, zero local Android VM, zero `MediaProjection` prompts on the
//! phone, zero Wireless/USB Debugging).
//!
//! When the user closes an app (`← Apps`), minimizes (`—`), or closes (`×`) the `gbridge` window,
//! [`LanStreamEngine::stop_session`] immediately sends `stream_stop` over `LanBridgeV2` so all
//! window capture stops (`0.0 Hz`) and the Pixel's `#000000` OLED privacy curtain is removed.

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};
use std::time::Instant;

use gbridge_daemon::{
    LanPhoneClient,
    lan_bridge::{LanRemoteStreamPoll, LanStreamInputAck},
};
use serde::Serialize;
use serde_json::json;

const DEFAULT_STREAM_MAX_SIZE: u32 = 1280;
const DEFAULT_STREAM_BITRATE: u32 = 4_000_000;
const DRAG_DISTANCE_THRESHOLD: f64 = 0.042;
const MIN_SAFE_SCROLL_SPAN: f64 = 0.16;
const MAX_SAFE_SCROLL_SPAN: f64 = 0.46;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InlineDisplayMode {
    VirtualApp,
}

#[derive(Debug, Clone, Serialize)]
pub struct InlineStreamInfo {
    pub session_id: String,
    pub package_name: String,
    pub app_label: String,
    pub display_mode: InlineDisplayMode,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct LanStreamRuntimeHint {
    pub state: String,
    pub target_package: String,
    pub input_ready: bool,
}

impl Default for LanStreamRuntimeHint {
    fn default() -> Self {
        Self {
            state: "idle".to_owned(),
            target_package: String::new(),
            input_ready: false,
        }
    }
}

struct ActiveLanStreamSession {
    session_id: String,
    package_name: String,
    app_label: String,
    client: Arc<LanPhoneClient>,
    last_state: String,
    input_ready: bool,
    initial_batch: Option<Vec<u8>>,
    pointer_down: Option<(f64, f64, Instant)>,
}

pub struct LanStreamEngine {
    seq_counter: AtomicU64,
    active: Mutex<Option<ActiveLanStreamSession>>,
}

impl LanStreamEngine {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            seq_counter: AtomicU64::new(1),
            active: Mutex::new(None),
        })
    }

    pub async fn start_app_session(
        &self,
        client: Arc<LanPhoneClient>,
        package_name: &str,
        app_label: &str,
    ) -> Result<InlineStreamInfo, String> {
        let pkg = package_name.trim();
        if pkg.is_empty() {
            return Err("Ungültiger App-Paketname.".to_owned());
        }

        let prev_client = self
            .active
            .lock()
            .ok()
            .and_then(|mut guard| guard.take().map(|s| s.client));
        if let Some(old) = prev_client
            && !Arc::ptr_eq(&old, &client)
        {
            let _ = old.stream_stop().await;
        }

        let poll: LanRemoteStreamPoll = client
            .stream_start(pkg, DEFAULT_STREAM_MAX_SIZE, DEFAULT_STREAM_BITRATE)
            .await?;

        let n = self.seq_counter.fetch_add(1, Ordering::Relaxed);
        let session_id = format!("lan-stream-{n}");
        let label = if app_label.trim().is_empty() {
            pkg.to_owned()
        } else {
            app_label.trim().to_owned()
        };

        let initial_batch = if poll.batch_bytes.len() >= 19 {
            Some(poll.batch_bytes)
        } else {
            None
        };

        if let Ok(mut guard) = self.active.lock() {
            *guard = Some(ActiveLanStreamSession {
                session_id: session_id.clone(),
                package_name: pkg.to_owned(),
                app_label: label.clone(),
                client,
                last_state: poll.state,
                input_ready: poll.input_ready,
                initial_batch,
                pointer_down: None,
            });
        }

        let stream_w = if poll.width > 0 { poll.width } else { 1080 };
        let stream_h = if poll.height > 0 { poll.height } else { 2400 };

        Ok(InlineStreamInfo {
            session_id,
            package_name: pkg.to_owned(),
            app_label: label,
            display_mode: InlineDisplayMode::VirtualApp,
            width: stream_w,
            height: stream_h,
        })
    }

    /// Immediately terminate active single-window capture on the paired Pixel (`0.0 Hz` idle).
    /// When `keep_unlocked` is true, the Pixel keeps its dark `#000000` OLED standby curtain
    /// (guarded by the 15-min inactivity + Windows-lock/heartbeat auto-lock watchdog).
    pub async fn stop_session_async(&self, keep_unlocked: bool) {
        let client_opt = self
            .active
            .lock()
            .ok()
            .and_then(|mut guard| guard.take().map(|s| s.client));
        if let Some(client) = client_opt {
            let _ = client.stream_stop_with_mode(keep_unlocked).await;
        }
    }

    /// Non-blocking fire-and-forget stop from synchronous window/tray event callbacks.
    pub fn stop_session_on(&self, rt: &tokio::runtime::Handle, keep_unlocked: bool) {
        let client_opt = self
            .active
            .lock()
            .ok()
            .and_then(|mut guard| guard.take().map(|s| s.client));
        if let Some(client) = client_opt {
            rt.spawn(async move {
                let _ = client.stream_stop_with_mode(keep_unlocked).await;
            });
        }
    }

    #[must_use]
    pub fn runtime_hint(&self) -> LanStreamRuntimeHint {
        self.active
            .lock()
            .ok()
            .and_then(|guard| {
                guard.as_ref().map(|s| LanStreamRuntimeHint {
                    state: s.last_state.clone(),
                    target_package: s.package_name.clone(),
                    input_ready: s.input_ready,
                })
            })
            .unwrap_or_default()
    }

    #[must_use]
    pub fn active_session_summary(&self) -> Option<(String, String)> {
        self.active.lock().ok().and_then(|g| {
            g.as_ref()
                .map(|s| (s.package_name.clone(), s.app_label.clone()))
        })
    }

    pub async fn pull_video_batch(
        &self,
        session_id: &str,
        after_seq: u64,
    ) -> Result<Vec<u8>, String> {
        let (client, cached_initial) = {
            let Ok(mut guard) = self.active.lock() else {
                return Err("STREAM_ENDED".to_owned());
            };
            let Some(sess) = guard.as_mut() else {
                return Err("STREAM_ENDED".to_owned());
            };
            if sess.session_id != session_id {
                return Err("STREAM_ENDED".to_owned());
            }
            let init = if after_seq == 0 {
                sess.initial_batch.take()
            } else {
                sess.initial_batch = None;
                None
            };
            (Arc::clone(&sess.client), init)
        };

        if let Some(bytes) = cached_initial
            && bytes.len() > 19
        {
            return Ok(bytes);
        }

        let poll = client.stream_poll(after_seq, 22).await?;
        if poll.state == "phone_takeover" {
            if let Ok(mut guard) = self.active.lock()
                && guard
                    .as_ref()
                    .is_some_and(|sess| sess.session_id == session_id)
            {
                *guard = None;
            }
            return Err("PHONE_TAKEOVER".to_owned());
        }
        if let Ok(mut guard) = self.active.lock()
            && let Some(sess) = guard.as_mut()
            && sess.session_id == session_id
        {
            sess.last_state.clone_from(&poll.state);
            sess.input_ready = poll.input_ready;
        }
        Ok(poll.batch_bytes)
    }

    pub async fn send_touch(
        &self,
        action: u8,
        x: i32,
        y: i32,
        width: u16,
        height: u16,
    ) -> Result<(), String> {
        let (nx, ny) = normalize_coords(x, y, width, height);
        match action {
            0 => {
                if let Ok(mut guard) = self.active.lock()
                    && let Some(sess) = guard.as_mut()
                {
                    sess.pointer_down = Some((nx, ny, Instant::now()));
                }
                Ok(())
            }
            2 => Ok(()),
            // Live 520ms mouse hold -> trigger Android long-press immediately while button is still held!
            3 => {
                let client = {
                    let Ok(mut guard) = self.active.lock() else {
                        return Ok(());
                    };
                    let Some(sess) = guard.as_mut() else {
                        return Ok(());
                    };
                    sess.pointer_down = None;
                    Arc::clone(&sess.client)
                };
                let ack = client
                    .stream_input_ack(
                        json!({
                            "kind": "tap",
                            "nx": nx,
                            "ny": ny,
                            "duration_ms": 620,
                        }),
                        &[],
                    )
                    .await?;
                self.apply_input_ack(ack)
            }
            1 => {
                let (client, down_opt) = {
                    let Ok(mut guard) = self.active.lock() else {
                        return Ok(());
                    };
                    let Some(sess) = guard.as_mut() else {
                        return Ok(());
                    };
                    (Arc::clone(&sess.client), sess.pointer_down.take())
                };

                // Atomic single-IPC tap support: even when `pointer_down` is `None` (the default for
                // atomic pointerUp clicks and 0ms Windows 11 Precision Touchpad tap-to-clicks!),
                // ALWAYS dispatch a crisp 65ms tap at `(nx, ny)` and NEVER drop the click!
                let payload = if let Some((sx, sy, started)) = down_opt {
                    let held_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(65);
                    let dist = (nx - sx).hypot(ny - sy);
                    if dist >= DRAG_DISTANCE_THRESHOLD {
                        json!({
                            "kind": "swipe",
                            "sx": sx,
                            "sy": sy,
                            "ex": nx,
                            "ey": ny,
                            "duration_ms": held_ms.clamp(130, 420),
                        })
                    } else {
                        let tap_ms = if held_ms >= 450 {
                            held_ms.clamp(450, 900)
                        } else {
                            65
                        };
                        json!({
                            "kind": "tap",
                            "nx": nx,
                            "ny": ny,
                            "duration_ms": tap_ms,
                        })
                    }
                } else {
                    json!({
                        "kind": "tap",
                        "nx": nx,
                        "ny": ny,
                        "duration_ms": 65,
                    })
                };
                let ack = client.stream_input_ack(payload, &[]).await?;
                self.apply_input_ack(ack)
            }
            _ => Ok(()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn send_drag(
        &self,
        start_x: i32,
        start_y: i32,
        end_x: i32,
        end_y: i32,
        width: u16,
        height: u16,
        duration_ms: u64,
    ) -> Result<(), String> {
        let client = {
            let Ok(mut guard) = self.active.lock() else {
                return Ok(());
            };
            let Some(sess) = guard.as_mut() else {
                return Ok(());
            };
            sess.pointer_down = None;
            Arc::clone(&sess.client)
        };
        let (sx, sy) = normalize_coords(start_x, start_y, width, height);
        let (ex, ey) = normalize_coords(end_x, end_y, width, height);
        let ack = client
            .stream_input_ack(
                json!({
                    "kind": "swipe",
                    "sx": sx,
                    "sy": sy,
                    "ex": ex,
                    "ey": ey,
                    "duration_ms": duration_ms.clamp(115, 460),
                }),
                &[],
            )
            .await?;
        self.apply_input_ack(ack)
    }

    pub async fn send_scroll(
        &self,
        x: i32,
        y: i32,
        width: u16,
        height: u16,
        hscroll: f32,
        vscroll: f32,
    ) -> Result<(), String> {
        let Some(client) = self.active_client() else {
            return Ok(());
        };
        let (nx, ny) = normalize_coords(x, y, width, height);
        let Some((sx, sy, ex, ey)) = compute_safe_scroll_swipe(nx, ny, hscroll, vscroll) else {
            return Ok(());
        };
        // Cancel any stray trackpad pointer_down so two-finger scrolling can never fire a tap!
        if let Ok(mut guard) = self.active.lock()
            && let Some(sess) = guard.as_mut()
        {
            sess.pointer_down = None;
        }
        let ack = client
            .stream_input_ack(
                json!({
                    "kind": "swipe",
                    "sx": sx,
                    "sy": sy,
                    "ex": ex,
                    "ey": ey,
                    "duration_ms": 95,
                }),
                &[],
            )
            .await?;
        self.apply_input_ack(ack)
    }

    pub async fn send_key(&self, action: u8, keycode: i32) -> Result<(), String> {
        if action != 0 {
            return Ok(());
        }
        let Some(client) = self.active_client() else {
            return Ok(());
        };
        let payload = match keycode {
            66 => json!({ "kind": "enter" }),
            67 | 112 => json!({ "kind": "backspace" }),
            4 => json!({ "kind": "nav", "action": "back" }),
            3 => json!({ "kind": "nav", "action": "home" }),
            187 => json!({ "kind": "nav", "action": "recents" }),
            19 => {
                json!({ "kind": "swipe", "sx": 0.5, "sy": 0.62, "ex": 0.5, "ey": 0.38, "duration_ms": 140 })
            }
            20 => {
                json!({ "kind": "swipe", "sx": 0.5, "sy": 0.38, "ex": 0.5, "ey": 0.62, "duration_ms": 140 })
            }
            21 => {
                json!({ "kind": "swipe", "sx": 0.35, "sy": 0.5, "ex": 0.65, "ey": 0.5, "duration_ms": 140 })
            }
            22 => {
                json!({ "kind": "swipe", "sx": 0.65, "sy": 0.5, "ex": 0.35, "ey": 0.5, "duration_ms": 140 })
            }
            _ => return Ok(()),
        };
        let _ = client.stream_input(payload, &[]).await?;
        Ok(())
    }

    pub async fn send_text(&self, text: &str) -> Result<(), String> {
        if text.is_empty() {
            return Ok(());
        }
        let Some(client) = self.active_client() else {
            return Ok(());
        };
        let _ = client
            .stream_input(json!({ "kind": "text", "append": true }), text.as_bytes())
            .await?;
        Ok(())
    }

    pub async fn paste_text(&self, text: &str) -> Result<bool, String> {
        if text.is_empty() {
            return Ok(false);
        }
        let Some(client) = self.active_client() else {
            return Ok(false);
        };
        client
            .stream_input(json!({ "kind": "paste" }), text.as_bytes())
            .await
    }

    pub async fn send_nav(&self, nav_action: &str) -> Result<(), String> {
        let Some(client) = self.active_client() else {
            return Ok(());
        };
        match nav_action {
            "back" | "home" | "recents" | "copy" | "cut" => {
                let ack = client
                    .stream_input_ack(json!({ "kind": "nav", "action": nav_action }), &[])
                    .await?;
                self.apply_input_ack(ack)
            }
            _ => Err("Unknown navigation action".to_owned()),
        }
    }

    fn apply_input_ack(&self, ack: LanStreamInputAck) -> Result<(), String> {
        if let Ok(mut guard) = self.active.lock()
            && let Some(sess) = guard.as_mut()
        {
            sess.input_ready = ack.input_ready;
        }
        if !ack.input_ready {
            return Err("INPUT_ACCESSIBILITY_NOT_READY".to_owned());
        }
        Ok(())
    }

    pub async fn copy_text_at(
        &self,
        x: i32,
        y: i32,
        width: u16,
        height: u16,
        cut: bool,
    ) -> Result<Option<String>, String> {
        let Some(client) = self.active_client() else {
            return Ok(None);
        };
        let (nx, ny) = if x < 0 || y < 0 {
            (-1.0, -1.0)
        } else {
            normalize_coords(x, y, width, height)
        };
        client.stream_copy_at(nx, ny, cut).await
    }

    pub async fn fetch_text_map(&self) -> Result<serde_json::Value, String> {
        let Some(client) = self.active_client() else {
            return Ok(json!({ "blocks": [] }));
        };
        client.stream_text_map().await
    }

    /// Pulls a binary 16-bit LE stereo PCM audio batch framed with a 15-byte header:
    /// `[latest_seq: u64 BE][sample_rate: u32 BE][channels: u8][state_code: u8][0u8] + pcm_bytes`.
    pub async fn pull_audio_batch(
        &self,
        session_id: &str,
        after_seq: u64,
    ) -> Result<Vec<u8>, String> {
        let client = {
            let Ok(guard) = self.active.lock() else {
                return Err("STREAM_ENDED".to_owned());
            };
            let Some(sess) = guard.as_ref() else {
                return Err("STREAM_ENDED".to_owned());
            };
            if sess.session_id != session_id {
                return Err("STREAM_ENDED".to_owned());
            }
            Arc::clone(&sess.client)
        };
        let poll = client.audio_poll(after_seq, 22).await?;
        let state_code: u8 = match poll.state.as_str() {
            "capturing" => 1,
            "muted_on_pc" => 2,
            "needs_turbo" => 3,
            "needs_audio_permission" => 4,
            _ => 0,
        };
        let mut out = Vec::with_capacity(15 + poll.pcm_bytes.len());
        out.extend_from_slice(&poll.latest_seq.to_be_bytes());
        out.extend_from_slice(&poll.sample_rate.to_be_bytes());
        out.push(poll.channels.max(1));
        out.push(state_code);
        out.push(0);
        out.extend_from_slice(&poll.pcm_bytes);
        Ok(out)
    }

    pub async fn set_pc_audio_enabled(&self, enabled: bool) -> Result<String, String> {
        let Some(client) = self.active_client() else {
            return Ok("idle".to_owned());
        };
        client.audio_set_enabled(enabled).await
    }

    pub async fn send_media_control(&self, action: &str) -> Result<bool, String> {
        let Some(client) = self.active_client() else {
            return Ok(false);
        };
        client.media_control(action).await
    }

    fn active_client(&self) -> Option<Arc<LanPhoneClient>> {
        self.active
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|s| Arc::clone(&s.client)))
    }
}

#[must_use]
pub fn normalize_coords(x: i32, y: i32, width: u16, height: u16) -> (f64, f64) {
    let denom_w = f64::from(width.max(2) - 1);
    let denom_h = f64::from(height.max(2) - 1);
    let nx = (f64::from(x) / denom_w).clamp(0.0, 1.0);
    let ny = (f64::from(y) / denom_h).clamp(0.0, 1.0);
    (nx, ny)
}

/// Computes an axis-locked, edge-safe scroll swipe `(sx, sy, ex, ey)` guaranteed to span at least
/// [`MIN_SAFE_SCROLL_SPAN`] (`>= 16%` of screen height/width, ~12x Android `touchSlop`) even when
/// the cursor rests near the extreme top, bottom, left, or right edge of the window, so touchpad
/// scrolling can **never** collapse into a short tap/click.
#[must_use]
pub fn compute_safe_scroll_swipe(
    nx: f64,
    ny: f64,
    hscroll: f32,
    vscroll: f32,
) -> Option<(f64, f64, f64, f64)> {
    let hs = f64::from(hscroll);
    let vs = f64::from(vscroll);
    if hs.abs() < 0.01 && vs.abs() < 0.01 {
        return None;
    }

    if vs.abs() >= hs.abs() {
        let span = (vs.abs() * 0.18).clamp(MIN_SAFE_SCROLL_SPAN, MAX_SAFE_SCROLL_SPAN);
        let dy = vs.signum() * span;
        let sx = nx.clamp(0.14, 0.86);
        let min_sy = (0.08 - dy).max(0.08);
        let max_sy = (0.92 - dy).min(0.92);
        let sy = if min_sy <= max_sy {
            ny.clamp(min_sy, max_sy)
        } else {
            (0.5 - dy * 0.5).clamp(0.08, 0.92)
        };
        let ey = (sy + dy).clamp(0.06, 0.94);
        Some((sx, sy, sx, ey))
    } else {
        let span = (hs.abs() * 0.22).clamp(MIN_SAFE_SCROLL_SPAN, MAX_SAFE_SCROLL_SPAN);
        let dx = hs.signum() * span;
        let sy = ny.clamp(0.16, 0.84);
        let min_sx = (0.08 - dx).max(0.08);
        let max_sx = (0.92 - dx).min(0.92);
        let sx = if min_sx <= max_sx {
            nx.clamp(min_sx, max_sx)
        } else {
            (0.5 - dx * 0.5).clamp(0.08, 0.92)
        };
        let ex = (sx + dx).clamp(0.06, 0.94);
        Some((sx, sy, ex, sy))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_coords_clamps_and_maps_corners_accurately() {
        let (x0, y0) = normalize_coords(0, 0, 1080, 2400);
        assert!(x0.abs() < 1e-9);
        assert!(y0.abs() < 1e-9);

        let (x1, y1) = normalize_coords(1079, 2399, 1080, 2400);
        assert!((x1 - 1.0).abs() < 1e-9);
        assert!((y1 - 1.0).abs() < 1e-9);

        let (xc, yc) = normalize_coords(-50, 9999, 1080, 2400);
        assert!(xc.abs() < 1e-9);
        assert!((yc - 1.0).abs() < 1e-9);
    }

    #[test]
    fn compute_safe_scroll_swipe_never_collapses_into_click_even_at_screen_edges() {
        // Tiny touchpad tick near top edge (ny = 0.01) scrolling up (vscroll = -0.03):
        let (sx, sy, ex, ey) =
            compute_safe_scroll_swipe(0.5, 0.01, 0.0, -0.03).expect("valid vertical swipe");
        assert!(
            (ex - sx).abs() < 1e-9,
            "must be strictly axis-locked vertically"
        );
        assert!(
            (ey - sy).abs() >= MIN_SAFE_SCROLL_SPAN - 1e-6,
            "swipe distance must always exceed Android touchSlop by >10x, got {}",
            (ey - sy).abs()
        );

        // Cursor parked at bottom edge (ny = 0.99) scrolling down (vscroll = +0.04):
        let (_, sy2, _, ey2) =
            compute_safe_scroll_swipe(0.5, 0.99, 0.0, 0.04).expect("valid bottom swipe");
        assert!((ey2 - sy2).abs() >= MIN_SAFE_SCROLL_SPAN - 1e-6);
    }
}
