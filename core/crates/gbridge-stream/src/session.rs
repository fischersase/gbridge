//! Multi-window Virtual Display session manager (`FR-STREAM-002`..`008`, `FR-NOTIF-003`).

use std::collections::HashMap;
use std::sync::Mutex;

use gbridge_proto::v1;
use serde::{Deserialize, Serialize};

use crate::catalog::validate_package_name;
use crate::error::StreamError;

/// Maximum concurrent streamed app windows (exceeds the `>= 3` requirement in `FR-STREAM-003`).
pub const MAX_CONCURRENT_STREAMS: usize = 6;

/// Default portrait virtual display width in pixels.
pub const DEFAULT_WIDTH_PX: u32 = 540;
/// Default portrait virtual display height in pixels.
pub const DEFAULT_HEIGHT_PX: u32 = 1080;
/// Default virtual display DPI.
pub const DEFAULT_DPI: u32 = 320;
/// Minimum allowed display dimension in pixels.
pub const MIN_DIM_PX: u32 = 320;
/// Maximum allowed display dimension in pixels (4K).
pub const MAX_DIM_PX: u32 = 3840;
/// Minimum allowed DPI.
pub const MIN_DPI: u32 = 120;
/// Maximum allowed DPI.
pub const MAX_DPI: u32 = 640;
/// Default max frame rate (`FR-STREAM-006`).
pub const DEFAULT_MAX_FPS: u32 = 60;
/// Default adaptive video bitrate in kbps (`FR-STREAM-006`: 2–24 Mbps).
pub const DEFAULT_BITRATE_KBPS: u32 = 8_000;
/// Minimum adaptive bitrate in kbps (2 Mbps).
pub const MIN_BITRATE_KBPS: u32 = 2_000;
/// Maximum adaptive bitrate in kbps (24 Mbps).
pub const MAX_BITRATE_KBPS: u32 = 24_000;

/// Supported hardware video codecs (`FR-STREAM-006`: H.265 preferred, H.264/AV1 fallback).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VideoCodecDto {
    #[default]
    H265,
    H264,
    Av1,
}

impl VideoCodecDto {
    /// Wire name expected by `scrcpy-server`.
    #[must_use]
    pub const fn as_scrcpy_name(self) -> &'static str {
        match self {
            Self::H265 => "h265",
            Self::H264 => "h264",
            Self::Av1 => "av1",
        }
    }
}

impl From<VideoCodecDto> for v1::VideoCodec {
    fn from(value: VideoCodecDto) -> Self {
        match value {
            VideoCodecDto::H265 => Self::H265,
            VideoCodecDto::H264 => Self::H264,
            VideoCodecDto::Av1 => Self::Av1,
        }
    }
}

impl From<v1::VideoCodec> for VideoCodecDto {
    fn from(value: v1::VideoCodec) -> Self {
        match value {
            v1::VideoCodec::Unspecified | v1::VideoCodec::H265 => Self::H265,
            v1::VideoCodec::H264 => Self::H264,
            v1::VideoCodec::Av1 => Self::Av1,
        }
    }
}

/// Lifecycle state of an active streamed window (`FR-STREAM-006`, `FR-STREAM-007`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamStateDto {
    Starting,
    Running,
    PausedMinimized,
    FlagSecureProtected,
    HandedOffToPhone,
    Closed,
}

impl From<v1::StreamSessionState> for StreamStateDto {
    fn from(value: v1::StreamSessionState) -> Self {
        match value {
            v1::StreamSessionState::Unspecified | v1::StreamSessionState::Starting => {
                Self::Starting
            }
            v1::StreamSessionState::Running => Self::Running,
            v1::StreamSessionState::PausedMinimized => Self::PausedMinimized,
            v1::StreamSessionState::FlagSecureProtected => Self::FlagSecureProtected,
            v1::StreamSessionState::HandedOffToPhone => Self::HandedOffToPhone,
            v1::StreamSessionState::Closed => Self::Closed,
        }
    }
}

/// Whether a stream session is an isolated per-app virtual display or full-phone mirror.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamMode {
    AppWindow,
    MirrorPhone,
}

/// Public serializable snapshot of one active streamed window.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamSessionInfo {
    pub session_id: String,
    pub package_name: String,
    pub app_label: String,
    pub mode: StreamMode,
    pub display_id: u32,
    pub width_px: u32,
    pub height_px: u32,
    pub dpi: u32,
    pub codec: VideoCodecDto,
    pub max_fps: u32,
    pub bitrate_kbps: u32,
    pub state: StreamStateDto,
    pub audio_muted: bool,
    pub volume_percent: u32,
    pub mic_forwarding: bool,
    pub turn_phone_screen_off: bool,
    pub state_detail: Option<String>,
}

#[derive(Debug)]
struct ManagerState {
    sessions: HashMap<String, StreamSessionInfo>,
    next_seq: u64,
    next_request_id: u64,
    next_display_id: u32,
}

/// Multi-window Cast My Apps coordinator managing concurrent Android virtual displays.
#[derive(Debug)]
pub struct StreamManager {
    inner: Mutex<ManagerState>,
}

impl Default for StreamManager {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamManager {
    /// Create a new empty [`StreamManager`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(ManagerState {
                sessions: HashMap::new(),
                next_seq: 0,
                next_request_id: 0,
                next_display_id: 2,
            }),
        }
    }

    /// Launch an Android app in its own virtual display window, or focus/resume an already-open
    /// window for the same `package_name` (`FR-STREAM-002`, `FR-STREAM-003`, `FR-NOTIF-003`).
    ///
    /// # Errors
    /// Returns [`StreamError::InvalidPackageName`], [`StreamError::InvalidGeometry`], or
    /// [`StreamError::ConcurrencyLimitReached`].
    pub fn launch_or_focus_app(
        &self,
        package_name: &str,
        app_label: Option<&str>,
        width_px: Option<u32>,
        height_px: Option<u32>,
        dpi: Option<u32>,
    ) -> Result<(StreamSessionInfo, Option<v1::StreamEnvelope>), StreamError> {
        let valid_pkg = validate_package_name(package_name)?;
        let w = validate_dim(width_px.unwrap_or(DEFAULT_WIDTH_PX), "width")?;
        let h = validate_dim(height_px.unwrap_or(DEFAULT_HEIGHT_PX), "height")?;
        let d = validate_dpi(dpi.unwrap_or(DEFAULT_DPI))?;

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| StreamError::Transport("stream manager lock poisoned".to_owned()))?;

        // If the app already has an active window, focus & unpause it cleanly (`FR-NOTIF-003`).
        if let Some(existing) = guard.sessions.values_mut().find(|s| {
            s.mode == StreamMode::AppWindow
                && s.package_name == valid_pkg
                && !matches!(
                    s.state,
                    StreamStateDto::Closed | StreamStateDto::HandedOffToPhone
                )
        }) {
            if existing.state == StreamStateDto::PausedMinimized {
                existing.state = StreamStateDto::Running;
                existing.state_detail = None;
            }
            return Ok((existing.clone(), None));
        }

        let active_count = guard
            .sessions
            .values()
            .filter(|s| {
                !matches!(
                    s.state,
                    StreamStateDto::Closed | StreamStateDto::HandedOffToPhone
                )
            })
            .count();
        if active_count >= MAX_CONCURRENT_STREAMS {
            return Err(StreamError::ConcurrencyLimitReached {
                max: MAX_CONCURRENT_STREAMS,
            });
        }

        guard.next_seq = guard.next_seq.saturating_add(1);
        guard.next_request_id = guard.next_request_id.saturating_add(1);
        let display_id = guard.next_display_id;
        guard.next_display_id = guard.next_display_id.saturating_add(1);
        let session_id = format!("stream-{}", guard.next_request_id);
        let label = app_label
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(valid_pkg)
            .to_owned();

        let info = StreamSessionInfo {
            session_id: session_id.clone(),
            package_name: valid_pkg.to_owned(),
            app_label: label,
            mode: StreamMode::AppWindow,
            display_id,
            width_px: w,
            height_px: h,
            dpi: d,
            codec: VideoCodecDto::H265,
            max_fps: DEFAULT_MAX_FPS,
            bitrate_kbps: DEFAULT_BITRATE_KBPS,
            state: StreamStateDto::Running,
            audio_muted: false,
            volume_percent: 100,
            mic_forwarding: false,
            turn_phone_screen_off: true,
            state_detail: None,
        };
        guard.sessions.insert(session_id, info.clone());

        let env = v1::StreamEnvelope {
            seq: guard.next_seq,
            payload: Some(v1::stream_envelope::Payload::LaunchApp(
                v1::LaunchAppRequest {
                    request_id: guard.next_request_id,
                    package_name: valid_pkg.to_owned(),
                    width_px: w,
                    height_px: h,
                    dpi: d,
                    preferred_codec: v1::VideoCodec::from(VideoCodecDto::H265) as i32,
                    max_fps: DEFAULT_MAX_FPS,
                    bitrate_kbps: DEFAULT_BITRATE_KBPS,
                    audio_enabled: true,
                },
            )),
        };

        Ok((info, Some(env)))
    }

    /// Start on-demand full phone screen mirroring ("Mirror Phone", `FR-STREAM-008`).
    ///
    /// # Errors
    /// Returns [`StreamError::ConcurrencyLimitReached`] if window limit is reached.
    pub fn start_mirror_phone(
        &self,
        turn_phone_screen_off: bool,
    ) -> Result<(StreamSessionInfo, v1::StreamEnvelope), StreamError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| StreamError::Transport("stream manager lock poisoned".to_owned()))?;

        // Reuse active mirror session if already open.
        if let Some(existing) = guard.sessions.values_mut().find(|s| {
            s.mode == StreamMode::MirrorPhone
                && !matches!(
                    s.state,
                    StreamStateDto::Closed | StreamStateDto::HandedOffToPhone
                )
        }) {
            existing.turn_phone_screen_off = turn_phone_screen_off;
            existing.state = StreamStateDto::Running;
            let info = existing.clone();
            guard.next_seq = guard.next_seq.saturating_add(1);
            guard.next_request_id = guard.next_request_id.saturating_add(1);
            let env = v1::StreamEnvelope {
                seq: guard.next_seq,
                payload: Some(v1::stream_envelope::Payload::MirrorPhone(
                    v1::MirrorPhoneRequest {
                        request_id: guard.next_request_id,
                        turn_phone_screen_off,
                        preferred_codec: v1::VideoCodec::H265 as i32,
                        max_fps: DEFAULT_MAX_FPS,
                        bitrate_kbps: 12_000,
                        audio_enabled: true,
                    },
                )),
            };
            return Ok((info, env));
        }

        let active_count = guard
            .sessions
            .values()
            .filter(|s| {
                !matches!(
                    s.state,
                    StreamStateDto::Closed | StreamStateDto::HandedOffToPhone
                )
            })
            .count();
        if active_count >= MAX_CONCURRENT_STREAMS {
            return Err(StreamError::ConcurrencyLimitReached {
                max: MAX_CONCURRENT_STREAMS,
            });
        }

        guard.next_seq = guard.next_seq.saturating_add(1);
        guard.next_request_id = guard.next_request_id.saturating_add(1);
        let session_id = format!("mirror-{}", guard.next_request_id);
        let info = StreamSessionInfo {
            session_id: session_id.clone(),
            package_name: "android.mirror.main".to_owned(),
            app_label: "Mirror Phone".to_owned(),
            mode: StreamMode::MirrorPhone,
            display_id: 0,
            width_px: 1080,
            height_px: 2400,
            dpi: 420,
            codec: VideoCodecDto::H265,
            max_fps: DEFAULT_MAX_FPS,
            bitrate_kbps: 12_000,
            state: StreamStateDto::Running,
            audio_muted: false,
            volume_percent: 100,
            mic_forwarding: false,
            turn_phone_screen_off,
            state_detail: None,
        };
        guard.sessions.insert(session_id, info.clone());

        let env = v1::StreamEnvelope {
            seq: guard.next_seq,
            payload: Some(v1::stream_envelope::Payload::MirrorPhone(
                v1::MirrorPhoneRequest {
                    request_id: guard.next_request_id,
                    turn_phone_screen_off,
                    preferred_codec: v1::VideoCodec::H265 as i32,
                    max_fps: DEFAULT_MAX_FPS,
                    bitrate_kbps: 12_000,
                    audio_enabled: true,
                },
            )),
        };

        Ok((info, env))
    }

    /// Dynamically resize a virtual display window and update DPI (`FR-STREAM-002`).
    ///
    /// # Errors
    /// Returns [`StreamError::SessionNotFound`] or [`StreamError::InvalidGeometry`].
    pub fn resize_session(
        &self,
        session_id: &str,
        width_px: u32,
        height_px: u32,
        dpi: Option<u32>,
    ) -> Result<(StreamSessionInfo, v1::StreamEnvelope), StreamError> {
        let w = validate_dim(width_px, "width")?;
        let h = validate_dim(height_px, "height")?;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| StreamError::Transport("stream manager lock poisoned".to_owned()))?;
        let target_dpi = match dpi {
            Some(d) => validate_dpi(d)?,
            None => guard
                .sessions
                .get(session_id)
                .map_or(DEFAULT_DPI, |s| s.dpi),
        };
        let info = {
            let sess = guard
                .sessions
                .get_mut(session_id)
                .ok_or_else(|| StreamError::SessionNotFound(session_id.to_owned()))?;
            sess.width_px = w;
            sess.height_px = h;
            sess.dpi = target_dpi;
            sess.clone()
        };
        guard.next_seq = guard.next_seq.saturating_add(1);
        let env = v1::StreamEnvelope {
            seq: guard.next_seq,
            payload: Some(v1::stream_envelope::Payload::ResizeDisplay(
                v1::ResizeDisplayRequest {
                    session_id: session_id.to_owned(),
                    width_px: w,
                    height_px: h,
                    dpi: target_dpi,
                },
            )),
        };
        Ok((info, env))
    }

    /// Rotate a virtual display window between portrait and landscape by swapping width & height.
    ///
    /// # Errors
    /// Returns [`StreamError::SessionNotFound`] if the session does not exist.
    pub fn rotate_session(
        &self,
        session_id: &str,
    ) -> Result<(StreamSessionInfo, v1::StreamEnvelope), StreamError> {
        let (w, h, dpi) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| StreamError::Transport("stream manager lock poisoned".to_owned()))?;
            let sess = guard
                .sessions
                .get(session_id)
                .ok_or_else(|| StreamError::SessionNotFound(session_id.to_owned()))?;
            (sess.height_px, sess.width_px, sess.dpi)
        };
        self.resize_session(session_id, w, h, Some(dpi))
    }

    /// Pause or resume video encoding when a desktop window is minimized/restored (`FR-STREAM-006`).
    ///
    /// # Errors
    /// Returns [`StreamError::SessionNotFound`] if the session does not exist.
    pub fn set_minimized_paused(
        &self,
        session_id: &str,
        paused: bool,
    ) -> Result<(StreamSessionInfo, v1::StreamEnvelope), StreamError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| StreamError::Transport("stream manager lock poisoned".to_owned()))?;
        let info = {
            let sess = guard
                .sessions
                .get_mut(session_id)
                .ok_or_else(|| StreamError::SessionNotFound(session_id.to_owned()))?;
            if sess.state != StreamStateDto::FlagSecureProtected {
                sess.state = if paused {
                    StreamStateDto::PausedMinimized
                } else {
                    StreamStateDto::Running
                };
            }
            sess.clone()
        };
        guard.next_seq = guard.next_seq.saturating_add(1);
        let env = v1::StreamEnvelope {
            seq: guard.next_seq,
            payload: Some(v1::stream_envelope::Payload::PauseVideo(
                v1::PauseVideoRequest {
                    session_id: session_id.to_owned(),
                    paused,
                },
            )),
        };
        Ok((info, env))
    }

    /// Update per-window Opus audio mute, volume (0..=100), and microphone forwarding (`FR-STREAM-005`).
    ///
    /// # Errors
    /// Returns [`StreamError::SessionNotFound`] if the session does not exist.
    pub fn set_audio(
        &self,
        session_id: &str,
        muted: bool,
        volume_percent: Option<u32>,
        mic_forwarding: Option<bool>,
    ) -> Result<(StreamSessionInfo, v1::StreamEnvelope), StreamError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| StreamError::Transport("stream manager lock poisoned".to_owned()))?;
        let info = {
            let sess = guard
                .sessions
                .get_mut(session_id)
                .ok_or_else(|| StreamError::SessionNotFound(session_id.to_owned()))?;
            sess.audio_muted = muted;
            if let Some(vol) = volume_percent {
                sess.volume_percent = vol.min(100);
            }
            if let Some(mic) = mic_forwarding {
                sess.mic_forwarding = mic;
            }
            sess.clone()
        };
        guard.next_seq = guard.next_seq.saturating_add(1);
        let env = v1::StreamEnvelope {
            seq: guard.next_seq,
            payload: Some(v1::stream_envelope::Payload::AudioControl(
                v1::AudioControlRequest {
                    session_id: session_id.to_owned(),
                    muted: info.audio_muted,
                    volume_percent: info.volume_percent,
                    mic_forwarding: info.mic_forwarding,
                },
            )),
        };
        Ok((info, env))
    }

    /// Apply a remote [`v1::StreamStateEvent`] (e.g., `FLAG_SECURE_PROTECTED` privacy overlay or
    /// `HANDED_OFF_TO_PHONE` clean teardown, `FR-STREAM-007`).
    pub fn apply_state_event(&self, event: &v1::StreamStateEvent) {
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        let next_state = v1::StreamSessionState::try_from(event.state)
            .map_or(StreamStateDto::Running, StreamStateDto::from);

        if let Some(sess) = guard.sessions.get_mut(&event.session_id) {
            sess.state = next_state;
            sess.state_detail = if event.detail.trim().is_empty() {
                None
            } else {
                Some(event.detail.clone())
            };
        }
    }

    /// Close a stream session and remove it from active windows.
    ///
    /// # Errors
    /// Returns [`StreamError::SessionNotFound`] if the session does not exist.
    pub fn close_session(
        &self,
        session_id: &str,
        reason: &str,
    ) -> Result<v1::StreamEnvelope, StreamError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| StreamError::Transport("stream manager lock poisoned".to_owned()))?;
        if guard.sessions.remove(session_id).is_none() {
            return Err(StreamError::SessionNotFound(session_id.to_owned()));
        }
        guard.next_seq = guard.next_seq.saturating_add(1);
        Ok(v1::StreamEnvelope {
            seq: guard.next_seq,
            payload: Some(v1::stream_envelope::Payload::CloseStream(
                v1::CloseStreamRequest {
                    session_id: session_id.to_owned(),
                    reason: reason.to_owned(),
                },
            )),
        })
    }

    /// List all tracked stream sessions sorted deterministically by `session_id`.
    #[must_use]
    pub fn list_sessions(&self) -> Vec<StreamSessionInfo> {
        let Ok(guard) = self.inner.lock() else {
            return Vec::new();
        };
        let mut out: Vec<StreamSessionInfo> = guard.sessions.values().cloned().collect();
        out.sort_by(|a, b| a.session_id.cmp(&b.session_id));
        out
    }

    /// Immediately terminate all active stream sessions on peer revocation or shutdown
    /// (`FR-PAIR-006`, `NFR-PRIV-003`).
    pub fn close_all_on_revoke(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.sessions.clear();
        }
    }
}

fn validate_dim(px: u32, axis: &str) -> Result<u32, StreamError> {
    if (MIN_DIM_PX..=MAX_DIM_PX).contains(&px) {
        Ok(px)
    } else {
        Err(StreamError::InvalidGeometry(format!(
            "{axis} {px}px outside allowed {MIN_DIM_PX}..={MAX_DIM_PX}"
        )))
    }
}

fn validate_dpi(dpi: u32) -> Result<u32, StreamError> {
    if (MIN_DPI..=MAX_DPI).contains(&dpi) {
        Ok(dpi)
    } else {
        Err(StreamError::InvalidGeometry(format!(
            "dpi {dpi} outside allowed {MIN_DPI}..={MAX_DPI}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runs_three_concurrent_windows_with_resize_pause_audio_flag_secure_and_handoff() {
        let mgr = StreamManager::new();

        // 1. Launch 3 concurrent Android apps (`FR-STREAM-003`)
        let (wa, env1) = mgr
            .launch_or_focus_app("com.whatsapp", Some("WhatsApp"), None, None, None)
            .expect("launch whatsapp");
        assert!(env1.is_some());
        let (chrome, _) = mgr
            .launch_or_focus_app(
                "com.android.chrome",
                Some("Chrome"),
                Some(900),
                Some(1200),
                None,
            )
            .expect("launch chrome");
        let (bank, _) = mgr
            .launch_or_focus_app("com.example.bank", Some("Banking"), None, None, None)
            .expect("launch bank");
        assert_eq!(mgr.list_sessions().len(), 3);

        // 2. Re-launching WhatsApp focuses existing window instead of spawning a duplicate (`FR-NOTIF-003`)
        let (focused, env_dup) = mgr
            .launch_or_focus_app("com.whatsapp", Some("WhatsApp"), None, None, None)
            .expect("focus whatsapp");
        assert_eq!(focused.session_id, wa.session_id);
        assert!(env_dup.is_none());

        // 3. Flex resize, rotate, minimize pause, and audio mute
        let (resized, _) = mgr
            .resize_session(&chrome.session_id, 1280, 720, Some(280))
            .expect("resize");
        assert_eq!(
            (resized.width_px, resized.height_px, resized.dpi),
            (1280, 720, 280)
        );
        let (rotated, _) = mgr.rotate_session(&chrome.session_id).expect("rotate");
        assert_eq!((rotated.width_px, rotated.height_px), (720, 1280));

        let (paused, _) = mgr
            .set_minimized_paused(&wa.session_id, true)
            .expect("pause");
        assert_eq!(paused.state, StreamStateDto::PausedMinimized);

        let (muted, _) = mgr
            .set_audio(&wa.session_id, true, Some(65), Some(false))
            .expect("mute");
        assert!(muted.audio_muted);
        assert_eq!(muted.volume_percent, 65);

        // 4. FLAG_SECURE privacy overlay (`FR-STREAM-007`)
        mgr.apply_state_event(&v1::StreamStateEvent {
            session_id: bank.session_id.clone(),
            package_name: bank.package_name.clone(),
            state: v1::StreamSessionState::FlagSecureProtected as i32,
            detail: "Protected content — view on your phone".to_owned(),
            observed_unix_ms: 1_760_000_000_000,
        });
        let bank_now = mgr
            .list_sessions()
            .into_iter()
            .find(|s| s.session_id == bank.session_id)
            .expect("bank session");
        assert_eq!(bank_now.state, StreamStateDto::FlagSecureProtected);

        // 5. Mirror Phone mode (`FR-STREAM-008`) & revoke cleanup
        let (mirror, _) = mgr.start_mirror_phone(true).expect("mirror");
        assert_eq!(mirror.mode, StreamMode::MirrorPhone);
        assert!(mirror.turn_phone_screen_off);

        mgr.close_all_on_revoke();
        assert_eq!(mgr.list_sessions().len(), 0);
    }
}
