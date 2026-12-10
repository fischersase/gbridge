//! Universal Clipboard state machine (`ADR-0005`, `FR-CLIP-001`..`006`, `NFR-PRIV-002`).

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use gbridge_proto::{
    DEFAULT_CLIPBOARD_CHUNK_BYTES, EAGER_CLIPBOARD_TEXT_MAX_BYTES, MAX_CLIPBOARD_IMAGE_BYTES, v1,
};
use ring::digest;
use serde::{Deserialize, Serialize};

use crate::error::ClipError;
use crate::sensitivity::SensitiveMetadata;

/// Normalized UTF-8 text MIME type.
pub const MIME_TEXT_UTF8: &str = "text/plain;charset=utf-8";
/// PNG image MIME type.
pub const MIME_IMAGE_PNG: &str = "image/png";
/// JPEG image MIME type.
pub const MIME_IMAGE_JPEG: &str = "image/jpeg";
/// WebP image MIME type.
pub const MIME_IMAGE_WEBP: &str = "image/webp";

/// Default echo suppression window (`ADR-0005`: 2 seconds).
pub const DEFAULT_ECHO_WINDOW: Duration = Duration::from_secs(2);

/// Supported clipboard payload categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClipboardKind {
    Text,
    Image,
}

impl From<ClipboardKind> for v1::ClipboardContentKind {
    fn from(value: ClipboardKind) -> Self {
        match value {
            ClipboardKind::Text => Self::Text,
            ClipboardKind::Image => Self::Image,
        }
    }
}

impl TryFrom<v1::ClipboardContentKind> for ClipboardKind {
    type Error = ClipError;

    fn try_from(value: v1::ClipboardContentKind) -> Result<Self, Self::Error> {
        match value {
            v1::ClipboardContentKind::Text => Ok(Self::Text),
            v1::ClipboardContentKind::Image => Ok(Self::Image),
            v1::ClipboardContentKind::Unspecified => {
                Err(ClipError::UnsupportedMime("unspecified kind".to_owned()))
            }
        }
    }
}

/// Normalize and validate an allowed clipboard MIME type.
///
/// # Errors
/// Returns [`ClipError::UnsupportedMime`] if the MIME type does not match supported text or
/// image formats (`FR-CLIP-001`, `FR-CLIP-002`).
pub fn normalize_mime(kind: ClipboardKind, raw_mime: &str) -> Result<&'static str, ClipError> {
    let trimmed = raw_mime.trim();
    match kind {
        ClipboardKind::Text => {
            if trimmed.eq_ignore_ascii_case("text/plain")
                || trimmed.eq_ignore_ascii_case("text/plain;charset=utf-8")
                || trimmed.eq_ignore_ascii_case("text/plain; charset=utf-8")
            {
                Ok(MIME_TEXT_UTF8)
            } else {
                Err(ClipError::UnsupportedMime(trimmed.to_owned()))
            }
        }
        ClipboardKind::Image => {
            if trimmed.eq_ignore_ascii_case(MIME_IMAGE_PNG) {
                Ok(MIME_IMAGE_PNG)
            } else if trimmed.eq_ignore_ascii_case(MIME_IMAGE_JPEG)
                || trimmed.eq_ignore_ascii_case("image/jpg")
            {
                Ok(MIME_IMAGE_JPEG)
            } else if trimmed.eq_ignore_ascii_case(MIME_IMAGE_WEBP) {
                Ok(MIME_IMAGE_WEBP)
            } else {
                Err(ClipError::UnsupportedMime(trimmed.to_owned()))
            }
        }
    }
}

/// Compute SHA-256 digest of a byte slice using `ring`.
#[must_use]
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let d = digest::digest(&digest::SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Constant-time slice equality check for 32-byte SHA-256 digests.
#[must_use]
fn digests_equal(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let diff = a
        .iter()
        .zip(b.iter())
        .fold(0u8, |acc, (&lhs, &rhs)| acc | (lhs ^ rhs));
    diff == 0
}

/// Format the first 4 bytes of a SHA-256 hash as an 8-char lowercase hex prefix for diagnostics.
#[must_use]
pub fn short_hash_prefix(hash: &[u8; 32]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}",
        hash[0], hash[1], hash[2], hash[3]
    )
}

/// Raw clipboard payload with OS sensitivity metadata and redacted [`fmt::Debug`].
///
/// Never prints clipboard text or bytes in debug/log output (`NFR-PRIV-004`).
#[derive(Clone, PartialEq, Eq)]
pub struct ClipboardPayload {
    pub kind: ClipboardKind,
    pub mime_type: String,
    pub bytes: Vec<u8>,
    pub sensitivity: SensitiveMetadata,
}

impl ClipboardPayload {
    /// Construct a plain UTF-8 text clipboard payload.
    #[must_use]
    pub fn text(content: impl Into<String>, sensitivity: SensitiveMetadata) -> Self {
        Self {
            kind: ClipboardKind::Text,
            mime_type: MIME_TEXT_UTF8.to_owned(),
            bytes: content.into().into_bytes(),
            sensitivity,
        }
    }

    /// Construct a binary image clipboard payload (PNG/JPEG/WebP).
    #[must_use]
    pub fn image(
        mime_type: impl Into<String>,
        bytes: Vec<u8>,
        sensitivity: SensitiveMetadata,
    ) -> Self {
        Self {
            kind: ClipboardKind::Image,
            mime_type: mime_type.into(),
            bytes,
            sensitivity,
        }
    }

    /// Compute the content SHA-256 digest.
    #[must_use]
    pub fn sha256(&self) -> [u8; 32] {
        sha256_bytes(&self.bytes)
    }

    /// Interpret payload bytes as UTF-8 text if `kind == ClipboardKind::Text`.
    #[must_use]
    pub fn as_utf8(&self) -> Option<&str> {
        (self.kind == ClipboardKind::Text)
            .then(|| std::str::from_utf8(&self.bytes).ok())
            .flatten()
    }
}

impl fmt::Debug for ClipboardPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClipboardPayload")
            .field("kind", &self.kind)
            .field("mime_type", &self.mime_type)
            .field("byte_len", &self.bytes.len())
            .field("is_sensitive", &self.sensitivity.is_sensitive())
            .field("bytes", &"<redacted>")
            .finish()
    }
}

/// Trait abstracting OS clipboard read/write/clear operations.
pub trait ClipboardBackend: Send + Sync {
    /// Read the current OS clipboard payload, if available.
    ///
    /// # Errors
    /// Returns [`ClipError::Backend`] if reading the OS clipboard fails.
    fn read_current(&self) -> Result<Option<ClipboardPayload>, ClipError>;

    /// Write a synced remote payload into the OS clipboard.
    ///
    /// # Errors
    /// Returns [`ClipError::Backend`] if writing to the OS clipboard fails.
    fn write_current(&self, payload: &ClipboardPayload) -> Result<(), ClipError>;

    /// Clear the OS clipboard (used by optional auto-clear timer).
    ///
    /// # Errors
    /// Returns [`ClipError::Backend`] if clearing fails.
    fn clear(&self) -> Result<(), ClipError>;
}

/// Thread-safe in-memory [`ClipboardBackend`] used for headless tests, daemon fallback, and CI.
#[derive(Default)]
pub struct MemoryClipboardBackend {
    current: Mutex<Option<ClipboardPayload>>,
}

impl MemoryClipboardBackend {
    /// Create an empty in-memory clipboard backend.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            current: Mutex::new(None),
        }
    }
}

impl fmt::Debug for MemoryClipboardBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let len = self
            .current
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|p| p.bytes.len()));
        f.debug_struct("MemoryClipboardBackend")
            .field("current_byte_len", &len)
            .finish()
    }
}

impl ClipboardBackend for MemoryClipboardBackend {
    fn read_current(&self) -> Result<Option<ClipboardPayload>, ClipError> {
        let guard = self
            .current
            .lock()
            .map_err(|_| ClipError::Backend("memory clipboard lock poisoned".to_owned()))?;
        Ok(guard.clone())
    }

    fn write_current(&self, payload: &ClipboardPayload) -> Result<(), ClipError> {
        let mut guard = self
            .current
            .lock()
            .map_err(|_| ClipError::Backend("memory clipboard lock poisoned".to_owned()))?;
        *guard = Some(payload.clone());
        Ok(())
    }

    fn clear(&self) -> Result<(), ClipError> {
        let mut guard = self
            .current
            .lock()
            .map_err(|_| ClipError::Backend("memory clipboard lock poisoned".to_owned()))?;
        *guard = None;
        Ok(())
    }
}

/// Direction of the most recent synced clipboard transfer (metadata only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncDirection {
    None,
    Outbound,
    Inbound,
}

/// Privacy-safe diagnostic snapshot of [`ClipboardEngine`] (never contains clipboard content).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardStatus {
    pub paused: bool,
    pub last_direction: SyncDirection,
    pub last_mime_type: Option<String>,
    pub last_byte_size: usize,
    pub last_sha256_prefix: Option<String>,
    pub sent_count: u64,
    pub received_count: u64,
    pub suppressed_sensitive_count: u64,
    pub suppressed_loop_count: u64,
    pub cached_lazy_offers: usize,
}

/// Configuration for [`ClipboardEngine`].
#[derive(Debug, Clone)]
pub struct ClipboardConfig {
    pub device_id: String,
    pub echo_suppression_window: Duration,
    pub eager_text_max_bytes: usize,
    pub max_image_bytes: usize,
    pub chunk_size: usize,
    pub auto_clear_after: Option<Duration>,
    pub max_cached_offers: usize,
}

impl ClipboardConfig {
    /// Construct a default configuration following `ADR-0005` limits.
    #[must_use]
    pub fn new(device_id: impl Into<String>) -> Self {
        Self {
            device_id: device_id.into(),
            echo_suppression_window: DEFAULT_ECHO_WINDOW,
            eager_text_max_bytes: EAGER_CLIPBOARD_TEXT_MAX_BYTES,
            max_image_bytes: MAX_CLIPBOARD_IMAGE_BYTES,
            chunk_size: DEFAULT_CLIPBOARD_CHUNK_BYTES,
            auto_clear_after: None,
            max_cached_offers: 16,
        }
    }
}

/// Result of handling a local OS clipboard change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalChangeOutcome {
    /// Dropped immediately due to OS sensitivity marker (0 outbound packets, 0 log traces).
    DroppedSensitive,
    /// Ignored because clipboard sync is currently paused by the user.
    DroppedPaused,
    /// Suppressed because the hash matches a recently applied remote update (0 loops).
    SuppressedEcho,
    /// Rejected because payload was empty.
    IgnoredEmpty,
    /// Rejected because payload exceeded [`ClipboardConfig::max_image_bytes`].
    RejectedTooLarge { size: usize, max: usize },
    /// Rejected because MIME type is unsupported.
    RejectedUnsupportedMime(String),
    /// Ready to transmit over QUIC Stream 3.
    EmitOffer(v1::ClipboardOffer),
}

/// Result of handling an incoming remote [`v1::ClipboardOffer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteOfferOutcome {
    /// Applied directly to the local OS clipboard (eager UTF-8 text or completed lazy fetch).
    Applied {
        offer_id: String,
        kind: ClipboardKind,
        byte_size: usize,
    },
    /// Offer announced a large payload (e.g., image) that must be fetched lazily via
    /// [`v1::ClipboardFetchRequest`].
    NeedsLazyFetch {
        offer_id: String,
        content_sha256: [u8; 32],
        total_size: u64,
        kind: ClipboardKind,
        mime_type: String,
    },
    /// Ignored because clipboard sync is currently paused.
    IgnoredPaused,
    /// Ignored because origin/sequence/hash matched a loop or replay.
    IgnoredLoop,
    /// Rejected due to invalid metadata, size limit, or SHA-256 mismatch.
    Rejected(String),
}

struct CachedOutboundOffer {
    offer_id: String,
    sha256: [u8; 32],
    bytes: Vec<u8>,
}

struct AppliedEchoRecord {
    applied_at: Instant,
    sha256: [u8; 32],
}

struct EngineState {
    paused: bool,
    next_seq: u64,
    last_origin_seq: HashMap<String, u64>,
    recent_remote_applied: VecDeque<AppliedEchoRecord>,
    last_remote_for_autoclear: Option<(Instant, [u8; 32])>,
    outbound_cache: VecDeque<CachedOutboundOffer>,
    last_direction: SyncDirection,
    last_mime_type: Option<String>,
    last_byte_size: usize,
    last_sha256_prefix: Option<String>,
    sent_count: u64,
    received_count: u64,
    suppressed_sensitive_count: u64,
    suppressed_loop_count: u64,
}

impl EngineState {
    fn new() -> Self {
        Self {
            paused: false,
            next_seq: 0,
            last_origin_seq: HashMap::new(),
            recent_remote_applied: VecDeque::new(),
            last_remote_for_autoclear: None,
            outbound_cache: VecDeque::new(),
            last_direction: SyncDirection::None,
            last_mime_type: None,
            last_byte_size: 0,
            last_sha256_prefix: None,
            sent_count: 0,
            received_count: 0,
            suppressed_sensitive_count: 0,
            suppressed_loop_count: 0,
        }
    }

    fn prune_echoes(&mut self, now: Instant, window: Duration) {
        while let Some(front) = self.recent_remote_applied.front() {
            if now.saturating_duration_since(front.applied_at) > window {
                self.recent_remote_applied.pop_front();
            } else {
                break;
            }
        }
    }

    fn is_recent_remote_echo(&mut self, hash: &[u8; 32], now: Instant, window: Duration) -> bool {
        self.prune_echoes(now, window);
        self.recent_remote_applied
            .iter()
            .any(|rec| digests_equal(&rec.sha256, hash))
    }
}

/// Bidirectional Universal Clipboard engine enforcing `ADR-0005` invariants.
pub struct ClipboardEngine<B: ClipboardBackend> {
    config: ClipboardConfig,
    backend: B,
    state: Mutex<EngineState>,
}

impl<B: ClipboardBackend> fmt::Debug for ClipboardEngine<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClipboardEngine")
            .field("device_id", &self.config.device_id)
            .field("status", &self.status())
            .finish_non_exhaustive()
    }
}

impl<B: ClipboardBackend> ClipboardEngine<B> {
    /// Create a new clipboard engine bound to the given local OS backend.
    #[must_use]
    pub fn new(config: ClipboardConfig, backend: B) -> Self {
        Self {
            config,
            backend,
            state: Mutex::new(EngineState::new()),
        }
    }

    /// Borrow the underlying clipboard backend.
    #[must_use]
    pub const fn backend(&self) -> &B {
        &self.backend
    }

    /// Borrow the engine configuration.
    #[must_use]
    pub const fn config(&self) -> &ClipboardConfig {
        &self.config
    }

    /// Pause or resume clipboard synchronization (`FR-CLIP-006`) and return the wire message.
    #[must_use]
    pub fn set_paused(&self, paused: bool) -> v1::ClipboardPauseState {
        if let Ok(mut guard) = self.state.lock() {
            guard.paused = paused;
        }
        v1::ClipboardPauseState {
            paused,
            origin_device_id: self.config.device_id.clone(),
        }
    }

    /// Apply a remote pause-state update.
    pub fn apply_remote_pause(&self, state: &v1::ClipboardPauseState) {
        if let Ok(mut guard) = self.state.lock() {
            guard.paused = state.paused;
        }
    }

    /// Whether clipboard sync is currently paused.
    #[must_use]
    pub fn is_paused(&self) -> bool {
        self.state.lock().is_ok_and(|g| g.paused)
    }

    /// Return a privacy-safe metadata snapshot (never exposes clipboard content).
    #[must_use]
    pub fn status(&self) -> ClipboardStatus {
        self.state.lock().map_or(
            ClipboardStatus {
                paused: false,
                last_direction: SyncDirection::None,
                last_mime_type: None,
                last_byte_size: 0,
                last_sha256_prefix: None,
                sent_count: 0,
                received_count: 0,
                suppressed_sensitive_count: 0,
                suppressed_loop_count: 0,
                cached_lazy_offers: 0,
            },
            |g| ClipboardStatus {
                paused: g.paused,
                last_direction: g.last_direction,
                last_mime_type: g.last_mime_type.clone(),
                last_byte_size: g.last_byte_size,
                last_sha256_prefix: g.last_sha256_prefix.clone(),
                sent_count: g.sent_count,
                received_count: g.received_count,
                suppressed_sensitive_count: g.suppressed_sensitive_count,
                suppressed_loop_count: g.suppressed_loop_count,
                cached_lazy_offers: g.outbound_cache.len(),
            },
        )
    }

    /// Handle a local OS clipboard change event (`FR-CLIP-001`..`004`, `NFR-PRIV-002`).
    ///
    /// Sensitive items are dropped immediately BEFORE hashing, caching, or packet generation.
    #[must_use]
    pub fn on_local_change(&self, payload: ClipboardPayload, now: Instant) -> LocalChangeOutcome {
        // 1. NON-NEGOTIABLE PRIVACY GUARD: drop BEFORE hashing, caching, or inspecting bytes!
        if payload.sensitivity.is_sensitive() {
            if let Ok(mut guard) = self.state.lock() {
                guard.suppressed_sensitive_count =
                    guard.suppressed_sensitive_count.saturating_add(1);
            }
            return LocalChangeOutcome::DroppedSensitive;
        }

        if payload.bytes.is_empty() {
            return LocalChangeOutcome::IgnoredEmpty;
        }

        let Ok(normalized_mime) = normalize_mime(payload.kind, &payload.mime_type) else {
            return LocalChangeOutcome::RejectedUnsupportedMime(payload.mime_type);
        };

        if payload.kind == ClipboardKind::Text && std::str::from_utf8(&payload.bytes).is_err() {
            return LocalChangeOutcome::RejectedUnsupportedMime(
                "invalid UTF-8 text payload".to_owned(),
            );
        }

        if payload.bytes.len() > self.config.max_image_bytes {
            return LocalChangeOutcome::RejectedTooLarge {
                size: payload.bytes.len(),
                max: self.config.max_image_bytes,
            };
        }

        let hash = payload.sha256();

        let Ok(mut guard) = self.state.lock() else {
            return LocalChangeOutcome::DroppedPaused;
        };

        if guard.paused {
            return LocalChangeOutcome::DroppedPaused;
        }

        // 2. Deterministic loop suppression (SHA-256 echo window)
        if guard.is_recent_remote_echo(&hash, now, self.config.echo_suppression_window) {
            guard.suppressed_loop_count = guard.suppressed_loop_count.saturating_add(1);
            return LocalChangeOutcome::SuppressedEcho;
        }

        guard.next_seq = guard.next_seq.saturating_add(1);
        let origin_seq = guard.next_seq;
        let offer_id = format!("{}-{origin_seq}", self.config.device_id);
        let byte_size = payload.bytes.len();
        let is_eager =
            payload.kind == ClipboardKind::Text && byte_size <= self.config.eager_text_max_bytes;

        let inline_payload = if is_eager {
            payload.bytes
        } else {
            while guard.outbound_cache.len() >= self.config.max_cached_offers.max(1) {
                guard.outbound_cache.pop_front();
            }
            guard.outbound_cache.push_back(CachedOutboundOffer {
                offer_id: offer_id.clone(),
                sha256: hash,
                bytes: payload.bytes,
            });
            Vec::new()
        };

        guard.last_direction = SyncDirection::Outbound;
        guard.last_mime_type = Some(normalized_mime.to_owned());
        guard.last_byte_size = byte_size;
        guard.last_sha256_prefix = Some(short_hash_prefix(&hash));
        guard.sent_count = guard.sent_count.saturating_add(1);
        // User copied a new local item -> disable auto-clear for the old remote item.
        guard.last_remote_for_autoclear = None;

        LocalChangeOutcome::EmitOffer(v1::ClipboardOffer {
            offer_id,
            origin_device_id: self.config.device_id.clone(),
            origin_seq,
            content_sha256: hash.to_vec(),
            kind: v1::ClipboardContentKind::from(payload.kind) as i32,
            mime_type: normalized_mime.to_owned(),
            byte_size: u64::try_from(byte_size).unwrap_or(u64::MAX),
            inline_payload,
            created_unix_ms: now_unix_ms(),
        })
    }

    /// Manual Base-Mode text push helper (`ADR-0005` fallback when background observer is off).
    ///
    /// Still strictly enforces [`SensitiveMetadata::is_sensitive`].
    #[must_use]
    pub fn push_manual_text(
        &self,
        text: impl Into<String>,
        sensitivity: SensitiveMetadata,
        now: Instant,
    ) -> LocalChangeOutcome {
        let payload = ClipboardPayload::text(text, sensitivity);
        let _ = self.backend.write_current(&payload);
        self.on_local_change(payload, now)
    }

    /// Process an incoming remote [`v1::ClipboardOffer`].
    ///
    /// - Eager UTF-8 text (`inline_payload` non-empty) is verified via SHA-256 and applied immediately.
    /// - Large items/images (`inline_payload` empty) return [`RemoteOfferOutcome::NeedsLazyFetch`].
    #[must_use]
    pub fn on_remote_offer(&self, offer: &v1::ClipboardOffer, now: Instant) -> RemoteOfferOutcome {
        let Ok(hash) = <[u8; 32]>::try_from(offer.content_sha256.as_slice()) else {
            return RemoteOfferOutcome::Rejected("invalid SHA-256 length".to_owned());
        };

        let proto_kind = v1::ClipboardContentKind::try_from(offer.kind)
            .unwrap_or(v1::ClipboardContentKind::Unspecified);
        let Ok(kind) = ClipboardKind::try_from(proto_kind) else {
            return RemoteOfferOutcome::Rejected("unspecified clipboard kind".to_owned());
        };

        let Ok(normalized_mime) = normalize_mime(kind, &offer.mime_type) else {
            return RemoteOfferOutcome::Rejected(format!(
                "unsupported MIME type: {}",
                offer.mime_type
            ));
        };

        let Ok(declared_size) = usize::try_from(offer.byte_size) else {
            return RemoteOfferOutcome::Rejected("clipboard size overflow".to_owned());
        };
        if declared_size == 0 {
            return RemoteOfferOutcome::Rejected("empty clipboard offer".to_owned());
        }
        if declared_size > self.config.max_image_bytes {
            return RemoteOfferOutcome::Rejected(format!(
                "payload {declared_size} exceeds maximum {} bytes",
                self.config.max_image_bytes
            ));
        }

        // Loop & replay checks
        {
            let Ok(mut guard) = self.state.lock() else {
                return RemoteOfferOutcome::IgnoredPaused;
            };
            if guard.paused {
                return RemoteOfferOutcome::IgnoredPaused;
            }
            if offer.origin_device_id.is_empty() || offer.origin_device_id == self.config.device_id
            {
                guard.suppressed_loop_count = guard.suppressed_loop_count.saturating_add(1);
                return RemoteOfferOutcome::IgnoredLoop;
            }
            if let Some(&prev_seq) = guard.last_origin_seq.get(&offer.origin_device_id)
                && offer.origin_seq <= prev_seq
            {
                guard.suppressed_loop_count = guard.suppressed_loop_count.saturating_add(1);
                return RemoteOfferOutcome::IgnoredLoop;
            }
        }

        if offer.inline_payload.is_empty() {
            return RemoteOfferOutcome::NeedsLazyFetch {
                offer_id: offer.offer_id.clone(),
                content_sha256: hash,
                total_size: offer.byte_size,
                kind,
                mime_type: normalized_mime.to_owned(),
            };
        }

        match self.apply_verified_remote_bytes(
            offer,
            kind,
            normalized_mime,
            hash,
            offer.inline_payload.clone(),
            now,
        ) {
            Ok(outcome) => outcome,
            Err(err) => RemoteOfferOutcome::Rejected(err.to_string()),
        }
    }

    /// Serve one chunk of a cached lazy outbound offer (`ClipboardFetchRequest` -> `ClipboardChunk`).
    ///
    /// # Errors
    /// Returns [`ClipError::OfferNotFound`], [`ClipError::DigestMismatch`], or
    /// [`ClipError::InvalidRange`].
    pub fn handle_fetch_request(
        &self,
        req: &v1::ClipboardFetchRequest,
    ) -> Result<v1::ClipboardChunk, ClipError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| ClipError::Backend("clipboard state lock poisoned".to_owned()))?;

        let cached = guard
            .outbound_cache
            .iter()
            .find(|item| item.offer_id == req.offer_id)
            .ok_or_else(|| ClipError::OfferNotFound(req.offer_id.clone()))?;

        if !digests_equal(&cached.sha256, &req.content_sha256) {
            return Err(ClipError::DigestMismatch);
        }

        let total = cached.bytes.len();
        let total_u64 = u64::try_from(total).unwrap_or(u64::MAX);
        let offset = usize::try_from(req.offset).map_err(|_| ClipError::InvalidRange {
            offset: req.offset,
            total: total_u64,
        })?;
        if offset > total {
            return Err(ClipError::InvalidRange {
                offset: req.offset,
                total: total_u64,
            });
        }

        let requested = if req.max_chunk_bytes == 0 {
            self.config.chunk_size
        } else {
            usize::try_from(req.max_chunk_bytes)
                .unwrap_or(self.config.chunk_size)
                .min(self.config.chunk_size)
        };
        let end = offset.saturating_add(requested).min(total);
        let eof = end == total;

        Ok(v1::ClipboardChunk {
            offer_id: req.offer_id.clone(),
            offset: req.offset,
            data: cached.bytes[offset..end].to_vec(),
            eof,
        })
    }

    /// Finalize a lazily fetched remote clipboard payload after reassembling all chunks.
    ///
    /// Strictly validates total length, UTF-8 (for text), and constant-time SHA-256 digest before
    /// touching the OS clipboard.
    ///
    /// # Errors
    /// Returns [`ClipError`] if size, MIME, digest verification, or backend write fails.
    pub fn complete_lazy_fetch(
        &self,
        offer: &v1::ClipboardOffer,
        assembled: Vec<u8>,
        now: Instant,
    ) -> Result<RemoteOfferOutcome, ClipError> {
        let hash = <[u8; 32]>::try_from(offer.content_sha256.as_slice())
            .map_err(|_| ClipError::DigestMismatch)?;
        let proto_kind = v1::ClipboardContentKind::try_from(offer.kind)
            .unwrap_or(v1::ClipboardContentKind::Unspecified);
        let kind = ClipboardKind::try_from(proto_kind)?;
        let normalized_mime = normalize_mime(kind, &offer.mime_type)?;

        if self.is_paused() {
            return Ok(RemoteOfferOutcome::IgnoredPaused);
        }

        self.apply_verified_remote_bytes(offer, kind, normalized_mime, hash, assembled, now)
    }

    /// Optional auto-clear timer check (`FR-CLIP-006`).
    ///
    /// Clears the OS clipboard only when `auto_clear_after` has elapsed AND the current OS
    /// clipboard still holds the same remote-synced payload (never clears newer local user copies).
    #[must_use]
    pub fn check_auto_clear(&self, now: Instant) -> bool {
        let Some(ttl) = self.config.auto_clear_after else {
            return false;
        };

        let target_hash = {
            let Ok(mut guard) = self.state.lock() else {
                return false;
            };
            let Some((applied_at, hash)) = guard.last_remote_for_autoclear else {
                return false;
            };
            if now.saturating_duration_since(applied_at) < ttl {
                return false;
            }
            guard.last_remote_for_autoclear = None;
            hash
        };

        if let Ok(Some(current)) = self.backend.read_current() {
            let current_hash = current.sha256();
            if digests_equal(&current_hash, &target_hash) && self.backend.clear().is_ok() {
                return true;
            }
        }
        false
    }

    /// Immediately purge cached lazy offers, echo history, and sequence state on peer revocation
    /// (`FR-PAIR-006`).
    pub fn clear_state_on_revoke(&self) {
        if let Ok(mut guard) = self.state.lock() {
            let preserved_paused = guard.paused;
            *guard = EngineState::new();
            guard.paused = preserved_paused;
        }
    }

    fn apply_verified_remote_bytes(
        &self,
        offer: &v1::ClipboardOffer,
        kind: ClipboardKind,
        normalized_mime: &'static str,
        expected_hash: [u8; 32],
        bytes: Vec<u8>,
        now: Instant,
    ) -> Result<RemoteOfferOutcome, ClipError> {
        if bytes.len() > self.config.max_image_bytes {
            return Err(ClipError::PayloadTooLarge {
                size: bytes.len(),
                max: self.config.max_image_bytes,
            });
        }
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) != offer.byte_size {
            return Err(ClipError::DigestMismatch);
        }
        if kind == ClipboardKind::Text && std::str::from_utf8(&bytes).is_err() {
            return Err(ClipError::UnsupportedMime(
                "invalid UTF-8 remote text".to_owned(),
            ));
        }

        let actual_hash = sha256_bytes(&bytes);
        if !digests_equal(&actual_hash, &expected_hash) {
            return Err(ClipError::DigestMismatch);
        }

        let byte_size = bytes.len();
        let payload = ClipboardPayload {
            kind,
            mime_type: normalized_mime.to_owned(),
            bytes,
            sensitivity: SensitiveMetadata::non_sensitive(),
        };

        // Record echo BEFORE writing to OS clipboard so synchronous OS callbacks are suppressed.
        {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| ClipError::Backend("clipboard state lock poisoned".to_owned()))?;
            if guard.paused {
                return Ok(RemoteOfferOutcome::IgnoredPaused);
            }
            guard.prune_echoes(now, self.config.echo_suppression_window);
            guard.recent_remote_applied.push_back(AppliedEchoRecord {
                applied_at: now,
                sha256: expected_hash,
            });
            guard
                .last_origin_seq
                .insert(offer.origin_device_id.clone(), offer.origin_seq);
        }

        self.backend.write_current(&payload)?;

        if let Ok(mut guard) = self.state.lock() {
            guard.last_remote_for_autoclear = Some((now, expected_hash));
            guard.last_direction = SyncDirection::Inbound;
            guard.last_mime_type = Some(normalized_mime.to_owned());
            guard.last_byte_size = byte_size;
            guard.last_sha256_prefix = Some(short_hash_prefix(&expected_hash));
            guard.received_count = guard.received_count.saturating_add(1);
        }

        Ok(RemoteOfferOutcome::Applied {
            offer_id: offer.offer_id.clone(),
            kind,
            byte_size,
        })
    }
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hundred_rapid_alternating_pc_phone_copies_produce_zero_loops() {
        let pc = ClipboardEngine::new(
            ClipboardConfig::new("dev-pc"),
            MemoryClipboardBackend::new(),
        );
        let phone = ClipboardEngine::new(
            ClipboardConfig::new("dev-pixel"),
            MemoryClipboardBackend::new(),
        );
        let start = Instant::now();

        for round in 0..100u64 {
            let now = start + Duration::from_millis(round * 15);
            let text = format!("clipboard-item-{round}");
            let (sender, receiver) = if round % 2 == 0 {
                (&pc, &phone)
            } else {
                (&phone, &pc)
            };

            // 1. User copies on sender -> emits eager offer
            let LocalChangeOutcome::EmitOffer(offer) = sender.on_local_change(
                ClipboardPayload::text(text.clone(), SensitiveMetadata::non_sensitive()),
                now,
            ) else {
                panic!("expected EmitOffer at round {round}");
            };
            assert_eq!(offer.inline_payload, text.as_bytes());

            // 2. Receiver applies remote offer
            let outcome = receiver.on_remote_offer(&offer, now);
            assert!(matches!(outcome, RemoteOfferOutcome::Applied { .. }));
            assert_eq!(
                receiver
                    .backend()
                    .read_current()
                    .expect("read")
                    .and_then(|p| p.as_utf8().map(str::to_owned)),
                Some(text.clone())
            );

            // 3. Receiver OS fires synchronous echo callback -> MUST be suppressed (0 loops!)
            let echo_outcome = receiver.on_local_change(
                ClipboardPayload::text(text, SensitiveMetadata::non_sensitive()),
                now + Duration::from_millis(5),
            );
            assert_eq!(echo_outcome, LocalChangeOutcome::SuppressedEcho);
        }

        assert_eq!(pc.status().sent_count, 50);
        assert_eq!(pc.status().received_count, 50);
        assert_eq!(pc.status().suppressed_loop_count, 50);
        assert_eq!(phone.status().sent_count, 50);
        assert_eq!(phone.status().received_count, 50);
        assert_eq!(phone.status().suppressed_loop_count, 50);
    }

    #[test]
    fn sensitive_passwords_produce_zero_offers_and_redacted_debug() {
        let engine = ClipboardEngine::new(
            ClipboardConfig::new("dev-pc"),
            MemoryClipboardBackend::new(),
        );
        let now = Instant::now();
        let secret = "SuperSecret-Bitwarden-Pass!99";

        let cases = [
            SensitiveMetadata::from_android(true),
            SensitiveMetadata::from_windows_formats(
                &[
                    "CF_UNICODETEXT",
                    "ExcludeClipboardContentFromMonitorProcessing",
                ],
                None,
                None,
            ),
            SensitiveMetadata::from_windows_formats(&["CF_UNICODETEXT"], Some(0), None),
            SensitiveMetadata::from_linux_mime_hints(
                &["text/plain", "x-kde-passwordManagerHint"],
                Some(b"secret"),
            ),
        ];

        for meta in cases {
            let payload = ClipboardPayload::text(secret, meta);
            let debug_repr = format!("{payload:?}");
            assert!(
                !debug_repr.contains(secret),
                "Debug output MUST redact clipboard content: {debug_repr}"
            );
            assert_eq!(
                engine.on_local_change(payload, now),
                LocalChangeOutcome::DroppedSensitive
            );
        }

        let status = engine.status();
        assert_eq!(status.sent_count, 0);
        assert_eq!(status.suppressed_sensitive_count, 4);
        assert_eq!(status.cached_lazy_offers, 0);
        assert!(status.last_sha256_prefix.is_none());
    }

    #[test]
    fn lazy_image_offer_chunk_fetch_and_digest_verification() {
        let sender = ClipboardEngine::new(
            ClipboardConfig::new("dev-pixel"),
            MemoryClipboardBackend::new(),
        );
        let receiver = ClipboardEngine::new(
            ClipboardConfig::new("dev-pc"),
            MemoryClipboardBackend::new(),
        );
        let now = Instant::now();

        // 600 KiB synthetic PNG image -> requires 3 chunks at 256 KiB
        let mut png_bytes = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        png_bytes.extend((0..600 * 1024usize).map(|i| u8::try_from(i % 251).expect("u8")));

        let LocalChangeOutcome::EmitOffer(offer) = sender.on_local_change(
            ClipboardPayload::image(
                MIME_IMAGE_PNG,
                png_bytes.clone(),
                SensitiveMetadata::non_sensitive(),
            ),
            now,
        ) else {
            panic!("expected lazy image offer");
        };
        assert!(
            offer.inline_payload.is_empty(),
            "images must announce lazily without blocking stream with inline payload"
        );
        assert_eq!(offer.byte_size, png_bytes.len() as u64);

        // Receiver sees NeedsLazyFetch
        let RemoteOfferOutcome::NeedsLazyFetch {
            offer_id,
            content_sha256,
            total_size,
            ..
        } = receiver.on_remote_offer(&offer, now)
        else {
            panic!("expected NeedsLazyFetch");
        };
        assert_eq!(total_size, png_bytes.len() as u64);

        // Pull chunks until EOF
        let mut assembled = Vec::new();
        let mut offset = 0u64;
        let mut chunks = 0u32;
        loop {
            let chunk = sender
                .handle_fetch_request(&v1::ClipboardFetchRequest {
                    offer_id: offer_id.clone(),
                    content_sha256: content_sha256.to_vec(),
                    offset,
                    max_chunk_bytes: 256 * 1024,
                })
                .expect("fetch chunk");
            chunks += 1;
            assembled.extend_from_slice(&chunk.data);
            offset += chunk.data.len() as u64;
            if chunk.eof {
                break;
            }
        }
        assert_eq!(chunks, 3);
        assert_eq!(assembled, png_bytes);

        // Corrupted byte fails digest verification cleanly
        let mut tampered = assembled.clone();
        tampered[42] ^= 0xFF;
        assert_eq!(
            receiver.complete_lazy_fetch(&offer, tampered, now),
            Err(ClipError::DigestMismatch)
        );

        // Clean payload applies and updates OS clipboard
        let applied = receiver
            .complete_lazy_fetch(&offer, assembled, now)
            .expect("complete lazy fetch");
        assert!(matches!(applied, RemoteOfferOutcome::Applied { .. }));
        assert_eq!(
            receiver
                .backend()
                .read_current()
                .expect("read")
                .expect("image present")
                .bytes,
            png_bytes
        );
    }

    #[test]
    fn pause_auto_clear_and_revoke_behave_deterministically() {
        let mut cfg = ClipboardConfig::new("dev-pc");
        cfg.auto_clear_after = Some(Duration::from_secs(30));
        let engine = ClipboardEngine::new(cfg, MemoryClipboardBackend::new());
        let now = Instant::now();

        // Pause suppresses local and remote sync
        let pause_msg = engine.set_paused(true);
        assert!(pause_msg.paused);
        assert_eq!(
            engine.on_local_change(
                ClipboardPayload::text("ignored", SensitiveMetadata::non_sensitive()),
                now
            ),
            LocalChangeOutcome::DroppedPaused
        );

        // Resume and apply a remote offer
        let _ = engine.set_paused(false);
        let text = b"temporary-synced-text";
        let offer = v1::ClipboardOffer {
            offer_id: "pixel-1".to_owned(),
            origin_device_id: "dev-pixel".to_owned(),
            origin_seq: 1,
            content_sha256: sha256_bytes(text).to_vec(),
            kind: v1::ClipboardContentKind::Text as i32,
            mime_type: MIME_TEXT_UTF8.to_owned(),
            byte_size: text.len() as u64,
            inline_payload: text.to_vec(),
            created_unix_ms: 0,
        };
        assert!(matches!(
            engine.on_remote_offer(&offer, now),
            RemoteOfferOutcome::Applied { .. }
        ));

        // Before TTL -> does not clear
        assert!(!engine.check_auto_clear(now + Duration::from_secs(10)));
        assert!(engine.backend().read_current().expect("read").is_some());

        // After TTL -> clears automatically
        assert!(engine.check_auto_clear(now + Duration::from_secs(31)));
        assert!(engine.backend().read_current().expect("read").is_none());

        // Revocation wipes counters and caches while preserving user pause setting
        let _ = engine.set_paused(true);
        engine.clear_state_on_revoke();
        assert!(engine.is_paused());
        assert_eq!(engine.status().received_count, 0);
    }
}
