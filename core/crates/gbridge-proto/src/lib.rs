//! Wire protocol bindings, length-prefixed framing, and version negotiation for `gbridge`.
//!
//! Generated from `protocol/gbridge.proto` (`gbridge.protocol.v1`) using pure-Rust `protox` +
//! `prost-build` so builds are identical and reproducible on Windows and Linux without `protoc`.

use std::fmt;

pub use prost::Message;
use serde::{Deserialize, Serialize};

/// Generated Protobuf message types for `gbridge.protocol.v1`.
#[allow(
    clippy::all,
    clippy::pedantic,
    missing_docs,
    unreachable_pub,
    dead_code
)]
pub mod v1 {
    include!(concat!(env!("OUT_DIR"), "/gbridge.protocol.v1.rs"));
}

/// Current wire protocol version (`gbridge.protocol.v1`).
pub const PROTOCOL_VERSION: u32 = 1;

/// Minimum wire protocol version this build can negotiate with.
pub const MIN_SUPPORTED_PROTOCOL_VERSION: u32 = 1;

/// mDNS service type advertised on the local network (no PII in TXT records).
pub const MDNS_SERVICE_TYPE: &str = "_gbridge._udp.local.";

/// Strict upper bound (64 KiB) for stream-0 control/pairing frames to prevent out-of-memory abuse.
pub const MAX_CONTROL_FRAME_BYTES: usize = 64 * 1024;

/// Strict upper bound (2 MiB) for M2 Virtual Drive VFS RPC frames (1 MiB chunk payload + headroom).
pub const MAX_VFS_FRAME_BYTES: usize = 2 * 1024 * 1024;

/// Strict upper bound (64 KiB) for M3 Stream-1 Phone Hub telemetry and control frames.
pub const MAX_HUB_FRAME_BYTES: usize = 64 * 1024;

/// Strict upper bound (128 KiB) for M3 Stream-2 Unified Notification frames.
pub const MAX_NOTIFICATION_FRAME_BYTES: usize = 128 * 1024;

/// Strict upper bound (512 KiB) for M3 Stream-3 Universal Clipboard wire frames.
///
/// Fits 64 KiB eager UTF-8 text payloads and 256 KiB lazy image chunks plus protobuf overhead.
pub const MAX_CLIPBOARD_FRAME_BYTES: usize = 512 * 1024;

/// Maximum UTF-8 text byte length pushed eagerly inside [`v1::ClipboardOffer`] (`ADR-0005`).
pub const EAGER_CLIPBOARD_TEXT_MAX_BYTES: usize = 64 * 1024;

/// Maximum reassembled clipboard image byte size (16 MiB per `ADR-0005` and `FR-CLIP-002`).
pub const MAX_CLIPBOARD_IMAGE_BYTES: usize = 16 * 1024 * 1024;

/// Default chunk size (256 KiB) used for lazy clipboard image transfers.
pub const DEFAULT_CLIPBOARD_CHUNK_BYTES: usize = 256 * 1024;

/// Strict upper bound (2 MiB) for M4 Stream-4 Cast My Apps catalog and control frames.
pub const MAX_STREAM_FRAME_BYTES: usize = 2 * 1024 * 1024;

/// Supported peer operating system platforms (ergonomic serde-friendly enum).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DevicePlatform {
    Windows,
    Linux,
    Android,
}

impl From<DevicePlatform> for v1::DevicePlatform {
    fn from(value: DevicePlatform) -> Self {
        match value {
            DevicePlatform::Windows => Self::Windows,
            DevicePlatform::Linux => Self::Linux,
            DevicePlatform::Android => Self::Android,
        }
    }
}

impl TryFrom<v1::DevicePlatform> for DevicePlatform {
    type Error = FrameError;

    fn try_from(value: v1::DevicePlatform) -> Result<Self, Self::Error> {
        match value {
            v1::DevicePlatform::Windows => Ok(Self::Windows),
            v1::DevicePlatform::Linux => Ok(Self::Linux),
            v1::DevicePlatform::Android => Ok(Self::Android),
            v1::DevicePlatform::Unspecified => Err(FrameError::InvalidPayload(
                "unspecified device platform".to_owned(),
            )),
        }
    }
}

/// Feature capability flags advertised during the mTLS handshake.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    pub virtual_drive: bool,
    pub notifications: bool,
    pub clipboard_base: bool,
    pub clipboard_enhanced: bool,
    pub app_streaming: bool,
    pub quick_share: bool,
}

impl From<Capabilities> for v1::Capabilities {
    fn from(c: Capabilities) -> Self {
        Self {
            virtual_drive: c.virtual_drive,
            notifications: c.notifications,
            clipboard_base: c.clipboard_base,
            clipboard_enhanced: c.clipboard_enhanced,
            app_streaming: c.app_streaming,
            quick_share: c.quick_share,
        }
    }
}

impl From<v1::Capabilities> for Capabilities {
    fn from(c: v1::Capabilities) -> Self {
        Self {
            virtual_drive: c.virtual_drive,
            notifications: c.notifications,
            clipboard_base: c.clipboard_base,
            clipboard_enhanced: c.clipboard_enhanced,
            app_streaming: c.app_streaming,
            quick_share: c.quick_share,
        }
    }
}

/// Errors encountered while framing or decoding stream-0 control messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    /// Payload size exceeded [`MAX_CONTROL_FRAME_BYTES`].
    FrameTooLarge { len: usize, max: usize },
    /// Input buffer did not contain a complete length header or payload.
    Truncated { expected: usize, actual: usize },
    /// Trailing unconsumed bytes remained after decoding a single frame.
    TrailingBytes { extra: usize },
    /// Protobuf wire decoding or semantic validation failed.
    InvalidPayload(String),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FrameTooLarge { len, max } => {
                write!(f, "control frame size {len} exceeds maximum {max} bytes")
            }
            Self::Truncated { expected, actual } => {
                write!(
                    f,
                    "truncated frame: expected {expected} bytes, got {actual}"
                )
            }
            Self::TrailingBytes { extra } => {
                write!(f, "unexpected {extra} trailing bytes in control frame")
            }
            Self::InvalidPayload(msg) => write!(f, "invalid protobuf payload: {msg}"),
        }
    }
}

impl std::error::Error for FrameError {}

/// Negotiate the highest mutually supported protocol version between two peers.
#[must_use]
pub const fn negotiate_protocol_version(
    local_min: u32,
    local_max: u32,
    peer_min: u32,
    peer_max: u32,
) -> Option<u32> {
    if local_min > local_max || peer_min > peer_max {
        return None;
    }

    let highest = if local_max < peer_max {
        local_max
    } else {
        peer_max
    };
    let lowest = if local_min > peer_min {
        local_min
    } else {
        peer_min
    };

    if lowest <= highest {
        Some(highest)
    } else {
        None
    }
}

/// Encode a [`v1::ControlEnvelope`] with a 4-byte big-endian length prefix.
///
/// # Errors
/// Returns [`FrameError::FrameTooLarge`] if the encoded Protobuf exceeds
/// [`MAX_CONTROL_FRAME_BYTES`].
pub fn encode_control_frame(envelope: &v1::ControlEnvelope) -> Result<Vec<u8>, FrameError> {
    encode_bounded_frame(envelope, MAX_CONTROL_FRAME_BYTES)
}

/// Decode a single complete length-prefixed [`v1::ControlEnvelope`] frame.
///
/// # Errors
/// Returns [`FrameError`] if the frame is truncated, oversized, has trailing bytes,
/// or fails Protobuf decoding.
pub fn decode_control_frame(frame: &[u8]) -> Result<v1::ControlEnvelope, FrameError> {
    decode_bounded_frame(frame, MAX_CONTROL_FRAME_BYTES)
}

/// Try decoding one length-prefixed [`v1::ControlEnvelope`] from the front of a stream buffer.
///
/// Returns `Ok(None)` when more bytes are needed, or `Ok(Some((envelope, consumed_bytes)))`.
///
/// # Errors
/// Returns [`FrameError::FrameTooLarge`] or [`FrameError::InvalidPayload`] on malformed input.
pub fn try_decode_framed_prefix(
    buf: &[u8],
) -> Result<Option<(v1::ControlEnvelope, usize)>, FrameError> {
    try_decode_bounded_prefix(buf, MAX_CONTROL_FRAME_BYTES)
}

/// Encode a [`v1::VfsRequest`] with a 4-byte big-endian length prefix bounded by
/// [`MAX_VFS_FRAME_BYTES`].
///
/// # Errors
/// Returns [`FrameError::FrameTooLarge`] if the encoded Protobuf exceeds [`MAX_VFS_FRAME_BYTES`].
pub fn encode_vfs_request(req: &v1::VfsRequest) -> Result<Vec<u8>, FrameError> {
    encode_bounded_frame(req, MAX_VFS_FRAME_BYTES)
}

/// Decode a single complete length-prefixed [`v1::VfsRequest`] frame.
///
/// # Errors
/// Returns [`FrameError`] if the frame is truncated, oversized, has trailing bytes, or malformed.
pub fn decode_vfs_request(frame: &[u8]) -> Result<v1::VfsRequest, FrameError> {
    decode_bounded_frame(frame, MAX_VFS_FRAME_BYTES)
}

/// Encode a [`v1::VfsResponse`] with a 4-byte big-endian length prefix bounded by
/// [`MAX_VFS_FRAME_BYTES`].
///
/// # Errors
/// Returns [`FrameError::FrameTooLarge`] if the encoded Protobuf exceeds [`MAX_VFS_FRAME_BYTES`].
pub fn encode_vfs_response(resp: &v1::VfsResponse) -> Result<Vec<u8>, FrameError> {
    encode_bounded_frame(resp, MAX_VFS_FRAME_BYTES)
}

/// Decode a single complete length-prefixed [`v1::VfsResponse`] frame.
///
/// # Errors
/// Returns [`FrameError`] if the frame is truncated, oversized, has trailing bytes, or malformed.
pub fn decode_vfs_response(frame: &[u8]) -> Result<v1::VfsResponse, FrameError> {
    decode_bounded_frame(frame, MAX_VFS_FRAME_BYTES)
}

/// Encode a [`v1::HubEnvelope`] with a 4-byte big-endian length prefix bounded by
/// [`MAX_HUB_FRAME_BYTES`].
///
/// # Errors
/// Returns [`FrameError::FrameTooLarge`] if the encoded Protobuf exceeds [`MAX_HUB_FRAME_BYTES`].
pub fn encode_hub_frame(envelope: &v1::HubEnvelope) -> Result<Vec<u8>, FrameError> {
    encode_bounded_frame(envelope, MAX_HUB_FRAME_BYTES)
}

/// Decode a single complete length-prefixed [`v1::HubEnvelope`] frame.
///
/// # Errors
/// Returns [`FrameError`] if the frame is truncated, oversized, has trailing bytes, or malformed.
pub fn decode_hub_frame(frame: &[u8]) -> Result<v1::HubEnvelope, FrameError> {
    decode_bounded_frame(frame, MAX_HUB_FRAME_BYTES)
}

/// Try decoding one length-prefixed [`v1::HubEnvelope`] from the front of a stream buffer.
///
/// # Errors
/// Returns [`FrameError::FrameTooLarge`] or [`FrameError::InvalidPayload`] on malformed input.
pub fn try_decode_hub_prefix(buf: &[u8]) -> Result<Option<(v1::HubEnvelope, usize)>, FrameError> {
    try_decode_bounded_prefix(buf, MAX_HUB_FRAME_BYTES)
}

/// Encode a [`v1::NotificationEnvelope`] with a 4-byte big-endian length prefix bounded by
/// [`MAX_NOTIFICATION_FRAME_BYTES`].
///
/// # Errors
/// Returns [`FrameError::FrameTooLarge`] if the encoded Protobuf exceeds
/// [`MAX_NOTIFICATION_FRAME_BYTES`].
pub fn encode_notification_frame(
    envelope: &v1::NotificationEnvelope,
) -> Result<Vec<u8>, FrameError> {
    encode_bounded_frame(envelope, MAX_NOTIFICATION_FRAME_BYTES)
}

/// Decode a single complete length-prefixed [`v1::NotificationEnvelope`] frame.
///
/// # Errors
/// Returns [`FrameError`] if the frame is truncated, oversized, has trailing bytes, or malformed.
pub fn decode_notification_frame(frame: &[u8]) -> Result<v1::NotificationEnvelope, FrameError> {
    decode_bounded_frame(frame, MAX_NOTIFICATION_FRAME_BYTES)
}

/// Try decoding one length-prefixed [`v1::NotificationEnvelope`] from the front of a stream buffer.
///
/// # Errors
/// Returns [`FrameError::FrameTooLarge`] or [`FrameError::InvalidPayload`] on malformed input.
pub fn try_decode_notification_prefix(
    buf: &[u8],
) -> Result<Option<(v1::NotificationEnvelope, usize)>, FrameError> {
    try_decode_bounded_prefix(buf, MAX_NOTIFICATION_FRAME_BYTES)
}

/// Encode a [`v1::ClipboardEnvelope`] with a 4-byte big-endian length prefix bounded by
/// [`MAX_CLIPBOARD_FRAME_BYTES`].
///
/// # Errors
/// Returns [`FrameError::FrameTooLarge`] if the encoded Protobuf exceeds
/// [`MAX_CLIPBOARD_FRAME_BYTES`].
pub fn encode_clipboard_frame(envelope: &v1::ClipboardEnvelope) -> Result<Vec<u8>, FrameError> {
    encode_bounded_frame(envelope, MAX_CLIPBOARD_FRAME_BYTES)
}

/// Decode a single complete length-prefixed [`v1::ClipboardEnvelope`] frame.
///
/// # Errors
/// Returns [`FrameError`] if the frame is truncated, oversized, has trailing bytes, or malformed.
pub fn decode_clipboard_frame(frame: &[u8]) -> Result<v1::ClipboardEnvelope, FrameError> {
    decode_bounded_frame(frame, MAX_CLIPBOARD_FRAME_BYTES)
}

/// Try decoding one length-prefixed [`v1::ClipboardEnvelope`] from the front of a stream buffer.
///
/// # Errors
/// Returns [`FrameError::FrameTooLarge`] or [`FrameError::InvalidPayload`] on malformed input.
pub fn try_decode_clipboard_prefix(
    buf: &[u8],
) -> Result<Option<(v1::ClipboardEnvelope, usize)>, FrameError> {
    try_decode_bounded_prefix(buf, MAX_CLIPBOARD_FRAME_BYTES)
}

/// Encode a [`v1::StreamEnvelope`] with a 4-byte big-endian length prefix bounded by
/// [`MAX_STREAM_FRAME_BYTES`].
///
/// # Errors
/// Returns [`FrameError::FrameTooLarge`] if the encoded Protobuf exceeds
/// [`MAX_STREAM_FRAME_BYTES`].
pub fn encode_stream_frame(envelope: &v1::StreamEnvelope) -> Result<Vec<u8>, FrameError> {
    encode_bounded_frame(envelope, MAX_STREAM_FRAME_BYTES)
}

/// Decode a single complete length-prefixed [`v1::StreamEnvelope`] frame.
///
/// # Errors
/// Returns [`FrameError`] if the frame is truncated, oversized, has trailing bytes, or malformed.
pub fn decode_stream_frame(frame: &[u8]) -> Result<v1::StreamEnvelope, FrameError> {
    decode_bounded_frame(frame, MAX_STREAM_FRAME_BYTES)
}

/// Try decoding one length-prefixed [`v1::StreamEnvelope`] from the front of a stream buffer.
///
/// # Errors
/// Returns [`FrameError::FrameTooLarge`] or [`FrameError::InvalidPayload`] on malformed input.
pub fn try_decode_stream_prefix(
    buf: &[u8],
) -> Result<Option<(v1::StreamEnvelope, usize)>, FrameError> {
    try_decode_bounded_prefix(buf, MAX_STREAM_FRAME_BYTES)
}

fn encode_bounded_frame<M: Message>(message: &M, max_bytes: usize) -> Result<Vec<u8>, FrameError> {
    let payload_len = message.encoded_len();
    if payload_len > max_bytes {
        return Err(FrameError::FrameTooLarge {
            len: payload_len,
            max: max_bytes,
        });
    }

    let len_u32 = u32::try_from(payload_len).map_err(|_| FrameError::FrameTooLarge {
        len: payload_len,
        max: max_bytes,
    })?;

    let mut out = Vec::with_capacity(4 + payload_len);
    out.extend_from_slice(&len_u32.to_be_bytes());
    message
        .encode(&mut out)
        .map_err(|err| FrameError::InvalidPayload(err.to_string()))?;
    Ok(out)
}

fn decode_bounded_frame<M: Message + Default>(
    frame: &[u8],
    max_bytes: usize,
) -> Result<M, FrameError> {
    if frame.len() < 4 {
        return Err(FrameError::Truncated {
            expected: 4,
            actual: frame.len(),
        });
    }
    let payload_len = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if payload_len > max_bytes {
        return Err(FrameError::FrameTooLarge {
            len: payload_len,
            max: max_bytes,
        });
    }
    let expected = 4 + payload_len;
    if frame.len() < expected {
        return Err(FrameError::Truncated {
            expected,
            actual: frame.len(),
        });
    }
    if frame.len() > expected {
        return Err(FrameError::TrailingBytes {
            extra: frame.len() - expected,
        });
    }

    M::decode(&frame[4..expected]).map_err(|err| FrameError::InvalidPayload(err.to_string()))
}

fn try_decode_bounded_prefix<M: Message + Default>(
    buf: &[u8],
    max_bytes: usize,
) -> Result<Option<(M, usize)>, FrameError> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let payload_len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if payload_len > max_bytes {
        return Err(FrameError::FrameTooLarge {
            len: payload_len,
            max: max_bytes,
        });
    }
    let total = 4 + payload_len;
    if buf.len() < total {
        return Ok(None);
    }
    let envelope =
        M::decode(&buf[4..total]).map_err(|err| FrameError::InvalidPayload(err.to_string()))?;
    Ok(Some((envelope, total)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::control_envelope::Payload;

    #[test]
    fn negotiates_matching_protocol_version() {
        assert_eq!(
            negotiate_protocol_version(MIN_SUPPORTED_PROTOCOL_VERSION, PROTOCOL_VERSION, 1, 1),
            Some(1)
        );
    }

    #[test]
    fn negotiates_highest_overlapping_version() {
        assert_eq!(negotiate_protocol_version(1, 3, 2, 4), Some(3));
    }

    #[test]
    fn rejects_disjoint_or_invalid_ranges() {
        assert_eq!(negotiate_protocol_version(1, 1, 2, 3), None);
        assert_eq!(negotiate_protocol_version(3, 1, 1, 3), None);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn roundtrips_all_m1_control_envelopes() {
        let caps = Capabilities {
            virtual_drive: true,
            notifications: true,
            clipboard_base: true,
            clipboard_enhanced: false,
            app_streaming: false,
            quick_share: true,
        };

        let samples = vec![
            v1::ControlEnvelope {
                seq: 1,
                payload: Some(Payload::Hello(v1::Hello {
                    protocol_version: PROTOCOL_VERSION,
                    min_supported_version: MIN_SUPPORTED_PROTOCOL_VERSION,
                    device_id: "dev-desktop-01".to_owned(),
                    display_name: "Workstation".to_owned(),
                    platform: v1::DevicePlatform::from(DevicePlatform::Linux) as i32,
                    capabilities: Some(caps.into()),
                })),
            },
            v1::ControlEnvelope {
                seq: 2,
                payload: Some(Payload::HelloAck(v1::HelloAck {
                    negotiated_version: PROTOCOL_VERSION,
                    device_id: "dev-pixel-01".to_owned(),
                    display_name: "Pixel 10 Pro".to_owned(),
                    platform: v1::DevicePlatform::from(DevicePlatform::Android) as i32,
                    capabilities: Some(caps.into()),
                    accepted: true,
                    reject_reason: String::new(),
                })),
            },
            v1::ControlEnvelope {
                seq: 3,
                payload: Some(Payload::Heartbeat(v1::Heartbeat {
                    monotonic_ms: 123_456,
                    seq: 7,
                })),
            },
            v1::ControlEnvelope {
                seq: 4,
                payload: Some(Payload::FeatureToggle(v1::FeatureToggle {
                    feature: v1::FeatureKind::VirtualDrive as i32,
                    enabled: true,
                })),
            },
            v1::ControlEnvelope {
                seq: 5,
                payload: Some(Payload::Unpair(v1::Unpair {
                    reason: "user_revoked".to_owned(),
                })),
            },
            v1::ControlEnvelope {
                seq: 6,
                payload: Some(Payload::AdbEndpointHint(v1::AdbEndpointHint {
                    host: "192.168.1.42".to_owned(),
                    connect_port: 39481,
                    pairing_port: 0,
                    wireless_debugging_enabled: true,
                })),
            },
            v1::ControlEnvelope {
                seq: 7,
                payload: Some(Payload::PairingRequest(v1::PairingRequest {
                    device_id: "dev-desktop-01".to_owned(),
                    display_name: "Workstation".to_owned(),
                    platform: v1::DevicePlatform::Windows as i32,
                    ed25519_public_key: vec![0xAA; 32],
                    x25519_ephemeral_public_key: vec![0xBB; 32],
                    nonce: vec![0xCC; 16],
                })),
            },
            v1::ControlEnvelope {
                seq: 8,
                payload: Some(Payload::PairingResponse(v1::PairingResponse {
                    device_id: "dev-pixel-01".to_owned(),
                    display_name: "Pixel 10 Pro".to_owned(),
                    platform: v1::DevicePlatform::Android as i32,
                    ed25519_public_key: vec![0x11; 32],
                    x25519_ephemeral_public_key: vec![0x22; 32],
                    nonce: vec![0x33; 16],
                    accepted: true,
                })),
            },
            v1::ControlEnvelope {
                seq: 9,
                payload: Some(Payload::PairingConfirm(v1::PairingConfirm {
                    sas_matched: true,
                    transcript_mac: vec![0x99; 32],
                })),
            },
            v1::ControlEnvelope {
                seq: 10,
                payload: Some(Payload::Error(v1::ErrorFrame {
                    code: v1::ErrorCode::UnauthorizedPeer as i32,
                    message: "unpaired certificate".to_owned(),
                })),
            },
        ];

        for env in samples {
            let framed = encode_control_frame(&env).expect("encode control frame");
            let decoded = decode_control_frame(&framed).expect("decode control frame");
            assert_eq!(env, decoded);
        }
    }

    #[test]
    fn rejects_oversized_truncated_and_corrupted_frames() {
        // Oversized outbound payload
        let huge = v1::ControlEnvelope {
            seq: 1,
            payload: Some(Payload::Unpair(v1::Unpair {
                reason: "x".repeat(MAX_CONTROL_FRAME_BYTES + 128),
            })),
        };
        assert!(matches!(
            encode_control_frame(&huge),
            Err(FrameError::FrameTooLarge { .. })
        ));

        // Oversized inbound header (DoS attempt)
        let bad_len = u32::try_from(MAX_CONTROL_FRAME_BYTES).expect("fits in u32") + 1;
        let bad_header = bad_len.to_be_bytes();
        assert!(matches!(
            decode_control_frame(&bad_header),
            Err(FrameError::FrameTooLarge { .. })
        ));
        assert!(matches!(
            try_decode_framed_prefix(&bad_header),
            Err(FrameError::FrameTooLarge { .. })
        ));

        // Truncated header & payload
        assert!(matches!(
            decode_control_frame(&[0, 0]),
            Err(FrameError::Truncated { .. })
        ));
        assert!(matches!(
            decode_control_frame(&[0, 0, 0, 10, 1, 2]),
            Err(FrameError::Truncated { .. })
        ));

        // Invalid wire bytes inside framed payload
        let invalid = [0, 0, 0, 2, 0xFF, 0xFF];
        assert!(matches!(
            decode_control_frame(&invalid),
            Err(FrameError::InvalidPayload(_))
        ));
    }

    #[test]
    fn decodes_back_to_back_streamed_frames() {
        let first = v1::ControlEnvelope {
            seq: 1,
            payload: Some(Payload::Heartbeat(v1::Heartbeat {
                monotonic_ms: 10,
                seq: 1,
            })),
        };
        let second = v1::ControlEnvelope {
            seq: 2,
            payload: Some(Payload::Heartbeat(v1::Heartbeat {
                monotonic_ms: 20,
                seq: 2,
            })),
        };

        let mut stream = encode_control_frame(&first).expect("encode first");
        stream.extend_from_slice(&encode_control_frame(&second).expect("encode second"));

        // Partial prefix returns None
        assert_eq!(
            try_decode_framed_prefix(&stream[..3]).expect("prefix"),
            None
        );

        let (dec1, n1) = try_decode_framed_prefix(&stream)
            .expect("decode 1")
            .expect("some 1");
        assert_eq!(dec1, first);

        let (dec2, n2) = try_decode_framed_prefix(&stream[n1..])
            .expect("decode 2")
            .expect("some 2");
        assert_eq!(dec2, second);
        assert_eq!(n1 + n2, stream.len());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn roundtrips_all_m2_vfs_requests_responses_and_watch_events() {
        use crate::v1::vfs_request::Op;
        use crate::v1::vfs_response::Result as VfsResult;

        let sample_entry = v1::FileEntry {
            name: "IMG_001.jpg".to_owned(),
            path: "DCIM/Camera/IMG_001.jpg".to_owned(),
            kind: v1::FileKind::Regular as i32,
            size: 4_194_304,
            modified_unix_ns: 1_700_000_000_000_000_000,
            created_unix_ns: 1_700_000_000_000_000_000,
            mode: 0o644,
            read_only: false,
            mime_type: "image/jpeg".to_owned(),
        };

        let requests = vec![
            v1::VfsRequest {
                request_id: 1,
                op: Some(Op::Stat(v1::StatRequest {
                    path: "DCIM/Camera/IMG_001.jpg".to_owned(),
                })),
            },
            v1::VfsRequest {
                request_id: 2,
                op: Some(Op::ReadDir(v1::ReadDirRequest {
                    path: "DCIM/Camera".to_owned(),
                    max_entries: 500,
                })),
            },
            v1::VfsRequest {
                request_id: 3,
                op: Some(Op::ReadRange(v1::ReadRangeRequest {
                    path: "DCIM/Camera/IMG_001.jpg".to_owned(),
                    offset: 1024,
                    length: 262_144,
                })),
            },
            v1::VfsRequest {
                request_id: 4,
                op: Some(Op::WriteRange(v1::WriteRangeRequest {
                    path: "Documents/notes.txt".to_owned(),
                    offset: 0,
                    data: b"hello pixel".to_vec(),
                    truncate_after: true,
                })),
            },
            v1::VfsRequest {
                request_id: 5,
                op: Some(Op::CreateFile(v1::CreateFileRequest {
                    path: "Documents/new.txt".to_owned(),
                    exclusive: true,
                    mode: 0o644,
                })),
            },
            v1::VfsRequest {
                request_id: 6,
                op: Some(Op::Truncate(v1::TruncateRequest {
                    path: "Documents/new.txt".to_owned(),
                    size: 128,
                })),
            },
            v1::VfsRequest {
                request_id: 7,
                op: Some(Op::Rename(v1::RenameRequest {
                    from_path: "Documents/new.txt".to_owned(),
                    to_path: "Documents/renamed.txt".to_owned(),
                    replace_existing: true,
                })),
            },
            v1::VfsRequest {
                request_id: 8,
                op: Some(Op::Unlink(v1::UnlinkRequest {
                    path: "Documents/renamed.txt".to_owned(),
                })),
            },
            v1::VfsRequest {
                request_id: 9,
                op: Some(Op::Mkdir(v1::MkdirRequest {
                    path: "Documents/Sub".to_owned(),
                    mode: 0o755,
                })),
            },
            v1::VfsRequest {
                request_id: 10,
                op: Some(Op::Rmdir(v1::RmdirRequest {
                    path: "Documents/Sub".to_owned(),
                })),
            },
            v1::VfsRequest {
                request_id: 11,
                op: Some(Op::ThumbnailGet(v1::ThumbnailGetRequest {
                    path: "DCIM/Camera/IMG_001.jpg".to_owned(),
                    max_edge_px: 256,
                })),
            },
            v1::VfsRequest {
                request_id: 12,
                op: Some(Op::ListRecentMedia(v1::ListRecentMediaRequest {
                    limit: 24,
                })),
            },
            v1::VfsRequest {
                request_id: 13,
                op: Some(Op::StatFs(v1::StatFsRequest {})),
            },
        ];

        for req in requests {
            let framed = encode_vfs_request(&req).expect("encode vfs request");
            let decoded = decode_vfs_request(&framed).expect("decode vfs request");
            assert_eq!(req, decoded);
        }

        let ok_status = Some(v1::VfsStatus {
            code: v1::VfsErrorCode::Ok as i32,
            message: String::new(),
        });

        let responses = vec![
            v1::VfsResponse {
                request_id: 1,
                status: ok_status.clone(),
                result: Some(VfsResult::Stat(v1::StatResponse {
                    entry: Some(sample_entry.clone()),
                })),
            },
            v1::VfsResponse {
                request_id: 2,
                status: ok_status.clone(),
                result: Some(VfsResult::ReadDir(v1::ReadDirResponse {
                    entries: vec![sample_entry.clone()],
                })),
            },
            v1::VfsResponse {
                request_id: 3,
                status: ok_status.clone(),
                result: Some(VfsResult::ReadRange(v1::ReadRangeResponse {
                    data: vec![0xAB; 512 * 1024],
                    eof: false,
                })),
            },
            v1::VfsResponse {
                request_id: 4,
                status: ok_status.clone(),
                result: Some(VfsResult::WriteRange(v1::WriteRangeResponse {
                    bytes_written: 11,
                    new_size: 11,
                })),
            },
            v1::VfsResponse {
                request_id: 11,
                status: ok_status.clone(),
                result: Some(VfsResult::ThumbnailGet(v1::ThumbnailGetResponse {
                    data: vec![0xFF, 0xD8, 0xFF, 0xD9],
                    mime_type: "image/jpeg".to_owned(),
                    width: 256,
                    height: 192,
                })),
            },
            v1::VfsResponse {
                request_id: 12,
                status: ok_status.clone(),
                result: Some(VfsResult::ListRecentMedia(v1::ListRecentMediaResponse {
                    items: vec![sample_entry],
                })),
            },
            v1::VfsResponse {
                request_id: 13,
                status: ok_status,
                result: Some(VfsResult::StatFs(v1::StatFsResponse {
                    total_bytes: 256_000_000_000,
                    free_bytes: 120_000_000_000,
                    available_bytes: 118_000_000_000,
                    volume_label: "Google Pixel".to_owned(),
                })),
            },
        ];

        for resp in responses {
            let framed = encode_vfs_response(&resp).expect("encode vfs response");
            let decoded = decode_vfs_response(&framed).expect("decode vfs response");
            assert_eq!(resp, decoded);
        }

        // Push FsWatchEvent on stream-0 ControlEnvelope
        let watch = v1::ControlEnvelope {
            seq: 42,
            payload: Some(Payload::FsWatchEvent(v1::FsWatchEvent {
                seq: 9,
                kind: v1::FsWatchKind::Created as i32,
                path: "DCIM/Camera/IMG_002.jpg".to_owned(),
                old_path: String::new(),
                observed_unix_ns: 1_700_000_001_000_000_000,
            })),
        };
        let framed_watch = encode_control_frame(&watch).expect("encode watch");
        assert_eq!(
            decode_control_frame(&framed_watch).expect("decode watch"),
            watch
        );

        // Oversized VFS frame rejected before allocation
        let oversized = v1::VfsResponse {
            request_id: 99,
            status: None,
            result: Some(VfsResult::ReadRange(v1::ReadRangeResponse {
                data: vec![0u8; MAX_VFS_FRAME_BYTES + 64],
                eof: true,
            })),
        };
        assert!(matches!(
            encode_vfs_response(&oversized),
            Err(FrameError::FrameTooLarge { .. })
        ));
        let bad_hdr = (u32::try_from(MAX_VFS_FRAME_BYTES).expect("u32") + 1).to_be_bytes();
        assert!(matches!(
            decode_vfs_response(&bad_hdr),
            Err(FrameError::FrameTooLarge { .. })
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn roundtrips_all_m3_hub_notification_and_clipboard_envelopes() {
        use crate::v1::clipboard_envelope::Payload as ClipPayload;
        use crate::v1::hub_envelope::Payload as HubPayload;
        use crate::v1::notification_envelope::Payload as NotifPayload;

        let hub_samples = vec![
            v1::HubEnvelope {
                seq: 1,
                payload: Some(HubPayload::BatteryStatus(v1::BatteryStatus {
                    percent: 87,
                    charging: true,
                    power_save_mode: false,
                    observed_unix_ms: 1_760_000_000_000,
                })),
            },
            v1::HubEnvelope {
                seq: 2,
                payload: Some(HubPayload::NetworkStatus(v1::NetworkStatus {
                    kind: v1::NetworkKind::Wifi as i32,
                    signal_bars: 4,
                    transport_label: "Wi-Fi 6 · 866 Mbps".to_owned(),
                    link_speed_mbps: 866,
                    usb_connected: false,
                })),
            },
            v1::HubEnvelope {
                seq: 3,
                payload: Some(HubPayload::DndState(v1::DndState {
                    enabled: true,
                    origin_device_id: "dev-pixel-01".to_owned(),
                    updated_unix_ms: 1_760_000_001_000,
                })),
            },
            v1::HubEnvelope {
                seq: 4,
                payload: Some(HubPayload::DndSet(v1::DndSetRequest {
                    enabled: false,
                    origin_device_id: "dev-desktop-01".to_owned(),
                })),
            },
            v1::HubEnvelope {
                seq: 5,
                payload: Some(HubPayload::RingPhone(v1::RingPhoneRequest {
                    active: true,
                    max_duration_secs: 60,
                })),
            },
            v1::HubEnvelope {
                seq: 6,
                payload: Some(HubPayload::RingPhoneAck(v1::RingPhoneAck {
                    active: true,
                    accepted: true,
                    message: "ringing".to_owned(),
                })),
            },
            v1::HubEnvelope {
                seq: 7,
                payload: Some(HubPayload::ContinueOn(v1::ContinueOnState {
                    package_name: "com.android.chrome".to_owned(),
                    app_label: "Chrome".to_owned(),
                    title: "gbridge Docs".to_owned(),
                    url: "https://example.invalid/docs".to_owned(),
                    observed_unix_ms: 1_760_000_002_000,
                })),
            },
        ];

        let mut hub_stream = Vec::new();
        for env in &hub_samples {
            let framed = encode_hub_frame(env).expect("encode hub frame");
            assert_eq!(&decode_hub_frame(&framed).expect("decode hub frame"), env);
            hub_stream.extend_from_slice(&framed);
        }
        let mut cursor = 0;
        for expected in &hub_samples {
            let (decoded, used) = try_decode_hub_prefix(&hub_stream[cursor..])
                .expect("decode hub prefix")
                .expect("complete hub frame");
            assert_eq!(&decoded, expected);
            cursor += used;
        }
        assert_eq!(cursor, hub_stream.len());

        let sample_item = v1::NotificationItem {
            key: "0|com.whatsapp|42|null|10234".to_owned(),
            package_name: "com.whatsapp".to_owned(),
            app_label: "WhatsApp".to_owned(),
            title: "Alex".to_owned(),
            body: "Your verification code is 482917".to_owned(),
            posted_unix_ms: 1_760_000_003_000,
            ongoing: false,
            silent: false,
            category: "msg".to_owned(),
            actions: vec![v1::NotificationAction {
                action_id: "reply-0".to_owned(),
                label: "Reply".to_owned(),
                supports_inline_reply: true,
                reply_placeholder: "Message...".to_owned(),
            }],
            detected_otp: "482917".to_owned(),
        };

        let notif_samples = vec![
            v1::NotificationEnvelope {
                seq: 1,
                payload: Some(NotifPayload::Posted(v1::NotificationPosted {
                    item: Some(sample_item.clone()),
                })),
            },
            v1::NotificationEnvelope {
                seq: 2,
                payload: Some(NotifPayload::Updated(v1::NotificationUpdated {
                    item: Some(sample_item),
                })),
            },
            v1::NotificationEnvelope {
                seq: 3,
                payload: Some(NotifPayload::Removed(v1::NotificationRemoved {
                    key: "0|com.whatsapp|42|null|10234".to_owned(),
                    reason: "user_dismissed".to_owned(),
                })),
            },
            v1::NotificationEnvelope {
                seq: 4,
                payload: Some(NotifPayload::InlineReply(v1::InlineReplyRequest {
                    request_id: 9,
                    notification_key: "0|com.whatsapp|42|null|10234".to_owned(),
                    action_id: "reply-0".to_owned(),
                    reply_text: "On my way!".to_owned(),
                })),
            },
            v1::NotificationEnvelope {
                seq: 5,
                payload: Some(NotifPayload::InlineReplyAck(v1::InlineReplyAck {
                    request_id: 9,
                    notification_key: "0|com.whatsapp|42|null|10234".to_owned(),
                    accepted: true,
                    error_message: String::new(),
                })),
            },
            v1::NotificationEnvelope {
                seq: 6,
                payload: Some(NotifPayload::ActionInvoke(v1::NotificationActionInvoke {
                    request_id: 10,
                    notification_key: "0|com.whatsapp|42|null|10234".to_owned(),
                    action_id: "mark-read".to_owned(),
                })),
            },
            v1::NotificationEnvelope {
                seq: 7,
                payload: Some(NotifPayload::Dismiss(v1::NotificationDismiss {
                    notification_key: "0|com.whatsapp|42|null|10234".to_owned(),
                    origin_device_id: "dev-desktop-01".to_owned(),
                })),
            },
        ];

        for env in &notif_samples {
            let framed = encode_notification_frame(env).expect("encode notif frame");
            assert_eq!(
                &decode_notification_frame(&framed).expect("decode notif frame"),
                env
            );
            let (prefixed, used) = try_decode_notification_prefix(&framed)
                .expect("prefix notif")
                .expect("complete notif");
            assert_eq!(&prefixed, env);
            assert_eq!(used, framed.len());
        }

        let clip_samples = vec![
            v1::ClipboardEnvelope {
                seq: 1,
                payload: Some(ClipPayload::Offer(v1::ClipboardOffer {
                    offer_id: "offer-01".to_owned(),
                    origin_device_id: "dev-pixel-01".to_owned(),
                    origin_seq: 11,
                    content_sha256: vec![0x42; 32],
                    kind: v1::ClipboardContentKind::Text as i32,
                    mime_type: "text/plain;charset=utf-8".to_owned(),
                    byte_size: 11,
                    inline_payload: b"hello world".to_vec(),
                    created_unix_ms: 1_760_000_004_000,
                })),
            },
            v1::ClipboardEnvelope {
                seq: 2,
                payload: Some(ClipPayload::Fetch(v1::ClipboardFetchRequest {
                    offer_id: "offer-img-02".to_owned(),
                    content_sha256: vec![0x77; 32],
                    offset: 0,
                    max_chunk_bytes: u32::try_from(DEFAULT_CLIPBOARD_CHUNK_BYTES).expect("u32"),
                })),
            },
            v1::ClipboardEnvelope {
                seq: 3,
                payload: Some(ClipPayload::Chunk(v1::ClipboardChunk {
                    offer_id: "offer-img-02".to_owned(),
                    offset: 0,
                    data: vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A],
                    eof: true,
                })),
            },
            v1::ClipboardEnvelope {
                seq: 4,
                payload: Some(ClipPayload::Ack(v1::ClipboardAck {
                    offer_id: "offer-01".to_owned(),
                    accepted: true,
                    reason: "applied".to_owned(),
                })),
            },
            v1::ClipboardEnvelope {
                seq: 5,
                payload: Some(ClipPayload::PauseState(v1::ClipboardPauseState {
                    paused: true,
                    origin_device_id: "dev-desktop-01".to_owned(),
                })),
            },
        ];

        for env in &clip_samples {
            let framed = encode_clipboard_frame(env).expect("encode clipboard frame");
            assert_eq!(
                &decode_clipboard_frame(&framed).expect("decode clipboard frame"),
                env
            );
            let (prefixed, used) = try_decode_clipboard_prefix(&framed)
                .expect("prefix clip")
                .expect("complete clip");
            assert_eq!(&prefixed, env);
            assert_eq!(used, framed.len());
        }

        // Oversized M3 frame headers rejected before allocation
        let bad_hub = (u32::try_from(MAX_HUB_FRAME_BYTES).expect("u32") + 1).to_be_bytes();
        assert!(matches!(
            decode_hub_frame(&bad_hub),
            Err(FrameError::FrameTooLarge { .. })
        ));
        let bad_notif =
            (u32::try_from(MAX_NOTIFICATION_FRAME_BYTES).expect("u32") + 1).to_be_bytes();
        assert!(matches!(
            decode_notification_frame(&bad_notif),
            Err(FrameError::FrameTooLarge { .. })
        ));
        let bad_clip = (u32::try_from(MAX_CLIPBOARD_FRAME_BYTES).expect("u32") + 1).to_be_bytes();
        assert!(matches!(
            decode_clipboard_frame(&bad_clip),
            Err(FrameError::FrameTooLarge { .. })
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn roundtrips_all_m4_stream_envelopes_and_rejects_oversized_headers() {
        use crate::v1::stream_envelope::Payload as StreamPayload;

        let sample_app = v1::AppCatalogItem {
            package_name: "com.whatsapp".to_owned(),
            label: "WhatsApp".to_owned(),
            icon_png: vec![0x89, 0x50, 0x4E, 0x47],
            pinned: true,
            last_launched_unix_ms: 1_760_000_000_000,
            supports_resizable_display: true,
        };

        let samples = vec![
            v1::StreamEnvelope {
                seq: 1,
                payload: Some(StreamPayload::CatalogSync(v1::AppCatalogSync {
                    apps: vec![sample_app.clone()],
                    generated_unix_ms: 1_760_000_000_000,
                })),
            },
            v1::StreamEnvelope {
                seq: 2,
                payload: Some(StreamPayload::CatalogDelta(v1::AppCatalogDelta {
                    upserted: vec![sample_app],
                    removed_packages: vec!["com.example.old".to_owned()],
                })),
            },
            v1::StreamEnvelope {
                seq: 3,
                payload: Some(StreamPayload::LaunchApp(v1::LaunchAppRequest {
                    request_id: 1,
                    package_name: "com.whatsapp".to_owned(),
                    width_px: 540,
                    height_px: 1080,
                    dpi: 320,
                    preferred_codec: v1::VideoCodec::H265 as i32,
                    max_fps: 60,
                    bitrate_kbps: 8_000,
                    audio_enabled: true,
                })),
            },
            v1::StreamEnvelope {
                seq: 4,
                payload: Some(StreamPayload::MirrorPhone(v1::MirrorPhoneRequest {
                    request_id: 2,
                    turn_phone_screen_off: true,
                    preferred_codec: v1::VideoCodec::H265 as i32,
                    max_fps: 60,
                    bitrate_kbps: 12_000,
                    audio_enabled: true,
                })),
            },
            v1::StreamEnvelope {
                seq: 5,
                payload: Some(StreamPayload::LaunchAck(v1::LaunchAppAck {
                    request_id: 1,
                    session_id: "sess-1".to_owned(),
                    display_id: 2,
                    accepted: true,
                    negotiated_codec: v1::VideoCodec::H265 as i32,
                    error_message: String::new(),
                })),
            },
            v1::StreamEnvelope {
                seq: 6,
                payload: Some(StreamPayload::ResizeDisplay(v1::ResizeDisplayRequest {
                    session_id: "sess-1".to_owned(),
                    width_px: 900,
                    height_px: 1200,
                    dpi: 320,
                })),
            },
            v1::StreamEnvelope {
                seq: 7,
                payload: Some(StreamPayload::PauseVideo(v1::PauseVideoRequest {
                    session_id: "sess-1".to_owned(),
                    paused: true,
                })),
            },
            v1::StreamEnvelope {
                seq: 8,
                payload: Some(StreamPayload::AudioControl(v1::AudioControlRequest {
                    session_id: "sess-1".to_owned(),
                    muted: false,
                    volume_percent: 80,
                    mic_forwarding: false,
                })),
            },
            v1::StreamEnvelope {
                seq: 9,
                payload: Some(StreamPayload::InputEvent(v1::StreamInputEvent {
                    session_id: "sess-1".to_owned(),
                    kind: v1::StreamInputKind::TextUtf8 as i32,
                    x_px: 0,
                    y_px: 0,
                    delta_x: 0,
                    delta_y: 0,
                    key_code: 0,
                    meta_state: 0,
                    text_utf8: "Grüße aus München!".to_owned(),
                })),
            },
            v1::StreamEnvelope {
                seq: 10,
                payload: Some(StreamPayload::CloseStream(v1::CloseStreamRequest {
                    session_id: "sess-1".to_owned(),
                    reason: "user_closed".to_owned(),
                })),
            },
            v1::StreamEnvelope {
                seq: 11,
                payload: Some(StreamPayload::StateEvent(v1::StreamStateEvent {
                    session_id: "sess-1".to_owned(),
                    package_name: "com.bank.app".to_owned(),
                    state: v1::StreamSessionState::FlagSecureProtected as i32,
                    detail: "Protected content — view on your phone".to_owned(),
                    observed_unix_ms: 1_760_000_005_000,
                })),
            },
        ];

        for env in &samples {
            let framed = encode_stream_frame(env).expect("encode stream frame");
            assert_eq!(
                &decode_stream_frame(&framed).expect("decode stream frame"),
                env
            );
            let (prefixed, used) = try_decode_stream_prefix(&framed)
                .expect("prefix stream")
                .expect("complete stream");
            assert_eq!(&prefixed, env);
            assert_eq!(used, framed.len());
        }

        let bad_stream = (u32::try_from(MAX_STREAM_FRAME_BYTES).expect("u32") + 1).to_be_bytes();
        assert!(matches!(
            decode_stream_frame(&bad_stream),
            Err(FrameError::FrameTooLarge { .. })
        ));
    }
}
