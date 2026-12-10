//! QUIC Stream-1 (Phone Hub Telemetry/Controls) and Stream-2 (Notifications) transport helpers.

use gbridge_proto::{
    MAX_HUB_FRAME_BYTES, MAX_NOTIFICATION_FRAME_BYTES, decode_hub_frame, decode_notification_frame,
    encode_hub_frame, encode_notification_frame, v1,
};
use quinn::{RecvStream, SendStream};

use crate::error::HubError;

/// Write one length-prefixed [`v1::HubEnvelope`] onto QUIC Stream 1.
///
/// # Errors
/// Returns [`HubError::Frame`] or [`HubError::Transport`].
pub async fn send_hub_envelope(
    send: &mut SendStream,
    envelope: &v1::HubEnvelope,
) -> Result<(), HubError> {
    let bytes = encode_hub_frame(envelope)?;
    send.write_all(&bytes)
        .await
        .map_err(|err| HubError::Transport(err.to_string()))
}

/// Read one length-prefixed [`v1::HubEnvelope`] from QUIC Stream 1.
///
/// Returns `Ok(None)` on clean EOF before a frame header.
///
/// # Errors
/// Returns [`HubError::Frame`] or [`HubError::Transport`].
pub async fn recv_hub_envelope(recv: &mut RecvStream) -> Result<Option<v1::HubEnvelope>, HubError> {
    let Some(frame) = recv_bounded_raw(recv, MAX_HUB_FRAME_BYTES).await? else {
        return Ok(None);
    };
    decode_hub_frame(&frame).map(Some).map_err(HubError::from)
}

/// Write one length-prefixed [`v1::NotificationEnvelope`] onto QUIC Stream 2.
///
/// # Errors
/// Returns [`HubError::Frame`] or [`HubError::Transport`].
pub async fn send_notification_envelope(
    send: &mut SendStream,
    envelope: &v1::NotificationEnvelope,
) -> Result<(), HubError> {
    let bytes = encode_notification_frame(envelope)?;
    send.write_all(&bytes)
        .await
        .map_err(|err| HubError::Transport(err.to_string()))
}

/// Read one length-prefixed [`v1::NotificationEnvelope`] from QUIC Stream 2.
///
/// Returns `Ok(None)` on clean EOF before a frame header.
///
/// # Errors
/// Returns [`HubError::Frame`] or [`HubError::Transport`].
pub async fn recv_notification_envelope(
    recv: &mut RecvStream,
) -> Result<Option<v1::NotificationEnvelope>, HubError> {
    let Some(frame) = recv_bounded_raw(recv, MAX_NOTIFICATION_FRAME_BYTES).await? else {
        return Ok(None);
    };
    decode_notification_frame(&frame)
        .map(Some)
        .map_err(HubError::from)
}

async fn recv_bounded_raw(
    recv: &mut RecvStream,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, HubError> {
    let mut len_buf = [0u8; 4];
    match recv.read_exact(&mut len_buf).await {
        Ok(()) => {}
        Err(quinn::ReadExactError::FinishedEarly(0)) => return Ok(None),
        Err(err) => return Err(HubError::Transport(err.to_string())),
    }

    let payload_len = u32::from_be_bytes(len_buf) as usize;
    if payload_len > max_bytes {
        return Err(HubError::Frame(gbridge_proto::FrameError::FrameTooLarge {
            len: payload_len,
            max: max_bytes,
        }));
    }

    let mut frame = vec![0u8; 4 + payload_len];
    frame[..4].copy_from_slice(&len_buf);
    recv.read_exact(&mut frame[4..])
        .await
        .map_err(|err| HubError::Transport(err.to_string()))?;

    Ok(Some(frame))
}
