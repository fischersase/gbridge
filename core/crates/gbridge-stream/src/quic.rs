//! QUIC Stream-4 transport framing for `gbridge-stream`.

use gbridge_proto::{MAX_STREAM_FRAME_BYTES, decode_stream_frame, encode_stream_frame, v1};
use quinn::{RecvStream, SendStream};

use crate::error::StreamError;

/// Write one length-prefixed [`v1::StreamEnvelope`] onto QUIC Stream 4.
///
/// # Errors
/// Returns [`StreamError::Frame`] or [`StreamError::Transport`].
pub async fn send_stream_envelope(
    send: &mut SendStream,
    envelope: &v1::StreamEnvelope,
) -> Result<(), StreamError> {
    let bytes = encode_stream_frame(envelope)?;
    send.write_all(&bytes)
        .await
        .map_err(|err| StreamError::Transport(err.to_string()))
}

/// Read one length-prefixed [`v1::StreamEnvelope`] from QUIC Stream 4.
///
/// Returns `Ok(None)` on clean EOF before a frame header.
///
/// # Errors
/// Returns [`StreamError::Frame`] or [`StreamError::Transport`].
pub async fn recv_stream_envelope(
    recv: &mut RecvStream,
) -> Result<Option<v1::StreamEnvelope>, StreamError> {
    let mut len_buf = [0u8; 4];
    match recv.read_exact(&mut len_buf).await {
        Ok(()) => {}
        Err(quinn::ReadExactError::FinishedEarly(0)) => return Ok(None),
        Err(err) => return Err(StreamError::Transport(err.to_string())),
    }

    let payload_len = u32::from_be_bytes(len_buf) as usize;
    if payload_len > MAX_STREAM_FRAME_BYTES {
        return Err(StreamError::Frame(
            gbridge_proto::FrameError::FrameTooLarge {
                len: payload_len,
                max: MAX_STREAM_FRAME_BYTES,
            },
        ));
    }

    let mut frame = vec![0u8; 4 + payload_len];
    frame[..4].copy_from_slice(&len_buf);
    recv.read_exact(&mut frame[4..])
        .await
        .map_err(|err| StreamError::Transport(err.to_string()))?;

    decode_stream_frame(&frame)
        .map(Some)
        .map_err(StreamError::from)
}
