//! QUIC Stream-3 bidirectional transport bridge for `gbridge-clip`.

use std::sync::Arc;
use std::time::Instant;

use gbridge_proto::{
    DEFAULT_CLIPBOARD_CHUNK_BYTES, MAX_CLIPBOARD_FRAME_BYTES, decode_clipboard_frame,
    encode_clipboard_frame, v1,
};
use quinn::{Connection, RecvStream, SendStream};

use crate::engine::{ClipboardBackend, ClipboardEngine, RemoteOfferOutcome};
use crate::error::ClipError;

/// Write one length-prefixed [`v1::ClipboardEnvelope`] onto a QUIC send stream.
///
/// # Errors
/// Returns [`ClipError::Frame`] or [`ClipError::Transport`].
pub async fn send_clipboard_envelope(
    send: &mut SendStream,
    envelope: &v1::ClipboardEnvelope,
) -> Result<(), ClipError> {
    let bytes = encode_clipboard_frame(envelope)?;
    send.write_all(&bytes)
        .await
        .map_err(|err| ClipError::Transport(err.to_string()))
}

/// Read one length-prefixed [`v1::ClipboardEnvelope`] from a QUIC receive stream.
///
/// Returns `Ok(None)` cleanly on graceful stream EOF before the 4-byte frame header.
///
/// # Errors
/// Returns [`ClipError::Frame`] if the frame header exceeds [`MAX_CLIPBOARD_FRAME_BYTES`] or is
/// corrupted, or [`ClipError::Transport`] on stream error.
pub async fn recv_clipboard_envelope(
    recv: &mut RecvStream,
) -> Result<Option<v1::ClipboardEnvelope>, ClipError> {
    let mut len_buf = [0u8; 4];
    match recv.read_exact(&mut len_buf).await {
        Ok(()) => {}
        Err(quinn::ReadExactError::FinishedEarly(0)) => return Ok(None),
        Err(err) => return Err(ClipError::Transport(err.to_string())),
    }

    let payload_len = u32::from_be_bytes(len_buf) as usize;
    if payload_len > MAX_CLIPBOARD_FRAME_BYTES {
        return Err(ClipError::Frame(gbridge_proto::FrameError::FrameTooLarge {
            len: payload_len,
            max: MAX_CLIPBOARD_FRAME_BYTES,
        }));
    }

    let mut frame = vec![0u8; 4 + payload_len];
    frame[..4].copy_from_slice(&len_buf);
    recv.read_exact(&mut frame[4..])
        .await
        .map_err(|err| ClipError::Transport(err.to_string()))?;

    decode_clipboard_frame(&frame)
        .map(Some)
        .map_err(ClipError::from)
}

/// Push a single [`v1::ClipboardOffer`] over a new bidirectional QUIC stream and await its ack.
///
/// # Errors
/// Returns [`ClipError::Transport`] or [`ClipError::Frame`].
pub async fn send_offer_over_quic(
    conn: &Connection,
    seq: u64,
    offer: v1::ClipboardOffer,
) -> Result<v1::ClipboardAck, ClipError> {
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|err| ClipError::Transport(err.to_string()))?;

    let env = v1::ClipboardEnvelope {
        seq,
        payload: Some(v1::clipboard_envelope::Payload::Offer(offer)),
    };
    send_clipboard_envelope(&mut send, &env).await?;
    send.finish()
        .map_err(|err| ClipError::Transport(err.to_string()))?;

    let reply = recv_clipboard_envelope(&mut recv)
        .await?
        .ok_or_else(|| ClipError::Transport("missing ClipboardAck response".to_owned()))?;
    match reply.payload {
        Some(v1::clipboard_envelope::Payload::Ack(ack)) => Ok(ack),
        _ => Err(ClipError::Transport(
            "unexpected non-ack clipboard response".to_owned(),
        )),
    }
}

/// Lazily fetch all chunks of a remote [`v1::ClipboardOffer`] over a dedicated QUIC stream.
///
/// Enforces `max_bytes` before buffering each chunk so an untrusted peer cannot OOM the client.
///
/// # Errors
/// Returns [`ClipError::PayloadTooLarge`], [`ClipError::Transport`], or [`ClipError::Frame`].
pub async fn fetch_lazy_offer_over_quic(
    conn: &Connection,
    offer: &v1::ClipboardOffer,
    max_bytes: usize,
) -> Result<Vec<u8>, ClipError> {
    let declared = usize::try_from(offer.byte_size).map_err(|_| ClipError::PayloadTooLarge {
        size: usize::MAX,
        max: max_bytes,
    })?;
    if declared > max_bytes {
        return Err(ClipError::PayloadTooLarge {
            size: declared,
            max: max_bytes,
        });
    }

    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|err| ClipError::Transport(err.to_string()))?;

    let mut assembled = Vec::with_capacity(declared);
    let mut offset = 0u64;
    let mut seq = 1u64;
    let chunk_size_u32 = u32::try_from(DEFAULT_CLIPBOARD_CHUNK_BYTES).unwrap_or(256 * 1024);

    loop {
        let req = v1::ClipboardEnvelope {
            seq,
            payload: Some(v1::clipboard_envelope::Payload::Fetch(
                v1::ClipboardFetchRequest {
                    offer_id: offer.offer_id.clone(),
                    content_sha256: offer.content_sha256.clone(),
                    offset,
                    max_chunk_bytes: chunk_size_u32,
                },
            )),
        };
        seq = seq.saturating_add(1);
        send_clipboard_envelope(&mut send, &req).await?;

        let msg = recv_clipboard_envelope(&mut recv)
            .await?
            .ok_or_else(|| ClipError::Transport("stream closed mid-fetch".to_owned()))?;
        let Some(v1::clipboard_envelope::Payload::Chunk(chunk)) = msg.payload else {
            return Err(ClipError::Transport(
                "unexpected frame during lazy clipboard fetch".to_owned(),
            ));
        };

        if chunk.offset != offset {
            return Err(ClipError::InvalidRange {
                offset: chunk.offset,
                total: offer.byte_size,
            });
        }
        let next_len = assembled.len().saturating_add(chunk.data.len());
        if next_len > max_bytes {
            return Err(ClipError::PayloadTooLarge {
                size: next_len,
                max: max_bytes,
            });
        }

        assembled.extend_from_slice(&chunk.data);
        offset = offset.saturating_add(u64::try_from(chunk.data.len()).unwrap_or(u64::MAX));
        if chunk.eof {
            break;
        }
        if chunk.data.is_empty() {
            return Err(ClipError::Transport(
                "zero-length non-eof clipboard chunk".to_owned(),
            ));
        }
    }

    let _ = send.finish();
    Ok(assembled)
}

/// Serve incoming Stream-3 clipboard requests (`Offer`, `Fetch`, `PauseState`) on a QUIC connection.
///
/// For lazy offers (`NeedsLazyFetch`), performs the pull from `conn` and verifies SHA-256
/// before applying to the local OS clipboard.
pub async fn serve_clipboard_connection<B: ClipboardBackend + 'static>(
    conn: Connection,
    engine: Arc<ClipboardEngine<B>>,
) {
    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
        let engine = Arc::clone(&engine);
        let peer_conn = conn.clone();
        tokio::spawn(async move {
            let mut reply_seq = 1u64;
            while let Ok(Some(env)) = recv_clipboard_envelope(&mut recv).await {
                if let Some(payload) = dispatch_clipboard_envelope(&peer_conn, &engine, env).await {
                    let resp_env = v1::ClipboardEnvelope {
                        seq: reply_seq,
                        payload: Some(payload),
                    };
                    reply_seq = reply_seq.saturating_add(1);
                    if send_clipboard_envelope(&mut send, &resp_env).await.is_err() {
                        break;
                    }
                }
            }
            let _ = send.finish();
        });
    }
}

async fn dispatch_clipboard_envelope<B: ClipboardBackend>(
    peer_conn: &Connection,
    engine: &ClipboardEngine<B>,
    env: v1::ClipboardEnvelope,
) -> Option<v1::clipboard_envelope::Payload> {
    match env.payload {
        Some(v1::clipboard_envelope::Payload::Offer(offer)) => {
            let ack = handle_remote_offer_over_quic(peer_conn, engine, offer).await;
            Some(v1::clipboard_envelope::Payload::Ack(ack))
        }
        Some(v1::clipboard_envelope::Payload::Fetch(req)) => {
            match engine.handle_fetch_request(&req) {
                Ok(chunk) => Some(v1::clipboard_envelope::Payload::Chunk(chunk)),
                Err(err) => Some(v1::clipboard_envelope::Payload::Ack(v1::ClipboardAck {
                    offer_id: req.offer_id,
                    accepted: false,
                    reason: err.to_string(),
                })),
            }
        }
        Some(v1::clipboard_envelope::Payload::PauseState(state)) => {
            engine.apply_remote_pause(&state);
            Some(v1::clipboard_envelope::Payload::Ack(v1::ClipboardAck {
                offer_id: String::new(),
                accepted: true,
                reason: "pause_updated".to_owned(),
            }))
        }
        _ => None,
    }
}

async fn handle_remote_offer_over_quic<B: ClipboardBackend>(
    peer_conn: &Connection,
    engine: &ClipboardEngine<B>,
    offer: v1::ClipboardOffer,
) -> v1::ClipboardAck {
    match engine.on_remote_offer(&offer, Instant::now()) {
        RemoteOfferOutcome::Applied { .. } => v1::ClipboardAck {
            offer_id: offer.offer_id,
            accepted: true,
            reason: "applied".to_owned(),
        },
        RemoteOfferOutcome::NeedsLazyFetch { .. } => {
            match fetch_lazy_offer_over_quic(peer_conn, &offer, engine.config().max_image_bytes)
                .await
            {
                Ok(assembled) => {
                    match engine.complete_lazy_fetch(&offer, assembled, Instant::now()) {
                        Ok(RemoteOfferOutcome::Applied { .. }) => v1::ClipboardAck {
                            offer_id: offer.offer_id,
                            accepted: true,
                            reason: "applied_lazy".to_owned(),
                        },
                        Ok(other) => v1::ClipboardAck {
                            offer_id: offer.offer_id,
                            accepted: false,
                            reason: format!("{other:?}"),
                        },
                        Err(err) => v1::ClipboardAck {
                            offer_id: offer.offer_id,
                            accepted: false,
                            reason: err.to_string(),
                        },
                    }
                }
                Err(err) => v1::ClipboardAck {
                    offer_id: offer.offer_id,
                    accepted: false,
                    reason: err.to_string(),
                },
            }
        }
        RemoteOfferOutcome::IgnoredPaused => v1::ClipboardAck {
            offer_id: offer.offer_id,
            accepted: false,
            reason: "paused".to_owned(),
        },
        RemoteOfferOutcome::IgnoredLoop => v1::ClipboardAck {
            offer_id: offer.offer_id,
            accepted: false,
            reason: "duplicate_loop".to_owned(),
        },
        RemoteOfferOutcome::Rejected(reason) => v1::ClipboardAck {
            offer_id: offer.offer_id,
            accepted: false,
            reason,
        },
    }
}
