//! Multiplexed QUIC/mTLS 1.3 VFS RPC client & server (`core-specification.md` Section 3.2).
//!
//! Each RPC opens an independent bidirectional QUIC stream with a 4-byte length-prefixed Protobuf
//! [`v1::VfsRequest`] / [`v1::VfsResponse`] bounded by [`MAX_VFS_FRAME_BYTES`]. Enforces strict
//! per-RPC deadlines and shared disconnect cancellation so a dropped Wi-Fi link never stalls
//! Windows File Explorer or Linux file managers (`FR-VFS-005`, `NFR-REL-002`).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use gbridge_proto::{
    MAX_VFS_FRAME_BYTES, Message, encode_vfs_request, encode_vfs_response,
    v1::{self, vfs_request::Op, vfs_response::Result as VfsResult},
};
use quinn::{Connection, RecvStream, SendStream};
use tokio::sync::Notify;

use crate::error::VfsError;

/// Dyn-compatible boxed future alias for [`VfsBackend`].
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Abstract remote or local VFS backend consumed by [`crate::VfsEngine`].
pub trait VfsBackend: Send + Sync {
    fn stat<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<v1::FileEntry, VfsError>>;

    fn read_dir<'a>(
        &'a self,
        path: &'a str,
        max_entries: u32,
    ) -> BoxFuture<'a, Result<Vec<v1::FileEntry>, VfsError>>;

    fn read_range<'a>(
        &'a self,
        path: &'a str,
        offset: u64,
        length: u32,
    ) -> BoxFuture<'a, Result<(Vec<u8>, bool), VfsError>>;

    fn write_range<'a>(
        &'a self,
        path: &'a str,
        offset: u64,
        data: &'a [u8],
        truncate_after: bool,
    ) -> BoxFuture<'a, Result<(u32, u64), VfsError>>;

    fn create_file<'a>(
        &'a self,
        path: &'a str,
        exclusive: bool,
        mode: u32,
    ) -> BoxFuture<'a, Result<v1::FileEntry, VfsError>>;

    fn truncate<'a>(&'a self, path: &'a str, size: u64) -> BoxFuture<'a, Result<(), VfsError>>;

    fn rename<'a>(
        &'a self,
        from_path: &'a str,
        to_path: &'a str,
        replace_existing: bool,
    ) -> BoxFuture<'a, Result<(), VfsError>>;

    fn unlink<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<(), VfsError>>;

    fn mkdir<'a>(&'a self, path: &'a str, mode: u32) -> BoxFuture<'a, Result<(), VfsError>>;

    fn rmdir<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<(), VfsError>>;

    fn thumbnail_get<'a>(
        &'a self,
        path: &'a str,
        max_edge_px: u32,
    ) -> BoxFuture<'a, Result<v1::ThumbnailGetResponse, VfsError>>;

    fn list_recent_media(&self, limit: u32) -> BoxFuture<'_, Result<Vec<v1::FileEntry>, VfsError>>;

    fn stat_fs(&self) -> BoxFuture<'_, Result<v1::StatFsResponse, VfsError>>;

    /// Whether the underlying transport has disconnected.
    fn is_disconnected(&self) -> bool {
        false
    }

    /// Immediately cancel all in-flight RPCs and mark the backend disconnected.
    fn mark_disconnected(&self) {}
}

/// Timeout configuration for [`QuicVfsBackend`].
#[derive(Debug, Clone, Copy)]
pub struct VfsRpcConfig {
    pub metadata_timeout: Duration,
    pub data_timeout: Duration,
}

impl Default for VfsRpcConfig {
    fn default() -> Self {
        Self {
            metadata_timeout: Duration::from_secs(2),
            data_timeout: Duration::from_secs(10),
        }
    }
}

/// QUIC/mTLS VFS RPC client operating over an authenticated `quinn::Connection`.
pub struct QuicVfsBackend {
    conn: Connection,
    cfg: VfsRpcConfig,
    next_request_id: AtomicU64,
    disconnected: Arc<AtomicBool>,
    disconnect_notify: Arc<Notify>,
}

impl QuicVfsBackend {
    /// Construct a new QUIC VFS client and spawn a watcher marking disconnect when QUIC closes.
    #[must_use]
    pub fn new(conn: Connection, rt: &tokio::runtime::Handle, cfg: VfsRpcConfig) -> Arc<Self> {
        let backend = Arc::new(Self {
            conn: conn.clone(),
            cfg,
            next_request_id: AtomicU64::new(1),
            disconnected: Arc::new(AtomicBool::new(false)),
            disconnect_notify: Arc::new(Notify::new()),
        });

        let weak = Arc::downgrade(&backend);
        rt.spawn(async move {
            let _ = conn.closed().await;
            if let Some(b) = weak.upgrade() {
                b.mark_disconnected();
            }
        });

        backend
    }

    /// Wait asynchronously until the underlying QUIC session disconnects.
    pub async fn wait_disconnected(&self) {
        if self.disconnected.load(Ordering::Acquire) {
            return;
        }
        self.disconnect_notify.notified().await;
    }

    async fn call(&self, op: Op, timeout: Duration) -> Result<v1::VfsResponse, VfsError> {
        if self.disconnected.load(Ordering::Acquire) {
            return Err(VfsError::Disconnected);
        }

        let request_id = self.next_request_id.fetch_add(1, Ordering::Relaxed);
        let req = v1::VfsRequest {
            request_id,
            op: Some(op),
        };
        let encoded = encode_vfs_request(&req).map_err(|e| VfsError::Protocol(e.to_string()))?;

        let rpc_fut = async {
            let (mut send, mut recv) = self
                .conn
                .open_bi()
                .await
                .map_err(|_| VfsError::Disconnected)?;
            write_framed(&mut send, &encoded).await?;
            send.finish().map_err(|_| VfsError::Disconnected)?;
            read_vfs_response(&mut recv).await
        };

        let result = tokio::select! {
            res = rpc_fut => res,
            () = self.disconnect_notify.notified() => Err(VfsError::Disconnected),
            () = tokio::time::sleep(timeout) => {
                self.mark_disconnected();
                Err(VfsError::TimedOut)
            }
        };

        match result {
            Ok(resp) => {
                if let Some(status) = &resp.status
                    && let Some(err) = VfsError::from_proto_status(status)
                {
                    return Err(err);
                }
                Ok(resp)
            }
            Err(err @ (VfsError::Disconnected | VfsError::TimedOut)) => {
                self.mark_disconnected();
                Err(err)
            }
            Err(err) => Err(err),
        }
    }
}

impl VfsBackend for QuicVfsBackend {
    fn stat<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<v1::FileEntry, VfsError>> {
        Box::pin(async move {
            let resp = self
                .call(
                    Op::Stat(v1::StatRequest {
                        path: path.to_owned(),
                    }),
                    self.cfg.metadata_timeout,
                )
                .await?;
            match resp.result {
                Some(VfsResult::Stat(v1::StatResponse { entry: Some(e) })) => Ok(e),
                _ => Err(VfsError::Protocol("missing StatResponse entry".to_owned())),
            }
        })
    }

    fn read_dir<'a>(
        &'a self,
        path: &'a str,
        max_entries: u32,
    ) -> BoxFuture<'a, Result<Vec<v1::FileEntry>, VfsError>> {
        Box::pin(async move {
            let resp = self
                .call(
                    Op::ReadDir(v1::ReadDirRequest {
                        path: path.to_owned(),
                        max_entries,
                    }),
                    self.cfg.metadata_timeout,
                )
                .await?;
            match resp.result {
                Some(VfsResult::ReadDir(r)) => Ok(r.entries),
                _ => Err(VfsError::Protocol("missing ReadDirResponse".to_owned())),
            }
        })
    }

    fn read_range<'a>(
        &'a self,
        path: &'a str,
        offset: u64,
        length: u32,
    ) -> BoxFuture<'a, Result<(Vec<u8>, bool), VfsError>> {
        Box::pin(async move {
            let resp = self
                .call(
                    Op::ReadRange(v1::ReadRangeRequest {
                        path: path.to_owned(),
                        offset,
                        length,
                    }),
                    self.cfg.data_timeout,
                )
                .await?;
            match resp.result {
                Some(VfsResult::ReadRange(r)) => Ok((r.data, r.eof)),
                _ => Err(VfsError::Protocol("missing ReadRangeResponse".to_owned())),
            }
        })
    }

    fn write_range<'a>(
        &'a self,
        path: &'a str,
        offset: u64,
        data: &'a [u8],
        truncate_after: bool,
    ) -> BoxFuture<'a, Result<(u32, u64), VfsError>> {
        Box::pin(async move {
            let resp = self
                .call(
                    Op::WriteRange(v1::WriteRangeRequest {
                        path: path.to_owned(),
                        offset,
                        data: data.to_vec(),
                        truncate_after,
                    }),
                    self.cfg.data_timeout,
                )
                .await?;
            match resp.result {
                Some(VfsResult::WriteRange(r)) => Ok((r.bytes_written, r.new_size)),
                _ => Err(VfsError::Protocol("missing WriteRangeResponse".to_owned())),
            }
        })
    }

    fn create_file<'a>(
        &'a self,
        path: &'a str,
        exclusive: bool,
        mode: u32,
    ) -> BoxFuture<'a, Result<v1::FileEntry, VfsError>> {
        Box::pin(async move {
            let resp = self
                .call(
                    Op::CreateFile(v1::CreateFileRequest {
                        path: path.to_owned(),
                        exclusive,
                        mode,
                    }),
                    self.cfg.metadata_timeout,
                )
                .await?;
            match resp.result {
                Some(VfsResult::CreateFile(v1::CreateFileResponse { entry: Some(e) })) => Ok(e),
                _ => Err(VfsError::Protocol(
                    "missing CreateFileResponse entry".to_owned(),
                )),
            }
        })
    }

    fn truncate<'a>(&'a self, path: &'a str, size: u64) -> BoxFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            let _ = self
                .call(
                    Op::Truncate(v1::TruncateRequest {
                        path: path.to_owned(),
                        size,
                    }),
                    self.cfg.metadata_timeout,
                )
                .await?;
            Ok(())
        })
    }

    fn rename<'a>(
        &'a self,
        from_path: &'a str,
        to_path: &'a str,
        replace_existing: bool,
    ) -> BoxFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            let _ = self
                .call(
                    Op::Rename(v1::RenameRequest {
                        from_path: from_path.to_owned(),
                        to_path: to_path.to_owned(),
                        replace_existing,
                    }),
                    self.cfg.metadata_timeout,
                )
                .await?;
            Ok(())
        })
    }

    fn unlink<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            let _ = self
                .call(
                    Op::Unlink(v1::UnlinkRequest {
                        path: path.to_owned(),
                    }),
                    self.cfg.metadata_timeout,
                )
                .await?;
            Ok(())
        })
    }

    fn mkdir<'a>(&'a self, path: &'a str, mode: u32) -> BoxFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            let _ = self
                .call(
                    Op::Mkdir(v1::MkdirRequest {
                        path: path.to_owned(),
                        mode,
                    }),
                    self.cfg.metadata_timeout,
                )
                .await?;
            Ok(())
        })
    }

    fn rmdir<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            let _ = self
                .call(
                    Op::Rmdir(v1::RmdirRequest {
                        path: path.to_owned(),
                    }),
                    self.cfg.metadata_timeout,
                )
                .await?;
            Ok(())
        })
    }

    fn thumbnail_get<'a>(
        &'a self,
        path: &'a str,
        max_edge_px: u32,
    ) -> BoxFuture<'a, Result<v1::ThumbnailGetResponse, VfsError>> {
        Box::pin(async move {
            let resp = self
                .call(
                    Op::ThumbnailGet(v1::ThumbnailGetRequest {
                        path: path.to_owned(),
                        max_edge_px,
                    }),
                    self.cfg.data_timeout,
                )
                .await?;
            match resp.result {
                Some(VfsResult::ThumbnailGet(r)) => Ok(r),
                _ => Err(VfsError::Protocol(
                    "missing ThumbnailGetResponse".to_owned(),
                )),
            }
        })
    }

    fn list_recent_media(&self, limit: u32) -> BoxFuture<'_, Result<Vec<v1::FileEntry>, VfsError>> {
        Box::pin(async move {
            let resp = self
                .call(
                    Op::ListRecentMedia(v1::ListRecentMediaRequest { limit }),
                    self.cfg.metadata_timeout,
                )
                .await?;
            match resp.result {
                Some(VfsResult::ListRecentMedia(r)) => Ok(r.items),
                _ => Err(VfsError::Protocol(
                    "missing ListRecentMediaResponse".to_owned(),
                )),
            }
        })
    }

    fn stat_fs(&self) -> BoxFuture<'_, Result<v1::StatFsResponse, VfsError>> {
        Box::pin(async move {
            let resp = self
                .call(Op::StatFs(v1::StatFsRequest {}), self.cfg.metadata_timeout)
                .await?;
            match resp.result {
                Some(VfsResult::StatFs(r)) => Ok(r),
                _ => Err(VfsError::Protocol("missing StatFsResponse".to_owned())),
            }
        })
    }

    fn is_disconnected(&self) -> bool {
        self.disconnected.load(Ordering::Acquire)
    }

    fn mark_disconnected(&self) {
        if !self.disconnected.swap(true, Ordering::AcqRel) {
            self.disconnect_notify.notify_waiters();
            self.conn.close(1u32.into(), b"vfs disconnected");
        }
    }
}

/// Serve incoming multiplexed VFS RPC streams on `conn` using `backend` until `conn` closes.
pub async fn serve_vfs_connection(conn: Connection, backend: Arc<dyn VfsBackend>) {
    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
        let be = Arc::clone(&backend);
        tokio::spawn(async move {
            let Ok(req) = read_vfs_request(&mut recv).await else {
                return;
            };
            let resp = dispatch_vfs_request(be.as_ref(), req).await;
            if let Ok(encoded) = encode_vfs_response(&resp) {
                let _ = write_framed(&mut send, &encoded).await;
                let _ = send.finish();
            }
        });
    }
}

async fn dispatch_vfs_request(backend: &dyn VfsBackend, req: v1::VfsRequest) -> v1::VfsResponse {
    let request_id = req.request_id;
    let outcome: Result<Option<VfsResult>, VfsError> = match req.op {
        Some(Op::Stat(r)) => backend
            .stat(&r.path)
            .await
            .map(|entry| Some(VfsResult::Stat(v1::StatResponse { entry: Some(entry) }))),
        Some(Op::ReadDir(r)) => backend
            .read_dir(&r.path, r.max_entries)
            .await
            .map(|entries| Some(VfsResult::ReadDir(v1::ReadDirResponse { entries }))),
        Some(Op::ReadRange(r)) => backend
            .read_range(&r.path, r.offset, r.length)
            .await
            .map(|(data, eof)| Some(VfsResult::ReadRange(v1::ReadRangeResponse { data, eof }))),
        Some(Op::WriteRange(r)) => backend
            .write_range(&r.path, r.offset, &r.data, r.truncate_after)
            .await
            .map(|(bytes_written, new_size)| {
                Some(VfsResult::WriteRange(v1::WriteRangeResponse {
                    bytes_written,
                    new_size,
                }))
            }),
        Some(Op::CreateFile(r)) => {
            backend
                .create_file(&r.path, r.exclusive, r.mode)
                .await
                .map(|entry| {
                    Some(VfsResult::CreateFile(v1::CreateFileResponse {
                        entry: Some(entry),
                    }))
                })
        }
        Some(Op::Truncate(r)) => backend.truncate(&r.path, r.size).await.map(|()| None),
        Some(Op::Rename(r)) => backend
            .rename(&r.from_path, &r.to_path, r.replace_existing)
            .await
            .map(|()| None),
        Some(Op::Unlink(r)) => backend.unlink(&r.path).await.map(|()| None),
        Some(Op::Mkdir(r)) => backend.mkdir(&r.path, r.mode).await.map(|()| None),
        Some(Op::Rmdir(r)) => backend.rmdir(&r.path).await.map(|()| None),
        Some(Op::ThumbnailGet(r)) => backend
            .thumbnail_get(&r.path, r.max_edge_px)
            .await
            .map(|thumb| Some(VfsResult::ThumbnailGet(thumb))),
        Some(Op::ListRecentMedia(r)) => backend.list_recent_media(r.limit).await.map(|items| {
            Some(VfsResult::ListRecentMedia(v1::ListRecentMediaResponse {
                items,
            }))
        }),
        Some(Op::StatFs(_)) => backend
            .stat_fs()
            .await
            .map(|info| Some(VfsResult::StatFs(info))),
        None => Err(VfsError::Protocol("missing VfsRequest op".to_owned())),
    };

    match outcome {
        Ok(result) => v1::VfsResponse {
            request_id,
            status: Some(v1::VfsStatus {
                code: v1::VfsErrorCode::Ok as i32,
                message: String::new(),
            }),
            result,
        },
        Err(err) => v1::VfsResponse {
            request_id,
            status: Some(err.to_proto_status()),
            result: None,
        },
    }
}

async fn write_framed(send: &mut SendStream, bytes: &[u8]) -> Result<(), VfsError> {
    send.write_all(bytes)
        .await
        .map_err(|_| VfsError::Disconnected)
}

async fn read_vfs_request(recv: &mut RecvStream) -> Result<v1::VfsRequest, VfsError> {
    let body = read_bounded_payload(recv).await?;
    v1::VfsRequest::decode(body.as_slice()).map_err(|e| VfsError::Protocol(e.to_string()))
}

async fn read_vfs_response(recv: &mut RecvStream) -> Result<v1::VfsResponse, VfsError> {
    let body = read_bounded_payload(recv).await?;
    v1::VfsResponse::decode(body.as_slice()).map_err(|e| VfsError::Protocol(e.to_string()))
}

async fn read_bounded_payload(recv: &mut RecvStream) -> Result<Vec<u8>, VfsError> {
    let mut header = [0u8; 4];
    recv.read_exact(&mut header)
        .await
        .map_err(|_| VfsError::Disconnected)?;
    let len = u32::from_be_bytes(header) as usize;
    if len > MAX_VFS_FRAME_BYTES {
        return Err(VfsError::Protocol(format!(
            "VFS frame {len} exceeds maximum {MAX_VFS_FRAME_BYTES} bytes"
        )));
    }
    let mut body = vec![0u8; len];
    recv.read_exact(&mut body)
        .await
        .map_err(|_| VfsError::Disconnected)?;
    Ok(body)
}
