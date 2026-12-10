//! Simulated Android Companion File Server speaking multiplexed VFS RPC over QUIC/mTLS.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use quinn::{Connection, Endpoint, ServerConfig};
use tokio::task::JoinHandle;

use crate::protocol::{
    DirEntryMeta, EntryKind, FileMeta, MAX_READ_LEN, Request, Response, read_frame, write_frame,
};

pub const ROOT_INO: u64 = 1;
pub const DCIM_INO: u64 = 2;
pub const CAMERA_INO: u64 = 3;
pub const MOVIES_INO: u64 = 4;
pub const VIDEO_INO: u64 = 5;
pub const DOCUMENTS_INO: u64 = 6;
pub const README_INO: u64 = 7;
pub const FIRST_PHOTO_INO: u64 = 1000;

/// Default simulated 4K video file size (200 MiB).
pub const DEFAULT_VIDEO_BYTES: u64 = 200 * 1024 * 1024;
/// Default simulated camera photo size (3 MiB each).
pub const DEFAULT_PHOTO_BYTES: u64 = 3 * 1024 * 1024;

const EBADF: i32 = 9;
const ENOENT: i32 = 2;
const EINVAL: i32 = 22;
const ENOTDIR: i32 = 20;
const EISDIR: i32 = 21;

/// Deterministic, position-dependent byte pattern for verifying data integrity across seeks.
#[must_use]
pub fn expected_byte(ino: u64, offset: u64) -> u8 {
    let mixed = offset
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        .wrapping_add(ino.wrapping_mul(0xBF58_476D_1CE4_E5B9));
    ((mixed >> 24) ^ (mixed >> 40) ^ mixed) as u8
}

/// Fill a slice with deterministic payload bytes for `(ino, start_offset)`.
pub fn fill_deterministic_range(ino: u64, start_offset: u64, dst: &mut [u8]) {
    let ino_mix = ino.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    for (idx, byte) in dst.iter_mut().enumerate() {
        let offset = start_offset + idx as u64;
        let mixed = offset
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(ino_mix);
        *byte = ((mixed >> 24) ^ (mixed >> 40) ^ mixed) as u8;
    }
}

/// Configuration for the simulated phone dataset.
#[derive(Debug, Clone, Copy)]
pub struct DatasetConfig {
    pub num_photos: usize,
    pub photo_size_bytes: u64,
    pub video_size_bytes: u64,
}

impl Default for DatasetConfig {
    fn default() -> Self {
        Self {
            num_photos: 500,
            photo_size_bytes: DEFAULT_PHOTO_BYTES,
            video_size_bytes: DEFAULT_VIDEO_BYTES,
        }
    }
}

/// Telemetry counters recorded by the simulated Android server.
#[derive(Debug, Default)]
pub struct ServerStats {
    pub getattr_rpcs: AtomicU64,
    pub lookup_rpcs: AtomicU64,
    pub readdir_rpcs: AtomicU64,
    pub read_range_rpcs: AtomicU64,
    pub bytes_served: AtomicU64,
}

impl ServerStats {
    /// Reset all server RPC counters to zero before a benchmark phase.
    pub fn reset(&self) {
        self.getattr_rpcs.store(0, Ordering::Relaxed);
        self.lookup_rpcs.store(0, Ordering::Relaxed);
        self.readdir_rpcs.store(0, Ordering::Relaxed);
        self.read_range_rpcs.store(0, Ordering::Relaxed);
        self.bytes_served.store(0, Ordering::Relaxed);
    }
}

struct VirtualDataset {
    metas: HashMap<u64, FileMeta>,
    children: HashMap<u64, Vec<DirEntryMeta>>,
    lookup_index: HashMap<(u64, String), u64>,
    readme_bytes: Vec<u8>,
}

impl VirtualDataset {
    fn build(cfg: DatasetConfig) -> Self {
        let mtime = 1_764_170_000;
        let mut metas = HashMap::with_capacity(cfg.num_photos + 16);
        let mut children: HashMap<u64, Vec<DirEntryMeta>> = HashMap::new();
        let mut lookup_index = HashMap::with_capacity(cfg.num_photos + 16);

        let dir_meta = |ino: u64, nlink: u32| FileMeta {
            ino,
            size: 4096,
            kind: EntryKind::Directory,
            perm: 0o555,
            nlink,
            mtime_secs: mtime,
        };

        let root = dir_meta(ROOT_INO, 5);
        let dcim = dir_meta(DCIM_INO, 3);
        let camera = dir_meta(CAMERA_INO, 2);
        let movies = dir_meta(MOVIES_INO, 2);
        let documents = dir_meta(DOCUMENTS_INO, 2);

        let readme_bytes =
            b"gbridge Spike S1 simulated Google Pixel storage (QUIC/mTLS + FUSE3).\n".to_vec();
        let readme = FileMeta {
            ino: README_INO,
            size: readme_bytes.len() as u64,
            kind: EntryKind::RegularFile,
            perm: 0o444,
            nlink: 1,
            mtime_secs: mtime,
        };
        let video = FileMeta {
            ino: VIDEO_INO,
            size: cfg.video_size_bytes,
            kind: EntryKind::RegularFile,
            perm: 0o444,
            nlink: 1,
            mtime_secs: mtime,
        };

        for m in [root, dcim, camera, movies, documents, readme, video] {
            metas.insert(m.ino, m);
        }

        let mut add_child = |parent: u64, name: String, meta: FileMeta| {
            lookup_index.insert((parent, name.clone()), meta.ino);
            children
                .entry(parent)
                .or_default()
                .push(DirEntryMeta { name, meta });
        };

        add_child(ROOT_INO, "DCIM".to_owned(), dcim);
        add_child(ROOT_INO, "Movies".to_owned(), movies);
        add_child(ROOT_INO, "Documents".to_owned(), documents);
        add_child(DCIM_INO, "Camera".to_owned(), camera);
        add_child(MOVIES_INO, "sample-4k-200mb.mp4".to_owned(), video);
        add_child(DOCUMENTS_INO, "readme.txt".to_owned(), readme);

        for idx in 0..cfg.num_photos {
            let ino = FIRST_PHOTO_INO + idx as u64;
            let name = format!("PXL_20261126_120000_{idx:04}.jpg");
            let photo = FileMeta {
                ino,
                size: cfg.photo_size_bytes,
                kind: EntryKind::RegularFile,
                perm: 0o444,
                nlink: 1,
                mtime_secs: mtime + idx as u64,
            };
            metas.insert(ino, photo);
            add_child(CAMERA_INO, name, photo);
        }

        Self {
            metas,
            children,
            lookup_index,
            readme_bytes,
        }
    }

    fn handle(&self, req: Request, stats: &ServerStats) -> Response {
        match req {
            Request::GetAttr { ino } => {
                stats.getattr_rpcs.fetch_add(1, Ordering::Relaxed);
                match self.metas.get(&ino) {
                    Some(meta) => Response::Attr(*meta),
                    None => Response::Error { errno: ENOENT },
                }
            }
            Request::Lookup { parent, name } => {
                stats.lookup_rpcs.fetch_add(1, Ordering::Relaxed);
                if !is_safe_single_component(&name) {
                    return Response::Error { errno: EINVAL };
                }
                match self.lookup_index.get(&(parent, name)) {
                    Some(ino) => match self.metas.get(ino) {
                        Some(meta) => Response::Attr(*meta),
                        None => Response::Error { errno: ENOENT },
                    },
                    None => Response::Error { errno: ENOENT },
                }
            }
            Request::ReadDir { ino } => {
                stats.readdir_rpcs.fetch_add(1, Ordering::Relaxed);
                let Some(meta) = self.metas.get(&ino) else {
                    return Response::Error { errno: ENOENT };
                };
                if meta.kind != EntryKind::Directory {
                    return Response::Error { errno: ENOTDIR };
                }
                let entries = self.children.get(&ino).cloned().unwrap_or_default();
                Response::DirEntries(entries)
            }
            Request::ReadRange { ino, offset, len } => {
                stats.read_range_rpcs.fetch_add(1, Ordering::Relaxed);
                let Some(meta) = self.metas.get(&ino) else {
                    return Response::Error { errno: ENOENT };
                };
                if meta.kind != EntryKind::RegularFile {
                    return Response::Error { errno: EISDIR };
                }
                if len > MAX_READ_LEN {
                    return Response::Error { errno: EINVAL };
                }
                if offset >= meta.size {
                    return Response::Data(Vec::new());
                }
                let remaining = meta.size - offset;
                let to_read = remaining.min(u64::from(len)) as usize;
                let data = if ino == README_INO {
                    let start = offset as usize;
                    self.readme_bytes[start..start + to_read].to_vec()
                } else {
                    let mut buf = vec![0u8; to_read];
                    fill_deterministic_range(ino, offset, &mut buf);
                    buf
                };
                stats
                    .bytes_served
                    .fetch_add(data.len() as u64, Ordering::Relaxed);
                Response::Data(data)
            }
        }
    }
}

/// Enforce strict single path-component sandboxing (blocks traversal attempts per `NFR-SEC-004`).
#[must_use]
pub fn is_safe_single_component(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
}

/// Running simulated Android Companion QUIC file server handle.
pub struct MockPhoneServer {
    local_addr: SocketAddr,
    stats: Arc<ServerStats>,
    endpoint: Endpoint,
    accept_task: JoinHandle<()>,
}

impl MockPhoneServer {
    /// Start listening on an ephemeral localhost UDP port with mutual-TLS QUIC.
    ///
    /// # Errors
    /// Returns an error if binding the QUIC endpoint fails.
    pub fn spawn(server_config: ServerConfig, dataset_cfg: DatasetConfig) -> io::Result<Self> {
        let endpoint = Endpoint::server(
            server_config,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        )?;
        let local_addr = endpoint.local_addr()?;
        let dataset = Arc::new(VirtualDataset::build(dataset_cfg));
        let stats = Arc::new(ServerStats::default());

        let ep_clone = endpoint.clone();
        let stats_clone = Arc::clone(&stats);
        let accept_task = tokio::spawn(async move {
            while let Some(incoming) = ep_clone.accept().await {
                let ds = Arc::clone(&dataset);
                let st = Arc::clone(&stats_clone);
                tokio::spawn(async move {
                    if let Ok(conn) = incoming.await {
                        serve_connection(conn, ds, st).await;
                    }
                });
            }
        });

        Ok(Self {
            local_addr,
            stats,
            endpoint,
            accept_task,
        })
    }

    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    #[must_use]
    pub fn stats(&self) -> Arc<ServerStats> {
        Arc::clone(&self.stats)
    }
}

impl Drop for MockPhoneServer {
    fn drop(&mut self) {
        self.accept_task.abort();
        self.endpoint.close(0u32.into(), b"server shutdown");
    }
}

async fn serve_connection(conn: Connection, dataset: Arc<VirtualDataset>, stats: Arc<ServerStats>) {
    loop {
        let Ok((mut send, mut recv)) = conn.accept_bi().await else {
            break;
        };
        let ds = Arc::clone(&dataset);
        let st = Arc::clone(&stats);
        tokio::spawn(async move {
            let Ok(req_bytes) = read_frame(&mut recv).await else {
                return;
            };
            let resp = match Request::decode(&req_bytes) {
                Ok(req) => ds.handle(req, &st),
                Err(_) => Response::Error { errno: EBADF },
            };
            if let Ok(resp_bytes) = resp.encode() {
                let _ = write_frame(&mut send, &resp_bytes).await;
                let _ = send.finish();
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_path_traversal_components() {
        assert!(is_safe_single_component("PXL_0001.jpg"));
        assert!(!is_safe_single_component(""));
        assert!(!is_safe_single_component("."));
        assert!(!is_safe_single_component(".."));
        assert!(!is_safe_single_component("../etc/passwd"));
        assert!(!is_safe_single_component("foo\\bar"));
        assert!(!is_safe_single_component("bad\0name"));
    }

    #[test]
    fn deterministic_payload_matches_single_byte_formula() {
        let mut buf = vec![0u8; 4096];
        fill_deterministic_range(VIDEO_INO, 1_234_567, &mut buf);
        for (i, b) in buf.iter().enumerate() {
            assert_eq!(*b, expected_byte(VIDEO_INO, 1_234_567 + i as u64));
        }
    }
}
