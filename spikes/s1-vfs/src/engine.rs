//! Shared cross-platform VFS caching, read-ahead, and strict-deadline RPC engine.
//!
//! Designed to back both Linux FUSE3 (`fuse_adapter`) and Windows `WinFsp` adapters
//! with identical LRU metadata caching, aligned chunk prefetch, and non-blocking
//! disconnect cancellation (`ADR-0003`).

use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use lru::LruCache;
use quinn::Connection;
use tokio::runtime::Handle;
use tokio::sync::Notify;

use crate::protocol::{DirEntryMeta, FileMeta, Request, Response, read_frame, write_frame};

/// Errors returned by [`VfsEngine`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VfsError {
    OsErrno(i32),
    TimedOut,
    Disconnected,
    Protocol,
}

impl VfsError {
    /// Convert a VFS error into a POSIX errno value suitable for FUSE replies.
    #[must_use]
    pub const fn to_posix_errno(self) -> i32 {
        match self {
            Self::OsErrno(e) => e,
            Self::TimedOut => 110,     // ETIMEDOUT
            Self::Disconnected => 107, // ENOTCONN
            Self::Protocol => 5,       // EIO
        }
    }
}

/// Tuning parameters for [`VfsEngine`].
#[derive(Debug, Clone, Copy)]
pub struct VfsConfig {
    pub metadata_ttl: Duration,
    pub metadata_rpc_timeout: Duration,
    pub data_rpc_timeout: Duration,
    pub chunk_size: usize,
    pub readahead_blocks: usize,
    pub max_cached_inodes: usize,
    pub max_cached_blocks: usize,
}

impl Default for VfsConfig {
    fn default() -> Self {
        Self {
            metadata_ttl: Duration::from_secs(10),
            metadata_rpc_timeout: Duration::from_millis(2000),
            data_rpc_timeout: Duration::from_millis(2500),
            chunk_size: 512 * 1024,
            readahead_blocks: 4,
            max_cached_inodes: 4096,
            max_cached_blocks: 64,
        }
    }
}

struct CachedValue<T> {
    value: T,
    expires_at: Instant,
}

impl<T> CachedValue<T> {
    fn new(value: T, ttl: Duration) -> Self {
        Self {
            value,
            expires_at: Instant::now() + ttl,
        }
    }

    fn is_fresh(&self) -> bool {
        Instant::now() < self.expires_at
    }
}

type BlockKey = (u64, u64);
type BlockCache = Mutex<LruCache<BlockKey, Arc<Vec<u8>>>>;
type InflightMap = Arc<Mutex<HashMap<BlockKey, Arc<Notify>>>>;

/// RAII guard that removes an in-flight block entry and wakes all waiting readers on drop.
struct InflightGuard {
    key: BlockKey,
    map: InflightMap,
    notify: Arc<Notify>,
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.map.lock() {
            guard.remove(&self.key);
        }
        self.notify.notify_waiters();
    }
}

/// Shared VFS client engine over an authenticated QUIC/mTLS [`Connection`].
pub struct VfsEngine {
    conn: Connection,
    rt: Handle,
    cfg: VfsConfig,
    disconnected: Arc<AtomicBool>,
    disconnect_notify: Arc<Notify>,
    attr_cache: Mutex<LruCache<u64, CachedValue<FileMeta>>>,
    lookup_cache: Mutex<LruCache<(u64, String), CachedValue<u64>>>,
    dir_cache: Mutex<LruCache<u64, CachedValue<Arc<Vec<DirEntryMeta>>>>>,
    block_cache: BlockCache,
    inflight_blocks: InflightMap,
    last_block_by_ino: Mutex<HashMap<u64, u64>>,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
}

impl VfsEngine {
    /// Construct a new [`VfsEngine`] bound to `conn` and spawn its disconnect watcher.
    #[must_use]
    pub fn new(conn: Connection, rt: &Handle, cfg: VfsConfig) -> Arc<Self> {
        let inode_cap = NonZeroUsize::new(cfg.max_cached_inodes.max(64))
            .unwrap_or(const { NonZeroUsize::new(64).unwrap() });
        let block_cap = NonZeroUsize::new(cfg.max_cached_blocks.max(8))
            .unwrap_or(const { NonZeroUsize::new(8).unwrap() });
        let dir_cap = const { NonZeroUsize::new(256).unwrap() };

        let engine = Arc::new(Self {
            conn: conn.clone(),
            rt: rt.clone(),
            cfg,
            disconnected: Arc::new(AtomicBool::new(false)),
            disconnect_notify: Arc::new(Notify::new()),
            attr_cache: Mutex::new(LruCache::new(inode_cap)),
            lookup_cache: Mutex::new(LruCache::new(inode_cap)),
            dir_cache: Mutex::new(LruCache::new(dir_cap)),
            block_cache: Mutex::new(LruCache::new(block_cap)),
            inflight_blocks: Arc::new(Mutex::new(HashMap::new())),
            last_block_by_ino: Mutex::new(HashMap::new()),
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
        });

        // Watch QUIC connection closure so idle-timeout / peer loss triggers immediate cancellation.
        let weak = Arc::downgrade(&engine);
        rt.spawn(async move {
            let _ = conn.closed().await;
            if let Some(eng) = weak.upgrade() {
                eng.mark_disconnected();
            }
        });

        engine
    }

    /// Returns whether the transport session has been marked disconnected.
    #[must_use]
    pub fn is_disconnected(&self) -> bool {
        self.disconnected.load(Ordering::Acquire)
    }

    /// Wait asynchronously until the session disconnects.
    pub async fn wait_disconnected(&self) {
        if self.is_disconnected() {
            return;
        }
        self.disconnect_notify.notified().await;
    }

    /// Immediately mark the session disconnected, cancel all in-flight RPCs, and close QUIC.
    pub fn mark_disconnected(&self) {
        if !self.disconnected.swap(true, Ordering::AcqRel) {
            self.disconnect_notify.notify_waiters();
            self.conn.close(1u32.into(), b"vfs disconnected");
        }
    }

    /// Clear all metadata and block caches (used to isolate cold vs warm benchmark runs).
    pub fn clear_caches(&self) {
        if let Ok(mut g) = self.attr_cache.lock() {
            g.clear();
        }
        if let Ok(mut g) = self.lookup_cache.lock() {
            g.clear();
        }
        if let Ok(mut g) = self.dir_cache.lock() {
            g.clear();
        }
        if let Ok(mut g) = self.block_cache.lock() {
            g.clear();
        }
        if let Ok(mut g) = self.last_block_by_ino.lock() {
            g.clear();
        }
    }

    /// Return `(cache_hits, cache_misses)` for diagnostics.
    #[must_use]
    pub fn cache_counters(&self) -> (u64, u64) {
        (
            self.cache_hits.load(Ordering::Relaxed),
            self.cache_misses.load(Ordering::Relaxed),
        )
    }

    /// Configured metadata TTL for OS VFS kernel attribute/entry caches.
    #[must_use]
    pub const fn metadata_ttl(&self) -> Duration {
        self.cfg.metadata_ttl
    }

    /// Blocking wrapper for FUSE/WinFsp worker threads to fetch attributes.
    ///
    /// # Errors
    /// Returns [`VfsError`] if the peer returns an error, times out, or disconnects.
    pub fn getattr_blocking(self: &Arc<Self>, ino: u64) -> Result<FileMeta, VfsError> {
        self.rt.block_on(self.getattr(ino))
    }

    /// Blocking wrapper for FUSE/WinFsp worker threads to resolve a child name.
    ///
    /// # Errors
    /// Returns [`VfsError`] if lookup fails, times out, or disconnects.
    pub fn lookup_blocking(
        self: &Arc<Self>,
        parent: u64,
        name: &str,
    ) -> Result<FileMeta, VfsError> {
        self.rt.block_on(self.lookup(parent, name))
    }

    /// Blocking wrapper for FUSE/WinFsp worker threads to read directory entries.
    ///
    /// # Errors
    /// Returns [`VfsError`] if directory reading fails, times out, or disconnects.
    pub fn readdir_blocking(
        self: &Arc<Self>,
        ino: u64,
    ) -> Result<Arc<Vec<DirEntryMeta>>, VfsError> {
        self.rt.block_on(self.readdir(ino))
    }

    /// Blocking wrapper for FUSE/WinFsp worker threads to read a byte range.
    ///
    /// # Errors
    /// Returns [`VfsError`] if reading fails, times out, or disconnects.
    pub fn read_range_blocking(
        self: &Arc<Self>,
        ino: u64,
        offset: u64,
        size: usize,
    ) -> Result<Vec<u8>, VfsError> {
        self.rt.block_on(self.read_range(ino, offset, size))
    }

    /// Fetch file/directory metadata with LRU caching.
    ///
    /// # Errors
    /// Returns [`VfsError`] on remote error, timeout, or disconnect.
    pub async fn getattr(&self, ino: u64) -> Result<FileMeta, VfsError> {
        if self.is_disconnected() {
            return Err(VfsError::Disconnected);
        }

        if let Ok(mut guard) = self.attr_cache.lock()
            && let Some(entry) = guard.get(&ino)
            && entry.is_fresh()
        {
            self.cache_hits.fetch_add(1, Ordering::Relaxed);
            return Ok(entry.value);
        }

        self.cache_misses.fetch_add(1, Ordering::Relaxed);
        match self
            .rpc(Request::GetAttr { ino }, self.cfg.metadata_rpc_timeout)
            .await?
        {
            Response::Attr(meta) => {
                if let Ok(mut guard) = self.attr_cache.lock() {
                    guard.put(ino, CachedValue::new(meta, self.cfg.metadata_ttl));
                }
                Ok(meta)
            }
            Response::Error { errno } => Err(VfsError::OsErrno(errno)),
            _ => Err(VfsError::Protocol),
        }
    }

    /// Resolve `(parent, name)` with LRU caching.
    ///
    /// # Errors
    /// Returns [`VfsError`] on remote error, timeout, or disconnect.
    pub async fn lookup(&self, parent: u64, name: &str) -> Result<FileMeta, VfsError> {
        if self.is_disconnected() {
            return Err(VfsError::Disconnected);
        }

        let cached_ino = self.lookup_cache.lock().ok().and_then(|mut g| {
            g.get(&(parent, name.to_owned()))
                .filter(|v| v.is_fresh())
                .map(|v| v.value)
        });
        if let Some(ino) = cached_ino {
            return self.getattr(ino).await;
        }

        self.cache_misses.fetch_add(1, Ordering::Relaxed);
        match self
            .rpc(
                Request::Lookup {
                    parent,
                    name: name.to_owned(),
                },
                self.cfg.metadata_rpc_timeout,
            )
            .await?
        {
            Response::Attr(meta) => {
                if let Ok(mut g) = self.attr_cache.lock() {
                    g.put(meta.ino, CachedValue::new(meta, self.cfg.metadata_ttl));
                }
                if let Ok(mut g) = self.lookup_cache.lock() {
                    g.put(
                        (parent, name.to_owned()),
                        CachedValue::new(meta.ino, self.cfg.metadata_ttl),
                    );
                }
                Ok(meta)
            }
            Response::Error { errno } => Err(VfsError::OsErrno(errno)),
            _ => Err(VfsError::Protocol),
        }
    }

    /// Read directory entries in one batched RPC and hydrate `attr_cache` + `lookup_cache`.
    ///
    /// # Errors
    /// Returns [`VfsError`] on remote error, timeout, or disconnect.
    pub async fn readdir(&self, ino: u64) -> Result<Arc<Vec<DirEntryMeta>>, VfsError> {
        if self.is_disconnected() {
            return Err(VfsError::Disconnected);
        }

        if let Ok(mut guard) = self.dir_cache.lock()
            && let Some(entry) = guard.get(&ino)
            && entry.is_fresh()
        {
            self.cache_hits.fetch_add(1, Ordering::Relaxed);
            return Ok(Arc::clone(&entry.value));
        }

        self.cache_misses.fetch_add(1, Ordering::Relaxed);
        match self
            .rpc(Request::ReadDir { ino }, self.cfg.metadata_rpc_timeout)
            .await?
        {
            Response::DirEntries(entries) => {
                if let Ok(mut attr_g) = self.attr_cache.lock() {
                    for e in &entries {
                        attr_g.put(e.meta.ino, CachedValue::new(e.meta, self.cfg.metadata_ttl));
                    }
                }
                if let Ok(mut lookup_g) = self.lookup_cache.lock() {
                    for e in &entries {
                        lookup_g.put(
                            (ino, e.name.clone()),
                            CachedValue::new(e.meta.ino, self.cfg.metadata_ttl),
                        );
                    }
                }
                let arc = Arc::new(entries);
                if let Ok(mut dir_g) = self.dir_cache.lock() {
                    dir_g.put(
                        ino,
                        CachedValue::new(Arc::clone(&arc), self.cfg.metadata_ttl),
                    );
                }
                Ok(arc)
            }
            Response::Error { errno } => Err(VfsError::OsErrno(errno)),
            _ => Err(VfsError::Protocol),
        }
    }

    /// Read an arbitrary byte range via aligned chunks, request coalescing, and sequential read-ahead.
    ///
    /// # Errors
    /// Returns [`VfsError`] on remote error, timeout, or disconnect.
    pub async fn read_range(
        self: &Arc<Self>,
        ino: u64,
        offset: u64,
        size: usize,
    ) -> Result<Vec<u8>, VfsError> {
        if self.is_disconnected() {
            return Err(VfsError::Disconnected);
        }
        if size == 0 {
            return Ok(Vec::new());
        }

        let meta = self.getattr(ino).await?;
        if offset >= meta.size {
            return Ok(Vec::new());
        }

        let chunk = self.cfg.chunk_size as u64;
        let max_len = (meta.size - offset).min(size as u64) as usize;
        let first_block = offset / chunk;
        let last_block = (offset + max_len as u64 - 1) / chunk;

        // Detect sequential reads and kick off bounded asynchronous prefetch ahead of the cursor.
        let trigger_prefetch = if let Ok(mut last_map) = self.last_block_by_ino.lock() {
            let prev = last_map.insert(ino, last_block);
            prev.is_some_and(|p| first_block == p || first_block == p + 1) || first_block == 0
        } else {
            false
        };

        if trigger_prefetch && self.cfg.readahead_blocks > 0 {
            let total_blocks = meta.size.div_ceil(chunk);
            let start_ra = last_block + 1;
            let end_ra = (start_ra + self.cfg.readahead_blocks as u64).min(total_blocks);
            for ra_block in start_ra..end_ra {
                self.spawn_prefetch(ino, ra_block);
            }
        }

        let mut out = Vec::with_capacity(max_len);
        let mut cursor = offset;
        let mut remaining = max_len;
        for blk_idx in first_block..=last_block {
            let block_data = self.fetch_block(ino, blk_idx).await?;
            let block_start = blk_idx * chunk;
            let in_block_off = (cursor - block_start) as usize;
            if in_block_off >= block_data.len() {
                break;
            }
            let available = block_data.len() - in_block_off;
            let take = available.min(remaining);
            out.extend_from_slice(&block_data[in_block_off..in_block_off + take]);
            cursor += take as u64;
            remaining -= take;
            if remaining == 0 {
                break;
            }
        }

        Ok(out)
    }

    fn spawn_prefetch(self: &Arc<Self>, ino: u64, block_idx: u64) {
        if self.is_disconnected() {
            return;
        }
        let key = (ino, block_idx);
        if let Ok(bc) = self.block_cache.lock()
            && bc.peek(&key).is_some()
        {
            return;
        }
        if let Ok(inf) = self.inflight_blocks.lock()
            && inf.contains_key(&key)
        {
            return;
        }

        let eng = Arc::clone(self);
        self.rt.spawn(async move {
            let _ = eng.fetch_block(ino, block_idx).await;
        });
    }

    async fn fetch_block(&self, ino: u64, block_idx: u64) -> Result<Arc<Vec<u8>>, VfsError> {
        let key = (ino, block_idx);
        loop {
            if self.is_disconnected() {
                return Err(VfsError::Disconnected);
            }
            if let Ok(mut bc) = self.block_cache.lock()
                && let Some(hit) = bc.get(&key)
            {
                self.cache_hits.fetch_add(1, Ordering::Relaxed);
                return Ok(Arc::clone(hit));
            }

            let wait_for = {
                let mut inf = self
                    .inflight_blocks
                    .lock()
                    .map_err(|_| VfsError::Protocol)?;
                if let Some(existing) = inf.get(&key) {
                    Some(Arc::clone(existing))
                } else {
                    let notify = Arc::new(Notify::new());
                    inf.insert(key, Arc::clone(&notify));
                    None
                }
            };

            if let Some(existing_notify) = wait_for {
                tokio::select! {
                    () = existing_notify.notified() => {}
                    () = self.disconnect_notify.notified() => return Err(VfsError::Disconnected),
                    () = tokio::time::sleep(self.cfg.data_rpc_timeout) => {
                        self.mark_disconnected();
                        return Err(VfsError::TimedOut);
                    }
                }
                continue;
            }

            let notify = self
                .inflight_blocks
                .lock()
                .ok()
                .and_then(|inf| inf.get(&key).cloned())
                .unwrap_or_else(|| Arc::new(Notify::new()));
            let _guard = InflightGuard {
                key,
                map: Arc::clone(&self.inflight_blocks),
                notify,
            };

            self.cache_misses.fetch_add(1, Ordering::Relaxed);
            let offset = block_idx * self.cfg.chunk_size as u64;
            let len = u32::try_from(self.cfg.chunk_size).map_err(|_| VfsError::Protocol)?;
            match self
                .rpc(
                    Request::ReadRange { ino, offset, len },
                    self.cfg.data_rpc_timeout,
                )
                .await?
            {
                Response::Data(data) => {
                    let arc = Arc::new(data);
                    if let Ok(mut bc) = self.block_cache.lock() {
                        bc.put(key, Arc::clone(&arc));
                    }
                    return Ok(arc);
                }
                Response::Error { errno } => return Err(VfsError::OsErrno(errno)),
                _ => return Err(VfsError::Protocol),
            }
        }
    }

    async fn rpc(&self, req: Request, timeout: Duration) -> Result<Response, VfsError> {
        if self.is_disconnected() {
            return Err(VfsError::Disconnected);
        }
        let encoded = req.encode().map_err(|_| VfsError::Protocol)?;

        let call = async {
            let (mut send, mut recv) = self
                .conn
                .open_bi()
                .await
                .map_err(|_| VfsError::Disconnected)?;
            write_frame(&mut send, &encoded)
                .await
                .map_err(|_| VfsError::Disconnected)?;
            send.finish().map_err(|_| VfsError::Disconnected)?;
            let resp_bytes = read_frame(&mut recv)
                .await
                .map_err(|_| VfsError::Disconnected)?;
            Response::decode(&resp_bytes).map_err(|_| VfsError::Protocol)
        };

        let result = tokio::select! {
            res = call => res,
            () = self.disconnect_notify.notified() => Err(VfsError::Disconnected),
            () = tokio::time::sleep(timeout) => {
                self.mark_disconnected();
                Err(VfsError::TimedOut)
            }
        };

        if matches!(result, Err(VfsError::Disconnected | VfsError::TimedOut)) {
            self.mark_disconnected();
        }
        result
    }
}
