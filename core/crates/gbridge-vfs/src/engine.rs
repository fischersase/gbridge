//! Cross-platform Virtual Drive caching, prefetch, write-back, and watch invalidation engine.
//!
//! Backs both the Linux FUSE3 adapter and Windows `WinFsp` adapter with identical metadata hydration,
//! chunked range I/O + 4-block read-ahead, read-only drive toggle, and non-blocking disconnect
//! cancellation (`ADR-0003`, `FR-VFS-002`–`FR-VFS-005`).

use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use gbridge_proto::v1;
use lru::LruCache;
use tokio::runtime::Handle;
use tokio::sync::Notify;

use crate::error::VfsError;
use crate::layout::{DriveLayout, LayoutMode, ResolvedVirtualPath};
use crate::rpc::VfsBackend;

/// Tuning and behavioral options for [`VfsEngine`].
#[derive(Debug, Clone, Copy)]
pub struct VfsEngineConfig {
    pub metadata_ttl: Duration,
    pub chunk_size: usize,
    pub readahead_blocks: usize,
    pub max_cached_entries: usize,
    pub max_cached_dirs: usize,
    pub max_cached_blocks: usize,
    pub layout_mode: LayoutMode,
    pub read_only: bool,
    pub prefetch_wait_timeout: Duration,
}

impl Default for VfsEngineConfig {
    fn default() -> Self {
        Self {
            metadata_ttl: Duration::from_secs(10),
            chunk_size: 512 * 1024,
            readahead_blocks: 4,
            max_cached_entries: 4096,
            max_cached_dirs: 256,
            max_cached_blocks: 64,
            layout_mode: LayoutMode::Curated,
            read_only: false,
            prefetch_wait_timeout: Duration::from_secs(10),
        }
    }
}

/// Runtime telemetry counters for cache hit ratio and remote RPC verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VfsStats {
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub stat_rpcs: u64,
    pub readdir_rpcs: u64,
    pub read_block_rpcs: u64,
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

type BlockKey = (String, u64);
type InflightMap = Arc<Mutex<HashMap<BlockKey, Arc<Notify>>>>;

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

/// Shared cross-platform VFS engine wrapping a [`VfsBackend`].
pub struct VfsEngine {
    backend: Arc<dyn VfsBackend>,
    rt: Handle,
    cfg: VfsEngineConfig,
    layout: DriveLayout,
    read_only: AtomicBool,
    disconnected: AtomicBool,
    disconnect_notify: Arc<Notify>,
    attr_cache: Mutex<LruCache<String, CachedValue<v1::FileEntry>>>,
    dir_cache: Mutex<LruCache<String, CachedValue<Arc<Vec<v1::FileEntry>>>>>,
    block_cache: Mutex<LruCache<BlockKey, Arc<Vec<u8>>>>,
    inflight_blocks: InflightMap,
    last_block_by_path: Mutex<HashMap<String, u64>>,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    stat_rpcs: AtomicU64,
    readdir_rpcs: AtomicU64,
    read_block_rpcs: AtomicU64,
}

impl VfsEngine {
    /// Construct a new [`VfsEngine`] over `backend`.
    #[must_use]
    pub fn new(backend: Arc<dyn VfsBackend>, rt: &Handle, cfg: VfsEngineConfig) -> Arc<Self> {
        let entry_cap = NonZeroUsize::new(cfg.max_cached_entries.max(64))
            .unwrap_or(const { NonZeroUsize::new(64).unwrap() });
        let dir_cap = NonZeroUsize::new(cfg.max_cached_dirs.max(32))
            .unwrap_or(const { NonZeroUsize::new(32).unwrap() });
        let block_cap = NonZeroUsize::new(cfg.max_cached_blocks.max(8))
            .unwrap_or(const { NonZeroUsize::new(8).unwrap() });

        Arc::new(Self {
            backend,
            rt: rt.clone(),
            cfg,
            layout: DriveLayout::new(cfg.layout_mode),
            read_only: AtomicBool::new(cfg.read_only),
            disconnected: AtomicBool::new(false),
            disconnect_notify: Arc::new(Notify::new()),
            attr_cache: Mutex::new(LruCache::new(entry_cap)),
            dir_cache: Mutex::new(LruCache::new(dir_cap)),
            block_cache: Mutex::new(LruCache::new(block_cap)),
            inflight_blocks: Arc::new(Mutex::new(HashMap::new())),
            last_block_by_path: Mutex::new(HashMap::new()),
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
            stat_rpcs: AtomicU64::new(0),
            readdir_rpcs: AtomicU64::new(0),
            read_block_rpcs: AtomicU64::new(0),
        })
    }

    /// Configured kernel metadata cache TTL.
    #[must_use]
    pub const fn metadata_ttl(&self) -> Duration {
        self.cfg.metadata_ttl
    }

    /// Active virtual drive layout mode.
    #[must_use]
    pub const fn layout(&self) -> DriveLayout {
        self.layout
    }

    /// Whether the drive is currently locked to read-only mode (`threat-model.md` Section 4 B3).
    #[must_use]
    pub fn is_read_only(&self) -> bool {
        self.read_only.load(Ordering::Acquire)
    }

    /// Toggle read-only protection at runtime without unmounting.
    pub fn set_read_only(&self, read_only: bool) {
        self.read_only.store(read_only, Ordering::Release);
    }

    /// Whether the engine or its underlying transport has disconnected.
    #[must_use]
    pub fn is_disconnected(&self) -> bool {
        self.disconnected.load(Ordering::Acquire) || self.backend.is_disconnected()
    }

    /// Immediately cancel in-flight RPCs and mark the drive disconnected (`FR-VFS-005`).
    pub fn mark_disconnected(&self) {
        if !self.disconnected.swap(true, Ordering::AcqRel) {
            self.disconnect_notify.notify_waiters();
            self.backend.mark_disconnected();
        }
    }

    /// Current cache and RPC diagnostics counters.
    #[must_use]
    pub fn stats(&self) -> VfsStats {
        VfsStats {
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            cache_misses: self.cache_misses.load(Ordering::Relaxed),
            stat_rpcs: self.stat_rpcs.load(Ordering::Relaxed),
            readdir_rpcs: self.readdir_rpcs.load(Ordering::Relaxed),
            read_block_rpcs: self.read_block_rpcs.load(Ordering::Relaxed),
        }
    }

    /// Clear all metadata and block caches.
    pub fn clear_caches(&self) {
        if let Ok(mut g) = self.attr_cache.lock() {
            g.clear();
        }
        if let Ok(mut g) = self.dir_cache.lock() {
            g.clear();
        }
        if let Ok(mut g) = self.block_cache.lock() {
            g.clear();
        }
        if let Ok(mut g) = self.last_block_by_path.lock() {
            g.clear();
        }
    }

    /// Apply a push [`v1::FsWatchEvent`] from Android `FileObserver`/`ContentObserver`,
    /// immediately invalidating affected metadata, parent directories, and cached file blocks.
    pub fn apply_watch_event(&self, event: &v1::FsWatchEvent) {
        self.invalidate_remote_path(&event.path);
        if !event.old_path.is_empty() {
            self.invalidate_remote_path(&event.old_path);
        }
    }

    fn invalidate_remote_path(&self, remote_path: &str) {
        let clean = remote_path.trim_matches('/');
        let parent = parent_path(clean);

        if let Ok(mut attr_g) = self.attr_cache.lock() {
            attr_g.pop(clean);
            attr_g.pop(parent);
        }
        if let Ok(mut dir_g) = self.dir_cache.lock() {
            dir_g.pop(clean);
            dir_g.pop(parent);
        }
        self.evict_blocks_for_remote(clean);
    }

    fn evict_blocks_for_remote(&self, remote_path: &str) {
        if let Ok(mut bc) = self.block_cache.lock() {
            let keys: Vec<BlockKey> = bc
                .iter()
                .filter(|&(k, _)| k.0 == remote_path)
                .map(|(k, _)| k.clone())
                .collect();
            for key in keys {
                bc.pop(&key);
            }
        }
        if let Ok(mut last_g) = self.last_block_by_path.lock() {
            last_g.remove(remote_path);
        }
    }

    fn check_connected(&self) -> Result<(), VfsError> {
        if self.is_disconnected() {
            Err(VfsError::Disconnected)
        } else {
            Ok(())
        }
    }

    fn check_writable(&self) -> Result<(), VfsError> {
        self.check_connected()?;
        if self.is_read_only() {
            Err(VfsError::ReadOnly)
        } else {
            Ok(())
        }
    }

    /// Stat a virtual path with LRU cache lookup.
    ///
    /// # Errors
    /// Returns [`VfsError`] if missing, invalid, or disconnected.
    pub async fn stat(&self, virtual_path: &str) -> Result<v1::FileEntry, VfsError> {
        self.check_connected()?;
        let normalized = DriveLayout::normalize_virtual_path(virtual_path)?;
        match self.layout.resolve(&normalized)? {
            ResolvedVirtualPath::VirtualRoot => Ok(DriveLayout::root_entry(now_unix_ns())),
            ResolvedVirtualPath::Remote {
                remote_path,
                is_curated_anchor,
            } => {
                if let Ok(mut attr_g) = self.attr_cache.lock()
                    && let Some(cached) = attr_g.get(&remote_path)
                    && cached.is_fresh()
                {
                    self.cache_hits.fetch_add(1, Ordering::Relaxed);
                    return Ok(remap_entry_for_virtual(
                        cached.value.clone(),
                        &normalized,
                        is_curated_anchor,
                        self.is_read_only(),
                    ));
                }

                self.cache_misses.fetch_add(1, Ordering::Relaxed);
                self.stat_rpcs.fetch_add(1, Ordering::Relaxed);
                let remote_entry = match self.backend.stat(&remote_path).await {
                    Ok(entry) => entry,
                    Err(VfsError::NotFound) if is_curated_anchor => v1::FileEntry {
                        name: normalized.clone(),
                        path: remote_path.clone(),
                        kind: v1::FileKind::Directory as i32,
                        size: 0,
                        modified_unix_ns: now_unix_ns(),
                        created_unix_ns: now_unix_ns(),
                        mode: 0o555,
                        read_only: true,
                        mime_type: String::new(),
                    },
                    Err(err) => return Err(err),
                };

                if let Ok(mut attr_g) = self.attr_cache.lock() {
                    attr_g.put(
                        remote_path,
                        CachedValue::new(remote_entry.clone(), self.cfg.metadata_ttl),
                    );
                }
                Ok(remap_entry_for_virtual(
                    remote_entry,
                    &normalized,
                    is_curated_anchor,
                    self.is_read_only(),
                ))
            }
        }
    }

    /// List directory entries in a single batched RPC and hydrate `attr_cache` for every child.
    ///
    /// # Errors
    /// Returns [`VfsError`] if path is not a directory, missing, or disconnected.
    pub async fn read_dir(&self, virtual_path: &str) -> Result<Vec<v1::FileEntry>, VfsError> {
        self.check_connected()?;
        let normalized = DriveLayout::normalize_virtual_path(virtual_path)?;
        match self.layout.resolve(&normalized)? {
            ResolvedVirtualPath::VirtualRoot => {
                Ok(DriveLayout::curated_root_entries(now_unix_ns()))
            }
            ResolvedVirtualPath::Remote {
                remote_path,
                is_curated_anchor,
            } => {
                let raw_entries = if let Ok(mut dir_g) = self.dir_cache.lock()
                    && let Some(cached) = dir_g.get(&remote_path)
                    && cached.is_fresh()
                {
                    self.cache_hits.fetch_add(1, Ordering::Relaxed);
                    Arc::clone(&cached.value)
                } else {
                    self.cache_misses.fetch_add(1, Ordering::Relaxed);
                    self.readdir_rpcs.fetch_add(1, Ordering::Relaxed);
                    let fetched = match self.backend.read_dir(&remote_path, 0).await {
                        Ok(list) => list,
                        Err(VfsError::NotFound) if is_curated_anchor => Vec::new(),
                        Err(err) => return Err(err),
                    };

                    if let Ok(mut attr_g) = self.attr_cache.lock() {
                        for entry in &fetched {
                            attr_g.put(
                                entry.path.clone(),
                                CachedValue::new(entry.clone(), self.cfg.metadata_ttl),
                            );
                        }
                    }

                    let arc = Arc::new(fetched);
                    if let Ok(mut dir_g) = self.dir_cache.lock() {
                        dir_g.put(
                            remote_path,
                            CachedValue::new(Arc::clone(&arc), self.cfg.metadata_ttl),
                        );
                    }
                    arc
                };

                let ro = self.is_read_only();
                Ok(raw_entries
                    .iter()
                    .map(|e| {
                        let vpath = if normalized.is_empty() {
                            e.name.clone()
                        } else {
                            format!("{normalized}/{}", e.name)
                        };
                        let mut out = e.clone();
                        out.path = vpath;
                        out.read_only = out.read_only || ro;
                        out
                    })
                    .collect())
            }
        }
    }

    /// Read an arbitrary byte range with aligned chunk caching, request coalescing, and prefetch.
    ///
    /// # Errors
    /// Returns [`VfsError`] if path is invalid, is a directory, or transport fails.
    pub async fn read_range(
        self: &Arc<Self>,
        virtual_path: &str,
        offset: u64,
        length: usize,
    ) -> Result<Vec<u8>, VfsError> {
        self.check_connected()?;
        if length == 0 {
            return Ok(Vec::new());
        }
        let remote_path = match self.layout.resolve(virtual_path)? {
            ResolvedVirtualPath::VirtualRoot => return Err(VfsError::IsADirectory),
            ResolvedVirtualPath::Remote { remote_path, .. } => remote_path,
        };

        let meta = self.stat(virtual_path).await?;
        if meta.kind == v1::FileKind::Directory as i32 {
            return Err(VfsError::IsADirectory);
        }
        if offset >= meta.size {
            return Ok(Vec::new());
        }

        let chunk = self.cfg.chunk_size as u64;
        let available_total = meta.size - offset;
        let capped_u64 = available_total.min(length as u64);
        let max_len = usize::try_from(capped_u64).unwrap_or(length);
        let first_block = offset / chunk;
        let last_block = (offset + capped_u64 - 1) / chunk;

        let trigger_prefetch = if let Ok(mut last_map) = self.last_block_by_path.lock() {
            let prev = last_map.insert(remote_path.clone(), last_block);
            prev.is_some_and(|p| first_block == p || first_block == p + 1) || first_block == 0
        } else {
            false
        };

        if trigger_prefetch && self.cfg.readahead_blocks > 0 {
            let total_blocks = meta.size.div_ceil(chunk);
            let start_ra = last_block + 1;
            let end_ra = (start_ra + self.cfg.readahead_blocks as u64).min(total_blocks);
            for ra_block in start_ra..end_ra {
                self.spawn_prefetch(remote_path.clone(), ra_block);
            }
        }

        let mut out = Vec::with_capacity(max_len);
        let mut cursor = offset;
        let mut remaining = max_len;
        for blk_idx in first_block..=last_block {
            let block_data = self.fetch_block(&remote_path, blk_idx).await?;
            let block_start = blk_idx * chunk;
            let in_block_off = usize::try_from(cursor - block_start).unwrap_or(block_data.len());
            if in_block_off >= block_data.len() {
                break;
            }
            let avail = block_data.len() - in_block_off;
            let take = avail.min(remaining);
            out.extend_from_slice(&block_data[in_block_off..in_block_off + take]);
            cursor += take as u64;
            remaining -= take;
            if remaining == 0 {
                break;
            }
        }
        Ok(out)
    }

    fn spawn_prefetch(self: &Arc<Self>, remote_path: String, block_idx: u64) {
        if self.is_disconnected() {
            return;
        }
        let key = (remote_path.clone(), block_idx);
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
            let _ = eng.fetch_block(&remote_path, block_idx).await;
        });
    }

    async fn fetch_block(
        &self,
        remote_path: &str,
        block_idx: u64,
    ) -> Result<Arc<Vec<u8>>, VfsError> {
        let key = (remote_path.to_owned(), block_idx);
        loop {
            self.check_connected()?;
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
                    .map_err(|_| VfsError::Protocol("inflight lock poisoned".to_owned()))?;
                if let Some(existing) = inf.get(&key) {
                    Some(Arc::clone(existing))
                } else {
                    let notify = Arc::new(Notify::new());
                    inf.insert(key.clone(), Arc::clone(&notify));
                    None
                }
            };

            if let Some(existing_notify) = wait_for {
                tokio::select! {
                    () = existing_notify.notified() => {}
                    () = self.disconnect_notify.notified() => return Err(VfsError::Disconnected),
                    () = tokio::time::sleep(self.cfg.prefetch_wait_timeout) => {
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
                key: key.clone(),
                map: Arc::clone(&self.inflight_blocks),
                notify,
            };

            self.cache_misses.fetch_add(1, Ordering::Relaxed);
            self.read_block_rpcs.fetch_add(1, Ordering::Relaxed);
            let offset = block_idx * self.cfg.chunk_size as u64;
            let len = u32::try_from(self.cfg.chunk_size)
                .map_err(|_| VfsError::Protocol("chunk size exceeds u32".to_owned()))?;
            let (data, _eof) = self.backend.read_range(remote_path, offset, len).await?;
            let arc = Arc::new(data);
            if let Ok(mut bc) = self.block_cache.lock() {
                bc.put(key, Arc::clone(&arc));
            }
            return Ok(arc);
        }
    }

    /// Write bytes at `offset` (chunked to respect `MAX_SANDBOX_CHUNK_BYTES`) and invalidate caches.
    ///
    /// # Errors
    /// Returns [`VfsError`] if read-only, invalid path, or remote write fails (zero silent loss).
    pub async fn write_range(
        &self,
        virtual_path: &str,
        offset: u64,
        data: &[u8],
        truncate_after: bool,
    ) -> Result<(u32, u64), VfsError> {
        self.check_writable()?;
        let remote_path = self.resolve_mutable_path(virtual_path)?;

        let max_chunk = self
            .cfg
            .chunk_size
            .min(crate::sandbox::MAX_SANDBOX_CHUNK_BYTES);
        if data.is_empty() {
            let res = self
                .backend
                .write_range(&remote_path, offset, data, truncate_after)
                .await?;
            self.invalidate_remote_path(&remote_path);
            return Ok(res);
        }

        let mut cursor = offset;
        let mut total_written = 0u32;
        let mut final_size = 0u64;
        let chunks: Vec<&[u8]> = data.chunks(max_chunk).collect();
        let last_idx = chunks.len().saturating_sub(1);
        for (idx, slice) in chunks.into_iter().enumerate() {
            let trunc = truncate_after && idx == last_idx;
            let (written, new_size) = self
                .backend
                .write_range(&remote_path, cursor, slice, trunc)
                .await?;
            total_written = total_written.saturating_add(written);
            cursor = cursor.saturating_add(u64::from(written));
            final_size = new_size;
        }

        self.invalidate_remote_path(&remote_path);
        Ok((total_written, final_size))
    }

    /// Create a regular file at `virtual_path` and invalidate parent directory cache.
    ///
    /// # Errors
    /// Returns [`VfsError`] if read-only, invalid, or creation fails.
    pub async fn create_file(
        &self,
        virtual_path: &str,
        exclusive: bool,
        mode: u32,
    ) -> Result<v1::FileEntry, VfsError> {
        self.check_writable()?;
        let normalized = DriveLayout::normalize_virtual_path(virtual_path)?;
        let remote_path = self.resolve_mutable_path(&normalized)?;
        let created = self
            .backend
            .create_file(&remote_path, exclusive, mode)
            .await?;
        self.invalidate_remote_path(&remote_path);
        Ok(remap_entry_for_virtual(created, &normalized, false, false))
    }

    /// Truncate or extend a regular file to `size` bytes.
    ///
    /// # Errors
    /// Returns [`VfsError`] if read-only, missing, or truncate fails.
    pub async fn truncate(&self, virtual_path: &str, size: u64) -> Result<(), VfsError> {
        self.check_writable()?;
        let remote_path = self.resolve_mutable_path(virtual_path)?;
        self.backend.truncate(&remote_path, size).await?;
        self.invalidate_remote_path(&remote_path);
        Ok(())
    }

    /// Atomically rename/move a file or directory.
    ///
    /// # Errors
    /// Returns [`VfsError`] if read-only, targeting curated root anchors, or remote rename fails.
    pub async fn rename(
        &self,
        from_virtual: &str,
        to_virtual: &str,
        replace_existing: bool,
    ) -> Result<(), VfsError> {
        self.check_writable()?;
        let from_remote = self.resolve_mutable_path(from_virtual)?;
        let to_remote = self.resolve_mutable_path(to_virtual)?;
        self.backend
            .rename(&from_remote, &to_remote, replace_existing)
            .await?;
        self.invalidate_remote_path(&from_remote);
        self.invalidate_remote_path(&to_remote);
        Ok(())
    }

    /// Delete a regular file.
    ///
    /// # Errors
    /// Returns [`VfsError`] if read-only, directory, or unlink fails.
    pub async fn unlink(&self, virtual_path: &str) -> Result<(), VfsError> {
        self.check_writable()?;
        let remote_path = self.resolve_mutable_path(virtual_path)?;
        self.backend.unlink(&remote_path).await?;
        self.invalidate_remote_path(&remote_path);
        Ok(())
    }

    /// Create a directory.
    ///
    /// # Errors
    /// Returns [`VfsError`] if read-only or mkdir fails.
    pub async fn mkdir(&self, virtual_path: &str, mode: u32) -> Result<(), VfsError> {
        self.check_writable()?;
        let remote_path = self.resolve_mutable_path(virtual_path)?;
        self.backend.mkdir(&remote_path, mode).await?;
        self.invalidate_remote_path(&remote_path);
        Ok(())
    }

    /// Remove an empty directory.
    ///
    /// # Errors
    /// Returns [`VfsError`] if read-only, non-empty, or rmdir fails.
    pub async fn rmdir(&self, virtual_path: &str) -> Result<(), VfsError> {
        self.check_writable()?;
        let remote_path = self.resolve_mutable_path(virtual_path)?;
        self.backend.rmdir(&remote_path).await?;
        self.invalidate_remote_path(&remote_path);
        Ok(())
    }

    /// Query remote volume capacity and label for Explorer/Nautilus storage bars.
    ///
    /// # Errors
    /// Returns [`VfsError`] if disconnected or RPC fails.
    pub async fn stat_fs(&self) -> Result<v1::StatFsResponse, VfsError> {
        self.check_connected()?;
        self.backend.stat_fs().await
    }

    /// Query recent photos & screenshots for Phone Hub Quick Access (`FR-HUB-001`).
    ///
    /// # Errors
    /// Returns [`VfsError`] if disconnected or RPC fails.
    pub async fn list_recent_media(&self, limit: u32) -> Result<Vec<v1::FileEntry>, VfsError> {
        self.check_connected()?;
        self.backend.list_recent_media(limit).await
    }

    /// Fetch a thumbnail for a photo or screenshot.
    ///
    /// # Errors
    /// Returns [`VfsError`] if disconnected or RPC fails.
    pub async fn thumbnail_get(
        &self,
        virtual_path: &str,
        max_edge_px: u32,
    ) -> Result<v1::ThumbnailGetResponse, VfsError> {
        self.check_connected()?;
        let remote_path = match self.layout.resolve(virtual_path)? {
            ResolvedVirtualPath::VirtualRoot => return Err(VfsError::IsADirectory),
            ResolvedVirtualPath::Remote { remote_path, .. } => remote_path,
        };
        self.backend.thumbnail_get(&remote_path, max_edge_px).await
    }

    fn resolve_mutable_path(&self, virtual_path: &str) -> Result<String, VfsError> {
        match self.layout.resolve(virtual_path)? {
            ResolvedVirtualPath::VirtualRoot
            | ResolvedVirtualPath::Remote {
                is_curated_anchor: true,
                ..
            } => Err(VfsError::PermissionDenied),
            ResolvedVirtualPath::Remote { remote_path, .. } if remote_path.is_empty() => {
                Err(VfsError::PermissionDenied)
            }
            ResolvedVirtualPath::Remote { remote_path, .. } => Ok(remote_path),
        }
    }

    // ---- Blocking wrappers for FUSE3 / WinFsp OS callback threads ----

    fn block_on_safe<F>(&self, fut: F) -> F::Output
    where
        F: std::future::Future,
    {
        match Handle::try_current() {
            Ok(cur) if cur.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(|| self.rt.block_on(fut))
            }
            _ => self.rt.block_on(fut),
        }
    }

    /// Blocking `stat` for OS VFS worker threads.
    ///
    /// # Errors
    /// Returns [`VfsError`] on failure or disconnect.
    pub fn stat_blocking(&self, virtual_path: &str) -> Result<v1::FileEntry, VfsError> {
        self.block_on_safe(self.stat(virtual_path))
    }

    /// Blocking `read_dir` for OS VFS worker threads.
    ///
    /// # Errors
    /// Returns [`VfsError`] on failure or disconnect.
    pub fn read_dir_blocking(&self, virtual_path: &str) -> Result<Vec<v1::FileEntry>, VfsError> {
        self.block_on_safe(self.read_dir(virtual_path))
    }

    /// Blocking `read_range` for OS VFS worker threads.
    ///
    /// # Errors
    /// Returns [`VfsError`] on failure or disconnect.
    pub fn read_range_blocking(
        self: &Arc<Self>,
        virtual_path: &str,
        offset: u64,
        length: usize,
    ) -> Result<Vec<u8>, VfsError> {
        self.block_on_safe(self.read_range(virtual_path, offset, length))
    }

    /// Blocking `write_range` for OS VFS worker threads.
    ///
    /// # Errors
    /// Returns [`VfsError`] on failure or disconnect.
    pub fn write_range_blocking(
        &self,
        virtual_path: &str,
        offset: u64,
        data: &[u8],
        truncate_after: bool,
    ) -> Result<(u32, u64), VfsError> {
        self.block_on_safe(self.write_range(virtual_path, offset, data, truncate_after))
    }

    /// Blocking `create_file` for OS VFS worker threads.
    ///
    /// # Errors
    /// Returns [`VfsError`] on failure or disconnect.
    pub fn create_file_blocking(
        &self,
        virtual_path: &str,
        exclusive: bool,
        mode: u32,
    ) -> Result<v1::FileEntry, VfsError> {
        self.block_on_safe(self.create_file(virtual_path, exclusive, mode))
    }

    /// Blocking `truncate` for OS VFS worker threads.
    ///
    /// # Errors
    /// Returns [`VfsError`] on failure or disconnect.
    pub fn truncate_blocking(&self, virtual_path: &str, size: u64) -> Result<(), VfsError> {
        self.block_on_safe(self.truncate(virtual_path, size))
    }

    /// Blocking `rename` for OS VFS worker threads.
    ///
    /// # Errors
    /// Returns [`VfsError`] on failure or disconnect.
    pub fn rename_blocking(
        &self,
        from_virtual: &str,
        to_virtual: &str,
        replace_existing: bool,
    ) -> Result<(), VfsError> {
        self.block_on_safe(self.rename(from_virtual, to_virtual, replace_existing))
    }

    /// Blocking `unlink` for OS VFS worker threads.
    ///
    /// # Errors
    /// Returns [`VfsError`] on failure or disconnect.
    pub fn unlink_blocking(&self, virtual_path: &str) -> Result<(), VfsError> {
        self.block_on_safe(self.unlink(virtual_path))
    }

    /// Blocking `mkdir` for OS VFS worker threads.
    ///
    /// # Errors
    /// Returns [`VfsError`] on failure or disconnect.
    pub fn mkdir_blocking(&self, virtual_path: &str, mode: u32) -> Result<(), VfsError> {
        self.block_on_safe(self.mkdir(virtual_path, mode))
    }

    /// Blocking `rmdir` for OS VFS worker threads.
    ///
    /// # Errors
    /// Returns [`VfsError`] on failure or disconnect.
    pub fn rmdir_blocking(&self, virtual_path: &str) -> Result<(), VfsError> {
        self.block_on_safe(self.rmdir(virtual_path))
    }

    /// Blocking `stat_fs` for OS VFS worker threads.
    ///
    /// # Errors
    /// Returns [`VfsError`] on failure or disconnect.
    pub fn stat_fs_blocking(&self) -> Result<v1::StatFsResponse, VfsError> {
        self.block_on_safe(self.stat_fs())
    }
}

fn remap_entry_for_virtual(
    mut entry: v1::FileEntry,
    normalized_virtual_path: &str,
    is_curated_anchor: bool,
    drive_read_only: bool,
) -> v1::FileEntry {
    normalized_virtual_path.clone_into(&mut entry.path);
    if let Some((_, name)) = normalized_virtual_path.rsplit_once('/') {
        name.clone_into(&mut entry.name);
    } else {
        normalized_virtual_path.clone_into(&mut entry.name);
    }
    entry.read_only = entry.read_only || is_curated_anchor || drive_read_only;
    entry
}

fn parent_path(clean_path: &str) -> &str {
    clean_path.rsplit_once('/').map_or("", |(parent, _)| parent)
}

fn now_unix_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_nanos()).ok())
        .unwrap_or(0)
}
