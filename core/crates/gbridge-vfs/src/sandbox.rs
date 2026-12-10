//! Strict path canonicalization and root-containment sandbox (`FR-VFS-006`, `NFR-SEC-004`).
//!
//! Enforces `threat-model.md` Section 4 B3 controls:
//! - Rejects `..` traversal, null bytes, ASCII control chars, Windows drive prefixes, UNC paths,
//!   and blocked Android private directories (`Android/data`, `Android/obb`, `data/data`).
//! - Canonicalizes every resolved path (and parent path for creates/renames) and verifies strict
//!   prefix containment under `canonical_root` before every filesystem operation so symlinks can
//!   never escape the sandbox.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use gbridge_proto::v1;

use crate::error::VfsError;
use crate::rpc::{BoxFuture, VfsBackend};

/// Maximum single read/write chunk size permitted by the sandbox (1 MiB).
pub const MAX_SANDBOX_CHUNK_BYTES: usize = 1024 * 1024;

/// Blocked relative path prefixes corresponding to Android private app directories (`FR-VFS-006`).
const BLOCKED_PRIVATE_PREFIXES: &[&[&str]] =
    &[&["android", "data"], &["android", "obb"], &["data", "data"]];

/// Path canonicalization sandbox anchored at a canonical root directory.
#[derive(Debug, Clone)]
pub struct PathSandbox {
    canonical_root: PathBuf,
}

impl PathSandbox {
    /// Create a new [`PathSandbox`] rooted at `root` (must exist and be a directory).
    ///
    /// # Errors
    /// Returns [`VfsError`] if `root` does not exist or is not a directory.
    pub fn new(root: &Path) -> Result<Self, VfsError> {
        let canonical_root = fs::canonicalize(root)?;
        if !canonical_root.is_dir() {
            return Err(VfsError::NotADirectory);
        }
        Ok(Self { canonical_root })
    }

    /// Canonical root path on disk.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.canonical_root
    }

    /// Validate and split a relative virtual path into clean, traversal-free segments.
    ///
    /// # Errors
    /// Returns [`VfsError::InvalidPath`] or [`VfsError::PermissionDenied`] for unsafe inputs.
    pub fn validate_segments(raw_path: &str) -> Result<Vec<String>, VfsError> {
        if raw_path.contains('\0') || raw_path.bytes().any(|b| b < 0x20 || b == 0x7F) {
            return Err(VfsError::InvalidPath(
                "control characters or NUL bytes are forbidden".to_owned(),
            ));
        }
        if raw_path.starts_with(r"\\") || raw_path.starts_with("//") {
            return Err(VfsError::InvalidPath(
                "UNC or network paths are forbidden".to_owned(),
            ));
        }

        let unified = raw_path.replace('\\', "/");
        let mut segments = Vec::new();
        for seg in unified.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                return Err(VfsError::PermissionDenied);
            }
            // Reject Windows drive letters (`C:`, `c:foo`) or colon-embedded ADS streams (`file:ads`).
            if seg.contains(':') {
                return Err(VfsError::PermissionDenied);
            }
            // Reject Rust path components that are not normal filename segments.
            let mut comps = Path::new(seg).components();
            match (comps.next(), comps.next()) {
                (Some(Component::Normal(_)), None) => segments.push(seg.to_owned()),
                _ => return Err(VfsError::PermissionDenied),
            }
        }

        if is_blocked_private_path(&segments) {
            return Err(VfsError::PermissionDenied);
        }

        Ok(segments)
    }

    /// Resolve an existing path inside the sandbox, canonicalizing symlinks and asserting containment.
    ///
    /// # Errors
    /// Returns [`VfsError::PermissionDenied`] on escape attempts or [`VfsError::NotFound`] if absent.
    pub fn resolve_existing(&self, raw_path: &str) -> Result<PathBuf, VfsError> {
        let segments = Self::validate_segments(raw_path)?;
        let candidate = self.join_segments(&segments);
        let canonical = fs::canonicalize(&candidate)?;
        self.assert_contained(&canonical)?;
        self.assert_relative_not_blocked(&canonical)?;
        Ok(canonical)
    }

    /// Resolve a target path for creation, mkdir, or rename destination.
    ///
    /// Canonicalizes the parent directory to prevent symlinked parent escapes, rejects symlinks
    /// pointing outside root, and validates the final filename.
    ///
    /// # Errors
    /// Returns [`VfsError`] if parent is missing/escaped or target name is unsafe.
    pub fn resolve_target(&self, raw_path: &str) -> Result<PathBuf, VfsError> {
        let segments = Self::validate_segments(raw_path)?;
        let Some((file_name, parent_segs)) = segments.split_last() else {
            return Err(VfsError::PermissionDenied);
        };

        let parent_candidate = self.join_segments(parent_segs);
        let canonical_parent = fs::canonicalize(&parent_candidate)?;
        self.assert_contained(&canonical_parent)?;
        self.assert_relative_not_blocked(&canonical_parent)?;
        if !canonical_parent.is_dir() {
            return Err(VfsError::NotADirectory);
        }

        let target = canonical_parent.join(file_name);
        // If target already exists (even as a broken symlink), refuse symlink escapes.
        if let Ok(sym_meta) = fs::symlink_metadata(&target)
            && sym_meta.file_type().is_symlink()
        {
            let resolved = fs::canonicalize(&target).map_err(|_| VfsError::PermissionDenied)?;
            self.assert_contained(&resolved)?;
            self.assert_relative_not_blocked(&resolved)?;
        }

        Ok(target)
    }

    fn join_segments(&self, segments: &[String]) -> PathBuf {
        let mut p = self.canonical_root.clone();
        for seg in segments {
            p.push(seg);
        }
        p
    }

    fn assert_contained(&self, canonical: &Path) -> Result<(), VfsError> {
        if !canonical.starts_with(&self.canonical_root) {
            return Err(VfsError::PermissionDenied);
        }
        Ok(())
    }

    fn assert_relative_not_blocked(&self, canonical: &Path) -> Result<(), VfsError> {
        let Ok(rel) = canonical.strip_prefix(&self.canonical_root) else {
            return Err(VfsError::PermissionDenied);
        };
        let segs: Vec<String> = rel
            .components()
            .filter_map(|c| match c {
                Component::Normal(os) => Some(os.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect();
        if is_blocked_private_path(&segs) {
            return Err(VfsError::PermissionDenied);
        }
        Ok(())
    }
}

fn is_blocked_private_path(segments: &[String]) -> bool {
    let lower: Vec<String> = segments.iter().map(|s| s.to_ascii_lowercase()).collect();
    BLOCKED_PRIVATE_PREFIXES.iter().any(|prefix| {
        lower.len() >= prefix.len()
            && prefix
                .iter()
                .enumerate()
                .all(|(i, expected)| lower[i] == *expected)
    })
}

/// Local filesystem [`VfsBackend`] strictly bounded by [`PathSandbox`].
pub struct LocalSandboxBackend {
    sandbox: PathSandbox,
    volume_label: String,
    read_only: AtomicBool,
}

impl LocalSandboxBackend {
    /// Create a writable sandboxed backend anchored at `root`.
    ///
    /// # Errors
    /// Returns [`VfsError`] if `root` is invalid.
    pub fn new(root: &Path, volume_label: impl Into<String>) -> Result<Self, VfsError> {
        Ok(Self {
            sandbox: PathSandbox::new(root)?,
            volume_label: volume_label.into(),
            read_only: AtomicBool::new(false),
        })
    }

    /// Toggle read-only enforcement at runtime.
    pub fn set_read_only(&self, read_only: bool) {
        self.read_only.store(read_only, Ordering::Release);
    }

    fn ensure_writable(&self) -> Result<(), VfsError> {
        if self.read_only.load(Ordering::Acquire) {
            Err(VfsError::ReadOnly)
        } else {
            Ok(())
        }
    }

    fn build_entry(&self, canonical_path: &Path, meta: &fs::Metadata) -> v1::FileEntry {
        let rel = canonical_path
            .strip_prefix(self.sandbox.root())
            .unwrap_or(Path::new(""));
        let rel_str = rel
            .components()
            .filter_map(|c| match c {
                Component::Normal(os) => Some(os.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("/");
        let name = rel
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();

        let (kind, mode) = if meta.is_dir() {
            (v1::FileKind::Directory, 0o755)
        } else {
            (v1::FileKind::Regular, 0o644)
        };
        let modified_unix_ns = system_time_to_unix_ns(meta.modified().ok());
        let created_unix_ns = system_time_to_unix_ns(meta.created().ok()).max(modified_unix_ns);

        v1::FileEntry {
            mime_type: guess_mime_type(&name, kind),
            name,
            path: rel_str,
            kind: kind as i32,
            size: if meta.is_dir() { 0 } else { meta.len() },
            modified_unix_ns,
            created_unix_ns,
            mode,
            read_only: self.read_only.load(Ordering::Acquire) || meta.permissions().readonly(),
        }
    }

    fn stat_sync(&self, path: &str) -> Result<v1::FileEntry, VfsError> {
        let resolved = self.sandbox.resolve_existing(path)?;
        let meta = fs::metadata(&resolved)?;
        Ok(self.build_entry(&resolved, &meta))
    }

    fn read_dir_sync(&self, path: &str, max_entries: u32) -> Result<Vec<v1::FileEntry>, VfsError> {
        let resolved = self.sandbox.resolve_existing(path)?;
        if !resolved.is_dir() {
            return Err(VfsError::NotADirectory);
        }
        let limit = if max_entries == 0 {
            usize::MAX
        } else {
            max_entries as usize
        };

        let mut entries = Vec::new();
        for dir_item in fs::read_dir(&resolved)? {
            let dir_item = dir_item?;
            let child_path = dir_item.path();
            let Ok(canonical_child) = fs::canonicalize(&child_path) else {
                continue;
            };
            if self.sandbox.assert_contained(&canonical_child).is_err()
                || self
                    .sandbox
                    .assert_relative_not_blocked(&canonical_child)
                    .is_err()
            {
                continue;
            }
            if let Ok(meta) = fs::metadata(&canonical_child) {
                entries.push(self.build_entry(&canonical_child, &meta));
            }
            if entries.len() >= limit {
                break;
            }
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    fn read_range_sync(
        &self,
        path: &str,
        offset: u64,
        length: u32,
    ) -> Result<(Vec<u8>, bool), VfsError> {
        let resolved = self.sandbox.resolve_existing(path)?;
        let meta = fs::metadata(&resolved)?;
        if meta.is_dir() {
            return Err(VfsError::IsADirectory);
        }
        let file_size = meta.len();
        if offset >= file_size || length == 0 {
            return Ok((Vec::new(), offset >= file_size));
        }

        let capped = (length as usize).min(MAX_SANDBOX_CHUNK_BYTES);
        let remaining = usize::try_from(file_size - offset).unwrap_or(capped);
        let to_read = capped.min(remaining);

        let mut file = File::open(&resolved)?;
        file.seek(SeekFrom::Start(offset))?;
        let mut buf = vec![0u8; to_read];
        let mut total = 0;
        while total < to_read {
            let n = file.read(&mut buf[total..])?;
            if n == 0 {
                break;
            }
            total += n;
        }
        buf.truncate(total);
        let eof = offset + (total as u64) >= file_size;
        Ok((buf, eof))
    }

    fn write_range_sync(
        &self,
        path: &str,
        offset: u64,
        data: &[u8],
        truncate_after: bool,
    ) -> Result<(u32, u64), VfsError> {
        self.ensure_writable()?;
        if data.len() > MAX_SANDBOX_CHUNK_BYTES {
            return Err(VfsError::OutOfRange);
        }
        let resolved = self.sandbox.resolve_existing(path)?;
        if resolved.is_dir() {
            return Err(VfsError::IsADirectory);
        }
        let mut file = OpenOptions::new().read(true).write(true).open(&resolved)?;
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(data)?;
        if truncate_after {
            let end = offset
                .checked_add(data.len() as u64)
                .ok_or(VfsError::OutOfRange)?;
            file.set_len(end)?;
        }
        file.flush()?;
        let new_size = file.metadata()?.len();
        let written = u32::try_from(data.len()).map_err(|_| VfsError::OutOfRange)?;
        Ok((written, new_size))
    }

    fn create_file_sync(&self, path: &str, exclusive: bool) -> Result<v1::FileEntry, VfsError> {
        self.ensure_writable()?;
        let target = self.sandbox.resolve_target(path)?;
        let mut opts = OpenOptions::new();
        opts.write(true);
        if exclusive {
            opts.create_new(true);
        } else {
            opts.create(true).truncate(true);
        }
        let _file = opts.open(&target)?;
        let canonical = fs::canonicalize(&target)?;
        self.sandbox.assert_contained(&canonical)?;
        let meta = fs::metadata(&canonical)?;
        Ok(self.build_entry(&canonical, &meta))
    }

    fn truncate_sync(&self, path: &str, size: u64) -> Result<(), VfsError> {
        self.ensure_writable()?;
        let resolved = self.sandbox.resolve_existing(path)?;
        if resolved.is_dir() {
            return Err(VfsError::IsADirectory);
        }
        let file = OpenOptions::new().write(true).open(&resolved)?;
        file.set_len(size)?;
        Ok(())
    }

    fn rename_sync(
        &self,
        from_path: &str,
        to_path: &str,
        replace_existing: bool,
    ) -> Result<(), VfsError> {
        self.ensure_writable()?;
        let src = self.sandbox.resolve_existing(from_path)?;
        if src == self.sandbox.root() {
            return Err(VfsError::PermissionDenied);
        }
        let dst = self.sandbox.resolve_target(to_path)?;
        if !replace_existing && dst.exists() {
            return Err(VfsError::AlreadyExists);
        }
        fs::rename(src, dst)?;
        Ok(())
    }

    fn unlink_sync(&self, path: &str) -> Result<(), VfsError> {
        self.ensure_writable()?;
        let target = self.sandbox.resolve_existing(path)?;
        if target == self.sandbox.root() {
            return Err(VfsError::PermissionDenied);
        }
        if target.is_dir() {
            return Err(VfsError::IsADirectory);
        }
        fs::remove_file(target)?;
        Ok(())
    }

    fn mkdir_sync(&self, path: &str) -> Result<(), VfsError> {
        self.ensure_writable()?;
        let target = self.sandbox.resolve_target(path)?;
        fs::create_dir(target)?;
        Ok(())
    }

    fn rmdir_sync(&self, path: &str) -> Result<(), VfsError> {
        self.ensure_writable()?;
        let target = self.sandbox.resolve_existing(path)?;
        if target == self.sandbox.root() {
            return Err(VfsError::PermissionDenied);
        }
        if !target.is_dir() {
            return Err(VfsError::NotADirectory);
        }
        fs::remove_dir(target)?;
        Ok(())
    }

    fn list_recent_media_sync(&self, limit: u32) -> Vec<v1::FileEntry> {
        let cap = if limit == 0 { 24 } else { limit as usize };
        let mut items = Vec::new();
        for dir in ["DCIM/Camera", "Pictures/Screenshots"] {
            if let Ok(entries) = self.read_dir_sync(dir, 512) {
                for entry in entries {
                    if entry.kind == v1::FileKind::Regular as i32
                        && (entry.mime_type.starts_with("image/")
                            || entry.mime_type.starts_with("video/"))
                    {
                        items.push(entry);
                    }
                }
            }
        }
        items.sort_by(|a, b| {
            b.modified_unix_ns
                .cmp(&a.modified_unix_ns)
                .then_with(|| a.path.cmp(&b.path))
        });
        items.truncate(cap);
        items
    }

    fn thumbnail_get_sync(
        &self,
        path: &str,
        _max_edge_px: u32,
    ) -> Result<v1::ThumbnailGetResponse, VfsError> {
        let entry = self.stat_sync(path)?;
        if entry.kind != v1::FileKind::Regular as i32 {
            return Err(VfsError::IsADirectory);
        }
        let (data, _) = self.read_range_sync(path, 0, 64 * 1024)?;
        Ok(v1::ThumbnailGetResponse {
            data,
            mime_type: entry.mime_type,
            width: 0,
            height: 0,
        })
    }

    fn stat_fs_sync(&self) -> v1::StatFsResponse {
        v1::StatFsResponse {
            total_bytes: 256 * 1024 * 1024 * 1024,
            free_bytes: 128 * 1024 * 1024 * 1024,
            available_bytes: 128 * 1024 * 1024 * 1024,
            volume_label: self.volume_label.clone(),
        }
    }
}

impl VfsBackend for LocalSandboxBackend {
    fn stat<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<v1::FileEntry, VfsError>> {
        Box::pin(async move { self.stat_sync(path) })
    }

    fn read_dir<'a>(
        &'a self,
        path: &'a str,
        max_entries: u32,
    ) -> BoxFuture<'a, Result<Vec<v1::FileEntry>, VfsError>> {
        Box::pin(async move { self.read_dir_sync(path, max_entries) })
    }

    fn read_range<'a>(
        &'a self,
        path: &'a str,
        offset: u64,
        length: u32,
    ) -> BoxFuture<'a, Result<(Vec<u8>, bool), VfsError>> {
        Box::pin(async move { self.read_range_sync(path, offset, length) })
    }

    fn write_range<'a>(
        &'a self,
        path: &'a str,
        offset: u64,
        data: &'a [u8],
        truncate_after: bool,
    ) -> BoxFuture<'a, Result<(u32, u64), VfsError>> {
        Box::pin(async move { self.write_range_sync(path, offset, data, truncate_after) })
    }

    fn create_file<'a>(
        &'a self,
        path: &'a str,
        exclusive: bool,
        _mode: u32,
    ) -> BoxFuture<'a, Result<v1::FileEntry, VfsError>> {
        Box::pin(async move { self.create_file_sync(path, exclusive) })
    }

    fn truncate<'a>(&'a self, path: &'a str, size: u64) -> BoxFuture<'a, Result<(), VfsError>> {
        Box::pin(async move { self.truncate_sync(path, size) })
    }

    fn rename<'a>(
        &'a self,
        from_path: &'a str,
        to_path: &'a str,
        replace_existing: bool,
    ) -> BoxFuture<'a, Result<(), VfsError>> {
        Box::pin(async move { self.rename_sync(from_path, to_path, replace_existing) })
    }

    fn unlink<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<(), VfsError>> {
        Box::pin(async move { self.unlink_sync(path) })
    }

    fn mkdir<'a>(&'a self, path: &'a str, _mode: u32) -> BoxFuture<'a, Result<(), VfsError>> {
        Box::pin(async move { self.mkdir_sync(path) })
    }

    fn rmdir<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<(), VfsError>> {
        Box::pin(async move { self.rmdir_sync(path) })
    }

    fn thumbnail_get<'a>(
        &'a self,
        path: &'a str,
        max_edge_px: u32,
    ) -> BoxFuture<'a, Result<v1::ThumbnailGetResponse, VfsError>> {
        Box::pin(async move { self.thumbnail_get_sync(path, max_edge_px) })
    }

    fn list_recent_media(&self, limit: u32) -> BoxFuture<'_, Result<Vec<v1::FileEntry>, VfsError>> {
        Box::pin(async move { Ok(self.list_recent_media_sync(limit)) })
    }

    fn stat_fs(&self) -> BoxFuture<'_, Result<v1::StatFsResponse, VfsError>> {
        Box::pin(async move { Ok(self.stat_fs_sync()) })
    }
}

fn system_time_to_unix_ns(ts: Option<SystemTime>) -> i64 {
    let Some(t) = ts else {
        return 0;
    };
    t.duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_nanos()).ok())
        .unwrap_or(0)
}

fn guess_mime_type(name: &str, kind: v1::FileKind) -> String {
    if kind == v1::FileKind::Directory {
        return String::new();
    }
    let ext = Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("png") => "image/png",
        Some("webp") => "image/webp",
        Some("gif") => "image/gif",
        Some("heic" | "heif") => "image/heic",
        Some("mp4" | "m4v") => "video/mp4",
        Some("mov") => "video/quicktime",
        Some("pdf") => "application/pdf",
        Some("txt" | "md") => "text/plain",
        _ => "application/octet-stream",
    }
    .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_over_100_path_traversal_null_byte_and_private_escape_payloads() {
        let outer = tempfile::tempdir().expect("outer");
        let root = outer.path().join("emulated_0");
        let secret = outer.path().join("secret.txt");
        fs::create_dir_all(root.join("DCIM/Camera")).expect("mkdir dcim");
        fs::create_dir_all(root.join("Android/data/com.bank")).expect("mkdir android data");
        fs::create_dir_all(root.join("Android/obb/com.game")).expect("mkdir android obb");
        fs::create_dir_all(root.join("data/data/com.bank")).expect("mkdir data data");
        fs::write(&secret, b"TOP_SECRET").expect("write secret");
        fs::write(root.join("Android/data/com.bank/token.txt"), b"TOKEN").expect("write token");
        fs::write(root.join("DCIM/Camera/safe.jpg"), b"JPEG").expect("write safe");

        let sandbox = PathSandbox::new(&root).expect("sandbox");
        // Sanity: legitimate file inside root resolves cleanly.
        assert!(sandbox.resolve_existing("DCIM/Camera/safe.jpg").is_ok());

        let mut payloads: Vec<String> = vec![
            "..".into(),
            "../secret.txt".into(),
            "../../etc/passwd".into(),
            "DCIM/../../secret.txt".into(),
            "DCIM/Camera/../../../secret.txt".into(),
            r"..\secret.txt".into(),
            r"DCIM\..\..\secret.txt".into(),
            "/../secret.txt".into(),
            "////..////secret.txt".into(),
            "DCIM/./../..".into(),
            "Android/data".into(),
            "Android/data/com.bank/token.txt".into(),
            "ANDROID/DATA/com.bank/token.txt".into(),
            "android/obb/com.game".into(),
            "data/data/com.bank".into(),
            "DATA/data/com.bank".into(),
            r"\\server\share\evil.txt".into(),
            "//server/share/evil.txt".into(),
            "C:/Windows/System32/cmd.exe".into(),
            r"C:\Windows\System32\cmd.exe".into(),
            "D:secret.txt".into(),
            "DCIM/photo.jpg:Zone.Identifier".into(),
            "DCIM/photo\0.jpg".into(),
            "\0".into(),
            "DCIM/line\nbreak.jpg".into(),
            "DCIM/carriage\rreturn.jpg".into(),
            "DCIM/tab\tchar.jpg".into(),
            "DCIM/del\x7fchar.jpg".into(),
        ];

        // Generate 90+ additional depth/encoding/control-char traversal variants -> >115 payloads total.
        for depth in 1..=25 {
            payloads.push(format!("{}secret.txt", "../".repeat(depth)));
            payloads.push(format!("DCIM/{}secret.txt", r"..\".repeat(depth)));
        }
        for ctrl in 0x00u8..0x20u8 {
            payloads.push(format!("DCIM/bad{}name.jpg", ctrl as char));
        }
        for sub in ["data", "DATA", "Data", "obb", "OBB", "Obb"] {
            payloads.push(format!("Android/{sub}/pkg/file.db"));
            payloads.push(format!("./Android/{sub}/pkg/file.db"));
            payloads.push(format!("Android\\{sub}\\pkg\\file.db"));
        }

        assert!(
            payloads.len() >= 110,
            "expected >= 110 security payloads, got {}",
            payloads.len()
        );

        for payload in &payloads {
            assert!(
                sandbox.resolve_existing(payload).is_err(),
                "resolve_existing MUST reject escape payload: {payload:?}"
            );
            assert!(
                sandbox.resolve_target(payload).is_err(),
                "resolve_target MUST reject escape payload: {payload:?}"
            );
        }

        // Verify symlink escape outside sandbox root is blocked on Unix.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&secret, root.join("DCIM/escape_link.jpg"))
                .expect("create escape symlink");
            std::os::unix::fs::symlink(outer.path(), root.join("DCIM/escape_dir"))
                .expect("create escape dir symlink");
            assert_eq!(
                sandbox.resolve_existing("DCIM/escape_link.jpg"),
                Err(VfsError::PermissionDenied)
            );
            assert_eq!(
                sandbox.resolve_target("DCIM/escape_link.jpg"),
                Err(VfsError::PermissionDenied)
            );
            assert_eq!(
                sandbox.resolve_existing("DCIM/escape_dir/secret.txt"),
                Err(VfsError::PermissionDenied)
            );
            assert_eq!(
                sandbox.resolve_target("DCIM/escape_dir/new_outside.txt"),
                Err(VfsError::PermissionDenied)
            );
        }
    }
}
