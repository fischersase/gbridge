//! Pure-Rust Linux FUSE3 adapter (`fuser 0.19`) backed by [`VfsEngine`] (`ADR-0003`, `FR-VFS-001`).
//!
//! Uses `fuser`'s native `/dev/fuse` + `fusermount3` implementation with zero `libfuse3-dev`
//! C-library dependency, `unsafe_code = "forbid"`, multi-threaded worker pool (`clone_fd = true`),
//! `FUSE_DO_READDIRPLUS`, and full POSIX read/write/create/truncate/rename/mkdir/rmdir/unlink.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fuser::{
    BackgroundSession, BsdFileFlags, Config, Errno, FileAttr, FileHandle, FileType, Filesystem,
    FopenFlags, Generation, INodeNo, InitFlags, KernelConfig, LockOwner, MountOption, OpenFlags,
    Owner, RenameFlags, ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory, ReplyDirectoryPlus,
    ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs, ReplyWrite, Request, SessionACL, TimeOrNow,
    WriteFlags,
};
use gbridge_proto::v1;

use crate::engine::VfsEngine;

const ROOT_INO: u64 = 1;

/// Bidirectional table assigning stable FUSE inode numbers to normalized virtual paths.
struct InodeTable {
    next_ino: AtomicU64,
    by_ino: RwLock<HashMap<u64, String>>,
    by_path: RwLock<HashMap<String, u64>>,
}

impl InodeTable {
    fn new() -> Self {
        let mut by_ino = HashMap::new();
        let mut by_path = HashMap::new();
        by_ino.insert(ROOT_INO, String::new());
        by_path.insert(String::new(), ROOT_INO);
        Self {
            next_ino: AtomicU64::new(ROOT_INO + 1),
            by_ino: RwLock::new(by_ino),
            by_path: RwLock::new(by_path),
        }
    }

    fn path_for(&self, ino: u64) -> Option<String> {
        self.by_ino.read().ok()?.get(&ino).cloned()
    }

    fn get_or_insert(&self, path: &str) -> u64 {
        if let Ok(read) = self.by_path.read()
            && let Some(&ino) = read.get(path)
        {
            return ino;
        }
        let mut by_path = self.by_path.write().expect("inode path lock");
        if let Some(&ino) = by_path.get(path) {
            return ino;
        }
        let ino = self.next_ino.fetch_add(1, Ordering::Relaxed);
        by_path.insert(path.to_owned(), ino);
        if let Ok(mut by_ino) = self.by_ino.write() {
            by_ino.insert(ino, path.to_owned());
        }
        ino
    }

    fn remove_path(&self, path: &str) {
        if let Ok(mut by_path) = self.by_path.write()
            && let Some(ino) = by_path.remove(path)
            && let Ok(mut by_ino) = self.by_ino.write()
        {
            by_ino.remove(&ino);
        }
    }

    fn rename_path(&self, old_path: &str, new_path: &str) {
        if let Ok(mut by_path) = self.by_path.write()
            && let Ok(mut by_ino) = self.by_ino.write()
        {
            if let Some(replaced_ino) = by_path.remove(new_path) {
                by_ino.remove(&replaced_ino);
            }
            if let Some(ino) = by_path.remove(old_path) {
                by_path.insert(new_path.to_owned(), ino);
                by_ino.insert(ino, new_path.to_owned());
            }
            let prefix = format!("{old_path}/");
            let descendants: Vec<(String, u64)> = by_path
                .iter()
                .filter(|(k, _)| k.starts_with(&prefix))
                .map(|(k, &v)| (k.clone(), v))
                .collect();
            for (old_desc, ino) in descendants {
                by_path.remove(&old_desc);
                let suffix = &old_desc[prefix.len()..];
                let new_desc = format!("{new_path}/{suffix}");
                by_path.insert(new_desc.clone(), ino);
                by_ino.insert(ino, new_desc);
            }
        }
    }
}

/// Linux FUSE3 filesystem forwarding kernel upcalls into [`VfsEngine`].
pub struct GbridgeFuseFs {
    engine: Arc<VfsEngine>,
    inodes: InodeTable,
    uid: u32,
    gid: u32,
}

impl GbridgeFuseFs {
    /// Construct a new FUSE3 adapter backed by `engine`.
    #[must_use]
    pub fn new(engine: Arc<VfsEngine>) -> Self {
        Self {
            engine,
            inodes: InodeTable::new(),
            uid: current_id("-u"),
            gid: current_id("-g"),
        }
    }

    fn join_child(&self, parent: INodeNo, name: &OsStr) -> Result<String, Errno> {
        let parent_path = self.inodes.path_for(parent.0).ok_or(Errno::ENOENT)?;
        let name_str = name.to_str().ok_or(Errno::EINVAL)?;
        if parent_path.is_empty() {
            Ok(name_str.to_owned())
        } else {
            Ok(format!("{parent_path}/{name_str}"))
        }
    }

    fn to_fuse_attr(&self, ino: u64, entry: &v1::FileEntry) -> FileAttr {
        let mtime = unix_ns_to_system_time(entry.modified_unix_ns);
        let crtime = unix_ns_to_system_time(entry.created_unix_ns.max(entry.modified_unix_ns));
        let is_dir = entry.kind == v1::FileKind::Directory as i32;
        let kind = if is_dir {
            FileType::Directory
        } else {
            FileType::RegularFile
        };
        let default_mode: u16 = if is_dir {
            if entry.read_only { 0o555 } else { 0o755 }
        } else if entry.read_only {
            0o444
        } else {
            0o644
        };
        let perm = u16::try_from(entry.mode & 0o777)
            .ok()
            .filter(|m| *m != 0)
            .unwrap_or(default_mode);

        FileAttr {
            ino: INodeNo(ino),
            size: entry.size,
            blocks: entry.size.div_ceil(512),
            atime: mtime,
            mtime,
            ctime: mtime,
            crtime,
            kind,
            perm,
            nlink: if is_dir { 2 } else { 1 },
            uid: self.uid,
            gid: self.gid,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        }
    }
}

fn unix_ns_to_system_time(ns: i64) -> SystemTime {
    u64::try_from(ns).map_or(UNIX_EPOCH, |u| UNIX_EPOCH + Duration::from_nanos(u))
}

fn current_id(flag: &str) -> u32 {
    Command::new("id")
        .arg(flag)
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(1000)
}

impl Filesystem for GbridgeFuseFs {
    fn init(&mut self, _req: &Request, config: &mut KernelConfig) -> io::Result<()> {
        let _ = config.add_capabilities(InitFlags::FUSE_DO_READDIRPLUS);
        let _ = config.add_capabilities(InitFlags::FUSE_ASYNC_READ);
        let _ = config.set_max_readahead(512 * 1024);
        Ok(())
    }

    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let path = match self.join_child(parent, name) {
            Ok(p) => p,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        match self.engine.stat_blocking(&path) {
            Ok(entry) => {
                let ino = self.inodes.get_or_insert(&entry.path);
                let attr = self.to_fuse_attr(ino, &entry);
                let ttl = self.engine.metadata_ttl();
                reply.entry(&ttl, &attr, Generation(0));
            }
            Err(err) => reply.error(Errno::from_i32(err.to_posix_errno())),
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        let Some(path) = self.inodes.path_for(ino.0) else {
            reply.error(Errno::ENOENT);
            return;
        };
        match self.engine.stat_blocking(&path) {
            Ok(entry) => {
                let attr = self.to_fuse_attr(ino.0, &entry);
                let ttl = self.engine.metadata_ttl();
                reply.attr(&ttl, &attr);
            }
            Err(err) => reply.error(Errno::from_i32(err.to_posix_errno())),
        }
    }

    fn setattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        _mode: Option<u32>,
        _uid: Option<u32>,
        _gid: Option<u32>,
        size: Option<u64>,
        _atime: Option<TimeOrNow>,
        _mtime: Option<TimeOrNow>,
        _ctime: Option<SystemTime>,
        _fh: Option<FileHandle>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<BsdFileFlags>,
        _kill_suid_gid: bool,
        reply: ReplyAttr,
    ) {
        let Some(path) = self.inodes.path_for(ino.0) else {
            reply.error(Errno::ENOENT);
            return;
        };
        if let Some(new_size) = size
            && let Err(err) = self.engine.truncate_blocking(&path, new_size)
        {
            reply.error(Errno::from_i32(err.to_posix_errno()));
            return;
        }
        match self.engine.stat_blocking(&path) {
            Ok(entry) => {
                let attr = self.to_fuse_attr(ino.0, &entry);
                let ttl = self.engine.metadata_ttl();
                reply.attr(&ttl, &attr);
            }
            Err(err) => reply.error(Errno::from_i32(err.to_posix_errno())),
        }
    }

    fn open(
        &self,
        _req: &Request,
        ino: INodeNo,
        _flags: OpenFlags,
        _kill_suid_gid: bool,
        reply: ReplyOpen,
    ) {
        let Some(path) = self.inodes.path_for(ino.0) else {
            reply.error(Errno::ENOENT);
            return;
        };
        match self.engine.stat_blocking(&path) {
            Ok(_) => reply.opened(FileHandle(ino.0), FopenFlags::empty()),
            Err(err) => reply.error(Errno::from_i32(err.to_posix_errno())),
        }
    }

    fn create(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        _umask: u32,
        _flags: i32,
        _kill_suid_gid: bool,
        _owner: Owner,
        reply: ReplyCreate,
    ) {
        let path = match self.join_child(parent, name) {
            Ok(p) => p,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        match self.engine.create_file_blocking(&path, false, mode) {
            Ok(entry) => {
                let ino = self.inodes.get_or_insert(&entry.path);
                let attr = self.to_fuse_attr(ino, &entry);
                let ttl = self.engine.metadata_ttl();
                reply.created(
                    &ttl,
                    &attr,
                    Generation(0),
                    FileHandle(ino),
                    FopenFlags::empty(),
                );
            }
            Err(err) => reply.error(Errno::from_i32(err.to_posix_errno())),
        }
    }

    fn read(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyData,
    ) {
        let Some(path) = self.inodes.path_for(ino.0) else {
            reply.error(Errno::ENOENT);
            return;
        };
        match self
            .engine
            .read_range_blocking(&path, offset, size as usize)
        {
            Ok(data) => reply.data(&data),
            Err(err) => reply.error(Errno::from_i32(err.to_posix_errno())),
        }
    }

    fn write(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        data: &[u8],
        _write_flags: WriteFlags,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        let Some(path) = self.inodes.path_for(ino.0) else {
            reply.error(Errno::ENOENT);
            return;
        };
        match self.engine.write_range_blocking(&path, offset, data, false) {
            Ok((written, _)) => reply.written(written),
            Err(err) => reply.error(Errno::from_i32(err.to_posix_errno())),
        }
    }

    fn unlink(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let path = match self.join_child(parent, name) {
            Ok(p) => p,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        match self.engine.unlink_blocking(&path) {
            Ok(()) => {
                self.inodes.remove_path(&path);
                reply.ok();
            }
            Err(err) => reply.error(Errno::from_i32(err.to_posix_errno())),
        }
    }

    fn mkdir(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        _umask: u32,
        _owner: Owner,
        reply: ReplyEntry,
    ) {
        let path = match self.join_child(parent, name) {
            Ok(p) => p,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        if let Err(err) = self.engine.mkdir_blocking(&path, mode) {
            reply.error(Errno::from_i32(err.to_posix_errno()));
            return;
        }
        match self.engine.stat_blocking(&path) {
            Ok(entry) => {
                let ino = self.inodes.get_or_insert(&entry.path);
                let attr = self.to_fuse_attr(ino, &entry);
                let ttl = self.engine.metadata_ttl();
                reply.entry(&ttl, &attr, Generation(0));
            }
            Err(err) => reply.error(Errno::from_i32(err.to_posix_errno())),
        }
    }

    fn rmdir(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let path = match self.join_child(parent, name) {
            Ok(p) => p,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        match self.engine.rmdir_blocking(&path) {
            Ok(()) => {
                self.inodes.remove_path(&path);
                reply.ok();
            }
            Err(err) => reply.error(Errno::from_i32(err.to_posix_errno())),
        }
    }

    fn rename(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        newparent: INodeNo,
        newname: &OsStr,
        _flags: RenameFlags,
        _owner: Option<Owner>,
        reply: ReplyEmpty,
    ) {
        let old_path = match self.join_child(parent, name) {
            Ok(p) => p,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        let new_path = match self.join_child(newparent, newname) {
            Ok(p) => p,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        match self.engine.rename_blocking(&old_path, &new_path, true) {
            Ok(()) => {
                self.inodes.rename_path(&old_path, &new_path);
                reply.ok();
            }
            Err(err) => reply.error(Errno::from_i32(err.to_posix_errno())),
        }
    }

    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        let Some(path) = self.inodes.path_for(ino.0) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let entries = match self.engine.read_dir_blocking(&path) {
            Ok(e) => e,
            Err(err) => {
                reply.error(Errno::from_i32(err.to_posix_errno()));
                return;
            }
        };

        let mut rows: Vec<(u64, FileType, &str)> = Vec::with_capacity(entries.len() + 2);
        rows.push((ino.0, FileType::Directory, "."));
        rows.push((ino.0, FileType::Directory, ".."));
        for e in &entries {
            let child_ino = self.inodes.get_or_insert(&e.path);
            let kind = if e.kind == v1::FileKind::Directory as i32 {
                FileType::Directory
            } else {
                FileType::RegularFile
            };
            rows.push((child_ino, kind, e.name.as_str()));
        }

        let skip = usize::try_from(offset).unwrap_or(usize::MAX);
        for (idx, (child_ino, kind, name)) in rows.into_iter().enumerate().skip(skip) {
            if reply.add(INodeNo(child_ino), (idx + 1) as u64, kind, name) {
                break;
            }
        }
        reply.ok();
    }

    fn readdirplus(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectoryPlus,
    ) {
        let Some(path) = self.inodes.path_for(ino.0) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let entries = match self.engine.read_dir_blocking(&path) {
            Ok(e) => e,
            Err(err) => {
                reply.error(Errno::from_i32(err.to_posix_errno()));
                return;
            }
        };

        let ttl = self.engine.metadata_ttl();
        let dir_attr = self.engine.stat_blocking(&path).map_or_else(
            |_| FileAttr {
                ino,
                size: 0,
                blocks: 0,
                atime: UNIX_EPOCH,
                mtime: UNIX_EPOCH,
                ctime: UNIX_EPOCH,
                crtime: UNIX_EPOCH,
                kind: FileType::Directory,
                perm: 0o555,
                nlink: 2,
                uid: self.uid,
                gid: self.gid,
                rdev: 0,
                blksize: 4096,
                flags: 0,
            },
            |e| self.to_fuse_attr(ino.0, &e),
        );

        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        if start == 0 && reply.add(ino, 1, ".", &ttl, &dir_attr, Generation(0)) {
            reply.ok();
            return;
        }
        if start <= 1 && reply.add(ino, 2, "..", &ttl, &dir_attr, Generation(0)) {
            reply.ok();
            return;
        }

        let entry_start = start.saturating_sub(2);
        for (idx, entry) in entries.iter().enumerate().skip(entry_start) {
            let child_ino = self.inodes.get_or_insert(&entry.path);
            let attr = self.to_fuse_attr(child_ino, entry);
            let next_offset = (idx + 3) as u64;
            if reply.add(
                INodeNo(child_ino),
                next_offset,
                &entry.name,
                &ttl,
                &attr,
                Generation(0),
            ) {
                break;
            }
        }
        reply.ok();
    }

    fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        let block_size = 4096u64;
        if let Ok(info) = self.engine.stat_fs_blocking() {
            reply.statfs(
                info.total_bytes / block_size,
                info.free_bytes / block_size,
                info.available_bytes / block_size,
                1_000_000,
                900_000,
                4096,
                255,
                4096,
            );
        } else {
            reply.statfs(
                64 * 1024 * 1024,
                32 * 1024 * 1024,
                32 * 1024 * 1024,
                1_000_000,
                900_000,
                4096,
                255,
                4096,
            );
        }
    }
}

/// Linux `ENOTCONN` ("Transport endpoint is not connected"), returned when `stat()` hits a stale FUSE mount.
const LINUX_ENOTCONN: i32 = 107;

/// Encode a mountpoint path the same way Linux `/proc/self/mountinfo` (`mangle_path`) does.
fn escape_mountinfo_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let trimmed = if raw.len() > 1 {
        raw.trim_end_matches('/')
    } else {
        raw.as_ref()
    };
    let mut out = String::with_capacity(trimmed.len());
    for ch in trimmed.chars() {
        match ch {
            ' ' => out.push_str("\\040"),
            '\t' => out.push_str("\\011"),
            '\n' => out.push_str("\\012"),
            '\\' => out.push_str("\\134"),
            _ => out.push(ch),
        }
    }
    out
}

/// Find the topmost filesystem type mounted at `mountpoint` from `/proc/self/mountinfo` contents.
fn find_mountinfo_fstype<'a>(mountinfo: &'a str, mountpoint: &Path) -> Option<&'a str> {
    let target = escape_mountinfo_path(mountpoint);
    let mut found = None;
    for line in mountinfo.lines() {
        let mut fields = line.split(' ');
        // Format: id parent major:minor root mountpoint opts [optional...] - fstype source superopts
        let Some(mp) = fields.nth(4) else {
            continue;
        };
        if mp != target {
            continue;
        }
        let mut after_sep = fields.skip_while(|f| *f != "-");
        let _sep = after_sep.next();
        found = Some(after_sep.next().unwrap_or(""));
    }
    found
}

fn mounted_fstype(mountpoint: &Path) -> Option<String> {
    let info = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
    find_mountinfo_fstype(&info, mountpoint).map(ToOwned::to_owned)
}

fn is_stale_transport_endpoint(path: &Path) -> bool {
    matches!(
        std::fs::symlink_metadata(path),
        Err(ref err) if err.raw_os_error() == Some(LINUX_ENOTCONN)
    )
}

fn force_lazy_unmount(mountpoint: &Path) {
    let run = |program: &str, args: &[&str]| -> bool {
        Command::new(program)
            .args(args)
            .arg(mountpoint)
            .status()
            .is_ok_and(|status| status.success())
    };
    if !run("fusermount3", &["-uz"]) && !run("fusermount", &["-uz"]) {
        let _ = run("umount", &["-l"]);
    }
}

/// Detach any leftover or broken (`ENOTCONN`) FUSE mount at `mountpoint` before remounting.
fn cleanup_stale_mount(mountpoint: &Path) {
    for _ in 0..3 {
        let stale_endpoint = is_stale_transport_endpoint(mountpoint);
        let fuse_mounted = mounted_fstype(mountpoint)
            .is_some_and(|fs| fs == "fuse.gbridge" || fs.starts_with("fuse"));
        if !stale_endpoint && !fuse_mounted {
            return;
        }
        force_lazy_unmount(mountpoint);
        for _ in 0..20 {
            if !is_stale_transport_endpoint(mountpoint) && mounted_fstype(mountpoint).is_none() {
                return;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}

/// Active Linux FUSE3 mount handle with deterministic clean unmount + lazy fallback.
pub struct MountedFuse {
    mountpoint: PathBuf,
    session: Option<BackgroundSession>,
}

impl MountedFuse {
    /// Mount [`GbridgeFuseFs`] at `mountpoint` using multi-threaded pure-Rust FUSE3.
    ///
    /// Automatically detaches any stale/leftover FUSE mount (e.g. `ENOTCONN` after a crash or
    /// busy unmount on paths containing spaces like `~/Google Pixel`) before mounting.
    ///
    /// # Errors
    /// Returns an `io::Error` if creating `mountpoint` or mounting `/dev/fuse` fails.
    pub fn mount(engine: Arc<VfsEngine>, mountpoint: &Path, fs_name: &str) -> io::Result<Self> {
        cleanup_stale_mount(mountpoint);
        std::fs::create_dir_all(mountpoint)?;
        let mut config = Config::default();
        let mut opts = vec![
            MountOption::FSName(fs_name.to_owned()),
            MountOption::Subtype("gbridge".to_owned()),
            MountOption::NoAtime,
            MountOption::NoDev,
            MountOption::NoSuid,
        ];
        if engine.is_read_only() {
            opts.push(MountOption::RO);
        }
        config.mount_options = opts;
        config.acl = SessionACL::Owner;
        config.n_threads = Some(8);
        config.clone_fd = true;

        let fs = GbridgeFuseFs::new(engine);
        let session = fuser::spawn_mount(fs, mountpoint, &config)?;
        Ok(Self {
            mountpoint: mountpoint.to_path_buf(),
            session: Some(session),
        })
    }

    /// Returns `true` if `mountpoint` is actively mounted as FUSE and responds to `stat()`.
    #[must_use]
    pub fn is_mount_healthy(mountpoint: &Path) -> bool {
        mounted_fstype(mountpoint).is_some_and(|fs| fs.starts_with("fuse"))
            && std::fs::symlink_metadata(mountpoint).is_ok()
    }

    /// Mounted directory path.
    #[must_use]
    pub fn mountpoint(&self) -> &Path {
        &self.mountpoint
    }

    /// Explicitly unmount the FUSE3 volume cleanly.
    pub fn unmount(mut self) {
        self.unmount_inner();
    }

    fn unmount_inner(&mut self) {
        if let Some(session) = self.session.take() {
            drop(session);
            if mounted_fstype(&self.mountpoint).is_some()
                || is_stale_transport_endpoint(&self.mountpoint)
            {
                force_lazy_unmount(&self.mountpoint);
            }
        }
    }
}

impl Drop for MountedFuse {
    fn drop(&mut self) {
        self.unmount_inner();
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::Arc;

    use crate::{LocalSandboxBackend, VfsEngine, VfsEngineConfig};

    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_fuse3_mount_supports_curated_read_write_rename_and_clean_unmount() {
        // Skip cleanly on headless Linux containers where `/dev/fuse` is absent (e.g., restricted CI).
        if !Path::new("/dev/fuse").exists() {
            return;
        }
        let backing = tempfile::tempdir().expect("backing");
        let mount_dir = tempfile::tempdir().expect("mount");
        fs::create_dir_all(backing.path().join("DCIM/Camera")).expect("mkdir camera");
        fs::create_dir_all(backing.path().join("Documents")).expect("mkdir docs");
        fs::write(
            backing.path().join("DCIM/Camera/IMG_001.jpg"),
            b"pixel-photo-bytes",
        )
        .expect("write photo");

        let backend =
            Arc::new(LocalSandboxBackend::new(backing.path(), "Google Pixel").expect("be"));
        let engine = VfsEngine::new(
            backend,
            &tokio::runtime::Handle::current(),
            VfsEngineConfig::default(),
        );

        let Ok(mounted) = MountedFuse::mount(engine, mount_dir.path(), "gbridge-test") else {
            // Host CI runner may deny unprivileged user mounts (`fusermount3` disabled).
            return;
        };

        let mp = mounted.mountpoint().to_path_buf();
        tokio::task::spawn_blocking(move || {
            // Curated shortcut resolves DCIM/Camera transparently
            let photo = fs::read(mp.join("Photos & Camera/IMG_001.jpg")).expect("read photo");
            assert_eq!(photo, b"pixel-photo-bytes");

            // Full POSIX write, rename, mkdir, unlink through the live Linux FUSE3 kernel mount
            fs::create_dir(mp.join("Documents/Notes")).expect("mkdir via fuse");
            let note = mp.join("Documents/Notes/draft.txt");
            fs::write(&note, b"edited from linux").expect("write via fuse");
            assert_eq!(fs::read(&note).expect("read back"), b"edited from linux");

            let final_note = mp.join("Documents/Notes/final.txt");
            fs::rename(&note, &final_note).expect("rename via fuse");
            assert!(!note.exists());
            assert_eq!(
                fs::read(&final_note).expect("read renamed"),
                b"edited from linux"
            );

            fs::remove_file(&final_note).expect("unlink via fuse");
            fs::remove_dir(mp.join("Documents/Notes")).expect("rmdir via fuse");
        })
        .await
        .expect("blocking fuse ops");

        mounted.unmount();
    }

    #[test]
    fn mountinfo_parser_matches_octal_escaped_paths_with_spaces() {
        let sample = "\
3094 32 0:102 / /home/alice/Google\\040Pixel rw,nosuid,nodev,noatime shared:2612 - fuse.gbridge Google\\040Pixel\\04010\\040Pro rw,user_id=1000,group_id=1000
3095 32 0:103 / /home/alice/GoogleDrive rw,nosuid,nodev shared:2613 - fuse.rclone gdrive: rw,user_id=1000
";
        assert_eq!(
            escape_mountinfo_path(Path::new("/home/alice/Google Pixel/")),
            "/home/alice/Google\\040Pixel"
        );
        assert_eq!(
            find_mountinfo_fstype(sample, Path::new("/home/alice/Google Pixel")),
            Some("fuse.gbridge")
        );
        assert_eq!(
            find_mountinfo_fstype(sample, Path::new("/home/alice/Google Pixel/")),
            Some("fuse.gbridge")
        );
        assert_eq!(
            find_mountinfo_fstype(sample, Path::new("/home/alice/GoogleDrive")),
            Some("fuse.rclone")
        );
        assert_eq!(
            find_mountinfo_fstype(sample, Path::new("/home/alice/Other")),
            None
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_fuse3_mount_recovers_existing_mount_on_path_with_spaces() {
        if !Path::new("/dev/fuse").exists() {
            return;
        }
        let backing = tempfile::tempdir().expect("backing");
        let mount_parent = tempfile::tempdir().expect("mount_parent");
        let mount_path = mount_parent.path().join("Google Pixel");
        fs::create_dir_all(backing.path().join("Documents")).expect("mkdir docs");
        fs::write(backing.path().join("Documents/hello.txt"), b"ok").expect("write hello");

        let make_engine = || {
            let backend =
                Arc::new(LocalSandboxBackend::new(backing.path(), "Google Pixel").expect("be"));
            VfsEngine::new(
                backend,
                &tokio::runtime::Handle::current(),
                VfsEngineConfig::default(),
            )
        };

        let Ok(first) = MountedFuse::mount(make_engine(), &mount_path, "Google Pixel 10 Pro")
        else {
            return;
        };
        assert!(MountedFuse::is_mount_healthy(&mount_path));

        // Simulate a remount while a previous FUSE mount is still attached at a space-containing path.
        let second = MountedFuse::mount(make_engine(), &mount_path, "Google Pixel 10 Pro")
            .expect("remount over existing fuse mount must recover cleanly");
        assert!(MountedFuse::is_mount_healthy(&mount_path));

        let mp = mount_path.clone();
        tokio::task::spawn_blocking(move || {
            let content = fs::read(mp.join("Documents/hello.txt")).expect("read via remount");
            assert_eq!(content, b"ok");
        })
        .await
        .expect("blocking read");

        second.unmount();
        drop(first);
        assert!(!MountedFuse::is_mount_healthy(&mount_path));
    }
}
