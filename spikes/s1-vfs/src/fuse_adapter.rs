//! Pure-Rust Linux FUSE3 adapter (`fuser 0.19`) backed by [`VfsEngine`].
//!
//! Uses `fuser`'s native `/dev/fuse` + `fusermount3` implementation with zero `libfuse3-dev`
//! C-library dependency, multi-threaded worker pool (`clone_fd = true`), and `FUSE_DO_READDIRPLUS`.

use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fuser::{
    BackgroundSession, Config, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags,
    Generation, INodeNo, InitFlags, KernelConfig, LockOwner, MountOption, OpenFlags, ReplyAttr,
    ReplyData, ReplyDirectory, ReplyDirectoryPlus, ReplyEntry, ReplyOpen, ReplyStatfs, Request,
    SessionACL,
};

use crate::engine::VfsEngine;
use crate::protocol::{EntryKind, FileMeta};

/// Linux FUSE3 filesystem wrapper forwarding kernel upcalls into [`VfsEngine`].
pub struct SpikeFuseFs {
    engine: Arc<VfsEngine>,
    uid: u32,
    gid: u32,
}

impl SpikeFuseFs {
    #[must_use]
    pub fn new(engine: Arc<VfsEngine>) -> Self {
        let uid = current_id("-u");
        let gid = current_id("-g");
        Self { engine, uid, gid }
    }

    fn to_fuse_attr(&self, meta: FileMeta) -> FileAttr {
        let ts = UNIX_EPOCH + Duration::from_secs(meta.mtime_secs);
        let kind = match meta.kind {
            EntryKind::Directory => FileType::Directory,
            EntryKind::RegularFile => FileType::RegularFile,
        };
        FileAttr {
            ino: INodeNo(meta.ino),
            size: meta.size,
            blocks: meta.size.div_ceil(512),
            atime: ts,
            mtime: ts,
            ctime: ts,
            crtime: ts,
            kind,
            perm: meta.perm,
            nlink: meta.nlink,
            uid: self.uid,
            gid: self.gid,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        }
    }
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

impl Filesystem for SpikeFuseFs {
    fn init(&mut self, _req: &Request, config: &mut KernelConfig) -> io::Result<()> {
        // Opt into READDIRPLUS and ASYNC_READ when supported by the host kernel.
        let _ = config.add_capabilities(InitFlags::FUSE_DO_READDIRPLUS);
        let _ = config.add_capabilities(InitFlags::FUSE_ASYNC_READ);
        let _ = config.set_max_readahead(512 * 1024);
        Ok(())
    }

    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let Some(name_str) = name.to_str() else {
            reply.error(Errno::ENOENT);
            return;
        };
        match self.engine.lookup_blocking(parent.0, name_str) {
            Ok(meta) => {
                let attr = self.to_fuse_attr(meta);
                let ttl = self.engine.metadata_ttl();
                reply.entry(&ttl, &attr, Generation(0));
            }
            Err(err) => reply.error(Errno::from_i32(err.to_posix_errno())),
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        match self.engine.getattr_blocking(ino.0) {
            Ok(meta) => {
                let attr = self.to_fuse_attr(meta);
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
        if self.engine.is_disconnected() {
            reply.error(Errno::ENOTCONN);
            return;
        }
        match self.engine.getattr_blocking(ino.0) {
            Ok(_) => reply.opened(FileHandle(ino.0), FopenFlags::empty()),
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
        match self
            .engine
            .read_range_blocking(ino.0, offset, size as usize)
        {
            Ok(data) => reply.data(&data),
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
        let entries = match self.engine.readdir_blocking(ino.0) {
            Ok(entries) => entries,
            Err(err) => {
                reply.error(Errno::from_i32(err.to_posix_errno()));
                return;
            }
        };

        let mut all: Vec<(u64, FileType, &str)> = Vec::with_capacity(entries.len() + 2);
        all.push((ino.0, FileType::Directory, "."));
        all.push((ino.0, FileType::Directory, ".."));
        for e in entries.iter() {
            let kind = match e.meta.kind {
                EntryKind::Directory => FileType::Directory,
                EntryKind::RegularFile => FileType::RegularFile,
            };
            all.push((e.meta.ino, kind, e.name.as_str()));
        }

        for (idx, (child_ino, kind, name)) in all.into_iter().enumerate().skip(offset as usize) {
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
        let entries = match self.engine.readdir_blocking(ino.0) {
            Ok(entries) => entries,
            Err(err) => {
                reply.error(Errno::from_i32(err.to_posix_errno()));
                return;
            }
        };

        let ttl = self.engine.metadata_ttl();
        let dir_attr = match self.engine.getattr_blocking(ino.0) {
            Ok(meta) => self.to_fuse_attr(meta),
            Err(_) => FileAttr {
                ino,
                size: 4096,
                blocks: 8,
                atime: SystemTime::UNIX_EPOCH,
                mtime: SystemTime::UNIX_EPOCH,
                ctime: SystemTime::UNIX_EPOCH,
                crtime: SystemTime::UNIX_EPOCH,
                kind: FileType::Directory,
                perm: 0o555,
                nlink: 2,
                uid: self.uid,
                gid: self.gid,
                rdev: 0,
                blksize: 4096,
                flags: 0,
            },
        };

        let start = offset as usize;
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
            let attr = self.to_fuse_attr(entry.meta);
            let next_offset = (idx + 3) as u64;
            if reply.add(
                INodeNo(entry.meta.ino),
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
        reply.statfs(
            128 * 1024 * 1024,
            64 * 1024 * 1024,
            64 * 1024 * 1024,
            1_000_000,
            900_000,
            4096,
            255,
            4096,
        );
    }
}

/// Mounted FUSE3 session with clean unmount and lazy-unmount fallback.
pub struct MountedFuse {
    mountpoint: PathBuf,
    session: Option<BackgroundSession>,
}

impl MountedFuse {
    /// Mount [`SpikeFuseFs`] at `mountpoint` using multi-threaded pure-Rust FUSE3.
    ///
    /// # Errors
    /// Returns an error if `/dev/fuse` or `fusermount3` fails to mount.
    pub fn mount(engine: Arc<VfsEngine>, mountpoint: &Path) -> io::Result<Self> {
        let mut config = Config::default();
        config.mount_options = vec![
            MountOption::FSName("gbridge-s1-pixel".to_owned()),
            MountOption::Subtype("gbridge".to_owned()),
            MountOption::RO,
            MountOption::NoAtime,
            MountOption::NoDev,
            MountOption::NoSuid,
        ];
        config.acl = SessionACL::Owner;
        config.n_threads = Some(8);
        config.clone_fd = true;

        let fs = SpikeFuseFs::new(engine);
        let session = fuser::spawn_mount(fs, mountpoint, &config)?;
        Ok(Self {
            mountpoint: mountpoint.to_path_buf(),
            session: Some(session),
        })
    }

    /// Explicitly unmount the FUSE3 volume, falling back to `fusermount3 -uz` if busy.
    pub fn unmount(mut self) {
        self.unmount_inner();
    }

    fn unmount_inner(&mut self) {
        if let Some(session) = self.session.take() {
            drop(session);
            // Only fall back to lazy unmount if the mountpoint is still listed in mountinfo.
            let target = self.mountpoint.to_string_lossy();
            let still_mounted = std::fs::read_to_string("/proc/self/mountinfo")
                .is_ok_and(|info| info.contains(target.as_ref()));
            if still_mounted {
                let _ = Command::new("fusermount3")
                    .args(["-uz"])
                    .arg(&self.mountpoint)
                    .status();
            }
        }
    }
}

impl Drop for MountedFuse {
    fn drop(&mut self) {
        self.unmount_inner();
    }
}
