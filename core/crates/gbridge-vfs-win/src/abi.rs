//! Exact C ABI layout definitions and pure-Rust translation helpers for `WinFsp` 2.x.
//!
//! Field layouts and static size assertions match upstream `billziss-gh/winfsp`
//! (`inc/winfsp/fsctl.h` and `inc/winfsp/winfsp.h`). This module contains zero `unsafe` code
//! and is unit-tested on both Linux and Windows CI runners.

use std::ffi::c_void;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::ptr;

use gbridge_proto::v1;

/// `STATUS_SUCCESS` (`0x0000_0000`).
pub const STATUS_SUCCESS: u32 = 0x0000_0000;
/// `STATUS_END_OF_FILE` (`0xC000_0011`).
pub const STATUS_END_OF_FILE: u32 = 0xC000_0011;
/// `STATUS_ACCESS_DENIED` (`0xC000_0022`).
pub const STATUS_ACCESS_DENIED: u32 = 0xC000_0022;
/// `STATUS_OBJECT_NAME_NOT_FOUND` (`0xC000_0034`).
pub const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xC000_0034;
/// `STATUS_FILE_IS_A_DIRECTORY` (`0xC000_00BA`).
pub const STATUS_FILE_IS_A_DIRECTORY: u32 = 0xC000_00BA;
/// `STATUS_DIRECTORY_NOT_EMPTY` (`0xC000_0101`).
pub const STATUS_DIRECTORY_NOT_EMPTY: u32 = 0xC000_0101;
/// `STATUS_NOT_A_DIRECTORY` (`0xC000_0103`).
pub const STATUS_NOT_A_DIRECTORY: u32 = 0xC000_0103;
/// `STATUS_DEVICE_NOT_CONNECTED` (`0xC000_009D`).
pub const STATUS_DEVICE_NOT_CONNECTED: u32 = 0xC000_009D;

/// `FILE_ATTRIBUTE_READONLY`.
pub const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;
/// `FILE_ATTRIBUTE_DIRECTORY`.
pub const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
/// `FILE_ATTRIBUTE_ARCHIVE`.
pub const FILE_ATTRIBUTE_ARCHIVE: u32 = 0x0000_0020;

/// `FILE_DIRECTORY_FILE` create option bit.
pub const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
/// `FspCleanupDelete` flag passed to `Cleanup`.
pub const FSP_CLEANUP_DELETE: u32 = 0x01;

/// `FSP_FSCTL_DISK_DEVICE_NAME` (`"WinFsp.Disk"`).
pub const FSP_FSCTL_DISK_DEVICE_NAME: &str = "WinFsp.Disk";

/// Seconds between Windows FILETIME epoch (`1601-01-01`) and Unix epoch (`1970-01-01`).
const WINDOWS_TO_UNIX_EPOCH_SECS: u64 = 11_644_473_600;
/// 100-nanosecond ticks per second.
const TICKS_PER_SEC: u64 = 10_000_000;

/// Bitflags for `FSP_FSCTL_VOLUME_PARAMS` (first 32-bit flag word).
pub mod volume_flags {
    pub const CASE_PRESERVED_NAMES: u32 = 1 << 1;
    pub const UNICODE_ON_DISK: u32 = 1 << 2;
    pub const READ_ONLY_VOLUME: u32 = 1 << 9;
    pub const POST_CLEANUP_WHEN_MODIFIED_ONLY: u32 = 1 << 10;
    pub const ALWAYS_USE_DOUBLE_BUFFERING: u32 = 1 << 12;
    pub const FLUSH_AND_PURGE_ON_CLEANUP: u32 = 1 << 14;
    /// Required when `Open`/`Create` return a unique per-handle `FileDesc` pointer (`Box<OpenHandle>`)
    /// rather than a shared `FileNode` pointer (matches `WinFsp` `passthrough.c`).
    pub const UM_FILE_CONTEXT_IS_USER_CONTEXT2: u32 = 1 << 16;
    pub const SUPPORTS_POSIX_UNLINK_RENAME: u32 = 1 << 29;
}

/// Bitflags for `FSP_FSCTL_VOLUME_PARAMS` V1 timeout validity word.
pub mod volume_v1_flags {
    pub const VOLUME_INFO_TIMEOUT_VALID: u32 = 1 << 0;
    pub const DIR_INFO_TIMEOUT_VALID: u32 = 1 << 1;
}

/// Exact ABI layout of `FSP_FSCTL_VOLUME_PARAMS` (504 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FspFsctlVolumeParams {
    pub version: u16,
    pub sector_size: u16,
    pub sectors_per_allocation_unit: u16,
    pub max_component_length: u16,
    pub volume_creation_time: u64,
    pub volume_serial_number: u32,
    pub transact_timeout: u32,
    pub irp_timeout: u32,
    pub irp_capacity: u32,
    pub file_info_timeout: u32,
    pub flags: u32,
    pub prefix: [u16; 192],
    pub file_system_name: [u16; 16],
    pub v1_flags: u32,
    pub volume_info_timeout: u32,
    pub dir_info_timeout: u32,
    pub security_timeout: u32,
    pub stream_info_timeout: u32,
    pub ea_timeout: u32,
    pub fsext_control_code: u32,
    pub reserved32: [u32; 1],
    pub reserved64: [u64; 2],
}

impl FspFsctlVolumeParams {
    /// Build default `gbridge` disk volume parameters with 10 s metadata caching and `WinFsp` V1 timeouts.
    #[must_use]
    pub fn for_gbridge(read_only: bool, metadata_timeout_ms: u32) -> Self {
        let mut flags = volume_flags::CASE_PRESERVED_NAMES
            | volume_flags::UNICODE_ON_DISK
            | volume_flags::POST_CLEANUP_WHEN_MODIFIED_ONLY
            | volume_flags::ALWAYS_USE_DOUBLE_BUFFERING
            | volume_flags::FLUSH_AND_PURGE_ON_CLEANUP
            | volume_flags::UM_FILE_CONTEXT_IS_USER_CONTEXT2
            | volume_flags::SUPPORTS_POSIX_UNLINK_RENAME;
        if read_only {
            flags |= volume_flags::READ_ONLY_VOLUME;
        }

        let mut fs_name = [0u16; 16];
        let _ = write_utf16_fixed("gbridge", &mut fs_name);

        Self {
            version: 504,
            sector_size: 4096,
            sectors_per_allocation_unit: 1,
            max_component_length: 255,
            volume_creation_time: unix_ns_to_windows_filetime(0),
            volume_serial_number: 0x6762_7264, // "gbrd"
            transact_timeout: 0,
            irp_timeout: 60_000,
            irp_capacity: 1000,
            file_info_timeout: metadata_timeout_ms,
            flags,
            prefix: [0u16; 192],
            file_system_name: fs_name,
            v1_flags: volume_v1_flags::VOLUME_INFO_TIMEOUT_VALID
                | volume_v1_flags::DIR_INFO_TIMEOUT_VALID,
            volume_info_timeout: metadata_timeout_ms,
            dir_info_timeout: metadata_timeout_ms,
            security_timeout: 0,
            stream_info_timeout: 0,
            ea_timeout: 0,
            fsext_control_code: 0,
            reserved32: [0; 1],
            reserved64: [0; 2],
        }
    }
}

/// Exact ABI layout of `FSP_FSCTL_VOLUME_INFO` (88 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FspFsctlVolumeInfo {
    pub total_size: u64,
    pub free_size: u64,
    /// Byte length (UTF-16 bytes, excluding trailing NUL) of `volume_label`.
    pub volume_label_length: u16,
    pub volume_label: [u16; 32],
}

impl FspFsctlVolumeInfo {
    /// Populate volume info from a `gbridge` [`v1::StatFsResponse`] and fallback label.
    #[must_use]
    pub fn from_stat_fs(stat_fs: &v1::StatFsResponse, fallback_label: &str) -> Self {
        let label = if stat_fs.volume_label.trim().is_empty() {
            fallback_label
        } else {
            stat_fs.volume_label.as_str()
        };
        let mut buf = [0u16; 32];
        let units = write_utf16_fixed(label, &mut buf);
        let byte_len = u16::try_from(units * 2).unwrap_or(64);
        Self {
            total_size: stat_fs.total_bytes,
            free_size: stat_fs.free_bytes,
            volume_label_length: byte_len,
            volume_label: buf,
        }
    }
}

/// Exact ABI layout of `FSP_FSCTL_FILE_INFO` (72 bytes).
#[repr(C)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct FspFsctlFileInfo {
    pub file_attributes: u32,
    pub reparse_tag: u32,
    pub allocation_size: u64,
    pub file_size: u64,
    pub creation_time: u64,
    pub last_access_time: u64,
    pub last_write_time: u64,
    pub change_time: u64,
    pub index_number: u64,
    pub hard_links: u32,
    pub ea_size: u32,
}

/// Exact ABI header layout of `FSP_FSCTL_DIR_INFO` (104 bytes before variable-length UTF-16 `FileNameBuf`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FspFsctlDirInfoHeader {
    pub size: u16,
    pub file_info: FspFsctlFileInfo,
    pub next_offset: u64,
    pub padding: [u8; 16],
}

/// Prefix of `FSP_FILE_SYSTEM` exposing `UserContext` for callbacks.
#[repr(C)]
pub struct FspFileSystemHeader {
    pub version: u16,
    pub user_context: *mut c_void,
}

/// Exact 64-slot virtual function table layout of `FSP_FILE_SYSTEM_INTERFACE`.
///
/// Uses raw nullable `*const c_void` pointers (`ptr::null()` for unimplemented callbacks) so each
/// slot is guaranteed to be exactly pointer-sized (`64 * size_of::<usize>()` total).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FspFileSystemInterface {
    pub get_volume_info: *const c_void,
    pub set_volume_label: *const c_void,
    pub get_security_by_name: *const c_void,
    pub create: *const c_void,
    pub open: *const c_void,
    pub overwrite: *const c_void,
    pub cleanup: *const c_void,
    pub close: *const c_void,
    pub read: *const c_void,
    pub write: *const c_void,
    pub flush: *const c_void,
    pub get_file_info: *const c_void,
    pub set_basic_info: *const c_void,
    pub set_file_size: *const c_void,
    pub can_delete: *const c_void,
    pub rename: *const c_void,
    pub get_security: *const c_void,
    pub set_security: *const c_void,
    pub read_directory: *const c_void,
    pub resolve_reparse_points: *const c_void,
    pub get_reparse_point: *const c_void,
    pub set_reparse_point: *const c_void,
    pub delete_reparse_point: *const c_void,
    pub get_stream_info: *const c_void,
    pub get_dir_info_by_name: *const c_void,
    pub control: *const c_void,
    pub set_delete: *const c_void,
    pub create_ex: *const c_void,
    pub overwrite_ex: *const c_void,
    pub get_ea: *const c_void,
    pub set_ea: *const c_void,
    pub obsolete0: *const c_void,
    pub dispatcher_stopped: *const c_void,
    pub reserved: [*const c_void; 31],
}

impl Default for FspFileSystemInterface {
    fn default() -> Self {
        Self {
            get_volume_info: ptr::null(),
            set_volume_label: ptr::null(),
            get_security_by_name: ptr::null(),
            create: ptr::null(),
            open: ptr::null(),
            overwrite: ptr::null(),
            cleanup: ptr::null(),
            close: ptr::null(),
            read: ptr::null(),
            write: ptr::null(),
            flush: ptr::null(),
            get_file_info: ptr::null(),
            set_basic_info: ptr::null(),
            set_file_size: ptr::null(),
            can_delete: ptr::null(),
            rename: ptr::null(),
            get_security: ptr::null(),
            set_security: ptr::null(),
            read_directory: ptr::null(),
            resolve_reparse_points: ptr::null(),
            get_reparse_point: ptr::null(),
            set_reparse_point: ptr::null(),
            delete_reparse_point: ptr::null(),
            get_stream_info: ptr::null(),
            get_dir_info_by_name: ptr::null(),
            control: ptr::null(),
            set_delete: ptr::null(),
            create_ex: ptr::null(),
            overwrite_ex: ptr::null(),
            get_ea: ptr::null(),
            set_ea: ptr::null(),
            obsolete0: ptr::null(),
            dispatcher_stopped: ptr::null(),
            reserved: [ptr::null(); 31],
        }
    }
}

// Compile-time ABI size assertions matching `billziss-gh/winfsp` static asserts.
const _: () = assert!(size_of::<FspFsctlVolumeParams>() == 504);
const _: () = assert!(size_of::<FspFsctlVolumeInfo>() == 88);
const _: () = assert!(size_of::<FspFsctlFileInfo>() == 72);
const _: () = assert!(size_of::<FspFsctlDirInfoHeader>() == 104);
const _: () = assert!(size_of::<FspFileSystemInterface>() == 64 * size_of::<usize>());

/// Convert a Unix timestamp in nanoseconds to Windows FILETIME (100 ns ticks since `1601-01-01`).
#[must_use]
pub const fn unix_ns_to_windows_filetime(unix_ns: i64) -> u64 {
    let clamped = if unix_ns < 0 {
        0u64
    } else {
        unix_ns.cast_unsigned()
    };
    let unix_ticks = clamped / 100;
    (WINDOWS_TO_UNIX_EPOCH_SECS * TICKS_PER_SEC).saturating_add(unix_ticks)
}

/// Convert a Windows FILETIME (100 ns ticks since `1601-01-01`) back to Unix nanoseconds.
#[must_use]
pub const fn windows_filetime_to_unix_ns(filetime: u64) -> i64 {
    let epoch_ticks = WINDOWS_TO_UNIX_EPOCH_SECS * TICKS_PER_SEC;
    if filetime <= epoch_ticks {
        return 0;
    }
    let unix_ticks = filetime - epoch_ticks;
    let ns = unix_ticks.saturating_mul(100);
    if ns > i64::MAX.cast_unsigned() {
        i64::MAX
    } else {
        ns.cast_signed()
    }
}

/// Translate a `gbridge` [`v1::FileEntry`] into a `WinFsp` [`FspFsctlFileInfo`].
#[must_use]
pub fn file_entry_to_winfsp_info(entry: &v1::FileEntry, index_number: u64) -> FspFsctlFileInfo {
    let is_dir = entry.kind == v1::FileKind::Directory as i32;
    let mut attrs = if is_dir {
        FILE_ATTRIBUTE_DIRECTORY
    } else {
        FILE_ATTRIBUTE_ARCHIVE
    };
    if entry.read_only {
        attrs |= FILE_ATTRIBUTE_READONLY;
    }
    let size = if is_dir { 0 } else { entry.size };
    let alloc_size = size.div_ceil(4096).saturating_mul(4096);
    let mtime = unix_ns_to_windows_filetime(entry.modified_unix_ns);
    let ctime = unix_ns_to_windows_filetime(entry.created_unix_ns.max(entry.modified_unix_ns));

    FspFsctlFileInfo {
        file_attributes: attrs,
        reparse_tag: 0,
        allocation_size: alloc_size,
        file_size: size,
        creation_time: ctime,
        last_access_time: mtime,
        last_write_time: mtime,
        change_time: mtime,
        index_number,
        hard_links: 0,
        ea_size: 0,
    }
}

/// Convert a `WinFsp` backslash-delimited volume path (`\Photos & Camera\IMG.jpg`) into
/// `gbridge-vfs`'s normalized virtual path (`Photos & Camera/IMG.jpg`).
#[must_use]
pub fn win32_path_to_virtual_path(win_path: &str) -> String {
    let replaced = win_path.replace('\\', "/");
    replaced.trim_matches('/').to_owned()
}

/// Validate and canonicalize a Windows drive letter mountpoint (e.g. `"P"` or `"P:"` -> `"P:"`).
///
/// Rejects system drive `C:` and non-ASCII letters to prevent accidental conflicts.
///
/// # Errors
/// Returns a descriptive error string if the drive letter is invalid or reserved.
pub fn normalize_drive_letter(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches(['\\', '/']);
    let letter = match trimmed.as_bytes() {
        [ch] | [ch, b':'] if ch.is_ascii_alphabetic() => (*ch as char).to_ascii_uppercase(),
        _ => {
            return Err(format!(
                "invalid Windows drive letter '{raw}'; expected e.g. 'P:'"
            ));
        }
    };
    if matches!(letter, 'A' | 'B' | 'C') {
        return Err(format!(
            "drive letter '{letter}:' is reserved; choose a free letter such as 'P:'"
        ));
    }
    Ok(format!("{letter}:"))
}

/// Build the per-user Windows Explorer registry subkey under `HKEY_CURRENT_USER` for a drive letter
/// (e.g. `"P:"` -> `"Software\\Classes\\Applications\\Explorer.exe\\Drives\\P"`).
///
/// # Errors
/// Returns an error if `drive_letter` is not a valid non-reserved Windows drive letter.
pub fn explorer_drive_registry_subkey(drive_letter: &str) -> Result<String, String> {
    let normalized = normalize_drive_letter(drive_letter)?;
    let letter = normalized.trim_end_matches(':');
    Ok(format!(
        "Software\\Classes\\Applications\\Explorer.exe\\Drives\\{letter}"
    ))
}

/// Build the per-user Windows Explorer `DefaultIcon` registry subkey under `HKEY_CURRENT_USER`
/// (e.g. `"P:"` -> `"Software\\Classes\\Applications\\Explorer.exe\\Drives\\P\\DefaultIcon"`).
///
/// # Errors
/// Returns an error if `drive_letter` is not a valid non-reserved Windows drive letter.
pub fn explorer_drive_default_icon_subkey(drive_letter: &str) -> Result<String, String> {
    let base = explorer_drive_registry_subkey(drive_letter)?;
    Ok(format!("{base}\\DefaultIcon"))
}

/// Format an `.ico`, `.exe`, or `.dll` path as a Windows Shell `DefaultIcon` registry value.
///
/// Follows Win32 `PathParseIconLocationW` rules:
/// - Standalone `.ico` paths are quoted if they contain spaces, without a resource index.
/// - `.exe` / `.dll` paths place `,0` *outside* any surrounding double quotes when spaces exist.
#[must_use]
pub fn format_default_icon_registry_value(icon_file: &Path) -> String {
    let raw = icon_file.to_string_lossy();
    let is_ico = icon_file
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("ico"));
    if is_ico {
        if raw.contains(' ') {
            format!("\"{raw}\"")
        } else {
            raw.into_owned()
        }
    } else if raw.contains(' ') {
        format!("\"{raw}\",0")
    } else {
        format!("{raw},0")
    }
}

/// Resolve the `gbridge` app icon `DefaultIcon` registry string for the mounted Windows drive.
///
/// Priority order:
/// 1. Explicit `icon_resource` override if non-empty.
/// 2. Live accent-tinted `gbridge-app*.ico` written by `gbridge-desktop` under `%LOCALAPPDATA%\gbridge\icons`.
/// 3. Sibling `gbridge-desktop.exe,0` next to `current_exe` (ensures `gbridge-daemon.exe` still uses the app icon).
/// 4. `current_exe,0` or Windows `imageres.dll,-196` smartphone icon fallback.
#[must_use]
pub fn resolve_default_app_icon_resource(
    explicit: Option<&str>,
    local_app_data: Option<&Path>,
    current_exe: Option<&Path>,
) -> String {
    if let Some(exp) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return exp.to_owned();
    }

    if let Some(app_data) = local_app_data {
        let icons_dir = app_data.join("gbridge").join("icons");
        if let Ok(entries) = std::fs::read_dir(&icons_dir) {
            let mut best: Option<(Option<std::time::SystemTime>, PathBuf)> = None;
            for entry in entries.flatten() {
                let path = entry.path();
                let is_ico = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("ico"));
                let matches_prefix = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("gbridge-app"));
                if is_ico && matches_prefix && path.is_file() {
                    let mtime = entry.metadata().ok().and_then(|m| m.modified().ok());
                    let replace = match &best {
                        None => true,
                        Some((prev_mtime, prev_path)) => (mtime, &path) > (*prev_mtime, prev_path),
                    };
                    if replace {
                        best = Some((mtime, path));
                    }
                }
            }
            if let Some((_, ico_path)) = best {
                return format_default_icon_registry_value(&ico_path);
            }
        }
    }

    if let Some(exe) = current_exe {
        if let Some(parent) = exe.parent() {
            let sibling_desktop = parent.join("gbridge-desktop.exe");
            if sibling_desktop.is_file() {
                return format_default_icon_registry_value(&sibling_desktop);
            }
        }
        return format_default_icon_registry_value(exe);
    }

    "%SystemRoot%\\System32\\imageres.dll,-196".to_owned()
}

/// Candidate filesystem paths for `WinFsp`'s runtime DLL on Windows x64/ARM64.
#[must_use]
pub fn default_winfsp_dll_candidates() -> Vec<PathBuf> {
    let dll_name = if cfg!(target_arch = "aarch64") {
        "winfsp-a64.dll"
    } else {
        "winfsp-x64.dll"
    };
    let mut paths = Vec::new();
    if let Some(pf86) = std::env::var_os("ProgramFiles(x86)") {
        paths.push(
            PathBuf::from(pf86)
                .join("WinFsp")
                .join("bin")
                .join(dll_name),
        );
    }
    if let Some(pf) = std::env::var_os("ProgramFiles") {
        paths.push(PathBuf::from(pf).join("WinFsp").join("bin").join(dll_name));
    }
    paths.push(PathBuf::from(r"C:\Program Files (x86)\WinFsp\bin").join(dll_name));
    paths.push(PathBuf::from(r"C:\Program Files\WinFsp\bin").join(dll_name));
    paths.push(PathBuf::from(dll_name));
    paths
}

/// Copy a Rust UTF-8 string into a fixed-size UTF-16 buffer, returning the number of code units written.
#[must_use]
pub fn write_utf16_fixed(text: &str, dest: &mut [u16]) -> usize {
    let mut written = 0;
    for unit in text.encode_utf16() {
        if written >= dest.len() {
            break;
        }
        dest[written] = unit;
        written += 1;
    }
    written
}

/// Encode a Rust string as a NUL-terminated UTF-16 vector for Win32 `PCWSTR` calls.
#[must_use]
pub fn to_wide_null(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Compute a deterministic 64-bit FNV-1a index number for a virtual path.
#[must_use]
pub fn stable_path_index(virtual_path: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in virtual_path.as_bytes() {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash.max(1)
}
