//! Pure-Rust Windows 11 Cloud Files API (`cfapi.h`) ABI definitions, 4 KiB transfer chunk
//! alignment helpers, and Explorer Navigation Pane registry helpers.

use std::ffi::c_void;
use std::mem::{offset_of, size_of};
use std::path::{Path, PathBuf};

use gbridge_proto::v1;

pub const CF_PROVIDER_CLSID_STR: &str = "{7B47F2E0-9B5A-4E1C-A316-674252494447}";
pub const SHELL_FOLDER_TARGET_CLSID: &str = "{0E5AAE11-A475-4c5b-AB00-C66DE400274E}";

pub const CF_PROVIDER_GUID: Guid = Guid {
    data1: 0x7B47_F2E0,
    data2: 0x9B5A,
    data3: 0x4E1C,
    data4: [0xA3, 0x16, 0x67, 0x42, 0x52, 0x49, 0x44, 0x47],
};

pub const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;
pub const FILE_ATTRIBUTE_HIDDEN: u32 = 0x0000_0002;
pub const FILE_ATTRIBUTE_SYSTEM: u32 = 0x0000_0004;
pub const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
pub const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;

pub const CF_PLACEHOLDER_CREATE_FLAG_NONE: u32 = 0x0000_0000;
pub const CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC: u32 = 0x0000_0002;
pub const CF_PLACEHOLDER_CREATE_FLAG_SUPERSEDE: u32 = 0x0000_0004;

pub const CF_REGISTER_FLAG_UPDATE: u32 = 0x0000_0001;
pub const CF_REGISTER_FLAG_MARK_IN_SYNC_ON_ROOT: u32 = 0x0000_0004;

pub const CF_HYDRATION_POLICY_FULL: u16 = 2;
pub const CF_HYDRATION_POLICY_MODIFIER_AUTO_DEHYDRATION_ALLOWED: u16 = 0x0004;
pub const CF_POPULATION_POLICY_PARTIAL: u16 = 0;
pub const CF_POPULATION_POLICY_MODIFIER_NONE: u16 = 0;

pub const CF_INSYNC_POLICY_TRACK_FILE_CREATION_TIME: u32 = 0x0000_0001;
pub const CF_INSYNC_POLICY_TRACK_FILE_LAST_WRITE_TIME: u32 = 0x0000_0100;
pub const CF_INSYNC_POLICY_PRESERVE_INSYNC_FOR_SYNC_ENGINE: u32 = 0x8000_0000;

pub const CF_CONNECT_FLAG_REQUIRE_FULL_FILE_PATH: u32 = 0x0000_0004;
pub const CF_CONNECT_FLAG_BLOCK_SELF_IMPLICIT_HYDRATION: u32 = 0x0000_0008;

pub const CF_CALLBACK_TYPE_FETCH_DATA: u32 = 0;
pub const CF_CALLBACK_TYPE_CANCEL_FETCH_DATA: u32 = 2;
pub const CF_CALLBACK_TYPE_FETCH_PLACEHOLDERS: u32 = 3;
pub const CF_CALLBACK_TYPE_NONE: u32 = 0xFFFF_FFFF;

pub const CF_OPERATION_TYPE_TRANSFER_DATA: u32 = 0;
pub const CF_OPERATION_TYPE_TRANSFER_PLACEHOLDERS: u32 = 4;

pub const CF_OPERATION_TRANSFER_PLACEHOLDERS_FLAG_DISABLE_ON_DEMAND_POPULATION: u32 = 0x0000_0002;

pub const STATUS_SUCCESS: i32 = 0;
#[allow(clippy::cast_possible_wrap)]
pub const STATUS_UNSUCCESSFUL: i32 = 0xC000_0001u32 as i32;

/// 4 KiB sector alignment required by `cldflt.sys` for intermediate `CF_OPERATION_TYPE_TRANSFER_DATA` chunks.
pub const CF_SECTOR_ALIGN: u64 = 4096;
/// 256 KiB default chunk size (exact multiple of 4096 bytes).
pub const CF_TRANSFER_CHUNK_BYTES: u32 = 262_144;

const EPOCH_DIFFERENCE_100NS: i64 = 116_444_736_000_000_000;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct CfConnectionKey {
    pub internal: i64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FileBasicInfo {
    pub creation_time: i64,
    pub last_access_time: i64,
    pub last_write_time: i64,
    pub change_time: i64,
    pub file_attributes: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct CfFsMetadata {
    pub basic_info: FileBasicInfo,
    pub file_size: i64,
}

#[repr(C)]
pub struct CfPlaceholderCreateInfo {
    pub relative_file_name: *const u16,
    pub fs_metadata: CfFsMetadata,
    pub file_identity: *const c_void,
    pub file_identity_length: u32,
    pub flags: u32,
    pub result: i32,
    pub create_usn: i64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct CfHydrationPolicy {
    pub primary: u16,
    pub modifier: u16,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct CfPopulationPolicy {
    pub primary: u16,
    pub modifier: u16,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct CfSyncPolicies {
    pub struct_size: u32,
    pub hydration: CfHydrationPolicy,
    pub population: CfPopulationPolicy,
    pub in_sync: u32,
    pub hard_link: u32,
    pub placeholder_management: u32,
}

impl CfSyncPolicies {
    #[must_use]
    #[allow(clippy::cast_possible_truncation)]
    pub const fn for_gbridge() -> Self {
        Self {
            struct_size: size_of::<Self>() as u32,
            hydration: CfHydrationPolicy {
                primary: CF_HYDRATION_POLICY_FULL,
                modifier: CF_HYDRATION_POLICY_MODIFIER_AUTO_DEHYDRATION_ALLOWED,
            },
            population: CfPopulationPolicy {
                primary: CF_POPULATION_POLICY_PARTIAL,
                modifier: CF_POPULATION_POLICY_MODIFIER_NONE,
            },
            in_sync: CF_INSYNC_POLICY_TRACK_FILE_CREATION_TIME
                | CF_INSYNC_POLICY_TRACK_FILE_LAST_WRITE_TIME
                | CF_INSYNC_POLICY_PRESERVE_INSYNC_FOR_SYNC_ENGINE,
            hard_link: 0,
            placeholder_management: 0,
        }
    }
}

#[repr(C)]
pub struct CfSyncRegistration {
    pub struct_size: u32,
    pub provider_name: *const u16,
    pub provider_version: *const u16,
    pub sync_root_identity: *const c_void,
    pub sync_root_identity_length: u32,
    pub file_identity: *const c_void,
    pub file_identity_length: u32,
    pub provider_id: Guid,
}

#[repr(C)]
pub struct CfCallbackInfo {
    pub struct_size: u32,
    pub connection_key: CfConnectionKey,
    pub callback_context: *mut c_void,
    pub volume_guid_name: *const u16,
    pub volume_dos_name: *const u16,
    pub volume_serial_number: u32,
    pub sync_root_file_id: i64,
    pub sync_root_identity: *const c_void,
    pub sync_root_identity_length: u32,
    pub file_id: i64,
    pub file_size: i64,
    pub file_identity: *const c_void,
    pub file_identity_length: u32,
    pub normalized_path: *const u16,
    pub transfer_key: i64,
    pub priority_hint: u8,
    pub correlation_vector: *const c_void,
    pub process_info: *mut c_void,
    pub request_key: i64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct CfCallbackFetchDataParams {
    pub param_size: u32,
    pub union_pad: u32,
    pub flags: u32,
    pub flags_pad: u32,
    pub required_file_offset: i64,
    pub required_length: i64,
    pub optional_file_offset: i64,
    pub optional_length: i64,
    pub last_dehydration_time: i64,
    pub last_dehydration_reason: u32,
    pub tail_pad: u32,
}

pub type CfCallbackFn =
    Option<unsafe extern "system" fn(info: *const CfCallbackInfo, params: *const c_void)>;

#[repr(C)]
pub struct CfCallbackRegistration {
    pub callback_type: u32,
    pub callback: CfCallbackFn,
}

#[repr(C)]
pub struct CfOperationInfo {
    pub struct_size: u32,
    pub operation_type: u32,
    pub connection_key: CfConnectionKey,
    pub transfer_key: i64,
    pub correlation_vector: *const c_void,
    pub sync_status: *const c_void,
    pub request_key: i64,
}

#[repr(C)]
pub struct CfOpTransferData {
    pub flags: u32,
    pub completion_status: i32,
    pub buffer: *const c_void,
    pub offset: i64,
    pub length: i64,
}

#[repr(C)]
pub struct CfOperationParametersTransferData {
    pub param_size: u32,
    pub data: CfOpTransferData,
}

impl CfOperationParametersTransferData {
    #[must_use]
    #[allow(clippy::cast_possible_truncation)]
    pub const fn param_size_bytes() -> u32 {
        (offset_of!(Self, data) + size_of::<CfOpTransferData>()) as u32
    }
}

#[repr(C)]
pub struct CfOpTransferPlaceholders {
    pub flags: u32,
    pub completion_status: i32,
    pub placeholder_total_count: i64,
    pub placeholder_array: *mut CfPlaceholderCreateInfo,
    pub placeholder_count: u32,
    pub entries_processed: u32,
}

#[repr(C)]
pub struct CfOperationParametersTransferPlaceholders {
    pub param_size: u32,
    pub placeholders: CfOpTransferPlaceholders,
}

impl CfOperationParametersTransferPlaceholders {
    #[must_use]
    #[allow(clippy::cast_possible_truncation)]
    pub const fn param_size_bytes() -> u32 {
        (offset_of!(Self, placeholders) + size_of::<CfOpTransferPlaceholders>()) as u32
    }
}

/// Convert Unix epoch nanoseconds into Windows `FILETIME` (100ns intervals since 1601-01-01 UTC).
#[must_use]
pub const fn unix_ns_to_filetime(unix_ns: i64) -> i64 {
    if unix_ns <= 0 {
        return EPOCH_DIFFERENCE_100NS;
    }
    (unix_ns / 100).saturating_add(EPOCH_DIFFERENCE_100NS)
}

/// Build `CF_FS_METADATA` from a `gbridge` [`v1::FileEntry`].
#[must_use]
pub fn file_entry_to_cf_metadata(entry: &v1::FileEntry) -> CfFsMetadata {
    let is_dir = entry.kind == v1::FileKind::Directory as i32;
    let mut attrs = if is_dir {
        FILE_ATTRIBUTE_DIRECTORY
    } else {
        FILE_ATTRIBUTE_NORMAL
    };
    if entry.read_only {
        attrs |= FILE_ATTRIBUTE_READONLY;
    }
    let created = unix_ns_to_filetime(if entry.created_unix_ns > 0 {
        entry.created_unix_ns
    } else {
        entry.modified_unix_ns
    });
    let modified = unix_ns_to_filetime(entry.modified_unix_ns);
    #[allow(clippy::cast_possible_wrap)]
    let file_size = if is_dir { 0 } else { entry.size as i64 };
    CfFsMetadata {
        basic_info: FileBasicInfo {
            creation_time: created,
            last_access_time: modified,
            last_write_time: modified,
            change_time: modified,
            file_attributes: attrs,
        },
        file_size,
    }
}

/// Encode a Rust string as a NUL-terminated UTF-16 Win32 wide string.
#[must_use]
pub fn to_wide_null(text: &str) -> Vec<u16> {
    let mut out: Vec<u16> = text.encode_utf16().collect();
    out.push(0);
    out
}

/// Resolve the per-user Sync Root path (`%LOCALAPPDATA%\gbridge\PixelDrive\<VolumeLabel>`).
#[must_use]
pub fn default_sync_root_dir(volume_label: &str) -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("USERPROFILE").map(|p| PathBuf::from(p).join("AppData\\Local"))
        })
        .unwrap_or_else(std::env::temp_dir);
    let clean_label: String = volume_label
        .chars()
        .map(|c| {
            if matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .collect();
    let folder = clean_label.trim().trim_matches('.');
    let final_name = if folder.is_empty() {
        "Google Pixel"
    } else {
        folder
    };
    base.join("gbridge").join("PixelDrive").join(final_name)
}

/// Compute a relative virtual POSIX path (`"DCIM/Camera/IMG_01.jpg"`) from a local path inside `sync_root`.
#[must_use]
pub fn local_to_virtual_path(sync_root: &Path, local_path: &Path) -> Option<String> {
    let rel = local_path.strip_prefix(sync_root).ok()?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        let s = comp.as_os_str().to_str()?;
        if s.is_empty() || s == "." {
            continue;
        }
        if s == ".." {
            return None;
        }
        parts.push(s);
    }
    Some(parts.join("/"))
}

/// Plan 4 KiB sector-aligned `(offset, length)` slices for `CF_OPERATION_TYPE_TRANSFER_DATA`.
#[must_use]
pub fn plan_aligned_hydration_ranges(
    required_offset: u64,
    required_length: u64,
    total_file_size: u64,
) -> Vec<(u64, u32)> {
    if required_length == 0 || required_offset >= total_file_size {
        return Vec::new();
    }
    let aligned_start = (required_offset / CF_SECTOR_ALIGN) * CF_SECTOR_ALIGN;
    let raw_end = required_offset
        .saturating_add(required_length)
        .min(total_file_size);
    let aligned_end = if raw_end >= total_file_size {
        total_file_size
    } else {
        raw_end.div_ceil(CF_SECTOR_ALIGN) * CF_SECTOR_ALIGN
    }
    .min(total_file_size);

    let mut out = Vec::new();
    let mut cursor = aligned_start;
    let step = u64::from(CF_TRANSFER_CHUNK_BYTES);
    while cursor < aligned_end {
        let rem = aligned_end - cursor;
        #[allow(clippy::cast_possible_truncation)]
        let chunk = rem.min(step) as u32;
        out.push((cursor, chunk));
        cursor += u64::from(chunk);
    }
    out
}

/// Format an `.ico`, `.exe`, or `.dll` path as a Windows Shell `DefaultIcon` registry value.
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

/// Extract the underlying file path from a `DefaultIcon` registry string (e.g. `"\"C:\\a b\\x.exe\",0"` -> `C:\a b\x.exe`).
#[must_use]
pub fn extract_file_from_icon_resource(icon_resource: &str) -> Option<PathBuf> {
    let trimmed = icon_resource.trim();
    if trimmed.is_empty() || trimmed.starts_with('%') {
        return None;
    }
    let without_idx = if let Some((left, right)) = trimmed.rsplit_once(',') {
        if right.trim().parse::<i32>().is_ok() {
            left.trim()
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    let unquoted = without_idx.trim_matches('"').trim();
    if unquoted.is_empty() {
        None
    } else {
        Some(PathBuf::from(unquoted))
    }
}

/// Format `desktop.ini` contents so Windows Explorer displays the `gbridge` app icon on the Sync Root folder itself.
#[must_use]
pub fn format_desktop_ini_contents(icon_file: &Path, volume_label: &str) -> String {
    format!(
        "[.ShellClassInfo]\r\nIconResource={},0\r\nLocalizedResourceName={volume_label}\r\n",
        icon_file.to_string_lossy()
    )
}

/// Resolve the `gbridge` app icon `(registry_default_icon_value, raw_icon_file)` for Explorer Sidebar & `desktop.ini`.
#[must_use]
pub fn resolve_cfapi_app_icon_resource(
    explicit: Option<&str>,
    local_app_data: Option<&Path>,
    current_exe: Option<&Path>,
) -> (String, Option<PathBuf>) {
    if let Some(exp) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        let parsed = extract_file_from_icon_resource(exp);
        return (exp.to_owned(), parsed);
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
                return (
                    format_default_icon_registry_value(&ico_path),
                    Some(ico_path),
                );
            }
        }
    }

    if let Some(exe) = current_exe {
        if let Some(parent) = exe.parent() {
            let sibling_desktop = parent.join("gbridge-desktop.exe");
            if sibling_desktop.is_file() {
                return (
                    format_default_icon_registry_value(&sibling_desktop),
                    Some(sibling_desktop),
                );
            }
        }
        return (
            format_default_icon_registry_value(exe),
            Some(exe.to_path_buf()),
        );
    }

    ("%SystemRoot%\\System32\\imageres.dll,-196".to_owned(), None)
}
