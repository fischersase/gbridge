//! Minimal MIT-licensed `WinFsp` virtual drive adapter for Windows 11 (`ADR-0003`, `FR-VFS-001`).
//!
//! Dynamically loads `winfsp-x64.dll` / `winfsp-a64.dll` under upstream `WinFsp`'s official FLOSS
//! License Exception, avoiding any GPL-3.0 crate dependencies while exposing a native Windows drive
//! letter (default `P:\`, labeled with the paired phone name).

use std::fmt;

pub mod abi;
#[cfg(windows)]
mod ffi;

#[cfg(windows)]
pub use ffi::MountedWinFsp;

/// Configuration for mounting a `gbridge` virtual drive on Windows via `WinFsp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WinFspMountConfig {
    /// Target drive letter (default `"P:"`).
    pub drive_letter: String,
    /// Friendly Explorer volume label (e.g. `"Google Pixel"`).
    pub volume_label: String,
    /// Number of `WinFsp` dispatcher worker threads (`0` lets `WinFsp` choose automatically).
    pub dispatcher_threads: u32,
    /// Optional explicit Windows Shell `DefaultIcon` value (defaults to the `gbridge` app icon).
    pub icon_resource: Option<String>,
}

impl Default for WinFspMountConfig {
    fn default() -> Self {
        Self {
            drive_letter: "P:".to_owned(),
            volume_label: "Google Pixel".to_owned(),
            dispatcher_threads: 0,
            icon_resource: None,
        }
    }
}

/// Errors returned while initializing or mounting the Windows `WinFsp` adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WinFspError {
    /// `winfsp-x64.dll` / `winfsp-a64.dll` is not installed on this Windows host.
    DriverNotInstalled,
    /// A required `FSP_API` export was missing from the loaded `WinFsp` DLL.
    SymbolMissing(String),
    /// Invalid or reserved Windows drive letter (e.g. `C:`).
    InvalidMountPoint(String),
    /// `WinFsp` returned a non-zero `NTSTATUS` code.
    NtStatus { op: &'static str, status: u32 },
    /// Attempted to mount `WinFsp` on a non-Windows platform.
    UnsupportedPlatform,
}

impl fmt::Display for WinFspError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DriverNotInstalled => {
                f.write_str("WinFsp runtime DLL not found; install WinFsp or run gbridge-Setup.exe")
            }
            Self::SymbolMissing(sym) => write!(f, "WinFsp DLL missing expected export '{sym}'"),
            Self::InvalidMountPoint(msg) => write!(f, "invalid mount point: {msg}"),
            Self::NtStatus { op, status } => {
                write!(f, "WinFsp {op} failed with NTSTATUS 0x{status:08X}")
            }
            Self::UnsupportedPlatform => {
                f.write_str("WinFsp virtual drive is only supported on Windows")
            }
        }
    }
}

impl std::error::Error for WinFspError {}

/// Check whether the `WinFsp` user-mode DLL is available on this host.
///
/// On Windows this dynamically probes `winfsp-x64.dll` / `winfsp-a64.dll` via `LoadLibraryW`;
/// on non-Windows hosts it always returns `false`.
#[must_use]
pub fn is_winfsp_installed() -> bool {
    #[cfg(windows)]
    {
        ffi::probe_winfsp_dll()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Refresh the per-user Windows Explorer `DefaultIcon` for an active drive letter (no-op off Windows).
pub fn refresh_mounted_drive_icon(mount_point: &str, icon_resource: &str) {
    #[cfg(windows)]
    {
        ffi::refresh_mounted_drive_icon(mount_point, icon_resource);
    }
    #[cfg(not(windows))]
    {
        let _ = (mount_point, icon_resource);
    }
}

#[cfg(test)]
mod tests {
    use std::mem::size_of;

    use gbridge_proto::v1;

    use super::abi::*;
    use super::*;

    #[test]
    fn abi_struct_sizes_match_upstream_winfsp_static_asserts() {
        assert_eq!(size_of::<FspFsctlVolumeParams>(), 504);
        assert_eq!(size_of::<FspFsctlVolumeInfo>(), 88);
        assert_eq!(size_of::<FspFsctlFileInfo>(), 72);
        assert_eq!(size_of::<FspFsctlDirInfoHeader>(), 104);
        assert_eq!(size_of::<FspFileSystemInterface>(), 64 * size_of::<usize>());

        let params = FspFsctlVolumeParams::for_gbridge(false, 10_000);
        assert_eq!(params.version, 504);
        assert_eq!(params.file_info_timeout, 10_000);
        assert_eq!(params.flags & volume_flags::READ_ONLY_VOLUME, 0);

        let ro_params = FspFsctlVolumeParams::for_gbridge(true, 10_000);
        assert_ne!(ro_params.flags & volume_flags::READ_ONLY_VOLUME, 0);
    }

    #[test]
    fn converts_unix_filetime_win32_paths_and_drive_letters() {
        // 2023-11-14T22:13:20Z -> roundtrips to exact 100ns precision
        let unix_ns = 1_700_000_000_000_000_000i64;
        let ft = unix_ns_to_windows_filetime(unix_ns);
        assert_eq!(windows_filetime_to_unix_ns(ft), unix_ns);
        assert_eq!(windows_filetime_to_unix_ns(0), 0);

        assert_eq!(
            win32_path_to_virtual_path(r"\Photos & Camera\IMG_001.jpg"),
            "Photos & Camera/IMG_001.jpg"
        );
        assert_eq!(win32_path_to_virtual_path(r"\"), "");

        assert_eq!(normalize_drive_letter("p").expect("p"), "P:");
        assert_eq!(normalize_drive_letter("P:").expect("P:"), "P:");
        assert_eq!(normalize_drive_letter(r"G:\").expect("G"), "G:");
        assert!(normalize_drive_letter("C:").is_err());
        assert!(normalize_drive_letter("1:").is_err());
        assert!(normalize_drive_letter("PQ:").is_err());
    }

    #[test]
    fn maps_file_entry_and_volume_info_cleanly() {
        let file = v1::FileEntry {
            name: "photo.jpg".to_owned(),
            path: "Photos & Camera/photo.jpg".to_owned(),
            kind: v1::FileKind::Regular as i32,
            size: 5000,
            modified_unix_ns: 1_700_000_000_000_000_000,
            created_unix_ns: 1_700_000_000_000_000_000,
            mode: 0o644,
            read_only: true,
            mime_type: "image/jpeg".to_owned(),
        };
        let info = file_entry_to_winfsp_info(&file, 42);
        assert_eq!(
            info.file_attributes,
            FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_READONLY
        );
        assert_eq!(info.file_size, 5000);
        assert_eq!(info.allocation_size, 8192);
        assert_eq!(info.index_number, 42);

        let stat_fs = v1::StatFsResponse {
            total_bytes: 256_000_000_000,
            free_bytes: 120_000_000_000,
            available_bytes: 120_000_000_000,
            volume_label: "Pixel 10 Pro".to_owned(),
        };
        let vol = FspFsctlVolumeInfo::from_stat_fs(&stat_fs, "Google Pixel");
        assert_eq!(vol.total_size, 256_000_000_000);
        assert_eq!(vol.free_size, 120_000_000_000);
        assert_eq!(vol.volume_label_length, 24); // 12 UTF-16 chars * 2 bytes
    }

    #[test]
    fn probe_handles_missing_winfsp_gracefully() {
        // Must never panic on Linux or on Windows CI runners without WinFsp preinstalled.
        let _installed = is_winfsp_installed();
        assert!(default_winfsp_dll_candidates().len() >= 2);
    }

    #[test]
    fn formats_explorer_drive_icon_registry_keys_and_resolves_gbridge_app_icon() {
        assert_eq!(
            explorer_drive_default_icon_subkey("p:").expect("P:"),
            r"Software\Classes\Applications\Explorer.exe\Drives\P\DefaultIcon"
        );
        assert!(explorer_drive_default_icon_subkey("C:").is_err());

        assert_eq!(
            format_default_icon_registry_value(std::path::Path::new(
                r"C:\Users\Sebastian Fischer\AppData\Local\gbridge\icons\gbridge-app-d43842.ico"
            )),
            r#""C:\Users\Sebastian Fischer\AppData\Local\gbridge\icons\gbridge-app-d43842.ico""#
        );
        assert_eq!(
            format_default_icon_registry_value(std::path::Path::new(
                r"C:\Program Files\gbridge\gbridge-desktop.exe"
            )),
            r#""C:\Program Files\gbridge\gbridge-desktop.exe",0"#
        );

        let tmp =
            std::env::temp_dir().join(format!("gbridge-winfsp-icon-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let bin_dir = tmp.join("Program Files").join("gbridge");
        let app_data = tmp.join("LocalAppData");
        std::fs::create_dir_all(&bin_dir).expect("bin_dir");
        let daemon_exe = bin_dir.join("gbridge-daemon.exe");
        let desktop_exe = bin_dir.join("gbridge-desktop.exe");
        std::fs::write(&daemon_exe, b"daemon").expect("daemon");
        std::fs::write(&desktop_exe, b"desktop").expect("desktop");

        // 1. When invoked from `gbridge-daemon.exe`, resolves sibling `gbridge-desktop.exe,0`!
        let resolved_exe =
            resolve_default_app_icon_resource(None, Some(&app_data), Some(&daemon_exe));
        assert!(
            resolved_exe.ends_with("gbridge-desktop.exe\",0")
                || resolved_exe.ends_with("gbridge-desktop.exe,0"),
            "unexpected resolved_exe: {resolved_exe}"
        );

        // 2. Once `gbridge-desktop` writes a live accent-tinted `gbridge-app-*.ico`, prefers it!
        let icons_dir = app_data.join("gbridge").join("icons");
        std::fs::create_dir_all(&icons_dir).expect("icons_dir");
        let live_ico = icons_dir.join("gbridge-app-d43842.ico");
        std::fs::write(&live_ico, [0u8, 0, 1, 0]).expect("ico");
        let resolved_ico =
            resolve_default_app_icon_resource(None, Some(&app_data), Some(&daemon_exe));
        assert!(
            resolved_ico.contains("gbridge-app-d43842.ico"),
            "unexpected resolved_ico: {resolved_ico}"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
