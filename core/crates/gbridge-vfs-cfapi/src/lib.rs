//! Driverless Windows 11 Cloud Files API (`cfapi.dll`) & Explorer Navigation Sidebar adapter
//! for `gbridge v3.0` (Microsoft Store MSIX compatible, zero UAC, zero `WinFsp` dependency).

use std::fmt;
use std::path::{Path, PathBuf};

pub mod abi;
#[cfg(windows)]
mod ffi;

#[cfg(windows)]
pub use ffi::MountedCfApi;

/// Configuration for mounting a driverless Windows 11 Explorer Sync Root via `cfapi.dll`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CfApiMountConfig {
    /// Local NTFS folder backing on-demand placeholders (`%LOCALAPPDATA%\gbridge\PixelDrive\<Model>`).
    pub sync_root_dir: PathBuf,
    /// Friendly Explorer sidebar display label (e.g. `"Google Pixel 10 Pro"`).
    pub volume_label: String,
    /// Optional explicit Windows Shell `DefaultIcon` value (defaults to the `gbridge` app icon).
    pub icon_resource: Option<String>,
}

impl CfApiMountConfig {
    #[must_use]
    pub fn for_volume_label(volume_label: &str) -> Self {
        Self {
            sync_root_dir: abi::default_sync_root_dir(volume_label),
            volume_label: volume_label.to_owned(),
            icon_resource: None,
        }
    }

    #[must_use]
    pub fn with_icon_resource(mut self, icon_resource: Option<String>) -> Self {
        self.icon_resource = icon_resource;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CfApiError {
    PlatformUnavailable,
    SymbolMissing(String),
    Io(String),
}

impl fmt::Display for CfApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PlatformUnavailable => f.write_str(
                "Windows Cloud Files API (cfapi.dll) is only available on Windows 10/11",
            ),
            Self::SymbolMissing(sym) => write!(f, "cfapi.dll missing expected export '{sym}'"),
            Self::Io(msg) => write!(f, "Cloud Files sync root error: {msg}"),
        }
    }
}

impl std::error::Error for CfApiError {}

/// Probe whether Windows 10/11 `cfapi.dll` is available on this host.
#[must_use]
pub fn is_cfapi_available() -> bool {
    #[cfg(windows)]
    {
        ffi::probe_cfapi_dll()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Live-update the `gbridge` app icon on an active Windows 11 Explorer Sidebar pin & Sync Root folder.
pub fn refresh_sidebar_icon(sync_root_dir: &Path, volume_label: &str, icon_resource: &str) {
    #[cfg(windows)]
    {
        ffi::refresh_sidebar_icon(sync_root_dir, volume_label, icon_resource);
    }
    #[cfg(not(windows))]
    {
        let _ = (sync_root_dir, volume_label, icon_resource);
    }
}

/// Unregisters any leftover Cloud Files (`cfapi.dll`) Sync Root and Explorer Sidebar pin when
/// native `WinFsp` drive (`P:`) is active so Windows Explorer shows strictly ONE Pixel drive.
pub fn cleanup_stale_cfapi_registration(volume_label: &str) {
    #[cfg(windows)]
    {
        ffi::cleanup_stale_cfapi_registration(volume_label);
    }
    #[cfg(not(windows))]
    {
        let _ = volume_label;
    }
}

#[cfg(test)]
mod tests {
    use std::mem::{offset_of, size_of};
    use std::path::Path;

    use gbridge_proto::v1;

    use super::abi::*;
    use super::*;

    #[test]
    fn cfapi_struct_sizes_and_op_param_offsets_match_windows_sdk_cfapi_h() {
        assert_eq!(size_of::<Guid>(), 16);
        assert_eq!(size_of::<FileBasicInfo>(), 40);
        assert_eq!(size_of::<CfFsMetadata>(), 48);
        assert_eq!(size_of::<CfSyncPolicies>(), 24);
        assert_eq!(CfSyncPolicies::for_gbridge().struct_size, 24);
        assert_eq!(size_of::<CfOperationInfo>(), 48);

        // CF_SIZE_OF_OP_PARAM(TransferData) == 8 + 32 == 40 on 64-bit
        assert_eq!(offset_of!(CfOperationParametersTransferData, data), 8);
        assert_eq!(CfOperationParametersTransferData::param_size_bytes(), 40);

        // CF_SIZE_OF_OP_PARAM(TransferPlaceholders) == 8 + 32 == 40 on 64-bit
        assert_eq!(
            offset_of!(CfOperationParametersTransferPlaceholders, placeholders),
            8
        );
        assert_eq!(
            CfOperationParametersTransferPlaceholders::param_size_bytes(),
            40
        );

        // CF_CALLBACK_PARAMETERS.FetchData.RequiredFileOffset is at offset 16
        assert_eq!(
            offset_of!(CfCallbackFetchDataParams, required_file_offset),
            16
        );
        assert_eq!(offset_of!(CfCallbackFetchDataParams, required_length), 24);
    }

    #[test]
    fn plans_4kib_sector_aligned_hydration_slices_including_unaligned_eof() {
        // Middle-of-file unaligned request [5000..10000) in a 1 MiB file -> aligns to [4096..12288)
        let slices = plan_aligned_hydration_ranges(5000, 5000, 1_048_576);
        assert_eq!(slices, vec![(4096, 8192)]);

        // Request reaching unaligned EOF (e.g. 7000-byte JPEG) -> exact tail length 7000
        let eof_slices = plan_aligned_hydration_ranges(0, 7000, 7000);
        assert_eq!(eof_slices, vec![(0, 7000)]);

        // Large 600 KiB request -> splits into 256 KiB + 256 KiB + 88 KiB chunks
        let multi = plan_aligned_hydration_ranges(0, 614_400, 614_400);
        assert_eq!(
            multi,
            vec![(0, 262_144), (262_144, 262_144), (524_288, 90_112)]
        );
    }

    #[test]
    fn converts_file_entries_and_virtual_paths_cleanly() {
        let entry = v1::FileEntry {
            name: "PXL_2026.jpg".to_owned(),
            path: "DCIM/Camera/PXL_2026.jpg".to_owned(),
            kind: v1::FileKind::Regular as i32,
            size: 4_194_304,
            modified_unix_ns: 1_700_000_000_000_000_000,
            created_unix_ns: 1_700_000_000_000_000_000,
            mode: 0o644,
            read_only: false,
            mime_type: "image/jpeg".to_owned(),
        };
        let meta = file_entry_to_cf_metadata(&entry);
        assert_eq!(meta.file_size, 4_194_304);
        assert_eq!(meta.basic_info.file_attributes, FILE_ATTRIBUTE_NORMAL);

        let root = Path::new("/tmp/PixelDrive/Google Pixel 10 Pro");
        let child = Path::new("/tmp/PixelDrive/Google Pixel 10 Pro/DCIM/Camera/PXL_2026.jpg");
        assert_eq!(
            local_to_virtual_path(root, child).as_deref(),
            Some("DCIM/Camera/PXL_2026.jpg")
        );

        let cfg = CfApiMountConfig::for_volume_label("Google Pixel 10 Pro");
        assert!(cfg.sync_root_dir.ends_with("Google Pixel 10 Pro"));
    }

    #[test]
    fn resolves_cfapi_sidebar_and_desktop_ini_to_gbridge_app_icon() {
        let tmp =
            std::env::temp_dir().join(format!("gbridge-cfapi-icon-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let bin_dir = tmp.join("App Dir");
        let app_data = tmp.join("LocalAppData");
        std::fs::create_dir_all(&bin_dir).expect("bin_dir");
        let daemon_exe = bin_dir.join("gbridge-daemon.exe");
        let desktop_exe = bin_dir.join("gbridge-desktop.exe");
        std::fs::write(&daemon_exe, b"daemon").expect("daemon");
        std::fs::write(&desktop_exe, b"desktop").expect("desktop");

        let (reg_exe, file_exe) =
            resolve_cfapi_app_icon_resource(None, Some(&app_data), Some(&daemon_exe));
        assert!(reg_exe.ends_with("gbridge-desktop.exe\",0"));
        assert_eq!(file_exe.as_deref(), Some(desktop_exe.as_path()));
        assert_eq!(
            extract_file_from_icon_resource(&reg_exe).as_deref(),
            Some(desktop_exe.as_path())
        );

        let ini = format_desktop_ini_contents(&desktop_exe, "Google Pixel 10 Pro");
        assert!(ini.contains("[.ShellClassInfo]\r\nIconResource="));
        assert!(ini.contains("gbridge-desktop.exe,0\r\n"));

        let icons_dir = app_data.join("gbridge").join("icons");
        std::fs::create_dir_all(&icons_dir).expect("icons_dir");
        let ico = icons_dir.join("gbridge-app-4285f4.ico");
        std::fs::write(&ico, [0u8, 0, 1, 0]).expect("ico");
        let (reg_ico, file_ico) =
            resolve_cfapi_app_icon_resource(None, Some(&app_data), Some(&daemon_exe));
        assert!(reg_ico.contains("gbridge-app-4285f4.ico"));
        assert_eq!(file_ico.as_deref(), Some(ico.as_path()));

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
