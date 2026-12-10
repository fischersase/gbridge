//! Cross-platform sensitive clipboard detection (`ADR-0005`, `FR-CLIP-004`, `NFR-PRIV-002`).
//!
//! Enforces mandatory Privacy-by-Default suppression so passwords and secrets copied from
//! password managers are dropped immediately before hashing, caching, logging, or transmission.

use serde::{Deserialize, Serialize};

/// Windows clipboard format registered by password managers to exclude secrets from monitors.
pub const WINDOWS_EXCLUDE_FROM_MONITOR_FORMAT: &str =
    "ExcludeClipboardContentFromMonitorProcessing";

/// Windows clipboard format controlling history/cloud sync eligibility (`0` = sensitive/do not sync).
pub const WINDOWS_CAN_INCLUDE_IN_HISTORY_FORMAT: &str = "CanIncludeInClipboardHistory";

/// Windows clipboard format controlling cloud clipboard sync (`0` = sensitive/do not sync).
pub const WINDOWS_CAN_UPLOAD_TO_CLOUD_FORMAT: &str = "CanUploadClipboardToCloudClipboard";

/// Linux / Freedesktop password manager MIME hint (`x-kde-passwordManagerHint` == `"secret"`).
pub const LINUX_PASSWORD_MANAGER_HINT_MIME: &str = "x-kde-passwordManagerHint";

/// OS-provided sensitivity hints inspected before a clipboard item can leave the device.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SensitiveMetadata {
    /// Android 13+ `ClipDescription.EXTRA_IS_SENSITIVE == true`.
    pub android_extra_is_sensitive: bool,
    /// Windows `ExcludeClipboardContentFromMonitorProcessing` format is present.
    pub windows_exclude_from_monitor: bool,
    /// Windows `CanIncludeInClipboardHistory` / `CanUploadClipboardToCloudClipboard` value
    /// (`Some(false)` indicates explicit value `0`, i.e., sensitive).
    pub windows_can_include_in_history: Option<bool>,
    /// Linux `x-kde-passwordManagerHint` value (e.g. `"secret"`).
    pub linux_password_manager_hint: Option<String>,
}

impl SensitiveMetadata {
    /// Non-sensitive default metadata.
    #[must_use]
    pub const fn non_sensitive() -> Self {
        Self {
            android_extra_is_sensitive: false,
            windows_exclude_from_monitor: false,
            windows_can_include_in_history: None,
            linux_password_manager_hint: None,
        }
    }

    /// Construct metadata from Android's `ClipDescription.EXTRA_IS_SENSITIVE` flag.
    #[must_use]
    pub const fn from_android(extra_is_sensitive: bool) -> Self {
        Self {
            android_extra_is_sensitive: extra_is_sensitive,
            windows_exclude_from_monitor: false,
            windows_can_include_in_history: None,
            linux_password_manager_hint: None,
        }
    }

    /// Inspect Windows clipboard format names and optional DWORD history/cloud flag values.
    ///
    /// Matches `ADR-0005`:
    /// - Presence of `ExcludeClipboardContentFromMonitorProcessing` -> sensitive.
    /// - `CanIncludeInClipboardHistory == 0` or `CanUploadClipboardToCloudClipboard == 0` -> sensitive.
    #[must_use]
    pub fn from_windows_formats(
        format_names: &[&str],
        can_include_in_history: Option<u32>,
        can_upload_to_cloud: Option<u32>,
    ) -> Self {
        let exclude = format_names
            .iter()
            .any(|name| name.eq_ignore_ascii_case(WINDOWS_EXCLUDE_FROM_MONITOR_FORMAT));

        let history_allowed = match (can_include_in_history, can_upload_to_cloud) {
            (Some(0), _) | (_, Some(0)) => Some(false),
            (Some(_), _) | (_, Some(_)) => Some(true),
            (None, None) => None,
        };

        Self {
            android_extra_is_sensitive: false,
            windows_exclude_from_monitor: exclude,
            windows_can_include_in_history: history_allowed,
            linux_password_manager_hint: None,
        }
    }

    /// Inspect Linux X11/Wayland MIME offer list and optional `x-kde-passwordManagerHint` payload.
    ///
    /// If `x-kde-passwordManagerHint` is offered and its payload is `"secret"` (or missing/unreadable
    /// when the MIME type itself is advertised by a password manager), treats the clip as sensitive.
    #[must_use]
    pub fn from_linux_mime_hints(mime_types: &[&str], hint_payload: Option<&[u8]>) -> Self {
        let has_hint_mime = mime_types
            .iter()
            .any(|mime| mime.eq_ignore_ascii_case(LINUX_PASSWORD_MANAGER_HINT_MIME));

        let parsed_hint = hint_payload
            .map(|bytes| {
                String::from_utf8_lossy(bytes)
                    .trim_matches(|c: char| c.is_whitespace() || c == '\0')
                    .to_owned()
            })
            .or_else(|| has_hint_mime.then(|| "secret".to_owned()));

        Self {
            android_extra_is_sensitive: false,
            windows_exclude_from_monitor: false,
            windows_can_include_in_history: None,
            linux_password_manager_hint: parsed_hint,
        }
    }

    /// Returns `true` if ANY OS privacy marker flags this clipboard item as sensitive.
    #[must_use]
    pub fn is_sensitive(&self) -> bool {
        if self.android_extra_is_sensitive || self.windows_exclude_from_monitor {
            return true;
        }
        if self.windows_can_include_in_history == Some(false) {
            return true;
        }
        if let Some(hint) = &self.linux_password_manager_hint {
            let trimmed = hint.trim();
            if trimmed.eq_ignore_ascii_case("secret") {
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suppresses_android_windows_and_linux_sensitive_markers() {
        assert!(!SensitiveMetadata::non_sensitive().is_sensitive());
        assert!(SensitiveMetadata::from_android(true).is_sensitive());
        assert!(!SensitiveMetadata::from_android(false).is_sensitive());

        assert!(
            SensitiveMetadata::from_windows_formats(
                &["CF_UNICODETEXT", WINDOWS_EXCLUDE_FROM_MONITOR_FORMAT],
                None,
                None
            )
            .is_sensitive()
        );
        assert!(
            SensitiveMetadata::from_windows_formats(&["CF_UNICODETEXT"], Some(0), None)
                .is_sensitive()
        );
        assert!(
            SensitiveMetadata::from_windows_formats(&["CF_UNICODETEXT"], Some(1), Some(0))
                .is_sensitive()
        );
        assert!(
            !SensitiveMetadata::from_windows_formats(&["CF_UNICODETEXT"], Some(1), Some(1))
                .is_sensitive()
        );

        assert!(
            SensitiveMetadata::from_linux_mime_hints(
                &["text/plain", LINUX_PASSWORD_MANAGER_HINT_MIME],
                Some(b"secret\0")
            )
            .is_sensitive()
        );
        assert!(
            SensitiveMetadata::from_linux_mime_hints(
                &["text/plain", LINUX_PASSWORD_MANAGER_HINT_MIME],
                Some(b"SECRET\n")
            )
            .is_sensitive()
        );
        // Fail closed when hint MIME is advertised without readable payload
        assert!(
            SensitiveMetadata::from_linux_mime_hints(
                &["text/plain", LINUX_PASSWORD_MANAGER_HINT_MIME],
                None
            )
            .is_sensitive()
        );
        assert!(
            !SensitiveMetadata::from_linux_mime_hints(&["text/plain;charset=utf-8"], None)
                .is_sensitive()
        );
    }
}
