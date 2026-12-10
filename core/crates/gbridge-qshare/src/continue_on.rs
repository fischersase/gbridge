//! Continue On (Task Handoff) state tracker and safe URL validator (`FR-CONT-001`).

use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::error::QShareError;

/// Active phone task eligible for 1-click Continue On resume on desktop (`FR-CONT-001`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContinueOnItem {
    pub package_name: String,
    pub app_label: String,
    pub title: String,
    pub url: Option<String>,
    pub observed_unix_ms: i64,
}

/// Resolved 1-click desktop action for a [`ContinueOnItem`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ContinueOnAction {
    OpenBrowserUrl {
        url: String,
    },
    LaunchStreamedApp {
        package_name: String,
        app_label: String,
    },
}

/// Strictly validate that a Continue On URL uses `http://` or `https://` with no control chars.
///
/// Rejects `javascript:`, `file:`, `data:`, `vbscript:`, and shell-injection schemes.
///
/// # Errors
/// Returns [`QShareError::UnsafeUrl`] if the URL scheme or characters are unsafe.
pub fn validate_safe_handoff_url(raw: &str) -> Result<String, QShareError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 2048
        || trimmed.chars().any(char::is_control)
        || trimmed.contains(' ')
    {
        return Err(QShareError::UnsafeUrl(raw.to_owned()));
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("https://") || lower.starts_with("http://") {
        Ok(trimmed.to_owned())
    } else {
        Err(QShareError::UnsafeUrl(raw.to_owned()))
    }
}

/// Thread-safe Continue On handoff tracker.
#[derive(Debug, Default)]
pub struct ContinueOnTracker {
    current: Mutex<Option<ContinueOnItem>>,
}

impl ContinueOnTracker {
    /// Create an empty Continue On tracker.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            current: Mutex::new(None),
        }
    }

    /// Update the active phone task. Invalid URLs are rejected safely.
    ///
    /// # Errors
    /// Returns [`QShareError::UnsafeUrl`] if a non-empty URL fails validation.
    pub fn update(
        &self,
        package_name: &str,
        app_label: &str,
        title: &str,
        url: Option<&str>,
        observed_unix_ms: i64,
    ) -> Result<ContinueOnItem, QShareError> {
        let safe_url = match url {
            Some(raw) if !raw.trim().is_empty() => Some(validate_safe_handoff_url(raw)?),
            _ => None,
        };
        let item = ContinueOnItem {
            package_name: package_name.trim().to_owned(),
            app_label: app_label.trim().to_owned(),
            title: title.trim().to_owned(),
            url: safe_url,
            observed_unix_ms,
        };
        if let Ok(mut guard) = self.current.lock() {
            *guard = Some(item.clone());
        }
        Ok(item)
    }

    /// Return the current Continue On item, if any.
    #[must_use]
    pub fn current(&self) -> Option<ContinueOnItem> {
        self.current.lock().ok().and_then(|g| g.clone())
    }

    /// Resolve the 1-click desktop resume action (open URL in desktop browser if present,
    /// otherwise launch the Android app in a streamed window).
    #[must_use]
    pub fn resolve_action(&self) -> Option<ContinueOnAction> {
        let item = self.current()?;
        if let Some(url) = item.url {
            Some(ContinueOnAction::OpenBrowserUrl { url })
        } else if !item.package_name.is_empty() {
            Some(ContinueOnAction::LaunchStreamedApp {
                package_name: item.package_name,
                app_label: item.app_label,
            })
        } else {
            None
        }
    }

    /// Clear Continue On state on dismiss or peer revocation.
    pub fn clear(&self) {
        if let Ok(mut guard) = self.current.lock() {
            *guard = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_safe_urls_and_resolves_browser_or_stream_handoff() {
        assert!(validate_safe_handoff_url("https://developer.android.com/docs").is_ok());
        assert!(validate_safe_handoff_url("javascript:alert(1)").is_err());
        assert!(validate_safe_handoff_url("file:///etc/passwd").is_err());
        assert!(validate_safe_handoff_url("data:text/html,<h1>hi</h1>").is_err());

        let tracker = ContinueOnTracker::new();
        let _ = tracker
            .update(
                "com.android.chrome",
                "Chrome",
                "Rust Docs",
                Some("https://doc.rust-lang.org/"),
                1000,
            )
            .expect("valid chrome tab");
        assert_eq!(
            tracker.resolve_action(),
            Some(ContinueOnAction::OpenBrowserUrl {
                url: "https://doc.rust-lang.org/".to_owned()
            })
        );

        let _ = tracker
            .update(
                "com.spotify.music",
                "Spotify",
                "Discover Weekly",
                None,
                2000,
            )
            .expect("valid app");
        assert_eq!(
            tracker.resolve_action(),
            Some(ContinueOnAction::LaunchStreamedApp {
                package_name: "com.spotify.music".to_owned(),
                app_label: "Spotify".to_owned(),
            })
        );
    }
}
