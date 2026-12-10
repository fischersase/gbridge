//! Installed Android app catalog with favorites, recent apps, and sub-16 ms search (`FR-STREAM-001`).

use std::collections::HashMap;
use std::sync::Mutex;

use gbridge_proto::v1;
use serde::{Deserialize, Serialize};

use crate::error::StreamError;

/// Validate an Android application package name (`[A-Za-z0-9_.]`, at least one `.`, no shell chars).
///
/// # Errors
/// Returns [`StreamError::InvalidPackageName`] if the package identifier is malformed.
pub fn validate_package_name(package_name: &str) -> Result<&str, StreamError> {
    let trimmed = package_name.trim();
    let valid_chars = !trimmed.is_empty()
        && trimmed.len() <= 255
        && trimmed.contains('.')
        && !trimmed.starts_with('.')
        && !trimmed.ends_with('.')
        && !trimmed.contains("..")
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_');
    if valid_chars {
        Ok(trimmed)
    } else {
        Err(StreamError::InvalidPackageName(package_name.to_owned()))
    }
}

/// Serializable Android app catalog entry exposed over IPC and CLI (`FR-STREAM-001`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppEntry {
    pub package_name: String,
    pub label: String,
    pub icon_bytes_len: usize,
    pub pinned: bool,
    pub last_launched_unix_ms: i64,
    pub supports_resizable_display: bool,
}

/// Thread-safe in-memory catalog of launchable Android apps synced from the paired phone.
#[derive(Debug, Default)]
pub struct AppCatalog {
    apps: Mutex<HashMap<String, AppEntry>>,
}

impl AppCatalog {
    /// Create an empty app catalog.
    #[must_use]
    pub fn new() -> Self {
        Self {
            apps: Mutex::new(HashMap::new()),
        }
    }

    /// Replace the catalog from a full [`v1::AppCatalogSync`] snapshot while preserving local pins.
    pub fn apply_sync(&self, sync: &v1::AppCatalogSync) {
        let Ok(mut guard) = self.apps.lock() else {
            return;
        };
        let previous_pins: HashMap<String, bool> =
            guard.iter().map(|(k, v)| (k.clone(), v.pinned)).collect();
        guard.clear();

        for item in &sync.apps {
            if validate_package_name(&item.package_name).is_err() {
                continue;
            }
            let pinned = item.pinned
                || previous_pins
                    .get(&item.package_name)
                    .copied()
                    .unwrap_or(false);
            guard.insert(
                item.package_name.clone(),
                AppEntry {
                    package_name: item.package_name.clone(),
                    label: if item.label.trim().is_empty() {
                        item.package_name.clone()
                    } else {
                        item.label.clone()
                    },
                    icon_bytes_len: item.icon_png.len(),
                    pinned,
                    last_launched_unix_ms: item.last_launched_unix_ms,
                    supports_resizable_display: item.supports_resizable_display,
                },
            );
        }
    }

    /// Apply an incremental install/update/uninstall [`v1::AppCatalogDelta`].
    pub fn apply_delta(&self, delta: &v1::AppCatalogDelta) {
        let Ok(mut guard) = self.apps.lock() else {
            return;
        };
        for removed in &delta.removed_packages {
            guard.remove(removed);
        }
        for item in &delta.upserted {
            if validate_package_name(&item.package_name).is_err() {
                continue;
            }
            let prev_pinned = guard
                .get(&item.package_name)
                .is_some_and(|existing| existing.pinned);
            guard.insert(
                item.package_name.clone(),
                AppEntry {
                    package_name: item.package_name.clone(),
                    label: if item.label.trim().is_empty() {
                        item.package_name.clone()
                    } else {
                        item.label.clone()
                    },
                    icon_bytes_len: item.icon_png.len(),
                    pinned: item.pinned || prev_pinned,
                    last_launched_unix_ms: item.last_launched_unix_ms,
                    supports_resizable_display: item.supports_resizable_display,
                },
            );
        }
    }

    /// Upsert a single app entry directly.
    ///
    /// # Errors
    /// Returns [`StreamError::InvalidPackageName`] if `entry.package_name` is invalid.
    pub fn upsert(&self, entry: AppEntry) -> Result<(), StreamError> {
        validate_package_name(&entry.package_name)?;
        if let Ok(mut guard) = self.apps.lock() {
            guard.insert(entry.package_name.clone(), entry);
        }
        Ok(())
    }

    /// Pin or unpin an app as a Phone Hub favorite.
    #[must_use]
    pub fn set_pinned(&self, package_name: &str, pinned: bool) -> bool {
        let Ok(mut guard) = self.apps.lock() else {
            return false;
        };
        if let Some(entry) = guard.get_mut(package_name) {
            entry.pinned = pinned;
            true
        } else {
            false
        }
    }

    /// Record a launch timestamp so recently used apps bubble to the top.
    pub fn mark_launched(&self, package_name: &str, now_unix_ms: i64) {
        if let Ok(mut guard) = self.apps.lock()
            && let Some(entry) = guard.get_mut(package_name)
        {
            entry.last_launched_unix_ms = now_unix_ms;
        }
    }

    /// Look up an app label by package name.
    #[must_use]
    pub fn label_for(&self, package_name: &str) -> Option<String> {
        self.apps
            .lock()
            .ok()
            .and_then(|g| g.get(package_name).map(|e| e.label.clone()))
    }

    /// Instant case-insensitive search over `label` and `package_name` (`FR-STREAM-001`).
    ///
    /// Results are ordered: pinned favorites first, then most recently launched, then alphabetical.
    #[must_use]
    pub fn search(&self, query: &str) -> Vec<AppEntry> {
        let needle = query.trim().to_lowercase();
        let Ok(guard) = self.apps.lock() else {
            return Vec::new();
        };
        let mut results: Vec<AppEntry> = guard
            .values()
            .filter(|app| {
                needle.is_empty()
                    || app.label.to_lowercase().contains(&needle)
                    || app.package_name.to_lowercase().contains(&needle)
            })
            .cloned()
            .collect();
        results.sort_by(|a, b| {
            b.pinned
                .cmp(&a.pinned)
                .then_with(|| b.last_launched_unix_ms.cmp(&a.last_launched_unix_ms))
                .then_with(|| a.label.to_lowercase().cmp(&b.label.to_lowercase()))
        });
        results
    }

    /// Total number of cached apps.
    #[must_use]
    pub fn len(&self) -> usize {
        self.apps.lock().map_or(0, |g| g.len())
    }

    /// Whether the catalog is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Immediately purge all cached apps upon peer revocation (`FR-PAIR-006`).
    pub fn clear_on_revoke(&self) {
        if let Ok(mut guard) = self.apps.lock() {
            guard.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_package_names_and_searches_pinned_recent_order() {
        assert!(validate_package_name("com.whatsapp").is_ok());
        assert!(validate_package_name("com.whatsapp; rm -rf /").is_err());
        assert!(validate_package_name("../escape").is_err());
        assert!(validate_package_name("nodot").is_err());

        let catalog = AppCatalog::new();
        catalog.apply_sync(&v1::AppCatalogSync {
            apps: vec![
                v1::AppCatalogItem {
                    package_name: "com.whatsapp".to_owned(),
                    label: "WhatsApp".to_owned(),
                    icon_png: vec![1, 2, 3],
                    pinned: false,
                    last_launched_unix_ms: 100,
                    supports_resizable_display: true,
                },
                v1::AppCatalogItem {
                    package_name: "org.thoughtcrime.securesms".to_owned(),
                    label: "Signal".to_owned(),
                    icon_png: vec![1, 2],
                    pinned: true,
                    last_launched_unix_ms: 50,
                    supports_resizable_display: true,
                },
                v1::AppCatalogItem {
                    package_name: "com.google.android.gm".to_owned(),
                    label: "Gmail".to_owned(),
                    icon_png: vec![],
                    pinned: false,
                    last_launched_unix_ms: 200,
                    supports_resizable_display: true,
                },
            ],
            generated_unix_ms: 300,
        });

        let all = catalog.search("");
        assert_eq!(all[0].label, "Signal"); // pinned first
        assert_eq!(all[1].label, "Gmail"); // most recent next
        assert_eq!(all[2].label, "WhatsApp");

        assert_eq!(catalog.search("what").len(), 1);
        assert!(catalog.set_pinned("com.whatsapp", true));
        catalog.apply_delta(&v1::AppCatalogDelta {
            upserted: vec![],
            removed_packages: vec!["com.google.android.gm".to_owned()],
        });
        assert_eq!(catalog.len(), 2);
    }
}
