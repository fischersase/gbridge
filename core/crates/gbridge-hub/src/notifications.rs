//! Unified 2-way Notifications manager (`FR-NOTIF-001`..`004`, `NFR-PRIV-004`).

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Mutex;

use gbridge_proto::v1;
use serde::{Deserialize, Serialize};

use crate::error::HubError;
use crate::otp::extract_otp;

/// Maximum UTF-8 byte length for an inline reply message.
pub const MAX_INLINE_REPLY_BYTES: usize = 4096;

/// Default maximum active notifications retained in memory.
pub const DEFAULT_MAX_ACTIVE_NOTIFICATIONS: usize = 100;

/// Filter & privacy policy for mirrored Android notifications.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationFilterConfig {
    /// Whether ongoing Android notifications (media/foreground services) are mirrored.
    pub include_ongoing: bool,
    /// Per-app blocklist (`package_name`s muted from desktop mirroring).
    pub muted_packages: HashSet<String>,
    /// Optional strict allowlist; when `Some`, only listed packages are mirrored.
    pub allowed_packages: Option<HashSet<String>>,
    /// Presentation / locked-screen privacy mode (`threat-model.md` Section 4 B6):
    /// redacts notification body & OTP code from desktop display snapshots.
    pub presentation_mode_redacted: bool,
    /// Hard cap on active notifications kept in memory.
    pub max_active: usize,
}

impl Default for NotificationFilterConfig {
    fn default() -> Self {
        Self {
            include_ongoing: false,
            muted_packages: HashSet::new(),
            allowed_packages: None,
            presentation_mode_redacted: false,
            max_active: DEFAULT_MAX_ACTIVE_NOTIFICATIONS,
        }
    }
}

/// Interactive action advertised on a mirrored Android notification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationActionDto {
    pub action_id: String,
    pub label: String,
    pub supports_inline_reply: bool,
    pub reply_placeholder: String,
}

/// Mirrored notification DTO returned to UI/CLI.
///
/// Implements redacted [`fmt::Debug`] so notification bodies and OTP codes never leak into logs
/// (`NFR-PRIV-004`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MirroredNotification {
    pub key: String,
    pub package_name: String,
    pub app_label: String,
    pub title: String,
    pub body: String,
    pub posted_unix_ms: i64,
    pub ongoing: bool,
    pub silent: bool,
    pub category: String,
    pub actions: Vec<NotificationActionDto>,
    pub detected_otp: Option<String>,
    pub body_redacted: bool,
}

impl fmt::Debug for MirroredNotification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MirroredNotification")
            .field("key", &self.key)
            .field("package_name", &self.package_name)
            .field("app_label", &self.app_label)
            .field("body_len", &self.body.len())
            .field("has_otp", &self.detected_otp.is_some())
            .field("body_redacted", &self.body_redacted)
            .finish_non_exhaustive()
    }
}

/// Snapshot of recent inline-reply acknowledgement status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InlineReplyResult {
    pub request_id: u64,
    pub notification_key: String,
    pub accepted: bool,
    pub error_message: String,
}

struct StoreState {
    config: NotificationFilterConfig,
    items: HashMap<String, MirroredNotification>,
    next_seq: u64,
    next_request_id: u64,
    last_reply_result: Option<InlineReplyResult>,
}

/// Thread-safe store managing active Android notifications, filters, inline replies, and
/// bidirectional dismissal.
pub struct NotificationStore {
    device_id: String,
    state: Mutex<StoreState>,
}

impl fmt::Debug for NotificationStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.state.lock().map_or(0, |g| g.items.len());
        f.debug_struct("NotificationStore")
            .field("device_id", &self.device_id)
            .field("active_count", &count)
            .finish_non_exhaustive()
    }
}

impl NotificationStore {
    /// Create a new notification store for the local device.
    #[must_use]
    pub fn new(device_id: impl Into<String>, config: NotificationFilterConfig) -> Self {
        Self {
            device_id: device_id.into(),
            state: Mutex::new(StoreState {
                config,
                items: HashMap::new(),
                next_seq: 0,
                next_request_id: 0,
                last_reply_result: None,
            }),
        }
    }

    /// Upsert an incoming notification from Stream 2 (`Posted` / `Updated`).
    ///
    /// Returns `true` if accepted and stored, or `false` if filtered out by ongoing/per-app rules.
    #[must_use]
    pub fn upsert_from_wire(&self, item: &v1::NotificationItem) -> bool {
        if item.key.trim().is_empty() || item.package_name.trim().is_empty() {
            return false;
        }

        let Ok(mut guard) = self.state.lock() else {
            return false;
        };

        if item.ongoing && !guard.config.include_ongoing {
            return false;
        }
        if guard.config.muted_packages.contains(&item.package_name) {
            return false;
        }
        if let Some(allow) = &guard.config.allowed_packages
            && !allow.contains(&item.package_name)
        {
            return false;
        }

        let detected_otp = if item.detected_otp.trim().is_empty() {
            extract_otp(&item.title, &item.body)
        } else {
            Some(item.detected_otp.trim().to_owned())
        };

        let dto = MirroredNotification {
            key: item.key.clone(),
            package_name: item.package_name.clone(),
            app_label: item.app_label.clone(),
            title: item.title.clone(),
            body: item.body.clone(),
            posted_unix_ms: item.posted_unix_ms,
            ongoing: item.ongoing,
            silent: item.silent,
            category: item.category.clone(),
            actions: item
                .actions
                .iter()
                .map(|a| NotificationActionDto {
                    action_id: a.action_id.clone(),
                    label: a.label.clone(),
                    supports_inline_reply: a.supports_inline_reply,
                    reply_placeholder: a.reply_placeholder.clone(),
                })
                .collect(),
            detected_otp,
            body_redacted: false,
        };

        let cap = guard.config.max_active.max(1);
        if !guard.items.contains_key(&dto.key) && guard.items.len() >= cap {
            // Evict oldest notification cleanly to keep memory bounded.
            if let Some(oldest_key) = guard
                .items
                .values()
                .min_by_key(|n| n.posted_unix_ms)
                .map(|n| n.key.clone())
            {
                guard.items.remove(&oldest_key);
            }
        }
        guard.items.insert(dto.key.clone(), dto);
        true
    }

    /// Remove a notification when dismissed on the phone or desktop.
    #[must_use]
    pub fn remove_by_key(&self, key: &str) -> bool {
        self.state
            .lock()
            .is_ok_and(|mut guard| guard.items.remove(key).is_some())
    }

    /// Apply a wire [`v1::NotificationEnvelope`] received from the remote peer.
    pub fn apply_wire_envelope(&self, env: &v1::NotificationEnvelope) {
        match &env.payload {
            Some(v1::notification_envelope::Payload::Posted(p)) => {
                if let Some(item) = &p.item {
                    let _ = self.upsert_from_wire(item);
                }
            }
            Some(v1::notification_envelope::Payload::Updated(u)) => {
                if let Some(item) = &u.item {
                    let _ = self.upsert_from_wire(item);
                }
            }
            Some(v1::notification_envelope::Payload::Removed(r)) => {
                let _ = self.remove_by_key(&r.key);
            }
            Some(v1::notification_envelope::Payload::Dismiss(d)) => {
                let _ = self.remove_by_key(&d.notification_key);
            }
            Some(v1::notification_envelope::Payload::InlineReplyAck(ack)) => {
                self.record_reply_ack(ack);
            }
            _ => {}
        }
    }

    /// List active notifications sorted newest-first, applying presentation-mode redaction if active.
    #[must_use]
    pub fn list_for_display(&self) -> Vec<MirroredNotification> {
        let Ok(guard) = self.state.lock() else {
            return Vec::new();
        };
        let redacted = guard.config.presentation_mode_redacted;
        let mut out: Vec<MirroredNotification> = guard
            .items
            .values()
            .map(|item| {
                let mut cloned = item.clone();
                if redacted {
                    cloned.body.clear();
                    cloned.detected_otp = None;
                    cloned.body_redacted = true;
                }
                cloned
            })
            .collect();
        out.sort_by(|a, b| {
            b.posted_unix_ms
                .cmp(&a.posted_unix_ms)
                .then_with(|| a.key.cmp(&b.key))
        });
        out
    }

    /// Dismiss a notification locally and construct the outbound Stream-2 `NotificationDismiss`.
    ///
    /// # Errors
    /// Returns [`HubError::NotificationNotFound`] if the key is not active.
    pub fn build_dismiss_envelope(&self, key: &str) -> Result<v1::NotificationEnvelope, HubError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| HubError::Transport("notification lock poisoned".to_owned()))?;
        if guard.items.remove(key).is_none() {
            return Err(HubError::NotificationNotFound(key.to_owned()));
        }
        guard.next_seq = guard.next_seq.saturating_add(1);
        Ok(v1::NotificationEnvelope {
            seq: guard.next_seq,
            payload: Some(v1::notification_envelope::Payload::Dismiss(
                v1::NotificationDismiss {
                    notification_key: key.to_owned(),
                    origin_device_id: self.device_id.clone(),
                },
            )),
        })
    }

    /// Validate and build an outbound Stream-2 [`v1::InlineReplyRequest`] (`FR-NOTIF-002`).
    ///
    /// # Errors
    /// Returns [`HubError::InvalidReply`], [`HubError::NotificationNotFound`], or
    /// [`HubError::ActionNotSupported`].
    pub fn build_inline_reply_envelope(
        &self,
        key: &str,
        action_id: Option<&str>,
        reply_text: &str,
    ) -> Result<v1::NotificationEnvelope, HubError> {
        let trimmed = reply_text.trim();
        if trimmed.is_empty() {
            return Err(HubError::InvalidReply(
                "reply text cannot be empty".to_owned(),
            ));
        }
        if trimmed.len() > MAX_INLINE_REPLY_BYTES {
            return Err(HubError::InvalidReply(format!(
                "reply exceeds {MAX_INLINE_REPLY_BYTES} bytes"
            )));
        }

        let mut guard = self
            .state
            .lock()
            .map_err(|_| HubError::Transport("notification lock poisoned".to_owned()))?;
        let item = guard
            .items
            .get(key)
            .ok_or_else(|| HubError::NotificationNotFound(key.to_owned()))?;

        let matched_action = match action_id {
            Some(id) => item
                .actions
                .iter()
                .find(|a| a.action_id == id && a.supports_inline_reply),
            None => item.actions.iter().find(|a| a.supports_inline_reply),
        }
        .ok_or_else(|| {
            HubError::ActionNotSupported(format!(
                "notification {key} has no matching inline reply action"
            ))
        })?
        .action_id
        .clone();

        guard.next_seq = guard.next_seq.saturating_add(1);
        guard.next_request_id = guard.next_request_id.saturating_add(1);

        Ok(v1::NotificationEnvelope {
            seq: guard.next_seq,
            payload: Some(v1::notification_envelope::Payload::InlineReply(
                v1::InlineReplyRequest {
                    request_id: guard.next_request_id,
                    notification_key: key.to_owned(),
                    action_id: matched_action,
                    reply_text: trimmed.to_owned(),
                },
            )),
        })
    }

    /// Record an incoming [`v1::InlineReplyAck`].
    pub fn record_reply_ack(&self, ack: &v1::InlineReplyAck) {
        if let Ok(mut guard) = self.state.lock() {
            guard.last_reply_result = Some(InlineReplyResult {
                request_id: ack.request_id,
                notification_key: ack.notification_key.clone(),
                accepted: ack.accepted,
                error_message: ack.error_message.clone(),
            });
        }
    }

    /// Return the most recent inline-reply acknowledgement, if any.
    #[must_use]
    pub fn last_reply_result(&self) -> Option<InlineReplyResult> {
        self.state
            .lock()
            .ok()
            .and_then(|g| g.last_reply_result.clone())
    }

    /// Mute or unmute a package (`FR-NOTIF-001`). Muting immediately purges active items from
    /// that package.
    pub fn set_package_muted(&self, package_name: &str, muted: bool) {
        if let Ok(mut guard) = self.state.lock() {
            if muted {
                guard.config.muted_packages.insert(package_name.to_owned());
                guard.items.retain(|_, n| n.package_name != package_name);
            } else {
                guard.config.muted_packages.remove(package_name);
            }
        }
    }

    /// Toggle presentation / locked-screen redaction mode (`threat-model.md` Section 4 B6).
    pub fn set_presentation_mode(&self, redacted: bool) {
        if let Ok(mut guard) = self.state.lock() {
            guard.config.presentation_mode_redacted = redacted;
        }
    }

    /// Return current filter configuration snapshot.
    #[must_use]
    pub fn filter_config(&self) -> NotificationFilterConfig {
        self.state
            .lock()
            .map(|g| g.config.clone())
            .unwrap_or_default()
    }

    /// Immediately purge all active notifications and reply receipts on peer revocation
    /// (`FR-PAIR-006`).
    pub fn clear_on_revoke(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.items.clear();
            guard.last_reply_result = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_notif(key: &str, pkg: &str, body: &str, ongoing: bool) -> v1::NotificationItem {
        v1::NotificationItem {
            key: key.to_owned(),
            package_name: pkg.to_owned(),
            app_label: "Messages".to_owned(),
            title: "Google".to_owned(),
            body: body.to_owned(),
            posted_unix_ms: 1_760_000_000_000,
            ongoing,
            silent: false,
            category: "msg".to_owned(),
            actions: vec![v1::NotificationAction {
                action_id: "reply-0".to_owned(),
                label: "Reply".to_owned(),
                supports_inline_reply: true,
                reply_placeholder: "Type reply...".to_owned(),
            }],
            detected_otp: String::new(),
        }
    }

    #[test]
    fn filters_ongoing_and_muted_apps_and_redacts_in_presentation_mode() {
        let store = NotificationStore::new("dev-pc", NotificationFilterConfig::default());

        // Ongoing filtered out by default
        assert!(!store.upsert_from_wire(&sample_notif(
            "k1",
            "com.android.systemui",
            "Charging",
            true
        )));
        // Normal OTP message stored and auto-extracted
        assert!(store.upsert_from_wire(&sample_notif(
            "k2",
            "com.google.android.apps.messaging",
            "G-482917 is your Google verification code.",
            false
        )));

        let items = store.list_for_display();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].detected_otp.as_deref(), Some("482917"));
        assert!(!items[0].body_redacted);
        // Debug redacts body & OTP (`NFR-PRIV-004`)
        let dbg = format!("{:?}", items[0]);
        assert!(!dbg.contains("482917"));

        // Presentation mode hides body & OTP while preserving sender metadata
        store.set_presentation_mode(true);
        let redacted = store.list_for_display();
        assert_eq!(redacted[0].body, "");
        assert!(redacted[0].detected_otp.is_none());
        assert!(redacted[0].body_redacted);

        // Muting the package purges active notifications from it
        store.set_package_muted("com.google.android.apps.messaging", true);
        assert_eq!(store.list_for_display().len(), 0);
    }

    #[test]
    fn builds_inline_reply_and_bidirectional_dismiss_envelopes() {
        let store = NotificationStore::new("dev-pc", NotificationFilterConfig::default());
        assert!(store.upsert_from_wire(&sample_notif(
            "k1",
            "com.whatsapp",
            "Are you free?",
            false
        )));

        let reply_env = store
            .build_inline_reply_envelope("k1", None, "  Yes, 5 mins! ")
            .expect("build inline reply");
        let Some(v1::notification_envelope::Payload::InlineReply(req)) = reply_env.payload else {
            panic!("expected InlineReply");
        };
        assert_eq!(req.action_id, "reply-0");
        assert_eq!(req.reply_text, "Yes, 5 mins!");

        assert!(matches!(
            store.build_inline_reply_envelope("k1", None, "   "),
            Err(HubError::InvalidReply(_))
        ));

        let dismiss_env = store.build_dismiss_envelope("k1").expect("dismiss");
        assert!(matches!(
            dismiss_env.payload,
            Some(v1::notification_envelope::Payload::Dismiss(_))
        ));
        assert_eq!(store.list_for_display().len(), 0);
        assert!(matches!(
            store.build_dismiss_envelope("k1"),
            Err(HubError::NotificationNotFound(_))
        ));
    }
}
