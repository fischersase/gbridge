//! Clean-room Quick Share manager, visibility controls, and Windows coexistence (`ADR-0006`,
//! `FR-QSHARE-001`..`003`).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::error::QShareError;
use crate::sanitize::sanitize_incoming_filename;

/// Official Quick Share mDNS service type (`ADR-0006`).
pub const QUICK_SHARE_MDNS_SERVICE: &str = "_FC9F5ED42C8A._tcp.local.";

/// Duration for temporary `EveryoneFor10Min` visibility mode (`FR-QSHARE-003`).
pub const EVERYONE_WINDOW_DURATION: Duration = Duration::from_secs(10 * 60);

/// Quick Share receiver visibility modes (`FR-QSHARE-003`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VisibilityMode {
    Off,
    #[default]
    PairedDevicesOnly,
    EveryoneFor10Min,
}

/// Transfer lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferState {
    PendingApproval,
    Accepted,
    Declined,
    Completed,
}

/// Transfer record surfaced in Phone Hub UI and CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuickShareTransfer {
    pub transfer_id: String,
    pub direction: String,
    pub peer_name: String,
    pub paired_peer: bool,
    pub filenames: Vec<String>,
    pub total_bytes: u64,
    pub pin_code: String,
    pub state: TransferState,
    pub mark_of_the_web_required: bool,
}

/// Windows coexistence detection status for Google's official Quick Share app (`FR-QSHARE-003`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsCoexistenceStatus {
    pub official_google_quick_share_detected: bool,
    pub deferring_to_official_app: bool,
    pub user_override_builtin: bool,
}

/// Aggregated Quick Share status snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuickShareStatus {
    pub mdns_service_type: String,
    pub visibility: VisibilityMode,
    pub everyone_remaining_secs: u64,
    pub coexistence: WindowsCoexistenceStatus,
    pub transfers: Vec<QuickShareTransfer>,
}

/// Incoming Quick Share offer metadata validated by [`QuickShareManager::receive_offer`].
#[derive(Debug, Clone)]
pub struct IncomingOfferRequest<'a> {
    pub peer_name: &'a str,
    pub paired_peer: bool,
    pub raw_filenames: &'a [String],
    pub total_bytes: u64,
    pub available_disk_bytes: u64,
    pub pin_code: &'a str,
}

/// Decision returned when an incoming Quick Share offer arrives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IncomingDecision {
    AutoAcceptedPaired(QuickShareTransfer),
    PendingUserApproval(QuickShareTransfer),
    RejectedVisibility,
    RejectedCoexistenceDeferred,
}

#[derive(Debug)]
struct ManagerState {
    visibility: VisibilityMode,
    everyone_until: Option<Instant>,
    official_google_app_detected: bool,
    user_override_builtin: bool,
    next_id: u64,
    transfers: HashMap<String, QuickShareTransfer>,
}

/// Thread-safe Quick Share state machine enforcing default privacy and Windows coexistence.
#[derive(Debug)]
pub struct QuickShareManager {
    inner: Mutex<ManagerState>,
}

impl Default for QuickShareManager {
    fn default() -> Self {
        Self::new(detect_official_google_quick_share())
    }
}

impl QuickShareManager {
    /// Create a Quick Share manager defaulting to `PairedDevicesOnly` (`ADR-0006`).
    #[must_use]
    pub fn new(official_google_app_detected: bool) -> Self {
        Self {
            inner: Mutex::new(ManagerState {
                visibility: VisibilityMode::PairedDevicesOnly,
                everyone_until: None,
                official_google_app_detected,
                user_override_builtin: false,
                next_id: 0,
                transfers: HashMap::new(),
            }),
        }
    }

    /// Change Quick Share visibility mode (`FR-QSHARE-003`).
    #[must_use]
    pub fn set_visibility(&self, mode: VisibilityMode, now: Instant) -> QuickShareStatus {
        if let Ok(mut guard) = self.inner.lock() {
            guard.visibility = mode;
            guard.everyone_until = if mode == VisibilityMode::EveryoneFor10Min {
                Some(now + EVERYONE_WINDOW_DURATION)
            } else {
                None
            };
        }
        self.status(now)
    }

    /// Override Windows coexistence deferral to use built-in `gbridge` Quick Share explicitly.
    #[must_use]
    pub fn set_builtin_override(&self, enabled: bool, now: Instant) -> QuickShareStatus {
        if let Ok(mut guard) = self.inner.lock() {
            guard.user_override_builtin = enabled;
        }
        self.status(now)
    }

    /// Evaluate an incoming Quick Share offer, sanitizing all filenames and checking disk space.
    ///
    /// # Errors
    /// Returns [`QShareError::UnsafeFilename`] or [`QShareError::InsufficientDiskSpace`].
    pub fn receive_offer(
        &self,
        offer: &IncomingOfferRequest<'_>,
        now: Instant,
    ) -> Result<IncomingDecision, QShareError> {
        if offer.raw_filenames.is_empty() {
            return Err(QShareError::UnsafeFilename("empty file list".to_owned()));
        }
        let mut sanitized = Vec::with_capacity(offer.raw_filenames.len());
        for raw in offer.raw_filenames {
            sanitized.push(sanitize_incoming_filename(raw)?);
        }
        if offer.total_bytes > offer.available_disk_bytes {
            return Err(QShareError::InsufficientDiskSpace {
                required: offer.total_bytes,
                available: offer.available_disk_bytes,
            });
        }

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| QShareError::Crypto("qshare lock poisoned".to_owned()))?;
        expire_everyone_window(&mut guard, now);

        if guard.official_google_app_detected && !guard.user_override_builtin {
            return Ok(IncomingDecision::RejectedCoexistenceDeferred);
        }

        match guard.visibility {
            VisibilityMode::Off => return Ok(IncomingDecision::RejectedVisibility),
            VisibilityMode::PairedDevicesOnly if !offer.paired_peer => {
                return Ok(IncomingDecision::RejectedVisibility);
            }
            VisibilityMode::PairedDevicesOnly | VisibilityMode::EveryoneFor10Min => {}
        }

        guard.next_id = guard.next_id.saturating_add(1);
        let id = format!("qs-in-{}", guard.next_id);
        let state = if offer.paired_peer {
            TransferState::Accepted
        } else {
            TransferState::PendingApproval
        };
        let record = QuickShareTransfer {
            transfer_id: id.clone(),
            direction: "inbound".to_owned(),
            peer_name: offer.peer_name.to_owned(),
            paired_peer: offer.paired_peer,
            filenames: sanitized,
            total_bytes: offer.total_bytes,
            pin_code: offer.pin_code.to_owned(),
            state,
            mark_of_the_web_required: !offer.paired_peer,
        };
        guard.transfers.insert(id, record.clone());
        if offer.paired_peer {
            Ok(IncomingDecision::AutoAcceptedPaired(record))
        } else {
            Ok(IncomingDecision::PendingUserApproval(record))
        }
    }

    /// Queue an outbound Quick Share send from desktop (`FR-QSHARE-002`).
    ///
    /// # Errors
    /// Returns [`QShareError::UnsafeFilename`] if any basename is invalid.
    pub fn queue_outbound_send(
        &self,
        target_peer: &str,
        paired_peer: bool,
        filenames: &[String],
        total_bytes: u64,
        pin_code: &str,
    ) -> Result<QuickShareTransfer, QShareError> {
        if filenames.is_empty() {
            return Err(QShareError::UnsafeFilename("empty send list".to_owned()));
        }
        let mut sanitized = Vec::with_capacity(filenames.len());
        for name in filenames {
            sanitized.push(sanitize_incoming_filename(name)?);
        }
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| QShareError::Crypto("qshare lock poisoned".to_owned()))?;
        guard.next_id = guard.next_id.saturating_add(1);
        let id = format!("qs-out-{}", guard.next_id);
        let record = QuickShareTransfer {
            transfer_id: id.clone(),
            direction: "outbound".to_owned(),
            peer_name: target_peer.to_owned(),
            paired_peer,
            filenames: sanitized,
            total_bytes,
            pin_code: pin_code.to_owned(),
            state: TransferState::Accepted,
            mark_of_the_web_required: false,
        };
        guard.transfers.insert(id, record.clone());
        Ok(record)
    }

    /// Accept or decline a pending incoming Quick Share transfer.
    ///
    /// # Errors
    /// Returns [`QShareError::TransferNotFound`] if `transfer_id` is unknown.
    pub fn respond_transfer(
        &self,
        transfer_id: &str,
        accept: bool,
    ) -> Result<QuickShareTransfer, QShareError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| QShareError::Crypto("qshare lock poisoned".to_owned()))?;
        let transfer = guard
            .transfers
            .get_mut(transfer_id)
            .ok_or_else(|| QShareError::TransferNotFound(transfer_id.to_owned()))?;
        transfer.state = if accept {
            TransferState::Accepted
        } else {
            TransferState::Declined
        };
        Ok(transfer.clone())
    }

    /// Current Quick Share status snapshot.
    #[must_use]
    pub fn status(&self, now: Instant) -> QuickShareStatus {
        let Ok(mut guard) = self.inner.lock() else {
            return QuickShareStatus {
                mdns_service_type: QUICK_SHARE_MDNS_SERVICE.to_owned(),
                visibility: VisibilityMode::Off,
                everyone_remaining_secs: 0,
                coexistence: WindowsCoexistenceStatus {
                    official_google_quick_share_detected: false,
                    deferring_to_official_app: false,
                    user_override_builtin: false,
                },
                transfers: Vec::new(),
            };
        };
        expire_everyone_window(&mut guard, now);
        let remaining = guard
            .everyone_until
            .map_or(0, |until| until.saturating_duration_since(now).as_secs());
        let mut transfers: Vec<QuickShareTransfer> = guard.transfers.values().cloned().collect();
        transfers.sort_by(|a, b| a.transfer_id.cmp(&b.transfer_id));
        QuickShareStatus {
            mdns_service_type: QUICK_SHARE_MDNS_SERVICE.to_owned(),
            visibility: guard.visibility,
            everyone_remaining_secs: remaining,
            coexistence: WindowsCoexistenceStatus {
                official_google_quick_share_detected: guard.official_google_app_detected,
                deferring_to_official_app: guard.official_google_app_detected
                    && !guard.user_override_builtin,
                user_override_builtin: guard.user_override_builtin,
            },
            transfers,
        }
    }

    /// Clear pending transfers on peer revocation (`FR-PAIR-006`).
    pub fn clear_on_revoke(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.transfers.clear();
        }
    }
}

fn expire_everyone_window(state: &mut ManagerState, now: Instant) {
    if state.visibility == VisibilityMode::EveryoneFor10Min
        && state.everyone_until.is_some_and(|until| now >= until)
    {
        state.visibility = VisibilityMode::PairedDevicesOnly;
        state.everyone_until = None;
    }
}

/// Probe whether Google's official *Quick Share for Windows* app is installed (`FR-QSHARE-003`).
#[must_use]
pub fn detect_official_google_quick_share() -> bool {
    #[cfg(windows)]
    {
        let candidates = [
            r"C:\Program Files\Google\Nearby\nearby_sharing.exe",
            r"C:\Program Files (x86)\Google\Nearby\nearby_sharing.exe",
        ];
        candidates.iter().any(|p| std::path::Path::new(p).exists())
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_default_paired_only_everyone_expiry_and_windows_coexistence() {
        let now = Instant::now();
        let mgr = QuickShareManager::new(false);

        // Default visibility rejects unknown non-paired senders (`FR-QSHARE-003`)
        let rejected = mgr
            .receive_offer(
                &IncomingOfferRequest {
                    peer_name: "Stranger Pixel",
                    paired_peer: false,
                    raw_filenames: &["photo.jpg".to_owned()],
                    total_bytes: 1024,
                    available_disk_bytes: 100_000,
                    pin_code: "4829",
                },
                now,
            )
            .expect("eval");
        assert_eq!(rejected, IncomingDecision::RejectedVisibility);

        // Paired peer auto-accepts cleanly with no Mark-of-the-Web required
        let paired = mgr
            .receive_offer(
                &IncomingOfferRequest {
                    peer_name: "My Pixel 10",
                    paired_peer: true,
                    raw_filenames: &["photo.jpg".to_owned()],
                    total_bytes: 1024,
                    available_disk_bytes: 100_000,
                    pin_code: "4829",
                },
                now,
            )
            .expect("eval");
        assert!(matches!(
            paired,
            IncomingDecision::AutoAcceptedPaired(ref t) if !t.mark_of_the_web_required
        ));

        // EveryoneFor10Min allows unknown sender with pending approval + MOTW, then expires cleanly
        let _ = mgr.set_visibility(VisibilityMode::EveryoneFor10Min, now);
        let pending = mgr
            .receive_offer(
                &IncomingOfferRequest {
                    peer_name: "Friend Pixel",
                    paired_peer: false,
                    raw_filenames: &["doc.pdf".to_owned()],
                    total_bytes: 2048,
                    available_disk_bytes: 100_000,
                    pin_code: "7391",
                },
                now,
            )
            .expect("eval");
        assert!(matches!(
            pending,
            IncomingDecision::PendingUserApproval(ref t) if t.mark_of_the_web_required
        ));

        let expired_status = mgr.status(now + EVERYONE_WINDOW_DURATION + Duration::from_secs(1));
        assert_eq!(expired_status.visibility, VisibilityMode::PairedDevicesOnly);

        // Windows coexistence defers when official Google app is running unless overridden
        let win_mgr = QuickShareManager::new(true);
        assert!(win_mgr.status(now).coexistence.deferring_to_official_app);
        let deferred = win_mgr
            .receive_offer(
                &IncomingOfferRequest {
                    peer_name: "My Pixel",
                    paired_peer: true,
                    raw_filenames: &["a.jpg".to_owned()],
                    total_bytes: 512,
                    available_disk_bytes: 10_000,
                    pin_code: "1234",
                },
                now,
            )
            .expect("deferred");
        assert_eq!(deferred, IncomingDecision::RejectedCoexistenceDeferred);
        let _ = win_mgr.set_builtin_override(true, now);
        assert!(!win_mgr.status(now).coexistence.deferring_to_official_app);
    }
}
