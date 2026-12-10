//! Clean-room Quick Share interop (`ADR-0006`), Continue On task handoff (`FR-CONT-001`),
//! and seamless USB 3 Auto-Boost (`FR-PAIR-005`) for `gbridge`.

pub mod continue_on;
pub mod crypto;
pub mod error;
pub mod qshare;
pub mod sanitize;
pub mod usb_boost;

pub use continue_on::{
    ContinueOnAction, ContinueOnItem, ContinueOnTracker, validate_safe_handoff_url,
};
pub use crypto::{QuickShareCipher, QuickShareHandshake};
pub use error::QShareError;
pub use qshare::{
    EVERYONE_WINDOW_DURATION, IncomingDecision, IncomingOfferRequest, QUICK_SHARE_MDNS_SERVICE,
    QuickShareManager, QuickShareStatus, QuickShareTransfer, TransferState, VisibilityMode,
    WindowsCoexistenceStatus, detect_official_google_quick_share,
};
pub use sanitize::{sanitize_incoming_filename, windows_mark_of_the_web_payload};
pub use usb_boost::{
    HotspotTriggerStatus, TransportLinkMode, TransportUpgradeController, UsbBoostStatus,
};
