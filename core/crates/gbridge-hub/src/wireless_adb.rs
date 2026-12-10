//! Enhanced Mode Wireless Debugging discovery & TLS pairing helper
//! (`FR-PAIR-003`, `FR-PAIR-004`, `NFR-SEC-007`).
//!
//! Strictly enforces Android 11+ authenticated ADB-over-TLS (`_adb-tls-pairing._tcp.local.` and
//! `_adb-tls-connect._tcp.local.`) and explicitly forbids legacy unencrypted `adb tcpip 5555`.

use std::net::IpAddr;
use std::sync::Mutex;

use gbridge_proto::v1;
use serde::{Deserialize, Serialize};

use crate::error::HubError;

/// mDNS service type advertised by Android Wireless Debugging pairing screen.
pub const ADB_TLS_PAIRING_SERVICE: &str = "_adb-tls-pairing._tcp.local.";

/// mDNS service type advertised by Android Wireless Debugging when ready for TLS connect.
pub const ADB_TLS_CONNECT_SERVICE: &str = "_adb-tls-connect._tcp.local.";

/// Legacy unencrypted TCP ADB port strictly prohibited by `NFR-SEC-007`.
pub const FORBIDDEN_INSECURE_ADB_PORT: u16 = 5555;

/// Honest lifecycle state of Enhanced Mode (`FR-PAIR-004`, `core-specification.md` Section 5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnhancedModeState {
    /// Only Base Mode (mTLS QUIC Companion) is active; Wireless Debugging not configured yet.
    BaseModeOnly,
    /// Pairing endpoint discovered via `_adb-tls-pairing._tcp.local.`, waiting for 6-digit code.
    PairingDiscovered,
    /// Authenticated ADB-over-TLS session ready/active.
    Active,
    /// Phone rebooted or user disabled Wireless Debugging; Base Mode remains connected.
    PausedAfterPhoneReboot,
}

/// Validated Wireless Debugging TLS endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WirelessAdbEndpoint {
    pub host: IpAddr,
    pub port: u16,
    pub service_instance: String,
}

impl WirelessAdbEndpoint {
    /// Validate a Wireless Debugging host & TLS port (`NFR-SEC-007`).
    ///
    /// # Errors
    /// Returns [`HubError::InsecureAdbForbidden`] for port `5555`, or [`HubError::InvalidEndpoint`]
    /// for unspecified/multicast IPs or port `0`.
    pub fn new(
        host: IpAddr,
        port: u16,
        service_instance: impl Into<String>,
    ) -> Result<Self, HubError> {
        if host.is_unspecified() || host.is_multicast() {
            return Err(HubError::InvalidEndpoint(format!(
                "invalid host IP address: {host}"
            )));
        }
        if port == FORBIDDEN_INSECURE_ADB_PORT {
            return Err(HubError::InsecureAdbForbidden);
        }
        if port == 0 {
            return Err(HubError::InvalidEndpoint(
                "wireless debugging TLS port must be non-zero".to_owned(),
            ));
        }
        Ok(Self {
            host,
            port,
            service_instance: service_instance.into(),
        })
    }

    /// Format as `host:port` (bracketed for IPv6) suitable for `adb pair` / `adb connect` argv.
    #[must_use]
    pub fn socket_label(&self) -> String {
        match self.host {
            IpAddr::V4(v4) => format!("{v4}:{}", self.port),
            IpAddr::V6(v6) => format!("[{v6}]:{}", self.port),
        }
    }
}

/// Validate and normalize an Android 6-digit Wireless Debugging pairing code.
///
/// Accepts optional spaces or dashes (e.g. `"482 917"` -> `"482917"`).
///
/// # Errors
/// Returns [`HubError::InvalidPairingCode`] if the normalized code is not exactly 6 ASCII digits.
pub fn validate_pairing_code(raw: &str) -> Result<String, HubError> {
    let digits: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    if digits.len() != 6 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(HubError::InvalidPairingCode(
            "Android Wireless Debugging pairing code must be exactly 6 digits".to_owned(),
        ));
    }
    Ok(digits)
}

/// Argument-vector specification for executing `adb pair <host>:<port> <code>` without shell
/// interpolation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsPairingCommandSpec {
    pub endpoint: WirelessAdbEndpoint,
    pub argv: Vec<String>,
}

/// Serializable status snapshot of Enhanced Mode Wireless Debugging.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnhancedModeStatus {
    pub state: EnhancedModeState,
    pub pairing_endpoint: Option<String>,
    pub connect_endpoint: Option<String>,
    pub degraded_reason: Option<String>,
    pub clipboard_auto_sync_available: bool,
}

#[derive(Debug)]
struct EnhancedState {
    state: EnhancedModeState,
    pairing_endpoint: Option<WirelessAdbEndpoint>,
    connect_endpoint: Option<WirelessAdbEndpoint>,
    degraded_reason: Option<String>,
}

/// Tracks Enhanced Mode Wireless Debugging state and processes Stream-0 `AdbEndpointHint`s.
#[derive(Debug)]
pub struct EnhancedModeManager {
    inner: Mutex<EnhancedState>,
}

impl Default for EnhancedModeManager {
    fn default() -> Self {
        Self::new()
    }
}

impl EnhancedModeManager {
    /// Start in `BaseModeOnly` state.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            inner: Mutex::new(EnhancedState {
                state: EnhancedModeState::BaseModeOnly,
                pairing_endpoint: None,
                connect_endpoint: None,
                degraded_reason: None,
            }),
        }
    }

    /// Record a discovered `_adb-tls-pairing._tcp.local.` mDNS endpoint.
    pub fn record_discovered_pairing(&self, endpoint: WirelessAdbEndpoint) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.pairing_endpoint = Some(endpoint);
            if guard.state == EnhancedModeState::BaseModeOnly
                || guard.state == EnhancedModeState::PausedAfterPhoneReboot
            {
                guard.state = EnhancedModeState::PairingDiscovered;
            }
        }
    }

    /// Prepare a validated, non-shell `adb pair` command spec for a 6-digit Wireless Debugging
    /// pairing code (`FR-PAIR-003`, `NFR-SEC-007`).
    ///
    /// # Errors
    /// Returns [`HubError`] if host/port is invalid, port is `5555`, or pairing code is not 6 digits.
    pub fn prepare_tls_pairing(
        &self,
        host: IpAddr,
        port: u16,
        pairing_code: &str,
    ) -> Result<TlsPairingCommandSpec, HubError> {
        let endpoint = WirelessAdbEndpoint::new(host, port, "manual-or-mdns")?;
        let normalized_code = validate_pairing_code(pairing_code)?;
        let target = endpoint.socket_label();

        if let Ok(mut guard) = self.inner.lock() {
            guard.pairing_endpoint = Some(endpoint.clone());
            guard.state = EnhancedModeState::Active;
            guard.degraded_reason = None;
        }

        Ok(TlsPairingCommandSpec {
            endpoint,
            argv: vec!["pair".to_owned(), target, normalized_code],
        })
    }

    /// Process a Stream-0 [`v1::AdbEndpointHint`] pushed by the Android Companion App (`FR-PAIR-004`).
    ///
    /// # Errors
    /// Returns [`HubError::InsecureAdbForbidden`] if the hint attempts to specify port `5555`,
    /// or [`HubError::InvalidEndpoint`] on invalid IP/port.
    pub fn on_adb_endpoint_hint(
        &self,
        hint: &v1::AdbEndpointHint,
    ) -> Result<EnhancedModeState, HubError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| HubError::Transport("enhanced mode lock poisoned".to_owned()))?;

        if !hint.wireless_debugging_enabled {
            let was_active =
                guard.state == EnhancedModeState::Active || guard.connect_endpoint.is_some();
            guard.connect_endpoint = None;
            if was_active {
                guard.state = EnhancedModeState::PausedAfterPhoneReboot;
                guard.degraded_reason = Some(
                    "Wireless Debugging is off on the phone (e.g. after reboot). Base Mode stays connected; re-enable Wireless Debugging to resume automatic Phone→PC clipboard sync."
                        .to_owned(),
                );
            } else {
                guard.state = EnhancedModeState::BaseModeOnly;
                guard.degraded_reason = None;
            }
            return Ok(guard.state);
        }

        let host: IpAddr = hint
            .host
            .parse()
            .map_err(|_| HubError::InvalidEndpoint(format!("invalid hint host: {}", hint.host)))?;

        if hint.pairing_port > 0 {
            let port = u16::try_from(hint.pairing_port).map_err(|_| {
                HubError::InvalidEndpoint("pairing port out of u16 range".to_owned())
            })?;
            let ep = WirelessAdbEndpoint::new(host, port, "companion-hint-pairing")?;
            guard.pairing_endpoint = Some(ep);
        }

        if hint.connect_port > 0 {
            let port = u16::try_from(hint.connect_port).map_err(|_| {
                HubError::InvalidEndpoint("connect port out of u16 range".to_owned())
            })?;
            let ep = WirelessAdbEndpoint::new(host, port, "companion-hint-connect")?;
            guard.connect_endpoint = Some(ep);
            guard.state = EnhancedModeState::Active;
            guard.degraded_reason = None;
        } else if guard.pairing_endpoint.is_some() {
            guard.state = EnhancedModeState::PairingDiscovered;
        }

        Ok(guard.state)
    }

    /// Return current Enhanced Mode status snapshot.
    #[must_use]
    pub fn status(&self) -> EnhancedModeStatus {
        self.inner.lock().map_or(
            EnhancedModeStatus {
                state: EnhancedModeState::BaseModeOnly,
                pairing_endpoint: None,
                connect_endpoint: None,
                degraded_reason: None,
                clipboard_auto_sync_available: false,
            },
            |g| EnhancedModeStatus {
                state: g.state,
                pairing_endpoint: g
                    .pairing_endpoint
                    .as_ref()
                    .map(WirelessAdbEndpoint::socket_label),
                connect_endpoint: g
                    .connect_endpoint
                    .as_ref()
                    .map(WirelessAdbEndpoint::socket_label),
                degraded_reason: g.degraded_reason.clone(),
                clipboard_auto_sync_available: g.state == EnhancedModeState::Active,
            },
        )
    }

    /// Reset Enhanced Mode state upon peer revocation (`FR-PAIR-006`).
    pub fn clear_on_revoke(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.state = EnhancedModeState::BaseModeOnly;
            guard.pairing_endpoint = None;
            guard.connect_endpoint = None;
            guard.degraded_reason = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn forbids_insecure_port_5555_and_validates_6_digit_code() {
        let mgr = EnhancedModeManager::new();
        let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42));

        assert_eq!(
            mgr.prepare_tls_pairing(lan_ip, FORBIDDEN_INSECURE_ADB_PORT, "482917"),
            Err(HubError::InsecureAdbForbidden)
        );
        assert!(matches!(
            mgr.prepare_tls_pairing(lan_ip, 39481, "12345"),
            Err(HubError::InvalidPairingCode(_))
        ));
        assert!(matches!(
            mgr.prepare_tls_pairing(lan_ip, 39481, "12ab56"),
            Err(HubError::InvalidPairingCode(_))
        ));

        let spec = mgr
            .prepare_tls_pairing(lan_ip, 39481, "482 917")
            .expect("valid TLS pairing");
        assert_eq!(spec.argv, vec!["pair", "192.168.1.42:39481", "482917"]);
        assert_eq!(mgr.status().state, EnhancedModeState::Active);
        assert!(mgr.status().clipboard_auto_sync_available);
    }

    #[test]
    fn degrades_honestly_after_phone_reboot_and_recovers_on_hint() {
        let mgr = EnhancedModeManager::new();

        // Companion advertises active wireless debugging connect port
        let state = mgr
            .on_adb_endpoint_hint(&v1::AdbEndpointHint {
                host: "192.168.1.42".to_owned(),
                connect_port: 41235,
                pairing_port: 0,
                wireless_debugging_enabled: true,
            })
            .expect("hint active");
        assert_eq!(state, EnhancedModeState::Active);

        // Phone reboots -> Wireless Debugging resets to off -> honest Base-Mode degradation
        let degraded = mgr
            .on_adb_endpoint_hint(&v1::AdbEndpointHint {
                host: "192.168.1.42".to_owned(),
                connect_port: 0,
                pairing_port: 0,
                wireless_debugging_enabled: false,
            })
            .expect("hint paused");
        assert_eq!(degraded, EnhancedModeState::PausedAfterPhoneReboot);
        assert!(mgr.status().degraded_reason.is_some());
        assert!(!mgr.status().clipboard_auto_sync_available);

        // Insecure hint on port 5555 is strictly rejected (`NFR-SEC-007`)
        assert_eq!(
            mgr.on_adb_endpoint_hint(&v1::AdbEndpointHint {
                host: "192.168.1.42".to_owned(),
                connect_port: 5555,
                pairing_port: 0,
                wireless_debugging_enabled: true,
            }),
            Err(HubError::InsecureAdbForbidden)
        );
    }
}
