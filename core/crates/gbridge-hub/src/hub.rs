//! Phone Hub real-time telemetry, Locate/Ring Phone, and 2-way DND controls
//! (`FR-HUB-001`, `FR-HUB-002`).

use std::sync::Mutex;

use gbridge_proto::v1;
use serde::{Deserialize, Serialize};

/// Minimum allowed Ring Phone duration in seconds.
pub const MIN_RING_DURATION_SECS: u32 = 5;
/// Default Ring Phone duration in seconds.
pub const DEFAULT_RING_DURATION_SECS: u32 = 60;
/// Maximum allowed Ring Phone duration in seconds.
pub const MAX_RING_DURATION_SECS: u32 = 120;

/// Phone battery telemetry (`FR-HUB-001`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatteryTelemetry {
    pub percent: u32,
    pub charging: bool,
    pub power_save_mode: bool,
    pub observed_unix_ms: i64,
}

/// Phone network type (`FR-HUB-001`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkKindDto {
    Unknown,
    Wifi,
    Cellular,
    Ethernet,
    Offline,
}

impl From<v1::NetworkKind> for NetworkKindDto {
    fn from(value: v1::NetworkKind) -> Self {
        match value {
            v1::NetworkKind::Unspecified => Self::Unknown,
            v1::NetworkKind::Wifi => Self::Wifi,
            v1::NetworkKind::Cellular => Self::Cellular,
            v1::NetworkKind::Ethernet => Self::Ethernet,
            v1::NetworkKind::Offline => Self::Offline,
        }
    }
}

/// Phone network signal & link telemetry (`FR-HUB-001`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkTelemetry {
    pub kind: NetworkKindDto,
    pub signal_bars: u32,
    pub transport_label: String,
    pub link_speed_mbps: u32,
    pub usb_connected: bool,
}

/// Active Continue On task snapshot (`FR-HUB-003` future-ready wire field).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContinueOnSnapshot {
    pub package_name: String,
    pub app_label: String,
    pub title: String,
    pub url: String,
    pub observed_unix_ms: i64,
}

/// Aggregated Phone Hub telemetry and quick-control state snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubSnapshot {
    pub battery: Option<BatteryTelemetry>,
    pub network: Option<NetworkTelemetry>,
    pub dnd_enabled: bool,
    pub dnd_updated_unix_ms: i64,
    pub ring_active: bool,
    pub ring_status_message: Option<String>,
    pub continue_on: Option<ContinueOnSnapshot>,
}

#[derive(Debug)]
struct HubState {
    snapshot: HubSnapshot,
    next_seq: u64,
}

/// Manages Phone Hub telemetry state and generates Stream-1 control envelopes.
#[derive(Debug)]
pub struct HubController {
    device_id: String,
    state: Mutex<HubState>,
}

impl HubController {
    /// Create a new Phone Hub controller for `device_id`.
    #[must_use]
    pub fn new(device_id: impl Into<String>) -> Self {
        Self {
            device_id: device_id.into(),
            state: Mutex::new(HubState {
                snapshot: HubSnapshot::default(),
                next_seq: 0,
            }),
        }
    }

    /// Apply an incoming Stream-1 [`v1::HubEnvelope`] to local state.
    pub fn apply_wire_envelope(&self, env: &v1::HubEnvelope) {
        let Ok(mut guard) = self.state.lock() else {
            return;
        };

        match &env.payload {
            Some(v1::hub_envelope::Payload::BatteryStatus(b)) => {
                guard.snapshot.battery = Some(BatteryTelemetry {
                    percent: b.percent.min(100),
                    charging: b.charging,
                    power_save_mode: b.power_save_mode,
                    observed_unix_ms: b.observed_unix_ms,
                });
            }
            Some(v1::hub_envelope::Payload::NetworkStatus(n)) => {
                let kind =
                    v1::NetworkKind::try_from(n.kind).unwrap_or(v1::NetworkKind::Unspecified);
                guard.snapshot.network = Some(NetworkTelemetry {
                    kind: kind.into(),
                    signal_bars: n.signal_bars.min(4),
                    transport_label: n.transport_label.clone(),
                    link_speed_mbps: n.link_speed_mbps,
                    usb_connected: n.usb_connected,
                });
            }
            Some(v1::hub_envelope::Payload::DndState(d)) => {
                if d.updated_unix_ms >= guard.snapshot.dnd_updated_unix_ms {
                    guard.snapshot.dnd_enabled = d.enabled;
                    guard.snapshot.dnd_updated_unix_ms = d.updated_unix_ms;
                }
            }
            Some(v1::hub_envelope::Payload::DndSet(req)) => {
                guard.snapshot.dnd_enabled = req.enabled;
            }
            Some(v1::hub_envelope::Payload::RingPhoneAck(ack)) => {
                guard.snapshot.ring_active = ack.active && ack.accepted;
                guard.snapshot.ring_status_message = if ack.message.is_empty() {
                    None
                } else {
                    Some(ack.message.clone())
                };
            }
            Some(v1::hub_envelope::Payload::ContinueOn(c)) => {
                guard.snapshot.continue_on = if c.package_name.is_empty() && c.url.is_empty() {
                    None
                } else {
                    Some(ContinueOnSnapshot {
                        package_name: c.package_name.clone(),
                        app_label: c.app_label.clone(),
                        title: c.title.clone(),
                        url: c.url.clone(),
                        observed_unix_ms: c.observed_unix_ms,
                    })
                };
            }
            Some(v1::hub_envelope::Payload::RingPhone(req)) => {
                guard.snapshot.ring_active = req.active;
            }
            None => {}
        }
    }

    /// Build a Stream-1 Locate / Ring Phone command (`FR-HUB-002`).
    #[must_use]
    pub fn build_ring_request(&self, active: bool, max_duration_secs: u32) -> v1::HubEnvelope {
        let clamped_duration = if active {
            if max_duration_secs == 0 {
                DEFAULT_RING_DURATION_SECS
            } else {
                max_duration_secs.clamp(MIN_RING_DURATION_SECS, MAX_RING_DURATION_SECS)
            }
        } else {
            0
        };

        let seq = if let Ok(mut guard) = self.state.lock() {
            guard.next_seq = guard.next_seq.saturating_add(1);
            guard.snapshot.ring_active = active;
            guard.snapshot.ring_status_message = Some(if active {
                "ring_requested".to_owned()
            } else {
                "ring_stopped".to_owned()
            });
            guard.next_seq
        } else {
            1
        };

        v1::HubEnvelope {
            seq,
            payload: Some(v1::hub_envelope::Payload::RingPhone(v1::RingPhoneRequest {
                active,
                max_duration_secs: clamped_duration,
            })),
        }
    }

    /// Build a Stream-1 2-way Do Not Disturb toggle command (`FR-HUB-002`).
    #[must_use]
    pub fn build_dnd_set_request(&self, enabled: bool) -> v1::HubEnvelope {
        let seq = if let Ok(mut guard) = self.state.lock() {
            guard.next_seq = guard.next_seq.saturating_add(1);
            guard.snapshot.dnd_enabled = enabled;
            guard.next_seq
        } else {
            1
        };

        v1::HubEnvelope {
            seq,
            payload: Some(v1::hub_envelope::Payload::DndSet(v1::DndSetRequest {
                enabled,
                origin_device_id: self.device_id.clone(),
            })),
        }
    }

    /// Return current telemetry & quick-control snapshot.
    #[must_use]
    pub fn snapshot(&self) -> HubSnapshot {
        self.state
            .lock()
            .map(|g| g.snapshot.clone())
            .unwrap_or_default()
    }

    /// Immediately clear all phone telemetry & active state on peer revocation (`FR-PAIR-006`).
    pub fn clear_on_revoke(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.snapshot = HubSnapshot::default();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn updates_telemetry_clamps_bounds_and_handles_ring_dnd() {
        let hub = HubController::new("dev-pc");

        hub.apply_wire_envelope(&v1::HubEnvelope {
            seq: 1,
            payload: Some(v1::hub_envelope::Payload::BatteryStatus(
                v1::BatteryStatus {
                    percent: 150, // clamped to 100
                    charging: true,
                    power_save_mode: false,
                    observed_unix_ms: 1000,
                },
            )),
        });
        hub.apply_wire_envelope(&v1::HubEnvelope {
            seq: 2,
            payload: Some(v1::hub_envelope::Payload::NetworkStatus(
                v1::NetworkStatus {
                    kind: v1::NetworkKind::Wifi as i32,
                    signal_bars: 9, // clamped to 4
                    transport_label: "Wi-Fi 6 · 866 Mbps".to_owned(),
                    link_speed_mbps: 866,
                    usb_connected: false,
                },
            )),
        });

        let snap = hub.snapshot();
        assert_eq!(snap.battery.as_ref().map(|b| b.percent), Some(100));
        assert_eq!(snap.network.as_ref().map(|n| n.signal_bars), Some(4));

        let ring = hub.build_ring_request(true, 999);
        let Some(v1::hub_envelope::Payload::RingPhone(req)) = ring.payload else {
            panic!("expected RingPhone");
        };
        assert_eq!(req.max_duration_secs, MAX_RING_DURATION_SECS);
        assert!(hub.snapshot().ring_active);

        let dnd = hub.build_dnd_set_request(true);
        assert!(matches!(
            dnd.payload,
            Some(v1::hub_envelope::Payload::DndSet(v1::DndSetRequest {
                enabled: true,
                ..
            }))
        ));
        assert!(hub.snapshot().dnd_enabled);

        hub.clear_on_revoke();
        assert!(hub.snapshot().battery.is_none());
        assert!(!hub.snapshot().ring_active);
        assert!(!hub.snapshot().dnd_enabled);
    }
}
