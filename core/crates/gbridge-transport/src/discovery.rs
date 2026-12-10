//! Zero-PII mDNS LAN discovery and advertisement (`_gbridge._udp.local.`, `FR-PAIR-001`).
//!
//! Per `docs/security/threat-model.md` (Section 4 B1) and `docs/specs/core-specification.md`
//! (Section 3.1), mDNS TXT records advertise **only** the wire protocol version (`v`) and the
//! opaque 16-hex truncated device fingerprint (`id`)—never usernames, hostnames, or phone models.

use std::collections::HashMap;
use std::net::IpAddr;

use gbridge_proto::{MDNS_SERVICE_TYPE, PROTOCOL_VERSION};
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use tokio::sync::mpsc;

use crate::error::TransportError;

const TXT_KEY_VERSION: &str = "v";
const TXT_KEY_DEVICE_ID: &str = "id";

/// Zero-PII LAN advertisement metadata published under `_gbridge._udp.local.`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdnsAdvertisement {
    pub protocol_version: u32,
    pub device_id: String,
    pub port: u16,
}

impl MdnsAdvertisement {
    /// Validate and construct a zero-PII advertisement record.
    ///
    /// `device_id` must be an opaque 16-character lowercase hexadecimal fingerprint prefix.
    ///
    /// # Errors
    /// Returns [`TransportError::Discovery`] if `device_id` is malformed or `port == 0`.
    pub fn new(device_id: impl Into<String>, port: u16) -> Result<Self, TransportError> {
        let device_id = device_id.into();
        validate_opaque_device_id(&device_id)?;
        if port == 0 {
            return Err(TransportError::Discovery(
                "mDNS advertisement port must be non-zero".to_owned(),
            ));
        }
        Ok(Self {
            protocol_version: PROTOCOL_VERSION,
            device_id,
            port,
        })
    }

    /// Opaque mDNS instance name (`gb-<device_id>`) containing zero user/host PII.
    #[must_use]
    pub fn instance_name(&self) -> String {
        format!("gb-{}", self.device_id)
    }

    /// Opaque mDNS host label (`gb-<device_id>.local.`) containing zero user/host PII.
    #[must_use]
    pub fn host_name(&self) -> String {
        format!("gb-{}.local.", self.device_id)
    }

    /// Build strictly minimal TXT key/value pairs (`v` and `id` only).
    #[must_use]
    pub fn to_txt_properties(&self) -> HashMap<String, String> {
        let mut props = HashMap::with_capacity(2);
        props.insert(
            TXT_KEY_VERSION.to_owned(),
            self.protocol_version.to_string(),
        );
        props.insert(TXT_KEY_DEVICE_ID.to_owned(), self.device_id.clone());
        props
    }

    /// Parse and validate TXT records received from a remote `_gbridge._udp.local.` peer.
    ///
    /// # Errors
    /// Returns [`TransportError::Discovery`] if required fields are absent or invalid.
    pub fn from_txt_properties(
        props: &HashMap<String, String>,
        port: u16,
    ) -> Result<Self, TransportError> {
        let version_str = props
            .get(TXT_KEY_VERSION)
            .ok_or_else(|| TransportError::Discovery("missing mDNS TXT key 'v'".to_owned()))?;
        let protocol_version = version_str
            .parse::<u32>()
            .map_err(|_| TransportError::Discovery("invalid mDNS protocol version".to_owned()))?;
        let device_id = props
            .get(TXT_KEY_DEVICE_ID)
            .ok_or_else(|| TransportError::Discovery("missing mDNS TXT key 'id'".to_owned()))?;
        validate_opaque_device_id(device_id)?;
        if port == 0 {
            return Err(TransportError::Discovery(
                "discovered peer has port 0".to_owned(),
            ));
        }
        Ok(Self {
            protocol_version,
            device_id: device_id.clone(),
            port,
        })
    }
}

/// Resolved LAN peer discovered via `_gbridge._udp.local.`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredPeer {
    pub device_id: String,
    pub protocol_version: u32,
    pub addresses: Vec<IpAddr>,
    pub port: u16,
}

/// Live mDNS advertiser and browser handle backed by `mdns-sd`.
pub struct MdnsDiscovery {
    daemon: ServiceDaemon,
    registered_fullname: Option<String>,
}

impl MdnsDiscovery {
    /// Start an mDNS daemon on the local host.
    ///
    /// # Errors
    /// Returns [`TransportError::Discovery`] if binding multicast UDP 5353 fails.
    pub fn new() -> Result<Self, TransportError> {
        let daemon = ServiceDaemon::new()
            .map_err(|err| TransportError::Discovery(format!("failed to start mDNS: {err}")))?;
        Ok(Self {
            daemon,
            registered_fullname: None,
        })
    }

    /// Register this node under `_gbridge._udp.local.` with zero-PII TXT records.
    ///
    /// # Errors
    /// Returns [`TransportError::Discovery`] if registration fails.
    pub fn advertise(&mut self, adv: &MdnsAdvertisement) -> Result<(), TransportError> {
        let props = adv.to_txt_properties();
        let service_info = ServiceInfo::new(
            MDNS_SERVICE_TYPE,
            &adv.instance_name(),
            &adv.host_name(),
            "",
            adv.port,
            Some(props),
        )
        .map_err(|err| TransportError::Discovery(err.to_string()))?
        .enable_addr_auto();

        let fullname = service_info.get_fullname().to_owned();
        self.daemon
            .register(service_info)
            .map_err(|err| TransportError::Discovery(err.to_string()))?;
        self.registered_fullname = Some(fullname);
        Ok(())
    }

    /// Start browsing for `_gbridge._udp.local.` peers and stream resolved endpoints.
    ///
    /// # Errors
    /// Returns [`TransportError::Discovery`] if initiating mDNS browsing fails.
    pub fn browse(&self) -> Result<mpsc::Receiver<DiscoveredPeer>, TransportError> {
        let receiver = self
            .daemon
            .browse(MDNS_SERVICE_TYPE)
            .map_err(|err| TransportError::Discovery(err.to_string()))?;
        let (tx, rx) = mpsc::channel(32);

        tokio::spawn(async move {
            while let Ok(event) = receiver.recv_async().await {
                if let ServiceEvent::ServiceResolved(info) = event {
                    let mut props = HashMap::new();
                    for prop in info.get_properties().iter() {
                        props.insert(prop.key().to_owned(), prop.val_str().to_owned());
                    }
                    if let Ok(adv) = MdnsAdvertisement::from_txt_properties(&props, info.get_port())
                    {
                        let addresses: Vec<IpAddr> = info
                            .get_addresses()
                            .iter()
                            .map(mdns_sd::ScopedIp::to_ip_addr)
                            .collect();
                        if !addresses.is_empty() {
                            let peer = DiscoveredPeer {
                                device_id: adv.device_id,
                                protocol_version: adv.protocol_version,
                                addresses,
                                port: adv.port,
                            };
                            if tx.send(peer).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        });

        Ok(rx)
    }

    /// Unregister any advertised service and shut down the mDNS daemon cleanly.
    pub fn shutdown(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        if let Some(fullname) = self.registered_fullname.take() {
            let _ = self.daemon.unregister(&fullname);
        }
        let _ = self.daemon.shutdown();
    }
}

impl Drop for MdnsDiscovery {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

fn validate_opaque_device_id(id: &str) -> Result<(), TransportError> {
    if id.len() != 16
        || !id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(TransportError::Discovery(
            "mDNS device_id must be 16 lowercase hex characters (zero PII)".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn txt_records_contain_only_version_and_opaque_id_without_pii() {
        let adv = MdnsAdvertisement::new("0123456789abcdef", 42420).expect("valid adv");
        let props = adv.to_txt_properties();

        assert_eq!(props.len(), 2);
        assert_eq!(props.get("v").map(String::as_str), Some("1"));
        assert_eq!(
            props.get("id").map(String::as_str),
            Some("0123456789abcdef")
        );
        // Ensure opaque instance/host labels contain no personal info
        assert_eq!(adv.instance_name(), "gb-0123456789abcdef");
        assert_eq!(adv.host_name(), "gb-0123456789abcdef.local.");

        let parsed = MdnsAdvertisement::from_txt_properties(&props, 42420).expect("parse back");
        assert_eq!(parsed, adv);
    }

    #[test]
    fn rejects_non_hex_or_pii_device_ids_and_zero_port() {
        assert!(MdnsAdvertisement::new("Sebastians-Pixel", 42420).is_err());
        assert!(MdnsAdvertisement::new("0123456789ABCDEF", 42420).is_err());
        assert!(MdnsAdvertisement::new("short", 42420).is_err());
        assert!(MdnsAdvertisement::new("0123456789abcdef", 0).is_err());
    }
}
