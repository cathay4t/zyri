// SPDX-License-Identifier: Apache-2.0

use zyri_model::{
    Error, ErrorCode, InterfaceProfile, LinkSelector, ObservedLink,
    Retryability,
};

use crate::session::{
    SessionGenerationTracker, SessionIdentity, SessionSelection,
};

/// Stable identity for one DHCPv4 session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dhcp4SessionIdentity {
    pub profile: String,
    pub link: zyri_model::LinkId,
    pub network_key: String,
    pub profile_generation: u64,
}

impl SessionIdentity for Dhcp4SessionIdentity {
    fn profile(&self) -> &str {
        &self.profile
    }

    fn can_release(&self, previous: &Self) -> bool {
        previous.link == self.link && previous.network_key == self.network_key
    }
}

/// Generation comparison for one selected DHCPv4 session.
pub type Dhcp4SessionSelection = SessionSelection<Dhcp4SessionIdentity>;

/// Monotonic generation assignment for DHCPv4 session results.
pub type Dhcp4GenerationTracker =
    SessionGenerationTracker<Dhcp4SessionIdentity>;

/// Builds the identity used to reject late DHCP worker results.
pub fn dhcp4_session_identity(
    profile: &InterfaceProfile,
    link: &ObservedLink,
) -> Result<Dhcp4SessionIdentity, Error> {
    if profile.dhcp4.is_none() {
        return Err(invalid(format!(
            "profile {:?} does not enable DHCPv4",
            profile.id
        )));
    }
    if !link.is_l3_authorized() {
        return Err(Error::new(
            ErrorCode::PermissionDenied,
            format!(
                "PHY owner has not authorized DHCPv4 on link {:?}",
                link.name
            ),
            Retryability::AfterExternalChange,
        ));
    }
    Ok(Dhcp4SessionIdentity {
        profile: profile.id.clone(),
        link: link.id,
        network_key: dhcp4_network_key(link)?,
        profile_generation: dhcp4_profile_generation(profile),
    })
}

/// Derives a durable DHCP network key that excludes volatile BSSID data.
pub fn dhcp4_network_key(link: &ObservedLink) -> Result<String, Error> {
    if link.wifi_phy.is_some() {
        return link
            .address_network_key
            .as_ref()
            .filter(|key| !key.is_empty())
            .map(|key| format!("wifi:{key}"))
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::DependencyUnavailable,
                    format!(
                        "Wi-Fi link {:?} has no authorized address-network key",
                        link.name
                    ),
                    Retryability::AfterDelay,
                )
            });
    }
    if let Some(mac) = link.permanent_mac.as_deref() {
        return Ok(format!("wired:mac:{}", normalize_hex(mac)));
    }
    if let Some(path) = link.sysfs_path.as_deref() {
        return Ok(format!("wired:sysfs:{path}"));
    }
    Ok(format!("wired:name:{}", link.name))
}

/// Returns a stable fingerprint for DHCP-relevant profile fields.
#[must_use]
pub fn dhcp4_profile_generation(profile: &InterfaceProfile) -> u64 {
    let mut hash = FNV_OFFSET;
    feed(&mut hash, profile.id.as_bytes());
    match &profile.selector {
        LinkSelector::PermanentMac(value) => {
            feed(&mut hash, b"permanent-mac");
            feed(&mut hash, value.as_bytes());
        }
        LinkSelector::SysfsPath(value) => {
            feed(&mut hash, b"sysfs-path");
            feed(&mut hash, value.as_bytes());
        }
        LinkSelector::Name(value) => {
            feed(&mut hash, b"name");
            feed(&mut hash, value.as_bytes());
        }
        LinkSelector::AlternativeName(value) => {
            feed(&mut hash, b"alternative-name");
            feed(&mut hash, value.as_bytes());
        }
    }
    feed(&mut hash, &[profile.up.into(), profile.auto_connect.into()]);
    if let Some(mtu) = profile.mtu {
        feed(&mut hash, &mtu.to_be_bytes());
    }
    if let Some(mac) = profile.mac_address.as_deref() {
        feed(&mut hash, mac.to_ascii_lowercase().as_bytes());
    }
    if let Some(config) = profile.dhcp4.as_ref() {
        if let Some(value) = &config.client_identifier {
            feed(&mut hash, b"client-id");
            feed(&mut hash, value.as_bytes());
        }
        if let Some(value) = &config.hostname {
            feed(&mut hash, b"hostname");
            feed(&mut hash, value.as_bytes());
        }
        feed(&mut hash, &config.route_metric.to_be_bytes());
    }
    hash
}

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

fn feed(hash: &mut u64, bytes: &[u8]) {
    for byte in bytes {
        *hash ^= u64::from(*byte);
        *hash = hash.wrapping_mul(FNV_PRIME);
    }
    *hash ^= 0xff;
    *hash = hash.wrapping_mul(FNV_PRIME);
}

fn normalize_hex(value: &str) -> String {
    value
        .chars()
        .filter(|character| character.is_ascii_hexdigit())
        .flat_map(char::to_lowercase)
        .collect()
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}

#[cfg(test)]
mod tests {
    use zyri_model::{
        Dhcp4Config, InterfaceKind, InterfaceProfile, LinkId, LinkIncarnation,
        LinkSelector, LinkUdevState, NetworkNamespaceId, ObservedLink,
        UdevState, WifiPhyObservation,
    };

    use super::{
        Dhcp4GenerationTracker, Dhcp4SessionIdentity, dhcp4_network_key,
        dhcp4_profile_generation, dhcp4_session_identity,
    };

    fn link(name: &str, incarnation: u64) -> ObservedLink {
        ObservedLink {
            id: LinkId::new(
                NetworkNamespaceId::new(1, 2),
                7,
                LinkIncarnation::new(incarnation),
            ),
            name: name.to_owned(),
            alternative_names: Vec::new(),
            kind: Some("ethernet".to_owned()),
            mtu: Some(1500),
            hardware_address: Some("02:00:00:00:00:07".to_owned()),
            permanent_mac: Some("02:00:00:00:00:07".to_owned()),
            sysfs_path: Some("/sys/devices/pci0/net/wlan0".to_owned()),
            admin_up: true,
            carrier: true,
            running: true,
            oper_state: "UP".to_owned(),
            udev: LinkUdevState {
                state: UdevState::Ready,
                identity: None,
                initialized_usec: None,
            },
            wifi_phy: Some(WifiPhyObservation {
                name: "phy0".to_owned(),
                index: Some(0),
                device_path: None,
                mac_address: Some("02:00:00:00:00:07".to_owned()),
            }),
            address_network_key: Some("ssid:example".to_owned()),
            phy_authorized: true,
        }
    }

    fn profile() -> InterfaceProfile {
        InterfaceProfile {
            id: "wifi".to_owned(),
            selector: LinkSelector::Name("wlan0".to_owned()),
            kind: InterfaceKind::Ethernet,
            up: true,
            auto_connect: true,
            mtu: None,
            mac_address: None,
            addresses: Vec::new(),
            dhcp4: Some(Dhcp4Config::default()),
            ipv6: None,
        }
    }

    fn identity() -> Dhcp4SessionIdentity {
        dhcp4_session_identity(&profile(), &link("wlan0", 10))
            .expect("identity")
    }

    #[test]
    fn same_ssid_roam_keeps_the_generation_and_bssid_is_not_in_the_key() {
        let first_link = link("wlan0", 10);
        let mut roaming_link = first_link.clone();
        roaming_link.sysfs_path =
            Some("/sys/devices/pci0/net/wlan0-roamed".to_owned());
        let mut tracker = Dhcp4GenerationTracker::new();
        let first = tracker.select(identity());
        let roaming = tracker.select(
            dhcp4_session_identity(&profile(), &roaming_link)
                .expect("roaming identity"),
        );
        assert!(!roaming.changed);
        assert_eq!(roaming.generation, first.generation);
    }

    #[test]
    fn changed_network_key_retires_old_results_without_release() {
        let first_identity = identity();
        let mut tracker = Dhcp4GenerationTracker::new();
        let first = tracker.select(first_identity.clone());
        let mut changed_link = link("wlan0", 10);
        changed_link.address_network_key = Some("ssid:other".to_owned());
        let changed_identity =
            dhcp4_session_identity(&profile(), &changed_link)
                .expect("changed identity");
        let changed = tracker.select(changed_identity.clone());

        assert!(changed.changed);
        assert!(!changed.release_previous);
        assert_ne!(changed.generation, first.generation);
        assert!(!tracker.accepts(&first_identity, first.generation));
        assert!(tracker.accepts(&changed_identity, changed.generation));
    }

    #[test]
    fn invalidation_rejects_workers_while_retaining_cleanup_identity() {
        let current = identity();
        let mut tracker = Dhcp4GenerationTracker::new();
        let selected = tracker.select(current.clone());
        let cleanup_generation =
            tracker.invalidate(&current.profile).expect("invalidation");
        assert_ne!(cleanup_generation, selected.generation);
        assert!(!tracker.accepts(&current, selected.generation));
        assert!(tracker.accepts(&current, cleanup_generation));
    }

    #[test]
    fn unauthorized_phy_and_wifi_without_key_are_gated() {
        let mut observed = link("wlan0", 10);
        observed.phy_authorized = false;
        assert!(dhcp4_session_identity(&profile(), &observed).is_err());

        observed.phy_authorized = true;
        observed.address_network_key = None;
        assert!(dhcp4_session_identity(&profile(), &observed).is_err());
    }

    #[test]
    fn wired_key_survives_incarnation_and_profile_generation_tracks_config() {
        let mut observed = link("eth0", 10);
        observed.wifi_phy = None;
        observed.address_network_key = None;
        let first = dhcp4_network_key(&observed).expect("first key");
        observed.id = LinkId::new(
            NetworkNamespaceId::new(1, 2),
            7,
            LinkIncarnation::new(11),
        );
        assert_eq!(dhcp4_network_key(&observed).expect("same key"), first);

        let mut changed = profile();
        changed.dhcp4 = Some(Dhcp4Config {
            route_metric: 42,
            ..Dhcp4Config::default()
        });
        assert_ne!(
            dhcp4_profile_generation(&profile()),
            dhcp4_profile_generation(&changed)
        );
    }
}
