use std::collections::BTreeMap;

use zyri_model::{
    Error, ErrorCode, InterfaceProfile, LinkSelector, ObservedLink,
    Retryability,
};

/// Stable identity for one DHCPv4 session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dhcp4SessionIdentity {
    pub profile: String,
    pub link: zyri_model::LinkId,
    pub network_key: String,
    pub profile_generation: u64,
}

/// Generation comparison for one selected DHCPv4 session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dhcp4SessionSelection {
    /// Session replaced by this selection, if the address network changed.
    pub previous: Option<Dhcp4SessionIdentity>,
    /// Generation assigned to the selected identity.
    pub generation: u64,
    /// Whether the currently selected identity is new or changed.
    pub changed: bool,
    /// Whether the previous lease may be released over the new link.
    ///
    /// This is false for a changed link incarnation or address-network key, so
    /// a lease from the old network is never released through the new one.
    pub release_previous: bool,
}

/// Monotonic generation assignment for DHCPv4 session results.
#[derive(Debug, Default)]
pub struct Dhcp4GenerationTracker {
    next_generation: u64,
    selected: BTreeMap<String, (Dhcp4SessionIdentity, u64)>,
}

impl Dhcp4GenerationTracker {
    /// Creates an empty generation tracker.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Selects the current identity and assigns a new generation when the
    /// link incarnation, network key, or profile generation changes.
    pub fn select(
        &mut self,
        identity: Dhcp4SessionIdentity,
    ) -> Dhcp4SessionSelection {
        if let Some((current, generation)) =
            self.selected.get(&identity.profile)
            && current == &identity
        {
            return Dhcp4SessionSelection {
                previous: None,
                generation: *generation,
                changed: false,
                release_previous: false,
            };
        }

        let previous = self
            .selected
            .get(&identity.profile)
            .map(|(identity, _)| identity.clone());
        let release_previous = previous.as_ref().is_some_and(|previous| {
            previous.link == identity.link
                && previous.network_key == identity.network_key
        });
        self.next_generation = self.next_generation.wrapping_add(1).max(1);
        let generation = self.next_generation;
        self.selected
            .insert(identity.profile.clone(), (identity, generation));
        Dhcp4SessionSelection {
            previous,
            generation,
            changed: true,
            release_previous,
        }
    }

    /// Returns whether a worker result still belongs to the selected session.
    #[must_use]
    pub fn accepts(
        &self,
        identity: &Dhcp4SessionIdentity,
        generation: u64,
    ) -> bool {
        self.selected.get(&identity.profile).is_some_and(
            |(selected, selected_generation)| {
                selected == identity && *selected_generation == generation
            },
        )
    }

    /// Removes a profile after its DHCP session has been retired.
    pub fn remove(&mut self, profile: &str) {
        self.selected.remove(profile);
    }

    /// Invalidates all worker results for a profile while retaining its
    /// identity for cleanup.
    pub fn invalidate(&mut self, profile: &str) -> Option<u64> {
        let (_, generation) = self.selected.get_mut(profile)?;
        self.next_generation = self.next_generation.wrapping_add(1).max(1);
        *generation = self.next_generation;
        Some(*generation)
    }
}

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
