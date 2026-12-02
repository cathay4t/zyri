// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;

use zyri_model::{DesiredState, InterfaceKind, LinkId, ObservedSnapshot};

use crate::planner::resolve_profile;

/// One auto-connect profile resolved to the link that should activate it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivationCandidate {
    pub link: LinkId,
    pub profile: String,
    pub config_revision: u64,
}

/// In-memory activation history keyed by link incarnation.
///
/// The history intentionally contains no durable state. A daemon restart
/// makes saved profiles eligible again, matching startup reconciliation.
#[derive(Debug, Default)]
pub struct ActivationTracker {
    attempted: BTreeMap<LinkId, u64>,
}

impl ActivationTracker {
    /// Creates empty activation history.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns eligible carrier-up profiles that have not already been
    /// attempted for the current link incarnation and configuration revision.
    #[must_use]
    pub fn pending(
        &self,
        desired: &DesiredState,
        observed: &ObservedSnapshot,
        config_revision: u64,
    ) -> Vec<ActivationCandidate> {
        let mut pending = BTreeMap::new();
        for profile in &desired.profiles {
            if !profile.auto_connect && profile.kind != InterfaceKind::Wifi {
                continue;
            }
            let Ok(link) = resolve_profile(profile, observed) else {
                continue;
            };
            if !link.carrier
                || self.attempted.get(&link.id).copied()
                    == Some(config_revision)
            {
                continue;
            }
            pending
                .entry(link.id)
                .or_insert_with(|| ActivationCandidate {
                    link: link.id,
                    profile: profile.id.clone(),
                    config_revision,
                });
        }
        pending.into_values().collect()
    }

    /// Records that activation was attempted. Attempts are recorded before
    /// enqueueing so duplicate observations cannot start duplicate work.
    pub fn mark_attempted(&mut self, link: LinkId, config_revision: u64) {
        self.attempted.insert(link, config_revision);
    }

    /// Releases an activation attempt when a fresh observation shows that the
    /// carrier transition was transient and no activation work should run.
    pub fn clear_attempted(&mut self, link: LinkId, config_revision: u64) {
        if self.attempted.get(&link).copied() == Some(config_revision) {
            self.attempted.remove(&link);
        }
    }

    /// Returns the number of link incarnations with activation history.
    #[must_use]
    pub fn len(&self) -> usize {
        self.attempted.len()
    }

    /// Returns whether no activation has been attempted.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.attempted.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use zyri_model::{
        DESIRED_STATE_VERSION, DesiredState, InterfaceKind, InterfaceProfile,
        IpPrefix, LinkId, LinkIncarnation, LinkSelector, LinkUdevState,
        NetworkNamespaceId, ObservedLink, ObservedSnapshot, UdevState,
        WifiDesired, WifiPhyObservation, WifiProfile, WifiSecurity,
    };

    use super::ActivationTracker;

    fn namespace() -> NetworkNamespaceId {
        NetworkNamespaceId::new(21, 22)
    }

    fn link(incarnation: u64, carrier: bool) -> ObservedLink {
        ObservedLink {
            id: LinkId::new(namespace(), 7, LinkIncarnation::new(incarnation)),
            name: "eth0".to_owned(),
            alternative_names: Vec::new(),
            kind: Some("ethernet".to_owned()),
            mtu: Some(1500),
            hardware_address: Some("02:00:00:00:00:01".to_owned()),
            permanent_mac: Some("02:00:00:00:00:01".to_owned()),
            sysfs_path: None,
            admin_up: true,
            carrier,
            running: carrier,
            oper_state: if carrier { "UP" } else { "DOWN" }.to_owned(),
            udev: LinkUdevState {
                state: UdevState::Ready,
                identity: None,
                initialized_usec: None,
            },
            wifi_phy: None,
            address_network_key: None,
            phy_authorized: true,
        }
    }

    fn desired() -> DesiredState {
        DesiredState {
            version: DESIRED_STATE_VERSION,
            wifi: Vec::new(),
            profiles: vec![InterfaceProfile {
                id: "lan".to_owned(),
                selector: LinkSelector::Name("eth0".to_owned()),
                kind: InterfaceKind::Ethernet,
                up: true,
                auto_connect: true,
                mtu: None,
                mac_address: None,
                addresses: vec![
                    IpPrefix::new("192.0.2.1".parse().expect("address"), 24)
                        .expect("prefix"),
                ],
                dhcp4: None,
                ipv6: None,
            }],
            routes: Vec::new(),
            rules: Vec::new(),
            resolver: None,
            cache: None,
        }
    }

    fn snapshot(link: ObservedLink) -> ObservedSnapshot {
        ObservedSnapshot {
            generation: 1,
            captured_at_unix_ms: 1,
            network_namespace: namespace(),
            links: vec![link],
            addresses: Vec::new(),
            routes: Vec::new(),
            rules: Vec::new(),
            wifi_phys: Vec::new(),
            counts: Default::default(),
            truncated: Vec::new(),
            warnings: Vec::new(),
        }
    }

    #[test]
    fn associated_wifi_profiles_activate_layer3_even_when_not_auto_connect() {
        let mut link = link(1, true);
        link.wifi_phy = Some(WifiPhyObservation {
            name: "phy0".to_owned(),
            index: Some(0),
            device_path: None,
            mac_address: Some("02:00:00:00:00:01".to_owned()),
        });
        link.address_network_key = Some("ssid:486f6d65".to_owned());
        let mut desired = desired();
        desired.profiles[0].kind = InterfaceKind::Wifi;
        desired.profiles[0].auto_connect = false;
        desired.wifi = vec![WifiDesired {
            profile: "lan".to_owned(),
            enabled: true,
            networks: vec![WifiProfile {
                ssid: "Home".to_owned(),
                security: WifiSecurity::Wpa2Psk,
                password: Some("correct horse".to_owned()),
                priority: 0,
                bssid: None,
                hidden: false,
                roaming: true,
                roaming_threshold_dbm: -70,
            }],
        }];
        let tracker = ActivationTracker::new();
        let pending = tracker.pending(&desired, &snapshot(link), 4);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].profile, "lan");
    }

    #[test]
    fn duplicate_carrier_events_activate_only_once() {
        let observed = snapshot(link(1, true));
        let desired = desired();
        let mut tracker = ActivationTracker::new();
        let first = tracker.pending(&desired, &observed, 4);
        assert_eq!(first.len(), 1);
        tracker.mark_attempted(first[0].link, 4);
        assert!(tracker.pending(&desired, &observed, 4).is_empty());
    }

    #[test]
    fn carrier_down_does_not_activate() {
        let observed = snapshot(link(1, false));
        let tracker = ActivationTracker::new();
        assert!(tracker.pending(&desired(), &observed, 1).is_empty());
    }

    #[test]
    fn link_reincarnation_is_a_new_activation_identity() {
        let desired = desired();
        let mut tracker = ActivationTracker::new();
        let first = tracker.pending(&desired, &snapshot(link(1, true)), 1);
        tracker.mark_attempted(first[0].link, 1);
        let second = tracker.pending(&desired, &snapshot(link(2, true)), 1);
        assert_eq!(second.len(), 1);
        assert_ne!(first[0].link, second[0].link);
    }

    #[test]
    fn a_new_config_revision_can_activate_an_existing_link() {
        let desired = desired();
        let observed = snapshot(link(1, true));
        let mut tracker = ActivationTracker::new();
        let first = tracker.pending(&desired, &observed, 1);
        tracker.mark_attempted(first[0].link, 1);
        assert_eq!(tracker.pending(&desired, &observed, 2).len(), 1);
    }

    #[test]
    fn a_transient_attempt_can_be_released_for_a_later_carrier_event() {
        let desired = desired();
        let observed = snapshot(link(1, true));
        let mut tracker = ActivationTracker::new();
        let first = tracker.pending(&desired, &observed, 1);
        tracker.mark_attempted(first[0].link, 1);
        assert!(tracker.pending(&desired, &observed, 1).is_empty());
        tracker.clear_attempted(first[0].link, 1);
        assert_eq!(tracker.pending(&desired, &observed, 1).len(), 1);
    }

    #[test]
    fn explicit_only_profiles_are_never_carrier_activated() {
        let mut desired = desired();
        desired.profiles[0].auto_connect = false;
        let tracker = ActivationTracker::new();
        assert!(
            tracker
                .pending(&desired, &snapshot(link(1, true)), 1)
                .is_empty()
        );
    }
}
