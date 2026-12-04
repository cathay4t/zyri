// SPDX-License-Identifier: Apache-2.0

use super::{
    Dhcp4GenerationTracker, Dhcp4SessionIdentity, dhcp4_network_key,
    dhcp4_profile_generation, dhcp4_session_identity,
};
use crate::{
    Dhcp4Config, InterfaceKind, InterfaceProfile, LinkId, LinkIncarnation,
    LinkSelector, LinkUdevState, NetworkNamespaceId, ObservedLink, UdevState,
    WifiPhyObservation,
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
        controller: None,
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
    dhcp4_session_identity(&profile(), &link("wlan0", 10)).expect("identity")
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
    let changed_identity = dhcp4_session_identity(&profile(), &changed_link)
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
    observed.id =
        LinkId::new(NetworkNamespaceId::new(1, 2), 7, LinkIncarnation::new(11));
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
