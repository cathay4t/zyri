// SPDX-License-Identifier: Apache-2.0

use zyri::{
    InterfaceKind, InterfaceProfile, LinkId, LinkIncarnation, LinkSelector,
    LinkUdevState, NETWORK_STATE_VERSION, NetworkNamespaceId, NetworkState,
    ObservationCounts, ObservedLink, ObservedSnapshot, UdevState, WifiDesired,
    WifiLinkState, WifiPhyObservation, WifiProfile, WifiSecurity,
};

use super::configs_from_network_state;

fn profile() -> InterfaceProfile {
    InterfaceProfile {
        id: "wlan".to_owned(),
        selector: LinkSelector::Name("wlan0".to_owned()),
        kind: InterfaceKind::Wifi,
        up: true,
        auto_connect: true,
        mtu: None,
        mac_address: None,
        addresses: Vec::new(),
        dhcp4: None,
        ipv6: None,
    }
}

fn desired() -> NetworkState {
    NetworkState {
        version: NETWORK_STATE_VERSION,
        virtual_links: Vec::new(),
        profiles: vec![profile()],
        wifi: vec![WifiDesired {
            profile: "wlan".to_owned(),
            enabled: true,
            networks: vec![WifiProfile {
                ssid: "Home".to_owned(),
                security: WifiSecurity::Wpa2Psk,
                password: Some("correct horse".to_owned()),
                priority: 10,
                bssid: None,
                hidden: false,
                roaming: true,
                roaming_threshold_dbm: -70,
            }],
        }],
        routes: Vec::new(),
        rules: Vec::new(),
        resolver: None,
        cache: None,
    }
}

fn snapshot() -> ObservedSnapshot {
    ObservedSnapshot {
        generation: 1,
        captured_at_unix_ms: 1,
        network_namespace: NetworkNamespaceId::new(1, 2),
        links: vec![ObservedLink {
            id: LinkId::new(
                NetworkNamespaceId::new(1, 2),
                7,
                LinkIncarnation::new(3),
            ),
            name: "wlan0".to_owned(),
            alternative_names: Vec::new(),
            kind: Some("wlan".to_owned()),
            controller: None,
            mtu: Some(1500),
            hardware_address: Some("02:00:00:00:00:01".to_owned()),
            permanent_mac: Some("02:00:00:00:00:01".to_owned()),
            sysfs_path: Some("/sys/devices/wlan0".to_owned()),
            admin_up: true,
            carrier: false,
            running: false,
            oper_state: "DOWN".to_owned(),
            udev: LinkUdevState {
                state: UdevState::Ready,
                identity: None,
                initialized_usec: None,
            },
            wifi_phy: Some(WifiPhyObservation {
                name: "phy0".to_owned(),
                index: Some(0),
                device_path: None,
                mac_address: Some("02:00:00:00:00:01".to_owned()),
            }),
            address_network_key: None,
            phy_authorized: true,
        }],
        addresses: Vec::new(),
        routes: Vec::new(),
        rules: Vec::new(),
        wifi_phys: Vec::new(),
        counts: ObservationCounts::default(),
        truncated: Vec::new(),
        warnings: Vec::new(),
    }
}

#[test]
fn missing_phy_is_reported_without_secret_material() {
    let mut desired = desired();
    desired.profiles[0].selector =
        LinkSelector::Name("wlan-missing".to_owned());
    let snapshot = ObservedSnapshot {
        generation: 1,
        captured_at_unix_ms: 1,
        network_namespace: NetworkNamespaceId::new(1, 2),
        links: Vec::new(),
        addresses: Vec::new(),
        routes: Vec::new(),
        rules: Vec::new(),
        wifi_phys: Vec::new(),
        counts: ObservationCounts::default(),
        truncated: Vec::new(),
        warnings: Vec::new(),
    };
    let status =
        super::WifiManager::default()
            .status(&desired, &snapshot, |_, _| (true, None));
    assert_eq!(status.links.len(), 1);
    assert_eq!(status.links[0].profile, "wlan");
    assert_eq!(status.links[0].state, WifiLinkState::Degraded);
    assert_eq!(
        status.links[0].error.as_ref().map(|error| error.code()),
        Some(zyri::ErrorCode::NotFound)
    );
    assert!(!format!("{status:?}").contains("correct horse"));
}

#[test]
fn desired_wifi_maps_to_one_worker_config_per_interface() {
    let configs = configs_from_network_state(&desired(), &snapshot());
    assert_eq!(configs.len(), 1);
    assert_eq!(configs[0].profile, "wlan");
    assert_eq!(configs[0].interface, "wlan0");
    assert!(configs[0].enabled);
    assert_eq!(configs[0].networks[0].ssid, "Home");
}

#[test]
fn down_profile_or_disabled_wifi_stays_attached_but_disabled() {
    let mut desired = desired();
    desired.profiles[0].up = false;
    let configs = configs_from_network_state(&desired, &snapshot());
    assert!(!configs[0].enabled);

    desired.profiles[0].up = true;
    desired.wifi[0].enabled = false;
    let configs = configs_from_network_state(&desired, &snapshot());
    assert!(!configs[0].enabled);
}

#[test]
fn unrelated_profiles_do_not_change_wifi_configs() {
    let configs = configs_from_network_state(&desired(), &snapshot());
    let mut unrelated = desired();
    unrelated.profiles.push(InterfaceProfile {
        id: "lan".to_owned(),
        selector: LinkSelector::Name("eth0".to_owned()),
        kind: InterfaceKind::Ethernet,
        up: true,
        auto_connect: false,
        mtu: None,
        mac_address: None,
        addresses: Vec::new(),
        dhcp4: None,
        ipv6: None,
    });
    assert_eq!(configs, configs_from_network_state(&unrelated, &snapshot()));
}
