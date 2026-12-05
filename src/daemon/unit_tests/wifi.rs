// SPDX-License-Identifier: Apache-2.0

use zyri::{
    InterfaceState, InterfaceType, LinkId, LinkIncarnation, LinkUdevState,
    NetworkNamespaceId, NetworkState, ObservationCounts, ObservedLink,
    ObservedSnapshot, UdevState, WifiLinkState, WifiPhyObservation, WifiState,
};

use super::configs_from_network_state;

fn desired() -> NetworkState {
    crate::test_support::wifi_state(
        "wlan",
        "wlan0",
        "Home",
        Some("correct horse"),
        "WPA2-PSK",
        true,
    )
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
    let wifi = desired.interfaces.get_mut("wlan").expect("wifi profile");
    wifi.base_mut().name = "wlan-missing".to_owned();
    wifi.base_mut().kernel_iface_name = "wlan-missing".to_owned();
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
    desired
        .interfaces
        .get_mut("wlan")
        .expect("wifi profile")
        .base_mut()
        .state = InterfaceState::Down;
    let configs = configs_from_network_state(&desired, &snapshot());
    assert!(!configs[0].enabled);

    desired
        .interfaces
        .get_mut("wlan")
        .expect("wifi profile")
        .base_mut()
        .state = InterfaceState::Up;
    for interface in desired.interfaces.iter_mut() {
        if interface.iface_type() == InterfaceType::WifiCfg
            && let Some(wifi) = match interface {
                zyri::Interface::WifiCfg(wifi) => wifi.wifi.as_mut(),
                _ => None,
            }
        {
            wifi.state = Some(WifiState::Disconnected);
        }
    }
    let configs = configs_from_network_state(&desired, &snapshot());
    assert!(!configs[0].enabled);
}

#[test]
fn unrelated_profiles_do_not_change_wifi_configs() {
    let configs = configs_from_network_state(&desired(), &snapshot());
    let mut unrelated = desired();
    unrelated.interfaces.push(
        crate::test_support::ethernet_state("lan", "eth0")
            .interfaces
            .into_vec()
            .remove(0),
    );
    assert_eq!(configs, configs_from_network_state(&unrelated, &snapshot()));
}
