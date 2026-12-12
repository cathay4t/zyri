// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;

use zyri::{
    BaseInterface, Interface, InterfaceLinkState, InterfaceState, NetworkState,
    WifiLinkState, WifiObserved, WifiPhyInterface, WifiProfile,
    WifiRfkillState, WifiSecurity, WifiState,
};

use super::{WifiInterfaceConfig, WifiLinkFacts, apply_wifi_overlay};

fn config() -> WifiInterfaceConfig {
    WifiInterfaceConfig {
        profile: "wlan".to_owned(),
        interface: "wlan0".to_owned(),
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
    }
}

fn associated(ssid: &str, bssid: &str) -> WifiObserved {
    WifiObserved {
        ssid: ssid.to_owned(),
        bssid: bssid.to_owned(),
        security: WifiSecurity::Wpa2Psk,
        signal_dbm: Some(-45),
        frequency_mhz: Some(5180),
        beacon_interval: Some(100),
        dtim_period: Some(2),
        supported_rates_100kbps: vec![60, 120, 540],
    }
}

fn snapshot() -> NetworkState {
    let base = BaseInterface {
        name: "wlan0".to_owned(),
        kernel_iface_name: "wlan0".to_owned(),
        state: InterfaceState::Up,
        link_state: Some(InterfaceLinkState::Down),
        mtu: Some(1500),
        mac_address: Some("02:00:00:00:00:01".to_owned()),
        permanent_mac_address: Some("02:00:00:00:00:01".to_owned()),
        sysfs_path: Some("/sys/devices/wlan0".to_owned()),
        ifindex: 7,
        carrier: false,
        ..BaseInterface::default()
    };
    NetworkState::from_interfaces(vec![Interface::WifiPhy(WifiPhyInterface {
        base,
        wifi: None,
    })])
}

fn facts(observed: Option<WifiObserved>) -> WifiLinkFacts {
    let network_key = observed
        .as_ref()
        .map(|observed| zyri::wifi_network_key(&observed.ssid));
    WifiLinkFacts {
        interface: "wlan0".to_owned(),
        enabled: true,
        state: if observed.is_some() {
            WifiLinkState::AddressConfiguration
        } else {
            WifiLinkState::Reconnecting
        },
        observed,
        network_key,
        rfkill: WifiRfkillState::Unblocked,
        error: None,
        scan_in_flight: false,
        state_revision: 1,
    }
}

#[test]
fn facts_for_inactive_config_are_disabled() {
    let mut config = config();
    config.enabled = false;
    let facts = WifiLinkFacts::for_config(&config);
    assert_eq!(facts.state, WifiLinkState::Disabled);
    assert!(facts.observed.is_none());
    assert!(facts.network_key.is_none());
}

#[test]
fn overlay_authorizes_only_associated_wifi_links() {
    let mut links = BTreeMap::new();
    links.insert("wlan0".to_owned(), facts(None));
    let mut observed = snapshot();
    apply_wifi_overlay(&mut observed, &links);
    let interface = observed.interface_by_name("wlan0").expect("wlan0");
    assert!(!interface.base().carrier);
    assert!(interface.wifi().is_none());

    links.insert(
        "wlan0".to_owned(),
        facts(Some(associated("Home", "02:00:00:00:00:01"))),
    );
    apply_wifi_overlay(&mut observed, &links);
    let interface = observed.interface_by_name("wlan0").expect("wlan0");
    assert!(interface.base().carrier);
    assert_eq!(interface.base().link_state, Some(InterfaceLinkState::Up));
    let wifi = interface.wifi().expect("wifi");
    assert_eq!(wifi.state, Some(WifiState::Completed));
    assert_eq!(wifi.signal_dbm, Some(-45));
    assert_eq!(wifi.frequency_mhz, Some(5180));
}
