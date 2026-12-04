// SPDX-License-Identifier: Apache-2.0

use zyri::{
    Error, ErrorCode, LinkId, LinkIncarnation, LinkUdevState,
    NetworkNamespaceId, ObservedLink, ObservedSnapshot, Retryability,
    UdevState, WifiLinkState, WifiObserved, WifiPhyObservation, WifiProfile,
    WifiRfkillState, WifiSecurity,
};

use super::{
    WIFI_VERIFY_DELAY_MS, WifiInterfaceConfig, WifiRuntimeLink,
    apply_wifi_overlay,
};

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

fn link() -> ObservedLink {
    ObservedLink {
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
    }
}

fn snapshot() -> ObservedSnapshot {
    ObservedSnapshot {
        generation: 1,
        captured_at_unix_ms: 1,
        network_namespace: NetworkNamespaceId::new(1, 2),
        links: vec![link()],
        addresses: Vec::new(),
        routes: Vec::new(),
        rules: Vec::new(),
        wifi_phys: vec![link().wifi_phy.expect("wifi phy")],
        counts: zyri::ObservationCounts::default(),
        truncated: Vec::new(),
        warnings: Vec::new(),
    }
}

#[test]
fn same_ssid_roam_keeps_the_dhcp_key_but_advances_association_generation() {
    let mut runtime = WifiRuntimeLink::new(&config());
    runtime.associated(associated("Home", "02:00:00:00:00:01"), 1_000);
    let first_generation = runtime.association_generation;
    let first_key = runtime.network_key.clone();

    runtime.associated(associated("Home", "02:00:00:00:00:02"), 2_000);
    assert_ne!(runtime.association_generation, first_generation);
    assert_eq!(runtime.network_key, first_key);

    runtime.associated(associated("Office", "02:00:00:00:00:03"), 3_000);
    assert_ne!(runtime.network_key, first_key);
}

#[test]
fn established_loss_starts_one_scan_and_a_second_offline_queues_one_more() {
    let mut runtime = WifiRuntimeLink::new(&config());
    runtime.associated(associated("Home", "02:00:00:00:00:01"), 1_000);
    runtime.offline();
    assert_eq!(runtime.state, WifiLinkState::Scanning);
    assert!(runtime.scan_in_flight);
    assert!(!runtime.scan_queued);
    let scan_generation = runtime.scan_generation;

    runtime.offline();
    assert_eq!(runtime.scan_generation, scan_generation);
    assert!(runtime.scan_queued);
    runtime.offline();
    assert!(runtime.scan_queued);
}

#[test]
fn duplicate_scan_state_never_starts_a_concurrent_scan() {
    let mut runtime = WifiRuntimeLink::new(&config());
    runtime.scanning();
    let generation = runtime.scan_generation;
    runtime.scanning();
    assert_eq!(runtime.scan_generation, generation);
    assert!(runtime.scan_in_flight);
}

#[test]
fn verify_and_online_states_follow_layer3_readiness() {
    let mut runtime = WifiRuntimeLink::new(&config());
    runtime.associated(associated("Home", "02:00:00:00:00:01"), 1_000);
    assert_eq!(
        runtime.display_state(false, 1_100),
        WifiLinkState::AddressConfiguration
    );
    assert_eq!(
        runtime.display_state(true, 1_000 + WIFI_VERIFY_DELAY_MS - 1),
        WifiLinkState::Verifying
    );
    assert_eq!(
        runtime.display_state(true, 1_000 + WIFI_VERIFY_DELAY_MS),
        WifiLinkState::Online
    );
}

#[test]
fn failures_and_rfkill_clear_authorization_and_redact_details() {
    let mut runtime = WifiRuntimeLink::new(&config());
    runtime.associated(associated("Home", "02:00:00:00:00:01"), 1_000);
    runtime.failed(
        Error::new(
            ErrorCode::AuthenticationFailed,
            "wrong password",
            Retryability::AfterExternalChange,
        ),
        true,
    );
    assert_eq!(runtime.state, WifiLinkState::Degraded);
    assert!(runtime.observed.is_none());
    assert!(runtime.network_key.is_none());
    assert_eq!(runtime.attempts, 1);
    assert!(!format!("{runtime:?}").contains("correct horse"));

    runtime.rfkill_changed(WifiRfkillState::HardBlocked);
    assert_eq!(runtime.state, WifiLinkState::Blocked);
    runtime.rfkill_changed(WifiRfkillState::Unblocked);
    assert_eq!(runtime.state, WifiLinkState::Reconnecting);
}

#[test]
fn overlay_authorizes_only_associated_wifi_links() {
    let mut runtime = std::collections::BTreeMap::new();
    let mut wifi = WifiRuntimeLink::new(&config());
    runtime.insert("wlan0".to_owned(), wifi.clone());
    let mut observed = snapshot();
    apply_wifi_overlay(&mut observed, &runtime);
    assert!(!observed.links[0].carrier);
    assert!(!observed.links[0].phy_authorized);
    assert!(observed.links[0].address_network_key.is_none());

    wifi.associated(associated("Home", "02:00:00:00:00:01"), 1_000);
    runtime.insert("wlan0".to_owned(), wifi);
    apply_wifi_overlay(&mut observed, &runtime);
    assert!(observed.links[0].carrier);
    assert!(observed.links[0].phy_authorized);
    assert_eq!(
        observed.links[0].address_network_key.as_deref(),
        Some("ssid:486f6d65")
    );
}
