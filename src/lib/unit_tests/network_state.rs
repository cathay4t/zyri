// SPDX-License-Identifier: Apache-2.0

use serde_json::json;

use crate::{
    InterfaceIdentifier, LinkId, LinkIncarnation, NetworkNamespaceId,
    NetworkState, ObservedLink, ObservedSnapshot, WifiPhyObservation,
};

fn snapshot_with_wifi(interface: &str) -> ObservedSnapshot {
    let namespace = NetworkNamespaceId::new(1, 2);
    ObservedSnapshot {
        generation: 1,
        captured_at_unix_ms: 1,
        network_namespace: namespace,
        links: vec![ObservedLink {
            id: LinkId::new(namespace, 7, LinkIncarnation::new(3)),
            name: interface.to_owned(),
            alternative_names: Vec::new(),
            kind: Some("wlan".to_owned()),
            controller: None,
            mtu: Some(1500),
            hardware_address: Some("02:00:00:00:00:01".to_owned()),
            permanent_mac: Some("02:00:00:00:00:01".to_owned()),
            sysfs_path: None,
            admin_up: true,
            carrier: true,
            running: true,
            oper_state: "UP".to_owned(),
            udev: crate::LinkUdevState {
                state: crate::UdevState::Ready,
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
        counts: Default::default(),
        truncated: Vec::new(),
        warnings: Vec::new(),
    }
}

#[test]
fn pinned_wifi_cfg_materializes_a_phy_profile_from_observation() {
    let mut state: NetworkState = serde_json::from_value(json!({
        "version": 1,
        "interfaces": [{
            "name": "Zyri-Pin",
            "type": "wifi-cfg",
            "state": "up",
            "auto-connect": true,
            "wifi": {
                "ssid": "Zyri-Pin",
                "base-iface": "wlan0"
            }
        }]
    }))
    .expect("state");
    let observed = snapshot_with_wifi("wlan0");
    state.materialize_wifi_profiles(Some(&observed));
    state.validate().expect("materialized state");
    let profile = state.profile("wlan0").expect("implicit profile");
    assert_eq!(profile.iface_type(), crate::InterfaceType::WifiPhy);
    assert_eq!(
        profile.base().identifier,
        Some(InterfaceIdentifier::MacAddress)
    );
    assert_eq!(
        profile.base().permanent_mac_address.as_deref(),
        Some("02:00:00:00:00:01")
    );
    assert!(
        state
            .wifi_for_profile("wlan0")
            .expect("wifi policy")
            .networks
            .iter()
            .any(|network| network.ssid == "Zyri-Pin")
    );
}
