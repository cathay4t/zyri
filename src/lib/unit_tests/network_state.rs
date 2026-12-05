// SPDX-License-Identifier: Apache-2.0

use serde_json::json;

use crate::{
    HIDE_SECRET_STR, Interface, InterfaceIdentifier, LinkId, LinkIncarnation,
    NetworkNamespaceId, NetworkState, ObservedLink, ObservedSnapshot,
    WifiPhyObservation, merge_network_states,
};

fn wifi_password(state: &NetworkState) -> Option<&str> {
    state
        .interfaces
        .iter()
        .find_map(|interface| match interface {
            Interface::WifiPhy(interface) => interface.wifi.as_ref(),
            Interface::WifiCfg(interface) => interface.wifi.as_ref(),
            _ => None,
        })
        .and_then(|wifi| wifi.password.as_deref())
}

fn wifi_state(password: &str) -> NetworkState {
    serde_json::from_value(json!({
        "version": 1,
        "interfaces": [{
            "name": "wlan0",
            "type": "wifi-phy",
            "state": "up",
            "wifi": {
                "ssid": "Home",
                "password": password
            }
        }]
    }))
    .expect("Wi-Fi state")
}

#[test]
fn wifi_password_is_hidden_from_formatting_and_public_yaml() {
    let secret = "correct horse battery staple";
    let state = wifi_state(secret);
    let redacted_yaml =
        crate::network_state_to_yaml(&state.redacted()).expect("redacted YAML");

    for output in [format!("{state:?}"), format!("{state}"), redacted_yaml] {
        assert!(!output.contains(secret), "{output}");
        assert!(output.contains(HIDE_SECRET_STR), "{output}");
    }
}

#[test]
fn hidden_wifi_password_preserves_the_saved_secret_when_merged() {
    let secret = "correct horse battery staple";
    let saved = wifi_state(secret);
    let edited = wifi_state(HIDE_SECRET_STR);
    let merged = merge_network_states(saved, edited).expect("merge state");

    assert_eq!(wifi_password(&merged), Some(secret));
}

#[test]
fn diff_contains_only_changed_resources() {
    let previous: NetworkState = serde_json::from_value(json!({
        "version": 1,
        "interfaces": [
            {
                "name": "eth0",
                "type": "dummy",
                "state": "up",
                "mtu": 1400
            },
            {
                "name": "eth1",
                "type": "dummy",
                "state": "up"
            }
        ],
        "routes": {
            "config": [{
                "destination": "198.51.100.0/24",
                "next-hop-interface": "eth0"
            }]
        }
    }))
    .expect("previous state");
    let mut current = previous.clone();
    current.interfaces.get_mut("eth0").unwrap().base_mut().mtu = Some(1500);
    current.interfaces.get_mut("eth1").unwrap().base_mut().state =
        crate::InterfaceState::Absent;

    let diff = current.diff(&previous);
    assert_eq!(diff.interfaces.len(), 2);
    let eth0 = diff
        .interfaces
        .iter()
        .find(|interface| interface.name() == "eth0")
        .expect("changed eth0");
    assert_eq!(eth0.base().mtu, Some(1500));
    let eth1 = diff
        .interfaces
        .iter()
        .find(|interface| interface.name() == "eth1")
        .expect("removed eth1");
    assert_eq!(eth1.base().state, crate::InterfaceState::Absent);
    assert!(diff.routes.config.is_none());
}

#[test]
fn diff_of_equal_states_is_empty() {
    let state = wifi_state("correct horse battery staple");
    assert!(state.diff(&state).is_diff_empty());
}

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
fn wifi_link(name: &str, mac: &str, index: u32) -> ObservedLink {
    let namespace = NetworkNamespaceId::new(1, 2);
    ObservedLink {
        id: LinkId::new(namespace, 7 + index, LinkIncarnation::new(3)),
        name: name.to_owned(),
        alternative_names: Vec::new(),
        kind: Some("wlan".to_owned()),
        controller: None,
        mtu: Some(1500),
        hardware_address: Some(mac.to_owned()),
        permanent_mac: Some(mac.to_owned()),
        sysfs_path: None,
        admin_up: true,
        carrier: false,
        running: false,
        oper_state: "DOWN".to_owned(),
        udev: crate::LinkUdevState {
            state: crate::UdevState::Ready,
            identity: None,
            initialized_usec: None,
        },
        wifi_phy: Some(WifiPhyObservation {
            name: format!("phy{index}"),
            index: Some(index),
            device_path: None,
            mac_address: Some(mac.to_owned()),
        }),
        address_network_key: None,
        phy_authorized: true,
    }
}

#[test]
fn unbound_wifi_cfg_skips_ignored_phy() {
    let mut state: NetworkState = serde_json::from_value(json!({
        "version": 1,
        "interfaces": [
            {
                "name": "ignored-wifi",
                "type": "wifi-phy",
                "identifier": "mac-address",
                "mac-address": "02:00:00:00:00:01",
                "state": "ignore"
            },
            {
                "name": "unbound",
                "type": "wifi-cfg",
                "state": "up",
                "wifi": {
                    "ssid": "Home",
                    "password": "12345678"
                }
            }
        ]
    }))
    .expect("state");
    let observed = ObservedSnapshot {
        links: vec![
            wifi_link("wlan0", "02:00:00:00:00:01", 0),
            wifi_link("wlan1", "02:00:00:00:00:02", 1),
        ],
        ..snapshot_with_wifi("wlan0")
    };
    state.materialize_wifi_profiles(Some(&observed));
    state.validate().expect("materialized state");

    let cfg = state
        .interfaces
        .wifi_profiles()
        .next()
        .expect("unbound profile");
    assert_eq!(
        cfg.wifi().and_then(|wifi| wifi.base_iface.as_deref()),
        Some("wlan1")
    );
    assert!(state.profile("wlan1").is_some());
    let wifi = state.wifi_for_profile("wlan1").expect("wifi policy");
    assert_eq!(wifi.networks[0].ssid, "Home");
    assert!(state.wifi_for_profile("ignored-wifi").is_none());
}

#[test]
fn absent_profiles_and_their_routes_are_not_persisted() {
    let state: NetworkState = serde_json::from_value(json!({
        "version": 1,
        "interfaces": [
            {
                "name": "wg0",
                "type": "wireguard",
                "state": "absent"
            },
            {
                "name": "dummy0",
                "type": "dummy",
                "state": "up"
            }
        ],
        "routes": {
            "config": [
                {
                    "destination": "198.51.100.0/24",
                    "next-hop-interface": "wg0"
                },
                {
                    "destination": "203.0.113.0/24",
                    "next-hop-interface": "dummy0"
                }
            ]
        }
    }))
    .expect("state");
    state.validate().expect("valid desired state");

    let durable = state.without_absent_profiles();
    assert!(durable.profile("wg0").is_none());
    assert!(durable.profile("dummy0").is_some());
    let routes = durable.configured_routes().expect("routes");
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].profile, "dummy0");
    durable.validate().expect("valid durable state");
}
