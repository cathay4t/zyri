// SPDX-License-Identifier: Apache-2.0

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde_json::json;

use super::{
    InterfaceKind, InterfaceProfile, NetworkState, StaticRoute, StaticRule,
    format_mac_address, parse_mac_address,
};
use crate::{
    Dhcp4Config, IpFamily, IpPrefix, LinkSelector, REDACTED_WIFI_SECRET,
    WifiDesired, WifiProfile, WifiSecurity,
};

#[test]
fn network_state_defaults_to_current_version_and_main_table() {
    let state: NetworkState = serde_json::from_value(json!({
        "routes": [{
            "profile": "lan",
            "destination": {
                "address": "192.0.2.0",
                "prefix_len": 24
            }
        }]
    }))
    .expect("deserialize desired state");

    assert_eq!(state.version, super::NETWORK_STATE_VERSION);
    assert_eq!(state.routes[0].table, 254);
}

#[test]
fn route_family_rejects_mixed_address_families() {
    let route = StaticRoute {
        profile: "lan".to_owned(),
        destination: Some(
            IpPrefix::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)), 24)
                .expect("IPv4 prefix"),
        ),
        gateway: Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
        preferred_source: None,
        table: 254,
        metric: None,
    };

    route.family().expect_err("mixed-family route must fail");
}

fn profile() -> InterfaceProfile {
    InterfaceProfile {
        id: "lan".to_owned(),
        selector: LinkSelector::Name("eth0".to_owned()),
        kind: InterfaceKind::Ethernet,
        up: true,
        auto_connect: true,
        mtu: Some(1500),
        mac_address: Some("02:00:00:00:00:01".to_owned()),
        addresses: vec![
            IpPrefix::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 24)
                .expect("valid address"),
        ],
        dhcp4: None,
        ipv6: None,
    }
}

fn valid_state() -> NetworkState {
    NetworkState {
        version: super::NETWORK_STATE_VERSION,
        profiles: vec![profile()],
        wifi: Vec::new(),
        virtual_links: Vec::new(),
        routes: vec![StaticRoute {
            profile: "lan".to_owned(),
            destination: None,
            gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            preferred_source: None,
            table: 254,
            metric: None,
        }],
        rules: vec![StaticRule {
            profile: Some("lan".to_owned()),
            family: IpFamily::Ipv4,
            priority: Some(1000),
            table: 100,
            source: None,
            destination: Some(
                IpPrefix::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)), 24)
                    .expect("valid destination"),
            ),
            iifname: None,
            oifname: Some("eth0".to_owned()),
            fwmark: Some(7),
            fwmask: Some(7),
        }],
        resolver: None,
        cache: None,
    }
}

#[test]
fn full_network_state_validation_accepts_complete_configuration() {
    let state = valid_state();
    state.validate().expect("valid desired state");
}

#[test]
fn wifi_state_references_profiles_and_redacts_passphrases() {
    let mut state = valid_state();
    state.profiles[0].kind = InterfaceKind::Wifi;
    state.profiles[0].dhcp4 = Some(Dhcp4Config::default());
    state.wifi = vec![WifiDesired {
        profile: "lan".to_owned(),
        enabled: true,
        networks: vec![WifiProfile {
            ssid: "Home".to_owned(),
            security: WifiSecurity::Wpa3Psk,
            password: Some("correct horse".to_owned()),
            priority: 10,
            bssid: None,
            hidden: true,
            roaming: true,
            roaming_threshold_dbm: -70,
        }],
    }];
    state.validate().expect("Wi-Fi profile with DHCPv4");

    let redacted = state.redacted();
    assert_eq!(
        redacted.wifi[0].networks[0].password.as_deref(),
        Some(REDACTED_WIFI_SECRET)
    );
    assert!(
        serde_json::to_string(&state)
            .expect("serialize state")
            .contains("correct horse")
    );
    assert!(
        !serde_json::to_string(&redacted)
            .expect("serialize redacted state")
            .contains("correct horse")
    );

    state.wifi[0].profile = "missing".to_owned();
    assert!(state.validate().is_err());

    let mut missing = valid_state();
    missing.profiles[0].kind = InterfaceKind::Wifi;
    assert!(missing.validate().is_err());
}

#[test]
fn unknown_configuration_fields_are_rejected() {
    let mut value =
        serde_json::to_value(valid_state()).expect("serialize state");
    value["profiles"][0]["dhcp"] = serde_json::Value::Bool(true);
    serde_json::from_value::<NetworkState>(value)
        .expect_err("unsupported DHCP field must be rejected");
}

#[test]
fn dhcp4_policy_defaults_and_validation_are_exposed_on_profiles() {
    let mut state = valid_state();
    state.profiles[0].dhcp4 = Some(Dhcp4Config::default());
    state.validate().expect("DHCPv4 profile");

    let encoded = serde_json::to_value(&state).expect("serialize");
    assert_eq!(
        encoded["profiles"][0]["dhcp4"]["route_metric"],
        serde_json::json!(100)
    );

    state.profiles[0].dhcp4 = Some(Dhcp4Config {
        hostname: Some("bad\nhost".to_owned()),
        ..Dhcp4Config::default()
    });
    assert!(state.validate().is_err());

    let mut state = valid_state();
    state.profiles[0].kind = InterfaceKind::Loopback;
    state.profiles[0].mtu = None;
    state.profiles[0].mac_address = None;
    state.profiles[0].dhcp4 = Some(Dhcp4Config::default());
    assert!(state.validate().is_err());
}

#[test]
fn duplicate_profiles_addresses_routes_and_rules_are_rejected() {
    let mut state = valid_state();
    state.profiles.push(profile());
    assert!(state.validate().is_err());

    state.profiles.pop();
    let address = state.profiles[0].addresses[0];
    state.profiles[0].addresses.push(address);
    assert!(state.validate().is_err());

    state.profiles[0].addresses.pop();
    state.routes.push(state.routes[0].clone());
    assert!(state.validate().is_err());

    state.routes.pop();
    state.rules.push(state.rules[0].clone());
    assert!(state.validate().is_err());
}

#[test]
fn invalid_references_and_rules_are_rejected() {
    let mut state = valid_state();
    state.routes[0].profile = "missing".to_owned();
    assert!(state.validate().is_err());

    let mut state = valid_state();
    state.rules[0].fwmask = None;
    state.rules[0].source = Some(
        IpPrefix::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 128)
            .expect("valid IPv6 prefix"),
    );
    assert!(state.validate().is_err());

    let mut state = valid_state();
    state.profiles[0].addresses = vec![
        IpPrefix::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
            .expect("valid prefix shape"),
    ];
    assert!(state.validate().is_err());

    let mut state = valid_state();
    state.routes[0].destination = Some(
        IpPrefix::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)), 24)
            .expect("valid prefix shape"),
    );
    state.routes[0].gateway = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
    assert!(state.validate().is_err());

    let mut state = valid_state();
    state.rules[0].source = Some(IpPrefix {
        address: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)),
        prefix_len: 33,
    });
    state.rules[0].destination = None;
    assert!(state.validate().is_err());

    let mut state = valid_state();
    state.rules[0].profile = Some("missing".to_owned());
    assert!(state.validate().is_err());
}

#[test]
fn mac_values_are_canonical_and_reject_invalid_forms() {
    let parsed = parse_mac_address("02-AA-00-00-00-01").expect("valid MAC");
    assert_eq!(format_mac_address(parsed), "02:aa:00:00:00:01");
    parse_mac_address("01:00:00:00:00:01")
        .expect_err("multicast MAC must fail");
    parse_mac_address("02:00:00:00:00").expect_err("short MAC must fail");
    parse_mac_address("zz:00:00:00:00:01").expect_err("non-hex MAC must fail");
}
