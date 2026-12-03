// SPDX-License-Identifier: Apache-2.0

use serde_json::json;
use zyri::{ErrorCode, NetworkState};

use super::{
    build_profiles, command_capabilities, interface_capabilities,
    validate_configuration,
};

fn features(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

fn state(value: serde_json::Value) -> NetworkState {
    serde_json::from_value(value).expect("valid network state")
}

#[test]
fn interface_and_command_capabilities_follow_compiled_features() {
    assert!(interface_capabilities(&features(&[])).is_empty());
    assert!(
        command_capabilities(&features(&[]), false)
            .iter()
            .all(|command| !command.starts_with("wifi_"))
    );

    let core = interface_capabilities(&features(&["core-network"]));
    assert_eq!(
        core.iter().map(|item| item.name).collect::<Vec<_>>(),
        vec!["loopback", "ethernet"]
    );
    assert!(
        command_capabilities(&features(&["core-network"]), true)
            .contains(&"apply".to_owned())
    );
    assert!(
        !command_capabilities(&features(&["core-network"]), false)
            .contains(&"apply".to_owned())
    );

    let virtual_l2 =
        interface_capabilities(&features(&["core-network", "virtual-l2"]));
    assert_eq!(
        virtual_l2.iter().map(|item| item.name).collect::<Vec<_>>(),
        vec!["loopback", "ethernet", "dummy", "veth", "bridge", "bond",]
    );

    let wifi = interface_capabilities(&features(&[
        "core-network",
        "virtual-l2",
        "wifi",
    ]));
    assert_eq!(
        wifi.iter().map(|item| item.name).collect::<Vec<_>>(),
        vec![
            "loopback", "ethernet", "dummy", "veth", "bridge", "bond", "wifi"
        ]
    );
    let commands =
        command_capabilities(&features(&["core-network", "wifi"]), false);
    assert!(commands.contains(&"wifi_scan".to_owned()));
    assert!(commands.contains(&"wifi_connect".to_owned()));
}

#[test]
fn published_build_profiles_are_stable_and_bounded() {
    let profiles = build_profiles();
    let names = profiles
        .iter()
        .map(|profile| profile.name.as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        names,
        vec![
            "embedded-minimal",
            "embedded-wifi",
            "embedded-router",
            "laptop",
            "server",
            "full",
        ]
    );
    assert!(profiles[0].features.is_empty());
    assert_eq!(profiles[1].features, features(&["core-network", "wifi"]));
    assert_eq!(
        profiles[2].features,
        features(&["core-network", "dns-cache"])
    );
    assert_eq!(
        profiles[5].features,
        features(&[
            "core-network",
            "virtual-l2",
            "virtual-l3",
            "wifi",
            "dns-cache",
            "ovs",
            "macsec",
            "ipsec"
        ])
    );
}

#[test]
fn disabled_interface_features_fail_before_state_is_applied() {
    let wifi = state(json!({
        "version": 1,
        "profiles": [{
            "id": "wifi0",
            "selector": {"kind": "name", "value": "wlan0"},
            "kind": "wifi",
            "up": true
        }],
        "wifi": [{
            "profile": "wifi0",
            "enabled": true,
            "networks": [{
                "ssid": "Home",
                "security": "open"
            }]
        }]
    }));
    let error = validate_configuration(&wifi, &features(&[]))
        .expect_err("Wi-Fi needs core-network and wifi");
    assert_eq!(error.code(), ErrorCode::UnsupportedCapability);
    assert_eq!(error.context().operation(), Some("validate_capabilities"));

    let error = validate_configuration(&wifi, &features(&["core-network"]))
        .expect_err("Wi-Fi needs wifi");
    assert_eq!(error.code(), ErrorCode::UnsupportedCapability);

    let route = state(json!({
        "version": 1,
        "profiles": [{
            "id": "lan",
            "selector": {"kind": "name", "value": "eth0"},
            "kind": "ethernet",
            "up": true
        }],
        "routes": [{"profile": "lan", "table": 254}]
    }));
    let error = validate_configuration(&route, &features(&[]))
        .expect_err("routes need core-network");
    assert_eq!(error.code(), ErrorCode::UnsupportedCapability);
}

#[test]
fn dns_configuration_requires_the_dns_cache_feature() {
    let resolver = state(json!({
        "version": 1,
        "resolver": {
            "servers": ["192.0.2.53"],
            "search_domains": [],
            "options": []
        }
    }));
    let error =
        validate_configuration(&resolver, &features(&["core-network", "wifi"]))
            .expect_err("resolver needs dns-cache");
    assert_eq!(error.code(), ErrorCode::UnsupportedCapability);

    validate_configuration(
        &resolver,
        &features(&["core-network", "dns-cache"]),
    )
    .expect("resolver is supported");
}

#[test]
fn empty_core_status_and_full_configuration_are_supported() {
    validate_configuration(&NetworkState::empty(), &features(&[]))
        .expect("empty state needs no capability");
    validate_configuration(
        &NetworkState::empty(),
        &features(&["core-network"]),
    )
    .expect("empty core state");

    let full = state(json!({
        "version": 1,
        "profiles": [
            {
                "id": "lo",
                "selector": {"kind": "name", "value": "lo"},
                "kind": "loopback",
                "up": true,
                "addresses": [
                    {"address": "127.0.0.1", "prefix_len": 8}
                ]
            },
            {
                "id": "lan",
                "selector": {"kind": "name", "value": "eth0"},
                "kind": "ethernet",
                "up": true
            }
        ],
        "wifi": [],
        "routes": [],
        "rules": [],
        "resolver": {
            "servers": ["192.0.2.53"],
            "search_domains": [],
            "options": []
        }
    }));
    validate_configuration(&full, &crate::enabled_features())
        .expect("full build accepts supported configuration");
}

#[test]
fn macsec_configuration_requires_the_macsec_feature() {
    let desired = state(json!({
        "version": 1,
        "profiles": [
            {
                "id": "base",
                "selector": {"kind": "name", "value": "eth0"},
                "kind": "ethernet",
                "up": true
            },
            {
                "id": "macsec0",
                "selector": {"kind": "name", "value": "macsec0"},
                "kind": "macsec",
                "up": true
            }
        ],
        "virtual_links": [{
            "profile": "macsec0",
            "type": "macsec",
            "parent": "base",
            "cak": "00112233445566778899aabbccddeeff",
            "ckn": "6c6162"
        }]
    }));
    let error = validate_configuration(
        &desired,
        &features(&["core-network", "virtual-l2"]),
    )
    .expect_err("MACsec needs the macsec feature");
    assert_eq!(error.code(), ErrorCode::UnsupportedCapability);

    validate_configuration(
        &desired,
        &features(&["core-network", "virtual-l2", "macsec"]),
    )
    .expect("MACsec is supported");

    let macsec = interface_capabilities(&features(&[
        "core-network",
        "virtual-l2",
        "macsec",
    ]));
    assert!(
        macsec
            .iter()
            .any(|item| item.name == "macsec" && item.feature == "macsec")
    );
}
