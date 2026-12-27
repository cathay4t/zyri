// SPDX-License-Identifier: Apache-2.0

use serde_json::json;
use zyri::{ErrorCode, NetworkState};

use super::{
    command_capabilities, interface_capabilities, validate_configuration,
};

fn features(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

fn state(value: serde_json::Value) -> NetworkState {
    serde_json::from_value(value).expect("valid network state")
}

#[test]
fn interface_and_command_capabilities_follow_capability_groups() {
    assert!(interface_capabilities(&features(&[])).is_empty());
    assert_eq!(
        command_capabilities(&features(&[]), false),
        vec!["ping", "capabilities", "show_config", "show_running",]
    );
    assert!(
        !command_capabilities(&features(&["core-network"]), true)
            .contains(&"status".to_owned()),
        "the removed status command must not be advertised"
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
        command_capabilities(&features(&["core-network"]), true)
            .contains(&"up".to_owned())
    );
    assert!(
        command_capabilities(&features(&["core-network"]), true)
            .contains(&"down".to_owned())
    );
    assert!(
        !command_capabilities(&features(&["core-network"]), false)
            .contains(&"apply".to_owned())
    );
    assert!(
        !command_capabilities(&features(&["core-network"]), false)
            .contains(&"up".to_owned())
    );
    assert!(
        !command_capabilities(&features(&["core-network"]), false)
            .contains(&"down".to_owned())
    );

    let virtual_l2 =
        interface_capabilities(&features(&["core-network", "virtual-l2"]));
    assert_eq!(
        virtual_l2.iter().map(|item| item.name).collect::<Vec<_>>(),
        vec![
            "loopback", "ethernet", "dummy", "veth", "bridge", "bond", "hsr",
        ]
    );

    let wifi = interface_capabilities(&features(&[
        "core-network",
        "virtual-l2",
        "wifi",
    ]));
    assert_eq!(
        wifi.iter().map(|item| item.name).collect::<Vec<_>>(),
        vec![
            "loopback", "ethernet", "dummy", "veth", "bridge", "bond", "hsr",
            "wifi"
        ]
    );
    let commands =
        command_capabilities(&features(&["core-network", "wifi"]), false);
    assert!(commands.contains(&"wifi_scan".to_owned()));
    assert!(commands.contains(&"wifi_connect".to_owned()));
}

#[test]
fn disabled_interface_capability_groups_fail_before_state_is_applied() {
    let wifi = state(json!({
        "version": 1,
        "interfaces": [
            {
                "name": "wlan0",
                "profile-name": "wifi0",
                "type": "wifi-phy",
                "state": "up"
            },
            {
                "name": "Home",
                "type": "wifi-cfg",
                "state": "up",
                "wifi": {
                    "ssid": "Home",
                    "auth-type": "OPEN",
                    "base-iface": "wifi0"
                }
            }
        ]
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
        "interfaces": [{
            "name": "eth0",
            "profile-name": "lan",
            "type": "ethernet",
            "state": "up"
        }],
        "routes": {
            "config": [{
                "destination": "192.0.2.0/24",
                "next-hop-interface": "lan",
                "table-id": 254
            }]
        }
    }));
    let error = validate_configuration(&route, &features(&[]))
        .expect_err("routes need core-network");
    assert_eq!(error.code(), ErrorCode::UnsupportedCapability);
}

#[test]
fn dns_configuration_requires_the_dns_cache_capability_group() {
    let resolver = state(json!({
        "version": 1,
        "dns-resolver": {
            "config": {"server": ["192.0.2.53"]}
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
        "interfaces": [
            {
                "name": "lo",
                "type": "loopback",
                "state": "up",
                "ipv4": {
                    "enabled": true,
                    "address": [{"ip": "127.0.0.1", "prefix-length": 8}]
                }
            },
            {
                "name": "eth0",
                "profile-name": "lan",
                "type": "ethernet",
                "state": "up"
            }
        ],
        "dns-resolver": {
            "config": {"server": ["192.0.2.53"]}
        }
    }));
    validate_configuration(&full, &crate::enabled_features())
        .expect("full capability set accepts supported configuration");
}

#[test]
fn macsec_configuration_requires_the_macsec_capability_group() {
    let desired = state(json!({
        "version": 1,
        "interfaces": [
            {
                "name": "eth0",
                "profile-name": "base",
                "type": "ethernet",
                "state": "up"
            },
            {
                "name": "macsec0",
                "profile-name": "macsec0",
                "type": "macsec",
                "state": "up",
                "macsec": {
                    "base-iface": "base",
                    "cak": "00112233445566778899aabbccddeeff",
                    "ckn": "6c6162"
                }
            }
        ]
    }));
    let error = validate_configuration(
        &desired,
        &features(&["core-network", "virtual-l2"]),
    )
    .expect_err("MACsec needs the macsec capability");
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

#[test]
fn ip_tunnel_configuration_requires_the_virtual_l3_capability_group() {
    let desired = state(json!({
        "version": 1,
        "interfaces": [{
            "name": "ipip0",
            "type": "ip-tunnel",
            "state": "up",
            "ip-tunnel": {
                "mode": "ipip",
                "local": "192.0.2.1",
                "remote": "192.0.2.2"
            }
        }]
    }));
    let error = validate_configuration(
        &desired,
        &features(&["core-network", "virtual-l2"]),
    )
    .expect_err("IP tunnel needs the virtual-l3 capability");
    assert_eq!(error.code(), ErrorCode::UnsupportedCapability);

    validate_configuration(
        &desired,
        &features(&["core-network", "virtual-l2", "virtual-l3"]),
    )
    .expect("IP tunnel is supported with virtual-l3");

    let capabilities =
        interface_capabilities(&features(&["core-network", "virtual-l3"]));
    assert!(
        capabilities.iter().any(
            |item| item.name == "ip-tunnel" && item.feature == "virtual-l3"
        )
    );
}

#[test]
fn ipsec_configuration_requires_the_ipsec_capability_group() {
    let desired = state(json!({
        "version": 1,
        "interfaces": [{
            "name": "site-a",
            "profile-name": "site-a",
            "type": "ipsec",
            "state": "up",
            "ipsec": {
                "remote": "192.0.2.2",
                "local": "192.0.2.1",
                "psk": "secret"
            }
        }]
    }));
    let error = validate_configuration(
        &desired,
        &features(&["core-network", "virtual-l2"]),
    )
    .expect_err("IPsec needs the ipsec capability");
    assert_eq!(error.code(), ErrorCode::UnsupportedCapability);

    validate_configuration(&desired, &features(&["core-network", "ipsec"]))
        .expect("IPsec is supported");

    let capabilities =
        interface_capabilities(&features(&["core-network", "ipsec"]));
    assert!(
        capabilities
            .iter()
            .any(|item| item.name == "ipsec" && item.feature == "ipsec")
    );
}
