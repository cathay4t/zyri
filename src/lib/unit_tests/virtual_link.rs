// SPDX-License-Identifier: Apache-2.0

use serde_json::json;

use super::InterfaceKind;
use crate::{Interface, NetworkState, NipartInterface};

fn state(value: serde_json::Value) -> NetworkState {
    serde_json::from_value(value).expect("valid state")
}

fn set_bridge_ports(state: &mut NetworkState, profile: &str, ports: Vec<&str>) {
    let interface = state.interfaces.get_mut(profile).expect("bridge profile");
    let Interface::LinuxBridge(bridge) = interface else {
        panic!("{profile} is not a Linux bridge");
    };
    bridge.bridge.as_mut().expect("bridge config").ports = Some(
        ports
            .into_iter()
            .map(|name| crate::LinuxBridgePortConfig {
                name: name.to_owned(),
                stp_hairpin_mode: None,
                stp_path_cost: None,
                stp_priority: None,
                vlan: None,
            })
            .collect(),
    );
}

fn minimal_bridge_state() -> NetworkState {
    state(json!({
        "version": 1,
        "interfaces": [
            {
                "name": "br0",
                "type": "linux-bridge",
                "state": "up",
                "bridge": {"ports": [{"name": "port0"}]}
            },
            {
                "name": "port0",
                "type": "dummy",
                "state": "up"
            }
        ]
    }))
}

#[test]
fn virtual_link_types_validate_and_round_trip() {
    let state = minimal_bridge_state();
    state.validate().expect("valid bridge graph");
    let encoded = serde_json::to_value(&state).expect("serialize");
    assert_eq!(encoded["interfaces"][0]["type"], "linux-bridge");
    assert_eq!(
        encoded["interfaces"][0]["bridge"]["ports"][0]["name"],
        "port0"
    );

    let bond_state = state(json!({
        "version": 1,
        "interfaces": [{
            "name": "bond0",
            "type": "bond",
            "state": "up",
            "bond": {
                "mode": "active-backup",
                "ports": [{"name": "port0"}],
                "options": {"miimon": 100}
            }
        }]
    }));
    let bond = bond_state.interfaces.get("bond0").expect("bond profile");
    let identical = bond.clone();
    assert_eq!(bond.kind(), Ok(InterfaceKind::Bond));
    assert!(!bond.need_delete_before_change(&identical));
}

#[test]
fn missing_duplicate_and_cyclic_ports_are_rejected_before_mutation() {
    let mut missing = minimal_bridge_state();
    set_bridge_ports(&mut missing, "br0", vec!["missing"]);
    assert!(missing.validate().is_err());

    let mut duplicate = minimal_bridge_state();
    set_bridge_ports(&mut duplicate, "br0", vec!["port0", "port0"]);
    assert!(duplicate.validate().is_err());

    let cycle = state(json!({
        "version": 1,
        "interfaces": [
            {
                "name": "a",
                "type": "linux-bridge",
                "state": "up",
                "bridge": {"ports": [{"name": "b"}]}
            },
            {
                "name": "b",
                "type": "linux-bridge",
                "state": "up",
                "bridge": {"ports": [{"name": "a"}]}
            }
        ]
    }));
    assert!(cycle.validate().is_err());
}

#[test]
fn virtual_link_requires_matching_profile_name_selector() {
    let mut state = NetworkState::empty();
    state.interfaces.push(Interface::LinuxBridge(
        crate::LinuxBridgeInterface {
            base: crate::BaseInterface {
                name: "br0".to_owned(),
                state: crate::InterfaceState::Up,
                ..crate::BaseInterface::default()
            },
            bridge: Some(crate::LinuxBridgeConfig {
                ports: Some(vec![crate::LinuxBridgePortConfig {
                    name: "missing".to_owned(),
                    stp_hairpin_mode: None,
                    stp_path_cost: None,
                    stp_priority: None,
                    vlan: None,
                }]),
                ..crate::LinuxBridgeConfig::default()
            }),
        },
    ));
    assert!(state.validate().is_err());

    let mut state = minimal_bridge_state();
    let bridge = state.interfaces.get_mut("br0").expect("bridge");
    bridge.base_mut().identifier = Some(crate::InterfaceIdentifier::MacAddress);
    bridge.base_mut().mac_address = Some("02:00:00:00:00:01".to_owned());
    assert!(state.validate().is_err());
}

fn wireguard_key(seed: u8) -> String {
    let mut bytes = [seed; 32];
    bytes[0] = seed;
    let mut encoded = String::with_capacity(44);
    const TABLE: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut index = 0;
    while index < 30 {
        let a = bytes[index] as u32;
        let b = bytes[index + 1] as u32;
        let c = bytes[index + 2] as u32;
        encoded.push(TABLE[(a >> 2) as usize] as char);
        encoded.push(TABLE[(((a & 3) << 4) | (b >> 4)) as usize] as char);
        encoded.push(TABLE[(((b & 15) << 2) | (c >> 6)) as usize] as char);
        encoded.push(TABLE[(c & 63) as usize] as char);
        index += 3;
    }
    let a = bytes[30] as u32;
    let b = bytes[31] as u32;
    encoded.push(TABLE[(a >> 2) as usize] as char);
    encoded.push(TABLE[(((a & 3) << 4) | (b >> 4)) as usize] as char);
    encoded.push(TABLE[((b & 15) << 2) as usize] as char);
    encoded.push('=');
    encoded
}

#[test]
fn virtual_l3_types_validate_ordering_and_redaction() {
    let key = wireguard_key(7);
    let peer_key = wireguard_key(9);
    let state = state(json!({
        "version": 1,
        "interfaces": [
            {"name": "base0", "profile-name": "base", "type": "dummy", "state": "up"},
            {"name": "vlan10", "profile-name": "vlan", "type": "vlan", "state": "up",
             "vlan": {"id": 10, "base-iface": "base"}},
            {"name": "ipvl0", "profile-name": "ipvlan", "type": "ipvlan", "state": "up",
             "ipvlan": {"base-iface": "base", "mode": "l3"}},
            {"name": "vrf10", "profile-name": "vrf", "type": "vrf", "state": "up",
             "vrf": {"table-id": 100}},
            {"name": "vxlan10", "profile-name": "vxlan", "type": "vxlan", "state": "up",
             "vxlan": {"id": 100, "base-iface": "base", "learning": true}},
            {"name": "wg0", "profile-name": "wg", "type": "wireguard", "state": "up",
             "wireguard": {
                "private-key": key,
                "listen-port": 51820,
                "peers": [{
                    "public-key": peer_key,
                    "allowed-ips": [{"ip": "10.0.0.0", "prefix-length": 24}],
                    "endpoint": "192.0.2.1:51820"
                }]
             }}
        ]
    }));
    state.validate().expect("valid virtual L3 graph");
    let redacted = state.redacted();
    let encoded = serde_json::to_string(&redacted).expect("serialize");
    assert!(!encoded.contains(&wireguard_key(7)));
    assert!(encoded.contains(crate::REDACTED_WIREGUARD_SECRET));

    let mut invalid = state.clone();
    let Interface::Vlan(vlan) = invalid.interfaces.get_mut("vlan").unwrap()
    else {
        panic!("vlan");
    };
    vlan.vlan.as_mut().unwrap().id = Some(4095);
    assert!(invalid.validate().is_err());

    let mut invalid = state;
    let Interface::Wireguard(wireguard) =
        invalid.interfaces.get_mut("wg").unwrap()
    else {
        panic!("wireguard");
    };
    wireguard.wireguard.as_mut().unwrap().peers =
        Some(vec![crate::WireguardPeerConfig {
            public_key: "not-a-key".to_owned(),
            preshared_key: None,
            endpoint: None,
            allowed_ips: Some(Vec::new()),
            persistent_keepalive: None,
            last_handshake: None,
            rx_bytes: None,
            tx_bytes: None,
            protocol_version: None,
        }]);
    assert!(invalid.validate().is_err());
}

#[test]
fn macsec_configuration_is_validated_and_redacted() {
    let cak = "00".repeat(16);
    let state = state(json!({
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
                    "cak": cak,
                    "ckn": "6c6162",
                    "key-server-priority": 10,
                    "can-be-key-server": true,
                    "replay-window": 32,
                    "encrypt": true
                }
            }
        ]
    }));
    state.validate().expect("valid MACsec configuration");
    let encoded = serde_json::to_string(&state).expect("serialize");
    assert!(encoded.contains(&cak));
    let redacted = state.redacted();
    let encoded = serde_json::to_string(&redacted).expect("serialize");
    assert!(!encoded.contains(&cak));
    assert!(encoded.contains(crate::HIDE_SECRET_STR));

    let mut invalid = state;
    let Interface::Macsec(macsec) =
        invalid.interfaces.get_mut("macsec0").unwrap()
    else {
        panic!("macsec");
    };
    macsec.macsec.as_mut().unwrap().cak = "00".to_owned();
    assert!(invalid.validate().is_err());
}

#[test]
fn macsec_rejects_invalid_keys_and_missing_parent() {
    let cak = "00".repeat(16);
    let with_link = |link: serde_json::Value| {
        state(json!({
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
                    "macsec": link
                }
            ]
        }))
    };
    let valid = json!({
        "base-iface": "base",
        "cak": cak,
        "ckn": "6c6162"
    });

    for (name, update) in [
        ("short CAK", json!({"cak": "0011"})),
        ("non-hex CAK", json!({"cak": "zz".repeat(16)})),
        ("empty CKN", json!({"ckn": ""})),
        ("non-hex CKN", json!({"ckn": "zz"})),
        ("long CKN", json!({"ckn": "11".repeat(33)})),
        ("empty parent", json!({"base-iface": ""})),
        ("control parent", json!({"base-iface": "base\n"})),
        ("invalid interface", json!({"macsec-iface": "bad name"})),
    ] {
        let mut link = valid.clone();
        let object = link.as_object_mut().expect("object");
        object.extend(update.as_object().expect("object").clone());
        let error = with_link(link)
            .validate()
            .expect_err(&format!("{name} must fail"));
        assert_eq!(error.code(), crate::ErrorCode::InvalidRequest, "{name}");
    }

    let mut missing_parent = valid;
    missing_parent["base-iface"] = json!("absent");
    let error = with_link(missing_parent)
        .validate()
        .expect_err("missing parent must fail");
    assert_eq!(error.code(), crate::ErrorCode::InvalidRequest);

    let missing_config = state(json!({
        "version": 1,
        "interfaces": [{
            "name": "macsec0",
            "profile-name": "macsec0",
            "type": "macsec",
            "state": "up"
        }]
    }));
    let error = missing_config
        .validate()
        .expect_err("MACsec profile without configuration must fail");
    assert_eq!(error.code(), crate::ErrorCode::InvalidRequest);
}
