// SPDX-License-Identifier: Apache-2.0

use serde_json::json;

use super::{
    BondMode, BondOptions, BridgeOptions, DesiredState, InterfaceKind,
    VirtualLinkConfig, VirtualLinkDesired,
};
use crate::{
    LinkId, LinkIncarnation, LinkSelector, LinkUdevState, NetworkNamespaceId,
    ObservationCounts, ObservedLink, ObservedSnapshot, UdevState,
    engine::{
        NetworkOperation, plan_controller_phase, plan_virtual_link_phase,
        virtual_link_order,
    },
};

fn state(value: serde_json::Value) -> DesiredState {
    serde_json::from_value(value).expect("valid state")
}

fn namespace() -> NetworkNamespaceId {
    NetworkNamespaceId::new(1, 2)
}

fn observed_link(name: &str, ifindex: u32, kind: &str) -> ObservedLink {
    ObservedLink {
        id: LinkId::new(
            namespace(),
            ifindex,
            LinkIncarnation::new(ifindex as u64),
        ),
        name: name.to_owned(),
        alternative_names: Vec::new(),
        kind: Some(kind.to_owned()),
        controller: None,
        mtu: Some(1500),
        hardware_address: None,
        permanent_mac: None,
        sysfs_path: None,
        admin_up: false,
        carrier: true,
        running: false,
        oper_state: "DOWN".to_owned(),
        udev: LinkUdevState {
            state: UdevState::Ready,
            identity: None,
            initialized_usec: None,
        },
        wifi_phy: None,
        address_network_key: None,
        phy_authorized: true,
    }
}

fn snapshot(links: Vec<ObservedLink>) -> ObservedSnapshot {
    ObservedSnapshot {
        generation: 1,
        captured_at_unix_ms: 1,
        network_namespace: namespace(),
        links,
        addresses: Vec::new(),
        routes: Vec::new(),
        rules: Vec::new(),
        wifi_phys: Vec::new(),
        counts: ObservationCounts::default(),
        truncated: Vec::new(),
        warnings: Vec::new(),
    }
}

fn minimal_bridge_state() -> DesiredState {
    state(json!({
        "version": 1,
        "profiles": [
            {
                "id": "br0",
                "selector": {"kind": "name", "value": "br0"},
                "kind": "bridge",
                "up": true
            },
            {
                "id": "port0",
                "selector": {"kind": "name", "value": "port0"},
                "kind": "dummy",
                "up": true
            }
        ],
        "virtual_links": [
            {
                "profile": "br0",
                "type": "bridge",
                "ports": ["port0"]
            },
            {
                "profile": "port0",
                "type": "dummy"
            }
        ]
    }))
}

#[test]
fn virtual_link_types_validate_and_round_trip() {
    let state = minimal_bridge_state();
    state.validate().expect("valid bridge graph");
    let encoded = serde_json::to_value(&state).expect("serialize");
    assert_eq!(encoded["virtual_links"][0]["type"], "bridge");
    assert_eq!(encoded["virtual_links"][0]["ports"][0], "port0");

    let config = VirtualLinkConfig::Bond {
        ports: vec!["port0".to_owned()],
        mode: BondMode::ActiveBackup,
        options: BondOptions {
            miimon: Some(100),
            ..BondOptions::default()
        },
    };
    assert_eq!(config.kind(), InterfaceKind::Bond);
    assert!(!config.requires_recreate(&VirtualLinkConfig::Bond {
        ports: vec!["port0".to_owned()],
        mode: BondMode::ActiveBackup,
        options: BondOptions {
            miimon: Some(100),
            ..BondOptions::default()
        },
    }));
}

#[test]
fn missing_duplicate_and_cyclic_ports_are_rejected_before_mutation() {
    let mut missing = minimal_bridge_state();
    missing.virtual_links[0].config = VirtualLinkConfig::Bridge {
        ports: vec!["missing".to_owned()],
        options: BridgeOptions::default(),
    };
    assert!(missing.validate().is_err());

    let mut duplicate = minimal_bridge_state();
    duplicate.virtual_links[0].config = VirtualLinkConfig::Bridge {
        ports: vec!["port0".to_owned(), "port0".to_owned()],
        options: BridgeOptions::default(),
    };
    assert!(duplicate.validate().is_err());

    let cycle = state(json!({
        "version": 1,
        "profiles": [
            {"id": "a", "selector": {"kind": "name", "value": "a"}, "kind": "bridge", "up": true},
            {"id": "b", "selector": {"kind": "name", "value": "b"}, "kind": "bridge", "up": true}
        ],
        "virtual_links": [
            {"profile": "a", "type": "bridge", "ports": ["b"]},
            {"profile": "b", "type": "bridge", "ports": ["a"]}
        ]
    }));
    assert!(cycle.validate().is_err());

    let mut wrong_kind = minimal_bridge_state();
    wrong_kind.virtual_links[1].config = VirtualLinkConfig::Veth {
        peer: "peer0".to_owned(),
    };
    assert!(wrong_kind.validate().is_err());
}

#[test]
fn dependency_order_creates_ports_before_controllers() {
    let state = minimal_bridge_state();
    let order = virtual_link_order(&state).expect("ordered");
    assert_eq!(order[0].profile, "port0");
    assert_eq!(order[1].profile, "br0");
}

#[test]
fn link_phase_creates_missing_links_and_deletes_removed_links() {
    let state = minimal_bridge_state();
    let plan = plan_virtual_link_phase(&state, None, &snapshot(Vec::new()))
        .expect("plan create");
    let operations = plan
        .resources
        .iter()
        .flat_map(|resource| &resource.operations)
        .map(|planned| &planned.operation)
        .collect::<Vec<_>>();
    assert!(matches!(
        operations[0],
        NetworkOperation::CreateVirtualLink(link) if link.name == "port0"
    ));
    assert!(matches!(
        operations[1],
        NetworkOperation::CreateVirtualLink(link) if link.name == "br0"
    ));

    let mut previous = state.clone();
    previous.virtual_links[1].config = VirtualLinkConfig::Dummy;
    let mut observed = snapshot(vec![
        observed_link("port0", 10, "dummy"),
        observed_link("br0", 11, "bridge"),
    ]);
    observed.links[0].controller = Some(observed.links[1].id);
    let plan = plan_virtual_link_phase(&state, Some(&previous), &observed)
        .expect("plan delete unchanged");
    assert!(plan.is_empty());

    let mut desired = previous.clone();
    desired.virtual_links[0].config = VirtualLinkConfig::Bridge {
        ports: Vec::new(),
        options: BridgeOptions::default(),
    };
    desired.virtual_links.pop();
    desired.profiles.pop();
    let plan = plan_virtual_link_phase(&desired, Some(&previous), &observed)
        .expect("plan remove port");
    assert!(plan.resources.iter().any(|resource| {
        resource.operations.iter().any(|planned| matches!(
            &planned.operation,
            NetworkOperation::DeleteVirtualLink(link) if link.name == "port0"
        ))
    }));
}

#[test]
fn controller_phase_attaches_moves_and_detaches_ports() {
    let state = minimal_bridge_state();
    let port = observed_link("port0", 10, "dummy");
    let bridge = observed_link("br0", 11, "bridge");
    let plan = plan_controller_phase(
        &state,
        &snapshot(vec![port.clone(), bridge.clone()]),
    )
    .expect("plan attach");
    assert!(matches!(
        &plan.resources[0].operations[0].operation,
        NetworkOperation::SetController {
            port: attached,
            controller: Some(controller),
        } if *attached == port.id && *controller == bridge.id
    ));

    let mut attached_port = port;
    attached_port.controller = Some(bridge.id);
    let plan = plan_controller_phase(
        &state,
        &snapshot(vec![attached_port.clone(), bridge]),
    )
    .expect("plan no-op");
    assert!(plan.is_empty());

    let mut empty = state;
    empty.virtual_links[0].config = VirtualLinkConfig::Bridge {
        ports: Vec::new(),
        options: BridgeOptions::default(),
    };
    let plan = plan_controller_phase(
        &empty,
        &snapshot(vec![attached_port, observed_link("br0", 11, "bridge")]),
    )
    .expect("plan detach");
    assert!(matches!(
        &plan.resources[0].operations[0].operation,
        NetworkOperation::SetController {
            controller: None,
            ..
        }
    ));
}

#[test]
fn virtual_link_desired_requires_matching_profile_name_selector() {
    let desired = VirtualLinkDesired {
        profile: "br0".to_owned(),
        config: VirtualLinkConfig::Bridge {
            ports: Vec::new(),
            options: BridgeOptions::default(),
        },
    };
    let mut state = DesiredState::empty();
    state.virtual_links.push(desired);
    assert!(state.validate().is_err());

    let mut state = minimal_bridge_state();
    state.profiles[0].selector =
        LinkSelector::PermanentMac("02:00:00:00:00:01".to_owned());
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
        "profiles": [
            {"id": "base", "selector": {"kind": "name", "value": "base0"}, "kind": "dummy", "up": true},
            {"id": "vlan", "selector": {"kind": "name", "value": "vlan10"}, "kind": "vlan", "up": true},
            {"id": "ipvlan", "selector": {"kind": "name", "value": "ipvl0"}, "kind": "ipvlan", "up": true},
            {"id": "vrf", "selector": {"kind": "name", "value": "vrf10"}, "kind": "vrf", "up": true},
            {"id": "vxlan", "selector": {"kind": "name", "value": "vxlan10"}, "kind": "vxlan", "up": true},
            {"id": "wg", "selector": {"kind": "name", "value": "wg0"}, "kind": "wireguard", "up": true}
        ],
        "virtual_links": [
            {"profile": "vxlan", "type": "vxlan", "id": 100, "parent": "base", "learning": true},
            {"profile": "vlan", "type": "vlan", "id": 10, "parent": "base"},
            {"profile": "base", "type": "dummy"},
            {"profile": "vrf", "type": "vrf", "table": 100},
            {"profile": "ipvlan", "type": "ipvlan", "parent": "base", "mode": "l3"},
            {"profile": "wg", "type": "wireguard", "private_key": key, "listen_port": 51820,
             "peers": [{"public_key": peer_key, "allowed_ips": [{"address": "10.0.0.0", "prefix_len": 24}], "endpoint": "192.0.2.1:51820"}]}
        ]
    }));
    state.validate().expect("valid virtual L3 graph");
    let order = virtual_link_order(&state).expect("order");
    let base = order
        .iter()
        .position(|link| link.profile == "base")
        .unwrap();
    for profile in ["vlan", "ipvlan", "vxlan"] {
        assert!(
            order
                .iter()
                .position(|link| link.profile == profile)
                .unwrap()
                > base
        );
    }
    let redacted = state.redacted();
    let encoded = serde_json::to_string(&redacted).expect("serialize");
    assert!(!encoded.contains(&wireguard_key(7)));
    assert!(encoded.contains("[redacted]"));

    let mut invalid = state.clone();
    invalid.virtual_links[1].config = VirtualLinkConfig::Vlan {
        id: 0,
        parent: "base".to_owned(),
    };
    assert!(invalid.validate().is_err());

    let mut invalid = state;
    invalid.virtual_links[5].config = VirtualLinkConfig::WireGuard {
        private_key: crate::WireguardSecret::new(wireguard_key(7))
            .expect("key"),
        listen_port: Some(51820),
        fwmark: None,
        peers: vec![crate::WireguardPeer {
            public_key: "not-a-key".to_owned(),
            preshared_key: None,
            endpoint: None,
            allowed_ips: Vec::new(),
            persistent_keepalive: None,
        }],
    };
    assert!(invalid.validate().is_err());
}

#[test]
fn macsec_configuration_is_validated_and_redacted() {
    let cak = "00".repeat(16);
    let state = state(json!({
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
            "cak": cak,
            "ckn": "6c6162",
            "key_server_priority": 10,
            "can_be_key_server": true,
            "replay_window": 32,
            "encrypt": true
        }]
    }));
    state.validate().expect("valid MACsec configuration");
    let encoded = serde_json::to_string(&state).expect("serialize");
    assert!(encoded.contains(&cak));
    let redacted = state.redacted();
    let encoded = serde_json::to_string(&redacted).expect("serialize");
    assert!(!encoded.contains(&cak));
    assert!(encoded.contains("[redacted]"));

    let mut invalid = state.clone();
    invalid.virtual_links[0].config = serde_json::from_value(json!({
        "type": "macsec",
        "parent": "base",
        "cak": "00",
        "ckn": "6c6162"
    }))
    .expect("deserialize invalid CAK");
    assert!(invalid.validate().is_err());
}

#[test]
fn macsec_rejects_invalid_keys_and_missing_parent() {
    let cak = "00".repeat(16);
    let with_link = |virtual_link: serde_json::Value| {
        state(json!({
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
            "virtual_links": [virtual_link]
        }))
    };
    let valid = json!({
        "profile": "macsec0",
        "type": "macsec",
        "parent": "base",
        "cak": cak,
        "ckn": "6c6162"
    });

    for (name, update) in [
        ("short CAK", json!({"cak": "0011"})),
        ("non-hex CAK", json!({"cak": "zz".repeat(16)})),
        ("empty CKN", json!({"ckn": ""})),
        ("non-hex CKN", json!({"ckn": "zz"})),
        ("long CKN", json!({"ckn": "11".repeat(33)})),
        ("empty parent", json!({"parent": ""})),
        ("control parent", json!({"parent": "base\n"})),
        ("invalid interface", json!({"macsec_iface": "bad name"})),
    ] {
        let mut virtual_link = valid.clone();
        let object = virtual_link.as_object_mut().expect("object");
        object.extend(update.as_object().expect("object").clone());
        let error = with_link(virtual_link)
            .validate()
            .expect_err(&format!("{name} must fail"));
        assert_eq!(error.code(), crate::ErrorCode::InvalidRequest, "{name}");
    }

    let mut missing_parent = valid;
    missing_parent["parent"] = json!("absent");
    let error = with_link(missing_parent)
        .validate()
        .expect_err("missing parent must fail");
    assert_eq!(error.code(), crate::ErrorCode::InvalidRequest);

    let missing_config = state(json!({
        "version": 1,
        "profiles": [{
            "id": "macsec0",
            "selector": {"kind": "name", "value": "macsec0"},
            "kind": "macsec",
            "up": true
        }]
    }));
    let error = missing_config
        .validate()
        .expect_err("MACsec profile without link configuration must fail");
    assert_eq!(error.code(), crate::ErrorCode::InvalidRequest);
}
