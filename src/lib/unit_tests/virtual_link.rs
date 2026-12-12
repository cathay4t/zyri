// SPDX-License-Identifier: Apache-2.0

use serde_json::json;

use super::{
    InterfaceKind, VirtualLinkBondMode, VirtualLinkBondOptions,
    VirtualLinkConfig,
};
use crate::{
    Interface, NetworkState,
    engine::{
        NetworkOperation, ResourceLeaseKey, plan_boot_virtual_link_phase,
        plan_controller_phase, plan_virtual_link_phase,
        virtual_links::virtual_link_order,
    },
    tests::support::live_interface,
};

const PRIVATE_KEY: &str = "6LTHiAM4vgKEgi5vm30f/EBIEWFDmySkTc9EWCcIqEs=";

fn state(value: serde_json::Value) -> NetworkState {
    serde_json::from_value(value).expect("valid state")
}

fn observed_link(name: &str, ifindex: u32, kind: &str) -> Interface {
    let kind = match kind {
        "dummy" => InterfaceKind::Dummy,
        "bridge" => InterfaceKind::Bridge,
        "bond" => InterfaceKind::Bond,
        "veth" => InterfaceKind::Veth,
        "vlan" => InterfaceKind::Vlan,
        "wireguard" => InterfaceKind::WireGuard,
        _ => panic!("unsupported test kind {kind}"),
    };
    live_interface(ifindex, name, kind, true)
}

fn snapshot(links: Vec<Interface>) -> NetworkState {
    NetworkState::from_interfaces(links)
}

fn set_bridge_ports(state: &mut NetworkState, profile: &str, ports: Vec<&str>) {
    let interface = state.interfaces.get_mut(profile).expect("bridge profile");
    let Interface::LinuxBridge(bridge) = interface else {
        panic!("{profile} is not a Linux bridge");
    };
    bridge.bridge.as_mut().expect("bridge config").ports = Some(
        ports
            .into_iter()
            .map(|name| crate::BridgePort {
                name: name.to_owned(),
                vlan: None,
                link_aggregation: None,
                external_ids: None,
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

    let config = VirtualLinkConfig::Bond {
        ports: vec!["port0".to_owned()],
        mode: VirtualLinkBondMode::ActiveBackup,
        options: VirtualLinkBondOptions {
            miimon: Some(100),
            ..VirtualLinkBondOptions::default()
        },
    };
    assert_eq!(config.kind(), InterfaceKind::Bond);
    assert!(!config.requires_recreate(&VirtualLinkConfig::Bond {
        ports: vec!["port0".to_owned()],
        mode: VirtualLinkBondMode::ActiveBackup,
        options: VirtualLinkBondOptions {
            miimon: Some(100),
            ..VirtualLinkBondOptions::default()
        },
    }));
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

    let previous = state.clone();
    let mut observed = snapshot(vec![
        observed_link("port0", 10, "dummy"),
        observed_link("br0", 11, "bridge"),
    ]);
    observed
        .interfaces
        .get_mut("port0")
        .expect("port0")
        .base_mut()
        .controller = Some("br0".to_owned());
    let plan = plan_virtual_link_phase(&state, Some(&previous), &observed)
        .expect("plan unchanged");
    assert!(plan.is_empty());

    let mut desired = previous.clone();
    set_bridge_ports(&mut desired, "br0", Vec::new());
    desired.interfaces.remove("port0");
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
fn boot_link_phase_creates_only_up_auto_connect_virtual_links() {
    let desired = state(json!({
        "version": 1,
        "interfaces": [
            {
                "name": "cn",
                "type": "wireguard",
                "state": "up",
                "auto-connect": true,
                "wireguard": {"private-key": PRIVATE_KEY}
            },
            {
                "name": "manual",
                "type": "wireguard",
                "state": "up",
                "auto-connect": false,
                "wireguard": {"private-key": PRIVATE_KEY}
            },
            {
                "name": "downlink",
                "type": "wireguard",
                "state": "down",
                "auto-connect": true,
                "wireguard": {"private-key": PRIVATE_KEY}
            }
        ]
    }));
    let plan = plan_boot_virtual_link_phase(&desired, &snapshot(Vec::new()))
        .expect("plan boot virtual links");
    let operations = plan
        .resources
        .iter()
        .flat_map(|resource| &resource.operations)
        .map(|planned| &planned.operation)
        .collect::<Vec<_>>();
    assert_eq!(operations.len(), 1);
    assert!(matches!(
        operations[0],
        NetworkOperation::CreateVirtualLink(link) if link.name == "cn"
    ));
    assert_eq!(plan.resources[0].lease, ResourceLeaseKey::VirtualLinks);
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
        } if *attached == port.link_id() && *controller == bridge.link_id()
    ));

    let mut attached_port = port;
    attached_port.base_mut().controller = Some(bridge.name().to_owned());
    let plan = plan_controller_phase(
        &state,
        &snapshot(vec![attached_port.clone(), bridge]),
    )
    .expect("plan no-op");
    assert!(plan.is_empty());

    let mut empty = state;
    set_bridge_ports(&mut empty, "br0", Vec::new());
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
fn virtual_link_requires_matching_profile_name_selector() {
    let mut state = NetworkState::empty();
    state.interfaces.push(Interface::LinuxBridge(
        crate::LinuxBridgeInterface {
            base: crate::BaseInterface {
                name: "br0".to_owned(),
                state: crate::InterfaceState::Up,
                ..crate::BaseInterface::default()
            },
            bridge: Some(crate::BridgeConfig {
                ports: Some(vec![crate::BridgePort {
                    name: "missing".to_owned(),
                    vlan: None,
                    link_aggregation: None,
                    external_ids: None,
                }]),
                ..crate::BridgeConfig::default()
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
    assert!(encoded.contains(crate::REDACTED_WIREGUARD_SECRET));

    let mut invalid = state.clone();
    let Interface::Vlan(vlan) = invalid.interfaces.get_mut("vlan").unwrap()
    else {
        panic!("vlan");
    };
    vlan.vlan.as_mut().unwrap().id = 0;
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
