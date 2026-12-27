// SPDX-License-Identifier: Apache-2.0

use zyri::{
    ApplyDelta, Interface, InterfaceKind, InterfaceLinkState,
    MergedNetworkState, NetworkExpectation, NetworkOperation, NetworkState,
    ResourceLeaseKey,
};

use super::{
    plan_boot_virtual_link_phase, plan_bridge_phase, plan_controller_phase,
    plan_virtual_link_phase, plan_wireguard_phase, virtual_link_order,
};
use crate::test_support::{live_interface, running_state};

const PRIVATE_KEY: &str = "6LTHiAM4vgKEgi5vm30f/EBIEWFDmySkTc9EWCcIqEs=";
const PEER_KEY: &str = "8bdQrVLqiw3ZoHCucNh1YfH0iCWuyStniRr8t7H24Fk=";
const PRESHARED_KEY: &str = "TqIkTsTSxWJ1vSnhUW2oXFAtB5l9hRFWdgn2BrKX3ik=";

#[test]
fn wireguard_phase_applies_every_received_configuration() {
    let desired = NetworkState::from_interfaces(vec![
        serde_json::from_value(serde_json::json!({
            "name": "wg0",
            "profile-name": "wg-manual",
            "type": "wireguard",
            "state": "up",
            "wireguard": {
                "private-key": PRIVATE_KEY,
                "listen-port": 51820,
                "peers": [{
                    "public-key": PEER_KEY,
                    "endpoint": "192.0.2.1:51820",
                    "allowed-ips": [{
                        "ip": "10.200.0.0",
                        "prefix-length": 24
                    }]
                }]
            }
        }))
        .expect("desired WireGuard interface"),
    ]);
    let observed = running_state(vec![live_interface(
        42,
        "wg0",
        InterfaceKind::WireGuard,
        true,
    )]);

    let plan = plan_wireguard_phase(
        &desired,
        &ApplyDelta::new(desired.clone()),
        Some(&desired),
        &observed,
    )
    .expect("plan WireGuard phase");
    let operations = plan
        .resources
        .iter()
        .flat_map(|resource| &resource.operations)
        .collect::<Vec<_>>();
    assert_eq!(operations.len(), 1);
    assert!(matches!(
        operations[0].operation,
        NetworkOperation::SetWireguard { .. }
    ));
}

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
            .map(|name| zyri::LinuxBridgePortConfig {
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
    state(serde_json::json!({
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
fn dependency_order_creates_ports_before_controllers() {
    let state = minimal_bridge_state();
    let order = virtual_link_order(&state).expect("ordered");
    assert_eq!(order[0].profile_id(), "port0");
    assert_eq!(order[1].profile_id(), "br0");
}

#[test]
fn hsr_link_phase_creates_ports_before_hsr_and_copies_port_mac() {
    let desired = state(serde_json::json!({
        "version": 1,
        "interfaces": [
            {
                "name": "port1",
                "type": "dummy",
                "state": "up",
                "mac-address": "02:00:00:00:00:01"
            },
            {"name": "port2", "type": "dummy", "state": "up"},
            {
                "name": "hsr0",
                "type": "hsr",
                "state": "up",
                "hsr": {
                    "port1": "port1",
                    "port2": "port2",
                    "multicast-spec": 40,
                    "protocol": "prp"
                }
            }
        ]
    }));
    let plan = plan_virtual_link_phase(&desired, None, &snapshot(Vec::new()))
        .expect("plan HSR create");
    let operations = plan
        .resources
        .iter()
        .flat_map(|resource| &resource.operations)
        .map(|planned| &planned.operation)
        .collect::<Vec<_>>();
    assert_eq!(operations.len(), 3);
    assert!(matches!(
        operations[0],
        NetworkOperation::CreateVirtualLink(link) if link.name == "port1"
    ));
    assert!(matches!(
        operations[1],
        NetworkOperation::CreateVirtualLink(link) if link.name == "port2"
    ));
    assert!(matches!(
        operations[2],
        NetworkOperation::CreateVirtualLink(link)
            if link.name == "hsr0"
                && link.interface.base().mac_address.as_deref()
                    == Some("02:00:00:00:00:01")
    ));
}

#[test]
fn ip_tunnel_link_phase_creates_base_before_tunnel() {
    let desired = state(serde_json::json!({
        "version": 1,
        "interfaces": [
            {"name": "base0", "type": "dummy", "state": "up"},
            {
                "name": "ip_tun0",
                "type": "ip-tunnel",
                "state": "up",
                "ip-tunnel": {
                    "mode": "ipip",
                    "base-iface": "base0",
                    "local": "192.0.2.1",
                    "remote": "192.0.2.2"
                }
            }
        ]
    }));
    let plan = plan_virtual_link_phase(&desired, None, &snapshot(Vec::new()))
        .expect("plan IP tunnel create");
    let operations = plan
        .resources
        .iter()
        .flat_map(|resource| &resource.operations)
        .map(|planned| &planned.operation)
        .collect::<Vec<_>>();
    assert_eq!(operations.len(), 2);
    assert!(matches!(
        operations[0],
        NetworkOperation::CreateVirtualLink(link) if link.name == "base0"
    ));
    assert!(matches!(
        operations[1],
        NetworkOperation::CreateVirtualLink(link)
            if link.name == "ip_tun0"
                && link.parent.as_deref() == Some("base0")
                && matches!(link.interface, Interface::IpTunnel(_))
    ));

    let no_parent = state(serde_json::json!({
        "version": 1,
        "interfaces": [{
            "name": "ip_tun1",
            "type": "ip-tunnel",
            "state": "up",
            "ip-tunnel": {
                "mode": "ipip",
                "local": "192.0.2.1",
                "remote": "192.0.2.2"
            }
        }]
    }));
    let plan = plan_virtual_link_phase(&no_parent, None, &snapshot(Vec::new()))
        .expect("plan IP tunnel without parent");
    let operations = plan
        .resources
        .iter()
        .flat_map(|resource| &resource.operations)
        .map(|planned| &planned.operation)
        .collect::<Vec<_>>();
    assert_eq!(operations.len(), 1);
    assert!(matches!(
        operations[0],
        NetworkOperation::CreateVirtualLink(link)
            if link.name == "ip_tun1" && link.parent.is_none()
    ));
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
    let desired = state(serde_json::json!({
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
fn virtual_link_order_handles_layer3_dependencies() {
    let state = state(serde_json::json!({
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
             "vxlan": {"id": 100, "base-iface": "base", "learning": true}}
        ]
    }));
    let order = virtual_link_order(&state).expect("order");
    let base = order
        .iter()
        .position(|link| link.profile_id() == "base")
        .unwrap();
    for profile in ["vlan", "ipvlan", "vxlan"] {
        assert!(
            order
                .iter()
                .position(|link| link.profile_id() == profile)
                .unwrap()
                > base
        );
    }
}

fn wireguard_desired(mtu: u64) -> Interface {
    serde_json::from_value(serde_json::json!({
        "name": "wg0",
        "profile-name": "wg-manual",
        "type": "wireguard",
        "state": "up",
        "auto-connect": false,
        "mtu": mtu,
        "ipv4": {
            "enabled": true,
            "dhcp": false,
            "address": [{
                "ip": "10.200.0.2",
                "prefix-length": 24
            }]
        },
        "ipv6": {
            "enabled": false
        },
        "wireguard": {
            "private-key": PRIVATE_KEY,
            "listen-port": 51820,
            "peers": [{
                "public-key": PEER_KEY,
                "preshared-key": PRESHARED_KEY,
                "endpoint": "192.0.2.1:51820",
                "persistent-keepalive": 25,
                "allowed-ips": [{
                    "ip": "10.200.0.0",
                    "prefix-length": 24
                }]
            }]
        }
    }))
    .expect("desired WireGuard interface")
}

fn wireguard_observed(
    mtu: u64,
    listen_port: u16,
    with_peer: bool,
) -> Interface {
    let peers = if with_peer {
        serde_json::json!([{
            "public-key": PEER_KEY,
            "preshared-key": PRESHARED_KEY,
            "endpoint": "192.0.2.1:51820",
            "persistent-keepalive": 25,
            "allowed-ips": [{
                "ip": "10.200.0.0",
                "prefix-length": 24
            }],
            "rx-bytes": 0,
            "tx-bytes": 0,
            "protocol-version": 1
        }])
    } else {
        serde_json::json!([])
    };
    let mut interface: Interface = serde_json::from_value(serde_json::json!({
        "name": "wg0",
        "type": "wireguard",
        "state": "up",
        "mtu": mtu,
        "ipv4": {
            "enabled": true,
            "dhcp": false,
            "address": [{
                "ip": "10.200.0.2",
                "prefix-length": 24
            }]
        },
        "ipv6": {
            "enabled": false
        },
        "wireguard": {
            "public-key": "JKossUAjywXuJ2YVcaeD6PaHs+afPmIthDuqEVlspwA=",
            "private-key": PRIVATE_KEY,
            "listen-port": listen_port,
            "peers": peers
        }
    }))
    .expect("observed WireGuard interface");
    interface.hide_secrets();
    interface
}

fn merged_wireguard(
    desired: Interface,
    current: Interface,
) -> MergedNetworkState {
    let saved = NetworkState::from_interfaces(vec![desired.clone()]);
    MergedNetworkState::new(
        NetworkState::from_interfaces(vec![desired]),
        NetworkState::from_interfaces(vec![current]),
        Some(saved),
    )
    .expect("merged WireGuard state")
}

#[test]
fn unchanged_wireguard_section_allows_unrelated_aux_planning() {
    let current = wireguard_observed(1400, 51820, true);
    let observed = NetworkState::from_interfaces(vec![current.clone()]);
    let merged = merged_wireguard(wireguard_desired(1500), current);
    let aux = merged.gen_aux_state();

    let link_plan =
        plan_virtual_link_phase(&aux.desired, aux.previous.as_ref(), &observed)
            .expect("plan virtual links");
    assert!(link_plan.is_empty(), "{link_plan:#?}");
    assert!(
        plan_controller_phase(&aux.desired, &observed)
            .expect("plan controllers")
            .is_empty()
    );
    assert!(
        plan_wireguard_phase(
            &aux.desired,
            &aux.apply,
            aux.previous.as_ref(),
            &observed,
        )
        .expect("plan WireGuard")
        .is_empty()
    );
}

#[test]
fn existing_vlan_and_vxlan_allow_unrelated_aux_planning() {
    let desired: NetworkState = serde_json::from_value(serde_json::json!({
        "version": 1,
        "interfaces": [{
            "name": "eth0",
            "type": "ethernet",
            "state": "up",
            "mtu": 1500
        }, {
            "name": "vlan0",
            "type": "vlan",
            "state": "up",
            "mtu": 1500,
            "vlan": {
                "id": 10,
                "base-iface": "eth0"
            }
        }, {
            "name": "vxlan0",
            "type": "vxlan",
            "state": "up",
            "mtu": 1500,
            "vxlan": {
                "id": 100,
                "base-iface": "eth0",
                "local": "192.0.2.10",
                "remote": "198.51.100.20"
            }
        }]
    }))
    .expect("desired virtual links");
    let mut current = desired.clone();
    for interface in current.interfaces.iter_mut() {
        let base = interface.base_mut();
        base.mtu = Some(1400);
        base.carrier = true;
        base.ifindex = 10;
        base.link_state = Some(InterfaceLinkState::Up);
    }
    let merged = MergedNetworkState::new(
        desired,
        current.clone(),
        Some(current.clone()),
    )
    .expect("merged virtual links");
    let aux = merged.gen_aux_state();
    aux.desired.validate().expect("full auxiliary state");

    let Interface::Vlan(vlan) =
        aux.apply.profile("vlan0").expect("VLAN apply delta")
    else {
        panic!("VLAN apply delta has the wrong type");
    };
    assert!(vlan.vlan.is_none());
    let Interface::Vxlan(vxlan) =
        aux.apply.profile("vxlan0").expect("VXLAN apply delta")
    else {
        panic!("VXLAN apply delta has the wrong type");
    };
    assert!(vxlan.vxlan.is_none());

    assert!(
        plan_virtual_link_phase(&aux.desired, aux.previous.as_ref(), &current,)
            .expect("plan virtual links")
            .is_empty()
    );
    assert!(
        plan_controller_phase(&aux.desired, &current)
            .expect("plan controllers")
            .is_empty()
    );
}

#[test]
fn controller_phase_updates_existing_bond_port_parameters() {
    let desired = state(serde_json::json!({
        "version": 1,
        "interfaces": [
            {
                "name": "bond0",
                "type": "bond",
                "state": "up",
                "bond": {
                    "mode": "active-backup",
                    "ports": [{
                        "name": "port0",
                        "priority": 10,
                        "queue-id": 1
                    }]
                }
            },
            {"name": "port0", "type": "dummy", "state": "up"}
        ]
    }));
    let mut port = observed_link("port0", 10, "dummy");
    port.base_mut().controller = Some("bond0".to_owned());
    let mut bond = observed_link("bond0", 11, "bond");
    let Interface::Bond(bond_interface) = &mut bond else {
        panic!("bond0 is not a bond");
    };
    bond_interface.bond = Some(zyri::BondConfig {
        mode: Some(zyri::BondMode::ActiveBackup),
        ports: Some(vec![zyri::BondPortConfig {
            name: "port0".to_owned(),
            priority: Some(5),
            queue_id: Some(0),
        }]),
        options: None,
    });
    let observed = snapshot(vec![port.clone(), bond.clone()]);

    let port_id = port.link_id();
    let plan = plan_controller_phase(&desired, &observed)
        .expect("plan bond port parameters");
    let operations = plan
        .resources
        .iter()
        .flat_map(|resource| &resource.operations)
        .collect::<Vec<_>>();
    assert_eq!(operations.len(), 1);
    let operation = &operations[0].operation;
    assert!(matches!(
        operation,
        NetworkOperation::SetBondPort {
            port: updated,
            priority: Some(10),
            queue_id: Some(1),
        } if *updated == port_id
    ));
    assert!(!zyri::operation_is_satisfied(operation, &observed));
    assert!(matches!(
        operations[0].inverse(),
        NetworkOperation::SetBondPort {
            port: restored,
            priority: Some(5),
            queue_id: Some(0),
        } if *restored == port_id
    ));
    assert!(plan.resources[0].expectations().iter().any(|expectation| {
        matches!(
            expectation,
            NetworkExpectation::BondPort {
                priority: Some(10),
                queue_id: Some(1),
                ..
            }
        )
    }));

    let mut updated_bond = bond;
    let Interface::Bond(observed_bond) = &mut updated_bond else {
        panic!("bond0 is not a bond");
    };
    observed_bond.bond.as_mut().expect("bond config").ports =
        Some(vec![zyri::BondPortConfig {
            name: "port0".to_owned(),
            priority: Some(10),
            queue_id: Some(1),
        }]);
    let updated = snapshot(vec![port, updated_bond]);
    assert!(zyri::operation_is_satisfied(operation, &updated));
    assert!(
        plan_controller_phase(&desired, &updated)
            .expect("plan unchanged bond port parameters")
            .is_empty()
    );
}

#[test]
fn controller_phase_attaches_new_bond_port_then_sets_parameters() {
    let desired = state(serde_json::json!({
        "version": 1,
        "interfaces": [
            {
                "name": "bond0",
                "type": "bond",
                "state": "up",
                "bond": {
                    "mode": "active-backup",
                    "ports": [{
                        "name": "port0",
                        "priority": 3,
                        "queue-id": 2
                    }]
                }
            },
            {"name": "port0", "type": "dummy", "state": "up"}
        ]
    }));
    let port = observed_link("port0", 10, "dummy");
    let bond = observed_link("bond0", 11, "bond");
    let observed = snapshot(vec![port.clone(), bond]);
    let plan = plan_controller_phase(&desired, &observed)
        .expect("plan bond port attach");
    let operations = plan
        .resources
        .iter()
        .flat_map(|resource| &resource.operations)
        .map(|planned| &planned.operation)
        .collect::<Vec<_>>();
    assert_eq!(operations.len(), 3);
    assert!(matches!(
        operations[0],
        NetworkOperation::SetAdminState {
            link: port_link,
            up: false,
        } if *port_link == port.link_id()
    ));
    assert!(matches!(
        operations[1],
        NetworkOperation::SetController {
            port: attached,
            controller: Some(_),
        } if *attached == port.link_id()
    ));
    assert!(matches!(
        operations[2],
        NetworkOperation::SetBondPort {
            port: attached,
            priority: Some(3),
            queue_id: Some(2),
        } if *attached == port.link_id()
    ));
    assert!(plan.resources[0].expectations().iter().any(|expectation| {
        matches!(
            expectation,
            NetworkExpectation::LinkUp {
                link,
                up: false,
            } if *link == port.link_id()
        )
    }));
}

#[test]
fn link_phase_recreation_keeps_link_kind_expectation_only() {
    let previous = state(serde_json::json!({
        "version": 1,
        "interfaces": [{
            "name": "bond0",
            "type": "bond",
            "state": "up",
            "bond": {
                "mode": "active-backup",
                "options": {"miimon": 100}
            }
        }]
    }));
    let desired = state(serde_json::json!({
        "version": 1,
        "interfaces": [{
            "name": "bond0",
            "type": "bond",
            "state": "up",
            "bond": {
                "mode": "active-backup",
                "options": {"miimon": 200}
            }
        }]
    }));
    let observed = snapshot(vec![observed_link("bond0", 11, "bond")]);
    let plan = plan_virtual_link_phase(&desired, Some(&previous), &observed)
        .expect("plan recreated bond");
    let resource = &plan.resources[0];
    assert_eq!(resource.operations.len(), 2);
    assert!(matches!(
        resource.operations[0].operation,
        NetworkOperation::DeleteVirtualLink(ref link) if link.name == "bond0"
    ));
    assert!(matches!(
        resource.operations[1].operation,
        NetworkOperation::CreateVirtualLink(ref link) if link.name == "bond0"
    ));
    assert!(resource.expectations().iter().all(|expectation| {
        matches!(
            expectation,
            NetworkExpectation::LinkKind { name, .. } if name == "bond0"
        )
    }));
}

#[test]
fn bridge_phase_updates_existing_port_parameters() {
    let desired = state(serde_json::json!({
        "version": 1,
        "interfaces": [
            {
                "name": "br0",
                "type": "linux-bridge",
                "state": "up",
                "bridge": {
                    "ports": [{
                        "name": "port0",
                        "stp-hairpin-mode": true,
                        "stp-path-cost": 20,
                        "stp-priority": 10
                    }]
                }
            },
            {"name": "port0", "type": "dummy", "state": "up"}
        ]
    }));
    let mut port = observed_link("port0", 10, "dummy");
    port.base_mut().controller = Some("br0".to_owned());
    let mut bridge = observed_link("br0", 11, "bridge");
    let Interface::LinuxBridge(bridge_interface) = &mut bridge else {
        panic!("br0 is not a bridge");
    };
    bridge_interface.bridge = Some(zyri::LinuxBridgeConfig {
        ports: Some(vec![zyri::LinuxBridgePortConfig {
            name: "port0".to_owned(),
            stp_hairpin_mode: Some(false),
            stp_path_cost: Some(100),
            stp_priority: Some(32),
            vlan: None,
        }]),
        options: None,
        vlan: None,
    });
    let observed = snapshot(vec![port.clone(), bridge.clone()]);

    let port_id = port.link_id();
    let plan = plan_bridge_phase(&desired, &observed)
        .expect("plan bridge port parameters");
    let operations = plan
        .resources
        .iter()
        .flat_map(|resource| &resource.operations)
        .collect::<Vec<_>>();
    assert_eq!(operations.len(), 1);
    let operation = &operations[0].operation;
    assert!(matches!(
        operation,
        NetworkOperation::SetBridgePort {
            port: updated,
            hairpin_mode: Some(true),
            path_cost: Some(20),
            priority: Some(10),
        } if *updated == port_id
    ));
    assert!(!zyri::operation_is_satisfied(operation, &observed));
    assert!(matches!(
        operations[0].inverse(),
        NetworkOperation::SetBridgePort {
            port: restored,
            hairpin_mode: Some(false),
            path_cost: Some(100),
            priority: Some(32),
        } if *restored == port_id
    ));
    assert!(plan.resources[0].expectations().iter().any(|expectation| {
        matches!(
            expectation,
            NetworkExpectation::BridgePort {
                port,
                hairpin_mode: Some(true),
                path_cost: Some(20),
                priority: Some(10),
            } if *port == port_id
        )
    }));

    let mut updated_bridge = bridge;
    let Interface::LinuxBridge(observed_bridge) = &mut updated_bridge else {
        panic!("br0 is not a bridge");
    };
    observed_bridge
        .bridge
        .as_mut()
        .expect("bridge config")
        .ports = Some(vec![zyri::LinuxBridgePortConfig {
        name: "port0".to_owned(),
        stp_hairpin_mode: Some(true),
        stp_path_cost: Some(20),
        stp_priority: Some(10),
        vlan: None,
    }]);
    let updated = snapshot(vec![port, updated_bridge]);
    assert!(zyri::operation_is_satisfied(operation, &updated));
    assert!(
        plan_bridge_phase(&desired, &updated)
            .expect("plan unchanged bridge port parameters")
            .is_empty()
    );
}

#[test]
fn bridge_phase_preserves_unspecified_port_parameters() {
    let desired = minimal_bridge_state();
    let mut port = observed_link("port0", 10, "dummy");
    port.base_mut().controller = Some("br0".to_owned());
    let mut bridge = observed_link("br0", 11, "bridge");
    let Interface::LinuxBridge(bridge_interface) = &mut bridge else {
        panic!("br0 is not a bridge");
    };
    bridge_interface.bridge = Some(zyri::LinuxBridgeConfig {
        ports: Some(vec![zyri::LinuxBridgePortConfig {
            name: "port0".to_owned(),
            stp_hairpin_mode: Some(true),
            stp_path_cost: Some(200),
            stp_priority: Some(20),
            vlan: None,
        }]),
        options: None,
        vlan: None,
    });
    let observed = snapshot(vec![port, bridge]);
    assert!(
        plan_bridge_phase(&desired, &observed)
            .expect("plan bridge without changes")
            .is_empty()
    );
}

#[test]
fn bridge_phase_applies_bridge_and_port_vlan_configuration() {
    let desired = state(serde_json::json!({
        "version": 1,
        "interfaces": [
            {
                "name": "br0",
                "type": "linux-bridge",
                "state": "up",
                "bridge": {
                    "vlan": {"mode": "access", "tag": 400},
                    "ports": [{
                        "name": "port0",
                        "vlan": {
                            "mode": "trunk",
                            "enable-native": true,
                            "tag": 300,
                            "trunk-tags": [
                                {"id": 100},
                                {"id-range": {"min": 200, "max": 290}}
                            ]
                        }
                    }]
                }
            },
            {"name": "port0", "type": "dummy", "state": "up"}
        ]
    }));
    let mut port = observed_link("port0", 10, "dummy");
    port.base_mut().controller = Some("br0".to_owned());
    let mut bridge = observed_link("br0", 11, "bridge");
    let Interface::LinuxBridge(bridge_interface) = &mut bridge else {
        panic!("br0 is not a bridge");
    };
    bridge_interface.bridge = Some(zyri::LinuxBridgeConfig {
        ports: Some(vec![zyri::LinuxBridgePortConfig {
            name: "port0".to_owned(),
            stp_hairpin_mode: Some(false),
            stp_path_cost: Some(100),
            stp_priority: Some(32),
            vlan: None,
        }]),
        options: None,
        vlan: None,
    });
    let observed = snapshot(vec![port.clone(), bridge.clone()]);
    let port_id = port.link_id();
    let bridge_id = bridge.link_id();

    let plan = plan_bridge_phase(&desired, &observed)
        .expect("plan bridge VLAN configuration");
    let operations = plan
        .resources
        .iter()
        .flat_map(|resource| &resource.operations)
        .collect::<Vec<_>>();
    assert_eq!(operations.len(), 2);
    let self_vlan = &operations[0].operation;
    assert!(matches!(
        self_vlan,
        NetworkOperation::SetBridgeVlan {
            link,
            self_entry: true,
            vlan: Some(vlan),
        } if *link == bridge_id
            && vlan.mode == Some(zyri::LinuxBridgeVlanMode::Access)
            && vlan.tag == Some(400)
    ));
    assert!(matches!(
        &operations[0].inverse(),
        NetworkOperation::SetBridgeVlan {
            link,
            self_entry: true,
            vlan: None,
        } if *link == bridge_id
    ));
    let port_vlan = &operations[1].operation;
    assert!(matches!(
        port_vlan,
        NetworkOperation::SetBridgeVlan {
            link,
            self_entry: false,
            vlan: Some(vlan),
        } if *link == port_id
            && vlan.mode == Some(zyri::LinuxBridgeVlanMode::Trunk)
            && vlan.tag == Some(300)
    ));
    assert!(!zyri::operation_is_satisfied(self_vlan, &observed));
    assert!(!zyri::operation_is_satisfied(port_vlan, &observed));
    assert!(plan.resources[0].expectations().iter().any(|expectation| {
        matches!(
            expectation,
            NetworkExpectation::BridgeVlan {
                link,
                self_entry: true,
                vlan: Some(vlan),
            } if *link == bridge_id && vlan.tag == Some(400)
        )
    }));

    let mut updated_bridge = bridge;
    let Interface::LinuxBridge(observed_bridge) = &mut updated_bridge else {
        panic!("br0 is not a bridge");
    };
    let config = observed_bridge.bridge.as_mut().expect("bridge config");
    config.vlan = Some(zyri::LinuxBridgePortVlan {
        mode: Some(zyri::LinuxBridgeVlanMode::Access),
        tag: Some(400),
        ..zyri::LinuxBridgePortVlan::default()
    });
    config.ports.as_mut().expect("ports")[0].vlan =
        Some(zyri::LinuxBridgePortVlan {
            mode: Some(zyri::LinuxBridgeVlanMode::Trunk),
            enable_native: Some(true),
            tag: Some(300),
            trunk_tags: Some(vec![
                zyri::LinuxBridgeVlanTrunkTag::Id(100),
                zyri::LinuxBridgeVlanTrunkTag::IdRange(
                    zyri::LinuxBridgeVlanRange { min: 200, max: 290 },
                ),
            ]),
        });
    let updated = snapshot(vec![port, updated_bridge]);
    assert!(zyri::operation_is_satisfied(self_vlan, &updated));
    assert!(zyri::operation_is_satisfied(port_vlan, &updated));
    assert!(
        plan_bridge_phase(&desired, &updated)
            .expect("plan unchanged bridge VLAN configuration")
            .is_empty()
    );
}

#[test]
fn bridge_phase_removes_vlans_for_empty_config() {
    let desired = state(serde_json::json!({
        "version": 1,
        "interfaces": [
            {
                "name": "br0",
                "type": "linux-bridge",
                "state": "up",
                "bridge": {
                    "vlan": {},
                    "ports": [{"name": "port0", "vlan": {}}]
                }
            },
            {"name": "port0", "type": "dummy", "state": "up"}
        ]
    }));
    let mut port = observed_link("port0", 10, "dummy");
    port.base_mut().controller = Some("br0".to_owned());
    let mut bridge = observed_link("br0", 11, "bridge");
    let Interface::LinuxBridge(bridge_interface) = &mut bridge else {
        panic!("br0 is not a bridge");
    };
    let old_vlan = zyri::LinuxBridgePortVlan {
        mode: Some(zyri::LinuxBridgeVlanMode::Access),
        tag: Some(305),
        ..zyri::LinuxBridgePortVlan::default()
    };
    bridge_interface.bridge = Some(zyri::LinuxBridgeConfig {
        ports: Some(vec![zyri::LinuxBridgePortConfig {
            name: "port0".to_owned(),
            stp_hairpin_mode: Some(false),
            stp_path_cost: Some(100),
            stp_priority: Some(32),
            vlan: Some(old_vlan.clone()),
        }]),
        options: None,
        vlan: Some(old_vlan),
    });
    let observed = snapshot(vec![port, bridge]);
    let plan = plan_bridge_phase(&desired, &observed)
        .expect("plan bridge VLAN removal");
    let operations = plan
        .resources
        .iter()
        .flat_map(|resource| &resource.operations)
        .collect::<Vec<_>>();
    assert_eq!(operations.len(), 2);
    for operation in operations {
        let NetworkOperation::SetBridgeVlan {
            vlan: Some(vlan), ..
        } = &operation.operation
        else {
            panic!("expected SetBridgeVlan operation");
        };
        assert!(vlan.is_empty());
        assert!(matches!(
            operation.inverse(),
            NetworkOperation::SetBridgeVlan {
                vlan: Some(old),
                ..
            } if old.tag == Some(305)
        ));
    }
}
