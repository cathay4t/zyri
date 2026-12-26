// SPDX-License-Identifier: Apache-2.0

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    process::{Command, ExitStatus},
    time::{Duration, Instant},
};

use rstest::rstest;
use zyri::{
    BaseInterface, DummyInterface, Interface, InterfaceState, IpVlanConfig,
    IpVlanInterface, IpVlanMode, LinkId, ManagedVirtualLink, NetworkOperation,
    VlanConfig, VlanInterface, VlanProtocol, VlanQosMapping,
    VlanRegistrationProtocol, VrfConfig, VrfInterface, VxlanConfig,
    VxlanInterface, WireguardConfig, WireguardInterface, WireguardIpAddress,
    WireguardPeerConfig,
};
use zyri_integ_tests::support::{NetworkNamespace, netns};
use zyri_netconf::NetworkExecutor;

const PRIVATE_KEY: &str = "6LTHiAM4vgKEgi5vm30f/EBIEWFDmySkTc9EWCcIqEs=";
const PEER_KEY: &str = "8bdQrVLqiw3ZoHCucNh1YfH0iCWuyStniRr8t7H24Fk=";

fn base_iface(name: &str) -> BaseInterface {
    BaseInterface {
        name: name.to_owned(),
        state: InterfaceState::Up,
        ..BaseInterface::default()
    }
}

fn link(
    name: &str,
    parent: Option<&str>,
    interface: Interface,
) -> ManagedVirtualLink {
    ManagedVirtualLink {
        profile: name.to_owned(),
        name: name.to_owned(),
        parent: parent.map(ToOwned::to_owned),
        interface,
    }
}

#[rstest]
fn virtual_l3_and_wireguard_are_created_and_configured(
    netns: NetworkNamespace,
) {
    netns.run(
        "virtual_l3_and_wireguard_are_created_and_configured",
        || {
            let executor = NetworkExecutor::new();
            let deadline = || Instant::now() + Duration::from_secs(5);
            let base = link(
                "m07base",
                None,
                Interface::Dummy(DummyInterface {
                    base: base_iface("m07base"),
                }),
            );
            let vlan = link(
                "m07vlan",
                Some("m07base"),
                Interface::Vlan(VlanInterface {
                    base: base_iface("m07vlan"),
                    vlan: Some(VlanConfig {
                        id: Some(10),
                        base_iface: Some("base".to_owned()),
                        ..VlanConfig::default()
                    }),
                }),
            );
            let ipvlan = link(
                "m07ipvlan",
                Some("m07base"),
                Interface::IpVlan(IpVlanInterface {
                    base: base_iface("m07ipvlan"),
                    ipvlan: Some(IpVlanConfig {
                        base_iface: Some("base".to_owned()),
                        mode: IpVlanMode::L3,
                    }),
                }),
            );
            let vrf = link(
                "m07vrf",
                None,
                Interface::Vrf(VrfInterface {
                    base: base_iface("m07vrf"),
                    vrf: Some(VrfConfig { table_id: 100 }),
                }),
            );
            let vxlan = link(
                "m07vxlan",
                Some("m07base"),
                Interface::Vxlan(VxlanInterface {
                    base: base_iface("m07vxlan"),
                    vxlan: Some(VxlanConfig {
                        id: Some(100),
                        base_iface: Some("base".to_owned()),
                        local: None,
                        remote: None,
                        destination_port: Some(4789),
                        learning: Some(true),
                        ..VxlanConfig::default()
                    }),
                }),
            );
            let wireguard = link(
                "m07wg",
                None,
                Interface::Wireguard(WireguardInterface {
                    base: base_iface("m07wg"),
                    wireguard: Some(WireguardConfig {
                        public_key: None,
                        private_key: Some(PRIVATE_KEY.to_owned()),
                        listen_port: Some(51820),
                        fwmark: None,
                        peers: Some(vec![WireguardPeerConfig {
                            public_key: PEER_KEY.to_owned(),
                            preshared_key: None,
                            endpoint: Some(SocketAddr::new(
                                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                                51820,
                            )),
                            allowed_ips: Some(vec![WireguardIpAddress {
                                ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
                                prefix_length: 24,
                            }]),
                            persistent_keepalive: Some(25),
                            last_handshake: None,
                            rx_bytes: None,
                            tx_bytes: None,
                            protocol_version: None,
                        }]),
                    }),
                }),
            );
            for item in [&base, &vrf, &vlan, &ipvlan, &vxlan, &wireguard] {
                executor
                    .execute(
                        &NetworkOperation::CreateVirtualLink(item.clone()),
                        deadline(),
                    )
                    .unwrap_or_else(|error| {
                        panic!("create {}: {error}", item.name)
                    });
            }
            for name in [
                "m07base",
                "m07vlan",
                "m07ipvlan",
                "m07vrf",
                "m07vxlan",
                "m07wg",
            ] {
                assert!(ip_show(name), "missing {name}");
            }
            let wg_link = LinkId::new(ifindex("m07wg"));
            executor
                .execute(
                    &NetworkOperation::SetWireguard {
                        link: wg_link,
                        interface: wireguard.interface.clone(),
                    },
                    deadline(),
                )
                .expect("set WireGuard configuration");

            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            runtime.block_on(async {
                let (connection, handle, _) = nl_wireguard::new_connection()
                    .expect("WireGuard connection");
                tokio::spawn(connection);
                let config =
                    handle.get_by_name("m07wg").await.expect("WireGuard query");
                assert_eq!(config.listen_port, Some(51820));
                assert_eq!(config.private_key.as_deref(), Some(PRIVATE_KEY));
                assert_eq!(config.peers.as_ref().map(Vec::len), Some(1));
                assert_eq!(
                    config.peers.as_ref().unwrap()[0].public_key.as_deref(),
                    Some(PEER_KEY)
                );
            });

            for item in [&wireguard, &vxlan, &vrf, &ipvlan, &vlan, &base] {
                executor
                    .execute(
                        &NetworkOperation::DeleteVirtualLink(item.clone()),
                        deadline(),
                    )
                    .unwrap_or_else(|error| {
                        panic!("delete {}: {error}", item.name)
                    });
            }
        },
    );
}

#[rstest]
fn vlan_options_are_applied_to_kernel(netns: NetworkNamespace) {
    netns.run("vlan_options_are_applied_to_kernel", || {
        let executor = NetworkExecutor::new();
        let deadline = || Instant::now() + Duration::from_secs(5);
        let base = link(
            "m07vbase",
            None,
            Interface::Dummy(DummyInterface {
                base: base_iface("m07vbase"),
            }),
        );
        let vlan = link(
            "m07vlan",
            Some("m07vbase"),
            Interface::Vlan(VlanInterface {
                base: base_iface("m07vlan"),
                vlan: Some(VlanConfig {
                    base_iface: Some("m07vbase".to_owned()),
                    id: Some(100),
                    protocol: Some(VlanProtocol::Ieee8021Ad),
                    registration_protocol: Some(VlanRegistrationProtocol::Gvrp),
                    reorder_headers: Some(false),
                    loose_binding: Some(true),
                    bridge_binding: Some(true),
                    ingress_qos_map: Some(vec![
                        VlanQosMapping { from: 2, to: 4 },
                        VlanQosMapping { from: 3, to: 5 },
                    ]),
                    egress_qos_map: Some(vec![
                        VlanQosMapping { from: 1, to: 2 },
                        VlanQosMapping { from: 3, to: 6 },
                    ]),
                }),
            }),
        );
        for item in [&base, &vlan] {
            executor
                .execute(
                    &NetworkOperation::CreateVirtualLink(item.clone()),
                    deadline(),
                )
                .unwrap_or_else(|error| {
                    panic!("create {}: {error}", item.name)
                });
        }
        let json = link_json("m07vlan");
        let details = &json["linkinfo"]["info_data"];
        assert_eq!(details["id"], 100);
        assert_eq!(details["protocol"], "802.1ad");
        let flags = details["flags"]
            .as_array()
            .expect("VLAN flags")
            .iter()
            .map(|flag| flag.as_str().expect("flag name"))
            .collect::<Vec<_>>();
        assert!(flags.contains(&"GVRP"), "{flags:?}");
        assert!(flags.contains(&"LOOSE_BINDING"), "{flags:?}");
        assert!(flags.contains(&"BRIDGE_BINDING"), "{flags:?}");
        assert!(!flags.contains(&"REORDER_HDR"), "{flags:?}");
        assert_eq!(qos_entries(&details["ingress_qos"]), vec![(2, 4), (3, 5)]);
        assert_eq!(qos_entries(&details["egress_qos"]), vec![(1, 2), (3, 6)]);

        for item in [&vlan, &base] {
            executor
                .execute(
                    &NetworkOperation::DeleteVirtualLink(item.clone()),
                    deadline(),
                )
                .unwrap_or_else(|error| {
                    panic!("delete {}: {error}", item.name)
                });
        }
    });
}

#[rstest]
fn vxlan_options_are_applied_to_kernel(netns: NetworkNamespace) {
    netns.run("vxlan_options_are_applied_to_kernel", || {
        let executor = NetworkExecutor::new();
        let deadline = || Instant::now() + Duration::from_secs(5);
        let base = link(
            "m07vbase",
            None,
            Interface::Dummy(DummyInterface {
                base: base_iface("m07vbase"),
            }),
        );
        let full = link(
            "m07vxlan",
            Some("m07vbase"),
            Interface::Vxlan(VxlanInterface {
                base: base_iface("m07vxlan"),
                vxlan: Some(VxlanConfig {
                    id: Some(100),
                    base_iface: Some("m07vbase".to_owned()),
                    remote: Some("198.51.100.10".parse().expect("remote")),
                    local: Some("192.0.2.10".parse().expect("local")),
                    destination_port: Some(4790),
                    learning: Some(false),
                    ttl: Some(16),
                    tos: Some(24),
                    ageing: Some(300),
                    max_address: Some(512),
                    src_port_min: Some(1000),
                    src_port_max: Some(2000),
                    proxy: Some(true),
                    rsc: Some(true),
                    l2miss: Some(true),
                    l3miss: Some(true),
                    udp_check_sum: Some(true),
                    udp6_zero_check_sum_tx: Some(true),
                    udp6_zero_check_sum_rx: Some(true),
                    remote_check_sum_tx: Some(true),
                    remote_check_sum_rx: Some(true),
                    gbp: Some(true),
                    remote_check_sum_no_partial: Some(true),
                    collect_metadata: Some(false),
                    ttl_inherit: Some(true),
                    ..VxlanConfig::default()
                }),
            }),
        );
        let ipv6 = link(
            "m07vxlan6",
            Some("m07vbase"),
            Interface::Vxlan(VxlanInterface {
                base: base_iface("m07vxlan6"),
                vxlan: Some(VxlanConfig {
                    id: Some(101),
                    base_iface: Some("m07vbase".to_owned()),
                    remote: Some("2001:db8::1".parse().expect("remote")),
                    local: Some("2001:db8::2".parse().expect("local")),
                    destination_port: Some(4788),
                    ttl: Some(16),
                    label: Some(12345),
                    ..VxlanConfig::default()
                }),
            }),
        );
        let gpe = link(
            "m07vxlangpe",
            Some("m07vbase"),
            Interface::Vxlan(VxlanInterface {
                base: base_iface("m07vxlangpe"),
                vxlan: Some(VxlanConfig {
                    id: Some(0),
                    base_iface: Some("m07vbase".to_owned()),
                    destination_port: Some(4787),
                    learning: Some(false),
                    udp_check_sum: Some(false),
                    collect_metadata: Some(true),
                    gpe: Some(true),
                    ..VxlanConfig::default()
                }),
            }),
        );
        let defaults = link(
            "m07vxlandefault",
            Some("m07vbase"),
            Interface::Vxlan(VxlanInterface {
                base: base_iface("m07vxlandefault"),
                vxlan: Some(VxlanConfig {
                    id: Some(102),
                    base_iface: Some("m07vbase".to_owned()),
                    ..VxlanConfig::default()
                }),
            }),
        );
        for item in [&base, &full, &ipv6, &gpe, &defaults] {
            executor
                .execute(
                    &NetworkOperation::CreateVirtualLink(item.clone()),
                    deadline(),
                )
                .unwrap_or_else(|error| {
                    panic!("create {}: {error}", item.name)
                });
        }

        let details = &link_json("m07vxlan")["linkinfo"]["info_data"];
        assert_eq!(details["id"], 100);
        assert_eq!(details["remote"], "198.51.100.10");
        assert_eq!(details["local"], "192.0.2.10");
        assert_eq!(details["port"], 4790);
        assert_eq!(details["learning"], false);
        assert_eq!(details["tos"], "0x18");
        assert_eq!(details["ageing"], 300);
        assert_eq!(details["limit"], 512);
        assert_eq!(details["port_range"]["low"], 1000);
        assert_eq!(details["port_range"]["high"], 2000);
        assert_eq!(details["proxy"], true);
        assert_eq!(details["rsc"], true);
        assert_eq!(details["l2miss"], true);
        assert_eq!(details["l3miss"], true);
        assert_eq!(details["udp_csum"], true);
        assert_eq!(details["udp_zero_csum6_tx"], true);
        assert_eq!(details["udp_zero_csum6_rx"], true);
        assert_eq!(details["remcsum_tx"], true);
        assert_eq!(details["remcsum_rx"], true);
        assert!(
            details
                .as_object()
                .is_some_and(|data| data.contains_key("gbp")),
            "missing GBP flag: {details}"
        );

        let details = &link_json("m07vxlan6")["linkinfo"]["info_data"];
        assert_eq!(details["id"], 101);
        assert_eq!(details["remote6"], "2001:db8::1");
        assert_eq!(details["local6"], "2001:db8::2");
        assert_eq!(details["port"], 4788);
        assert_eq!(details["ttl"], 16);
        assert_eq!(details["label"], "0x3039");

        let details = &link_json("m07vxlangpe")["linkinfo"]["info_data"];
        assert_eq!(details["id"], 0);
        assert_eq!(details["port"], 4787);
        assert_eq!(details["learning"], false);
        assert_eq!(details["udp_csum"], false);
        assert_eq!(details["external"], true);
        assert!(
            details
                .as_object()
                .is_some_and(|data| data.contains_key("gpe")),
            "missing GPE flag: {details}"
        );

        let details = &link_json("m07vxlandefault")["linkinfo"]["info_data"];
        assert_eq!(details["id"], 102);
        assert_eq!(details["port"], 4789);
        assert_eq!(details["learning"], true);

        for item in [&defaults, &gpe, &ipv6, &full, &base] {
            executor
                .execute(
                    &NetworkOperation::DeleteVirtualLink(item.clone()),
                    deadline(),
                )
                .unwrap_or_else(|error| {
                    panic!("delete {}: {error}", item.name)
                });
        }
    });
}

fn link_json(name: &str) -> serde_json::Value {
    let output = Command::new("ip")
        .args(["-d", "-j", "link", "show", "dev", name])
        .output()
        .expect("run ip -d -j link show");
    assert_output_success(output.status, "ip", &["-d", "-j", "link", name]);
    let value: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse ip JSON");
    value[0].clone()
}

fn qos_entries(value: &serde_json::Value) -> Vec<(u64, u64)> {
    value
        .as_array()
        .expect("QoS entries")
        .iter()
        .map(|entry| {
            (
                entry["from"].as_u64().expect("QoS from"),
                entry["to"].as_u64().expect("QoS to"),
            )
        })
        .collect()
}

fn ip_show(name: &str) -> bool {
    Command::new("ip")
        .args(["link", "show", "dev", name])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .expect("run ip")
        .success()
}

fn ifindex(name: &str) -> u32 {
    let output = Command::new("ip")
        .args(["-o", "link", "show", "dev", name])
        .output()
        .expect("run ip");
    assert_output_success(output.status, "ip", &["link", name]);
    String::from_utf8_lossy(&output.stdout)
        .split_once(':')
        .expect("ifindex separator")
        .0
        .trim()
        .parse()
        .expect("parse ifindex")
}

fn assert_output_success(
    status: ExitStatus,
    program: &str,
    arguments: &[&str],
) {
    assert!(
        status.success(),
        "{program} {arguments:?} failed with {status}"
    );
}
