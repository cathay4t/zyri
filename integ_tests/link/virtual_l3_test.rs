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
    VlanConfig, VlanInterface, VrfConfig, VrfInterface, VxlanConfig,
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
                        id: 100,
                        base_iface: Some("base".to_owned()),
                        local: None,
                        remote: None,
                        dstport: Some(4789),
                        learning: Some(true),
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
