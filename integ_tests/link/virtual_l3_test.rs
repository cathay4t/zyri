// SPDX-License-Identifier: Apache-2.0

use std::{
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    os::unix::fs::MetadataExt,
    process::{Command, ExitStatus},
    time::{Duration, Instant},
};

use rstest::rstest;
use zyri::{
    InterfaceKind, IpPrefix, IpVlanMode, LinkId, LinkIncarnation,
    NetworkNamespaceId, VirtualLinkConfig, WireguardPeer, WireguardSecret,
    engine::{ManagedVirtualLink, NetworkOperation},
};
use zyri_integ_tests::support::{NetworkNamespace, netns};
use zyri_netconf::linux::NetworkExecutor;

const PRIVATE_KEY: &str = "6LTHiAM4vgKEgi5vm30f/EBIEWFDmySkTc9EWCcIqEs=";
const PEER_KEY: &str = "8bdQrVLqiw3ZoHCucNh1YfH0iCWuyStniRr8t7H24Fk=";

fn link(
    name: &str,
    kind: InterfaceKind,
    parent: Option<&str>,
    config: VirtualLinkConfig,
) -> ManagedVirtualLink {
    ManagedVirtualLink {
        network_namespace: current_namespace(),
        profile: name.to_owned(),
        name: name.to_owned(),
        kind,
        parent: parent.map(ToOwned::to_owned),
        config,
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
                InterfaceKind::Dummy,
                None,
                VirtualLinkConfig::Dummy,
            );
            let vlan = link(
                "m07vlan",
                InterfaceKind::Vlan,
                Some("m07base"),
                VirtualLinkConfig::Vlan {
                    id: 10,
                    parent: "base".to_owned(),
                },
            );
            let ipvlan = link(
                "m07ipvlan",
                InterfaceKind::IpVlan,
                Some("m07base"),
                VirtualLinkConfig::IpVlan {
                    parent: "base".to_owned(),
                    mode: IpVlanMode::L3,
                },
            );
            let vrf = link(
                "m07vrf",
                InterfaceKind::Vrf,
                None,
                VirtualLinkConfig::Vrf { table: 100 },
            );
            let vxlan = link(
                "m07vxlan",
                InterfaceKind::Vxlan,
                Some("m07base"),
                VirtualLinkConfig::Vxlan {
                    id: 100,
                    parent: "base".to_owned(),
                    destination_port: 4789,
                    local: None,
                    remote: None,
                    learning: true,
                },
            );
            let wireguard = link(
                "m07wg",
                InterfaceKind::WireGuard,
                None,
                VirtualLinkConfig::WireGuard {
                    private_key: Some(
                        WireguardSecret::new(PRIVATE_KEY).expect("private key"),
                    ),
                    listen_port: Some(51820),
                    fwmark: None,
                    peers: Some(vec![WireguardPeer {
                        public_key: PEER_KEY.to_owned(),
                        preshared_key: None,
                        endpoint: Some(SocketAddr::new(
                            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                            51820,
                        )),
                        allowed_ips: vec![
                            IpPrefix::new(
                                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
                                24,
                            )
                            .expect("allowed IP"),
                        ],
                        persistent_keepalive: Some(25),
                    }]),
                },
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
            let wg_link = LinkId::new(
                current_namespace(),
                ifindex("m07wg"),
                LinkIncarnation::new(1),
            );
            executor
                .execute(
                    &NetworkOperation::SetWireguard {
                        link: wg_link,
                        config: wireguard.config.clone(),
                    },
                    deadline(),
                )
                .expect("set WireGuard configuration");

            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            runtime.block_on(async {
                let (connection, mut handle, _) =
                    nl_wireguard::new_connection()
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

fn current_namespace() -> NetworkNamespaceId {
    let metadata =
        fs::metadata("/proc/self/ns/net").expect("network namespace");
    NetworkNamespaceId::new(metadata.dev(), metadata.ino())
}
