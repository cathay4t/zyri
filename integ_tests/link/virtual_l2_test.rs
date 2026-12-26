// SPDX-License-Identifier: Apache-2.0

use std::{
    process::{Command, ExitStatus},
    time::{Duration, Instant},
};

use rstest::rstest;
use zyri::{
    BaseInterface, BondConfig, BondInterface, BondMode, BondOptions,
    DummyInterface, Interface, InterfaceState, LinkId, LinuxBridgeConfig,
    LinuxBridgeInterface, LinuxBridgeOptions, LinuxBridgeStpOptions,
    ManagedVirtualLink, NetworkOperation, VethConfig, VethInterface,
};
use zyri_integ_tests::support::{NetworkNamespace, netns};
use zyri_netconf::NetworkExecutor;

fn base(name: &str) -> BaseInterface {
    BaseInterface {
        name: name.to_owned(),
        state: InterfaceState::Up,
        ..BaseInterface::default()
    }
}

fn link(name: &str, interface: Interface) -> ManagedVirtualLink {
    ManagedVirtualLink {
        profile: name.to_owned(),
        name: name.to_owned(),
        parent: None,
        interface,
    }
}

#[rstest]
fn virtual_l2_links_are_created_attached_and_deleted(netns: NetworkNamespace) {
    netns.run("virtual_l2_links_are_created_attached_and_deleted", || {
        let executor = NetworkExecutor::new();
        let deadline = || Instant::now() + Duration::from_secs(3);
        let dummy = link(
            "m06d0",
            Interface::Dummy(DummyInterface {
                base: base("m06d0"),
            }),
        );
        let veth = link(
            "m06v0",
            Interface::Veth(VethInterface {
                base: base("m06v0"),
                veth: Some(VethConfig {
                    peer: "m06v1".to_owned(),
                }),
            }),
        );
        let bridge = link(
            "m06br0",
            Interface::LinuxBridge(LinuxBridgeInterface {
                base: base("m06br0"),
                bridge: Some(LinuxBridgeConfig {
                    ports: None,
                    options: Some(LinuxBridgeOptions {
                        stp: Some(LinuxBridgeStpOptions {
                            enabled: Some(true),
                            ..LinuxBridgeStpOptions::default()
                        }),
                        ..LinuxBridgeOptions::default()
                    }),
                    ..LinuxBridgeConfig::default()
                }),
            }),
        );
        let bond = link(
            "m06b0",
            Interface::Bond(BondInterface {
                base: base("m06b0"),
                bond: Some(BondConfig {
                    mode: Some(BondMode::ActiveBackup),
                    ports: None,
                    options: Some(BondOptions {
                        miimon: Some(100),
                        ..BondOptions::default()
                    }),
                }),
            }),
        );
        for link in [&dummy, &veth, &bridge, &bond] {
            executor
                .execute(
                    &NetworkOperation::CreateVirtualLink(link.clone()),
                    deadline(),
                )
                .unwrap_or_else(|error| {
                    panic!("create {}: {error}", link.name)
                });
            assert!(
                command_output("ip", &["link", "show", "dev", &link.name])
                    .contains(&link.name),
                "missing created link {}",
                link.name
            );
        }
        assert!(
            command_output("ip", &["link", "show", "dev", "m06v1"])
                .contains("m06v1")
        );

        let dummy_id = LinkId::new(ifindex("m06d0"));
        let veth_id = LinkId::new(ifindex("m06v0"));
        let bridge_id = LinkId::new(ifindex("m06br0"));
        let bond_id = LinkId::new(ifindex("m06b0"));
        executor
            .execute(
                &NetworkOperation::SetController {
                    port: dummy_id,
                    controller: Some(bridge_id),
                },
                deadline(),
            )
            .expect("attach bridge port");
        executor
            .execute(
                &NetworkOperation::SetController {
                    port: veth_id,
                    controller: Some(bond_id),
                },
                deadline(),
            )
            .expect("attach bond port");
        assert!(
            command_output("ip", &["-d", "link", "show", "dev", "m06d0"])
                .contains("master m06br0")
        );
        assert!(
            command_output("ip", &["-d", "link", "show", "dev", "m06v0"])
                .contains("master m06b0")
        );
        executor
            .execute(
                &NetworkOperation::SetController {
                    port: dummy_id,
                    controller: None,
                },
                deadline(),
            )
            .expect("detach bridge port");

        for link in [&bond, &bridge, &veth, &dummy] {
            executor
                .execute(
                    &NetworkOperation::DeleteVirtualLink(link.clone()),
                    deadline(),
                )
                .unwrap_or_else(|error| {
                    panic!("delete {}: {error}", link.name)
                });
        }
        assert!(
            !Command::new("ip")
                .args(["link", "show", "dev", "m06v1"])
                .status()
                .expect("show veth peer")
                .success()
        );
    });
}

fn command_output(program: &str, arguments: &[&str]) -> String {
    let output = Command::new(program)
        .args(arguments)
        .output()
        .unwrap_or_else(|error| panic!("run {program} {arguments:?}: {error}"));
    assert_output_success(output.status, program, arguments);
    String::from_utf8_lossy(&output.stdout).into_owned()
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

fn ifindex(name: &str) -> u32 {
    let output = command_output("ip", &["-o", "link", "show", "dev", name]);
    output
        .split_once(':')
        .expect("ifindex separator")
        .0
        .trim()
        .parse()
        .expect("parse ifindex")
}

fn bond_link(
    name: &str,
    mode: BondMode,
    options: Option<BondOptions>,
) -> ManagedVirtualLink {
    link(
        name,
        Interface::Bond(BondInterface {
            base: base(name),
            bond: Some(BondConfig {
                mode: Some(mode),
                ports: None,
                options,
            }),
        }),
    )
}

fn link_info(name: &str) -> serde_json::Value {
    let output =
        command_output("ip", &["-d", "-j", "link", "show", "dev", name]);
    let value: serde_json::Value =
        serde_json::from_str(&output).expect("parse ip JSON");
    value[0]["linkinfo"].clone()
}

fn link_details(name: &str) -> serde_json::Value {
    link_info(name)["info_data"].clone()
}

#[rstest]
fn bond_options_are_applied_to_kernel(netns: NetworkNamespace) {
    netns.run("bond_options_are_applied_to_kernel", || {
        let executor = NetworkExecutor::new();
        let deadline = || Instant::now() + Duration::from_secs(3);
        for name in ["m06p0", "m06p1"] {
            executor
                .execute(
                    &NetworkOperation::CreateVirtualLink(link(
                        name,
                        Interface::Dummy(DummyInterface { base: base(name) }),
                    )),
                    deadline(),
                )
                .expect("create dummy port");
        }

        let lacp = bond_link(
            "m06lacp",
            BondMode::Lacp,
            Some(BondOptions {
                miimon: Some(100),
                updelay: Some(100),
                downdelay: Some(100),
                peer_notif_delay: Some(100),
                use_carrier: Some(true),
                lacp_rate: Some(zyri::BondLacpRate::Fast),
                lacp_active: Some(true),
                xmit_hash_policy: Some(zyri::BondXmitHashPolicy::Layer34),
                ad_select: Some(zyri::BondAdSelect::ActorPortPrio),
                ad_actor_sys_prio: Some(100),
                ad_actor_system: Some("02:00:00:00:00:01".to_owned()),
                ad_user_port_key: Some(5),
                all_ports_active: Some(zyri::BondAllPortActive::Delivered),
                min_links: Some(1),
                lp_interval: Some(2),
                resend_igmp: Some(3),
                num_grat_arp: Some(2),
                num_unsol_na: Some(2),
                ..BondOptions::default()
            }),
        );
        executor
            .execute(&NetworkOperation::CreateVirtualLink(lacp), deadline())
            .expect("create LACP bond");
        let details = link_details("m06lacp");
        assert_eq!(details["mode"], "802.3ad");
        assert_eq!(details["miimon"], 100);
        assert_eq!(details["updelay"], 100);
        assert_eq!(details["downdelay"], 100);
        assert_eq!(details["peer_notify_delay"], 100);
        assert_eq!(details["use_carrier"], 1);
        assert_eq!(details["ad_lacp_rate"], "fast");
        assert_eq!(details["ad_lacp_active"], "on");
        assert_eq!(details["xmit_hash_policy"], "layer3+4");
        assert_eq!(details["ad_select"], "actor_port_prio");
        assert_eq!(details["ad_actor_sys_prio"], 100);
        assert_eq!(details["ad_actor_system"], "02:00:00:00:00:01");
        assert_eq!(details["ad_user_port_key"], 5);
        assert_eq!(details["all_slaves_active"], 1);
        assert_eq!(details["min_links"], 1);
        assert_eq!(details["lp_interval"], 2);
        assert_eq!(details["resend_igmp"], 3);
        assert_eq!(details["num_peer_notif"], 2);

        let arp = bond_link(
            "m06arp",
            BondMode::ActiveBackup,
            Some(BondOptions {
                arp_interval: Some(100),
                arp_ip_target: Some("192.0.2.1,192.0.2.2".to_owned()),
                ns_ip6_target: Some(vec![
                    "fd00::1".parse().expect("IPv6 target"),
                    "fd00::2".parse().expect("IPv6 target"),
                ]),
                arp_validate: Some(zyri::BondArpValidate::FilterActive),
                arp_all_targets: Some(zyri::BondArpAllTargets::All),
                arp_missed_max: Some(5),
                fail_over_mac: Some(zyri::BondFailOverMac::Follow),
                primary: Some("m06p0".to_owned()),
                primary_reselect: Some(zyri::BondPrimaryReselect::Failure),
                ..BondOptions::default()
            }),
        );
        executor
            .execute(&NetworkOperation::CreateVirtualLink(arp), deadline())
            .expect("create ARP bond");
        let details = link_details("m06arp");
        assert_eq!(details["mode"], "active-backup");
        assert_eq!(details["arp_interval"], 100);
        assert_eq!(details["arp_ip_target"][0], "192.0.2.1");
        assert_eq!(details["arp_ip_target"][1], "192.0.2.2");
        assert_eq!(details["ns_ip6_target"][0], "fd00::1");
        assert_eq!(details["ns_ip6_target"][1], "fd00::2");
        assert_eq!(details["arp_validate"], "filter_active");
        assert_eq!(details["arp_all_targets"], "all");
        assert_eq!(details["arp_missed_max"], 5);
        assert_eq!(details["fail_over_mac"], "follow");
        assert_eq!(details["primary_reselect"], "failure");

        let rr = bond_link(
            "m06rr",
            BondMode::BalanceRr,
            Some(BondOptions {
                packets_per_port: Some(4),
                ..BondOptions::default()
            }),
        );
        executor
            .execute(&NetworkOperation::CreateVirtualLink(rr), deadline())
            .expect("create balance-rr bond");
        assert_eq!(link_details("m06rr")["packets_per_slave"], 4);

        let tlb = bond_link(
            "m06tlb",
            BondMode::BalanceTlb,
            Some(BondOptions {
                tlb_dynamic_lb: Some(false),
                xmit_hash_policy: Some(zyri::BondXmitHashPolicy::Layer23),
                primary: Some("m06p1".to_owned()),
                ..BondOptions::default()
            }),
        );
        executor
            .execute(&NetworkOperation::CreateVirtualLink(tlb), deadline())
            .expect("create balance-tlb bond");
        let details = link_details("m06tlb");
        assert_eq!(details["mode"], "balance-tlb");
        assert_eq!(details["tlb_dynamic_lb"], 0);
        assert_eq!(details["xmit_hash_policy"], "layer2+3");

        let alb = bond_link(
            "m06alb",
            BondMode::BalanceAlb,
            Some(BondOptions {
                tlb_dynamic_lb: Some(true),
                lp_interval: Some(3),
                ..BondOptions::default()
            }),
        );
        executor
            .execute(&NetworkOperation::CreateVirtualLink(alb), deadline())
            .expect("create balance-alb bond");
        let details = link_details("m06alb");
        assert_eq!(details["mode"], "balance-alb");
        assert_eq!(details["tlb_dynamic_lb"], 1);
        assert_eq!(details["lp_interval"], 3);
    });
}

#[rstest]
fn bond_port_priority_and_queue_id_are_applied(netns: NetworkNamespace) {
    netns.run("bond_port_priority_and_queue_id_are_applied", || {
        let executor = NetworkExecutor::new();
        let deadline = || Instant::now() + Duration::from_secs(3);
        let port = link(
            "m06bpp0",
            Interface::Dummy(DummyInterface {
                base: base("m06bpp0"),
            }),
        );
        let bond = bond_link(
            "m06bpb0",
            BondMode::ActiveBackup,
            Some(BondOptions {
                miimon: Some(100),
                ..BondOptions::default()
            }),
        );
        for link in [&port, &bond] {
            executor
                .execute(
                    &NetworkOperation::CreateVirtualLink(link.clone()),
                    deadline(),
                )
                .unwrap_or_else(|error| {
                    panic!("create {}: {error}", link.name)
                });
        }
        let port_id = LinkId::new(ifindex("m06bpp0"));
        let bond_id = LinkId::new(ifindex("m06bpb0"));
        executor
            .execute(
                &NetworkOperation::SetController {
                    port: port_id,
                    controller: Some(bond_id),
                },
                deadline(),
            )
            .expect("attach bond port");
        executor
            .execute(
                &NetworkOperation::SetBondPort {
                    port: port_id,
                    priority: Some(-5),
                    queue_id: Some(2),
                },
                deadline(),
            )
            .expect("set bond port parameters");
        let info = link_info("m06bpp0");
        let slave = &info["info_slave_data"];
        assert_eq!(slave["prio"], -5);
        assert_eq!(slave["queue_id"], 2);

        executor
            .execute(
                &NetworkOperation::SetBondPort {
                    port: port_id,
                    priority: Some(7),
                    queue_id: Some(1),
                },
                deadline(),
            )
            .expect("update bond port parameters");
        let info = link_info("m06bpp0");
        let slave = &info["info_slave_data"];
        assert_eq!(slave["prio"], 7);
        assert_eq!(slave["queue_id"], 1);

        let primary_bond = bond_link(
            "m06bpp1",
            BondMode::ActiveBackup,
            Some(BondOptions {
                primary: Some("m06bpp0".to_owned()),
                ..BondOptions::default()
            }),
        );
        executor
            .execute(
                &NetworkOperation::CreateVirtualLink(primary_bond),
                deadline(),
            )
            .expect("create primary bond");
        executor
            .execute(
                &NetworkOperation::SetController {
                    port: port_id,
                    controller: Some(LinkId::new(ifindex("m06bpp1"))),
                },
                deadline(),
            )
            .expect("attach primary port");
        let details = link_details("m06bpp1");
        assert_eq!(details["primary"], "m06bpp0");
    });
}

#[rstest]
fn bridge_options_are_applied_to_kernel(netns: NetworkNamespace) {
    netns.run("bridge_options_are_applied_to_kernel", || {
        let executor = NetworkExecutor::new();
        let deadline = || Instant::now() + Duration::from_secs(3);
        let bridge = link(
            "m06bro",
            Interface::LinuxBridge(LinuxBridgeInterface {
                base: base("m06bro"),
                bridge: Some(LinuxBridgeConfig {
                    ports: None,
                    options: Some(LinuxBridgeOptions {
                        group_addr: Some("01:80:C2:00:00:05".to_owned()),
                        group_fwd_mask: Some(0x08),
                        hash_max: Some(256),
                        mac_ageing_time: Some(1000),
                        multicast_last_member_count: Some(10),
                        multicast_last_member_interval: Some(200),
                        multicast_membership_interval: Some(30000),
                        multicast_querier: Some(true),
                        multicast_querier_interval: Some(26500),
                        multicast_query_interval: Some(12800),
                        multicast_query_response_interval: Some(2000),
                        multicast_query_use_ifaddr: Some(true),
                        multicast_router: Some(
                            zyri::LinuxBridgeMulticastRouterType::Enabled,
                        ),
                        multicast_snooping: Some(true),
                        multicast_startup_query_count: Some(4),
                        multicast_startup_query_interval: Some(4000),
                        vlan_filtering: Some(true),
                        vlan_default_pvid: Some(2),
                        vlan_protocol: Some(zyri::VlanProtocol::Ieee8021Ad),
                        stp: Some(LinuxBridgeStpOptions {
                            enabled: Some(true),
                            forward_delay: Some(30),
                            hello_time: Some(4),
                            max_age: Some(40),
                            priority: Some(10000),
                        }),
                    }),
                    ..LinuxBridgeConfig::default()
                }),
            }),
        );
        executor
            .execute(&NetworkOperation::CreateVirtualLink(bridge), deadline())
            .expect("create bridge with all options");
        let details = link_details("m06bro");
        assert_eq!(details["group_addr"], "01:80:c2:00:00:05");
        assert_eq!(details["group_fwd_mask"], "0x8");
        assert_eq!(details["mcast_hash_max"], 256);
        assert_eq!(details["ageing_time"], 100000);
        assert_eq!(details["mcast_last_member_cnt"], 10);
        assert_eq!(details["mcast_last_member_intvl"], 200);
        assert_eq!(details["mcast_membership_intvl"], 30000);
        assert_eq!(details["mcast_querier"], 1);
        assert_eq!(details["mcast_querier_intvl"], 26500);
        assert_eq!(details["mcast_query_intvl"], 12800);
        assert_eq!(details["mcast_query_response_intvl"], 2000);
        assert_eq!(details["mcast_query_use_ifaddr"], 1);
        assert_eq!(details["mcast_router"], 2);
        assert_eq!(details["mcast_snooping"], 1);
        assert_eq!(details["mcast_startup_query_cnt"], 4);
        assert_eq!(details["mcast_startup_query_intvl"], 4000);
        assert_eq!(details["vlan_filtering"], 1);
        assert_eq!(details["vlan_default_pvid"], 2);
        assert_eq!(details["vlan_protocol"], "802.1ad");
        assert_eq!(details["stp_state"], 1);
        assert_eq!(details["forward_delay"], 3000);
        assert_eq!(details["hello_time"], 400);
        assert_eq!(details["max_age"], 4000);
        assert_eq!(details["priority"], 10000);

        let disabled = link(
            "m06brd",
            Interface::LinuxBridge(LinuxBridgeInterface {
                base: base("m06brd"),
                bridge: Some(LinuxBridgeConfig {
                    ports: None,
                    options: Some(LinuxBridgeOptions {
                        stp: Some(LinuxBridgeStpOptions {
                            enabled: Some(false),
                            forward_delay: Some(20),
                            hello_time: Some(4),
                            max_age: Some(30),
                            priority: Some(1000),
                        }),
                        ..LinuxBridgeOptions::default()
                    }),
                    ..LinuxBridgeConfig::default()
                }),
            }),
        );
        executor
            .execute(
                &NetworkOperation::CreateVirtualLink(disabled),
                deadline(),
            )
            .expect("create bridge with STP disabled");
        let details = link_details("m06brd");
        assert_eq!(details["stp_state"], 0);
        assert_eq!(details["forward_delay"], 1500);
        assert_eq!(details["hello_time"], 200);
        assert_eq!(details["max_age"], 2000);
        assert_eq!(details["priority"], 32768);
    });
}

#[rstest]
fn bridge_port_parameters_are_applied(netns: NetworkNamespace) {
    netns.run("bridge_port_parameters_are_applied", || {
        let executor = NetworkExecutor::new();
        let deadline = || Instant::now() + Duration::from_secs(3);
        let port = link(
            "m06bpp0",
            Interface::Dummy(DummyInterface {
                base: base("m06bpp0"),
            }),
        );
        let bridge = link(
            "m06bpb0",
            Interface::LinuxBridge(LinuxBridgeInterface {
                base: base("m06bpb0"),
                bridge: Some(LinuxBridgeConfig::default()),
            }),
        );
        for link in [&port, &bridge] {
            executor
                .execute(
                    &NetworkOperation::CreateVirtualLink(link.clone()),
                    deadline(),
                )
                .unwrap_or_else(|error| {
                    panic!("create {}: {error}", link.name)
                });
        }
        let port_id = LinkId::new(ifindex("m06bpp0"));
        let bridge_id = LinkId::new(ifindex("m06bpb0"));
        executor
            .execute(
                &NetworkOperation::SetController {
                    port: port_id,
                    controller: Some(bridge_id),
                },
                deadline(),
            )
            .expect("attach bridge port");
        executor
            .execute(
                &NetworkOperation::SetBridgePort {
                    port: port_id,
                    hairpin_mode: Some(true),
                    path_cost: Some(20),
                    priority: Some(10),
                },
                deadline(),
            )
            .expect("configure bridge port");
        let details = link_info("m06bpp0")["info_slave_data"].clone();
        assert_eq!(details["hairpin"], true);
        assert_eq!(details["cost"], 20);
        assert_eq!(details["priority"], 10);
    });
}

fn bridge_vlan_map(name: &str) -> std::collections::BTreeMap<u16, Vec<String>> {
    let output = command_output("bridge", &["-j", "vlan", "show", "dev", name]);
    let value: serde_json::Value =
        serde_json::from_str(&output).expect("parse bridge vlan JSON");
    let Some(entries) = value.as_array().and_then(|entries| {
        entries
            .iter()
            .find(|entry| entry["ifname"] == name)
            .and_then(|entry| entry["vlans"].as_array())
    }) else {
        return std::collections::BTreeMap::new();
    };
    let mut map = std::collections::BTreeMap::new();
    for entry in entries {
        let vid = entry["vlan"]
            .as_u64()
            .expect("VLAN id") as u16;
        let flags = entry["flags"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|flag| flag.as_str().map(str::to_owned))
            .collect::<Vec<_>>();
        map.insert(vid, flags);
    }
    map
}

#[rstest]
fn bridge_vlan_filtering_is_applied(netns: NetworkNamespace) {
    netns.run("bridge_vlan_filtering_is_applied", || {
        let executor = NetworkExecutor::new();
        let deadline = || Instant::now() + Duration::from_secs(3);
        let port = link(
            "m06bvp0",
            Interface::Dummy(DummyInterface {
                base: base("m06bvp0"),
            }),
        );
        let bridge = link(
            "m06bvb0",
            Interface::LinuxBridge(LinuxBridgeInterface {
                base: base("m06bvb0"),
                bridge: Some(LinuxBridgeConfig {
                    ports: None,
                    options: Some(LinuxBridgeOptions {
                        vlan_filtering: Some(true),
                        vlan_default_pvid: Some(1),
                        ..LinuxBridgeOptions::default()
                    }),
                    ..LinuxBridgeConfig::default()
                }),
            }),
        );
        for link in [&port, &bridge] {
            executor
                .execute(
                    &NetworkOperation::CreateVirtualLink(link.clone()),
                    deadline(),
                )
                .unwrap_or_else(|error| {
                    panic!("create {}: {error}", link.name)
                });
        }
        let port_id = LinkId::new(ifindex("m06bvp0"));
        let bridge_id = LinkId::new(ifindex("m06bvb0"));
        executor
            .execute(
                &NetworkOperation::SetController {
                    port: port_id,
                    controller: Some(bridge_id),
                },
                deadline(),
            )
            .expect("attach bridge port");
        let bridge_vlan = zyri::LinuxBridgePortVlan {
            mode: Some(zyri::LinuxBridgeVlanMode::Access),
            tag: Some(400),
            ..zyri::LinuxBridgePortVlan::default()
        };
        executor
            .execute(
                &NetworkOperation::SetBridgeVlan {
                    link: bridge_id,
                    self_entry: true,
                    vlan: Some(bridge_vlan),
                },
                deadline(),
            )
            .expect("configure bridge self VLAN");
        let port_vlan = zyri::LinuxBridgePortVlan {
            mode: Some(zyri::LinuxBridgeVlanMode::Trunk),
            enable_native: Some(true),
            tag: Some(300),
            trunk_tags: Some(vec![
                zyri::LinuxBridgeVlanTrunkTag::Id(100),
                zyri::LinuxBridgeVlanTrunkTag::IdRange(
                    zyri::LinuxBridgeVlanRange {
                        min: 200,
                        max: 290,
                    },
                ),
            ]),
        };
        executor
            .execute(
                &NetworkOperation::SetBridgeVlan {
                    link: port_id,
                    self_entry: false,
                    vlan: Some(port_vlan),
                },
                deadline(),
            )
            .expect("configure bridge port VLANs");

        let bridge_vlans = bridge_vlan_map("m06bvb0");
        assert_eq!(bridge_vlans.len(), 1);
        assert!(bridge_vlans[&400].contains(&"PVID".to_owned()));
        assert!(bridge_vlans[&400].contains(&"Egress Untagged".to_owned()));
        let port_vlans = bridge_vlan_map("m06bvp0");
        assert_eq!(port_vlans.len(), 93);
        assert!(port_vlans[&100].is_empty());
        assert!(port_vlans[&200].is_empty());
        assert!(port_vlans[&290].is_empty());
        assert!(port_vlans[&300].contains(&"PVID".to_owned()));
        assert!(port_vlans[&300].contains(&"Egress Untagged".to_owned()));

        executor
            .execute(
                &NetworkOperation::SetBridgeVlan {
                    link: port_id,
                    self_entry: false,
                    vlan: Some(zyri::LinuxBridgePortVlan::default()),
                },
                deadline(),
            )
            .expect("clear bridge port VLANs");
        assert!(bridge_vlan_map("m06bvp0").is_empty());
        executor
            .execute(
                &NetworkOperation::SetBridgeVlan {
                    link: bridge_id,
                    self_entry: true,
                    vlan: None,
                },
                deadline(),
            )
            .expect("clear bridge self VLANs");
        assert!(bridge_vlan_map("m06bvb0").is_empty());
    });
}
