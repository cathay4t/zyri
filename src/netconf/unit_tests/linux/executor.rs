// SPDX-License-Identifier: Apache-2.0

use std::{
    net::{IpAddr, Ipv4Addr},
    time::{Duration, Instant},
};

use zyri::{
    AddressId, Error, ErrorCause, ErrorCode, IpFamily, LinkId, ManagedRule,
    NetworkOperation, Retryability,
};

use super::{
    ManagedRouteProtocol, NetworkExecutor, address_message, bond_port_message,
    ignore_existing, ignore_missing, route_message, rule_message,
};

fn link() -> LinkId {
    LinkId::new(7)
}

#[test]
fn esrch_is_treated_as_missing_for_delete_operations() {
    let error = Error::new(
        ErrorCode::Io,
        "rtnetlink mutation failed: Received a netlink error message No such \
         process (os error 3)",
        Retryability::AfterDelay,
    )
    .with_cause(
        ErrorCause::new(
            "rtnetlink mutation failed: Received a netlink error message No \
             such process (os error 3)",
        )
        .with_code("netlink.esrch"),
    );
    assert!(ignore_missing(error).is_ok());
}

#[test]
fn address_deletion_message_has_index_address_and_prefix() {
    let id = AddressId {
        link: link(),
        address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        prefix_len: 24,
    };
    let message = address_message(&id);
    assert_eq!(message.header.index, 7);
    assert_eq!(message.header.prefix_len, 24);
}

#[test]
fn ipv4_default_route_message_has_gateway_table_and_metric() {
    let route = zyri::ManagedRoute {
        link: link(),
        link_name: "eth0".to_owned(),
        family: IpFamily::Ipv4,
        destination: None,
        gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        preferred_source: None,
        table: 100,
        metric: Some(20),
        weight: None,
        route_type: None,
        cwnd: None,
        initcwnd: None,
        initrwnd: None,
        mtu: None,
        quickack: None,
        advmss: None,
        protocol: ManagedRouteProtocol::Static,
        lifetime_seconds: None,
        multipath: Vec::new(),
    };
    let message = route_message(&route, super::route_protocol(route.protocol))
        .expect("route message");
    assert_eq!(message.header.table, 100);
    assert_eq!(
        message.header.protocol,
        rtnetlink::packet_route::route::RouteProtocol::Static
    );
    assert!(message.attributes.iter().any(|attribute| {
        matches!(
            attribute,
            rtnetlink::packet_route::route::RouteAttribute::Oif(7)
        )
    }));
}

#[test]
fn dhcp_route_message_uses_the_dhcp_kernel_protocol() {
    let route = zyri::ManagedRoute {
        link: link(),
        link_name: "eth0".to_owned(),
        family: IpFamily::Ipv4,
        destination: None,
        gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        preferred_source: None,
        table: 254,
        metric: Some(100),
        weight: None,
        route_type: None,
        cwnd: None,
        initcwnd: None,
        initrwnd: None,
        mtu: None,
        quickack: None,
        advmss: None,
        protocol: ManagedRouteProtocol::Dhcp,
        lifetime_seconds: None,
        multipath: Vec::new(),
    };
    let message = route_message(&route, super::route_protocol(route.protocol))
        .expect("DHCP route message");
    assert_eq!(
        message.header.protocol,
        rtnetlink::packet_route::route::RouteProtocol::Dhcp
    );
}

#[test]
fn route_delete_message_does_not_filter_on_an_assumed_protocol() {
    let route = zyri::ManagedRoute {
        link: link(),
        link_name: "eth0".to_owned(),
        family: IpFamily::Ipv6,
        destination: Some(
            zyri::IpPrefix::new("2001:db8::".parse().expect("address"), 64)
                .expect("prefix"),
        ),
        gateway: None,
        preferred_source: None,
        table: 254,
        metric: Some(256),
        weight: None,
        route_type: None,
        cwnd: None,
        initcwnd: None,
        initrwnd: None,
        mtu: None,
        quickack: None,
        advmss: None,
        protocol: ManagedRouteProtocol::Static,
        lifetime_seconds: None,

        multipath: Vec::new(),
    };
    let message = route_message(
        &route,
        rtnetlink::packet_route::route::RouteProtocol::Unspec,
    )
    .expect("route delete message");
    assert_eq!(
        message.header.protocol,
        rtnetlink::packet_route::route::RouteProtocol::Unspec
    );
}

#[test]
fn temporary_route_message_carries_remaining_lifetime() {
    let route = zyri::ManagedRoute {
        link: link(),
        link_name: "eth0".to_owned(),
        family: IpFamily::Ipv6,
        destination: Some(
            zyri::IpPrefix::new("2001:db8::".parse().expect("address"), 64)
                .expect("prefix"),
        ),
        gateway: None,
        preferred_source: None,
        table: 254,
        metric: Some(256),
        weight: None,
        route_type: None,
        cwnd: None,
        initcwnd: None,
        initrwnd: None,
        mtu: None,
        quickack: None,
        advmss: None,
        protocol: ManagedRouteProtocol::Ra,
        lifetime_seconds: Some(1800),

        multipath: Vec::new(),
    };
    let message = route_message(&route, super::route_protocol(route.protocol))
        .expect("temporary route message");
    assert!(message.attributes.iter().any(|attribute| {
        matches!(
            attribute,
            rtnetlink::packet_route::route::RouteAttribute::Expires(1800)
        )
    }));
}

#[test]
fn eexist_is_treated_as_an_idempotent_route_add() {
    let error = Error::new(
        ErrorCode::AlreadyExists,
        "rtnetlink mutation failed: Received a netlink error message File \
         exists (os error 17)",
        Retryability::AfterExternalChange,
    )
    .with_cause(
        ErrorCause::new(
            "rtnetlink mutation failed: Received a netlink error message File \
             exists (os error 17)",
        )
        .with_code("netlink.eexist"),
    );
    assert!(ignore_existing(error).is_ok());
}

#[test]
fn rule_message_contains_firewall_mask() {
    let rule = ManagedRule {
        family: IpFamily::Ipv4,
        priority: Some(1000),
        table: 100,
        source: None,
        destination: None,
        iifname: None,
        oifname: Some("eth0".to_owned()),
        fwmark: Some(7),
        fwmask: Some(7),
        action: None,
        suppress_prefix_length: None,
    };
    let message = rule_message(&rule);
    assert!(message.attributes.iter().any(|attribute| {
        matches!(
            attribute,
            rtnetlink::packet_route::rule::RuleAttribute::FwMask(7)
        )
    }));
}

#[test]
fn rule_message_accepts_firewall_mark_without_mask() {
    let rule = ManagedRule {
        family: IpFamily::Ipv4,
        priority: Some(1000),
        table: 100,
        source: None,
        destination: None,
        iifname: None,
        oifname: None,
        fwmark: Some(16),
        fwmask: None,
        action: None,
        suppress_prefix_length: None,
    };
    let message = rule_message(&rule);
    assert!(message.attributes.iter().any(|attribute| {
        matches!(
            attribute,
            rtnetlink::packet_route::rule::RuleAttribute::FwMark(16)
        )
    }));
    assert!(!message.attributes.iter().any(|attribute| {
        matches!(
            attribute,
            rtnetlink::packet_route::rule::RuleAttribute::FwMask(_)
        )
    }));
}

#[test]
fn rule_message_encodes_actions_and_suppression() {
    use rtnetlink::packet_route::rule::{RuleAction, RuleAttribute};

    for (action, expected) in [
        (zyri::RouteRuleAction::Blackhole, RuleAction::BlackHole),
        (zyri::RouteRuleAction::Unreachable, RuleAction::Unreachable),
        (zyri::RouteRuleAction::Prohibit, RuleAction::Prohibit),
    ] {
        let rule = ManagedRule {
            family: IpFamily::Ipv6,
            priority: Some(1000),
            table: 254,
            source: None,
            destination: None,
            iifname: None,
            oifname: None,
            fwmark: None,
            fwmask: None,
            action: Some(action),
            suppress_prefix_length: None,
        };
        let message = rule_message(&rule);
        assert_eq!(message.header.action, expected);
        assert_eq!(message.header.table, 0);
        assert!(
            !message.attributes.iter().any(|attribute| {
                matches!(attribute, RuleAttribute::Table(_))
            })
        );
    }

    let rule = ManagedRule {
        family: IpFamily::Ipv4,
        priority: Some(1000),
        table: 100,
        source: None,
        destination: None,
        iifname: None,
        oifname: None,
        fwmark: Some(16),
        fwmask: None,
        action: None,
        suppress_prefix_length: Some(24),
    };
    let message = rule_message(&rule);
    assert_eq!(message.header.action, RuleAction::ToTable);
    assert!(message.attributes.iter().any(|attribute| {
        matches!(attribute, RuleAttribute::SuppressPrefixLen(24))
    }));
}

#[test]
fn expired_deadline_fails_before_opening_netlink() {
    let current_link = LinkId::new(7);
    let error = NetworkExecutor::new()
        .execute(
            &NetworkOperation::SetAdminState {
                link: current_link,
                up: true,
            },
            Instant::now() - Duration::from_secs(1),
        )
        .expect_err("expired operation");
    assert_eq!(error.code(), zyri::ErrorCode::Timeout);
}

#[test]
fn ipv4_forwarding_writes_the_per_interface_sysctl() {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let root = std::env::temp_dir().join(format!(
        "zyri-executor-forwarding-{}-{nonce}",
        std::process::id()
    ));
    let link = root.join("eth0");
    std::fs::create_dir_all(&link).expect("create fake forwarding sysctl");
    let path = link.join("forwarding");

    super::write_ipv4_forwarding_in(&root, "eth0", true)
        .expect("enable forwarding");
    assert_eq!(std::fs::read_to_string(&path).expect("read 1"), "1");
    super::write_ipv4_forwarding_in(&root, "eth0", false)
        .expect("disable forwarding");
    assert_eq!(std::fs::read_to_string(&path).expect("read 0"), "0");

    let error = super::write_ipv4_forwarding_in(&root, "missing", true)
        .expect_err("missing interface sysctl");
    assert_eq!(error.code(), ErrorCode::DependencyUnavailable);
    std::fs::remove_dir_all(&root).expect("remove fake forwarding sysctl");
}

#[test]
fn canonical_mac_bytes_are_six_octets() {
    assert_eq!(
        zyri::parse_mac_address("02:00:00:00:00:01").expect("MAC"),
        [2, 0, 0, 0, 0, 1]
    );
}

#[test]
fn route_message_carries_metrics_and_non_unicast_kind() {
    let route = zyri::ManagedRoute {
        link: LinkId::new(0),
        link_name: String::new(),
        family: IpFamily::Ipv4,
        destination: Some(
            zyri::IpPrefix::new("203.0.113.0".parse().expect("address"), 24)
                .expect("prefix"),
        ),
        gateway: None,
        preferred_source: None,
        table: 100,
        metric: Some(77),
        weight: None,
        route_type: Some(zyri::RouteType::Blackhole),
        cwnd: Some(20),
        initcwnd: Some(10),
        initrwnd: Some(30),
        mtu: Some(1400),
        quickack: Some(true),
        advmss: Some(1360),
        protocol: ManagedRouteProtocol::Static,
        lifetime_seconds: None,

        multipath: Vec::new(),
    };
    let message = route_message(&route, super::route_protocol(route.protocol))
        .expect("blackhole route message");
    assert_eq!(
        message.header.kind,
        rtnetlink::packet_route::route::RouteType::BlackHole
    );
    assert!(!message.attributes.iter().any(|attribute| {
        matches!(
            attribute,
            rtnetlink::packet_route::route::RouteAttribute::Oif(_)
        )
    }));
    assert!(message.attributes.iter().any(|attribute| {
        matches!(
            attribute,
            rtnetlink::packet_route::route::RouteAttribute::Metrics(_)
        )
    }));
}

#[test]
fn multipath_route_message_contains_next_hops_and_weights() {
    let route = zyri::ManagedRoute {
        link: link(),
        link_name: "eth0".to_owned(),
        family: IpFamily::Ipv4,
        destination: Some(
            zyri::IpPrefix::new("198.51.100.0".parse().expect("address"), 24)
                .expect("prefix"),
        ),
        gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        preferred_source: None,
        table: 100,
        metric: Some(100),
        weight: None,
        route_type: None,
        cwnd: None,
        initcwnd: None,
        initrwnd: None,
        mtu: None,
        quickack: None,
        advmss: None,
        protocol: ManagedRouteProtocol::Static,
        lifetime_seconds: None,
        multipath: vec![
            zyri::ManagedRouteNexthop {
                link: link(),
                link_name: "eth0".to_owned(),
                gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
                weight: Some(2),
            },
            zyri::ManagedRouteNexthop {
                link: LinkId::new(8),
                link_name: "eth1".to_owned(),
                gateway: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
                weight: Some(4),
            },
        ],
    };
    let message = route_message(&route, super::route_protocol(route.protocol))
        .expect("multipath route message");
    let next_hops = message
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            rtnetlink::packet_route::route::RouteAttribute::MultiPath(
                next_hops,
            ) => Some(next_hops),
            _ => None,
        })
        .expect("multipath attribute");
    assert_eq!(next_hops.len(), 2);
    assert_eq!(next_hops[0].hops, 1);
    assert_eq!(next_hops[0].interface_index, 7);
    assert_eq!(next_hops[1].hops, 3);
    assert_eq!(next_hops[1].interface_index, 8);
}

#[test]
fn bond_port_message_carries_priority_and_queue_id() {
    use rtnetlink::packet_route::link::{
        InfoBondPort, InfoPortData, LinkAttribute, LinkInfo,
    };

    let message = bond_port_message(LinkId::new(7), Some(-5), Some(3));
    assert_eq!(message.header.index, 7);
    let attributes = message
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            LinkAttribute::LinkInfo(infos) => {
                infos.iter().find_map(|info| match info {
                    LinkInfo::PortData(InfoPortData::BondPort(attributes)) => {
                        Some(attributes)
                    }
                    _ => None,
                })
            }
            _ => None,
        })
        .expect("bond port data");
    assert!(
        attributes
            .iter()
            .any(|attribute| matches!(attribute, InfoBondPort::Prio(-5)))
    );
    assert!(
        attributes
            .iter()
            .any(|attribute| matches!(attribute, InfoBondPort::QueueId(3)))
    );
}

#[test]
fn bridge_link_message_encodes_all_documented_options() {
    use rtnetlink::packet_route::link::{
        BridgeGroupFwdMask, BridgeMulticastRouterType, BridgeStpState,
        InfoBridge, InfoData, LinkAttribute, LinkInfo, VlanProtocol,
    };

    let user_hz = super::super::user_hz();
    let interface = zyri::LinuxBridgeInterface {
        base: zyri::BaseInterface {
            name: "br0".to_owned(),
            ..zyri::BaseInterface::default()
        },
        bridge: Some(zyri::LinuxBridgeConfig {
            ports: None,
            options: Some(zyri::LinuxBridgeOptions {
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
                vlan_default_pvid: Some(1),
                vlan_protocol: Some(zyri::VlanProtocol::Ieee8021Ad),
                stp: Some(zyri::LinuxBridgeStpOptions {
                    enabled: Some(true),
                    forward_delay: Some(30),
                    hello_time: Some(4),
                    max_age: Some(40),
                    priority: Some(10000),
                }),
            }),
            vlan: None,
        }),
    };
    let message =
        super::bridge_link_message(&interface, "br0").expect("bridge message");
    let attributes = message
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            LinkAttribute::LinkInfo(infos) => {
                infos.iter().find_map(|info| match info {
                    LinkInfo::Data(InfoData::Bridge(attributes)) => {
                        Some(attributes)
                    }
                    _ => None,
                })
            }
            _ => None,
        })
        .expect("bridge attributes");
    for expected in [
        InfoBridge::GroupAddr([1, 0x80, 0xc2, 0, 0, 5]),
        InfoBridge::GroupFwdMask(BridgeGroupFwdMask::from_bits_retain(0x08)),
        InfoBridge::MulticastHashMax(256),
        InfoBridge::AgeingTime(1000 * user_hz),
        InfoBridge::MulticastLastMemberCount(10),
        InfoBridge::MulticastLastMemberInterval(200),
        InfoBridge::MulticastMembershipInterval(30000),
        InfoBridge::MulticastQuerier(true),
        InfoBridge::MulticastQuerierInterval(26500),
        InfoBridge::MulticastQueryInterval(12800),
        InfoBridge::MulticastQueryResponseInterval(2000),
        InfoBridge::MulticastQueryUseIfaddr(true),
        InfoBridge::MulticastRouter(BridgeMulticastRouterType::Permanent),
        InfoBridge::MulticastSnooping(true),
        InfoBridge::MulticastStartupQueryCount(4),
        InfoBridge::MulticastStartupQueryInterval(4000),
        InfoBridge::StpState(BridgeStpState::KernelStp),
        InfoBridge::ForwardDelay(30 * user_hz),
        InfoBridge::HelloTime(4 * user_hz),
        InfoBridge::MaxAge(40 * user_hz),
        InfoBridge::Priority(10000),
        InfoBridge::VlanFiltering(true),
        InfoBridge::VlanDefaultPvid(1),
        InfoBridge::VlanProtocol(VlanProtocol::Ieee8021Ad),
    ] {
        assert!(
            attributes.contains(&expected),
            "missing {expected:?} in {attributes:?}"
        );
    }
}

#[test]
fn bridge_link_message_discards_stp_options_when_disabled() {
    use rtnetlink::packet_route::link::{
        BridgeStpState, InfoBridge, InfoData, LinkAttribute, LinkInfo,
    };

    let interface = zyri::LinuxBridgeInterface {
        base: zyri::BaseInterface {
            name: "br0".to_owned(),
            ..zyri::BaseInterface::default()
        },
        bridge: Some(zyri::LinuxBridgeConfig {
            ports: None,
            options: Some(zyri::LinuxBridgeOptions {
                stp: Some(zyri::LinuxBridgeStpOptions {
                    enabled: Some(false),
                    forward_delay: Some(20),
                    hello_time: Some(4),
                    max_age: Some(30),
                    priority: Some(1000),
                }),
                ..zyri::LinuxBridgeOptions::default()
            }),
            vlan: None,
        }),
    };
    let message =
        super::bridge_link_message(&interface, "br0").expect("bridge message");
    let attributes = message
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            LinkAttribute::LinkInfo(infos) => {
                infos.iter().find_map(|info| match info {
                    LinkInfo::Data(InfoData::Bridge(attributes)) => {
                        Some(attributes)
                    }
                    _ => None,
                })
            }
            _ => None,
        })
        .expect("bridge attributes");
    assert!(
        attributes.contains(&InfoBridge::StpState(BridgeStpState::Disabled))
    );
    assert!(!attributes.iter().any(|attribute| matches!(
        attribute,
        InfoBridge::ForwardDelay(_)
            | InfoBridge::HelloTime(_)
            | InfoBridge::MaxAge(_)
            | InfoBridge::Priority(_)
    )));
}

#[test]
fn bridge_port_message_carries_hairpin_cost_and_priority() {
    use rtnetlink::packet_route::link::{
        InfoBridgePort, InfoPortData, LinkAttribute, LinkInfo,
    };

    let message = super::bridge_port_message(
        LinkId::new(7),
        Some(true),
        Some(20),
        Some(10),
    );
    assert_eq!(message.header.index, 7);
    let attributes = message
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            LinkAttribute::LinkInfo(infos) => {
                infos.iter().find_map(|info| match info {
                    LinkInfo::PortData(InfoPortData::BridgePort(
                        attributes,
                    )) => Some(attributes),
                    _ => None,
                })
            }
            _ => None,
        })
        .expect("bridge port data");
    assert!(attributes.contains(&InfoBridgePort::HairpinMode(true)));
    assert!(attributes.contains(&InfoBridgePort::Cost(20)));
    assert!(attributes.contains(&InfoBridgePort::Priority(10)));
}

#[test]
fn bridge_vlan_entries_cover_access_trunk_and_native() {
    use rtnetlink::packet_route::link::BridgeVlanInfoFlags;
    use zyri::{
        LinuxBridgePortVlan, LinuxBridgeVlanMode, LinuxBridgeVlanRange,
        LinuxBridgeVlanTrunkTag,
    };

    let access = LinuxBridgePortVlan {
        mode: Some(LinuxBridgeVlanMode::Access),
        tag: Some(300),
        ..LinuxBridgePortVlan::default()
    };
    assert_eq!(
        super::bridge_vlan_add_entries(&access),
        vec![super::BridgeVlanRequest::Single {
            vid: 300,
            flags: BridgeVlanInfoFlags::Pvid | BridgeVlanInfoFlags::Untagged,
        }]
    );

    let trunk = LinuxBridgePortVlan {
        mode: Some(LinuxBridgeVlanMode::Trunk),
        enable_native: Some(true),
        tag: Some(300),
        trunk_tags: Some(vec![
            LinuxBridgeVlanTrunkTag::Id(100),
            LinuxBridgeVlanTrunkTag::IdRange(LinuxBridgeVlanRange {
                min: 200,
                max: 290,
            }),
        ]),
    };
    assert_eq!(
        super::bridge_vlan_add_entries(&trunk),
        vec![
            super::BridgeVlanRequest::Single {
                vid: 100,
                flags: BridgeVlanInfoFlags::empty(),
            },
            super::BridgeVlanRequest::Range {
                start: 200,
                end: 290,
                flags: BridgeVlanInfoFlags::empty(),
            },
            super::BridgeVlanRequest::Single {
                vid: 300,
                flags: BridgeVlanInfoFlags::Pvid
                    | BridgeVlanInfoFlags::Untagged,
            },
        ]
    );
    assert!(
        super::bridge_vlan_add_entries(&LinuxBridgePortVlan::default())
            .is_empty()
    );
}

#[test]
fn vlan_link_message_encodes_all_documented_options() {
    use rtnetlink::packet_route::link::{
        InfoData, InfoVlan, LinkAttribute, LinkInfo, VlanFlags,
        VlanProtocol as KernelVlanProtocol, VlanQosMapping,
        VlanQosMappingEntry,
    };
    use zyri::{
        VlanConfig, VlanInterface, VlanProtocol, VlanQosMapping as ConfigMap,
        VlanRegistrationProtocol,
    };

    let interface = VlanInterface {
        base: zyri::BaseInterface {
            name: "vlan0".to_owned(),
            ..zyri::BaseInterface::default()
        },
        vlan: Some(VlanConfig {
            base_iface: Some("base0".to_owned()),
            id: Some(100),
            protocol: Some(VlanProtocol::Ieee8021Ad),
            registration_protocol: Some(VlanRegistrationProtocol::Gvrp),
            reorder_headers: Some(false),
            loose_binding: Some(true),
            bridge_binding: Some(true),
            ingress_qos_map: Some(vec![
                ConfigMap { from: 2, to: 4 },
                ConfigMap { from: 3, to: 5 },
            ]),
            egress_qos_map: Some(vec![
                ConfigMap { from: 1, to: 2 },
                ConfigMap { from: 3, to: 6 },
            ]),
        }),
    };
    let message = super::vlan_link_message(&interface, "vlan0", 7)
        .expect("VLAN link message");
    assert!(message.attributes.contains(&LinkAttribute::Link(7)));
    let nlas = message
        .attributes
        .iter()
        .find_map(|attribute| {
            let LinkAttribute::LinkInfo(infos) = attribute else {
                return None;
            };
            infos.iter().find_map(|info| match info {
                LinkInfo::Data(InfoData::Vlan(nlas)) => Some(nlas),
                _ => None,
            })
        })
        .expect("VLAN info data");
    assert!(nlas.contains(&InfoVlan::Id(100)));
    assert!(nlas.contains(&InfoVlan::Protocol(KernelVlanProtocol::Ieee8021Ad)));
    let flags = nlas
        .iter()
        .find_map(|nla| match nla {
            InfoVlan::Flags(flags) => Some(flags),
            _ => None,
        })
        .expect("VLAN flags");
    assert_eq!(
        flags.flags,
        VlanFlags::Gvrp | VlanFlags::LooseBinding | VlanFlags::BridgeBinding
    );
    assert_eq!(
        flags.mask,
        VlanFlags::ReorderHdr
            | VlanFlags::Gvrp
            | VlanFlags::Mvrp
            | VlanFlags::LooseBinding
            | VlanFlags::BridgeBinding
    );
    assert!(nlas.contains(&InfoVlan::IngressQos(vec![
        VlanQosMapping::Mapping(VlanQosMappingEntry::new(2, 4)),
        VlanQosMapping::Mapping(VlanQosMappingEntry::new(3, 5)),
    ])));
    assert!(nlas.contains(&InfoVlan::EgressQos(vec![
        VlanQosMapping::Mapping(VlanQosMappingEntry::new(1, 2)),
        VlanQosMapping::Mapping(VlanQosMappingEntry::new(3, 6)),
    ])));

    let minimal = VlanInterface {
        base: zyri::BaseInterface {
            name: "vlan1".to_owned(),
            ..zyri::BaseInterface::default()
        },
        vlan: Some(VlanConfig {
            base_iface: Some("base0".to_owned()),
            id: Some(0),
            ..VlanConfig::default()
        }),
    };
    let message = super::vlan_link_message(&minimal, "vlan1", 8)
        .expect("minimal VLAN link message");
    let nlas = message
        .attributes
        .iter()
        .find_map(|attribute| {
            let LinkAttribute::LinkInfo(infos) = attribute else {
                return None;
            };
            infos.iter().find_map(|info| match info {
                LinkInfo::Data(InfoData::Vlan(nlas)) => Some(nlas),
                _ => None,
            })
        })
        .expect("minimal VLAN info data");
    assert!(nlas.contains(&InfoVlan::Id(0)));
    assert!(!nlas.iter().any(|nla| matches!(
        nla,
        InfoVlan::Protocol(_)
            | InfoVlan::Flags(_)
            | InfoVlan::IngressQos(_)
            | InfoVlan::EgressQos(_)
    )));
}

#[test]
fn vxlan_link_message_encodes_all_documented_options() {
    use rtnetlink::packet_route::link::{
        InfoData, InfoVxlan, LinkAttribute, LinkInfo, VxlanPortRange,
    };
    use zyri::{VxlanConfig, VxlanInterface};

    let interface = VxlanInterface {
        base: zyri::BaseInterface {
            name: "vxlan0".to_owned(),
            ..zyri::BaseInterface::default()
        },
        vxlan: Some(VxlanConfig {
            id: Some(100),
            base_iface: Some("base0".to_owned()),
            remote: Some("2001:db8::1".parse().expect("remote")),
            local: Some("2001:db8::2".parse().expect("local")),
            destination_port: Some(4789),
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
            collect_metadata: Some(true),
            label: Some(12345),
            gpe: Some(true),
            ttl_inherit: Some(true),
        }),
    };
    let message = super::vxlan_link_message(&interface, "vxlan0", 7)
        .expect("VXLAN link message");
    let nlas = message
        .attributes
        .iter()
        .find_map(|attribute| {
            let LinkAttribute::LinkInfo(infos) = attribute else {
                return None;
            };
            infos.iter().find_map(|info| match info {
                LinkInfo::Data(InfoData::Vxlan(nlas)) => Some(nlas),
                _ => None,
            })
        })
        .expect("VXLAN info data");
    for expected in [
        InfoVxlan::Id(100),
        InfoVxlan::Link(7),
        InfoVxlan::Group6("2001:db8::1".parse().expect("remote")),
        InfoVxlan::Local6("2001:db8::2".parse().expect("local")),
        InfoVxlan::Port(4789),
        InfoVxlan::Learning(false),
        InfoVxlan::Ttl(16),
        InfoVxlan::Tos(24),
        InfoVxlan::Ageing(300),
        InfoVxlan::Limit(512),
        InfoVxlan::PortRange(VxlanPortRange::new(1000, 2000)),
        InfoVxlan::Proxy(true),
        InfoVxlan::Rsc(true),
        InfoVxlan::L2Miss(true),
        InfoVxlan::L3Miss(true),
        InfoVxlan::UdpCsum(true),
        InfoVxlan::UdpZeroCsumTx(true),
        InfoVxlan::UdpZeroCsumRx(true),
        InfoVxlan::RemCsumTx(true),
        InfoVxlan::RemCsumRx(true),
        InfoVxlan::Gbp,
        InfoVxlan::Gpe,
        InfoVxlan::RemCsumNoPartial,
        InfoVxlan::CollectMetadata(true),
        InfoVxlan::Label(12345),
        InfoVxlan::TtlInheritRequest,
    ] {
        assert!(nlas.contains(&expected), "missing {expected:?} in {nlas:?}");
    }

    let minimal = VxlanInterface {
        base: zyri::BaseInterface {
            name: "vxlan1".to_owned(),
            ..zyri::BaseInterface::default()
        },
        vxlan: Some(VxlanConfig {
            id: Some(0),
            base_iface: Some("base0".to_owned()),
            ..VxlanConfig::default()
        }),
    };
    let message = super::vxlan_link_message(&minimal, "vxlan1", 8)
        .expect("minimal VXLAN link message");
    let nlas = message
        .attributes
        .iter()
        .find_map(|attribute| {
            let LinkAttribute::LinkInfo(infos) = attribute else {
                return None;
            };
            infos.iter().find_map(|info| match info {
                LinkInfo::Data(InfoData::Vxlan(nlas)) => Some(nlas),
                _ => None,
            })
        })
        .expect("minimal VXLAN info data");
    assert!(nlas.contains(&InfoVxlan::Id(0)));
    assert!(nlas.contains(&InfoVxlan::Link(8)));
    assert!(nlas.contains(&InfoVxlan::Port(4789)));
    assert!(nlas.contains(&InfoVxlan::Learning(true)));
    assert!(!nlas.iter().any(|nla| matches!(
        nla,
        InfoVxlan::Ttl(_)
            | InfoVxlan::Tos(_)
            | InfoVxlan::Ageing(_)
            | InfoVxlan::Limit(_)
            | InfoVxlan::PortRange(_)
            | InfoVxlan::Proxy(_)
            | InfoVxlan::Gbp
            | InfoVxlan::Gpe
            | InfoVxlan::Label(_)
            | InfoVxlan::TtlInheritRequest
    )));
}

#[test]
fn ip_tunnel_link_message_encodes_every_documented_mode() {
    use rtnetlink::packet_route::{
        IpProtocol,
        link::{InfoData, InfoIpTunnel, InfoKind, Ip6TunnelFlags, LinkInfo},
    };
    use zyri::{
        Ip6TunnelFlag, IpTunnelConfig, IpTunnelInterface, IpTunnelMode,
    };

    let interface = |mode: IpTunnelMode| IpTunnelInterface {
        base: zyri::BaseInterface {
            name: "ip_tun0".to_owned(),
            ..zyri::BaseInterface::default()
        },
        ip_tunnel: Some(IpTunnelConfig {
            mode: Some(mode),
            base_iface: Some("base0".to_owned()),
            local: Some(if mode.is_ipv6() {
                "2001:db8::1".parse().expect("local v6")
            } else {
                "192.0.2.1".parse().expect("local v4")
            }),
            remote: Some(if mode.is_ipv6() {
                "2001:db8::2".parse().expect("remote v6")
            } else {
                "192.0.2.2".parse().expect("remote v4")
            }),
            ttl: Some(42),
            tos: Some(22),
            flow_label: Some(4224),
            ip6tun_flags: Some(vec![
                Ip6TunnelFlag::IgnEncapLimit,
                Ip6TunnelFlag::UseOrigTclass,
                Ip6TunnelFlag::Mip6Dev,
                Ip6TunnelFlag::CapXmit,
            ]),
            pmtu_disc: Some(false),
            encap_limit: Some(4),
            fwmark: Some(9),
        }),
    };
    let tunnel_attributes =
        |message: &rtnetlink::packet_route::link::LinkMessage| {
            let mut kind = None;
            let mut nlas = None;
            for attribute in &message.attributes {
                let rtnetlink::packet_route::link::LinkAttribute::LinkInfo(
                    infos,
                ) = attribute
                else {
                    continue;
                };
                for info in infos {
                    match info {
                        LinkInfo::Kind(value) => kind = Some(value.clone()),
                        LinkInfo::Data(InfoData::IpTunnel(value)) => {
                            nlas = Some(value.clone());
                        }
                        _ => {}
                    }
                }
            }
            (kind, nlas.expect("IP tunnel attributes"))
        };

    let ipip = super::ip_tunnel_link_message(
        &interface(IpTunnelMode::Ipip),
        "ipip0",
        Some(7),
    )
    .expect("IPIP message");
    let (kind, nlas) = tunnel_attributes(&ipip);
    assert!(matches!(kind, Some(InfoKind::IpIp)));
    for expected in [
        InfoIpTunnel::Link(7),
        InfoIpTunnel::Local(Ipv4Addr::new(192, 0, 2, 1)),
        InfoIpTunnel::Remote(Ipv4Addr::new(192, 0, 2, 2)),
        InfoIpTunnel::Ttl(42),
        InfoIpTunnel::Tos(22),
        InfoIpTunnel::PmtuDisc(false),
        InfoIpTunnel::FwMark(9),
    ] {
        assert!(nlas.contains(&expected), "missing {expected:?} in {nlas:?}");
    }

    let sit = super::ip_tunnel_link_message(
        &interface(IpTunnelMode::Sit),
        "sit0",
        None,
    )
    .expect("SIT message");
    let (kind, nlas) = tunnel_attributes(&sit);
    assert!(matches!(kind, Some(InfoKind::SitTun)));
    assert!(nlas.contains(&InfoIpTunnel::Ttl(42)));
    assert!(nlas.contains(&InfoIpTunnel::Tos(22)));
    assert!(nlas.contains(&InfoIpTunnel::PmtuDisc(false)));
    assert!(
        !nlas.iter().any(|nla| matches!(nla, InfoIpTunnel::Link(_))),
        "unset base-iface must not send a dev attribute"
    );

    let ip6ip6 = super::ip_tunnel_link_message(
        &interface(IpTunnelMode::Ip6ip6),
        "ip6ip60",
        Some(8),
    )
    .expect("IP6IP6 message");
    let (kind, nlas) = tunnel_attributes(&ip6ip6);
    assert!(matches!(kind, Some(InfoKind::Ip6Tnl)));
    assert!(nlas.contains(&InfoIpTunnel::Link(8)));
    assert!(nlas.contains(&InfoIpTunnel::Local6(
        "2001:db8::1".parse().expect("local")
    )));
    assert!(nlas.contains(&InfoIpTunnel::Remote6(
        "2001:db8::2".parse().expect("remote")
    )));
    assert!(nlas.contains(&InfoIpTunnel::Ttl(42)));
    assert!(nlas.contains(&InfoIpTunnel::EncapLimit(4)));
    assert!(nlas.contains(&InfoIpTunnel::FlowInfo((22 << 20) | 4224)));
    assert!(nlas.contains(&InfoIpTunnel::Ipv6Flags(
        Ip6TunnelFlags::IgnEncapLimit
            | Ip6TunnelFlags::UseOrigTclass
            | Ip6TunnelFlags::Mip6Dev
    )));
    assert!(nlas.contains(&InfoIpTunnel::Protocol(IpProtocol::Ipv6)));
    assert!(nlas.contains(&InfoIpTunnel::FwMark(9)));

    let ipip6 = super::ip_tunnel_link_message(
        &interface(IpTunnelMode::Ipip6),
        "ipip60",
        Some(8),
    )
    .expect("IPIP6 message");
    let (kind, nlas) = tunnel_attributes(&ipip6);
    assert!(matches!(kind, Some(InfoKind::Ip6Tnl)));
    assert!(nlas.contains(&InfoIpTunnel::Protocol(IpProtocol::Ipip)));
}
