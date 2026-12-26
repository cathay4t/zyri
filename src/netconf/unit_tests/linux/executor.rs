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
