// SPDX-License-Identifier: Apache-2.0

use std::{
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::{SystemTime, UNIX_EPOCH},
};

use rtnetlink::packet_route::link::{
    AfSpecInet6, AfSpecUnspec, Inet6IfaceFlags, LinkAttribute, LinkMessage,
};
use zyri::HIDE_SECRET_STR;

use super::{
    find_sysfs_link_in, is_wifi_phy, link_inet6_ra_flags,
    wireguard_observation_from_parsed,
};

#[test]
fn inet6_iface_flags_expose_ra_managed_and_otherconf() {
    let mut message = LinkMessage::default();
    message.attributes.push(LinkAttribute::AfSpecUnspec(vec![
        AfSpecUnspec::Inet6(vec![AfSpecInet6::Flags(
            Inet6IfaceFlags::RaManaged | Inet6IfaceFlags::OtherConf,
        )]),
    ]));

    assert_eq!(link_inet6_ra_flags(&message), (true, true));

    let mut message = LinkMessage::default();
    message.attributes.push(LinkAttribute::AfSpecUnspec(vec![
        AfSpecUnspec::Inet6(vec![AfSpecInet6::Flags(Inet6IfaceFlags::Ready)]),
    ]));
    assert_eq!(link_inet6_ra_flags(&message), (false, false));
}

#[test]
fn wireguard_observation_reports_runtime_state_and_hides_keys() {
    let mut peer = nl_wireguard::WireguardPeerParsed::default();
    peer.endpoint = Some("198.51.100.20:51820".parse().expect("endpoint"));
    peer.public_key = Some("peer-public-key".to_owned());
    peer.preshared_key = Some("peer-preshared-key".to_owned());
    peer.persistent_keepalive = Some(25);
    peer.rx_bytes = Some(1024);
    peer.tx_bytes = Some(2048);
    peer.protocol_version = Some(1);
    peer.allowed_ips = Some(vec![
        nl_wireguard::WireguardIpAddress {
            ip_addr: IpAddr::V4(Ipv4Addr::new(10, 200, 0, 0)),
            prefix_length: 24,
            flags: None,
        },
        nl_wireguard::WireguardIpAddress {
            ip_addr: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            prefix_length: 0,
            flags: None,
        },
    ]);

    let mut parsed = nl_wireguard::WireguardParsed::default();
    parsed.public_key = Some("device-public-key".to_owned());
    parsed.private_key = Some("device-private-key".to_owned());
    parsed.listen_port = Some(51820);
    parsed.fwmark = Some(7);
    parsed.peers = Some(vec![peer]);

    let config =
        wireguard_observation_from_parsed(parsed).expect("WireGuard config");

    assert_eq!(config.public_key.as_deref(), Some("device-public-key"));
    assert_eq!(config.private_key.as_deref(), Some(HIDE_SECRET_STR));
    assert_eq!(config.listen_port, Some(51820));
    assert_eq!(config.fwmark, Some(7));
    let peers = config.peers.expect("peers");
    assert_eq!(peers.len(), 1);
    let peer = &peers[0];
    assert_eq!(peer.public_key, "peer-public-key");
    assert_eq!(peer.preshared_key.as_deref(), Some(HIDE_SECRET_STR));
    assert_eq!(
        peer.endpoint,
        Some("198.51.100.20:51820".parse().expect("endpoint"))
    );
    assert_eq!(peer.persistent_keepalive, Some(25));
    assert_eq!(peer.rx_bytes, Some(1024));
    assert_eq!(peer.tx_bytes, Some(2048));
    assert_eq!(peer.protocol_version, Some(1));
    let allowed_ips = peer.allowed_ips.as_ref().expect("allowed IPs");
    assert_eq!(allowed_ips.len(), 2);
    assert_eq!(
        allowed_ips[0],
        zyri::WireguardIpAddress {
            ip: IpAddr::V4(Ipv4Addr::new(10, 200, 0, 0)),
            prefix_length: 24,
        }
    );
    assert_eq!(
        allowed_ips[1],
        zyri::WireguardIpAddress {
            ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            prefix_length: 0,
        }
    );
}

#[test]
fn sysfs_link_lookup_follows_the_ifindex_across_a_rename() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let root = std::env::temp_dir().join(format!(
        "zyri-observer-sysfs-{}-{nonce}",
        std::process::id()
    ));
    let old = root.join("wlp194s0");
    fs::create_dir_all(old.join("phy80211")).expect("create fake sysfs link");
    fs::write(old.join("ifindex"), "3\n").expect("write ifindex");

    let found = find_sysfs_link_in(&root, 3).expect("lookup by ifindex");
    assert_eq!(found.name, "wlp194s0");
    assert!(is_wifi_phy(Some(&found.path)));

    let renamed = root.join("wlan0");
    fs::rename(&old, &renamed).expect("rename fake sysfs link");
    let found = find_sysfs_link_in(&root, 3).expect("lookup after rename");
    assert_eq!(found.name, "wlan0");
    assert_eq!(
        found.path.file_name().and_then(|name| name.to_str()),
        Some("wlan0")
    );
    assert!(is_wifi_phy(Some(&found.path)));

    fs::remove_dir_all(&root).expect("remove fake sysfs root");
}

#[test]
fn route_metrics_and_multipath_are_flattened() {
    use std::collections::HashMap;

    use rtnetlink::packet_route::route::{
        RouteAddress, RouteAttribute, RouteMessage, RouteMetric,
        RouteMetricLock, RouteNextHop, RouteNextHopAttribute,
        RouteNextHopFlags, RouteProtocol, RouteScope, RouteType,
    };

    use super::normalize_routes;

    let links =
        HashMap::from([(2, "dummy0".to_owned()), (3, "dummy1".to_owned())]);
    let mut warnings = Vec::new();

    let mut message = RouteMessage::default();
    message.header.address_family =
        rtnetlink::packet_route::AddressFamily::Inet;
    message.header.protocol = RouteProtocol::Static;
    message.header.scope = RouteScope::Universe;
    message.header.kind = RouteType::Unicast;
    message.header.destination_prefix_length = 24;
    message.attributes = vec![
        RouteAttribute::Destination(RouteAddress::from(Ipv4Addr::new(
            198, 51, 100, 0,
        ))),
        RouteAttribute::Oif(2),
        RouteAttribute::Priority(100),
        RouteAttribute::Metrics(vec![
            RouteMetric::Lock(RouteMetricLock::Cwnd),
            RouteMetric::Cwnd(20),
            RouteMetric::InitCwnd(10),
            RouteMetric::InitRwnd(30),
            RouteMetric::Mtu(1400),
            RouteMetric::QuickAck(1),
            RouteMetric::AdvMss(1360),
        ]),
    ];
    let routes = normalize_routes(&message, &links, &mut warnings);
    assert_eq!(routes.len(), 1);
    let route = &routes[0];
    assert_eq!(route.cwnd, Some(20));
    assert_eq!(route.initcwnd, Some(10));
    assert_eq!(route.initrwnd, Some(30));
    assert_eq!(route.mtu, Some(1400));
    assert_eq!(route.quickack, Some(true));
    assert_eq!(route.advmss, Some(1360));

    let mut multipath = RouteMessage::default();
    multipath.header.address_family =
        rtnetlink::packet_route::AddressFamily::Inet;
    multipath.header.protocol = RouteProtocol::Static;
    multipath.header.scope = RouteScope::Universe;
    multipath.header.kind = RouteType::Unicast;
    multipath.header.destination_prefix_length = 24;
    let next_hop = |ifindex, address, hops| {
        let mut next_hop = RouteNextHop::default();
        next_hop.flags = RouteNextHopFlags::default();
        next_hop.hops = hops;
        next_hop.interface_index = ifindex;
        next_hop.attributes =
            vec![RouteNextHopAttribute::Gateway(RouteAddress::from(address))];
        next_hop
    };
    multipath.attributes = vec![
        RouteAttribute::Destination(RouteAddress::from(Ipv4Addr::new(
            198, 51, 100, 0,
        ))),
        RouteAttribute::Priority(100),
        RouteAttribute::MultiPath(vec![
            next_hop(2, Ipv4Addr::new(192, 0, 2, 1), 1),
            next_hop(3, Ipv4Addr::new(192, 0, 2, 2), 3),
        ]),
    ];
    let routes = normalize_routes(&multipath, &links, &mut warnings);
    assert_eq!(routes.len(), 2);
    assert_eq!(routes[0].output_ifindex, Some(2));
    assert_eq!(
        routes[0].gateway,
        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
    );
    assert_eq!(routes[0].weight, Some(2));
    assert_eq!(routes[1].output_ifindex, Some(3));
    assert_eq!(
        routes[1].gateway,
        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)))
    );
    assert_eq!(routes[1].weight, Some(4));
}
