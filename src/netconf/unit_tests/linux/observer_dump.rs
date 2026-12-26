// SPDX-License-Identifier: Apache-2.0

use std::{
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::{SystemTime, UNIX_EPOCH},
};

use rtnetlink::packet_route::link::{
    AfSpecInet6, AfSpecUnspec, BondAdSelect as KernelBondAdSelect,
    BondAllPortActive as KernelBondAllPortActive,
    BondArpAllTargets as KernelBondArpAllTargets,
    BondArpValidate as KernelBondArpValidate,
    BondFailOverMac as KernelBondFailOverMac,
    BondLacpRate as KernelBondLacpRate, BondMode as KernelBondMode,
    BondPrimaryReselect as KernelBondPrimaryReselect,
    BondXmitHashPolicy as KernelBondXmitHashPolicy, Inet6IfaceFlags, InfoBond,
    InfoBondPort, InfoData, InfoPortData, LinkAttribute, LinkInfo, LinkMessage,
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

#[test]
fn bond_observation_reads_lacp_and_arp_options() {
    use super::link_bond_attributes;

    let mut message = LinkMessage::default();
    message
        .attributes
        .push(LinkAttribute::LinkInfo(vec![LinkInfo::Data(
            InfoData::Bond(vec![
                InfoBond::Mode(KernelBondMode::Ieee8023Ad),
                InfoBond::MiiMon(100),
                InfoBond::UpDelay(200),
                InfoBond::DownDelay(300),
                InfoBond::PeerNotifDelay(100),
                InfoBond::UseCarrier(true),
                InfoBond::ArpInterval(0),
                InfoBond::ArpValidate(KernelBondArpValidate::Active),
                InfoBond::ArpAllTargets(KernelBondArpAllTargets::All),
                InfoBond::PrimaryReselect(KernelBondPrimaryReselect::Better),
                InfoBond::FailOverMac(KernelBondFailOverMac::Active),
                InfoBond::XmitHashPolicy(KernelBondXmitHashPolicy::Layer34),
                InfoBond::ResendIgmp(4),
                InfoBond::NumPeerNotif(2),
                InfoBond::AllPortsActive(KernelBondAllPortActive::Delivered),
                InfoBond::MinLinks(1),
                InfoBond::LpInterval(2),
                InfoBond::PacketsPerPort(3),
                InfoBond::AdLacpActive(true),
                InfoBond::AdLacpRate(KernelBondLacpRate::Fast),
                InfoBond::AdSelect(KernelBondAdSelect::ActorPortPrio),
                InfoBond::AdActorSysPrio(100),
                InfoBond::AdUserPortKey(5),
                InfoBond::AdActorSystem([2, 0, 0, 0, 0, 1]),
                InfoBond::TlbDynamicLb(false),
                InfoBond::MissedMax(2),
                InfoBond::NsIp6Target(vec![
                    "fd00::1".parse().expect("IPv6 target"),
                ]),
            ]),
        )]));
    let (bond, port) = link_bond_attributes(&message);
    assert!(port.is_none());
    let bond = bond.expect("bond observation");
    assert_eq!(bond.mode, Some(zyri::BondMode::Lacp));
    assert_eq!(bond.primary_ifindex, None);
    let options = &bond.options;
    assert_eq!(options.miimon, Some(100));
    assert_eq!(options.updelay, Some(200));
    assert_eq!(options.downdelay, Some(300));
    assert_eq!(options.peer_notif_delay, Some(100));
    assert_eq!(options.use_carrier, Some(true));
    assert_eq!(options.arp_interval, Some(0));
    assert_eq!(options.arp_validate, None);
    assert_eq!(options.arp_all_targets, Some(zyri::BondArpAllTargets::All));
    assert_eq!(
        options.primary_reselect,
        Some(zyri::BondPrimaryReselect::Better)
    );
    assert_eq!(options.fail_over_mac, None);
    assert_eq!(
        options.xmit_hash_policy,
        Some(zyri::BondXmitHashPolicy::Layer34)
    );
    assert_eq!(options.resend_igmp, Some(4));
    assert_eq!(options.num_grat_arp, Some(2));
    assert_eq!(options.num_unsol_na, Some(2));
    assert_eq!(
        options.all_ports_active,
        Some(zyri::BondAllPortActive::Delivered)
    );
    assert_eq!(options.min_links, Some(1));
    assert_eq!(options.lp_interval, Some(2));
    assert_eq!(options.packets_per_port, None);
    assert_eq!(options.lacp_active, Some(true));
    assert_eq!(options.lacp_rate, Some(zyri::BondLacpRate::Fast));
    assert_eq!(options.ad_select, Some(zyri::BondAdSelect::ActorPortPrio));
    assert_eq!(options.ad_actor_sys_prio, Some(100));
    assert_eq!(options.ad_user_port_key, Some(5));
    assert_eq!(
        options.ad_actor_system.as_deref(),
        Some("02:00:00:00:00:01")
    );
    assert_eq!(options.tlb_dynamic_lb, None);
    assert_eq!(options.arp_missed_max, None);
    assert_eq!(
        options.ns_ip6_target.as_deref(),
        Some(["fd00::1".parse().expect("IPv6 target")].as_slice())
    );

    let mut message = LinkMessage::default();
    message.attributes.push(LinkAttribute::LinkInfo(vec![
        LinkInfo::Data(InfoData::Bond(vec![
            InfoBond::Mode(KernelBondMode::ActiveBackup),
            InfoBond::MiiMon(0),
            InfoBond::UpDelay(0),
            InfoBond::DownDelay(0),
            InfoBond::PeerNotifDelay(0),
            InfoBond::ArpInterval(100),
            InfoBond::ArpIpTarget(vec![
                "192.0.2.1".parse().expect("IPv4 target"),
                "192.0.2.2".parse().expect("IPv4 target"),
            ]),
            InfoBond::ArpValidate(KernelBondArpValidate::FilterActive),
            InfoBond::ArpAllTargets(KernelBondArpAllTargets::All),
            InfoBond::MissedMax(5),
            InfoBond::FailOverMac(KernelBondFailOverMac::Follow),
            InfoBond::Primary(7),
            InfoBond::PrimaryReselect(KernelBondPrimaryReselect::Failure),
        ])),
        LinkInfo::PortData(InfoPortData::BondPort(vec![
            InfoBondPort::Prio(-5),
            InfoBondPort::QueueId(3),
        ])),
    ]));
    let (bond, port) = link_bond_attributes(&message);
    let bond = bond.expect("active-backup observation");
    assert_eq!(bond.mode, Some(zyri::BondMode::ActiveBackup));
    assert_eq!(bond.primary_ifindex, Some(7));
    let options = &bond.options;
    assert_eq!(options.miimon, Some(0));
    assert_eq!(options.updelay, None);
    assert_eq!(options.downdelay, None);
    assert_eq!(options.peer_notif_delay, None);
    assert_eq!(options.arp_interval, Some(100));
    assert_eq!(
        options.arp_ip_target.as_deref(),
        Some("192.0.2.1,192.0.2.2")
    );
    assert_eq!(
        options.arp_validate,
        Some(zyri::BondArpValidate::FilterActive)
    );
    assert_eq!(options.arp_missed_max, Some(5));
    assert_eq!(options.fail_over_mac, Some(zyri::BondFailOverMac::Follow));
    assert_eq!(
        options.primary_reselect,
        Some(zyri::BondPrimaryReselect::Failure)
    );
    let port = port.expect("bond port observation");
    assert_eq!(port.priority, Some(-5));
    assert_eq!(port.queue_id, Some(3));
}
