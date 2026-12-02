// SPDX-License-Identifier: Apache-2.0

use std::net::{IpAddr, Ipv6Addr};

use zyri::{
    LinkId, LinkIncarnation, LinkUdevState, NetworkNamespaceId, ObservedLink,
    UdevState,
};

use super::{
    OPTION_DNSSL, OPTION_MTU, OPTION_PREFIX_INFORMATION, OPTION_RDNSS,
    OPTION_ROUTE_INFORMATION, RaSolicitRequest, parse_advertisement,
};

fn link() -> ObservedLink {
    ObservedLink {
        id: LinkId::new(
            NetworkNamespaceId::new(1, 2),
            7,
            LinkIncarnation::new(3),
        ),
        name: "eth0".to_owned(),
        alternative_names: Vec::new(),
        kind: Some("ethernet".to_owned()),
        controller: None,
        mtu: Some(1500),
        hardware_address: Some("02:00:00:00:00:07".to_owned()),
        permanent_mac: Some("02:00:00:00:00:07".to_owned()),
        sysfs_path: None,
        admin_up: true,
        carrier: true,
        running: true,
        oper_state: "UP".to_owned(),
        udev: LinkUdevState {
            state: UdevState::Ready,
            identity: None,
            initialized_usec: None,
        },
        wifi_phy: None,
        address_network_key: None,
        phy_authorized: true,
    }
}

fn advertisement(options: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut packet = vec![
        134, 0, 0, 0, // type, code, checksum
        64, 0x08, 0x07, 0x08, // hop limit, high preference, lifetime
        0, 0, 0, 0, // reachable
        0, 0, 0, 0, // retransmit
    ];
    for (kind, value) in options {
        let mut value = value.clone();
        while (value.len() + 2) % 8 != 0 {
            value.push(0);
        }
        packet.push(*kind);
        packet.push(((value.len() + 2) / 8) as u8);
        packet.extend_from_slice(&value);
    }
    packet
}

fn prefix_option(
    prefix: Ipv6Addr,
    length: u8,
    flags: u8,
    valid: u32,
    preferred: u32,
) -> Vec<u8> {
    let mut value = vec![length, flags];
    value.extend_from_slice(&valid.to_be_bytes());
    value.extend_from_slice(&preferred.to_be_bytes());
    value.extend_from_slice(&[0; 4]);
    value.extend_from_slice(&prefix.octets());
    value
}

#[test]
fn advertisement_with_rdnss_and_dnssl_is_parsed() {
    let link = link();
    let request = RaSolicitRequest {
        profile: "lan",
        link: &link,
        network_key: "wired:mac:020000000007",
        profile_generation: 1,
        source: None,
    };
    let mut dnssl = vec![0, 0, 0x00, 0x01, 0x51, 0x80];
    dnssl.extend_from_slice(&[
        7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 4, b't', b'e', b's', b't',
        0,
    ]);
    let mut rdnss = vec![0, 0, 0x00, 0x01, 0x51, 0x80];
    rdnss.extend_from_slice(
        &"2001:db8::53".parse::<Ipv6Addr>().expect("DNS").octets(),
    );
    let packet = advertisement(&[
        (
            OPTION_PREFIX_INFORMATION,
            prefix_option(
                "2001:db8:1::".parse().expect("prefix"),
                64,
                0xc0,
                3600,
                1800,
            ),
        ),
        (OPTION_MTU, vec![0, 0, 0, 0, 0x05, 0x78]),
        (OPTION_RDNSS, rdnss),
        (OPTION_DNSSL, dnssl),
    ]);
    let facts = parse_advertisement(
        &packet,
        "fe80::1".parse().expect("router"),
        &request,
    )
    .expect("parse advertisement");
    assert_eq!(facts.routers.len(), 1);
    assert_eq!(facts.prefixes.len(), 1);
    assert_eq!(facts.prefixes[0].prefix.prefix_len, 64);
    assert!(facts.prefixes[0].autonomous);
    assert_eq!(facts.mtu.as_ref().expect("MTU").mtu, 1400);
    assert_eq!(
        facts.dns_servers[0].address,
        "2001:db8::53".parse::<Ipv6Addr>().expect("DNS")
    );
    assert_eq!(facts.search_domains[0].domain, "example.test");
}

#[test]
fn advertisement_without_rdnss_or_dnssl_has_no_dns_facts() {
    let link = link();
    let request = RaSolicitRequest {
        profile: "lan",
        link: &link,
        network_key: "key",
        profile_generation: 1,
        source: None,
    };
    let packet = advertisement(&[(
        OPTION_PREFIX_INFORMATION,
        prefix_option(
            "2001:db8:1::".parse().expect("prefix"),
            64,
            0xc0,
            3600,
            1800,
        ),
    )]);
    let facts = parse_advertisement(
        &packet,
        "fe80::1".parse().expect("router"),
        &request,
    )
    .expect("parse");
    assert!(facts.dns_servers.is_empty());
    assert!(facts.search_domains.is_empty());
}

#[test]
fn route_information_and_foreign_source_are_handled() {
    let link = link();
    let request = RaSolicitRequest {
        profile: "lan",
        link: &link,
        network_key: "key",
        profile_generation: 1,
        source: None,
    };
    let mut route = vec![56, 0x08, 0, 0, 0x0e, 0x10];
    route.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 2, 0]);
    let packet = advertisement(&[(OPTION_ROUTE_INFORMATION, route)]);
    let facts = parse_advertisement(
        &packet,
        "fe80::1".parse().expect("router"),
        &request,
    )
    .expect("route information");
    assert_eq!(facts.routes.len(), 1);
    assert_eq!(
        facts.routes[0].destination,
        zyri::IpPrefix::new(
            IpAddr::V6("2001:db8:2::".parse().expect("prefix")),
            56
        )
        .expect("prefix")
    );
    assert!(
        parse_advertisement(
            &packet,
            "2001:db8::1".parse().expect("global source"),
            &request
        )
        .is_err()
    );
}
