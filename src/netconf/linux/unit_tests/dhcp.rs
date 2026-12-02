// SPDX-License-Identifier: Apache-2.0

use std::net::{IpAddr, Ipv4Addr};

use zyri::{
    Dhcp4Config, Dhcp4Route, IpPrefix, LinkId, LinkIncarnation, LinkUdevState,
    NetworkNamespaceId, ObservedLink, UdevState,
};

use super::{
    DHCPACK, DHCPOFFER, Dhcp4ExchangeRequest, DhcpReply, MAGIC_COOKIE,
    OPTION_CLASSLESS_ROUTES, OPTION_DNS, OPTION_LEASE_TIME,
    OPTION_MESSAGE_TYPE, OPTION_MTU, OPTION_RENEWAL_TIME,
    OPTION_SERVER_IDENTIFIER, OPTION_SUBNET_MASK, RequestPacket, decode_reply,
    dhcp_udp_payload, encode_request, internet_checksum, ipv4_udp_packet,
    lease_from_reply, parse_domain_search,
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

fn reply_packet(options: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut packet = vec![0_u8; 240];
    packet[0] = 2;
    packet[1] = 1;
    packet[2] = 6;
    packet[4..8].copy_from_slice(&42_u32.to_be_bytes());
    packet[16..20].copy_from_slice(&[192, 0, 2, 10]);
    packet[28..34].copy_from_slice(&[2, 0, 0, 0, 0, 7]);
    packet[236..240].copy_from_slice(&MAGIC_COOKIE);
    for (code, value) in options {
        packet.push(*code);
        packet.push(value.len() as u8);
        packet.extend_from_slice(value);
    }
    packet.push(255);
    packet
}

fn base_options(kind: u8) -> Vec<(u8, Vec<u8>)> {
    vec![
        (OPTION_MESSAGE_TYPE, vec![kind]),
        (
            OPTION_SERVER_IDENTIFIER,
            Ipv4Addr::new(192, 0, 2, 1).octets().to_vec(),
        ),
        (
            OPTION_SUBNET_MASK,
            Ipv4Addr::new(255, 255, 255, 0).octets().to_vec(),
        ),
        (OPTION_LEASE_TIME, 3600_u32.to_be_bytes().to_vec()),
        (OPTION_RENEWAL_TIME, 1800_u32.to_be_bytes().to_vec()),
        (OPTION_MTU, 1400_u16.to_be_bytes().to_vec()),
        (OPTION_DNS, vec![192, 0, 2, 53, 198, 51, 100, 53]),
    ]
}

#[test]
fn offer_and_ack_parse_dns_mtu_and_lease_timers() {
    let options = base_options(DHCPACK);
    let packet = reply_packet(&options);
    let reply =
        decode_reply(&packet, 42, [2, 0, 0, 0, 0, 7]).expect("decode ACK");
    assert_eq!(reply.message_type, DHCPACK);
    assert_eq!(reply.dns_servers.len(), 2);
    assert_eq!(reply.mtu, Some(1400));
    assert_eq!(reply.lease_seconds, Some(3600));

    let link = link();
    let config = Dhcp4Config::default();
    let request = Dhcp4ExchangeRequest {
        profile: "lan",
        link: &link,
        config: &config,
        network_key: "wired:mac:020000000007",
        profile_generation: 9,
        previous: None,
    };
    let lease = lease_with_profile(&request, &reply, "lan");
    assert_eq!(lease.address.prefix_len, 24);
    assert_eq!(lease.dns_servers.len(), 2);
    assert_eq!(lease.search_domains, ["example.test"]);
    assert_eq!(
        lease.expires_at_unix_ms - lease.renewed_at_unix_ms,
        3_600_000
    );
}

#[test]
fn renewal_preserves_the_mtu_that_preceded_dhcp_management() {
    let link = link();
    let config = Dhcp4Config::default();
    let mut request = Dhcp4ExchangeRequest {
        profile: "lan",
        link: &link,
        config: &config,
        network_key: "wired:mac:020000000007",
        profile_generation: 9,
        previous: None,
    };
    let reply = decode_reply(
        &reply_packet(&base_options(DHCPACK)),
        42,
        [2, 0, 0, 0, 0, 7],
    )
    .expect("ACK");
    let initial =
        lease_from_reply(&request, &reply, 1_000).expect("initial lease");
    assert_eq!(initial.original_mtu, Some(1500));

    let renewing_link = zyri::ObservedLink {
        mtu: Some(1400),
        ..link.clone()
    };
    request.link = &renewing_link;
    request.previous = Some(&initial);
    let renewed =
        lease_from_reply(&request, &reply, 2_000).expect("renewed lease");
    assert_eq!(renewed.original_mtu, Some(1500));
}

#[test]
fn classless_routes_replace_router_option_defaults() {
    let mut options = base_options(DHCPOFFER);
    options.push((
        OPTION_CLASSLESS_ROUTES,
        vec![
            0, 192, 0, 2, 1, // default via .1
            24, 198, 51, 100, 192, 0, 2, 254, 25, 203, 0, 113, 128, 0, 0, 0, 0,
        ],
    ));
    let reply = decode_reply(&reply_packet(&options), 42, [2, 0, 0, 0, 0, 7])
        .expect("classless routes");
    assert_eq!(
        reply.classless_routes.expect("routes"),
        [
            Dhcp4Route {
                destination: None,
                gateway: Some(Ipv4Addr::new(192, 0, 2, 1)),
            },
            Dhcp4Route {
                destination: Some(
                    IpPrefix::new(
                        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)),
                        24,
                    )
                    .expect("prefix"),
                ),
                gateway: Some(Ipv4Addr::new(192, 0, 2, 254)),
            },
            Dhcp4Route {
                destination: Some(
                    IpPrefix::new(
                        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 128)),
                        25,
                    )
                    .expect("prefix"),
                ),
                gateway: None,
            },
        ]
    );
}

#[test]
fn domain_search_supports_rfc3397_compression() {
    let domains = parse_domain_search(&[
        7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 4, b't', b'e', b's', b't',
        0, 3, b'w', b'w', b'w', 0xc0, 0,
    ])
    .expect("compressed domains");
    assert_eq!(domains, ["example.test", "www.example.test"]);
}

#[test]
fn malformed_replies_and_foreign_transactions_are_rejected() {
    let packet = reply_packet(&base_options(DHCPACK));
    assert!(decode_reply(&packet, 41, [2, 0, 0, 0, 0, 7]).is_err());
    assert!(decode_reply(&packet, 42, [2, 0, 0, 0, 0, 8]).is_err());
    assert!(decode_reply(&packet[..200], 42, [2, 0, 0, 0, 0, 7]).is_err());
}

#[test]
fn discover_frame_contains_cookie_client_identity_and_request_list() {
    let packet = encode_request(&RequestPacket {
        transaction_id: 42,
        client_address: Ipv4Addr::UNSPECIFIED,
        mac: [2, 0, 0, 0, 0, 7],
        options: vec![
            (OPTION_MESSAGE_TYPE, vec![1]),
            (61, vec![1, 2, 0, 0, 0, 0, 7]),
        ],
    });
    assert_eq!(&packet[236..240], &MAGIC_COOKIE);
    assert_eq!(&packet[28..34], &[2, 0, 0, 0, 0, 7]);
    assert_eq!(&packet[240..243], &[OPTION_MESSAGE_TYPE, 1, 1]);
    assert_eq!(packet.last(), Some(&255));
}

#[test]
fn packet_capture_extracts_only_server_port_67_to_client_port_68() {
    let payload = b"dhcp";
    let mut frame = vec![0_u8; 14 + 20 + 8 + payload.len()];
    frame[12..14].copy_from_slice(&[0x08, 0x00]);
    frame[14] = 0x45;
    let total = frame.len() - 14;
    frame[16..18].copy_from_slice(&(total as u16).to_be_bytes());
    frame[23] = 17;
    let udp = 14 + 20;
    frame[udp..udp + 2].copy_from_slice(&67_u16.to_be_bytes());
    frame[udp + 2..udp + 4].copy_from_slice(&68_u16.to_be_bytes());
    frame[udp + 4..udp + 6]
        .copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    frame[udp + 8..].copy_from_slice(payload);
    assert_eq!(dhcp_udp_payload(&frame), Some(payload.as_slice()));

    frame[udp + 2..udp + 4].copy_from_slice(&69_u16.to_be_bytes());
    assert_eq!(dhcp_udp_payload(&frame), None);
}

#[test]
fn af_packet_payload_keeps_zero_source_and_valid_ip_checksum() {
    let packet =
        ipv4_udp_packet(b"dhcp", Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST)
            .expect("IPv4 DHCP packet");
    assert_eq!(&packet[12..16], &[0, 0, 0, 0]);
    assert_eq!(&packet[16..20], &[255, 255, 255, 255]);
    assert_eq!(internet_checksum(&packet[..20]), 0);
    assert_eq!(&packet[20..22], &68_u16.to_be_bytes());
    assert_eq!(&packet[22..24], &67_u16.to_be_bytes());
    assert_eq!(&packet[28..], b"dhcp");
}

fn lease_with_profile(
    request: &Dhcp4ExchangeRequest<'_>,
    reply: &DhcpReply,
    profile: &str,
) -> zyri::DhcpLease4 {
    let mut lease = lease_from_reply(request, reply, 1_000).expect("lease");
    assert_eq!(lease.profile, profile);
    lease.search_domains = vec!["example.test".to_owned()];
    lease
}
