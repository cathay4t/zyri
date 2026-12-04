// SPDX-License-Identifier: Apache-2.0

use std::net::{IpAddr, Ipv6Addr};

use zyri::{
    Dhcp6Mode, IpPrefix, LinkId, LinkIncarnation, LinkUdevState,
    NetworkNamespaceId, ObservedLink, UdevState,
};

use super::{
    ADVERTISE, Dhcp6ExchangeRequest, OPTION_CLIENT_ID, OPTION_DNS_SERVERS,
    OPTION_DOMAIN_SEARCH, OPTION_IA_ADDRESS, OPTION_IA_NA, OPTION_IA_PD,
    OPTION_IA_PREFIX, OPTION_SERVER_ID, REPLY, decode_message, encode_message,
    ia_address_value, ia_na_value, ia_pd_value, ia_prefix_value,
    lease_from_message,
};

const XID: [u8; 3] = [1, 2, 3];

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

fn request<'a>(
    link: &'a ObservedLink,
    onlink_prefixes: &'a [IpPrefix],
) -> Dhcp6ExchangeRequest<'a> {
    Dhcp6ExchangeRequest {
        profile: "lan",
        link,
        network_key: "wired:mac:020000000007",
        profile_generation: 1,
        iaid: 7,
        stateless: false,
        request_prefix_delegation: true,
        onlink_prefixes,
        previous: None,
    }
}

fn domain_search(domains: &[&str]) -> Vec<u8> {
    let mut value = Vec::new();
    for domain in domains {
        for label in domain.split('.') {
            value.push(label.len() as u8);
            value.extend_from_slice(label.as_bytes());
        }
        value.push(0);
    }
    value
}

fn reply(options: Vec<(u16, Vec<u8>)>) -> Vec<u8> {
    let mut all = vec![
        (OPTION_CLIENT_ID, vec![0, 3, 0, 1, 2, 0, 0, 0, 0, 7]),
        (OPTION_SERVER_ID, vec![0, 3, 0, 1, 2, 0, 0, 0, 0, 1]),
    ];
    all.extend(options);
    encode_message(REPLY, XID, &all)
}

#[test]
fn reply_parses_address_prefix_dns_and_domain_facts() {
    let address: Ipv6Addr = "2001:db8:1::100".parse().expect("address");
    let prefix = IpPrefix::new(
        IpAddr::V6("2001:db8:100::".parse().expect("prefix")),
        56,
    )
    .expect("prefix");
    let packet = reply(vec![
        (
            OPTION_IA_NA,
            ia_na_value(
                7,
                1_800,
                2_800,
                vec![(
                    OPTION_IA_ADDRESS,
                    ia_address_value(address, 1_800, 3_600),
                )],
            ),
        ),
        (
            OPTION_IA_PD,
            ia_pd_value(
                7,
                1_800,
                2_800,
                vec![(OPTION_IA_PREFIX, ia_prefix_value(prefix, 1_800, 3_600))],
            ),
        ),
        (
            OPTION_DNS_SERVERS,
            "2001:db8::53"
                .parse::<Ipv6Addr>()
                .expect("DNS")
                .octets()
                .to_vec(),
        ),
        (OPTION_DOMAIN_SEARCH, domain_search(&["example.test"])),
    ]);
    let message = decode_message(&packet, XID, REPLY).expect("decode reply");
    assert_eq!(message.ia_na.as_ref().expect("IA_NA").addresses.len(), 1);
    assert_eq!(message.ia_pd.as_ref().expect("IA_PD").prefixes.len(), 1);
    let link = link();
    let onlink = vec![
        IpPrefix::new(IpAddr::V6("2001:db8:1::".parse().expect("on-link")), 64)
            .expect("prefix"),
    ];
    let lease = lease_from_message(&request(&link, &onlink), &message, 1_000)
        .expect("lease");
    assert_eq!(lease.addresses.len(), 1);
    assert_eq!(lease.addresses[0].address.prefix_len, 64);
    assert_eq!(lease.delegated_prefixes.len(), 1);
    assert_eq!(lease.delegated_prefixes[0].prefix, prefix);
    assert_eq!(lease.dns_servers.len(), 1);
    assert_eq!(lease.search_domains, ["example.test"]);
    assert_eq!(lease.iaid, 7);
    assert_eq!(lease.server_duid, "00030001020000000001");
    assert!(lease.renew_at_unix_ms > 1_000);
    assert!(lease.rebind_at_unix_ms >= lease.renew_at_unix_ms);
    assert!(lease.expires_at_unix_ms >= lease.rebind_at_unix_ms);
}

#[test]
fn stateless_reply_without_ia_has_no_addresses() {
    let packet = reply(vec![(
        OPTION_DNS_SERVERS,
        "2001:db8::53"
            .parse::<Ipv6Addr>()
            .expect("DNS")
            .octets()
            .to_vec(),
    )]);
    let message = decode_message(&packet, XID, REPLY).expect("decode reply");
    let link = link();
    let mut request = request(&link, &[]);
    request.stateless = true;
    let lease = lease_from_message(&request, &message, 1_000).expect("lease");
    assert!(lease.addresses.is_empty());
    assert_eq!(lease.dns_servers.len(), 1);
    assert_eq!(lease.expires_at_unix_ms, 3_601_000);
}

#[test]
fn malformed_and_foreign_replies_are_rejected() {
    let packet = reply(Vec::new());
    assert!(decode_message(&packet, [9, 9, 9], REPLY).is_err());
    assert!(decode_message(&packet, XID, ADVERTISE).is_err());
    assert!(decode_message(&packet[..3], XID, REPLY).is_err());
    let bad_domain = reply(vec![(OPTION_DOMAIN_SEARCH, vec![0xc0, 0x00])]);
    assert!(decode_message(&bad_domain, XID, REPLY).is_err());
    let _ = Dhcp6Mode::Stateful;
}

#[test]
fn advertise_preference_and_ia_offer_are_parsed() {
    let packet = encode_message(
        ADVERTISE,
        XID,
        &[
            (OPTION_CLIENT_ID, vec![0, 3, 0, 1, 2, 0, 0, 0, 0, 7]),
            (OPTION_SERVER_ID, vec![0, 3, 0, 1, 2, 0, 0, 0, 0, 1]),
            (7, vec![255]),
            (
                OPTION_IA_NA,
                ia_na_value(
                    7,
                    0,
                    0,
                    vec![(
                        OPTION_IA_ADDRESS,
                        ia_address_value(
                            "2001:db8:1::100".parse().expect("address"),
                            1_800,
                            3_600,
                        ),
                    )],
                ),
            ),
        ],
    );
    let message = decode_message(&packet, XID, ADVERTISE).expect("advertise");
    assert_eq!(message.preference, Some(255));
    assert_eq!(message.ia_na.expect("IA_NA").addresses.len(), 1);
}
