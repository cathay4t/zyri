// SPDX-License-Identifier: Apache-2.0

use super::{
    DNS_TYPE_OPT, FLAG_CD, FLAG_QR, FLAG_RA, FLAG_RD, FLAG_TC, Name, Query,
    Section, append_edns_ack, error_response, parse_query, parse_response,
    response_matches_query, rewrite_cached, truncated_response,
};

fn encode_name(name: &str) -> Vec<u8> {
    let mut encoded = Vec::new();
    if !name.is_empty() {
        for label in name.split('.') {
            encoded.push(u8::try_from(label.len()).expect("label"));
            encoded.extend_from_slice(label.as_bytes());
        }
    }
    encoded.push(0);
    encoded
}

fn query_packet(name: &str, qtype: u16, id: u16) -> Vec<u8> {
    let mut packet = Vec::new();
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&FLAG_RD.to_be_bytes());
    packet.extend_from_slice(&1_u16.to_be_bytes());
    packet.extend_from_slice(&0_u16.to_be_bytes());
    packet.extend_from_slice(&0_u16.to_be_bytes());
    packet.extend_from_slice(&0_u16.to_be_bytes());
    packet.extend_from_slice(&encode_name(name));
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&1_u16.to_be_bytes());
    packet
}

fn query_with_opt(name: &str, qtype: u16, id: u16) -> Vec<u8> {
    query_with_opt_options(name, qtype, id, None)
}

fn query_with_opt_options(
    name: &str,
    qtype: u16,
    id: u16,
    option: Option<(u16, &[u8])>,
) -> Vec<u8> {
    let mut packet = query_packet(name, qtype, id);
    packet[10..12].copy_from_slice(&1_u16.to_be_bytes());
    packet.push(0);
    packet.extend_from_slice(&DNS_TYPE_OPT.to_be_bytes());
    packet.extend_from_slice(&1232_u16.to_be_bytes());
    packet.extend_from_slice(&0x0000_8000_u32.to_be_bytes());
    let rdata = option.map_or_else(Vec::new, |(code, data)| {
        let mut rdata = Vec::new();
        rdata.extend_from_slice(&code.to_be_bytes());
        rdata.extend_from_slice(
            &u16::try_from(data.len())
                .expect("option data")
                .to_be_bytes(),
        );
        rdata.extend_from_slice(data);
        rdata
    });
    packet.extend_from_slice(
        &u16::try_from(rdata.len()).expect("rdata").to_be_bytes(),
    );
    packet.extend_from_slice(&rdata);
    packet
}

fn response_packet(
    query: &Query,
    answers: &[(&str, u16, u32, &[u8])],
    authority: &[(&str, u16, u32, &[u8])],
    rcode: u8,
) -> Vec<u8> {
    let mut packet = Vec::new();
    packet.extend_from_slice(&query.id.to_be_bytes());
    packet.extend_from_slice(
        &(FLAG_QR | FLAG_RD | FLAG_RA | u16::from(rcode)).to_be_bytes(),
    );
    packet.extend_from_slice(&1_u16.to_be_bytes());
    packet.extend_from_slice(
        &u16::try_from(answers.len())
            .expect("answer count")
            .to_be_bytes(),
    );
    packet.extend_from_slice(
        &u16::try_from(authority.len())
            .expect("authority count")
            .to_be_bytes(),
    );
    packet.extend_from_slice(&0_u16.to_be_bytes());
    packet.extend_from_slice(&encode_name(&query.name.as_key()));
    packet.extend_from_slice(&query.qtype.to_be_bytes());
    packet.extend_from_slice(&query.qclass.to_be_bytes());
    for (name, kind, ttl, rdata) in answers.iter().chain(authority) {
        packet.extend_from_slice(&encode_name(name));
        packet.extend_from_slice(&kind.to_be_bytes());
        packet.extend_from_slice(&1_u16.to_be_bytes());
        packet.extend_from_slice(&ttl.to_be_bytes());
        packet.extend_from_slice(
            &u16::try_from(rdata.len()).expect("rdata len").to_be_bytes(),
        );
        packet.extend_from_slice(rdata);
    }
    packet
}

fn soa_rdata(minimum: u32) -> Vec<u8> {
    let mut rdata = encode_name("ns.example.test");
    rdata.extend_from_slice(&encode_name("hostmaster.example.test"));
    rdata.extend_from_slice(&1_u32.to_be_bytes());
    rdata.extend_from_slice(&3600_u32.to_be_bytes());
    rdata.extend_from_slice(&600_u32.to_be_bytes());
    rdata.extend_from_slice(&86400_u32.to_be_bytes());
    rdata.extend_from_slice(&minimum.to_be_bytes());
    rdata
}

#[test]
fn query_parsing_supports_edns_and_rejects_trailing_bytes() {
    let packet = query_with_opt("Example.Test", 1, 7);
    let query = parse_query(&packet).expect("parse query");
    assert_eq!(query.id, 7);
    assert_eq!(query.name.as_key(), "example.test");
    assert_eq!(query.qtype, 1);
    assert!(query.dnssec_ok());
    assert_eq!(query.udp_payload_size(), 1232);

    let mut trailing = packet;
    trailing.push(0);
    parse_query(&trailing).expect_err("trailing byte");
}

#[test]
fn signed_queries_and_responses_are_not_cacheable() {
    let mut packet = query_packet("example.test", 1, 21);
    packet[10..12].copy_from_slice(&1_u16.to_be_bytes());
    packet.push(0);
    packet.extend_from_slice(&250_u16.to_be_bytes());
    packet.extend_from_slice(&255_u16.to_be_bytes());
    packet.extend_from_slice(&0_u32.to_be_bytes());
    packet.extend_from_slice(&0_u16.to_be_bytes());
    let query = parse_query(&packet).expect("query");
    assert!(!query.cacheable);

    let mut response = response_packet(
        &query,
        &[("example.test", 1, 300, &[192, 0, 2, 1])],
        &[],
        0,
    );
    response[10..12].copy_from_slice(&1_u16.to_be_bytes());
    response.push(0);
    response.extend_from_slice(&250_u16.to_be_bytes());
    response.extend_from_slice(&255_u16.to_be_bytes());
    response.extend_from_slice(&0_u32.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    let parsed = parse_response(&response).expect("response");
    assert!(!parsed.cacheable);
    assert_eq!(parsed.cache_ttl(), None);
}

#[test]
fn cache_sensitive_edns_options_bypass_the_cache() {
    let cookie = query_with_opt_options(
        "example.test",
        1,
        30,
        Some((10, &[1, 2, 3, 4])),
    );
    let query = parse_query(&cookie).expect("cookie query");
    assert!(!query.cacheable);

    let padding = query_with_opt_options(
        "example.test",
        1,
        31,
        Some((12, &[0, 0, 0, 0])),
    );
    let query = parse_query(&padding).expect("padding query");
    assert!(query.cacheable);

    let mut malformed = query_packet("example.test", 1, 32);
    malformed[10..12].copy_from_slice(&1_u16.to_be_bytes());
    malformed.push(0);
    malformed.extend_from_slice(&DNS_TYPE_OPT.to_be_bytes());
    malformed.extend_from_slice(&1232_u16.to_be_bytes());
    malformed.extend_from_slice(&0_u32.to_be_bytes());
    malformed.extend_from_slice(&6_u16.to_be_bytes());
    malformed.extend_from_slice(&8_u16.to_be_bytes());
    malformed.extend_from_slice(&10_u16.to_be_bytes());
    malformed.extend_from_slice(&[0, 0]);
    parse_query(&malformed).expect_err("malformed OPT");

    let query =
        parse_query(&query_packet("example.test", 1, 33)).expect("plain query");
    let mut response = response_packet(
        &query,
        &[("example.test", 1, 300, &[192, 0, 2, 1])],
        &[],
        0,
    );
    response[10..12].copy_from_slice(&1_u16.to_be_bytes());
    response.push(0);
    response.extend_from_slice(&DNS_TYPE_OPT.to_be_bytes());
    response.extend_from_slice(&1232_u16.to_be_bytes());
    response.extend_from_slice(&0_u32.to_be_bytes());
    response.extend_from_slice(&11_u16.to_be_bytes());
    response.extend_from_slice(&8_u16.to_be_bytes());
    response.extend_from_slice(&7_u16.to_be_bytes());
    response.extend_from_slice(&[0, 1, 24, 0, 0, 2, 0]);
    let response = parse_response(&response).expect("ECS response");
    assert!(!response.cacheable);
    assert_eq!(response.cache_ttl(), None);
}

#[test]
fn compression_loops_are_rejected() {
    let mut packet = query_packet("example.test", 1, 1);
    // Replace the question name with a pointer to itself.
    packet[12] = 0xc0;
    packet[13] = 12;
    parse_query(&packet).expect_err("self pointer");
}

#[test]
fn positive_ttls_and_cache_offsets_are_reported() {
    let query =
        parse_query(&query_packet("example.test", 1, 9)).expect("query");
    let packet = response_packet(
        &query,
        &[
            ("example.test", 1, 300, &[192, 0, 2, 1]),
            ("example.test", 1, 120, &[192, 0, 2, 2]),
        ],
        &[],
        0,
    );
    let response = parse_response(&packet).expect("response");
    assert_eq!(response.positive_ttl, Some(120));
    assert_eq!(response.cache_ttl(), Some(120));
    assert_eq!(response.ttl_offsets().len(), 2);
    assert!(
        response
            .records
            .iter()
            .all(|record| { record.section == Section::Answer })
    );
    let rewritten =
        rewrite_cached(&packet, &response.ttl_offsets(), &query, 20);
    let response = parse_response(&rewritten).expect("rewritten");
    assert_eq!(response.positive_ttl, Some(100));
    assert!(response_matches_query(&response, &query));
}

#[test]
fn negative_ttl_uses_soa_minimum() {
    let query =
        parse_query(&query_packet("missing.test", 1, 10)).expect("query");
    let soa = soa_rdata(60);
    let packet =
        response_packet(&query, &[], &[("missing.test", 6, 300, &soa)], 3);
    let response = parse_response(&packet).expect("response");
    assert_eq!(response.negative_ttl, Some(60));
    assert_eq!(response.cache_ttl(), Some(60));

    let no_soa = response_packet(&query, &[], &[], 0);
    let response = parse_response(&no_soa).expect("response");
    assert_eq!(response.cache_ttl(), None);

    let servfail =
        response_packet(&query, &[], &[("missing.test", 6, 300, &soa)], 2);
    let response = parse_response(&servfail).expect("response");
    assert_eq!(response.cache_ttl(), None);
}

#[test]
fn ttl_zero_disables_caching() {
    let query =
        parse_query(&query_packet("example.test", 1, 11)).expect("query");
    let packet = response_packet(
        &query,
        &[("example.test", 1, 0, &[192, 0, 2, 1])],
        &[],
        0,
    );
    let response = parse_response(&packet).expect("response");
    assert_eq!(response.cache_ttl(), Some(0));
}

#[test]
fn opt_is_stripped_and_reacknowledged() {
    let packet = query_with_opt("example.test", 1, 12);
    let query = parse_query(&packet).expect("query");
    let mut response = response_packet(
        &query,
        &[("example.test", 1, 300, &[192, 0, 2, 1])],
        &[],
        0,
    );
    // Add an OPT record to the response.
    response[10..12].copy_from_slice(&1_u16.to_be_bytes());
    response.push(0);
    response.extend_from_slice(&DNS_TYPE_OPT.to_be_bytes());
    response.extend_from_slice(&1232_u16.to_be_bytes());
    response.extend_from_slice(&0_u32.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    let parsed = parse_response(&response).expect("response");
    assert_eq!(parsed.opt_records.len(), 1);
    let stored = parsed.without_opt(&response);
    let parsed_stored = parse_response(&stored).expect("stored");
    assert!(parsed_stored.opt_records.is_empty());

    let rewritten =
        rewrite_cached(&stored, &parsed_stored.ttl_offsets(), &query, 5);
    let mut client = rewritten;
    append_edns_ack(&mut client, &query);
    let client = parse_response(&client).expect("client response");
    assert_eq!(client.opt_records.len(), 1);
    assert_eq!(client.positive_ttl, Some(295));
}

#[test]
fn truncated_and_error_replies_are_bounded() {
    let packet = query_packet("example.test", 1, 13);
    let query = parse_query(&packet).expect("query");
    let truncated = truncated_response(&query, &packet);
    let parsed = parse_response(&truncated).expect("truncated");
    assert!(parsed.truncated);
    assert!(parsed.flags & FLAG_TC != 0);

    let error = error_response(&query, 2);
    assert_eq!(error.len(), packet.len());
}

#[test]
fn malformed_packets_never_panic() {
    let valid = query_with_opt("example.test", 1, 1);
    let mut state = 0x1234_5678_u32;
    for length in 0..valid.len() * 2 {
        for _ in 0..32 {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let mut packet = valid.clone();
            let index = (state as usize) % packet.len();
            packet[index] ^= (state >> 8) as u8;
            packet.truncate(length.min(packet.len()));
            let _ = parse_query(&packet);
            let _ = parse_response(&packet);
        }
    }
}

#[test]
fn compression_pointers_are_bounded() {
    let mut packet = query_packet("a.test", 1, 1);
    packet[12] = 0xc0;
    packet[13] = 14;
    let _ = parse_query(&packet);
    let name = Name::from_canonical("a.b.c");
    assert!(name.ends_with(&Name::from_canonical("b.c")));
    assert!(!name.ends_with(&Name::from_canonical("a.b")));
    let _ = FLAG_CD;
}
