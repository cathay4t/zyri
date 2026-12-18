// SPDX-License-Identifier: Apache-2.0

use std::net::{IpAddr, Ipv6Addr};

use super::{
    Dhcp6Address, Dhcp6DelegatedPrefix, Dhcp6Mode, DhcpLease6, Ipv6Config,
    RaDnsServer, RaMtu, RaPreference, RaPrefix, RaRouter, RaSearchDomain,
    RouterAdvertisementFacts,
};
use crate::{IpPrefix, LinkId};

fn link() -> LinkId {
    LinkId::new(3)
}

fn prefix(value: &str, length: u8) -> IpPrefix {
    IpPrefix::new(
        IpAddr::V6(value.parse::<Ipv6Addr>().expect("IPv6 address")),
        length,
    )
    .expect("prefix")
}

fn facts() -> RouterAdvertisementFacts {
    RouterAdvertisementFacts {
        profile: "lan".to_owned(),
        link: link(),
        network_key: "wired:mac:020000000001".to_owned(),
        profile_generation: 7,
        observed_at_unix_ms: 1_000,
        routers: vec![RaRouter {
            address: "fe80::1".parse().expect("router"),
            preference: RaPreference::High,
            expires_at_unix_ms: 181_000,
        }],
        prefixes: vec![RaPrefix {
            prefix: prefix("2001:db8:1::", 64),
            on_link: true,
            autonomous: true,
            preferred_until_unix_ms: 100_000,
            valid_until_unix_ms: 200_000,
        }],
        routes: Vec::new(),
        mtu: Some(RaMtu {
            mtu: 1400,
            original_mtu: Some(1500),
            expires_at_unix_ms: 181_000,
        }),
        dns_servers: vec![RaDnsServer {
            address: "2001:db8::53".parse().expect("DNS server"),
            expires_at_unix_ms: 121_000,
        }],
        search_domains: vec![RaSearchDomain {
            domain: "example.test".to_owned(),
            expires_at_unix_ms: 121_000,
        }],
    }
}

#[test]
fn facts_validate_merge_and_expire() {
    let mut facts = facts();
    facts.validate().expect("valid facts");
    assert_eq!(
        facts.selected_router(2_000).expect("router").preference,
        RaPreference::High
    );

    let mut update = facts.clone();
    update.observed_at_unix_ms = 2_000;
    update.routers[0].expires_at_unix_ms = 20_000;
    update.prefixes[0].valid_until_unix_ms = 5_000;
    update.prefixes[0].preferred_until_unix_ms = 4_000;
    update.dns_servers[0].expires_at_unix_ms = 4_000;
    update.search_domains.clear();
    update.mtu = None;
    facts.merge(update, 2_000).expect("merge");

    assert_eq!(facts.routers[0].expires_at_unix_ms, 20_000);
    assert_eq!(facts.dns_servers[0].expires_at_unix_ms, 4_000);
    assert_eq!(facts.search_domains[0].domain, "example.test");

    assert!(facts.prune(4_500));
    assert!(facts.dns_servers.is_empty());
    assert!(!facts.prefixes.is_empty());
    assert!(facts.prune(6_000));
    assert!(facts.prefixes.is_empty());
    assert!(facts.has_active_router(10_000));
    assert!(facts.mtu.is_some());
}

#[test]
fn explicit_zero_lifetimes_withdraw_entries() {
    let mut facts = facts();
    let mut update = facts.clone();
    update.observed_at_unix_ms = 2_000;
    update.routers[0].expires_at_unix_ms = 2_000;
    update.dns_servers[0].expires_at_unix_ms = 2_000;
    update.search_domains[0].expires_at_unix_ms = 2_000;
    update.mtu.as_mut().expect("MTU").expires_at_unix_ms = 2_000;
    facts.merge(update, 2_000).expect("withdraw");
    assert!(facts.routers.is_empty());
    assert!(facts.dns_servers.is_empty());
    assert!(facts.search_domains.is_empty());
    assert!(facts.mtu.is_none());
}

#[test]
fn ipv6_configuration_defaults_to_ra_and_validates_metric() {
    let config: Ipv6Config =
        serde_json::from_str("{}").expect("default IPv6 config");
    assert_eq!(config, Ipv6Config::default());
    assert!(config.ra);
    assert_eq!(config.dhcp6, Dhcp6Mode::Off);
    config.validate().expect("valid default");

    let invalid = Ipv6Config {
        route_metric: 0,
        ..Ipv6Config::default()
    };
    assert!(invalid.validate().is_err());
}

#[test]
fn ipv6_auto_route_metric_rejects_invalid_values() {
    let mut ipv6 = crate::InterfaceIpv6 {
        enabled: Some(true),
        autoconf: Some(true),
        auto_route_metric: Some(-2),
        ..crate::InterfaceIpv6::default()
    };
    assert!(ipv6.validate().is_err());
    ipv6.auto_route_metric = Some(i64::from(u32::MAX) + 1);
    assert!(ipv6.validate().is_err());
    ipv6.auto_route_metric = Some(-1);
    ipv6.validate().expect("-1 selects automatic metric");
}

#[test]
fn dhcp6_requires_autoconf_for_ra_authorization() {
    let invalid = Ipv6Config {
        ra: false,
        dhcp6: Dhcp6Mode::Stateful,
        ..Ipv6Config::default()
    };
    assert!(invalid.validate().is_err());
}

#[test]
fn dhcp6_lease_round_trips_and_rebinds() {
    let lease = DhcpLease6 {
        profile: "lan".to_owned(),
        link: link(),
        network_key: "wired:mac:020000000001".to_owned(),
        profile_generation: 9,
        iaid: 42,
        server_duid: "00030001020000000001".to_owned(),
        addresses: vec![Dhcp6Address {
            address: prefix("2001:db8:1::100", 64),
            preferred_until_unix_ms: 200_000,
            valid_until_unix_ms: 300_000,
        }],
        delegated_prefixes: vec![Dhcp6DelegatedPrefix {
            prefix: prefix("2001:db8:100::", 56),
            preferred_until_unix_ms: 200_000,
            valid_until_unix_ms: 300_000,
        }],
        dns_servers: vec!["2001:db8::53".parse().expect("DNS server")],
        search_domains: vec!["example.test".to_owned()],
        renewed_at_unix_ms: 1_000,
        renew_at_unix_ms: 100_000,
        rebind_at_unix_ms: 200_000,
        expires_at_unix_ms: 300_000,
    };
    lease.validate().expect("valid lease");
    let encoded = serde_json::to_vec(&lease).expect("serialize");
    let decoded: DhcpLease6 =
        serde_json::from_slice(&encoded).expect("deserialize");
    assert_eq!(decoded, lease);
    assert!(!lease.needs_renewal_at(99_000));
    assert!(lease.needs_renewal_at(100_000));
    let live = LinkId::new(9);
    assert_eq!(lease.with_link(live).link, live);
}
