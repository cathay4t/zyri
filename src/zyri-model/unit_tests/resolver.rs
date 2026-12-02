// SPDX-License-Identifier: Apache-2.0

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::{ResolverFacts, ResolverSource};
use crate::{
    Dhcp4Route, Dhcp6Address, DhcpLease4, DhcpLease6,
    IPV6_RA_DEFAULT_ROUTE_METRIC, IpPrefix, LinkId, LinkIncarnation,
    NetworkNamespaceId, RaDnsServer, RaSearchDomain, RouterAdvertisementFacts,
};

fn link() -> LinkId {
    LinkId::new(NetworkNamespaceId::new(1, 2), 3, LinkIncarnation::new(4))
}

fn dhcp4() -> DhcpLease4 {
    DhcpLease4 {
        profile: "lan".to_owned(),
        link: link(),
        network_key: "wired:mac:020000000001".to_owned(),
        profile_generation: 1,
        address: IpPrefix::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 24)
            .expect("address"),
        server: Ipv4Addr::new(192, 0, 2, 1),
        routes: vec![Dhcp4Route {
            destination: None,
            gateway: Some(Ipv4Addr::new(192, 0, 2, 1)),
        }],
        dns_servers: vec![Ipv4Addr::new(192, 0, 2, 53)],
        search_domains: vec!["example.test".to_owned()],
        mtu: None,
        original_mtu: None,
        route_metric: 100,
        lease_duration_seconds: 100,
        renewed_at_unix_ms: 1_000,
        renew_at_unix_ms: 50_000,
        rebind_at_unix_ms: 80_000,
        expires_at_unix_ms: 100_000,
    }
}

fn dhcp6() -> DhcpLease6 {
    DhcpLease6 {
        profile: "lan".to_owned(),
        link: link(),
        network_key: "wired:mac:020000000001".to_owned(),
        profile_generation: 1,
        iaid: 7,
        server_duid: "00030001020000000001".to_owned(),
        addresses: vec![Dhcp6Address {
            address: IpPrefix::new(
                IpAddr::V6(
                    "2001:db8:1::100".parse::<Ipv6Addr>().expect("address"),
                ),
                64,
            )
            .expect("prefix"),
            preferred_until_unix_ms: 80_000,
            valid_until_unix_ms: 100_000,
        }],
        delegated_prefixes: Vec::new(),
        dns_servers: vec!["2001:db8::53".parse().expect("DNS server")],
        search_domains: vec!["v6.example.test".to_owned()],
        renewed_at_unix_ms: 1_000,
        renew_at_unix_ms: 50_000,
        rebind_at_unix_ms: 80_000,
        expires_at_unix_ms: 100_000,
    }
}

fn ra() -> RouterAdvertisementFacts {
    RouterAdvertisementFacts {
        profile: "lan".to_owned(),
        link: link(),
        network_key: "wired:mac:020000000001".to_owned(),
        profile_generation: 1,
        observed_at_unix_ms: 1_000,
        routers: Vec::new(),
        prefixes: Vec::new(),
        routes: Vec::new(),
        mtu: None,
        dns_servers: vec![RaDnsServer {
            address: "2001:db8::53".parse().expect("DNS server"),
            expires_at_unix_ms: 70_000,
        }],
        search_domains: vec![RaSearchDomain {
            domain: "ra.example.test".to_owned(),
            expires_at_unix_ms: 70_000,
        }],
    }
}

#[test]
fn aggregate_merges_sources_and_drops_expired_entries() {
    let facts =
        ResolverFacts::aggregate(&[dhcp4()], &[dhcp6()], &[ra()], 50_000);
    assert_eq!(facts.profiles.len(), 1);
    let profile = &facts.profiles[0];
    assert_eq!(profile.servers.len(), 2);
    assert_eq!(profile.search_domains.len(), 3);
    assert!(profile.servers.iter().any(|server| {
        server.address == IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53))
    }));
    assert!(profile.search_domains.iter().all(|domain| {
        domain.expires_at_unix_ms > facts.generated_at_unix_ms
    }));

    let expired =
        ResolverFacts::aggregate(&[dhcp4()], &[dhcp6()], &[ra()], 80_000);
    let profile = &expired.profiles[0];
    assert_eq!(profile.servers.len(), 2);
    assert!(
        profile
            .servers
            .iter()
            .any(|server| server.source == ResolverSource::Dhcp4)
    );
    assert!(
        profile
            .servers
            .iter()
            .any(|server| server.source == ResolverSource::Dhcp6)
    );
    assert_eq!(profile.search_domains.len(), 2);
    assert!(
        profile
            .search_domains
            .iter()
            .any(|domain| domain.domain == "v6.example.test")
    );
    assert!(
        profile
            .search_domains
            .iter()
            .any(|domain| domain.domain == "example.test")
    );
    let _ = IPV6_RA_DEFAULT_ROUTE_METRIC;
}
