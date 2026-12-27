// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr},
};

use serde_json::json;

use super::{
    DNS_DEFAULT_BIND, DnsCacheDesired, DnsGroupDesired, DnsUpstreamDesired,
    ResolverDesired, canonical_dns_name,
};
use crate::{
    ResolverFacts, ResolverProfileFacts, ResolverServer, ResolverSource,
};

fn group(id: &str, domains: &[&str]) -> DnsGroupDesired {
    DnsGroupDesired {
        id: id.to_owned(),
        domains: domains.iter().map(|value| (*value).to_owned()).collect(),
        upstreams: vec![DnsUpstreamDesired {
            address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53)),
            port: 53,
            interface: None,
            mark: None,
        }],
        disable_ipv6: false,
        from_dhcp: false,
    }
}

fn cache() -> DnsCacheDesired {
    DnsCacheDesired {
        default_group: "default".to_owned(),
        groups: vec![group("default", &[]), group("corp", &["example.test"])],
        ..DnsCacheDesired::default()
    }
}

#[test]
fn cache_defaults_and_validation() {
    let cache = cache();
    cache.validate().expect("valid cache");
    assert_eq!(cache.udp_bind, DNS_DEFAULT_BIND);
    assert_eq!(cache.effective_tcp_bind(), DNS_DEFAULT_BIND);
    assert_eq!(cache.max_entries, super::DNS_DEFAULT_CACHE_ENTRIES);
}

#[test]
fn duplicate_domains_groups_and_unknown_defaults_are_rejected() {
    let mut cache = cache();
    cache.udp_bind = "0.0.0.0:53".parse().expect("wildcard bind");
    cache.validate().expect("wildcard listener is valid");
    cache.groups.push(group("other", &["EXAMPLE.test"]));
    assert!(cache.validate().is_err());

    cache.groups.pop();
    cache.groups[1].domains.push("example.test".to_owned());
    assert!(cache.validate().is_err());

    cache.groups[1].domains.pop();
    cache.default_group = "missing".to_owned();
    assert!(cache.validate().is_err());
}

#[test]
fn empty_upstreams_create_a_blocking_group() {
    let mut cache = cache();
    cache.groups[1].upstreams.clear();
    cache
        .validate()
        .expect("a group without upstreams blocks its domains");
}

#[test]
fn upstream_interface_references_are_validated() {
    let mut cache = cache();
    cache.groups[1].upstreams[0].interface = Some("wan".to_owned());
    cache
        .validate_references(&HashSet::from(["lan"]))
        .expect_err("unknown interface must fail");
    cache
        .validate_references(&HashSet::from(["wan"]))
        .expect("known interface");
}

#[test]
fn dns_names_are_canonical_and_limited_to_ascii_labels() {
    assert_eq!(
        canonical_dns_name("Corp.Example.Test.").expect("canonical name"),
        "corp.example.test"
    );
    canonical_dns_name("").expect_err("empty name");
    canonical_dns_name("bad..name").expect_err("empty label");
    canonical_dns_name("bad name").expect_err("whitespace");
    canonical_dns_name(&format!("{}.example", "a".repeat(64)))
        .expect_err("oversized label");
}

#[test]
fn resolver_content_is_validated() {
    let resolver = ResolverDesired {
        servers: vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53))],
        search_domains: vec!["Example.Test".to_owned()],
        options: vec!["ndots:2".to_owned()],
    };
    resolver.validate().expect("valid resolver");

    let bad = ResolverDesired {
        options: vec!["bad option".to_owned()],
        ..resolver
    };
    bad.validate().expect_err("whitespace option");
}

#[test]
fn cache_wire_shape_defaults_optional_fields() {
    let decoded: DnsCacheDesired = serde_json::from_value(json!({
        "default_group": "default",
        "groups": [{
            "id": "default",
            "domains": [],
            "upstreams": [{"address": "192.0.2.53"}]
        }]
    }))
    .expect("deserialize cache");
    assert_eq!(decoded.udp_bind, DNS_DEFAULT_BIND);
    assert!(decoded.load_etc_hosts);
    assert!(decoded.fallback_auto_dns);
    assert!(!decoded.fallback_disable_ipv6);
    assert!(decoded.bind_resolver);
    assert_eq!(decoded.groups[0].upstreams[0].port, 53);
    assert!(!decoded.groups[0].disable_ipv6);
    assert!(!decoded.groups[0].from_dhcp);
}

fn learned_server(
    profile: &str,
    address: IpAddr,
    source: ResolverSource,
    expires_at_unix_ms: u64,
) -> ResolverProfileFacts {
    ResolverProfileFacts {
        profile: profile.to_owned(),
        link: None,
        servers: vec![ResolverServer {
            address,
            source,
            expires_at_unix_ms,
        }],
        search_domains: Vec::new(),
    }
}

fn dynamic_facts() -> ResolverFacts {
    let mut lan = learned_server(
        "lan",
        "198.51.100.53".parse().expect("DHCPv4 server"),
        ResolverSource::Dhcp4,
        10_000,
    );
    lan.servers.extend([
        ResolverServer {
            address: "2001:db8::53".parse().expect("DHCPv6 server"),
            source: ResolverSource::Dhcp6,
            expires_at_unix_ms: 10_000,
        },
        ResolverServer {
            address: "2001:db8::54".parse().expect("RA server"),
            source: ResolverSource::RouterAdvertisement,
            expires_at_unix_ms: 10_000,
        },
        ResolverServer {
            address: "203.0.113.53".parse().expect("expired server"),
            source: ResolverSource::Dhcp4,
            expires_at_unix_ms: 1_000,
        },
    ]);
    let mut wifi = learned_server(
        "wlan0",
        "198.51.100.54".parse().expect("DHCPv4 server"),
        ResolverSource::Dhcp4,
        10_000,
    );
    wifi.servers.push(ResolverServer {
        address: "198.51.100.53".parse().expect("duplicate DHCPv4"),
        source: ResolverSource::Dhcp4,
        expires_at_unix_ms: 10_000,
    });
    ResolverFacts {
        generated_at_unix_ms: 1_000,
        profiles: vec![lan, wifi],
    }
}

fn addresses(upstreams: &[DnsUpstreamDesired]) -> Vec<String> {
    upstreams
        .iter()
        .map(|upstream| upstream.address.to_string())
        .collect()
}

#[test]
fn dynamic_servers_populate_fallback_and_from_dhcp_groups() {
    let mut cache = cache();
    cache.groups[1].from_dhcp = true;
    let mut static_group = group("static", &["static.example"]);
    static_group.upstreams[0].address =
        "192.0.2.55".parse().expect("static server");
    cache.groups.push(static_group);
    let facts = dynamic_facts();
    let effective = cache.with_dynamic_servers(&facts);
    let default = effective
        .groups
        .iter()
        .find(|group| group.id == "default")
        .expect("fallback group");
    assert_eq!(
        addresses(&default.upstreams),
        [
            "198.51.100.53",
            "2001:db8::53",
            "2001:db8::54",
            "198.51.100.54",
            "192.0.2.53",
        ]
    );
    let corp = effective
        .groups
        .iter()
        .find(|group| group.id == "corp")
        .expect("corp group");
    assert_eq!(
        addresses(&corp.upstreams),
        [
            "192.0.2.53",
            "198.51.100.53",
            "2001:db8::53",
            "198.51.100.54"
        ]
    );
    let static_group = effective
        .groups
        .iter()
        .find(|group| group.id == "static")
        .expect("static group");
    assert_eq!(addresses(&static_group.upstreams), ["192.0.2.55"]);
}

#[test]
fn dynamic_servers_respect_auto_dns_and_from_dhcp_opt_out() {
    let mut cache = cache();
    cache.fallback_auto_dns = false;
    cache.groups[1].from_dhcp = false;
    let effective = cache.with_dynamic_servers(&dynamic_facts());
    let default = effective
        .groups
        .iter()
        .find(|group| group.id == "default")
        .expect("fallback group");
    assert_eq!(addresses(&default.upstreams), ["192.0.2.53"]);
    let corp = effective
        .groups
        .iter()
        .find(|group| group.id == "corp")
        .expect("corp group");
    assert_eq!(addresses(&corp.upstreams), ["192.0.2.53"]);
}
