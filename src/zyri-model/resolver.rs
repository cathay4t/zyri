// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv6Addr},
};

use serde::{Deserialize, Serialize};

use crate::{DhcpLease4, DhcpLease6, Error, LinkId, RouterAdvertisementFacts};

/// Configuration source that supplied resolver facts.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ResolverSource {
    Dhcp4,
    Dhcp6,
    RouterAdvertisement,
}

impl ResolverSource {
    const fn rank(self) -> u8 {
        match self {
            Self::Dhcp4 => 0,
            Self::Dhcp6 => 1,
            Self::RouterAdvertisement => 2,
        }
    }
}

/// One recursive resolver server in the common resolver model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolverServer {
    pub address: IpAddr,
    pub source: ResolverSource,
    /// Absolute time after which this source no longer guarantees the server.
    pub expires_at_unix_ms: u64,
}

/// One resolver search domain in the common resolver model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolverSearchDomain {
    pub domain: String,
    pub source: ResolverSource,
    pub expires_at_unix_ms: u64,
}

/// Resolver facts contributed by one logical interface profile.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolverProfileFacts {
    pub profile: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<LinkId>,
    pub servers: Vec<ResolverServer>,
    pub search_domains: Vec<ResolverSearchDomain>,
}

/// Provider-neutral resolver facts consumed by resolver ownership.
///
/// Every configured dynamic source contributes to this aggregate. Expired
/// entries are removed at `generated_at_unix_ms`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolverFacts {
    pub generated_at_unix_ms: u64,
    pub profiles: Vec<ResolverProfileFacts>,
}

impl ResolverFacts {
    /// Aggregates DHCPv4, DHCPv6, and router-advertisement facts.
    #[must_use]
    pub fn aggregate(
        dhcp4: &[DhcpLease4],
        dhcp6: &[DhcpLease6],
        router_advertisements: &[RouterAdvertisementFacts],
        now_unix_ms: u64,
    ) -> Self {
        let mut profiles = BTreeMap::<String, ResolverProfileFacts>::new();

        for lease in dhcp4 {
            if lease.is_expired_at(now_unix_ms) {
                continue;
            }
            for server in &lease.dns_servers {
                insert_server(
                    &mut profiles,
                    &lease.profile,
                    Some(lease.link),
                    IpAddr::V4(*server),
                    ResolverSource::Dhcp4,
                    lease.expires_at_unix_ms,
                    now_unix_ms,
                );
            }
            for domain in &lease.search_domains {
                insert_domain(
                    &mut profiles,
                    &lease.profile,
                    Some(lease.link),
                    domain,
                    ResolverSource::Dhcp4,
                    lease.expires_at_unix_ms,
                    now_unix_ms,
                );
            }
        }
        for lease in dhcp6 {
            if lease.is_expired_at(now_unix_ms) {
                continue;
            }
            for server in &lease.dns_servers {
                insert_server(
                    &mut profiles,
                    &lease.profile,
                    Some(lease.link),
                    IpAddr::V6(*server),
                    ResolverSource::Dhcp6,
                    lease.expires_at_unix_ms,
                    now_unix_ms,
                );
            }
            for domain in &lease.search_domains {
                insert_domain(
                    &mut profiles,
                    &lease.profile,
                    Some(lease.link),
                    domain,
                    ResolverSource::Dhcp6,
                    lease.expires_at_unix_ms,
                    now_unix_ms,
                );
            }
        }
        for facts in router_advertisements {
            for server in &facts.dns_servers {
                insert_server(
                    &mut profiles,
                    &facts.profile,
                    Some(facts.link),
                    IpAddr::V6(server.address),
                    ResolverSource::RouterAdvertisement,
                    server.expires_at_unix_ms,
                    now_unix_ms,
                );
            }
            for domain in &facts.search_domains {
                insert_domain(
                    &mut profiles,
                    &facts.profile,
                    Some(facts.link),
                    &domain.domain,
                    ResolverSource::RouterAdvertisement,
                    domain.expires_at_unix_ms,
                    now_unix_ms,
                );
            }
        }

        let mut profiles = profiles.into_values().collect::<Vec<_>>();
        for profile in &mut profiles {
            profile.servers.sort_by_key(|server| server.address);
            profile
                .search_domains
                .sort_by(|left, right| left.domain.cmp(&right.domain));
        }
        Self {
            generated_at_unix_ms: now_unix_ms,
            profiles,
        }
    }
}

fn insert_server(
    profiles: &mut BTreeMap<String, ResolverProfileFacts>,
    profile: &str,
    link: Option<LinkId>,
    address: IpAddr,
    source: ResolverSource,
    expires_at_unix_ms: u64,
    now_unix_ms: u64,
) {
    if expires_at_unix_ms <= now_unix_ms {
        return;
    }
    let entry = profiles.entry(profile.to_owned()).or_insert_with(|| {
        ResolverProfileFacts {
            profile: profile.to_owned(),
            link,
            servers: Vec::new(),
            search_domains: Vec::new(),
        }
    });
    if entry.link.is_none() {
        entry.link = link;
    }
    if let Some(server) = entry
        .servers
        .iter_mut()
        .find(|server| server.address == address)
    {
        if expires_at_unix_ms > server.expires_at_unix_ms {
            server.expires_at_unix_ms = expires_at_unix_ms;
        }
        if source.rank() < server.source.rank() {
            server.source = source;
        }
    } else {
        entry.servers.push(ResolverServer {
            address,
            source,
            expires_at_unix_ms,
        });
    }
}

fn insert_domain(
    profiles: &mut BTreeMap<String, ResolverProfileFacts>,
    profile: &str,
    link: Option<LinkId>,
    domain: &str,
    source: ResolverSource,
    expires_at_unix_ms: u64,
    now_unix_ms: u64,
) {
    if expires_at_unix_ms <= now_unix_ms {
        return;
    }
    let entry = profiles.entry(profile.to_owned()).or_insert_with(|| {
        ResolverProfileFacts {
            profile: profile.to_owned(),
            link,
            servers: Vec::new(),
            search_domains: Vec::new(),
        }
    });
    if entry.link.is_none() {
        entry.link = link;
    }
    if let Some(existing) = entry
        .search_domains
        .iter_mut()
        .find(|existing| existing.domain == domain)
    {
        if expires_at_unix_ms > existing.expires_at_unix_ms {
            existing.expires_at_unix_ms = expires_at_unix_ms;
        }
        if source.rank() < existing.source.rank() {
            existing.source = source;
        }
    } else {
        entry.search_domains.push(ResolverSearchDomain {
            domain: domain.to_owned(),
            source,
            expires_at_unix_ms,
        });
    }
}

/// Convenience conversion from a DNS server address to a canonical string.
#[must_use]
pub fn ipv6_resolver_address(value: Ipv6Addr) -> IpAddr {
    IpAddr::V6(value)
}

/// Non-secret resolver-file ownership status.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolverStatus {
    /// Whether Zyri currently owns the resolver file.
    pub managed: bool,
    /// Managed resolver path.
    pub path: String,
    /// Latest replacement or restore error.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Error>,
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::{ResolverFacts, ResolverSource};
    use crate::{
        Dhcp4Route, Dhcp6Address, DhcpLease4, DhcpLease6,
        IPV6_RA_DEFAULT_ROUTE_METRIC, IpPrefix, LinkId, LinkIncarnation,
        NetworkNamespaceId, RaDnsServer, RaSearchDomain,
        RouterAdvertisementFacts,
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
            address: IpPrefix::new(
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                24,
            )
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
}
