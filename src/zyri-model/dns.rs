// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

use serde::{Deserialize, Serialize};

use crate::{Error, ErrorCode, IpFamily, LinkId, Retryability};

/// Maximum DNS groups accepted in one desired-state document.
pub const DNS_MAX_GROUPS: usize = 32;
/// Maximum domain suffixes attached to one DNS group.
pub const DNS_MAX_DOMAINS_PER_GROUP: usize = 64;
/// Maximum upstream nameservers attached to one DNS group.
pub const DNS_MAX_UPSTREAMS_PER_GROUP: usize = 8;
/// Maximum retained DNS cache entries.
pub const DNS_MAX_CACHE_ENTRIES: usize = 1_000_000;
/// Default DNS cache entry budget.
pub const DNS_DEFAULT_CACHE_ENTRIES: usize = 4096;
/// Default DNS cache byte budget.
pub const DNS_DEFAULT_CACHE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum DNS cache byte budget.
pub const DNS_MAX_CACHE_BYTES: usize = 1024 * 1024 * 1024;
/// Default local DNS cache listener.
pub const DNS_DEFAULT_BIND: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53);
/// Default upstream DNS port.
pub const DNS_DEFAULT_PORT: u16 = 53;
/// Maximum resolver search domains written to `resolv.conf`.
pub const RESOLVER_MAX_SEARCH_DOMAINS: usize = 6;
/// Maximum total bytes used by the resolver search line.
pub const RESOLVER_MAX_SEARCH_BYTES: usize = 256;
/// Maximum options accepted in one resolver configuration.
pub const RESOLVER_MAX_OPTIONS: usize = 32;
/// Maximum static resolver servers accepted in one configuration.
pub const RESOLVER_MAX_SERVERS: usize = 16;
/// Maximum static search domains accepted in one configuration.
pub const RESOLVER_MAX_STATIC_DOMAINS: usize = 32;

const MAX_DNS_GROUP_ID_BYTES: usize = 64;
const MAX_DNS_NAME_BYTES: usize = 253;
const MAX_DNS_LABEL_BYTES: usize = 63;

/// Resolver-file ownership policy.
///
/// The presence of this value in [`crate::DesiredState`] means Zyri owns the
/// resolver file and must replace it atomically with exactly the generated
/// state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolverDesired {
    /// Statically configured recursive resolver servers.
    #[serde(default)]
    pub servers: Vec<IpAddr>,
    /// Statically configured resolver search domains.
    #[serde(default)]
    pub search_domains: Vec<String>,
    /// Resolver options such as `ndots:2` or `timeout:1`.
    #[serde(default)]
    pub options: Vec<String>,
}

impl ResolverDesired {
    /// Validates static resolver content.
    pub fn validate(&self) -> Result<(), Error> {
        if self.servers.len() > RESOLVER_MAX_SERVERS {
            return Err(invalid(format!(
                "resolver contains {} servers; maximum is \
                 {RESOLVER_MAX_SERVERS}",
                self.servers.len()
            )));
        }
        let mut servers = HashSet::new();
        for server in &self.servers {
            validate_unicast_address(*server, "resolver server")?;
            if !servers.insert(*server) {
                return Err(invalid(format!(
                    "duplicate resolver server {server}"
                )));
            }
        }
        if self.search_domains.len() > RESOLVER_MAX_STATIC_DOMAINS {
            return Err(invalid(format!(
                "resolver contains {} search domains; maximum is \
                 {RESOLVER_MAX_STATIC_DOMAINS}",
                self.search_domains.len()
            )));
        }
        let mut domains = HashSet::new();
        for domain in &self.search_domains {
            let canonical = canonical_dns_name(domain)?;
            if !domains.insert(canonical) {
                return Err(invalid(format!(
                    "duplicate resolver search domain {domain:?}"
                )));
            }
        }
        if self.options.len() > RESOLVER_MAX_OPTIONS {
            return Err(invalid(format!(
                "resolver contains {} options; maximum is \
                 {RESOLVER_MAX_OPTIONS}",
                self.options.len()
            )));
        }
        let mut options = HashSet::new();
        for option in &self.options {
            if option.is_empty()
                || option.len() > 128
                || option.chars().any(|character| {
                    character.is_control() || character.is_whitespace()
                })
            {
                return Err(invalid(format!(
                    "resolver option {option:?} must be non-empty printable \
                     text without whitespace"
                )));
            }
            if !options.insert(option.as_str()) {
                return Err(invalid(format!(
                    "duplicate resolver option {option:?}"
                )));
            }
        }
        Ok(())
    }
}

/// Embedded UDP/TCP DNS cache policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsCacheDesired {
    /// Local UDP listener address.
    #[serde(default = "default_dns_bind")]
    pub udp_bind: SocketAddr,
    /// Local TCP listener address. Defaults to `udp_bind` when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_bind: Option<SocketAddr>,
    /// Maximum retained cache entries. Zero disables caching but keeps
    /// forwarding active.
    #[serde(default = "default_cache_entries")]
    pub max_entries: usize,
    /// Maximum bytes retained by cached responses.
    #[serde(default = "default_cache_bytes")]
    pub max_bytes: usize,
    /// Write the cache listener into the managed resolver file.
    #[serde(default = "default_true")]
    pub bind_resolver: bool,
    /// Group used when no configured domain suffix matches a query.
    pub default_group: String,
    /// Longest-suffix domain groups.
    #[serde(default)]
    pub groups: Vec<DnsGroupDesired>,
}

impl DnsCacheDesired {
    /// Validates cache listener, group, and upstream policy.
    pub fn validate(&self) -> Result<(), Error> {
        validate_listener(self.udp_bind, "DNS UDP listener")?;
        if let Some(tcp_bind) = self.tcp_bind {
            validate_listener(tcp_bind, "DNS TCP listener")?;
        }
        if self.max_entries > DNS_MAX_CACHE_ENTRIES {
            return Err(invalid(format!(
                "DNS cache entry limit {} exceeds {DNS_MAX_CACHE_ENTRIES}",
                self.max_entries
            )));
        }
        if self.max_bytes > DNS_MAX_CACHE_BYTES {
            return Err(invalid(format!(
                "DNS cache byte limit {} exceeds {DNS_MAX_CACHE_BYTES}",
                self.max_bytes
            )));
        }
        if self.max_entries > 0 && self.max_bytes == 0 {
            return Err(invalid(
                "DNS cache byte limit must be greater than zero when caching \
                 is enabled",
            ));
        }
        if self.groups.is_empty() {
            return Err(invalid("DNS cache requires at least one group"));
        }
        if self.groups.len() > DNS_MAX_GROUPS {
            return Err(invalid(format!(
                "DNS cache contains {} groups; maximum is {DNS_MAX_GROUPS}",
                self.groups.len()
            )));
        }
        let mut ids = HashSet::new();
        let mut domains = HashSet::new();
        for group in &self.groups {
            group.validate()?;
            if !ids.insert(group.id.as_str()) {
                return Err(invalid(format!(
                    "duplicate DNS group {:?}",
                    group.id
                )));
            }
            for domain in &group.domains {
                let canonical = canonical_dns_name(domain)?;
                if !domains.insert(canonical) {
                    return Err(invalid(format!(
                        "DNS domain {domain:?} belongs to more than one group"
                    )));
                }
            }
        }
        if !ids.contains(self.default_group.as_str()) {
            return Err(invalid(format!(
                "DNS default group {:?} is not configured",
                self.default_group
            )));
        }
        Ok(())
    }

    /// Validates that every referenced interface profile exists.
    pub fn validate_references(
        &self,
        profiles: &HashSet<&str>,
    ) -> Result<(), Error> {
        for group in &self.groups {
            for upstream in &group.upstreams {
                if let Some(profile) = &upstream.interface
                    && !profiles.contains(profile.as_str())
                {
                    return Err(invalid(format!(
                        "DNS group {:?} upstream references unknown interface \
                         profile {profile:?}",
                        group.id
                    )));
                }
            }
        }
        Ok(())
    }

    /// Returns the effective TCP listener address.
    #[must_use]
    pub fn effective_tcp_bind(&self) -> SocketAddr {
        self.tcp_bind.unwrap_or(self.udp_bind)
    }
}

impl Default for DnsCacheDesired {
    fn default() -> Self {
        Self {
            udp_bind: DNS_DEFAULT_BIND,
            tcp_bind: None,
            max_entries: DNS_DEFAULT_CACHE_ENTRIES,
            max_bytes: DNS_DEFAULT_CACHE_BYTES,
            bind_resolver: true,
            default_group: "default".to_owned(),
            groups: Vec::new(),
        }
    }
}

/// One longest-suffix domain group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsGroupDesired {
    /// Stable group identifier used by status and cache invalidation.
    pub id: String,
    /// Domain suffixes routed to this group.
    #[serde(default)]
    pub domains: Vec<String>,
    /// Upstream nameservers for this group.
    #[serde(default)]
    pub upstreams: Vec<DnsUpstreamDesired>,
}

impl DnsGroupDesired {
    fn validate(&self) -> Result<(), Error> {
        if self.id.is_empty()
            || self.id.len() > MAX_DNS_GROUP_ID_BYTES
            || self.id.chars().any(char::is_control)
        {
            return Err(invalid(format!(
                "DNS group ID must contain 1 to {MAX_DNS_GROUP_ID_BYTES} \
                 printable bytes"
            )));
        }
        if self.domains.len() > DNS_MAX_DOMAINS_PER_GROUP {
            return Err(invalid(format!(
                "DNS group {:?} contains {} domains; maximum is \
                 {DNS_MAX_DOMAINS_PER_GROUP}",
                self.id,
                self.domains.len()
            )));
        }
        let mut domains = HashSet::new();
        for domain in &self.domains {
            let canonical = canonical_dns_name(domain)?;
            if !domains.insert(canonical) {
                return Err(invalid(format!(
                    "DNS group {:?} contains duplicate domain {domain:?}",
                    self.id
                )));
            }
        }
        if self.upstreams.is_empty() {
            return Err(invalid(format!(
                "DNS group {:?} requires at least one upstream",
                self.id
            )));
        }
        if self.upstreams.len() > DNS_MAX_UPSTREAMS_PER_GROUP {
            return Err(invalid(format!(
                "DNS group {:?} contains {} upstreams; maximum is \
                 {DNS_MAX_UPSTREAMS_PER_GROUP}",
                self.id,
                self.upstreams.len()
            )));
        }
        let mut upstreams = HashSet::new();
        for upstream in &self.upstreams {
            upstream.validate()?;
            if !upstreams.insert((upstream.address, upstream.port)) {
                return Err(invalid(format!(
                    "DNS group {:?} contains duplicate upstream {}:{}",
                    self.id, upstream.address, upstream.port
                )));
            }
        }
        Ok(())
    }
}

/// One upstream recursive nameserver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsUpstreamDesired {
    /// Upstream address.
    pub address: IpAddr,
    /// Upstream port. Defaults to 53.
    #[serde(default = "default_dns_port")]
    pub port: u16,
    /// Interface profile used to bind the upstream socket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// Firewall mark applied to upstream sockets and route lookup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mark: Option<u32>,
}

impl DnsUpstreamDesired {
    fn validate(&self) -> Result<(), Error> {
        validate_unicast_address(self.address, "DNS upstream")?;
        if self.port == 0 {
            return Err(invalid("DNS upstream port must not be zero"));
        }
        if let Some(interface) = &self.interface
            && (interface.is_empty()
                || interface.len() > MAX_DNS_GROUP_ID_BYTES
                || interface.chars().any(char::is_control))
        {
            return Err(invalid(
                "DNS upstream interface profile must be a non-empty printable \
                 profile ID",
            ));
        }
        Ok(())
    }
}

/// Canonicalizes and validates a DNS domain name for suffix matching.
///
/// The returned value is lower-case ASCII without a trailing dot.
pub fn canonical_dns_name(value: &str) -> Result<String, Error> {
    let trimmed = value.strip_suffix('.').unwrap_or(value);
    if trimmed.is_empty() {
        return Err(invalid(format!("DNS name {value:?} must not be empty")));
    }
    if trimmed.len() > MAX_DNS_NAME_BYTES {
        return Err(invalid(format!(
            "DNS name {value:?} exceeds {MAX_DNS_NAME_BYTES} bytes"
        )));
    }
    if !trimmed.is_ascii() {
        return Err(invalid(format!("DNS name {value:?} must be ASCII")));
    }
    let mut canonical = String::with_capacity(trimmed.len());
    for label in trimmed.split('.') {
        if label.is_empty() {
            return Err(invalid(format!(
                "DNS name {value:?} contains an empty label"
            )));
        }
        if label.len() > MAX_DNS_LABEL_BYTES {
            return Err(invalid(format!(
                "DNS name {value:?} contains a label longer than \
                 {MAX_DNS_LABEL_BYTES} bytes"
            )));
        }
        if label.chars().any(|character| {
            character.is_control() || character.is_whitespace()
        }) {
            return Err(invalid(format!(
                "DNS name {value:?} contains whitespace or control characters"
            )));
        }
        if !canonical.is_empty() {
            canonical.push('.');
        }
        canonical.push_str(&label.to_ascii_lowercase());
    }
    Ok(canonical)
}

fn validate_unicast_address(address: IpAddr, field: &str) -> Result<(), Error> {
    if address.is_unspecified() || address.is_multicast() {
        return Err(invalid(format!(
            "{field} {address} is not a unicast address"
        )));
    }
    if matches!(address, IpAddr::V4(value) if value == Ipv4Addr::BROADCAST) {
        return Err(invalid(format!(
            "{field} {address} is not a unicast address"
        )));
    }
    Ok(())
}

fn validate_listener(address: SocketAddr, field: &str) -> Result<(), Error> {
    if address.port() == 0 {
        return Err(invalid(format!("{field} port must not be zero")));
    }
    if address.ip().is_multicast() {
        return Err(invalid(format!(
            "{field} {} must not be a multicast address",
            address.ip()
        )));
    }
    if matches!(address.ip(), IpAddr::V4(value) if value == Ipv4Addr::BROADCAST)
    {
        return Err(invalid(format!(
            "{field} {} must not be the broadcast address",
            address.ip()
        )));
    }
    Ok(())
}

const fn default_dns_bind() -> SocketAddr {
    DNS_DEFAULT_BIND
}

const fn default_dns_port() -> u16 {
    DNS_DEFAULT_PORT
}

const fn default_cache_entries() -> usize {
    DNS_DEFAULT_CACHE_ENTRIES
}

const fn default_cache_bytes() -> usize {
    DNS_DEFAULT_CACHE_BYTES
}

const fn default_true() -> bool {
    true
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}

/// Non-secret operational status of the embedded DNS cache.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsCacheStatus {
    /// Whether a cache server is currently running.
    pub enabled: bool,
    /// Bound UDP listener.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_bind: Option<SocketAddr>,
    /// Bound TCP listener.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_bind: Option<SocketAddr>,
    /// Configured maximum number of cache entries.
    pub max_entries: usize,
    /// Configured maximum bytes retained by cached responses.
    pub max_bytes: usize,
    /// Current number of cache entries.
    pub entries: usize,
    /// Current bytes retained by cached responses.
    pub bytes: usize,
    /// Cache lookup hits.
    pub hits: u64,
    /// Cache lookup misses.
    pub misses: u64,
    /// Entries removed by deterministic eviction.
    pub evictions: u64,
    /// Responses inserted into the cache.
    pub insertions: u64,
    /// Upstream transport failures.
    pub upstream_failures: u64,
    /// Requests dropped because the bounded worker queue was full.
    pub dropped_requests: u64,
    /// Per-group path and failure state.
    pub groups: Vec<DnsGroupStatus>,
    /// Latest lifecycle or configuration error.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Error>,
}

/// Non-secret status of one DNS cache group.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsGroupStatus {
    pub id: String,
    pub domains: Vec<String>,
    /// Current route-path generation.
    pub path_generation: u64,
    /// Whether a route-path probe is in progress.
    pub dirty: bool,
    /// Entries currently tagged with this group.
    pub entries: usize,
    /// Upstream nameservers and their observed paths.
    pub upstreams: Vec<DnsUpstreamStatus>,
}

/// Non-secret status of one DNS cache upstream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsUpstreamStatus {
    pub address: IpAddr,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mark: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<RoutePathStatus>,
    /// Consecutive transport failures.
    pub failure_count: u32,
    /// Absolute time before which the upstream is skipped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Error>,
}

/// Stable fingerprint of the kernel-selected path to one upstream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RoutePathStatus {
    /// A route selected by the kernel route lookup.
    Unicast {
        family: IpFamily,
        table: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        output_interface: Option<LinkId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source: Option<IpAddr>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        gateway: Option<IpAddr>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        metric: Option<u32>,
        kind: String,
    },
    /// The kernel reported that the destination is unreachable.
    Unreachable { family: IpFamily, reason: String },
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashSet,
        net::{IpAddr, Ipv4Addr},
    };

    use serde_json::json;

    use super::{
        DNS_DEFAULT_BIND, DnsCacheDesired, DnsGroupDesired, DnsUpstreamDesired,
        ResolverDesired, canonical_dns_name,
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
        }
    }

    fn cache() -> DnsCacheDesired {
        DnsCacheDesired {
            default_group: "default".to_owned(),
            groups: vec![
                group("default", &[]),
                group("corp", &["example.test"]),
            ],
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
        assert_eq!(decoded.max_bytes, super::DNS_DEFAULT_CACHE_BYTES);
        assert!(decoded.bind_resolver);
        assert_eq!(decoded.groups[0].upstreams[0].port, 53);
    }
}
