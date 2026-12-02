// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::HashSet,
    net::{IpAddr, Ipv6Addr},
};

use serde::{Deserialize, Serialize};

use crate::{
    Error, ErrorCode, IpPrefix, LinkId, MAIN_ROUTE_TABLE, Retryability,
};

/// Default metric for router-advertised IPv6 default routes.
pub const IPV6_RA_DEFAULT_ROUTE_METRIC: u32 = 1024;

const MAX_RA_ROUTERS: usize = 32;
const MAX_RA_PREFIXES: usize = 128;
const MAX_RA_ROUTES: usize = 256;
const MAX_RA_DNS_SERVERS: usize = 16;
const MAX_RA_DOMAINS: usize = 32;
const MAX_DHCP6_ADDRESSES: usize = 16;
const MAX_DHCP6_PREFIXES: usize = 16;
const MAX_DHCP6_DNS_SERVERS: usize = 16;
const MAX_DHCP6_SEARCH_DOMAINS: usize = 32;
const MAX_DHCP6_DUID_BYTES: usize = 130;
const MAX_DOMAIN_BYTES: usize = 253;
const MINIMUM_IPV6_MTU: u32 = 1280;
const MAXIMUM_MTU: u32 = 65_536;

/// DHCPv6 client mode selected by an interface profile.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Dhcp6Mode {
    /// DHCPv6 is disabled.
    #[default]
    Off,
    /// Request only configuration facts such as DNS, without addresses.
    Stateless,
    /// Request addresses, delegated prefixes, and configuration facts.
    Stateful,
}

/// IPv6 autoconfiguration policy attached to one interface profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ipv6Config {
    /// Whether zyri performs router discovery and SLAAC itself.
    #[serde(default = "default_true")]
    pub ra: bool,
    /// DHCPv6 client mode.
    #[serde(default)]
    pub dhcp6: Dhcp6Mode,
    /// Whether DHCPv6 requests delegated prefixes through IA_PD.
    #[serde(default)]
    pub request_prefix_delegation: bool,
    /// Metric used for router-advertised default and information routes.
    #[serde(default = "default_ipv6_route_metric")]
    pub route_metric: u32,
}

impl Default for Ipv6Config {
    fn default() -> Self {
        Self {
            ra: true,
            dhcp6: Dhcp6Mode::Off,
            request_prefix_delegation: false,
            route_metric: IPV6_RA_DEFAULT_ROUTE_METRIC,
        }
    }
}

impl Ipv6Config {
    pub(crate) fn validate(&self) -> Result<(), Error> {
        if self.route_metric == 0 {
            return Err(invalid(
                "IPv6 autoconfiguration route metric must be non-zero",
            ));
        }
        Ok(())
    }
}

const fn default_true() -> bool {
    true
}

const fn default_ipv6_route_metric() -> u32 {
    IPV6_RA_DEFAULT_ROUTE_METRIC
}

/// Router preference carried by router advertisements and route information
/// options.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum RaPreference {
    Low,
    #[default]
    Medium,
    High,
}

impl RaPreference {
    /// Returns the preference encoded in router advertisement header bits.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0x18 {
            0x08 => Self::High,
            0x18 => Self::Low,
            _ => Self::Medium,
        }
    }

    /// Returns a deterministic metric offset where a stronger preference
    /// sorts first.
    #[must_use]
    pub const fn metric_offset(self) -> u32 {
        match self {
            Self::High => 0,
            Self::Medium => 100,
            Self::Low => 200,
        }
    }
}

/// One router discovered through router advertisements.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RaRouter {
    /// Router link-local address.
    pub address: Ipv6Addr,
    pub preference: RaPreference,
    /// Absolute time at which this router becomes unreachable.
    pub expires_at_unix_ms: u64,
}

/// One prefix information option.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RaPrefix {
    pub prefix: IpPrefix,
    pub on_link: bool,
    pub autonomous: bool,
    /// Absolute time at which the prefix becomes deprecated.
    pub preferred_until_unix_ms: u64,
    /// Absolute time at which the prefix becomes invalid.
    pub valid_until_unix_ms: u64,
}

/// One route information option.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RaRoute {
    pub destination: IpPrefix,
    /// Link-local address of the router that advertised the route.
    pub gateway: Ipv6Addr,
    pub preference: RaPreference,
    pub expires_at_unix_ms: u64,
}

/// One recursive DNS server advertised through RDNSS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RaDnsServer {
    pub address: Ipv6Addr,
    pub expires_at_unix_ms: u64,
}

/// One search domain advertised through DNSSL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RaSearchDomain {
    pub domain: String,
    pub expires_at_unix_ms: u64,
}

/// Router-advertised MTU together with the value to restore when the
/// advertisement expires.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RaMtu {
    pub mtu: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_mtu: Option<u32>,
    pub expires_at_unix_ms: u64,
}

/// Accumulated router-advertisement facts for one interface.
///
/// Facts are merged over time so a router or prefix remains usable until the
/// lifetime carried by the last advertisement expires.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouterAdvertisementFacts {
    pub profile: String,
    pub link: LinkId,
    pub network_key: String,
    pub profile_generation: u64,
    /// Wall-clock time at which the latest advertisement was received.
    pub observed_at_unix_ms: u64,
    #[serde(default)]
    pub routers: Vec<RaRouter>,
    #[serde(default)]
    pub prefixes: Vec<RaPrefix>,
    #[serde(default)]
    pub routes: Vec<RaRoute>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<RaMtu>,
    #[serde(default)]
    pub dns_servers: Vec<RaDnsServer>,
    #[serde(default)]
    pub search_domains: Vec<RaSearchDomain>,
}

impl RouterAdvertisementFacts {
    /// Creates empty facts for one session identity.
    #[must_use]
    pub fn empty(
        profile: impl Into<String>,
        link: LinkId,
        network_key: impl Into<String>,
        profile_generation: u64,
        observed_at_unix_ms: u64,
    ) -> Self {
        Self {
            profile: profile.into(),
            link,
            network_key: network_key.into(),
            profile_generation,
            observed_at_unix_ms,
            routers: Vec::new(),
            prefixes: Vec::new(),
            routes: Vec::new(),
            mtu: None,
            dns_servers: Vec::new(),
            search_domains: Vec::new(),
        }
    }

    /// Validates all accumulated facts.
    pub fn validate(&self) -> Result<(), Error> {
        validate_identity(
            &self.profile,
            &self.network_key,
            "router advertisement",
        )?;
        if self.routers.len() > MAX_RA_ROUTERS {
            return Err(invalid(
                "router advertisement facts contain too many routers",
            ));
        }
        let mut routers = HashSet::new();
        for router in &self.routers {
            if !is_valid_link_local(router.address) {
                return Err(invalid(
                    "router advertisement contains an invalid router address",
                ));
            }
            if !routers.insert(router.address) {
                return Err(invalid(
                    "router advertisement contains a duplicate router",
                ));
            }
        }
        if self.prefixes.len() > MAX_RA_PREFIXES {
            return Err(invalid(
                "router advertisement facts contain too many prefixes",
            ));
        }
        let mut prefixes = HashSet::new();
        for prefix in &self.prefixes {
            validate_ipv6_prefix(prefix.prefix, "router-advertised prefix")?;
            validate_network_prefix(prefix.prefix)?;
            if prefix.preferred_until_unix_ms > prefix.valid_until_unix_ms {
                return Err(invalid(
                    "router-advertised prefix preferred lifetime exceeds its \
                     valid lifetime",
                ));
            }
            if !prefixes.insert(prefix.prefix) {
                return Err(invalid(
                    "router advertisement contains a duplicate prefix",
                ));
            }
        }
        if self.routes.len() > MAX_RA_ROUTES {
            return Err(invalid(
                "router advertisement facts contain too many routes",
            ));
        }
        let mut routes = HashSet::new();
        for route in &self.routes {
            validate_ipv6_prefix(
                route.destination,
                "router-advertised route destination",
            )?;
            validate_network_prefix(route.destination)?;
            if !is_valid_link_local(route.gateway) {
                return Err(invalid(
                    "router-advertised route has an invalid gateway",
                ));
            }
            if !routes.insert((route.destination, route.gateway)) {
                return Err(invalid(
                    "router advertisement contains a duplicate route",
                ));
            }
        }
        if let Some(mtu) = &self.mtu {
            if !(MINIMUM_IPV6_MTU..=MAXIMUM_MTU).contains(&mtu.mtu) {
                return Err(invalid(format!(
                    "router-advertised MTU {} is outside \
                     {MINIMUM_IPV6_MTU}..={MAXIMUM_MTU}",
                    mtu.mtu
                )));
            }
            if let Some(original) = mtu.original_mtu
                && !(MINIMUM_IPV6_MTU..=MAXIMUM_MTU).contains(&original)
            {
                return Err(invalid(
                    "router-advertised original MTU is out of range",
                ));
            }
        }
        if self.dns_servers.len() > MAX_RA_DNS_SERVERS {
            return Err(invalid(
                "router advertisement facts contain too many DNS servers",
            ));
        }
        let mut dns = HashSet::new();
        for server in &self.dns_servers {
            if !is_valid_unicast_v6(server.address) {
                return Err(invalid(
                    "router advertisement contains an invalid DNS server",
                ));
            }
            if !dns.insert(server.address) {
                return Err(invalid(
                    "router advertisement contains a duplicate DNS server",
                ));
            }
        }
        if self.search_domains.len() > MAX_RA_DOMAINS {
            return Err(invalid(
                "router advertisement facts contain too many search domains",
            ));
        }
        let mut domains = HashSet::new();
        for domain in &self.search_domains {
            validate_domain(&domain.domain)?;
            if !domains.insert(domain.domain.as_str()) {
                return Err(invalid(
                    "router advertisement contains a duplicate search domain",
                ));
            }
        }
        Ok(())
    }

    /// Removes entries whose lifetime has expired. Returns whether anything
    /// changed.
    pub fn prune(&mut self, now_unix_ms: u64) -> bool {
        let before = self.clone();
        self.routers
            .retain(|router| router.expires_at_unix_ms > now_unix_ms);
        self.prefixes
            .retain(|prefix| prefix.valid_until_unix_ms > now_unix_ms);
        self.routes
            .retain(|route| route.expires_at_unix_ms > now_unix_ms);
        self.dns_servers
            .retain(|server| server.expires_at_unix_ms > now_unix_ms);
        self.search_domains
            .retain(|domain| domain.expires_at_unix_ms > now_unix_ms);
        if self
            .mtu
            .as_ref()
            .is_some_and(|mtu| mtu.expires_at_unix_ms <= now_unix_ms)
        {
            self.mtu = None;
        }
        *self != before
    }

    /// Merges newer advertisements into this accumulated state.
    ///
    /// Updates carrying an expiry at or before `now_unix_ms` explicitly
    /// withdraw the matching entry, while absence from an update leaves the
    /// previous entry alive until its own lifetime expires.
    pub fn merge(
        &mut self,
        update: Self,
        now_unix_ms: u64,
    ) -> Result<bool, Error> {
        update.validate()?;
        if self.profile != update.profile
            || self.link != update.link
            || self.network_key != update.network_key
            || self.profile_generation != update.profile_generation
        {
            return Err(invalid(
                "cannot merge router advertisements from different sessions",
            ));
        }
        let before = self.clone();
        self.observed_at_unix_ms =
            self.observed_at_unix_ms.max(update.observed_at_unix_ms);
        merge_routers(&mut self.routers, update.routers, now_unix_ms);
        merge_prefixes(&mut self.prefixes, update.prefixes);
        merge_routes(&mut self.routes, update.routes, now_unix_ms);
        merge_dns(&mut self.dns_servers, update.dns_servers, now_unix_ms);
        merge_domains(
            &mut self.search_domains,
            update.search_domains,
            now_unix_ms,
        );
        if let Some(mtu) = update.mtu {
            if mtu.expires_at_unix_ms <= now_unix_ms {
                self.mtu = None;
            } else {
                let original_mtu = self
                    .mtu
                    .as_ref()
                    .and_then(|current| current.original_mtu)
                    .or(mtu.original_mtu);
                self.mtu = Some(RaMtu {
                    original_mtu,
                    ..mtu
                });
            }
        }
        self.prune(now_unix_ms);
        Ok(*self != before)
    }

    /// Returns whether at least one router remains valid.
    #[must_use]
    pub fn has_active_router(&self, now_unix_ms: u64) -> bool {
        self.routers
            .iter()
            .any(|router| router.expires_at_unix_ms > now_unix_ms)
    }

    /// Returns the best default router at one timestamp.
    ///
    /// Preference dominates, then remaining lifetime, then address order.
    #[must_use]
    pub fn selected_router(&self, now_unix_ms: u64) -> Option<&RaRouter> {
        self.routers
            .iter()
            .filter(|router| router.expires_at_unix_ms > now_unix_ms)
            .max_by(|left, right| {
                left.preference
                    .cmp(&right.preference)
                    .then_with(|| {
                        left.expires_at_unix_ms.cmp(&right.expires_at_unix_ms)
                    })
                    .then_with(|| right.address.cmp(&left.address))
            })
    }
}

fn merge_routers(
    current: &mut Vec<RaRouter>,
    updates: Vec<RaRouter>,
    now_unix_ms: u64,
) {
    for update in updates {
        current.retain(|router| router.address != update.address);
        if update.expires_at_unix_ms > now_unix_ms {
            current.push(update);
        }
    }
}

fn merge_prefixes(current: &mut Vec<RaPrefix>, updates: Vec<RaPrefix>) {
    for update in updates {
        current.retain(|prefix| prefix.prefix != update.prefix);
        if update.valid_until_unix_ms > update.preferred_until_unix_ms
            || update.valid_until_unix_ms > 0
        {
            current.push(update);
        }
    }
}

fn merge_routes(
    current: &mut Vec<RaRoute>,
    updates: Vec<RaRoute>,
    now_unix_ms: u64,
) {
    for update in updates {
        current.retain(|route| {
            route.destination != update.destination
                || route.gateway != update.gateway
        });
        if update.expires_at_unix_ms > now_unix_ms {
            current.push(update);
        }
    }
}

fn merge_dns(
    current: &mut Vec<RaDnsServer>,
    updates: Vec<RaDnsServer>,
    now_unix_ms: u64,
) {
    for update in updates {
        current.retain(|server| server.address != update.address);
        if update.expires_at_unix_ms > now_unix_ms {
            current.push(update);
        }
    }
}

fn merge_domains(
    current: &mut Vec<RaSearchDomain>,
    updates: Vec<RaSearchDomain>,
    now_unix_ms: u64,
) {
    for update in updates {
        current.retain(|domain| domain.domain != update.domain);
        if update.expires_at_unix_ms > now_unix_ms {
            current.push(update);
        }
    }
}

/// One address assigned through DHCPv6 IA_NA.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dhcp6Address {
    pub address: IpPrefix,
    pub preferred_until_unix_ms: u64,
    pub valid_until_unix_ms: u64,
}

/// One prefix delegated through DHCPv6 IA_PD.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dhcp6DelegatedPrefix {
    pub prefix: IpPrefix,
    pub preferred_until_unix_ms: u64,
    pub valid_until_unix_ms: u64,
}

/// A validated DHCPv6 lease and all configuration facts learned through it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DhcpLease6 {
    pub profile: String,
    pub link: LinkId,
    pub network_key: String,
    pub profile_generation: u64,
    /// Identity association identifier used for IA_NA.
    pub iaid: u32,
    /// Server DUID encoded as lowercase hexadecimal.
    pub server_duid: String,
    #[serde(default)]
    pub addresses: Vec<Dhcp6Address>,
    /// Delegated prefixes are reported as facts but are not installed on
    /// another link until a consumer exists.
    #[serde(default)]
    pub delegated_prefixes: Vec<Dhcp6DelegatedPrefix>,
    #[serde(default)]
    pub dns_servers: Vec<Ipv6Addr>,
    #[serde(default)]
    pub search_domains: Vec<String>,
    pub renewed_at_unix_ms: u64,
    pub renew_at_unix_ms: u64,
    pub rebind_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
}

impl DhcpLease6 {
    /// Validates all persisted or worker-produced lease fields.
    pub fn validate(&self) -> Result<(), Error> {
        validate_identity(&self.profile, &self.network_key, "DHCPv6")?;
        if self.iaid == 0 {
            return Err(invalid("DHCPv6 lease has a zero IAID"));
        }
        if self.server_duid.is_empty()
            || self.server_duid.len() > MAX_DHCP6_DUID_BYTES * 2
            || !self.server_duid.len().is_multiple_of(2)
            || !self
                .server_duid
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(invalid("DHCPv6 lease has an invalid server DUID"));
        }
        if self.addresses.len() > MAX_DHCP6_ADDRESSES {
            return Err(invalid("DHCPv6 lease contains too many addresses"));
        }
        let mut addresses = HashSet::new();
        for address in &self.addresses {
            validate_ipv6_prefix(address.address, "DHCPv6 address")?;
            if !addresses.insert(address.address) {
                return Err(invalid(
                    "DHCPv6 lease contains a duplicate address",
                ));
            }
            if address.preferred_until_unix_ms > address.valid_until_unix_ms {
                return Err(invalid(
                    "DHCPv6 address preferred lifetime exceeds its valid \
                     lifetime",
                ));
            }
        }
        if self.delegated_prefixes.len() > MAX_DHCP6_PREFIXES {
            return Err(invalid(
                "DHCPv6 lease contains too many delegated prefixes",
            ));
        }
        let mut delegated = HashSet::new();
        for prefix in &self.delegated_prefixes {
            validate_ipv6_prefix(prefix.prefix, "DHCPv6 delegated prefix")?;
            validate_network_prefix(prefix.prefix)?;
            if !delegated.insert(prefix.prefix) {
                return Err(invalid(
                    "DHCPv6 lease contains a duplicate delegated prefix",
                ));
            }
            if prefix.preferred_until_unix_ms > prefix.valid_until_unix_ms {
                return Err(invalid(
                    "DHCPv6 delegated prefix preferred lifetime exceeds its \
                     valid lifetime",
                ));
            }
        }
        if self.dns_servers.len() > MAX_DHCP6_DNS_SERVERS {
            return Err(invalid("DHCPv6 lease contains too many DNS servers"));
        }
        let mut dns = HashSet::new();
        for server in &self.dns_servers {
            if !is_valid_unicast_v6(*server) || !dns.insert(*server) {
                return Err(invalid(
                    "DHCPv6 lease contains an invalid or duplicate DNS server",
                ));
            }
        }
        if self.search_domains.len() > MAX_DHCP6_SEARCH_DOMAINS {
            return Err(invalid(
                "DHCPv6 lease contains too many search domains",
            ));
        }
        let mut domains = HashSet::new();
        for domain in &self.search_domains {
            validate_domain(domain)?;
            if !domains.insert(domain) {
                return Err(invalid(
                    "DHCPv6 lease contains a duplicate search domain",
                ));
            }
        }
        if !(self.renewed_at_unix_ms <= self.renew_at_unix_ms
            && self.renew_at_unix_ms <= self.rebind_at_unix_ms
            && self.rebind_at_unix_ms <= self.expires_at_unix_ms)
        {
            return Err(invalid(
                "DHCPv6 lease timers are not in renew/rebind/expiry order",
            ));
        }
        Ok(())
    }

    /// Returns whether the lease is expired at one wall-clock timestamp.
    #[must_use]
    pub const fn is_expired_at(&self, now_unix_ms: u64) -> bool {
        now_unix_ms >= self.expires_at_unix_ms
    }

    /// Returns whether renewal should begin at one wall-clock timestamp.
    #[must_use]
    pub const fn needs_renewal_at(&self, now_unix_ms: u64) -> bool {
        now_unix_ms >= self.renew_at_unix_ms
    }

    /// Rebinds the saved facts to a live link incarnation after daemon restart.
    #[must_use]
    pub fn with_link(&self, link: LinkId) -> Self {
        let mut lease = self.clone();
        lease.link = link;
        lease
    }
}

/// Returns the route table used by IPv6 autoconfiguration routes.
#[must_use]
pub const fn ipv6_route_table() -> u32 {
    MAIN_ROUTE_TABLE
}

fn validate_identity(
    profile: &str,
    network_key: &str,
    source: &str,
) -> Result<(), Error> {
    if profile.is_empty()
        || profile.len() > 128
        || profile.chars().any(char::is_control)
    {
        return Err(invalid(format!("{source} has an invalid profile ID")));
    }
    if network_key.is_empty()
        || network_key.len() > 1024
        || network_key.chars().any(char::is_control)
    {
        return Err(invalid(format!(
            "{source} has an invalid address-network key"
        )));
    }
    Ok(())
}

fn validate_ipv6_prefix(prefix: IpPrefix, source: &str) -> Result<(), Error> {
    let IpAddr::V6(address) = prefix.address else {
        return Err(invalid(format!("{source} is not an IPv6 prefix")));
    };
    IpPrefix::new(IpAddr::V6(address), prefix.prefix_len)?;
    if address.is_unspecified()
        || address.is_multicast()
        || address.is_loopback()
    {
        return Err(invalid(format!("{source} has an invalid address")));
    }
    Ok(())
}

fn validate_network_prefix(prefix: IpPrefix) -> Result<(), Error> {
    let IpAddr::V6(address) = prefix.address else {
        return Err(invalid("prefix is not IPv6"));
    };
    let value = u128::from(address);
    let mask = if prefix.prefix_len == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(prefix.prefix_len))
    };
    if value & !mask != 0 {
        return Err(invalid(format!("prefix {prefix} has host bits set")));
    }
    Ok(())
}

fn is_valid_link_local(address: Ipv6Addr) -> bool {
    let segments = address.segments();
    (segments[0] & 0xffc0) == 0xfe80 && address != Ipv6Addr::UNSPECIFIED
}

fn is_valid_unicast_v6(address: Ipv6Addr) -> bool {
    !address.is_unspecified()
        && !address.is_multicast()
        && !address.is_loopback()
}

fn validate_domain(domain: &str) -> Result<(), Error> {
    if domain.is_empty()
        || domain.len() > MAX_DOMAIN_BYTES
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label
                    .bytes()
                    .any(|byte| !(byte.is_ascii_alphanumeric() || byte == b'-'))
        })
    {
        return Err(invalid(format!("invalid search domain {domain:?}")));
    }
    Ok(())
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv6Addr};

    use super::{
        Dhcp6Address, Dhcp6DelegatedPrefix, Dhcp6Mode, DhcpLease6, Ipv6Config,
        RaDnsServer, RaMtu, RaPreference, RaPrefix, RaRouter, RaSearchDomain,
        RouterAdvertisementFacts,
    };
    use crate::{IpPrefix, LinkId, LinkIncarnation, NetworkNamespaceId};

    fn link() -> LinkId {
        LinkId::new(NetworkNamespaceId::new(1, 2), 3, LinkIncarnation::new(4))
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
        let live = LinkId::new(
            NetworkNamespaceId::new(1, 2),
            9,
            LinkIncarnation::new(10),
        );
        assert_eq!(lease.with_link(live).link, live);
    }
}
