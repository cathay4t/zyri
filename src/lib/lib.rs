// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]
//! Shared network state, errors, and pure planning for Zyri.

mod dhcp;
mod dns;
mod error;
mod event;
mod ipv6;
mod network_state;
mod observed;
mod resolver;
mod virtual_link;
mod wifi;

pub mod engine;

pub use dhcp::{
    DHCP4_DEFAULT_ROUTE_METRIC, Dhcp4Config, Dhcp4Route, DhcpLease4,
    dhcp4_route_table,
};
pub use dns::{
    DNS_DEFAULT_BIND, DNS_DEFAULT_CACHE_BYTES, DNS_DEFAULT_CACHE_ENTRIES,
    DNS_DEFAULT_PORT, DNS_MAX_CACHE_BYTES, DNS_MAX_CACHE_ENTRIES,
    DNS_MAX_DOMAINS_PER_GROUP, DNS_MAX_GROUPS, DNS_MAX_UPSTREAMS_PER_GROUP,
    DnsCacheDesired, DnsCacheStatus, DnsGroupDesired, DnsGroupStatus,
    DnsUpstreamDesired, DnsUpstreamStatus, RESOLVER_MAX_OPTIONS,
    RESOLVER_MAX_SEARCH_BYTES, RESOLVER_MAX_SEARCH_DOMAINS,
    RESOLVER_MAX_SERVERS, RESOLVER_MAX_STATIC_DOMAINS, ResolverDesired,
    RoutePathStatus, canonical_dns_name,
};
pub use error::{Error, ErrorCause, ErrorCode, ErrorContext, Retryability};
pub use event::{
    AdmissionPolicy, ChangeNotify, EventClass, EventId, EventMetadata,
    EventResource, RootEventId,
};
pub use ipv6::{
    Dhcp6Address, Dhcp6DelegatedPrefix, Dhcp6Mode, DhcpLease6,
    IPV6_RA_DEFAULT_ROUTE_METRIC, Ipv6Config, RaDnsServer, RaMtu, RaPreference,
    RaPrefix, RaRoute, RaRouter, RaSearchDomain, RouterAdvertisementFacts,
    ipv6_route_table,
};
pub use network_state::{
    InterfaceKind, InterfaceProfile, MAIN_ROUTE_TABLE, NETWORK_STATE_VERSION,
    NetworkState, StaticRoute, StaticRule, format_mac_address,
    parse_mac_address,
};
pub use observed::{
    AddressId, IFA_F_DADFAILED, IFA_F_TENTATIVE, IpFamily, IpPrefix, LinkId,
    LinkIncarnation, LinkSelector, LinkUdevState, NetworkNamespaceId,
    NormalizedObservation, ObservationCounts, ObservationFacet,
    ObservationHealth, ObservationSource, ObservationWarning, ObservedAddress,
    ObservedLink, ObservedResource, ObservedRoute, ObservedRule,
    ObservedSnapshot, RouteId, RuleId, UdevState, WifiPhyObservation,
};
pub use resolver::{
    ResolverFacts, ResolverProfileFacts, ResolverSearchDomain, ResolverServer,
    ResolverSource, ResolverStatus, ipv6_resolver_address,
};
use serde::{Deserialize, Serialize};
pub use virtual_link::{
    BondMode, BondOptions, BridgeOptions, IpVlanMode, MacsecCkn, MacsecSecret,
    OvsBond, OvsPort, OvsVlan, OvsVlanMode, VirtualLinkConfig,
    VirtualLinkDesired, WireguardPeer, WireguardSecret,
};
pub use wifi::{
    REDACTED_WIFI_SECRET, WIFI_DEFAULT_ROAM_THRESHOLD_DBM, WifiDesired,
    WifiLinkState, WifiObserved, WifiProfile, WifiRfkillState, WifiSecurity,
    wifi_network_key,
};

/// Version of the shared model contract.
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
#[serde(transparent)]
pub struct ContractVersion(u16);

impl ContractVersion {
    /// The model contract implemented by this crate.
    pub const CURRENT: Self = Self(1);

    /// Constructs a contract version from its wire value.
    #[must_use]
    pub const fn new(value: u16) -> Self {
        Self(value)
    }

    /// Returns the wire value.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0
    }
}

impl std::fmt::Display for ContractVersion {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(formatter)
    }
}

#[cfg(test)]
#[path = "unit_tests/lib.rs"]
mod tests;
