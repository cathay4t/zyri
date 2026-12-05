// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]
//! Shared network state, errors, and pure planning for Zyri.

pub use zyri_derive::{DebugHideSecrets, JsonDisplay, JsonDisplayHideSecrets};

mod contract_version;
mod dhcp;
mod dns;
mod error;
mod event;
pub mod ifaces;
mod ipv6;
mod merged;
mod network_state;
mod observed;
mod resolver;
mod route_config;
mod virtual_link;
mod wait_online;
mod wifi;

pub mod engine;
pub use contract_version::ContractVersion;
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
pub use ifaces::{
    AutoConnect, BaseInterface, BondConfig, BondInterface, BondPort,
    BridgeConfig, BridgePort, BridgeStpOptions, DummyInterface,
    EthernetInterface, Interface, InterfaceIdentifier, InterfaceState,
    InterfaceType, Interfaces, IpAddrConfig, IpVlanConfig, IpVlanInterface,
    Ipv4, Ipv6, LinkState, LinuxBridgeInterface, LoopbackInterface,
    MacsecConfig, MacsecInterface, MergedInterface, MergedInterfaces,
    MergedNetworkState, OvsBridgeInterface, REDACTED_WIREGUARD_SECRET,
    UnknownInterface, VethConfig, VethInterface, VlanConfig, VlanInterface,
    VrfConfig, VrfInterface, VrfPort, VxlanConfig, VxlanInterface,
    WifiAuthType, WifiCfgInterface, WifiNetworkConfig, WifiPhyInterface,
    WifiState, WireguardConfig, WireguardInterface, WireguardIpAddress,
};
pub use ipv6::{
    Dhcp6Address, Dhcp6DelegatedPrefix, Dhcp6Mode, DhcpLease6,
    IPV6_RA_DEFAULT_ROUTE_METRIC, Ipv6Config, RaDnsServer, RaMtu, RaPreference,
    RaPrefix, RaRoute, RaRouter, RaSearchDomain, RouterAdvertisementFacts,
    ipv6_route_table,
};
pub use merged::{MergedDnsResolver, MergedRouteRules, MergedRoutes};
pub use network_state::{
    NETWORK_STATE_VERSION, NetworkAddressFamily, NetworkDnsCache,
    NetworkDnsClient, NetworkDnsDoh, NetworkDnsFallback, NetworkDnsGroup,
    NetworkDnsResolver, NetworkRoute, NetworkRouteRule, NetworkRouteRuleAction,
    NetworkRouteRules, NetworkRouteState, NetworkRouteType, NetworkRoutes,
    NetworkState, NetworkStateSection, WifiLinkView, merge_network_states,
    network_state_section_to_yaml, network_state_to_yaml, wifi_signal_percent,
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
pub use route_config::{
    InterfaceKind, MAIN_ROUTE_TABLE, StaticRoute, StaticRule,
    format_mac_address, parse_mac_address,
};
pub use virtual_link::{
    BondMode, BondOptions, BridgeOptions, IpVlanMode, MacsecCkn, MacsecSecret,
    OvsBond, OvsPort, OvsVlan, OvsVlanMode, VirtualLinkConfig,
    VirtualLinkDesired, WireguardPeer, WireguardSecret,
};
pub use wait_online::{
    DEFAULT_WAIT_ONLINE_TIMEOUT_SEC, WaitOnline, WaitOnlineCondition,
};
pub use wifi::{
    REDACTED_WIFI_SECRET, WIFI_DEFAULT_ROAM_THRESHOLD_DBM, WifiDesired,
    WifiLinkState, WifiObserved, WifiProfile, WifiRfkillState, WifiSecurity,
    wifi_network_key,
};

/// Marker used in public output in place of secret material.
pub const HIDE_SECRET_STR: &str = "<_hidden_>";

pub(crate) fn is_hide_secret_str(value: &str) -> bool {
    value == HIDE_SECRET_STR || value == "[redacted]"
}

#[cfg(test)]
#[path = "unit_tests/lib.rs"]
mod tests;
