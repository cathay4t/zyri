// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]
//! Shared network state, errors, and pure planning for Zyri.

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
pub(crate) use dhcp::{DHCP4_DEFAULT_ROUTE_METRIC, dhcp4_route_table};
pub use dhcp::{Dhcp4Config, Dhcp4Route, DhcpLease4};
pub(crate) use dns::{
    DNS_DEFAULT_BIND, DNS_DEFAULT_CACHE_ENTRIES, DNS_DEFAULT_PORT,
};
pub use dns::{
    DnsCacheDesired, DnsCacheStatus, DnsGroupDesired, DnsGroupStatus,
    DnsUpstreamDesired, DnsUpstreamStatus, RESOLVER_MAX_SEARCH_BYTES,
    RESOLVER_MAX_SEARCH_DOMAINS, ResolverDesired, RoutePathStatus,
    canonical_dns_name,
};
pub use error::{Error, ErrorCause, ErrorCode, ErrorContext, Retryability};
pub use event::{
    ChangeNotify, EventClass, EventId, EventMetadata, EventResource,
};
pub(crate) use ifaces::REDACTED_WIREGUARD_SECRET;
pub use ifaces::{
    ApplyDelta, AutoConnect, AuxiliaryApplyState, BaseInterface, BondConfig,
    BondInterface, BondPort, BridgeConfig, BridgePort, BridgeStpOptions,
    DummyInterface, EthernetInterface, Interface, InterfaceIdentifier,
    InterfaceState, InterfaceType, Interfaces, IpAddrConfig, IpVlanConfig,
    IpVlanInterface, Ipv4, Ipv6, LinkState, LinuxBridgeInterface,
    LoopbackInterface, MacsecConfig, MacsecInterface, MergedInterface,
    MergedInterfaces, MergedNetworkState, OvsBridgeInterface, UnknownInterface,
    VethConfig, VethInterface, VlanConfig, VlanInterface, VrfConfig,
    VrfInterface, VrfPort, VxlanConfig, VxlanInterface, WifiAuthType,
    WifiCfgInterface, WifiNetworkConfig, WifiPhyInterface, WifiState,
    WireguardConfig, WireguardInterface, WireguardIpAddress,
};
pub use ipv6::{
    Dhcp6Address, Dhcp6DelegatedPrefix, Dhcp6Mode, DhcpLease6, Ipv6Config,
    RaDnsServer, RaMtu, RaPreference, RaPrefix, RaRoute, RaRouter,
    RaSearchDomain, RouterAdvertisementFacts,
};
pub(crate) use ipv6::{IPV6_RA_DEFAULT_ROUTE_METRIC, ipv6_route_table};
pub(crate) use merged::{MergedDnsResolver, MergedRouteRules, MergedRoutes};
pub use network_state::{
    NETWORK_STATE_VERSION, NetworkAddressFamily, NetworkDnsCache,
    NetworkDnsClient, NetworkDnsDoh, NetworkDnsFallback, NetworkDnsGroup,
    NetworkDnsResolver, NetworkRoute, NetworkRouteRule, NetworkRouteRuleAction,
    NetworkRouteRules, NetworkRouteState, NetworkRouteType, NetworkRoutes,
    NetworkState, NetworkStateSection, merge_network_states,
    network_state_section_to_yaml, network_state_to_yaml, wifi_signal_percent,
};
pub use observed::{
    AddressId, IpFamily, IpPrefix, LinkId, LinkSelector, LinkTransition,
    ObservationFacet, ObservationHealth, ObservationSource,
};
pub use resolver::{
    ResolverFacts, ResolverProfileFacts, ResolverSearchDomain, ResolverServer,
    ResolverSource, ResolverStatus,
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
pub use wait_online::{WaitOnline, WaitOnlineCondition};
pub(crate) use wifi::WIFI_DEFAULT_ROAM_THRESHOLD_DBM;
pub use wifi::{
    REDACTED_WIFI_SECRET, WifiDesired, WifiLinkState, WifiObserved,
    WifiProfile, WifiRfkillState, WifiSecurity, wifi_network_key,
};

/// Marker used in public output in place of secret material.
pub const HIDE_SECRET_STR: &str = "<_hidden_>";

pub(crate) fn is_hide_secret_str(value: &str) -> bool {
    value == HIDE_SECRET_STR || value == "[redacted]"
}

#[cfg(test)]
#[path = "unit_tests/lib.rs"]
mod tests;
