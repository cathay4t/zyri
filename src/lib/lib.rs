// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]
//! Shared network state, errors, and pure planning for Zyri.

#[allow(dead_code)]
pub(crate) mod deserializer;
mod dhcp;
mod dns;
mod error;
mod event;
mod ifaces;
mod ipv6;
mod merged;
mod network_state;
mod observed;
mod planner;
mod radio;
mod resolver;
mod route_config;
mod virtual_link;
mod wait_online;
mod wifi;

pub(crate) use self::{
    dhcp::dhcp4_route_table,
    dns::{DNS_DEFAULT_BIND, DNS_DEFAULT_CACHE_ENTRIES, DNS_DEFAULT_PORT},
    ifaces::wireguard::REDACTED_WIREGUARD_SECRET,
    ipv6::IPV6_RA_DEFAULT_ROUTE_METRIC,
    merged::{MergedDnsResolver, MergedRouteRules, MergedRoutes},
    wifi::WIFI_DEFAULT_ROAM_THRESHOLD_DBM,
};
pub use self::{
    dhcp::{Dhcp4Config, Dhcp4Route, DhcpLease4},
    dns::{
        DnsCacheDesired, DnsCacheStatus, DnsGroupDesired, DnsGroupStatus,
        DnsUpstreamDesired, DnsUpstreamStatus, RESOLVER_MAX_SEARCH_BYTES,
        RESOLVER_MAX_SEARCH_DOMAINS, ResolverDesired, RoutePathStatus,
        canonical_dns_name,
    },
    error::{Error, ErrorCause, ErrorCode, ErrorContext, Retryability},
    event::{ChangeNotify, EventClass, EventId, EventMetadata, EventResource},
    ifaces::{
        base::{
            BaseInterface, InterfaceAutoConnect, InterfaceIdentifier,
            InterfaceIpAddr, InterfaceIpv4, InterfaceIpv6, InterfaceLinkState,
            InterfaceState, InterfaceType,
        },
        bond::{
            BondAdSelect, BondAllPortActive, BondArpAllTargets,
            BondArpValidate, BondConfig, BondFailOverMac, BondInterface,
            BondLacpRate, BondMode, BondOptions, BondPortConfig,
            BondPrimaryReselect, BondXmitHashPolicy,
        },
        dummy::DummyInterface,
        ethernet::{EthernetInterface, VethConfig, VethInterface},
        ethtool::{
            EthtoolCoalesceConfig, EthtoolConfig, EthtoolFeatureConfig,
            EthtoolFecConfig, EthtoolFecMode, EthtoolRingConfig,
        },
        hsr::{HsrConfig, HsrInterface, HsrProtocol},
        iface_trait::NipartInterface,
        interface::Interface,
        interfaces::Interfaces,
        ip_tunnel::{
            Ip6TunnelFlag, IpTunnelConfig, IpTunnelInterface, IpTunnelMode,
        },
        ipsec::{IpsecConfig, IpsecInterface},
        ipvlan::{IpVlanConfig, IpVlanInterface, IpVlanMode},
        linux_bridge::{
            BridgeVlanConfig, BridgeVlanMode, BridgeVlanRange,
            BridgeVlanTrunkTag, LinuxBridgeConfig, LinuxBridgeInterface,
            LinuxBridgeMulticastRouterType, LinuxBridgeOptions,
            LinuxBridgePortConfig, LinuxBridgePortVlan, LinuxBridgeStpOptions,
            LinuxBridgeVlanMode, LinuxBridgeVlanRange, LinuxBridgeVlanTrunkTag,
            VlanProtocol,
        },
        loopback::LoopbackInterface,
        macsec::{MacsecConfig, MacsecInterface},
        merged::{
            ApplyDelta, AuxiliaryApplyState, MergedInterface, MergedInterfaces,
            MergedNetworkState,
        },
        unknown::UnknownInterface,
        vlan::{
            VlanConfig, VlanInterface, VlanQosMapping, VlanRegistrationProtocol,
        },
        vrf::{VrfConfig, VrfInterface},
        vxlan::{VxlanConfig, VxlanInterface},
        wifi::{
            WifiAuthType, WifiCfgInterface, WifiConfig, WifiPhyInterface,
            WifiState,
        },
        wireguard::{
            WireguardConfig, WireguardInterface, WireguardIpAddress,
            WireguardPeerConfig,
        },
    },
    ipv6::{
        Dhcp6Address, Dhcp6DelegatedPrefix, Dhcp6Mode, DhcpLease6, Ipv6Config,
        RaDnsServer, RaMtu, RaPreference, RaPrefix, RaRoute, RaRouter,
        RaSearchDomain, RouterAdvertisementFacts, dhcp6_address_prefix,
        ipv6_route_table,
    },
    network_state::{
        AddressFamily, DnsCacheConfig, DnsResolver, DnsResolverClient,
        NETWORK_STATE_VERSION, NetworkState, NetworkStateSection,
        NipartDnsFallback, NipartDnsUpstreamGroup, RouteEntry, RouteRuleAction,
        RouteRuleEntry, RouteRuleState, RouteRules, RouteState, RouteType,
        Routes, merge_network_states,
    },
    observed::{
        AddressId, IpFamily, IpPrefix, LinkId, LinkSelector, ObservationFacet,
        ObservationHealth, ObservationSource,
    },
    planner::{
        LiveLink, ManagedAddress, ManagedRoute, ManagedRouteNexthop,
        ManagedRouteProtocol, ManagedRule, ManagedVirtualLink,
        NetworkExpectation, NetworkOperation, Plan, PlannedOperation,
        ProfileBootObservation, ProfileBootState, ResourceLeaseKey,
        ResourcePlan, VerificationFailure, classify_profile, live_links,
        operation_is_satisfied, plan_apply, plan_boot_routes, plan_boot_rules,
        plan_carrier_activation, plan_dhcp4_lease, plan_link_renames,
        plan_link_restore, plan_profile_restore, resolve_profile,
        verification_error, verify_plan_details,
    },
    radio::{RadioConfig, RadioPower, RadioSubsystem, merge_radio_config},
    resolver::{
        ResolverFacts, ResolverProfileFacts, ResolverSearchDomain,
        ResolverServer, ResolverSource, ResolverStatus,
    },
    route_config::{
        InterfaceKind, MAIN_ROUTE_TABLE, StaticRoute, StaticRule,
        format_mac_address, parse_mac_address,
    },
    wait_online::{NipartWaitOnline, NipartWaitOnlineCondition},
    wifi::{
        REDACTED_WIFI_SECRET, WifiDesired, WifiLinkState, WifiObserved,
        WifiProfile, WifiRfkillState, WifiSecurity, wifi_network_key,
    },
};

/// Marker used in public output in place of secret material.
pub const HIDE_SECRET_STR: &str = "<_hidden_>";

pub fn is_hide_secret_str(value: &str) -> bool {
    value == HIDE_SECRET_STR || value == "[redacted]"
}

#[cfg(test)]
#[path = "unit_tests/lib.rs"]
mod tests;
