// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]
//! Shared network state, errors, and pure planning for Zyri.

mod dhcp;
mod dns;
mod engine;
mod error;
mod event;
mod ifaces;
mod ipv6;
mod merged;
mod network_state;
mod observed;
mod resolver;
mod route_config;
mod virtual_link;
mod wait_online;
mod wifi;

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
pub(crate) use ifaces::wireguard::REDACTED_WIREGUARD_SECRET;
pub use ipv6::{
    Dhcp6Address, Dhcp6DelegatedPrefix, Dhcp6Mode, DhcpLease6, Ipv6Config,
    RaDnsServer, RaMtu, RaPreference, RaPrefix, RaRoute, RaRouter,
    RaSearchDomain, RouterAdvertisementFacts,
};
pub(crate) use ipv6::{IPV6_RA_DEFAULT_ROUTE_METRIC, ipv6_route_table};
pub(crate) use merged::{MergedDnsResolver, MergedRouteRules, MergedRoutes};
pub use network_state::{
    AddressFamily, DnsCacheConfig, DnsResolver, DnsResolverClient,
    NETWORK_STATE_VERSION, NetworkState, NetworkStateSection, NipartDnsDoh,
    NipartDnsFallback, NipartDnsUpstreamGroup, RouteEntry, RouteRuleAction,
    RouteRuleEntry, RouteRuleState, RouteRules, RouteState, RouteType, Routes,
    merge_network_states, network_state_section_to_yaml, network_state_to_yaml,
    wifi_signal_percent,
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
    MacsecCkn, MacsecSecret, OvsPort, OvsVlanMode, VirtualLinkBondMode,
    VirtualLinkBondOptions, VirtualLinkBridgeOptions, VirtualLinkConfig,
    VirtualLinkDesired, VirtualLinkIpVlanMode, VirtualLinkOvsBond,
    VirtualLinkOvsVlan, WireguardPeer, WireguardSecret,
};
pub use wait_online::{NipartWaitOnline, NipartWaitOnlineCondition};
pub(crate) use wifi::WIFI_DEFAULT_ROAM_THRESHOLD_DBM;
pub use wifi::{
    REDACTED_WIFI_SECRET, WifiDesired, WifiLinkState, WifiObserved,
    WifiProfile, WifiRfkillState, WifiSecurity, wifi_network_key,
};

pub use self::{
    engine::{
        activation::{ActivationCandidate, ActivationTracker},
        boot::{
            BootNonNicSelection, boot_desired_state, select_boot_non_nic_state,
        },
        dhcp::{
            Dhcp4GenerationTracker, Dhcp4SessionIdentity,
            Dhcp4SessionSelection, dhcp4_network_key, dhcp4_session_identity,
        },
        ipv6::{
            Dhcp6GenerationTracker, Ipv6KernelState, Ipv6ManagedAddress,
            Ipv6SessionIdentity, Ipv6SessionSelection, RaGenerationTracker,
            dhcp6_address_prefix, dhcp6_iaid, dhcp6_kernel_state,
            dhcp6_onlink_prefixes, dhcp6_session_identity,
            plan_ipv6_kernel_state, ra_kernel_state, ra_session_identity,
        },
        leases::{ResourceLeaseKey, ResourceLeaseManager},
        planner::{
            LiveLink, ManagedAddress, ManagedRoute, ManagedRouteProtocol,
            ManagedRule, ManagedVirtualLink, NetworkExpectation,
            NetworkOperation, Plan, PlannedOperation, ProfileBootObservation,
            ProfileBootState, ResourcePlan, classify_profile, plan_apply,
            plan_boot_rules, plan_carrier_activation, plan_dhcp4_lease,
            plan_link_renames, plan_profile_restore, resolve_profile,
        },
        session::{
            SessionGenerationTracker, SessionIdentity, SessionSelection,
        },
        transaction::{
            SimpleHooks, TransactionAdapter, TransactionHooks,
            TransactionOutcome, execute_plan, execute_plan_without_verify,
        },
        virtual_links::{
            plan_boot_virtual_link_phase, plan_controller_phase,
            plan_virtual_link_phase, plan_wireguard_phase,
        },
    },
    ifaces::{
        base::{
            BaseInterface, InterfaceAutoConnect, InterfaceIdentifier,
            InterfaceIpAddr, InterfaceIpv4, InterfaceIpv6, InterfaceLinkState,
            InterfaceState, InterfaceType,
        },
        bond::{
            BondConfig, BondInterface, BondMode, BondOptions, BondPortConfig,
        },
        dummy::DummyInterface,
        ethernet::{EthernetInterface, VethConfig, VethInterface},
        interface::Interface,
        interfaces::Interfaces,
        ipvlan::{IpVlanConfig, IpVlanInterface, IpVlanMode},
        linux_bridge::{
            LinuxBridgeConfig, LinuxBridgeInterface, LinuxBridgeOptions,
            LinuxBridgePortConfig, LinuxBridgeStpOptions,
        },
        loopback::LoopbackInterface,
        macsec::{MacsecConfig, MacsecInterface},
        merged::{
            ApplyDelta, AuxiliaryApplyState, MergedInterface, MergedInterfaces,
            MergedNetworkState,
        },
        ovs_bridge::{
            OvsBond, OvsBridgeConfig, OvsBridgeInterface, OvsBridgePortConfig,
            OvsVlan,
        },
        unknown::UnknownInterface,
        vlan::{VlanConfig, VlanInterface},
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
};

/// Marker used in public output in place of secret material.
pub const HIDE_SECRET_STR: &str = "<_hidden_>";

pub(crate) fn is_hide_secret_str(value: &str) -> bool {
    value == HIDE_SECRET_STR || value == "[redacted]"
}

#[cfg(test)]
#[path = "unit_tests/lib.rs"]
mod tests;
