// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]
//! Public network-state schema and YAML encoding.
//!
//! The schema model lives in the `zyri` crate so parsing, planning, merged
//! apply views, persistence, and output share one type.

mod encoding;

pub use encoding::{from_yaml, to_yaml};
pub use zyri::{
    AddressFamily, BaseInterface, BondConfig, BondInterface, BondMode,
    BondOptions, BondPortConfig, DnsCacheConfig, DnsResolver,
    DnsResolverClient, DummyInterface, EthernetInterface, HIDE_SECRET_STR,
    Interface, InterfaceAutoConnect, InterfaceIdentifier, InterfaceIpAddr,
    InterfaceIpv4, InterfaceIpv6, InterfaceLinkState, InterfaceState,
    InterfaceType, Interfaces, IpVlanConfig, IpVlanInterface, IpVlanMode,
    LinuxBridgeConfig, LinuxBridgeInterface, LinuxBridgeOptions,
    LinuxBridgePortConfig, LinuxBridgeStpOptions, LoopbackInterface,
    MacsecConfig, MacsecInterface, MergedInterface, MergedInterfaces,
    MergedNetworkState, NETWORK_STATE_VERSION, NetworkState,
    NetworkStateSection, NipartDnsDoh, NipartDnsFallback,
    NipartDnsUpstreamGroup, NipartWaitOnline, NipartWaitOnlineCondition,
    OvsBond, OvsBridgeConfig, OvsBridgeInterface, OvsBridgePortConfig, OvsVlan,
    RouteEntry, RouteRuleAction, RouteRuleEntry, RouteRuleState, RouteRules,
    RouteState, RouteType, Routes, UnknownInterface, VethConfig, VethInterface,
    VlanConfig, VlanInterface, VrfConfig, VrfInterface, VxlanConfig,
    VxlanInterface, WifiAuthType, WifiCfgInterface, WifiConfig,
    WifiPhyInterface, WifiState, WireguardConfig, WireguardInterface,
    WireguardIpAddress, WireguardPeerConfig, merge_network_states,
    network_state_section_to_yaml, network_state_to_yaml, wifi_signal_percent,
};

#[cfg(test)]
#[path = "unit_tests/schema.rs"]
mod tests;
