// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]
//! Public network-state schema and YAML encoding.
//!
//! The schema model lives in the `zyri` crate so parsing, planning, merged
//! apply views, persistence, and output share one type.

mod encoding;

pub use encoding::{from_yaml, to_yaml};
pub use zyri::{
    HIDE_SECRET_STR, MergedInterface, MergedInterfaces, MergedNetworkState,
    NETWORK_STATE_VERSION, NetworkAddressFamily, NetworkDnsCache,
    NetworkDnsClient, NetworkDnsDoh, NetworkDnsFallback, NetworkDnsGroup,
    NetworkDnsResolver, NetworkRoute, NetworkRouteRule, NetworkRouteRuleAction,
    NetworkRouteRules, NetworkRouteState, NetworkRouteType, NetworkRoutes,
    NetworkState, NetworkStateSection, WaitOnline, WaitOnlineCondition,
    ifaces::{
        AutoConnect, BaseInterface, BondConfig, BondInterface, BondMode,
        BondOptions, BondPort, BridgeConfig, BridgeOptions, BridgePort,
        BridgeStpOptions, DummyInterface, EthernetInterface, Interface,
        InterfaceIdentifier, InterfaceState, InterfaceType, Interfaces,
        IpAddrConfig, IpVlanConfig, IpVlanInterface, IpVlanMode, Ipv4, Ipv6,
        LinkState, LinuxBridgeInterface, LoopbackInterface, MacsecConfig,
        MacsecInterface, OvsBond, OvsBridgeInterface, OvsVlan,
        UnknownInterface, VethConfig, VethInterface, VlanConfig, VlanInterface,
        VrfConfig, VrfInterface, VrfPort, VxlanConfig, VxlanInterface,
        WifiAuthType, WifiCfgInterface, WifiNetworkConfig, WifiPhyInterface,
        WifiState, WireguardConfig, WireguardInterface, WireguardIpAddress,
        WireguardPeer,
    },
    merge_network_states, network_state_section_to_yaml, network_state_to_yaml,
    wifi_signal_percent,
};

#[cfg(test)]
#[path = "unit_tests/schema.rs"]
mod tests;
