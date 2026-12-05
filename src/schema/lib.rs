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
    WifiLinkView,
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

// Compatibility aliases for the previous schema crate names.
pub type NetworkInterface = Interface;
pub type NetworkInterfaceType = InterfaceType;
pub type NetworkInterfaceState = InterfaceState;
pub type NetworkInterfaceIdentifier = InterfaceIdentifier;
pub type NetworkAutoConnect = AutoConnect;
pub type NetworkLinkState = LinkState;
pub type NetworkIpv4 = Ipv4;
pub type NetworkIpv6 = Ipv6;
pub type NetworkIpAddr = IpAddrConfig;
pub type NetworkBondConfig = BondConfig;
pub type NetworkBondMode = BondMode;
pub type NetworkBondOptions = BondOptions;
pub type NetworkBondPort = BondPort;
pub type NetworkBridgeConfig = BridgeConfig;
pub type NetworkBridgeOptions = BridgeOptions;
pub type NetworkBridgePort = BridgePort;
pub type NetworkBridgeStpOptions = BridgeStpOptions;
pub type NetworkVethConfig = VethConfig;
pub type NetworkVlanConfig = VlanConfig;
pub type NetworkIpVlanConfig = IpVlanConfig;
pub type NetworkIpVlanMode = IpVlanMode;
pub type NetworkVrfConfig = VrfConfig;
pub type NetworkVrfPort = VrfPort;
pub type NetworkVxlanConfig = VxlanConfig;
pub type NetworkWireguardConfig = WireguardConfig;
pub type NetworkWireguardPeer = WireguardPeer;
pub type NetworkWireguardIpAddress = WireguardIpAddress;
pub type NetworkMacsecConfig = MacsecConfig;
pub type NetworkWifiConfig = WifiNetworkConfig;
pub type NetworkWifiState = WifiState;
pub type NetworkWifiAuthType = WifiAuthType;

#[cfg(test)]
#[path = "unit_tests/schema.rs"]
mod tests;
