// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]
//! Public network-state schema and YAML encoding.

mod encoding;
mod network_state;

pub use encoding::{from_yaml, to_yaml};
pub use network_state::{
    NETWORK_STATE_VERSION, NetworkAddressFamily, NetworkBondConfig,
    NetworkBondMode, NetworkBondOptions, NetworkBondPort, NetworkBridgeConfig,
    NetworkBridgeOptions, NetworkBridgePort, NetworkBridgeStpOptions,
    NetworkDnsClient, NetworkDnsResolver, NetworkInterface,
    NetworkInterfaceState, NetworkInterfaceType, NetworkIpAddr, NetworkIpv4,
    NetworkIpv6, NetworkLinkState, NetworkRoute, NetworkRouteRule,
    NetworkRouteRuleAction, NetworkRouteRules, NetworkRouteType, NetworkRoutes,
    NetworkState, NetworkStateSection, NetworkVethConfig, NetworkWifiAuthType,
    NetworkWifiConfig, NetworkWifiState, WifiLinkView, merge_network_states,
    network_state_section_to_yaml, network_state_to_yaml, wifi_signal_percent,
};
