// SPDX-License-Identifier: Apache-2.0

//! Network interface schema and nipart-style merged interface views.

mod base;
mod bond;
mod dummy;
mod ethernet;
mod interface;
mod interfaces;
mod ipvlan;
mod linux_bridge;
mod loopback;
mod macsec;
mod merged;
mod ovs_bridge;
mod unknown;
mod vlan;
mod vrf;
mod vxlan;
mod wifi;
mod wireguard;

pub(crate) use self::wireguard::REDACTED_WIREGUARD_SECRET;
pub use self::{
    base::{
        AutoConnect, BaseInterface, InterfaceIdentifier, InterfaceState,
        InterfaceType, IpAddrConfig, Ipv4, Ipv6, LinkState,
    },
    bond::{BondConfig, BondInterface, BondMode, BondOptions, BondPort},
    dummy::DummyInterface,
    ethernet::{EthernetInterface, VethConfig, VethInterface},
    interface::{Interface, ethernet_interface, veth_interface},
    interfaces::Interfaces,
    ipvlan::{IpVlanConfig, IpVlanInterface, IpVlanMode},
    linux_bridge::{
        BridgeConfig, BridgeOptions, BridgePort, BridgeStpOptions,
        LinuxBridgeInterface, OvsBond, OvsVlan,
    },
    loopback::LoopbackInterface,
    macsec::{MacsecConfig, MacsecInterface},
    merged::{
        ApplyDelta, AuxiliaryApplyState, MergedInterface, MergedInterfaces,
        MergedNetworkState,
    },
    ovs_bridge::OvsBridgeInterface,
    unknown::UnknownInterface,
    vlan::{VlanConfig, VlanInterface},
    vrf::{VrfConfig, VrfInterface, VrfPort},
    vxlan::{VxlanConfig, VxlanInterface},
    wifi::{
        WifiAuthType, WifiCfgInterface, WifiNetworkConfig, WifiPhyInterface,
        WifiState,
    },
    wireguard::{
        WireguardConfig, WireguardInterface, WireguardIpAddress, WireguardPeer,
    },
};
