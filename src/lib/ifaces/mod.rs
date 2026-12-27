// SPDX-License-Identifier: Apache-2.0

//! Network interface schema and nipart-style merged interface views.

pub(crate) mod base;
pub(crate) mod bond;
pub(crate) mod dummy;
pub(crate) mod ethernet;
pub(crate) mod ethtool;
pub(crate) mod hsr;
pub(crate) mod iface_trait;
pub(crate) mod interface;
pub(crate) mod interfaces;
pub(crate) mod ip_tunnel;
pub(crate) mod ipsec;
pub(crate) mod ipvlan;
pub(crate) mod linux_bridge;
pub(crate) mod loopback;
pub(crate) mod macsec;
pub(crate) mod merged;
pub(crate) mod unknown;
pub(crate) mod vlan;
pub(crate) mod vrf;
pub(crate) mod vxlan;
pub(crate) mod wifi;
pub(crate) mod wireguard;

pub(crate) use self::{
    base::{BaseInterface, InterfaceType},
    bond::BondInterface,
    dummy::DummyInterface,
    ethernet::{EthernetInterface, VethInterface},
    hsr::HsrInterface,
    interface::Interface,
    interfaces::Interfaces,
    ip_tunnel::IpTunnelInterface,
    ipsec::IpsecInterface,
    ipvlan::IpVlanInterface,
    linux_bridge::LinuxBridgeInterface,
    loopback::LoopbackInterface,
    macsec::MacsecInterface,
    unknown::UnknownInterface,
    vlan::VlanInterface,
    vrf::VrfInterface,
    vxlan::VxlanInterface,
    wifi::{WifiCfgInterface, WifiConfig, WifiPhyInterface},
    wireguard::WireguardInterface,
};
