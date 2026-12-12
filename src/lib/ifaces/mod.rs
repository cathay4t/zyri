// SPDX-License-Identifier: Apache-2.0

//! Network interface schema and nipart-style merged interface views.

pub(crate) mod base;
pub(crate) mod bond;
pub(crate) mod dummy;
pub(crate) mod ethernet;
pub(crate) mod interface;
pub(crate) mod interfaces;
pub(crate) mod ipvlan;
pub(crate) mod linux_bridge;
pub(crate) mod loopback;
pub(crate) mod macsec;
pub(crate) mod merged;
pub(crate) mod ovs_bridge;
pub(crate) mod unknown;
pub(crate) mod vlan;
pub(crate) mod vrf;
pub(crate) mod vxlan;
pub(crate) mod wifi;
pub(crate) mod wireguard;

pub(crate) use self::{
    base::{BaseInterface, InterfaceType},
    bond::{BondInterface, BondMode},
    dummy::DummyInterface,
    ethernet::{EthernetInterface, VethInterface},
    interface::Interface,
    interfaces::Interfaces,
    ipvlan::{IpVlanInterface, IpVlanMode},
    linux_bridge::{LinuxBridgeConfig, LinuxBridgeInterface},
    loopback::LoopbackInterface,
    macsec::MacsecInterface,
    ovs_bridge::{OvsBridgeConfig, OvsBridgeInterface},
    unknown::UnknownInterface,
    vlan::VlanInterface,
    vrf::VrfInterface,
    vxlan::VxlanInterface,
    wifi::{WifiCfgInterface, WifiConfig, WifiPhyInterface},
    wireguard::WireguardInterface,
};
