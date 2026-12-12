// SPDX-License-Identifier: Apache-2.0

use super::{
    BaseInterface, BondInterface, DummyInterface, EthernetInterface, Interface,
    IpVlanInterface, LinuxBridgeInterface, LoopbackInterface, MacsecInterface,
    OvsBridgeInterface, UnknownInterface, VethInterface, VlanInterface,
    VrfInterface, VxlanInterface, WifiCfgInterface, WifiPhyInterface,
    WireguardInterface,
};

/// Trait implemented by every concrete interface type.
///
/// The methods mirror nipart's interface trait and expose only the schema
/// information needed by generic link planning and reconciliation.
pub trait NipartInterface {
    fn base_iface(&self) -> &BaseInterface;

    fn base_iface_mut(&mut self) -> &mut BaseInterface;

    /// Whether the interface is a kernel or userspace virtual link.
    fn is_virtual(&self) -> bool {
        false
    }

    /// Whether the interface can own ports.
    fn is_controller(&self) -> bool {
        false
    }

    /// Returns the controller port names, if this interface is a controller.
    fn ports(&self) -> Option<Vec<&str>> {
        None
    }

    /// Returns the parent interface name, if this interface has one.
    fn parent(&self) -> Option<&str> {
        None
    }

    /// Returns profiles that must exist before this interface can be created.
    fn dependencies(&self) -> Vec<&str> {
        let mut dependencies = Vec::new();
        if let Some(parent) = self.parent() {
            dependencies.push(parent);
        }
        if let Some(ports) = self.ports() {
            dependencies.extend(ports);
        }
        dependencies
    }

    /// Whether the existing link must be recreated to apply the desired state.
    fn need_delete_before_change(&self, _current: &Self) -> bool {
        false
    }
}

macro_rules! impl_base_iface {
    () => {
        fn base_iface(&self) -> &BaseInterface {
            &self.base
        }

        fn base_iface_mut(&mut self) -> &mut BaseInterface {
            &mut self.base
        }
    };
}

impl NipartInterface for LoopbackInterface {
    impl_base_iface!();
}

impl NipartInterface for EthernetInterface {
    impl_base_iface!();
}

impl NipartInterface for DummyInterface {
    impl_base_iface!();

    fn is_virtual(&self) -> bool {
        true
    }
}

impl NipartInterface for VethInterface {
    impl_base_iface!();

    fn is_virtual(&self) -> bool {
        true
    }

    fn dependencies(&self) -> Vec<&str> {
        self.veth
            .as_ref()
            .map(|veth| vec![veth.peer.as_str()])
            .unwrap_or_default()
    }

    fn need_delete_before_change(&self, current: &Self) -> bool {
        self.veth != current.veth
    }
}

impl NipartInterface for LinuxBridgeInterface {
    impl_base_iface!();

    fn is_virtual(&self) -> bool {
        true
    }

    fn is_controller(&self) -> bool {
        true
    }

    fn ports(&self) -> Option<Vec<&str>> {
        self.bridge.as_ref().and_then(|bridge| {
            bridge.ports.as_ref().map(|ports| {
                ports.iter().map(|port| port.name.as_str()).collect()
            })
        })
    }

    fn need_delete_before_change(&self, current: &Self) -> bool {
        self.bridge
            .as_ref()
            .and_then(|bridge| bridge.options.as_ref())
            != current
                .bridge
                .as_ref()
                .and_then(|bridge| bridge.options.as_ref())
    }
}

impl NipartInterface for BondInterface {
    impl_base_iface!();

    fn is_virtual(&self) -> bool {
        true
    }

    fn is_controller(&self) -> bool {
        true
    }

    fn ports(&self) -> Option<Vec<&str>> {
        self.bond.as_ref().and_then(|bond| {
            bond.ports.as_ref().map(|ports| {
                ports.iter().map(|port| port.name.as_str()).collect()
            })
        })
    }

    fn need_delete_before_change(&self, current: &Self) -> bool {
        let desired = self.bond.as_ref();
        let current = current.bond.as_ref();
        desired.and_then(|bond| bond.mode) != current.and_then(|bond| bond.mode)
            || desired.and_then(|bond| bond.options.as_ref())
                != current.and_then(|bond| bond.options.as_ref())
    }
}

impl NipartInterface for VlanInterface {
    impl_base_iface!();

    fn is_virtual(&self) -> bool {
        true
    }

    fn parent(&self) -> Option<&str> {
        self.vlan
            .as_ref()
            .and_then(|vlan| vlan.base_iface.as_deref())
    }

    fn need_delete_before_change(&self, current: &Self) -> bool {
        let desired = self.vlan.as_ref();
        let current = current.vlan.as_ref();
        desired.map(|vlan| (vlan.id, vlan.base_iface.as_deref()))
            != current.map(|vlan| (vlan.id, vlan.base_iface.as_deref()))
    }
}

impl NipartInterface for IpVlanInterface {
    impl_base_iface!();

    fn is_virtual(&self) -> bool {
        true
    }

    fn parent(&self) -> Option<&str> {
        self.ipvlan
            .as_ref()
            .and_then(|ipvlan| ipvlan.base_iface.as_deref())
    }

    fn need_delete_before_change(&self, current: &Self) -> bool {
        let desired = self.ipvlan.as_ref();
        let current = current.ipvlan.as_ref();
        desired.map(|ipvlan| (ipvlan.base_iface.as_deref(), ipvlan.mode))
            != current.map(|ipvlan| (ipvlan.base_iface.as_deref(), ipvlan.mode))
    }
}

impl NipartInterface for VrfInterface {
    impl_base_iface!();

    fn is_virtual(&self) -> bool {
        true
    }

    fn is_controller(&self) -> bool {
        true
    }

    fn need_delete_before_change(&self, current: &Self) -> bool {
        self.vrf != current.vrf
    }
}

impl NipartInterface for VxlanInterface {
    impl_base_iface!();

    fn is_virtual(&self) -> bool {
        true
    }

    fn parent(&self) -> Option<&str> {
        self.vxlan
            .as_ref()
            .and_then(|vxlan| vxlan.base_iface.as_deref())
    }

    fn need_delete_before_change(&self, current: &Self) -> bool {
        self.vxlan != current.vxlan
    }
}

impl NipartInterface for WireguardInterface {
    impl_base_iface!();

    fn is_virtual(&self) -> bool {
        true
    }
}

impl NipartInterface for MacsecInterface {
    impl_base_iface!();

    fn is_virtual(&self) -> bool {
        true
    }

    fn parent(&self) -> Option<&str> {
        self.macsec
            .as_ref()
            .and_then(|macsec| macsec.base_iface.as_deref())
    }

    fn need_delete_before_change(&self, current: &Self) -> bool {
        self.macsec != current.macsec
    }
}

impl NipartInterface for OvsBridgeInterface {
    impl_base_iface!();

    fn is_virtual(&self) -> bool {
        true
    }

    fn is_controller(&self) -> bool {
        true
    }

    fn ports(&self) -> Option<Vec<&str>> {
        self.bridge.as_ref().and_then(|bridge| {
            bridge.ports.as_ref().map(|ports| {
                ports.iter().map(|port| port.name.as_str()).collect()
            })
        })
    }

    fn dependencies(&self) -> Vec<&str> {
        let mut dependencies = Vec::new();
        for port in self
            .bridge
            .as_ref()
            .and_then(|bridge| bridge.ports.as_ref())
            .into_iter()
            .flatten()
        {
            dependencies.push(port.name.as_str());
            if let Some(bond) = port.link_aggregation.as_ref() {
                dependencies.extend(
                    bond.ports.iter().map(|member| member.name.as_str()),
                );
            }
        }
        dependencies
    }

    fn need_delete_before_change(&self, current: &Self) -> bool {
        self.bridge != current.bridge
    }
}

impl NipartInterface for WifiPhyInterface {
    impl_base_iface!();
}

impl NipartInterface for WifiCfgInterface {
    impl_base_iface!();
}

impl NipartInterface for UnknownInterface {
    impl_base_iface!();
}

impl NipartInterface for Interface {
    fn base_iface(&self) -> &BaseInterface {
        self.base()
    }

    fn base_iface_mut(&mut self) -> &mut BaseInterface {
        self.base_mut()
    }

    fn is_virtual(&self) -> bool {
        match self {
            Self::Dummy(iface) => iface.is_virtual(),
            Self::Veth(iface) => iface.is_virtual(),
            Self::LinuxBridge(iface) => iface.is_virtual(),
            Self::Bond(iface) => iface.is_virtual(),
            Self::Vlan(iface) => iface.is_virtual(),
            Self::IpVlan(iface) => iface.is_virtual(),
            Self::Vrf(iface) => iface.is_virtual(),
            Self::Vxlan(iface) => iface.is_virtual(),
            Self::Wireguard(iface) => iface.is_virtual(),
            Self::Macsec(iface) => iface.is_virtual(),
            Self::OvsBridge(iface) => iface.is_virtual(),
            Self::Loopback(_)
            | Self::Ethernet(_)
            | Self::WifiPhy(_)
            | Self::WifiCfg(_)
            | Self::Tun(_)
            | Self::Unknown(_) => false,
        }
    }

    fn is_controller(&self) -> bool {
        match self {
            Self::LinuxBridge(iface) => iface.is_controller(),
            Self::Bond(iface) => iface.is_controller(),
            Self::Vrf(iface) => iface.is_controller(),
            Self::OvsBridge(iface) => iface.is_controller(),
            _ => false,
        }
    }

    fn ports(&self) -> Option<Vec<&str>> {
        match self {
            Self::LinuxBridge(iface) => iface.ports(),
            Self::Bond(iface) => iface.ports(),
            Self::OvsBridge(iface) => iface.ports(),
            _ => None,
        }
    }

    fn parent(&self) -> Option<&str> {
        match self {
            Self::Vlan(iface) => iface.parent(),
            Self::IpVlan(iface) => iface.parent(),
            Self::Vxlan(iface) => iface.parent(),
            Self::Macsec(iface) => iface.parent(),
            _ => None,
        }
    }

    fn dependencies(&self) -> Vec<&str> {
        match self {
            Self::Veth(iface) => iface.dependencies(),
            Self::OvsBridge(iface) => iface.dependencies(),
            _ => {
                let mut dependencies = Vec::new();
                if let Some(parent) = self.parent() {
                    dependencies.push(parent);
                }
                if let Some(ports) = self.ports() {
                    dependencies.extend(ports);
                }
                dependencies
            }
        }
    }

    fn need_delete_before_change(&self, current: &Self) -> bool {
        match (self, current) {
            (Self::Dummy(desired), Self::Dummy(current)) => {
                desired.need_delete_before_change(current)
            }
            (Self::Veth(desired), Self::Veth(current)) => {
                desired.need_delete_before_change(current)
            }
            (Self::LinuxBridge(desired), Self::LinuxBridge(current)) => {
                desired.need_delete_before_change(current)
            }
            (Self::Bond(desired), Self::Bond(current)) => {
                desired.need_delete_before_change(current)
            }
            (Self::Vlan(desired), Self::Vlan(current)) => {
                desired.need_delete_before_change(current)
            }
            (Self::IpVlan(desired), Self::IpVlan(current)) => {
                desired.need_delete_before_change(current)
            }
            (Self::Vrf(desired), Self::Vrf(current)) => {
                desired.need_delete_before_change(current)
            }
            (Self::Vxlan(desired), Self::Vxlan(current)) => {
                desired.need_delete_before_change(current)
            }
            (Self::Wireguard(desired), Self::Wireguard(current)) => {
                desired.need_delete_before_change(current)
            }
            (Self::Macsec(desired), Self::Macsec(current)) => {
                desired.need_delete_before_change(current)
            }
            (Self::OvsBridge(desired), Self::OvsBridge(current)) => {
                desired.need_delete_before_change(current)
            }
            _ => true,
        }
    }
}
