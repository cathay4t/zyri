// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize, Serializer};
use zyri_derive::JsonDisplayHideSecrets;

use super::{
    BaseInterface, BondInterface, DummyInterface, EthernetInterface,
    HsrInterface, IpTunnelInterface, IpVlanInterface, IpsecInterface,
    LinuxBridgeInterface, LoopbackInterface, MacsecInterface, UnknownInterface,
    VethInterface, VlanInterface, VrfInterface, VxlanInterface,
    WifiCfgInterface, WifiPhyInterface, WireguardInterface, base::invalid,
};
use crate::{Error, ErrorCode, InterfaceKind, LinkSelector, Retryability};

/// One kernel or userspace network interface.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonDisplayHideSecrets)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum Interface {
    Loopback(LoopbackInterface),
    Ethernet(EthernetInterface),
    Veth(VethInterface),
    Dummy(DummyInterface),
    WifiPhy(WifiPhyInterface),
    WifiCfg(WifiCfgInterface),
    LinuxBridge(LinuxBridgeInterface),
    Bond(BondInterface),
    Vlan(VlanInterface),
    #[serde(rename = "ipvlan")]
    IpVlan(IpVlanInterface),
    Vrf(VrfInterface),
    Vxlan(VxlanInterface),
    IpTunnel(IpTunnelInterface),
    Wireguard(WireguardInterface),
    #[serde(rename = "macsec")]
    Macsec(MacsecInterface),
    Hsr(HsrInterface),
    Ipsec(Box<IpsecInterface>),
    Tun(UnknownInterface),
    Unknown(UnknownInterface),
}

impl Serialize for Interface {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let iface_type = self.iface_type().as_str();
        match self {
            Self::Loopback(iface) => {
                serialize_interface(self.name(), iface_type, iface, serializer)
            }
            Self::Ethernet(iface) => {
                serialize_interface(self.name(), iface_type, iface, serializer)
            }
            Self::Veth(iface) => {
                serialize_interface(self.name(), iface_type, iface, serializer)
            }
            Self::Dummy(iface) => {
                serialize_interface(self.name(), iface_type, iface, serializer)
            }
            Self::WifiPhy(iface) => {
                serialize_interface(self.name(), iface_type, iface, serializer)
            }
            Self::WifiCfg(iface) => {
                serialize_interface(self.name(), iface_type, iface, serializer)
            }
            Self::LinuxBridge(iface) => {
                serialize_interface(self.name(), iface_type, iface, serializer)
            }
            Self::Bond(iface) => {
                serialize_interface(self.name(), iface_type, iface, serializer)
            }
            Self::Vlan(iface) => {
                serialize_interface(self.name(), iface_type, iface, serializer)
            }
            Self::IpVlan(iface) => {
                serialize_interface(self.name(), iface_type, iface, serializer)
            }
            Self::Vrf(iface) => {
                serialize_interface(self.name(), iface_type, iface, serializer)
            }
            Self::Vxlan(iface) => {
                serialize_interface(self.name(), iface_type, iface, serializer)
            }
            Self::IpTunnel(iface) => {
                serialize_interface(self.name(), iface_type, iface, serializer)
            }
            Self::Wireguard(iface) => {
                serialize_interface(self.name(), iface_type, iface, serializer)
            }
            Self::Macsec(iface) => {
                serialize_interface(self.name(), iface_type, iface, serializer)
            }
            Self::Hsr(iface) => {
                serialize_interface(self.name(), iface_type, iface, serializer)
            }
            Self::Ipsec(iface) => {
                serialize_interface(self.name(), iface_type, iface, serializer)
            }
            Self::Tun(iface) | Self::Unknown(iface) => {
                serialize_interface(self.name(), iface_type, iface, serializer)
            }
        }
    }
}

#[derive(Serialize)]
struct InterfaceWire<'a, T> {
    name: &'a str,
    #[serde(rename = "type")]
    iface_type: &'static str,
    #[serde(flatten)]
    fields: &'a T,
}

fn serialize_interface<S, T>(
    name: &str,
    iface_type: &'static str,
    fields: &T,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
    T: Serialize,
{
    InterfaceWire {
        name,
        iface_type,
        fields,
    }
    .serialize(serializer)
}

impl Interface {
    /// Returns the shared base fields.
    pub fn base(&self) -> &BaseInterface {
        match self {
            Self::Loopback(iface) => &iface.base,
            Self::Ethernet(iface) => &iface.base,
            Self::Veth(iface) => &iface.base,
            Self::Dummy(iface) => &iface.base,
            Self::WifiPhy(iface) => &iface.base,
            Self::WifiCfg(iface) => &iface.base,
            Self::LinuxBridge(iface) => &iface.base,
            Self::Bond(iface) => &iface.base,
            Self::Vlan(iface) => &iface.base,
            Self::IpVlan(iface) => &iface.base,
            Self::Vrf(iface) => &iface.base,
            Self::Vxlan(iface) => &iface.base,
            Self::IpTunnel(iface) => &iface.base,
            Self::Wireguard(iface) => &iface.base,
            Self::Macsec(iface) => &iface.base,
            Self::Hsr(iface) => &iface.base,
            Self::Ipsec(iface) => &iface.base,
            Self::Tun(iface) | Self::Unknown(iface) => &iface.base,
        }
    }

    /// Returns mutable shared base fields.
    pub fn base_mut(&mut self) -> &mut BaseInterface {
        match self {
            Self::Loopback(iface) => &mut iface.base,
            Self::Ethernet(iface) => &mut iface.base,
            Self::Veth(iface) => &mut iface.base,
            Self::Dummy(iface) => &mut iface.base,
            Self::WifiPhy(iface) => &mut iface.base,
            Self::WifiCfg(iface) => &mut iface.base,
            Self::LinuxBridge(iface) => &mut iface.base,
            Self::Bond(iface) => &mut iface.base,
            Self::Vlan(iface) => &mut iface.base,
            Self::IpVlan(iface) => &mut iface.base,
            Self::Vrf(iface) => &mut iface.base,
            Self::Vxlan(iface) => &mut iface.base,
            Self::IpTunnel(iface) => &mut iface.base,
            Self::Wireguard(iface) => &mut iface.base,
            Self::Macsec(iface) => &mut iface.base,
            Self::Hsr(iface) => &mut iface.base,
            Self::Ipsec(iface) => &mut iface.base,
            Self::Tun(iface) | Self::Unknown(iface) => &mut iface.base,
        }
    }

    /// Returns the interface type.
    pub const fn iface_type(&self) -> super::InterfaceType {
        match self {
            Self::Loopback(_) => super::InterfaceType::Loopback,
            Self::Ethernet(_) => super::InterfaceType::Ethernet,
            Self::Veth(_) => super::InterfaceType::Veth,
            Self::Dummy(_) => super::InterfaceType::Dummy,
            Self::WifiPhy(_) => super::InterfaceType::WifiPhy,
            Self::WifiCfg(_) => super::InterfaceType::WifiCfg,
            Self::LinuxBridge(_) => super::InterfaceType::LinuxBridge,
            Self::Bond(_) => super::InterfaceType::Bond,
            Self::Vlan(_) => super::InterfaceType::Vlan,
            Self::IpVlan(_) => super::InterfaceType::IpVlan,
            Self::Vrf(_) => super::InterfaceType::Vrf,
            Self::Vxlan(_) => super::InterfaceType::Vxlan,
            Self::IpTunnel(_) => super::InterfaceType::IpTunnel,
            Self::Wireguard(_) => super::InterfaceType::Wireguard,
            Self::Macsec(_) => super::InterfaceType::Macsec,
            Self::Hsr(_) => super::InterfaceType::Hsr,
            Self::Ipsec(_) => super::InterfaceType::Ipsec,
            Self::Tun(_) => super::InterfaceType::Tun,
            Self::Unknown(_) => super::InterfaceType::Unknown,
        }
    }

    /// Returns the Zyri planning kind.
    pub fn kind(&self) -> Result<InterfaceKind, Error> {
        Ok(match self.iface_type() {
            super::InterfaceType::Loopback => InterfaceKind::Loopback,
            super::InterfaceType::Ethernet => InterfaceKind::Ethernet,
            super::InterfaceType::WifiPhy => InterfaceKind::Wifi,
            super::InterfaceType::Dummy => InterfaceKind::Dummy,
            super::InterfaceType::Veth => InterfaceKind::Veth,
            super::InterfaceType::LinuxBridge => InterfaceKind::Bridge,
            super::InterfaceType::Bond => InterfaceKind::Bond,
            super::InterfaceType::Vlan => InterfaceKind::Vlan,
            super::InterfaceType::IpVlan => InterfaceKind::IpVlan,
            super::InterfaceType::Vrf => InterfaceKind::Vrf,
            super::InterfaceType::Vxlan => InterfaceKind::Vxlan,
            super::InterfaceType::IpTunnel => InterfaceKind::IpTunnel,
            super::InterfaceType::Wireguard => InterfaceKind::WireGuard,
            super::InterfaceType::Macsec => InterfaceKind::Macsec,
            super::InterfaceType::Hsr => InterfaceKind::Hsr,
            super::InterfaceType::Ipsec => InterfaceKind::Ipsec,
            super::InterfaceType::WifiCfg
            | super::InterfaceType::Tun
            | super::InterfaceType::Unknown => {
                return Err(Error::new(
                    ErrorCode::InvalidRequest,
                    format!(
                        "interface {:?} has unsupported type {:?}",
                        self.name(),
                        self.iface_type()
                    ),
                    Retryability::Never,
                ));
            }
        })
    }

    /// Returns the running kernel identity for this interface.
    pub fn link_id(&self) -> crate::LinkId {
        crate::LinkId::with_incarnation(
            self.base().ifindex,
            self.base().link_incarnation,
        )
    }

    /// Returns the interface name.
    pub fn name(&self) -> &str {
        &self.base().name
    }

    /// Returns the stable profile identifier.
    pub fn profile_id(&self) -> &str {
        self.base().profile_id()
    }

    /// Returns whether this is a userspace-only interface.
    pub(crate) const fn is_userspace(&self) -> bool {
        matches!(self.iface_type(), super::InterfaceType::WifiCfg)
    }

    /// Returns whether this is a Wi-Fi PHY without a saved `wifi` section.
    ///
    /// Such a PHY has no Wi-Fi activation policy of its own. It is driven by
    /// the associated `wifi-cfg` profile (if any) and must not be treated as
    /// a boot layer-3 target.
    pub fn is_bare_wifi_phy(&self) -> bool {
        matches!(self, Self::WifiPhy(iface) if iface.wifi.is_none())
    }

    /// Returns whether the interface should be administratively up.
    pub fn up(&self) -> bool {
        self.base().up()
    }

    /// Returns whether auto-connect is enabled.
    pub fn auto_connect(&self) -> bool {
        self.base().auto_connect()
    }

    /// Returns the durable link selector.
    pub fn selector(&self) -> Result<LinkSelector, Error> {
        if let Self::Macsec(iface) = self
            && let Some(name) = iface
                .macsec
                .as_ref()
                .and_then(|config| config.macsec_iface.as_deref())
        {
            return Ok(LinkSelector::Name(name.to_owned()));
        }
        self.base().selector()
    }

    /// Returns the configured MTU.
    pub fn mtu(&self) -> Result<Option<u32>, Error> {
        self.base().mtu_value()
    }

    /// Returns the configured MAC address.
    pub fn mac_address(&self) -> Option<&str> {
        self.base().mac_address.as_deref()
    }

    /// Returns static addresses.
    pub fn addresses(&self) -> Vec<crate::IpPrefix> {
        self.base().addresses()
    }

    /// Returns DHCPv4 policy.
    pub fn dhcp4(&self) -> Option<crate::Dhcp4Config> {
        self.base().dhcp4()
    }

    /// Returns IPv6 autoconfiguration policy.
    pub fn ipv6_config(&self) -> Option<crate::Ipv6Config> {
        self.base().ipv6_config()
    }

    /// Returns the Wi-Fi network policy of a Wi-Fi interface.
    pub fn wifi(&self) -> Option<&super::WifiConfig> {
        match self {
            Self::WifiPhy(iface) => iface.wifi.as_ref(),
            Self::WifiCfg(iface) => iface.wifi.as_ref(),
            _ => None,
        }
    }

    /// Validates the interface and its type-specific configuration.
    pub(crate) fn validate(&self) -> Result<(), Error> {
        if matches!(self, Self::Ipsec(_)) {
            self.base().validate_userspace()?;
        } else {
            self.base().validate()?;
        }
        if self.base().state.is_absent() {
            return Ok(());
        }
        match self {
            Self::Loopback(_) => {
                if self.mac_address().is_some() {
                    return Err(invalid(format!(
                        "loopback interface {:?} cannot set a MAC address",
                        self.name()
                    )));
                }
            }
            Self::Ethernet(_) | Self::WifiPhy(_) | Self::WifiCfg(_) => {}
            Self::Dummy(_)
            | Self::Veth(_)
            | Self::LinuxBridge(_)
            | Self::Bond(_)
            | Self::Vlan(_)
            | Self::IpVlan(_)
            | Self::Vrf(_)
            | Self::Vxlan(_)
            | Self::IpTunnel(_)
            | Self::Wireguard(_)
            | Self::Macsec(_)
            | Self::Hsr(_) => {
                crate::virtual_link::validate_virtual_link(self)?;
            }
            Self::Ipsec(iface) => {
                crate::ifaces::ipsec::validate_ipsec_interface(iface)?;
            }
            Self::Tun(_) | Self::Unknown(_) => {
                return Err(Error::new(
                    ErrorCode::UnsupportedCapability,
                    format!(
                        "interface type {:?} is not supported by Zyri",
                        self.iface_type()
                    ),
                    Retryability::Never,
                ));
            }
        }
        if !matches!(
            self.iface_type(),
            super::InterfaceType::Ethernet
                | super::InterfaceType::WifiPhy
                | super::InterfaceType::IpTunnel
                | super::InterfaceType::Ipsec
        ) && self.dhcp4().is_some()
        {
            return Err(invalid(format!(
                "interface {:?} enables DHCPv4 on an unsupported link kind",
                self.name()
            )));
        }
        if !matches!(
            self.iface_type(),
            super::InterfaceType::Ethernet
                | super::InterfaceType::WifiPhy
                | super::InterfaceType::IpTunnel
                | super::InterfaceType::Ipsec
        ) && self.ipv6_config().is_some()
        {
            return Err(invalid(format!(
                "interface {:?} enables IPv6 autoconfiguration on an \
                 unsupported link kind",
                self.name()
            )));
        }
        Ok(())
    }

    /// Replaces all secret material with the public redaction marker.
    pub fn hide_secrets(&mut self) {
        match self {
            Self::WifiPhy(iface) => redact_wifi(&mut iface.wifi),
            Self::WifiCfg(iface) => redact_wifi(&mut iface.wifi),
            Self::Wireguard(iface) => {
                if let Some(config) = iface.wireguard.as_mut() {
                    if config.private_key.is_some() {
                        config.private_key =
                            Some(crate::REDACTED_WIREGUARD_SECRET.to_owned());
                    }
                    for peer in config.peers.as_mut().into_iter().flatten() {
                        if peer.preshared_key.is_some() {
                            peer.preshared_key = Some(
                                crate::REDACTED_WIREGUARD_SECRET.to_owned(),
                            );
                        }
                    }
                }
            }
            Self::Macsec(iface) => {
                if let Some(config) = iface.macsec.as_mut() {
                    config.cak = crate::REDACTED_WIFI_SECRET.to_owned();
                    config.ckn = crate::REDACTED_WIFI_SECRET.to_owned();
                }
            }
            Self::Ipsec(iface) => iface.hide_secrets(),
            _ => {}
        }
    }
}

fn redact_wifi(config: &mut Option<super::WifiConfig>) {
    if let Some(config) = config
        && config.password.is_some()
    {
        config.password = Some(crate::REDACTED_WIFI_SECRET.to_owned());
    }
}
