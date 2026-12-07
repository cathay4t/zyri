// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};
use zyri_derive::JsonDisplayHideSecrets;

use super::{
    BaseInterface, BondInterface, DummyInterface, EthernetInterface,
    IpVlanInterface, IpVlanMode, LinuxBridgeInterface, LoopbackInterface,
    MacsecInterface, OvsBridgeInterface, UnknownInterface, VethConfig,
    VethInterface, VlanInterface, VrfInterface, VxlanInterface,
    WifiCfgInterface, WifiPhyInterface, WireguardInterface, base::invalid,
};
use crate::{
    BondMode as InternalBondMode, BondOptions as InternalBondOptions,
    BridgeOptions as InternalBridgeOptions, Error, ErrorCode, InterfaceKind,
    IpVlanMode as InternalIpVlanMode, LinkSelector, MacsecCkn, MacsecSecret,
    OvsBond, OvsPort, OvsVlan, OvsVlanMode, Retryability, VirtualLinkConfig,
    WireguardPeer, WireguardSecret, format_mac_address, parse_mac_address,
};

/// One kernel or userspace network interface.
#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonDisplayHideSecrets,
)]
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
    Wireguard(WireguardInterface),
    #[serde(rename = "macsec")]
    Macsec(MacsecInterface),
    OvsBridge(OvsBridgeInterface),
    Tun(UnknownInterface),
    Unknown(UnknownInterface),
}

impl Interface {
    /// Returns the shared base fields.
    #[must_use]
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
            Self::Wireguard(iface) => &iface.base,
            Self::Macsec(iface) => &iface.base,
            Self::OvsBridge(iface) => &iface.base,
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
            Self::Wireguard(iface) => &mut iface.base,
            Self::Macsec(iface) => &mut iface.base,
            Self::OvsBridge(iface) => &mut iface.base,
            Self::Tun(iface) | Self::Unknown(iface) => &mut iface.base,
        }
    }

    /// Returns the interface type.
    #[must_use]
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
            Self::Wireguard(_) => super::InterfaceType::Wireguard,
            Self::Macsec(_) => super::InterfaceType::Macsec,
            Self::OvsBridge(_) => super::InterfaceType::OvsBridge,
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
            super::InterfaceType::Wireguard => InterfaceKind::WireGuard,
            super::InterfaceType::Macsec => InterfaceKind::Macsec,
            super::InterfaceType::OvsBridge => InterfaceKind::OvsBridge,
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
    #[must_use]
    pub fn link_id(&self) -> crate::LinkId {
        crate::LinkId::with_incarnation(
            self.base().ifindex,
            self.base().link_incarnation,
        )
    }

    /// Returns the interface name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.base().name
    }

    /// Returns the stable profile identifier.
    #[must_use]
    pub fn profile_id(&self) -> &str {
        self.base().profile_id()
    }

    /// Returns whether this is a userspace-only interface.
    #[must_use]
    pub const fn is_userspace(&self) -> bool {
        matches!(self.iface_type(), super::InterfaceType::WifiCfg)
    }

    /// Returns whether the interface should be administratively up.
    #[must_use]
    pub fn up(&self) -> bool {
        self.base().up()
    }

    /// Returns whether auto-connect is enabled.
    #[must_use]
    pub fn auto_connect(&self) -> bool {
        self.base().auto_connect()
    }

    /// Returns the durable link selector.
    pub fn selector(&self) -> Result<LinkSelector, Error> {
        self.base().selector()
    }

    /// Returns the configured MTU.
    pub fn mtu(&self) -> Result<Option<u32>, Error> {
        self.base().mtu_value()
    }

    /// Returns the configured MAC address.
    #[must_use]
    pub fn mac_address(&self) -> Option<&str> {
        self.base().mac_address.as_deref()
    }

    /// Returns static addresses.
    #[must_use]
    pub fn addresses(&self) -> Vec<crate::IpPrefix> {
        self.base().addresses()
    }

    /// Returns DHCPv4 policy.
    #[must_use]
    pub fn dhcp4(&self) -> Option<crate::Dhcp4Config> {
        self.base().dhcp4()
    }

    /// Returns IPv6 autoconfiguration policy.
    #[must_use]
    pub fn ipv6_config(&self) -> Option<crate::Ipv6Config> {
        self.base().ipv6_config()
    }

    /// Returns the Wi-Fi network policy of a Wi-Fi interface.
    #[must_use]
    pub fn wifi(&self) -> Option<&super::WifiNetworkConfig> {
        match self {
            Self::WifiPhy(iface) => iface.wifi.as_ref(),
            Self::WifiCfg(iface) => iface.wifi.as_ref(),
            _ => None,
        }
    }

    /// Returns the virtual-link configuration represented by this interface.
    pub fn virtual_link(&self) -> Result<Option<VirtualLinkConfig>, Error> {
        Ok(match self {
            Self::Dummy(_) => Some(VirtualLinkConfig::Dummy),
            Self::Veth(iface) => {
                let veth = iface.veth.as_ref().ok_or_else(|| {
                    invalid(format!(
                        "veth interface {:?} has no veth section",
                        iface.base.name
                    ))
                })?;
                Some(VirtualLinkConfig::Veth {
                    peer: veth.peer.clone(),
                })
            }
            Self::LinuxBridge(iface) => Some(VirtualLinkConfig::Bridge {
                ports: bridge_ports(iface.bridge.as_ref()),
                options: bridge_options(iface.bridge.as_ref()),
            }),
            Self::OvsBridge(iface) => Some(VirtualLinkConfig::OvsBridge {
                ports: ovs_ports(iface.bridge.as_ref())?,
                external_ids: iface
                    .bridge
                    .as_ref()
                    .and_then(|bridge| bridge.external_ids.clone())
                    .unwrap_or_default(),
                fail_mode: iface
                    .bridge
                    .as_ref()
                    .and_then(|bridge| bridge.fail_mode.clone()),
                datapath_type: iface
                    .bridge
                    .as_ref()
                    .and_then(|bridge| bridge.datapath_type.clone()),
            }),
            Self::Bond(iface) => {
                let bond = iface.bond.as_ref().ok_or_else(|| {
                    invalid(format!(
                        "bond interface {:?} has no bond section",
                        iface.base.name
                    ))
                })?;
                let mode = bond.mode.ok_or_else(|| {
                    invalid(format!(
                        "bond interface {:?} has no mode",
                        iface.base.name
                    ))
                })?;
                let ports = bond
                    .ports
                    .as_ref()
                    .map(|ports| {
                        ports.iter().map(|port| port.name.clone()).collect()
                    })
                    .unwrap_or_default();
                let options = bond.options.clone().unwrap_or_default();
                Some(VirtualLinkConfig::Bond {
                    ports,
                    mode: internal_bond_mode(mode),
                    options: InternalBondOptions {
                        miimon: options.miimon,
                        updelay: options.updelay,
                        downdelay: options.downdelay,
                        min_links: options.min_links,
                        use_carrier: options.use_carrier.unwrap_or(false),
                    },
                })
            }
            Self::Vlan(iface) => {
                let config = iface.vlan.as_ref().ok_or_else(|| {
                    invalid(format!(
                        "VLAN interface {:?} has no vlan section",
                        iface.base.name
                    ))
                })?;
                let parent = config.base_iface.clone().ok_or_else(|| {
                    invalid(format!(
                        "VLAN interface {:?} has no base-iface",
                        iface.base.name
                    ))
                })?;
                Some(VirtualLinkConfig::Vlan {
                    id: config.id,
                    parent,
                })
            }
            Self::IpVlan(iface) => {
                let config = iface.ipvlan.as_ref().ok_or_else(|| {
                    invalid(format!(
                        "IPVLAN interface {:?} has no ipvlan section",
                        iface.base.name
                    ))
                })?;
                let parent = config.base_iface.clone().ok_or_else(|| {
                    invalid(format!(
                        "IPVLAN interface {:?} has no base-iface",
                        iface.base.name
                    ))
                })?;
                Some(VirtualLinkConfig::IpVlan {
                    parent,
                    mode: match config.mode {
                        IpVlanMode::L2 => InternalIpVlanMode::L2,
                        IpVlanMode::L3 => InternalIpVlanMode::L3,
                        IpVlanMode::L3s => InternalIpVlanMode::L3s,
                    },
                })
            }
            Self::Vrf(iface) => {
                let config = iface.vrf.as_ref().ok_or_else(|| {
                    invalid(format!(
                        "VRF interface {:?} has no vrf section",
                        iface.base.name
                    ))
                })?;
                Some(VirtualLinkConfig::Vrf {
                    table: config.table_id,
                })
            }
            Self::Vxlan(iface) => {
                let config = iface.vxlan.as_ref().ok_or_else(|| {
                    invalid(format!(
                        "VXLAN interface {:?} has no vxlan section",
                        iface.base.name
                    ))
                })?;
                let parent = config.base_iface.clone().ok_or_else(|| {
                    invalid(format!(
                        "VXLAN interface {:?} has no base-iface",
                        iface.base.name
                    ))
                })?;
                Some(VirtualLinkConfig::Vxlan {
                    id: config.id,
                    parent,
                    destination_port: config.dstport.unwrap_or(4789),
                    local: config.local,
                    remote: config.remote,
                    learning: config.learning.unwrap_or(false),
                })
            }
            Self::Wireguard(iface) => {
                let config = iface.wireguard.as_ref().ok_or_else(|| {
                    invalid(format!(
                        "WireGuard interface {:?} has no wireguard section",
                        iface.base.name
                    ))
                })?;
                let private_key = config
                    .private_key
                    .clone()
                    .map(WireguardSecret::new)
                    .transpose()?;
                let peers = config
                    .peers
                    .clone()
                    .map(|peers| {
                        peers
                            .into_iter()
                            .map(|peer| {
                                Ok(WireguardPeer {
                                    public_key: peer.public_key,
                                    preshared_key: peer
                                        .preshared_key
                                        .map(WireguardSecret::new)
                                        .transpose()?,
                                    endpoint: peer.endpoint,
                                    allowed_ips: peer
                                        .allowed_ips
                                        .unwrap_or_default()
                                        .into_iter()
                                        .map(|prefix| {
                                            crate::IpPrefix::new(
                                                prefix.ip,
                                                prefix.prefix_length,
                                            )
                                        })
                                        .collect::<Result<Vec<_>, _>>()?,
                                    persistent_keepalive: peer
                                        .persistent_keepalive,
                                })
                            })
                            .collect::<Result<Vec<_>, Error>>()
                    })
                    .transpose()?;
                Some(VirtualLinkConfig::WireGuard {
                    private_key,
                    listen_port: config.listen_port,
                    fwmark: config.fwmark,
                    peers,
                })
            }
            Self::Macsec(iface) => {
                let config = iface.macsec.as_ref().ok_or_else(|| {
                    invalid(format!(
                        "MACsec interface {:?} has no macsec section",
                        iface.base.name
                    ))
                })?;
                let parent = config.base_iface.clone().ok_or_else(|| {
                    invalid(format!(
                        "MACsec interface {:?} has no base-iface",
                        iface.base.name
                    ))
                })?;
                Some(VirtualLinkConfig::Macsec {
                    parent,
                    cak: MacsecSecret::new(config.cak.clone())?,
                    ckn: MacsecCkn::new(config.ckn.clone())?,
                    key_server_priority: config
                        .key_server_priority
                        .unwrap_or(0xff),
                    can_be_key_server: config.can_be_key_server,
                    replay_window: config.replay_window,
                    encrypt: config.encrypt,
                    macsec_iface: config.macsec_iface.clone(),
                })
            }
            Self::Loopback(_)
            | Self::Ethernet(_)
            | Self::WifiPhy(_)
            | Self::WifiCfg(_)
            | Self::Tun(_)
            | Self::Unknown(_) => None,
        })
    }

    /// Validates the interface and its type-specific configuration.
    pub fn validate(&self) -> Result<(), Error> {
        self.base().validate()?;
        if self.base().state.is_absent() {
            return Ok(());
        }
        match self {
            Self::Loopback(_) => {
                if self.auto_connect() {
                    return Err(invalid(format!(
                        "loopback interface {:?} cannot auto-connect",
                        self.name()
                    )));
                }
                if self.mac_address().is_some() {
                    return Err(invalid(format!(
                        "loopback interface {:?} cannot set a MAC address",
                        self.name()
                    )));
                }
            }
            Self::Ethernet(_) | Self::WifiPhy(_) | Self::WifiCfg(_) => {}
            Self::Veth(iface) => {
                let veth = iface.veth.as_ref().ok_or_else(|| {
                    invalid(format!(
                        "veth interface {:?} has no veth section",
                        iface.base.name
                    ))
                })?;
                if veth.peer.is_empty()
                    || veth.peer.len() > 15
                    || veth.peer.chars().any(char::is_control)
                {
                    return Err(invalid(format!(
                        "veth interface {:?} has an invalid peer name",
                        iface.base.name
                    )));
                }
            }
            Self::Dummy(_)
            | Self::LinuxBridge(_)
            | Self::Bond(_)
            | Self::Vlan(_)
            | Self::IpVlan(_)
            | Self::Vrf(_)
            | Self::Vxlan(_)
            | Self::Wireguard(_)
            | Self::Macsec(_)
            | Self::OvsBridge(_) => {
                self.virtual_link()?;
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
            super::InterfaceType::Ethernet | super::InterfaceType::WifiPhy
        ) && self.dhcp4().is_some()
        {
            return Err(invalid(format!(
                "interface {:?} enables DHCPv4 on an unsupported link kind",
                self.name()
            )));
        }
        if !matches!(
            self.iface_type(),
            super::InterfaceType::Ethernet | super::InterfaceType::WifiPhy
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
            _ => {}
        }
    }

    /// Replaces secret material with the redaction marker.
    pub fn redact(&mut self) {
        self.hide_secrets();
    }
}

fn redact_wifi(config: &mut Option<super::WifiNetworkConfig>) {
    if let Some(config) = config
        && config.password.is_some()
    {
        config.password = Some(crate::REDACTED_WIFI_SECRET.to_owned());
    }
}

fn bridge_ports(config: Option<&super::BridgeConfig>) -> Vec<String> {
    config
        .and_then(|config| config.ports.as_ref())
        .map(|ports| ports.iter().map(|port| port.name.clone()).collect())
        .unwrap_or_default()
}

fn bridge_options(
    config: Option<&super::BridgeConfig>,
) -> InternalBridgeOptions {
    let options = config.and_then(|config| config.options.as_ref());
    let stp = options.and_then(|options| options.stp.as_ref());
    InternalBridgeOptions {
        stp: stp.and_then(|stp| stp.enabled).unwrap_or(false),
        forward_delay: stp.and_then(|stp| stp.forward_delay),
        hello_time: stp.and_then(|stp| stp.hello_time),
        max_age: stp.and_then(|stp| stp.max_age),
        priority: stp.and_then(|stp| stp.priority),
        vlan_filtering: options
            .and_then(|options| options.vlan_filtering)
            .unwrap_or(false),
        vlan_default_pvid: options
            .and_then(|options| options.vlan_default_pvid),
        multicast_snooping: options
            .and_then(|options| options.multicast_snooping)
            .unwrap_or(false),
    }
}

fn ovs_ports(
    config: Option<&super::BridgeConfig>,
) -> Result<Vec<OvsPort>, Error> {
    let Some(ports) = config.and_then(|config| config.ports.as_ref()) else {
        return Ok(Vec::new());
    };
    ports
        .iter()
        .map(|port| {
            let bond = port.link_aggregation.as_ref().map(|bond| OvsBond {
                mode: bond
                    .mode
                    .clone()
                    .unwrap_or_else(|| "balance-slb".to_owned()),
                ports: bond
                    .ports
                    .iter()
                    .map(|member| member.name.clone())
                    .collect(),
                updelay: bond.updelay,
                downdelay: bond.downdelay,
            });
            let vlan = port.vlan.as_ref().map(|vlan| OvsVlan {
                tag: vlan.tag,
                mode: vlan.mode.as_deref().map(|mode| match mode {
                    "trunk" => OvsVlanMode::Trunk,
                    "access" => OvsVlanMode::Access,
                    "native-tagged" => OvsVlanMode::NativeTagged,
                    "native-untagged" => OvsVlanMode::NativeUntagged,
                    _ => OvsVlanMode::Access,
                }),
                trunks: vlan.trunks.clone(),
            });
            Ok(OvsPort {
                name: port.name.clone(),
                interface: Some(port.name.clone()),
                vlan,
                external_ids: port.external_ids.clone().unwrap_or_default(),
                bond,
            })
        })
        .collect()
}

const fn internal_bond_mode(mode: super::BondMode) -> InternalBondMode {
    match mode {
        super::BondMode::BalanceRr => InternalBondMode::BalanceRr,
        super::BondMode::ActiveBackup => InternalBondMode::ActiveBackup,
        super::BondMode::BalanceXor => InternalBondMode::BalanceXor,
        super::BondMode::Broadcast => InternalBondMode::Broadcast,
        super::BondMode::Lacp => InternalBondMode::Lacp,
        super::BondMode::BalanceTlb => InternalBondMode::BalanceTlb,
        super::BondMode::BalanceAlb => InternalBondMode::BalanceAlb,
    }
}

/// Normalizes a configured MAC address.
pub fn normalize_mac(value: &str) -> Result<String, Error> {
    parse_mac_address(value).map(format_mac_address)
}

/// Convenience constructor for a veth interface.
#[must_use]
pub fn veth_interface(
    base: BaseInterface,
    peer: impl Into<String>,
) -> Interface {
    Interface::Veth(VethInterface {
        base,
        veth: Some(VethConfig { peer: peer.into() }),
    })
}

/// Convenience constructor for a dummy interface.
#[must_use]
pub fn dummy_interface(base: BaseInterface) -> Interface {
    Interface::Dummy(DummyInterface { base })
}

/// Convenience constructor for a loopback interface.
#[must_use]
pub fn loopback_interface(base: BaseInterface) -> Interface {
    Interface::Loopback(LoopbackInterface { base })
}

/// Convenience constructor for an Ethernet interface.
#[must_use]
pub fn ethernet_interface(base: BaseInterface) -> Interface {
    Interface::Ethernet(EthernetInterface { base })
}
