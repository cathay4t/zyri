// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::HashSet,
    fmt,
    net::{IpAddr, SocketAddr},
};

use serde::{Deserialize, Serialize};

use crate::{
    Error, ErrorCode, Interface, InterfaceKind, NetworkState, Retryability,
};

const MAX_PORTS_PER_CONTROLLER: usize = 128;
const MAX_LINK_NAME_BYTES: usize = 15;
const MIN_BRIDGE_PRIORITY: u16 = 0;
const MAX_BRIDGE_PRIORITY: u16 = 65_535;

/// Kernel virtual-link configuration attached to one interface profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum VirtualLinkConfig {
    /// A Linux dummy link.
    Dummy,
    /// A veth pair. The configured profile owns the local end.
    Veth { peer: String },
    /// A Linux bridge controller and its ports.
    Bridge {
        #[serde(default)]
        ports: Vec<String>,
        #[serde(default)]
        options: BridgeOptions,
    },
    /// A Linux bonding controller and its ports.
    Bond {
        #[serde(default)]
        ports: Vec<String>,
        mode: BondMode,
        #[serde(default)]
        options: BondOptions,
    },
    /// An 802.1Q VLAN interface.
    Vlan { id: u16, parent: String },
    /// An IPVLAN interface.
    #[serde(rename = "ipvlan")]
    IpVlan { parent: String, mode: IpVlanMode },
    /// A VRF routing table device.
    Vrf { table: u32 },
    /// A VXLAN tunnel interface.
    Vxlan {
        id: u32,
        parent: String,
        #[serde(default = "default_vxlan_port")]
        destination_port: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        local: Option<IpAddr>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        remote: Option<IpAddr>,
        #[serde(default)]
        learning: bool,
    },
    /// A MACsec interface secured through MKA.
    Macsec {
        parent: String,
        cak: MacsecSecret,
        ckn: MacsecCkn,
        #[serde(default = "default_macsec_priority")]
        key_server_priority: u8,
        #[serde(default)]
        can_be_key_server: bool,
        #[serde(default)]
        replay_window: u32,
        #[serde(default = "default_macsec_encrypt")]
        encrypt: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        macsec_iface: Option<String>,
    },
    /// A WireGuard interface and its peers.
    #[serde(rename = "wireguard")]
    WireGuard {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        private_key: Option<WireguardSecret>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        listen_port: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fwmark: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peers: Option<Vec<WireguardPeer>>,
    },
    /// An Open vSwitch bridge and its ports.
    #[serde(rename = "ovs-bridge")]
    OvsBridge {
        #[serde(default)]
        ports: Vec<OvsPort>,
        #[serde(default)]
        external_ids: std::collections::BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fail_mode: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        datapath_type: Option<String>,
    },
}

/// MACsec connectivity association key.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct MacsecSecret(String);

impl fmt::Debug for MacsecSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[redacted]")
    }
}

impl MacsecSecret {
    /// Validates a hexadecimal 16- or 32-byte CAK.
    pub fn new(value: impl Into<String>) -> Result<Self, Error> {
        let value = normalize_hex(value.into(), "MACsec CAK")?;
        if value.len() != 32 && value.len() != 64 {
            return Err(invalid("MACsec CAK must contain 16 or 32 octets"));
        }
        Ok(Self(value))
    }

    /// Returns the normalized hexadecimal CAK material.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Returns the redaction marker.
    #[must_use]
    pub fn redacted() -> Self {
        Self(crate::REDACTED_WIFI_SECRET.to_owned())
    }

    /// Returns whether this value is redacted.
    #[must_use]
    pub fn is_redacted(&self) -> bool {
        self.0 == crate::REDACTED_WIFI_SECRET
    }
}

/// MACsec connectivity association key name.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct MacsecCkn(String);

impl fmt::Debug for MacsecCkn {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[redacted]")
    }
}

impl MacsecCkn {
    /// Validates a hexadecimal 1- to 32-byte CKN.
    pub fn new(value: impl Into<String>) -> Result<Self, Error> {
        let value = normalize_hex(value.into(), "MACsec CKN")?;
        if value.is_empty() || value.len() > 64 {
            return Err(invalid("MACsec CKN must contain 1 to 32 octets"));
        }
        Ok(Self(value))
    }

    /// Returns the normalized hexadecimal CKN material.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Returns the redaction marker.
    #[must_use]
    pub fn redacted() -> Self {
        Self(crate::REDACTED_WIFI_SECRET.to_owned())
    }

    /// Returns whether this value is redacted.
    #[must_use]
    pub fn is_redacted(&self) -> bool {
        self.0 == crate::REDACTED_WIFI_SECRET
    }
}

fn normalize_hex(value: String, field: &str) -> Result<String, Error> {
    let cleaned = value
        .chars()
        .filter(|character| {
            !character.is_ascii_whitespace() && *character != ':'
        })
        .collect::<String>();
    if !cleaned.len().is_multiple_of(2)
        || !cleaned
            .chars()
            .all(|character| character.is_ascii_hexdigit())
    {
        return Err(invalid(format!(
            "{field} must contain an even number of hexadecimal characters"
        )));
    }
    Ok(cleaned)
}

const fn default_macsec_priority() -> u8 {
    0xff
}

const fn default_macsec_encrypt() -> bool {
    true
}

/// One Open vSwitch port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct OvsPort {
    /// OVS port name.
    pub name: String,
    /// Kernel profile carrying this OVS port. Defaults to `name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlan: Option<OvsVlan>,
    #[serde(default)]
    pub external_ids: std::collections::BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bond: Option<OvsBond>,
}

/// OVS port VLAN policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OvsVlan {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<OvsVlanMode>,
    #[serde(default)]
    pub trunks: Vec<u16>,
}

/// OVS VLAN mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OvsVlanMode {
    Trunk,
    Access,
    NativeTagged,
    NativeUntagged,
}

/// OVS port bond policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OvsBond {
    #[serde(default = "default_ovs_bond_mode")]
    pub mode: String,
    #[serde(default)]
    pub ports: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updelay: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub downdelay: Option<u32>,
}

fn default_ovs_bond_mode() -> String {
    "balance-slb".to_owned()
}

const fn default_vxlan_port() -> u16 {
    4789
}

/// IPVLAN forwarding mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IpVlanMode {
    L2,
    L3,
    L3s,
}

/// WireGuard private or pre-shared key.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct WireguardSecret(String);

impl fmt::Debug for WireguardSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(crate::REDACTED_WIREGUARD_SECRET)
    }
}

impl WireguardSecret {
    /// Validates and stores a base64-encoded 32-byte WireGuard key.
    pub fn new(value: impl Into<String>) -> Result<Self, Error> {
        let value = value.into();
        validate_wireguard_key(&value)?;
        Ok(Self(value))
    }

    /// Returns the redaction marker used in non-root queries.
    #[must_use]
    pub fn redacted() -> Self {
        Self(crate::REDACTED_WIREGUARD_SECRET.to_owned())
    }

    /// Returns the serialized key material.
    ///
    /// Callers must enforce root-only access before exposing this value.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Returns whether this key has been replaced by the redaction marker.
    #[must_use]
    pub fn is_redacted(&self) -> bool {
        self.0 == crate::REDACTED_WIREGUARD_SECRET
            || self.0 == crate::REDACTED_WIFI_SECRET
    }
}

/// One WireGuard peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireguardPeer {
    /// Base64-encoded public key.
    pub public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preshared_key: Option<WireguardSecret>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<SocketAddr>,
    #[serde(default)]
    pub allowed_ips: Vec<crate::IpPrefix>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persistent_keepalive: Option<u16>,
}

impl WireguardPeer {
    fn validate(&self) -> Result<(), Error> {
        validate_wireguard_key(&self.public_key)?;
        if self.endpoint.is_none() {
            return Err(invalid("WireGuard peer endpoint is required"));
        }
        if let Some(key) = &self.preshared_key
            && !key.is_redacted()
        {
            validate_wireguard_key(key.expose())?;
        }
        if self.allowed_ips.len() > 256 {
            return Err(invalid("WireGuard peer has too many allowed IPs"));
        }
        for prefix in &self.allowed_ips {
            crate::IpPrefix::new(prefix.address, prefix.prefix_len).map_err(
                |_| invalid("WireGuard peer has an invalid allowed IP"),
            )?;
        }
        Ok(())
    }

    fn redacted(&self) -> Self {
        let mut peer = self.clone();
        peer.preshared_key = peer
            .preshared_key
            .as_ref()
            .map(|_| WireguardSecret::redacted());
        peer
    }
}

impl VirtualLinkConfig {
    /// Returns the required profile kind.
    #[must_use]
    pub const fn kind(&self) -> InterfaceKind {
        match self {
            Self::Dummy => InterfaceKind::Dummy,
            Self::Veth { .. } => InterfaceKind::Veth,
            Self::Bridge { .. } => InterfaceKind::Bridge,
            Self::Bond { .. } => InterfaceKind::Bond,
            Self::Vlan { .. } => InterfaceKind::Vlan,
            Self::IpVlan { .. } => InterfaceKind::IpVlan,
            Self::Vrf { .. } => InterfaceKind::Vrf,
            Self::Vxlan { .. } => InterfaceKind::Vxlan,
            Self::Macsec { .. } => InterfaceKind::Macsec,
            Self::WireGuard { .. } => InterfaceKind::WireGuard,
            Self::OvsBridge { .. } => InterfaceKind::OvsBridge,
        }
    }

    /// Returns the profile that must exist before this link can be created.
    #[must_use]
    pub fn parent(&self) -> Option<&str> {
        match self {
            Self::Vlan { parent, .. }
            | Self::IpVlan { parent, .. }
            | Self::Vxlan { parent, .. }
            | Self::Macsec { parent, .. } => Some(parent),
            Self::Dummy
            | Self::Veth { .. }
            | Self::Bridge { .. }
            | Self::Bond { .. }
            | Self::Vrf { .. }
            | Self::WireGuard { .. }
            | Self::OvsBridge { .. } => None,
        }
    }

    /// Returns a copy with WireGuard secret material redacted.
    #[must_use]
    pub fn redacted(&self) -> Self {
        match self {
            Self::WireGuard {
                private_key,
                listen_port,
                fwmark,
                peers,
            } => Self::WireGuard {
                private_key: private_key
                    .as_ref()
                    .map(|_| WireguardSecret::redacted()),
                listen_port: *listen_port,
                fwmark: *fwmark,
                peers: peers.as_ref().map(|peers| {
                    peers.iter().map(WireguardPeer::redacted).collect()
                }),
            },
            Self::Macsec {
                parent,
                cak: _,
                ckn: _,
                key_server_priority,
                can_be_key_server,
                replay_window,
                encrypt,
                macsec_iface,
            } => Self::Macsec {
                parent: parent.clone(),
                cak: MacsecSecret::redacted(),
                ckn: MacsecCkn::redacted(),
                key_server_priority: *key_server_priority,
                can_be_key_server: *can_be_key_server,
                replay_window: *replay_window,
                encrypt: *encrypt,
                macsec_iface: macsec_iface.clone(),
            },
            other => other.clone(),
        }
    }

    /// Returns the controller ports, if this type is a controller.
    #[must_use]
    pub fn ports(&self) -> &[String] {
        match self {
            Self::Bridge { ports, .. } | Self::Bond { ports, .. } => ports,
            Self::Dummy
            | Self::Veth { .. }
            | Self::Vlan { .. }
            | Self::IpVlan { .. }
            | Self::Vrf { .. }
            | Self::Vxlan { .. }
            | Self::WireGuard { .. }
            | Self::OvsBridge { .. }
            | Self::Macsec { .. } => &[],
        }
    }

    /// Returns profiles that must exist before this link can be created.
    #[must_use]
    pub fn dependencies(&self) -> Vec<&str> {
        let mut dependencies = Vec::new();
        if let Some(parent) = self.parent() {
            dependencies.push(parent);
        }
        match self {
            Self::Bridge { ports, .. } | Self::Bond { ports, .. } => {
                dependencies.extend(ports.iter().map(String::as_str));
            }
            Self::OvsBridge { ports, .. } => {
                for port in ports {
                    dependencies
                        .push(port.interface.as_deref().unwrap_or(&port.name));
                    if let Some(bond) = &port.bond {
                        dependencies
                            .extend(bond.ports.iter().map(String::as_str));
                    }
                }
            }
            _ => {}
        }
        dependencies
    }

    /// Returns whether the configuration must be recreated to change.
    #[must_use]
    pub fn requires_recreate(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Dummy, Self::Dummy) => false,
            (Self::Veth { peer: left }, Self::Veth { peer: right }) => {
                left != right
            }
            (
                Self::Bridge { options: left, .. },
                Self::Bridge { options: right, .. },
            ) => left != right,
            (
                Self::Bond {
                    mode: left_mode,
                    options: left_options,
                    ..
                },
                Self::Bond {
                    mode: right_mode,
                    options: right_options,
                    ..
                },
            ) => left_mode != right_mode || left_options != right_options,
            (
                Self::Vlan {
                    id: left_id,
                    parent: left_parent,
                },
                Self::Vlan {
                    id: right_id,
                    parent: right_parent,
                },
            ) => left_id != right_id || left_parent != right_parent,
            (
                Self::IpVlan {
                    parent: left_parent,
                    mode: left_mode,
                },
                Self::IpVlan {
                    parent: right_parent,
                    mode: right_mode,
                },
            ) => left_parent != right_parent || left_mode != right_mode,
            (Self::WireGuard { .. }, Self::WireGuard { .. }) => false,
            _ => self != other,
        }
    }

    /// Returns whether this is a WireGuard configuration.
    #[must_use]
    pub const fn is_wireguard(&self) -> bool {
        matches!(self, Self::WireGuard { .. })
    }

    /// Returns whether this is a MACsec configuration handled by a wired
    /// authentication worker rather than a plain rtnetlink link.
    #[must_use]
    pub const fn is_macsec(&self) -> bool {
        matches!(self, Self::Macsec { .. })
    }
}

/// One configured virtual link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualLinkDesired {
    /// Profile ID that owns this link.
    pub profile: String,
    /// Virtual link type and attributes.
    #[serde(flatten)]
    pub config: VirtualLinkConfig,
}

impl VirtualLinkDesired {
    /// Returns the owning profile kind.
    #[must_use]
    pub const fn kind(&self) -> InterfaceKind {
        self.config.kind()
    }

    fn validate(&self, profile: &Interface) -> Result<(), Error> {
        if self.profile != profile.profile_id() {
            return Err(invalid(format!(
                "virtual link references profile {:?}, but profile ID is {:?}",
                self.profile,
                profile.profile_id()
            )));
        }
        if self.kind() != profile.kind()? {
            return Err(invalid(format!(
                "virtual link for profile {:?} is {:?}, but profile kind is \
                 {:?}",
                self.profile,
                self.kind(),
                profile.kind()?
            )));
        }
        let crate::LinkSelector::Name(name) = &profile.selector()? else {
            return Err(invalid(format!(
                "virtual link profile {:?} must use a name selector",
                self.profile
            )));
        };
        validate_link_name(name, "virtual link name")?;
        match &self.config {
            VirtualLinkConfig::Dummy => {}
            VirtualLinkConfig::Veth { peer } => {
                validate_link_name(peer, "veth peer name")?;
                if peer == name {
                    return Err(invalid(format!(
                        "veth link {name:?} cannot peer with itself"
                    )));
                }
            }
            VirtualLinkConfig::Bridge { ports, options } => {
                validate_ports(ports)?;
                options.validate()?;
            }
            VirtualLinkConfig::Bond {
                ports,
                mode: _,
                options,
            } => {
                validate_ports(ports)?;
                options.validate()?;
            }
            VirtualLinkConfig::Vlan { id, parent } => {
                if *id == 0 || *id > 4094 {
                    return Err(invalid(format!(
                        "VLAN ID {id} is outside the supported range 1..=4094"
                    )));
                }
                validate_parent(parent)?;
            }
            VirtualLinkConfig::IpVlan { parent, .. } => {
                validate_parent(parent)?;
            }
            VirtualLinkConfig::Vrf { table } => {
                if *table == 0 || *table == crate::MAIN_ROUTE_TABLE {
                    return Err(invalid(format!(
                        "VRF table {table} must be a non-zero non-main table"
                    )));
                }
            }
            VirtualLinkConfig::Vxlan {
                id,
                parent,
                destination_port,
                local,
                remote,
                ..
            } => {
                if *id == 0 || *id > 0x00ff_ffff {
                    return Err(invalid(format!(
                        "VXLAN VNI {id} is outside the supported 24-bit range"
                    )));
                }
                if *destination_port == 0 {
                    return Err(invalid(
                        "VXLAN destination port must be greater than zero",
                    ));
                }
                validate_parent(parent)?;
                if let (Some(local), Some(remote)) = (local, remote)
                    && local.is_ipv6() != remote.is_ipv6()
                {
                    return Err(invalid(
                        "VXLAN local and remote addresses use different \
                         families",
                    ));
                }
            }
            VirtualLinkConfig::OvsBridge {
                ports,
                external_ids,
                fail_mode,
                datapath_type,
                ..
            } => {
                if ports.len() > 128 {
                    return Err(invalid("OVS bridge has too many ports"));
                }
                let mut names = HashSet::new();
                for port in ports {
                    if port.name.is_empty()
                        || port.name.chars().any(char::is_control)
                    {
                        return Err(invalid(
                            "OVS port name must not be empty or contain \
                             control characters",
                        ));
                    }
                    if !names.insert(port.name.as_str()) {
                        return Err(invalid(format!(
                            "OVS bridge has duplicate port {:?}",
                            port.name
                        )));
                    }
                    if let Some(vlan) = &port.vlan {
                        if vlan.tag == Some(0) {
                            return Err(invalid(
                                "OVS VLAN tag must be greater than zero",
                            ));
                        }
                        if vlan.trunks.len() > 4094 {
                            return Err(invalid(
                                "OVS VLAN trunk list is too long",
                            ));
                        }
                    }
                    if let Some(bond) = &port.bond
                        && bond.ports.is_empty()
                    {
                        return Err(invalid(format!(
                            "OVS bond port {:?} has no member interfaces",
                            port.name
                        )));
                    }
                }
                for key in external_ids.keys().chain(
                    ports.iter().flat_map(|port| port.external_ids.keys()),
                ) {
                    if key.is_empty() || key.chars().any(char::is_control) {
                        return Err(invalid(
                            "OVS external-id keys must not be empty or \
                             contain control characters",
                        ));
                    }
                }
                if fail_mode.as_deref().is_some_and(|mode| {
                    !matches!(mode, "secure" | "standalone")
                }) {
                    return Err(invalid(
                        "OVS fail mode must be secure or standalone",
                    ));
                }
                if datapath_type.as_deref().is_some_and(str::is_empty) {
                    return Err(invalid("OVS datapath type must not be empty"));
                }
            }
            VirtualLinkConfig::Macsec {
                parent,
                cak,
                ckn,
                macsec_iface,
                ..
            } => {
                validate_parent(parent)?;
                if !cak.is_redacted() {
                    MacsecSecret::new(cak.expose())?;
                }
                if !ckn.is_redacted() {
                    MacsecCkn::new(ckn.expose())?;
                }
                if let Some(name) = macsec_iface {
                    validate_link_name(name, "MACsec interface name")?;
                }
            }
            VirtualLinkConfig::WireGuard {
                private_key,
                listen_port,
                peers,
                ..
            } => {
                if let Some(private_key) = private_key
                    && !private_key.is_redacted()
                {
                    validate_wireguard_key(private_key.expose())?;
                }
                if *listen_port == Some(0) {
                    return Err(invalid(
                        "WireGuard listen port must be greater than zero",
                    ));
                }
                if let Some(peers) = peers {
                    if peers.len() > 128 {
                        return Err(invalid(
                            "WireGuard interface has too many peers",
                        ));
                    }
                    let mut keys = HashSet::new();
                    for peer in peers {
                        peer.validate()?;
                        if !keys.insert(peer.public_key.as_str()) {
                            return Err(invalid(format!(
                                "WireGuard interface has duplicate peer {:?}",
                                peer.public_key
                            )));
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

/// Linux bridge options implemented by Zyri.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[serde(deny_unknown_fields)]
pub struct BridgeOptions {
    #[serde(default)]
    pub stp: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward_delay: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hello_time: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u16>,
    #[serde(default)]
    pub vlan_filtering: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlan_default_pvid: Option<u16>,
    #[serde(default)]
    pub multicast_snooping: bool,
}

impl BridgeOptions {
    fn validate(&self) -> Result<(), Error> {
        if let Some(priority) = self.priority
            && !(MIN_BRIDGE_PRIORITY..=MAX_BRIDGE_PRIORITY).contains(&priority)
        {
            return Err(invalid(format!(
                "bridge priority {priority} is outside the supported range"
            )));
        }
        for (name, value) in [
            ("forward_delay", self.forward_delay),
            ("hello_time", self.hello_time),
            ("max_age", self.max_age),
        ] {
            if value == Some(0) {
                return Err(invalid(format!(
                    "bridge option {name} must be greater than zero"
                )));
            }
        }
        Ok(())
    }
}

/// Linux bonding mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BondMode {
    BalanceRr,
    ActiveBackup,
    BalanceXor,
    Broadcast,
    #[serde(rename = "802.3ad")]
    Lacp,
    BalanceTlb,
    BalanceAlb,
}

/// Linux bonding options implemented by Zyri.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[serde(deny_unknown_fields)]
pub struct BondOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub miimon: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updelay: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub downdelay: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_links: Option<u32>,
    #[serde(default)]
    pub use_carrier: bool,
}

impl BondOptions {
    fn validate(&self) -> Result<(), Error> {
        if self.miimon == Some(0)
            && (self.updelay.is_some() || self.downdelay.is_some())
        {
            return Err(invalid(
                "bond updelay and downdelay require a non-zero miimon",
            ));
        }
        if let Some(updelay) = self.updelay
            && let Some(miimon) = self.miimon
            && updelay % miimon != 0
        {
            return Err(invalid("bond updelay must be a multiple of miimon"));
        }
        if let Some(downdelay) = self.downdelay
            && let Some(miimon) = self.miimon
            && downdelay % miimon != 0
        {
            return Err(invalid("bond downdelay must be a multiple of miimon"));
        }
        Ok(())
    }
}

/// Validates virtual-link ownership, ports, and controller cycles.
pub(crate) fn validate_virtual_links(
    state: &NetworkState,
) -> Result<(), Error> {
    let profiles = state
        .profiles()
        .map(|profile| (profile.profile_id(), profile))
        .collect::<std::collections::BTreeMap<_, _>>();
    let mut seen = HashSet::new();
    let virtual_links = state.virtual_links();
    for link in &virtual_links {
        let Some(profile) = profiles.get(link.profile.as_str()) else {
            return Err(invalid(format!(
                "virtual link references unknown profile {:?}",
                link.profile
            )));
        };
        link.validate(profile)?;
        if !seen.insert(link.profile.as_str()) {
            return Err(invalid(format!(
                "duplicate virtual link for profile {:?}",
                link.profile
            )));
        }
        if let Some(parent) = link.config.parent()
            && !profiles.contains_key(parent)
        {
            return Err(invalid(format!(
                "virtual link profile {:?} references missing parent profile \
                 {parent:?}",
                link.profile
            )));
        }
        for port in link.config.ports() {
            let Some(port_profile) = profiles.get(port.as_str()) else {
                return Err(invalid(format!(
                    "virtual link profile {:?} references missing port \
                     profile {port:?}",
                    link.profile
                )));
            };
            if port_profile.profile_id() == link.profile {
                return Err(invalid(format!(
                    "virtual link profile {:?} cannot contain itself as a port",
                    link.profile
                )));
            }
        }
    }
    for profile in state.profiles() {
        let virtual_kind = matches!(
            profile.kind()?,
            InterfaceKind::Dummy
                | InterfaceKind::Veth
                | InterfaceKind::Bridge
                | InterfaceKind::Bond
                | InterfaceKind::Vlan
                | InterfaceKind::IpVlan
                | InterfaceKind::Vrf
                | InterfaceKind::Vxlan
                | InterfaceKind::WireGuard
                | InterfaceKind::Macsec
                | InterfaceKind::OvsBridge
        );
        if virtual_kind
            && !profile.base().state.is_absent()
            && !seen.contains(profile.profile_id())
        {
            return Err(invalid(format!(
                "virtual profile {:?} has no virtual link configuration",
                profile.profile_id()
            )));
        }
    }
    validate_graph(&virtual_links)
}

fn validate_graph(virtual_links: &[VirtualLinkDesired]) -> Result<(), Error> {
    let mut parent = std::collections::BTreeMap::new();
    for link in virtual_links {
        for port in link.config.ports() {
            if let Some(existing) =
                parent.insert(port.clone(), link.profile.clone())
            {
                return Err(invalid(format!(
                    "port profile {port:?} belongs to both {existing:?} and \
                     {:?}",
                    link.profile
                )));
            }
        }
    }
    let mut visiting = HashSet::new();
    let mut visited = HashSet::new();
    for link in virtual_links {
        visit(&link.profile, &parent, &mut visiting, &mut visited)?;
    }
    Ok(())
}

fn visit(
    profile: &str,
    parents: &std::collections::BTreeMap<String, String>,
    visiting: &mut HashSet<String>,
    visited: &mut HashSet<String>,
) -> Result<(), Error> {
    if visited.contains(profile) {
        return Ok(());
    }
    if !visiting.insert(profile.to_owned()) {
        return Err(invalid(format!(
            "virtual link dependency cycle includes profile {profile:?}"
        )));
    }
    if let Some(parent) = parents.get(profile) {
        visit(parent, parents, visiting, visited)?;
    }
    visiting.remove(profile);
    visited.insert(profile.to_owned());
    Ok(())
}

fn validate_ports(ports: &[String]) -> Result<(), Error> {
    if ports.len() > MAX_PORTS_PER_CONTROLLER {
        return Err(invalid(format!(
            "controller contains {} ports; maximum is \
             {MAX_PORTS_PER_CONTROLLER}",
            ports.len()
        )));
    }
    let mut seen = HashSet::new();
    for port in ports {
        if port.is_empty() || port.chars().any(char::is_control) {
            return Err(invalid(
                "controller port profile IDs must not be empty or contain \
                 control characters",
            ));
        }
        if !seen.insert(port.as_str()) {
            return Err(invalid(format!(
                "controller contains duplicate port profile {port:?}"
            )));
        }
    }
    Ok(())
}

fn validate_parent(parent: &str) -> Result<(), Error> {
    if parent.is_empty() || parent.chars().any(char::is_control) {
        return Err(invalid(
            "virtual link parent profile ID must not be empty or contain \
             control characters",
        ));
    }
    Ok(())
}

fn validate_wireguard_key(value: &str) -> Result<(), Error> {
    if value.len() != 44
        || !value.ends_with('=')
        || value[..43].contains('=')
        || !value[..43].chars().all(|character| {
            character.is_ascii_alphanumeric()
                || character == '+'
                || character == '/'
        })
    {
        return Err(invalid(
            "WireGuard keys must be base64-encoded 32-byte values",
        ));
    }
    Ok(())
}

fn validate_link_name(name: &str, field: &str) -> Result<(), Error> {
    if name.is_empty()
        || name.len() > MAX_LINK_NAME_BYTES
        || name.chars().any(|character| {
            character.is_control() || character.is_whitespace()
        })
    {
        return Err(invalid(format!(
            "{field} {name:?} must contain 1 to {MAX_LINK_NAME_BYTES} \
             printable bytes"
        )));
    }
    Ok(())
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}

#[cfg(test)]
#[path = "unit_tests/virtual_link.rs"]
mod tests;
