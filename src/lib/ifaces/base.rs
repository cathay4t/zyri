// SPDX-License-Identifier: Apache-2.0

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::{
    Dhcp4Config, Dhcp6Mode, Error, ErrorCode, EthtoolConfig,
    IPV6_RA_DEFAULT_ROUTE_METRIC, IpPrefix, Ipv6Config, LinkSelector,
    Retryability, format_mac_address, parse_mac_address,
};

/// Kernel-independent interface kind.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum InterfaceType {
    Loopback,
    #[default]
    Ethernet,
    WifiPhy,
    WifiCfg,
    Dummy,
    Veth,
    LinuxBridge,
    Bond,
    Vlan,
    #[serde(rename = "ipvlan")]
    IpVlan,
    Vrf,
    Vxlan,
    IpTunnel,
    Wireguard,
    #[serde(rename = "macsec")]
    Macsec,
    Hsr,
    Ipsec,
    Tun,
    Unknown,
}

impl InterfaceType {
    /// Returns the nmstate YAML type name.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Loopback => "loopback",
            Self::Ethernet => "ethernet",
            Self::WifiPhy => "wifi-phy",
            Self::WifiCfg => "wifi-cfg",
            Self::Dummy => "dummy",
            Self::Veth => "veth",
            Self::LinuxBridge => "linux-bridge",
            Self::Bond => "bond",
            Self::Vlan => "vlan",
            Self::IpVlan => "ipvlan",
            Self::Vrf => "vrf",
            Self::Vxlan => "vxlan",
            Self::IpTunnel => "ip-tunnel",
            Self::Wireguard => "wireguard",
            Self::Macsec => "macsec",
            Self::Hsr => "hsr",
            Self::Ipsec => "ipsec",
            Self::Tun => "tun",
            Self::Unknown => "unknown",
        }
    }

    /// Returns whether this interface type represents a physical link.
    pub const fn is_physical(self) -> bool {
        matches!(self, Self::Ethernet | Self::WifiPhy)
    }

    /// Returns the automatic route metric for this interface type.
    ///
    /// The values follow NetworkManager's device-type ordering so more
    /// preferred transports, such as WireGuard/VPN and Ethernet, sort ahead
    /// of Wi-Fi.
    pub const fn default_route_metric(self) -> u32 {
        match self {
            Self::Loopback => 30,
            Self::Wireguard => 50,
            Self::Ipsec => 50,
            Self::Ethernet | Self::Veth => 100,
            Self::Macsec => 125,
            Self::Bond => 300,
            Self::Hsr => 350,
            Self::Vlan => 400,
            Self::IpVlan => 420,
            Self::LinuxBridge => 425,
            Self::Tun => 450,
            Self::Vrf => 470,
            Self::Vxlan => 500,
            Self::IpTunnel => 450,
            Self::Dummy => 550,
            Self::WifiPhy | Self::WifiCfg => 600,
            Self::Unknown => 10_000,
        }
    }
}

/// Interface administrative state.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum InterfaceState {
    #[default]
    Up,
    Down,
    Absent,
    Ignore,
    UpIgnore,
    DownIgnore,
}

impl InterfaceState {
    /// Returns whether the desired state brings the interface up.
    pub const fn is_up(self) -> bool {
        matches!(self, Self::Up)
    }

    /// Returns whether the interface is absent.
    pub(crate) const fn is_absent(self) -> bool {
        matches!(self, Self::Absent)
    }

    /// Returns whether this state is persisted but not applied.
    pub(crate) const fn is_save_only(self) -> bool {
        matches!(self, Self::Ignore | Self::UpIgnore | Self::DownIgnore)
    }
}

/// Interface matching method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InterfaceIdentifier {
    Name,
    MacAddress,
}

/// Link carrier state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InterfaceLinkState {
    Up,
    Dormant,
    Down,
    LowerLayerDown,
    Testing,
    Unknown,
}

/// `auto-connect` value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum InterfaceAutoConnect {
    Bool(bool),
}

impl InterfaceAutoConnect {
    /// Returns the current boolean activation policy.
    pub(crate) const fn enabled(&self) -> bool {
        matches!(self, Self::Bool(true))
    }

    /// Returns whether the policy requires an explicit apply to activate.
    pub const fn is_manual(&self) -> bool {
        matches!(self, Self::Bool(false))
    }
}

/// IPv4 interface configuration in nmstate form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct InterfaceIpv4 {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub enabled: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub dhcp: Option<bool>,
    #[serde(
        default,
        rename = "address",
        skip_serializing_if = "Option::is_none"
    )]
    pub addresses: Option<Vec<InterfaceIpAddr>>,
    /// Whether per-interface IPv4 sysctl forwarding is enabled.
    ///
    /// Serializes and deserializes from `forwarding`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub forwarding: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub auto_gateway: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub auto_dns: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub auto_dns_priority: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_i64_or_string"
    )]
    pub auto_route_metric: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dhcp_client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dhcp_hostname: Option<String>,
}

impl Default for InterfaceIpv4 {
    fn default() -> Self {
        Self {
            enabled: Some(false),
            dhcp: None,
            addresses: None,
            forwarding: None,
            auto_gateway: None,
            auto_dns: None,
            auto_dns_priority: None,
            auto_route_metric: None,
            dhcp_client_id: None,
            dhcp_hostname: None,
        }
    }
}

impl InterfaceIpv4 {
    /// Returns the DHCPv4 client policy represented by this section.
    pub(crate) fn dhcp4(&self) -> Option<Dhcp4Config> {
        if self.enabled == Some(false) || self.dhcp != Some(true) {
            return None;
        }
        Some(Dhcp4Config {
            client_identifier: self.dhcp_client_id.clone(),
            hostname: self.dhcp_hostname.clone(),
            // `None` and `-1` select the automatic per-interface metric.
            route_metric: self
                .auto_route_metric
                .and_then(|metric| u32::try_from(metric).ok()),
        })
    }

    pub(crate) fn validate(&self) -> Result<(), Error> {
        if self.enabled == Some(false)
            && (self.dhcp == Some(true)
                || self.addresses.as_ref().is_some_and(|a| !a.is_empty()))
        {
            return Err(invalid(
                "IPv4 is disabled but still requests DHCP or addresses",
            ));
        }
        if let Some(metric) = self.auto_route_metric
            && !(-1..=i64::from(u32::MAX)).contains(&metric)
        {
            return Err(invalid(format!(
                "Invalid value for ipv4.auto-route-metric: {metric}, should \
                 be in the range of [-1; {}]",
                u32::MAX
            )));
        }
        for address in self.addresses.as_deref().unwrap_or_default() {
            address.validate(false)?;
        }
        if let Some(config) = self.dhcp4() {
            config.validate()?;
        }
        Ok(())
    }
}

/// IPv6 interface configuration in nmstate form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct InterfaceIpv6 {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub enabled: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub dhcp: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub autoconf: Option<bool>,
    #[serde(
        default,
        rename = "address",
        skip_serializing_if = "Option::is_none"
    )]
    pub addresses: Option<Vec<InterfaceIpAddr>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_i64_or_string"
    )]
    pub auto_route_metric: Option<i64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub dhcp_request_prefix_delegation: Option<bool>,
}

impl Default for InterfaceIpv6 {
    fn default() -> Self {
        Self {
            enabled: Some(false),
            dhcp: None,
            autoconf: None,
            addresses: None,
            auto_route_metric: None,
            dhcp_request_prefix_delegation: None,
        }
    }
}

impl InterfaceIpv6 {
    /// Returns the IPv6 autoconfiguration policy represented by this section.
    pub(crate) fn ipv6_config(&self) -> Option<Ipv6Config> {
        if self.enabled == Some(false) {
            return None;
        }
        let ra = self.autoconf.unwrap_or(false);
        let dhcp6 = if self.dhcp == Some(true) {
            Dhcp6Mode::Stateful
        } else {
            Dhcp6Mode::Off
        };
        if !ra && dhcp6 == Dhcp6Mode::Off {
            return None;
        }
        Some(Ipv6Config {
            ra,
            dhcp6,
            request_prefix_delegation: self
                .dhcp_request_prefix_delegation
                .unwrap_or(false),
            route_metric: self
                .auto_route_metric
                .and_then(|metric| u32::try_from(metric).ok())
                .filter(|metric| *metric != 0)
                .unwrap_or(IPV6_RA_DEFAULT_ROUTE_METRIC),
        })
    }

    pub(crate) fn validate(&self) -> Result<(), Error> {
        if self.enabled == Some(false)
            && (self.dhcp == Some(true)
                || self.autoconf == Some(true)
                || self.addresses.as_ref().is_some_and(|a| !a.is_empty()))
        {
            return Err(invalid(
                "IPv6 is disabled but still requests DHCP, autoconf, or \
                 addresses",
            ));
        }
        if let Some(metric) = self.auto_route_metric
            && !(-1..=i64::from(u32::MAX)).contains(&metric)
        {
            return Err(invalid(format!(
                "Invalid value for ipv6.auto-route-metric: {metric}, should \
                 be in the range of [-1; {}]",
                u32::MAX
            )));
        }
        for address in self.addresses.as_deref().unwrap_or_default() {
            address.validate(true)?;
        }
        if let Some(config) = self.ipv6_config() {
            config.validate()?;
        }
        Ok(())
    }
}

/// One IPv4 or IPv6 address entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct InterfaceIpAddr {
    pub ip: IpAddr,
    #[serde(deserialize_with = "crate::deserializer::u8_or_string")]
    pub prefix_length: u8,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "valid-left",
        alias = "valid-lft"
    )]
    pub valid_life_time: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "preferred-left",
        alias = "preferred-lft"
    )]
    pub preferred_life_time: Option<String>,
}

impl InterfaceIpAddr {
    fn validate(&self, allow_loopback: bool) -> Result<(), Error> {
        IpPrefix::new(self.ip, self.prefix_length)?;
        if self.ip.is_unspecified()
            || self.ip.is_multicast()
            || (!allow_loopback && self.ip.is_loopback())
        {
            return Err(invalid(format!(
                "{} is not a valid configured address",
                self.ip
            )));
        }
        Ok(())
    }

    /// Returns whether this address is persistent Zyri-managed state rather
    /// than a dynamic or kernel-generated observation.
    pub fn is_static(&self) -> bool {
        !matches!(self.ip, IpAddr::V6(ip) if ip.is_unicast_link_local())
            && self
                .valid_life_time
                .as_deref()
                .is_none_or(|value| value.is_empty() || value == "forever")
    }
}

/// Fields shared by every interface kind.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct BaseInterface {
    #[serde(skip_serializing)]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kernel_iface_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifier: Option<InterfaceIdentifier>,
    #[serde(default)]
    pub state: InterfaceState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_connect: Option<InterfaceAutoConnect>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_state: Option<InterfaceLinkState>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u64_or_string"
    )]
    pub mtu: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permanent_mac_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ethtool: Option<EthtoolConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<InterfaceIpv4>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<InterfaceIpv6>,
    /// Whether the most recent accepted RA advertised the managed-address
    /// (M) flag. Query-only state from the kernel.
    #[serde(skip)]
    pub ipv6_ra_managed: bool,
    /// Whether the most recent accepted RA advertised the other-config (O)
    /// flag. Query-only state from the kernel.
    #[serde(skip)]
    pub ipv6_ra_otherconf: bool,
    /// Kernel ifindex for a running interface. Ignored by the YAML schema.
    #[serde(skip)]
    pub ifindex: u32,
    /// Kernel link kind details used only while resolving a running link.
    #[serde(skip)]
    pub alternative_names: Vec<String>,
    /// Kernel sysfs path used only while resolving a running link.
    #[serde(skip)]
    pub sysfs_path: Option<String>,
    /// Whether the kernel currently reports carrier.
    #[serde(skip)]
    pub carrier: bool,
    /// Whether udev has initialized this live physical link. `None` means
    /// readiness does not gate the interface, such as synthetic or virtual
    /// links and test fixtures.
    #[serde(skip)]
    pub udev_ready: Option<bool>,
    /// Daemon-assigned incarnation that distinguishes reused ifindices.
    #[serde(skip)]
    pub link_incarnation: u64,
    /// Controller interface name for a running port.
    #[serde(skip)]
    pub controller: Option<String>,
    /// Internal activation priority assigned to this profile.
    ///
    /// Lower values activate first. This mirrors nipart/nmstate internal
    /// `up_priority` and is ignored by the YAML schema.
    #[serde(skip)]
    pub up_priority: Option<u32>,
}

impl BaseInterface {
    /// Stable profile identifier. It defaults to the interface name.
    pub fn profile_id(&self) -> &str {
        self.profile_name
            .as_deref()
            .filter(|value| !value.is_empty())
            .unwrap_or(&self.name)
    }

    /// Returns whether the interface should be administratively up.
    pub(crate) fn up(&self) -> bool {
        self.state.is_up()
    }

    /// Returns whether an auto-connect policy is enabled.
    ///
    /// An omitted policy defaults to `true`, matching the nmstate and nipart
    /// schema.
    pub(crate) fn auto_connect(&self) -> bool {
        self.auto_connect
            .as_ref()
            .is_none_or(InterfaceAutoConnect::enabled)
    }

    /// Returns whether the profile may participate in daemon boot
    /// activation. Conditional Wi-Fi policies are not manual and are
    /// therefore included in the boot view; their condition is evaluated by
    /// link-event reconciliation.
    pub fn auto_connect_on_boot(&self) -> bool {
        self.auto_connect
            .as_ref()
            .is_none_or(|policy| !policy.is_manual())
    }

    /// Returns the configured MTU in the driver-facing range.
    pub(crate) fn mtu_value(&self) -> Result<Option<u32>, Error> {
        self.mtu
            .map(|value| {
                u32::try_from(value).map_err(|_| {
                    invalid(format!("MTU {value} exceeds the supported range"))
                })
            })
            .transpose()
    }

    /// Resolves the durable selector used to find the live link.
    pub(crate) fn selector(&self) -> Result<LinkSelector, Error> {
        match self.identifier {
            Some(InterfaceIdentifier::MacAddress) => {
                let address = self
                    .mac_address
                    .as_deref()
                    .or(self.permanent_mac_address.as_deref())
                    .ok_or_else(|| {
                        invalid(format!(
                            "interface {:?} uses MAC identifier without a MAC \
                             address",
                            self.name
                        ))
                    })?;
                let octets = parse_mac_address(address)?;
                Ok(LinkSelector::PermanentMac(format_mac_address(octets)))
            }
            Some(InterfaceIdentifier::Name) | None => {
                let name = if self.kernel_iface_name.is_empty() {
                    &self.name
                } else {
                    &self.kernel_iface_name
                };
                Ok(LinkSelector::Name(name.clone()))
            }
        }
    }

    /// Returns the static addresses represented by this interface.
    pub(crate) fn addresses(&self) -> Vec<IpPrefix> {
        self.ipv4
            .as_ref()
            .and_then(|ipv4| ipv4.addresses.as_deref())
            .unwrap_or_default()
            .iter()
            .chain(
                self.ipv6
                    .as_ref()
                    .and_then(|ipv6| ipv6.addresses.as_deref())
                    .unwrap_or_default(),
            )
            .filter(|address| address.is_static())
            .filter_map(|address| {
                IpPrefix::new(address.ip, address.prefix_length).ok()
            })
            .collect()
    }

    /// Returns the DHCPv4 client policy.
    pub fn dhcp4(&self) -> Option<Dhcp4Config> {
        self.ipv4.as_ref().and_then(InterfaceIpv4::dhcp4)
    }

    /// Returns the IPv6 autoconfiguration policy.
    pub(crate) fn ipv6_config(&self) -> Option<Ipv6Config> {
        self.ipv6.as_ref().and_then(InterfaceIpv6::ipv6_config)
    }

    /// Validates common identity and address configuration.
    pub(crate) fn validate(&self) -> Result<(), Error> {
        self.validate_with_name_limit(15)
    }

    /// Validates userspace connection identity and address configuration.
    pub(crate) fn validate_userspace(&self) -> Result<(), Error> {
        self.validate_with_name_limit(128)
    }

    fn validate_with_name_limit(&self, name_limit: usize) -> Result<(), Error> {
        if self.name.is_empty()
            || self.name.len() > name_limit
            || self.name.chars().any(char::is_control)
        {
            return Err(invalid(format!(
                "interface name must contain 1 to {name_limit} printable bytes"
            )));
        }
        if let Some(profile) = &self.profile_name
            && (profile.is_empty()
                || profile.len() > 128
                || profile.chars().any(char::is_control))
        {
            return Err(invalid(
                "profile name must contain 1 to 128 printable bytes",
            ));
        }
        if !self.kernel_iface_name.is_empty()
            && (self.kernel_iface_name.len() > 15
                || self.kernel_iface_name.chars().any(char::is_control))
        {
            return Err(invalid(
                "kernel interface name must contain 1 to 15 printable bytes",
            ));
        }
        if let Some(mtu) = self.mtu
            && !(68..=65_536).contains(&mtu)
        {
            return Err(invalid(format!("MTU {mtu} is outside 68..=65536")));
        }
        if let Some(address) = &self.mac_address {
            parse_mac_address(address)?;
        }
        if let Some(ethtool) = &self.ethtool {
            ethtool.validate()?;
        }
        if let Some(ipv4) = &self.ipv4 {
            ipv4.validate()?;
        }
        if let Some(ipv6) = &self.ipv6 {
            ipv6.validate()?;
        }
        self.selector()?;
        Ok(())
    }
}

pub(crate) fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}
