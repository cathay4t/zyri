// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr},
};

use serde::{Deserialize, Serialize};

use crate::{
    Dhcp4Config, DnsCacheDesired, Error, ErrorCode, IpFamily, IpPrefix,
    Ipv6Config, LinkSelector, ResolverDesired, Retryability, WifiDesired,
};

/// Version of the desired-state document accepted from administrators.
pub const DESIRED_STATE_VERSION: u16 = 1;

/// Linux route table used when a configuration omits an explicit table.
pub const MAIN_ROUTE_TABLE: u32 = 254;

const MAX_PROFILES: usize = 128;
const MAX_ROUTES: usize = 2048;
const MAX_RULES: usize = 512;
const MAX_WIFI_PROFILES: usize = 64;
const MAX_ADDRESSES_PER_PROFILE: usize = 256;
const MINIMUM_MTU: u32 = 68;
const MAXIMUM_MTU: u32 = 65_536;
const MAX_PROFILE_ID_BYTES: usize = 128;
const MAX_LINK_NAME_BYTES: usize = 15;

/// Validated administrator intent for host networking.
///
/// This type intentionally contains no observed kernel attributes. A profile
/// selects live links by durable identity and describes only configuration
/// that Zyri owns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesiredState {
    #[serde(default = "desired_state_version")]
    pub version: u16,
    #[serde(default)]
    pub profiles: Vec<InterfaceProfile>,
    /// Wi-Fi control policy attached to Wi-Fi interface profiles.
    #[serde(default)]
    pub wifi: Vec<WifiDesired>,
    /// Optional virtual-link configuration keyed by interface profile ID.
    #[serde(default)]
    pub virtual_links: Vec<crate::VirtualLinkDesired>,
    #[serde(default)]
    pub routes: Vec<StaticRoute>,
    #[serde(default)]
    pub rules: Vec<StaticRule>,
    /// Resolver-file ownership policy. Absence disables ownership.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolver: Option<ResolverDesired>,
    /// Embedded UDP/TCP DNS cache policy. Absence disables the cache.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache: Option<DnsCacheDesired>,
}

impl DesiredState {
    /// Creates an empty current-version desired state.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            version: DESIRED_STATE_VERSION,
            profiles: Vec::new(),
            wifi: Vec::new(),
            virtual_links: Vec::new(),
            routes: Vec::new(),
            rules: Vec::new(),
            resolver: None,
            cache: None,
        }
    }

    /// Returns the configured profile with the requested stable ID.
    #[must_use]
    pub fn profile(&self, id: &str) -> Option<&InterfaceProfile> {
        self.profiles.iter().find(|profile| profile.id == id)
    }

    /// Performs all validation that does not require kernel observations.
    pub fn validate(&self) -> Result<(), Error> {
        if self.version != DESIRED_STATE_VERSION {
            return Err(invalid(format!(
                "desired-state version {} is unsupported; expected {}",
                self.version, DESIRED_STATE_VERSION
            )));
        }
        if self.profiles.len() > MAX_PROFILES {
            return Err(invalid(format!(
                "desired state contains {} profiles; maximum is {MAX_PROFILES}",
                self.profiles.len()
            )));
        }
        if self.wifi.len() > MAX_WIFI_PROFILES {
            return Err(invalid(format!(
                "desired state contains {} Wi-Fi profiles; maximum is \
                 {MAX_WIFI_PROFILES}",
                self.wifi.len()
            )));
        }
        if self.routes.len() > MAX_ROUTES {
            return Err(invalid(format!(
                "desired state contains {} routes; maximum is {MAX_ROUTES}",
                self.routes.len()
            )));
        }
        if self.rules.len() > MAX_RULES {
            return Err(invalid(format!(
                "desired state contains {} rules; maximum is {MAX_RULES}",
                self.rules.len()
            )));
        }

        let mut profiles = HashSet::new();
        for profile in &self.profiles {
            profile.validate()?;
            if !profiles.insert(profile.id.as_str()) {
                return Err(invalid(format!(
                    "duplicate interface profile {:?}",
                    profile.id
                )));
            }
        }

        let mut wifi_profiles = HashSet::new();
        for wifi in &self.wifi {
            wifi.validate()?;
            let Some(profile) = self
                .profiles
                .iter()
                .find(|profile| profile.id == wifi.profile)
            else {
                return Err(invalid(format!(
                    "Wi-Fi desired state references unknown profile {:?}",
                    wifi.profile
                )));
            };
            if profile.kind != InterfaceKind::Wifi {
                return Err(invalid(format!(
                    "Wi-Fi desired state references non-Wi-Fi profile {:?}",
                    wifi.profile
                )));
            }
            if !wifi_profiles.insert(wifi.profile.as_str()) {
                return Err(invalid(format!(
                    "duplicate Wi-Fi desired state for profile {:?}",
                    wifi.profile
                )));
            }
        }
        for profile in &self.profiles {
            if profile.kind == InterfaceKind::Wifi
                && !wifi_profiles.contains(profile.id.as_str())
            {
                return Err(invalid(format!(
                    "Wi-Fi interface profile {:?} has no Wi-Fi desired state",
                    profile.id
                )));
            }
        }
        crate::virtual_link::validate_virtual_links(self)?;

        let mut routes = HashSet::new();
        for route in &self.routes {
            if !profiles.contains(route.profile.as_str()) {
                return Err(invalid(format!(
                    "static route references unknown profile {:?}",
                    route.profile
                )));
            }
            route.validate()?;
            if !routes.insert(route.clone()) {
                return Err(invalid(format!(
                    "duplicate static route on profile {:?}",
                    route.profile
                )));
            }
        }

        if let Some(resolver) = &self.resolver {
            resolver.validate()?;
        }
        if let Some(cache) = &self.cache {
            cache.validate()?;
            cache.validate_references(&profiles)?;
        }

        let mut rules = HashSet::new();
        for rule in &self.rules {
            if let Some(profile) = &rule.profile
                && !profiles.contains(profile.as_str())
            {
                return Err(invalid(format!(
                    "static rule references unknown profile {profile:?}"
                )));
            }
            rule.validate()?;
            let mut identity = rule.clone();
            identity.profile = None;
            if !rules.insert(identity) {
                return Err(invalid("duplicate static route rule"));
            }
        }
        Ok(())
    }

    /// Returns only the resources that differ from a previous desired state.
    ///
    /// This is a resource-level diff. A changed profile, route, or rule is
    /// included as a whole rather than as a field-level patch.
    #[must_use]
    pub fn diff(&self, previous: &Self) -> Self {
        Self {
            version: self.version,
            profiles: self
                .profiles
                .iter()
                .filter(|profile| !previous.profiles.contains(profile))
                .cloned()
                .collect(),
            wifi: self
                .wifi
                .iter()
                .filter(|wifi| !previous.wifi.contains(wifi))
                .cloned()
                .collect(),
            virtual_links: self
                .virtual_links
                .iter()
                .filter(|link| !previous.virtual_links.contains(link))
                .cloned()
                .collect(),
            routes: self
                .routes
                .iter()
                .filter(|route| !previous.routes.contains(route))
                .cloned()
                .collect(),
            rules: self
                .rules
                .iter()
                .filter(|rule| !previous.rules.contains(rule))
                .cloned()
                .collect(),
            resolver: (self.resolver != previous.resolver)
                .then(|| self.resolver.clone())
                .flatten(),
            cache: (self.cache != previous.cache)
                .then(|| self.cache.clone())
                .flatten(),
        }
    }

    /// Returns true when no resources are present.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.profiles.is_empty()
            && self.wifi.is_empty()
            && self.virtual_links.is_empty()
            && self.routes.is_empty()
            && self.rules.is_empty()
            && self.resolver.is_none()
            && self.cache.is_none()
    }

    /// Returns a copy with all Wi-Fi passphrases replaced by a marker.
    #[must_use]
    pub fn redacted(&self) -> Self {
        let mut desired = self.clone();
        for wifi in &mut desired.wifi {
            for network in &mut wifi.networks {
                *network = network.redacted();
            }
        }
        for link in &mut desired.virtual_links {
            link.config = link.config.redacted();
        }
        desired
    }
}

impl Default for DesiredState {
    fn default() -> Self {
        Self::empty()
    }
}

const fn desired_state_version() -> u16 {
    DESIRED_STATE_VERSION
}

/// Kernel-independent interface kinds implemented by M04.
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
#[serde(rename_all = "snake_case")]
pub enum InterfaceKind {
    Loopback,
    #[default]
    Ethernet,
    /// Wi-Fi station link whose layer-3 work is gated on association.
    Wifi,
    /// Linux dummy link.
    Dummy,
    /// Local end of a veth pair.
    Veth,
    /// Linux bridge controller.
    Bridge,
    /// Linux bonding controller.
    Bond,
    /// 802.1Q VLAN interface.
    Vlan,
    /// IPVLAN interface.
    #[serde(rename = "ipvlan")]
    IpVlan,
    /// VRF routing table device.
    Vrf,
    /// VXLAN tunnel interface.
    Vxlan,
    /// WireGuard interface.
    #[serde(rename = "wireguard")]
    WireGuard,
    /// MACsec secured Ethernet interface.
    Macsec,
    /// Open vSwitch bridge.
    #[serde(rename = "ovs-bridge")]
    OvsBridge,
}

/// One logical interface profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterfaceProfile {
    /// Stable profile identifier used by routes and rules.
    pub id: String,
    /// Durable selector used to resolve the live kernel link.
    pub selector: LinkSelector,
    /// Supported kernel link kind.
    #[serde(default)]
    pub kind: InterfaceKind,
    /// Requested administrative state.
    pub up: bool,
    /// Whether carrier-up events may activate this saved profile.
    #[serde(default)]
    pub auto_connect: bool,
    /// Optional managed link MTU.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u32>,
    /// Optional managed link hardware address in colon- or dash-separated
    /// hexadecimal form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac_address: Option<String>,
    /// Static addresses assigned to this logical interface.
    #[serde(default)]
    pub addresses: Vec<IpPrefix>,
    /// DHCPv4-managed address configuration for this profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dhcp4: Option<Dhcp4Config>,
    /// IPv6 router-discovery, SLAAC, and DHCPv6 configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<Ipv6Config>,
}

impl InterfaceProfile {
    fn validate(&self) -> Result<(), Error> {
        if self.id.is_empty()
            || self.id.len() > MAX_PROFILE_ID_BYTES
            || self.id.chars().any(char::is_control)
        {
            return Err(invalid(format!(
                "profile ID must contain 1 to {MAX_PROFILE_ID_BYTES} \
                 printable bytes"
            )));
        }
        validate_selector(&self.selector)?;
        if self.kind == InterfaceKind::Loopback && self.auto_connect {
            return Err(invalid(format!(
                "loopback profile {:?} cannot auto-connect",
                self.id
            )));
        }
        if self.kind == InterfaceKind::Loopback && self.mac_address.is_some() {
            return Err(invalid(format!(
                "loopback profile {:?} cannot set a MAC address",
                self.id
            )));
        }
        if !matches!(self.kind, InterfaceKind::Ethernet | InterfaceKind::Wifi)
            && self.dhcp4.is_some()
        {
            return Err(invalid(format!(
                "profile {:?} enables DHCPv4 on an unsupported link kind",
                self.id
            )));
        }
        if !matches!(self.kind, InterfaceKind::Ethernet | InterfaceKind::Wifi)
            && self.ipv6.is_some()
        {
            return Err(invalid(format!(
                "profile {:?} enables IPv6 autoconfiguration on an                  unsupported link kind",
                self.id
            )));
        }
        if let Some(mtu) = self.mtu
            && !(MINIMUM_MTU..=MAXIMUM_MTU).contains(&mtu)
        {
            return Err(invalid(format!(
                "profile {:?} MTU {mtu} is outside \
                 {MINIMUM_MTU}..={MAXIMUM_MTU}",
                self.id
            )));
        }
        if let Some(address) = &self.mac_address {
            parse_mac_address(address).map_err(|error| {
                invalid(format!(
                    "profile {:?} has invalid MAC address: {}",
                    self.id,
                    error.message()
                ))
            })?;
        }
        if self.addresses.len() > MAX_ADDRESSES_PER_PROFILE {
            return Err(invalid(format!(
                "profile {:?} contains too many addresses",
                self.id
            )));
        }
        let mut addresses = HashSet::new();
        for address in &self.addresses {
            IpPrefix::new(address.address, address.prefix_len).map_err(
                |_| {
                    invalid(format!(
                        "profile {:?} has invalid address prefix {address}",
                        self.id
                    ))
                },
            )?;
            validate_unicast_ip(
                address.address,
                self.kind == InterfaceKind::Loopback,
                &format!("profile {:?} address", self.id),
            )?;
            if !addresses.insert(*address) {
                return Err(invalid(format!(
                    "profile {:?} has duplicate address {address}",
                    self.id
                )));
            }
        }
        if let Some(dhcp4) = &self.dhcp4 {
            dhcp4.validate()?;
        }
        if let Some(ipv6) = &self.ipv6 {
            ipv6.validate()?;
        }
        Ok(())
    }
}

/// One statically configured route.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticRoute {
    /// Logical output interface profile.
    pub profile: String,
    /// Destination prefix. `None` denotes the default route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<IpPrefix>,
    /// Optional gateway in the destination address family.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<IpAddr>,
    /// Optional preferred source address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_source: Option<IpAddr>,
    /// Routing table number.
    #[serde(default = "main_table")]
    pub table: u32,
    /// Optional route metric.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric: Option<u32>,
}

impl StaticRoute {
    /// Returns the route address family.
    ///
    /// A default route has an explicit family through its gateway or preferred
    /// source. Routes without either address must set a destination prefix.
    pub fn family(&self) -> Result<IpFamily, Error> {
        let destination = self.destination.map(|prefix| prefix.family());
        let gateway = self.gateway.map(IpFamily::of);
        let source = self.preferred_source.map(IpFamily::of);
        let families = [destination, gateway, source]
            .into_iter()
            .flatten()
            .collect::<std::collections::BTreeSet<_>>();
        match families.len() {
            0 => Err(Error::new(
                ErrorCode::InvalidRequest,
                "static route must have a destination, gateway, or preferred \
                 source that identifies its address family",
                Retryability::Never,
            )),
            1 => Ok(*families.first().expect("one route family")),
            _ => Err(Error::new(
                ErrorCode::InvalidRequest,
                "static route attributes mix IPv4 and IPv6",
                Retryability::Never,
            )),
        }
    }

    fn validate(&self) -> Result<(), Error> {
        if self.profile.is_empty() || self.profile.len() > MAX_PROFILE_ID_BYTES
        {
            return Err(invalid("static route profile must not be empty"));
        }
        if self.table == 0 {
            return Err(invalid(format!(
                "static route on profile {:?} has table zero",
                self.profile
            )));
        }
        self.family()?;
        if let Some(destination) = self.destination
            && IpPrefix::new(destination.address, destination.prefix_len)
                .is_err()
        {
            return Err(invalid(format!(
                "static route on profile {:?} has invalid destination \
                 {destination}",
                self.profile
            )));
        }
        if let Some(destination) = self.destination {
            validate_network_prefix(
                destination,
                &format!("route destination on profile {:?}", self.profile),
            )?;
            validate_unicast_ip(
                destination.address,
                false,
                &format!("route on profile {:?}", self.profile),
            )?;
        }
        if let Some(gateway) = self.gateway {
            validate_unicast_ip(
                gateway,
                false,
                &format!("route gateway on profile {:?}", self.profile),
            )?;
        }
        if let Some(source) = self.preferred_source {
            validate_unicast_ip(
                source,
                false,
                &format!("route source on profile {:?}", self.profile),
            )?;
        }
        Ok(())
    }
}

/// One static policy-routing rule that selects a table.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticRule {
    /// Optional interface profile whose carrier state gates this rule.
    ///
    /// A rule without a profile is global and planned by every explicit apply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    pub family: IpFamily,
    /// Rule priority. This must be present so the configured rule has a
    /// stable verifiable identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u32>,
    #[serde(default = "main_table")]
    pub table: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<IpPrefix>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<IpPrefix>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iifname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oifname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fwmark: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fwmask: Option<u32>,
}

impl StaticRule {
    fn validate(&self) -> Result<(), Error> {
        if self.table == 0 {
            return Err(invalid("static route rule has table zero"));
        }
        if self.priority.is_none() {
            return Err(invalid(
                "static route rule must set an explicit priority",
            ));
        }
        if let Some(profile) = &self.profile
            && (profile.is_empty() || profile.len() > MAX_PROFILE_ID_BYTES)
        {
            return Err(invalid(
                "static rule profile must be a non-empty configured profile ID",
            ));
        }
        for (field, prefix) in
            [("source", self.source), ("destination", self.destination)]
        {
            if let Some(prefix) = prefix
                && prefix.family() != self.family
            {
                return Err(invalid(format!(
                    "static rule {field} {prefix} does not match family {:?}",
                    self.family
                )));
            }
            if let Some(prefix) = prefix {
                IpPrefix::new(prefix.address, prefix.prefix_len).map_err(
                    |_| {
                        invalid(format!(
                            "static rule {field} has an invalid prefix \
                             {prefix}"
                        ))
                    },
                )?;
                validate_network_prefix(
                    prefix,
                    &format!("static rule {field}"),
                )?;
                validate_unicast_ip(
                    prefix.address,
                    false,
                    &format!("static rule {field}"),
                )?;
            }
        }
        for (field, name) in [
            ("input", self.iifname.as_deref()),
            ("output", self.oifname.as_deref()),
        ] {
            if let Some(name) = name
                && (name.is_empty()
                    || name.len() > MAX_LINK_NAME_BYTES
                    || name.chars().any(char::is_control))
            {
                return Err(invalid(format!(
                    "static rule has an invalid {field} interface name"
                )));
            }
        }
        if self.fwmark.is_some() != self.fwmask.is_some() {
            return Err(invalid(
                "static rule must set both firewall mark and mask together",
            ));
        }
        Ok(())
    }
}

/// Parses a colon- or hyphen-separated Ethernet MAC address.
pub fn parse_mac_address(value: &str) -> Result<[u8; 6], Error> {
    let separator = if value.contains(':') {
        ':'
    } else if value.contains('-') {
        '-'
    } else {
        return Err(invalid(format!("MAC address {value:?} has no separator")));
    };
    let components = value.split(separator).collect::<Vec<_>>();
    if components.len() != 6
        || components.iter().any(|component| component.len() != 2)
    {
        return Err(invalid(format!(
            "MAC address {value:?} must contain six two-digit octets"
        )));
    }
    let mut octets = [0_u8; 6];
    for (index, component) in components.into_iter().enumerate() {
        octets[index] = u8::from_str_radix(component, 16).map_err(|_| {
            invalid(format!("MAC address {value:?} is not hexadecimal"))
        })?;
    }
    if octets == [0; 6] || octets == [0xff; 6] || octets[0] & 1 != 0 {
        return Err(invalid(format!(
            "MAC address {value:?} is not a valid unicast address"
        )));
    }
    Ok(octets)
}

/// Formats a MAC address in canonical colon-separated lower-case form.
#[must_use]
pub fn format_mac_address(octets: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        octets[0], octets[1], octets[2], octets[3], octets[4], octets[5]
    )
}

fn validate_selector(selector: &LinkSelector) -> Result<(), Error> {
    let value = match selector {
        LinkSelector::PermanentMac(value)
        | LinkSelector::SysfsPath(value)
        | LinkSelector::Name(value)
        | LinkSelector::AlternativeName(value) => value,
    };
    if value.is_empty() || value.chars().any(char::is_control) {
        return Err(invalid(
            "link selector must not be empty or contain control characters",
        ));
    }
    if let LinkSelector::PermanentMac(value) = selector {
        parse_mac_address(value)?;
    }
    if matches!(selector, LinkSelector::Name(_))
        && value.len() > MAX_LINK_NAME_BYTES
    {
        return Err(invalid(format!(
            "Linux interface name {value:?} exceeds {MAX_LINK_NAME_BYTES} \
             bytes"
        )));
    }
    Ok(())
}

fn validate_unicast_ip(
    address: IpAddr,
    allow_loopback: bool,
    field: &str,
) -> Result<(), Error> {
    if address.is_unspecified()
        || address.is_multicast()
        || (!allow_loopback && address.is_loopback())
    {
        return Err(invalid(format!(
            "{field} {address} is not a valid configured unicast address"
        )));
    }
    if matches!(address, IpAddr::V4(value) if value == Ipv4Addr::BROADCAST) {
        return Err(invalid(format!(
            "{field} {address} is not a valid configured unicast address"
        )));
    }
    Ok(())
}

fn validate_network_prefix(prefix: IpPrefix, field: &str) -> Result<(), Error> {
    let has_host_bits = match prefix.address {
        IpAddr::V4(address) => {
            let mask = if prefix.prefix_len == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(prefix.prefix_len))
            };
            u32::from(address) & !mask != 0
        }
        IpAddr::V6(address) => {
            let mask = if prefix.prefix_len == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(prefix.prefix_len))
            };
            u128::from(address) & !mask != 0
        }
    };
    if has_host_bits {
        return Err(invalid(format!(
            "{field} {prefix} has host bits set; specify its network address"
        )));
    }
    Ok(())
}

const fn main_table() -> u32 {
    MAIN_ROUTE_TABLE
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}

#[cfg(test)]
#[path = "unit_tests/desired.rs"]
mod tests;
