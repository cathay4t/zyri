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

    /// Returns a copy with all Wi-Fi passphrases replaced by a marker.
    #[must_use]
    pub fn redacted(&self) -> Self {
        let mut desired = self.clone();
        for wifi in &mut desired.wifi {
            for network in &mut wifi.networks {
                *network = network.redacted();
            }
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
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use serde_json::json;

    use super::{
        DesiredState, InterfaceKind, InterfaceProfile, StaticRoute, StaticRule,
        format_mac_address, parse_mac_address,
    };
    use crate::{
        Dhcp4Config, IpFamily, IpPrefix, LinkSelector, REDACTED_WIFI_SECRET,
        WifiDesired, WifiProfile, WifiSecurity,
    };

    #[test]
    fn desired_state_defaults_to_current_version_and_main_table() {
        let state: DesiredState = serde_json::from_value(json!({
            "routes": [{
                "profile": "lan",
                "destination": {
                    "address": "192.0.2.0",
                    "prefix_len": 24
                }
            }]
        }))
        .expect("deserialize desired state");

        assert_eq!(state.version, super::DESIRED_STATE_VERSION);
        assert_eq!(state.routes[0].table, 254);
    }

    #[test]
    fn route_family_rejects_mixed_address_families() {
        let route = StaticRoute {
            profile: "lan".to_owned(),
            destination: Some(
                IpPrefix::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)), 24)
                    .expect("IPv4 prefix"),
            ),
            gateway: Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            preferred_source: None,
            table: 254,
            metric: None,
        };

        route.family().expect_err("mixed-family route must fail");
    }

    fn profile() -> InterfaceProfile {
        InterfaceProfile {
            id: "lan".to_owned(),
            selector: LinkSelector::Name("eth0".to_owned()),
            kind: InterfaceKind::Ethernet,
            up: true,
            auto_connect: true,
            mtu: Some(1500),
            mac_address: Some("02:00:00:00:00:01".to_owned()),
            addresses: vec![
                IpPrefix::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 24)
                    .expect("valid address"),
            ],
            dhcp4: None,
            ipv6: None,
        }
    }

    fn valid_state() -> DesiredState {
        DesiredState {
            version: super::DESIRED_STATE_VERSION,
            profiles: vec![profile()],
            wifi: Vec::new(),
            routes: vec![StaticRoute {
                profile: "lan".to_owned(),
                destination: None,
                gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
                preferred_source: None,
                table: 254,
                metric: None,
            }],
            rules: vec![StaticRule {
                profile: Some("lan".to_owned()),
                family: IpFamily::Ipv4,
                priority: Some(1000),
                table: 100,
                source: None,
                destination: Some(
                    IpPrefix::new(
                        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)),
                        24,
                    )
                    .expect("valid destination"),
                ),
                iifname: None,
                oifname: Some("eth0".to_owned()),
                fwmark: Some(7),
                fwmask: Some(7),
            }],
            resolver: None,
            cache: None,
        }
    }

    #[test]
    fn full_desired_state_validation_accepts_complete_configuration() {
        let state = valid_state();
        state.validate().expect("valid desired state");
    }

    #[test]
    fn wifi_desired_references_wifi_profiles_and_redacts_passphrases() {
        let mut state = valid_state();
        state.profiles[0].kind = InterfaceKind::Wifi;
        state.profiles[0].dhcp4 = Some(Dhcp4Config::default());
        state.wifi = vec![WifiDesired {
            profile: "lan".to_owned(),
            enabled: true,
            networks: vec![WifiProfile {
                ssid: "Home".to_owned(),
                security: WifiSecurity::Wpa3Psk,
                password: Some("correct horse".to_owned()),
                priority: 10,
                bssid: None,
                hidden: true,
                roaming: true,
                roaming_threshold_dbm: -70,
            }],
        }];
        state.validate().expect("Wi-Fi profile with DHCPv4");

        let redacted = state.redacted();
        assert_eq!(
            redacted.wifi[0].networks[0].password.as_deref(),
            Some(REDACTED_WIFI_SECRET)
        );
        assert!(
            serde_json::to_string(&state)
                .expect("serialize state")
                .contains("correct horse")
        );
        assert!(
            !serde_json::to_string(&redacted)
                .expect("serialize redacted state")
                .contains("correct horse")
        );

        state.wifi[0].profile = "missing".to_owned();
        assert!(state.validate().is_err());

        let mut missing = valid_state();
        missing.profiles[0].kind = InterfaceKind::Wifi;
        assert!(missing.validate().is_err());
    }

    #[test]
    fn unknown_configuration_fields_are_rejected() {
        let mut value =
            serde_json::to_value(valid_state()).expect("serialize state");
        value["profiles"][0]["dhcp"] = serde_json::Value::Bool(true);
        serde_json::from_value::<DesiredState>(value)
            .expect_err("unsupported DHCP field must be rejected");
    }

    #[test]
    fn dhcp4_policy_defaults_and_validation_are_exposed_on_profiles() {
        let mut state = valid_state();
        state.profiles[0].dhcp4 = Some(Dhcp4Config::default());
        state.validate().expect("DHCPv4 profile");

        let encoded = serde_json::to_value(&state).expect("serialize");
        assert_eq!(
            encoded["profiles"][0]["dhcp4"]["route_metric"],
            serde_json::json!(100)
        );

        state.profiles[0].dhcp4 = Some(Dhcp4Config {
            hostname: Some("bad\nhost".to_owned()),
            ..Dhcp4Config::default()
        });
        assert!(state.validate().is_err());

        let mut state = valid_state();
        state.profiles[0].kind = InterfaceKind::Loopback;
        state.profiles[0].mtu = None;
        state.profiles[0].mac_address = None;
        state.profiles[0].dhcp4 = Some(Dhcp4Config::default());
        assert!(state.validate().is_err());
    }

    #[test]
    fn duplicate_profiles_addresses_routes_and_rules_are_rejected() {
        let mut state = valid_state();
        state.profiles.push(profile());
        assert!(state.validate().is_err());

        state.profiles.pop();
        let address = state.profiles[0].addresses[0];
        state.profiles[0].addresses.push(address);
        assert!(state.validate().is_err());

        state.profiles[0].addresses.pop();
        state.routes.push(state.routes[0].clone());
        assert!(state.validate().is_err());

        state.routes.pop();
        state.rules.push(state.rules[0].clone());
        assert!(state.validate().is_err());
    }

    #[test]
    fn invalid_references_and_rules_are_rejected() {
        let mut state = valid_state();
        state.routes[0].profile = "missing".to_owned();
        assert!(state.validate().is_err());

        let mut state = valid_state();
        state.rules[0].fwmask = None;
        state.rules[0].source = Some(
            IpPrefix::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 128)
                .expect("valid IPv6 prefix"),
        );
        assert!(state.validate().is_err());

        let mut state = valid_state();
        state.profiles[0].addresses = vec![
            IpPrefix::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
                .expect("valid prefix shape"),
        ];
        assert!(state.validate().is_err());

        let mut state = valid_state();
        state.routes[0].destination = Some(
            IpPrefix::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)), 24)
                .expect("valid prefix shape"),
        );
        state.routes[0].gateway = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        assert!(state.validate().is_err());

        let mut state = valid_state();
        state.rules[0].source = Some(IpPrefix {
            address: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)),
            prefix_len: 33,
        });
        state.rules[0].destination = None;
        assert!(state.validate().is_err());

        let mut state = valid_state();
        state.rules[0].profile = Some("missing".to_owned());
        assert!(state.validate().is_err());
    }

    #[test]
    fn mac_values_are_canonical_and_reject_invalid_forms() {
        let parsed = parse_mac_address("02-AA-00-00-00-01").expect("valid MAC");
        assert_eq!(format_mac_address(parsed), "02:aa:00:00:00:01");
        parse_mac_address("01:00:00:00:00:01")
            .expect_err("multicast MAC must fail");
        parse_mac_address("02:00:00:00:00").expect_err("short MAC must fail");
        parse_mac_address("zz:00:00:00:00:01")
            .expect_err("non-hex MAC must fail");
    }
}
