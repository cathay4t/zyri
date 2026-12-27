// SPDX-License-Identifier: Apache-2.0

use std::net::{IpAddr, Ipv4Addr};

use serde::{Deserialize, Serialize};

use crate::{
    Error, ErrorCode, IpFamily, IpPrefix, Retryability, RouteRuleAction,
    RouteType,
};

/// Linux route table used when a configuration omits an explicit table.
pub const MAIN_ROUTE_TABLE: u32 = 254;

const MAX_PROFILE_ID_BYTES: usize = 128;
const MAX_LINK_NAME_BYTES: usize = 15;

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
    /// IP tunnel interface.
    #[serde(rename = "ip_tunnel")]
    IpTunnel,
    /// WireGuard interface.
    #[serde(rename = "wireguard")]
    WireGuard,
    /// MACsec secured Ethernet interface.
    Macsec,
    /// HSR or PRP redundant Ethernet interface.
    Hsr,
    /// Userspace IPsec connection.
    Ipsec,
}

/// One statically configured route.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticRoute {
    /// Logical output interface profile. Non-unicast routes may omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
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
    /// Optional ECMP route weight.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weight: Option<u16>,
    /// Optional non-unicast route type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_type: Option<RouteType>,
    /// Optional congestion window clamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwnd: Option<u32>,
    /// Optional initial congestion window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initcwnd: Option<u32>,
    /// Optional initial receive window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initrwnd: Option<u32>,
    /// Optional route MTU.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u32>,
    /// Optional quick ACK flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quickack: Option<bool>,
    /// Optional advertised MSS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advmss: Option<u32>,
}

impl Default for StaticRoute {
    fn default() -> Self {
        Self {
            profile: None,
            destination: None,
            gateway: None,
            preferred_source: None,
            table: MAIN_ROUTE_TABLE,
            metric: None,
            weight: None,
            route_type: None,
            cwnd: None,
            initcwnd: None,
            initrwnd: None,
            mtu: None,
            quickack: None,
            advmss: None,
        }
    }
}

impl StaticRoute {
    /// Returns the route address family.
    ///
    /// A default route has an explicit family through its gateway or preferred
    /// source. Routes without either address must set a destination prefix.
    pub(crate) fn family(&self) -> Result<IpFamily, Error> {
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

    pub(crate) fn validate(&self) -> Result<(), Error> {
        let profile_label = self.profile.as_deref().unwrap_or("global");
        if let Some(profile) = self.profile.as_deref()
            && (profile.is_empty() || profile.len() > MAX_PROFILE_ID_BYTES)
        {
            return Err(invalid("static route profile must not be empty"));
        }
        if self.route_type.is_some() {
            if let Some(profile) = self.profile.as_deref()
                && profile != "lo"
            {
                return Err(invalid(format!(
                    "non-unicast static route cannot use next-hop-interface \
                     {profile:?}"
                )));
            }
            if self.gateway.is_some() {
                return Err(invalid(
                    "non-unicast static route cannot have next-hop-address",
                ));
            }
        } else if self.profile.is_none() {
            return Err(invalid(
                "unicast static route is missing next-hop-interface",
            ));
        }
        if self.table == 0 {
            return Err(invalid(format!(
                "static route on profile {profile_label:?} has table zero"
            )));
        }
        let family = self.family()?;
        if let Some(destination) = self.destination
            && IpPrefix::new(destination.address, destination.prefix_len)
                .is_err()
        {
            return Err(invalid(format!(
                "static route on profile {profile_label:?} has invalid \
                 destination {destination}"
            )));
        }
        if let Some(destination) = self.destination {
            validate_network_prefix(
                destination,
                &format!("route destination on profile {profile_label:?}"),
            )?;
            if self.route_type.is_none()
                && let IpAddr::V4(address) = destination.address
                && address.octets()[0] == 0
                && destination.prefix_len >= 8
            {
                return Err(invalid(
                    "0.0.0.0/8 and its subnet cannot be used as the route \
                     destination for unicast route, please use the default \
                     gateway 0.0.0.0/0 instead",
                ));
            }
            let default_prefix = destination.prefix_len == 0
                && destination.address.is_unspecified();
            let special_unspecified = self.route_type.is_some()
                && destination.address.is_unspecified();
            if !default_prefix && !special_unspecified {
                validate_unicast_ip(
                    destination.address,
                    false,
                    &format!("route on profile {profile_label:?}"),
                )?;
            }
        }
        if let Some(gateway) = self.gateway {
            validate_unicast_ip(
                gateway,
                false,
                &format!("route gateway on profile {profile_label:?}"),
            )?;
        }
        if let Some(source) = self.preferred_source {
            validate_unicast_ip(
                source,
                false,
                &format!("route source on profile {profile_label:?}"),
            )?;
        }
        if let Some(weight) = self.weight {
            if !(1..=256).contains(&weight) {
                return Err(invalid(format!(
                    "invalid ECMP route weight {weight}, should be in the \
                     range of 1 to 256"
                )));
            }
            if family == IpFamily::Ipv6 {
                return Err(Error::new(
                    ErrorCode::UnsupportedCapability,
                    "IPv6 ECMP route with weight is not supported yet",
                    Retryability::Never,
                ));
            }
        }
        if self.cwnd == Some(0) {
            return Err(invalid("route cwnd cannot be 0"));
        }
        if self.mtu == Some(0) {
            return Err(invalid("route mtu cannot be 0"));
        }
        if self.advmss == Some(0) {
            return Err(invalid("route advmss cannot be 0"));
        }
        Ok(())
    }
}

/// One static policy-routing rule that selects a table.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticRule {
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<RouteRuleAction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suppress_prefix_length: Option<u8>,
}

impl StaticRule {
    pub(crate) fn validate(&self) -> Result<(), Error> {
        if self.table == 0 {
            return Err(invalid("static route rule has table zero"));
        }
        if self.priority.is_none() {
            return Err(invalid(
                "static route rule must set an explicit priority",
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
        if self.fwmask.is_some() && self.fwmark.is_none() {
            return Err(invalid("static rule fwmask requires a firewall mark"));
        }
        if let Some(length) = self.suppress_prefix_length {
            let maximum = match self.family {
                IpFamily::Ipv4 => 32,
                IpFamily::Ipv6 => 128,
            };
            if u32::from(length) > maximum {
                return Err(invalid(format!(
                    "static rule suppress-prefix-length {length} exceeds \
                     IPv{maximum} maximum {maximum}"
                )));
            }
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
pub fn format_mac_address(octets: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        octets[0], octets[1], octets[2], octets[3], octets[4], octets[5]
    )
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
