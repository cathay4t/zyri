// SPDX-License-Identifier: Apache-2.0

//! Network state using the nipart version 1 YAML schema.

use std::{collections::BTreeMap, net::IpAddr};

use serde::{Deserialize, Serialize};
use zyri_model::{
    DesiredState, Dhcp4Config, Dhcp6Mode, DnsCacheDesired, DnsGroupDesired,
    DnsUpstreamDesired, InterfaceKind, InterfaceProfile, IpFamily, Ipv6Config,
    LinkId, LinkSelector, ObservedAddress, ObservedLink, ObservedRoute,
    ObservedSnapshot, ResolverDesired, StaticRoute, StaticRule, WifiDesired,
    WifiLinkState, WifiProfile, WifiSecurity,
};

use crate::{Error, ErrorCode, Retryability, WifiStatus};

/// Network-state schema version emitted and accepted by Zyri.
pub const NETWORK_STATE_VERSION: u32 = 1;

/// Network state compatible with nipart's version 1 YAML schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkState {
    #[serde(default = "network_state_version")]
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub routes: NetworkRoutes,
    #[serde(
        default,
        rename = "route-rules",
        skip_serializing_if = "Option::is_none"
    )]
    pub route_rules: Option<NetworkRouteRules>,
    #[serde(
        default,
        rename = "dns-resolver",
        skip_serializing_if = "Option::is_none"
    )]
    pub dns_resolver: Option<NetworkDnsResolver>,
    #[serde(default)]
    pub interfaces: Vec<NetworkInterface>,
}

const fn network_state_version() -> u32 {
    NETWORK_STATE_VERSION
}

impl NetworkState {
    /// Converts one observed snapshot and its Wi-Fi overlay into the nipart
    /// running-state schema.
    #[must_use]
    pub fn from_observed(
        snapshot: &ObservedSnapshot,
        wifi: &WifiStatus,
    ) -> Self {
        let links = snapshot
            .links
            .iter()
            .map(|link| (link.id, link))
            .collect::<BTreeMap<_, _>>();
        let wifi_links = wifi
            .links
            .iter()
            .map(|link| (link.interface.as_str(), link))
            .collect::<BTreeMap<_, _>>();
        let mut interfaces = snapshot
            .links
            .iter()
            .map(|link| interface_from_observed(link, snapshot, &wifi_links))
            .collect::<Vec<_>>();
        interfaces.sort_by(|left, right| left.name.cmp(&right.name));

        let mut running = snapshot
            .routes
            .iter()
            .filter_map(|route| route_from_observed(route, &links))
            .collect::<Vec<_>>();
        running.sort_by(|left, right| {
            left.destination
                .cmp(&right.destination)
                .then_with(|| left.table_id.cmp(&right.table_id))
                .then_with(|| left.metric.cmp(&right.metric))
        });

        let mut rules = snapshot
            .rules
            .iter()
            .map(rule_from_observed)
            .collect::<Vec<_>>();
        rules.sort_by(|left, right| {
            left.family
                .cmp(&right.family)
                .then_with(|| left.priority.cmp(&right.priority))
                .then_with(|| left.table_id.cmp(&right.table_id))
        });
        let route_rules = (!rules.is_empty()).then_some(NetworkRouteRules {
            config: Some(rules),
        });

        Self {
            version: NETWORK_STATE_VERSION,
            description: None,
            routes: NetworkRoutes {
                running: Some(running),
                config: None,
            },
            route_rules,
            dns_resolver: None,
            interfaces,
        }
    }

    /// Creates an empty current-version network state.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            version: NETWORK_STATE_VERSION,
            description: None,
            routes: NetworkRoutes {
                running: None,
                config: None,
            },
            route_rules: None,
            dns_resolver: None,
            interfaces: Vec::new(),
        }
    }
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}

fn mtu_value(value: Option<u64>) -> Result<Option<u32>, Error> {
    value
        .map(|value| {
            u32::try_from(value).map_err(|_| {
                invalid(format!("MTU {value} exceeds the supported range"))
            })
        })
        .transpose()
}

fn auto_connect(interface: &NetworkInterface) -> bool {
    matches!(interface.auto_connect, Some(NetworkAutoConnect::Bool(true)))
}

fn static_addresses(
    interface: &NetworkInterface,
) -> Result<Vec<zyri_model::IpPrefix>, Error> {
    let mut addresses = Vec::new();
    for address in interface
        .ipv4
        .as_ref()
        .and_then(|ipv4| ipv4.addresses.as_deref())
        .unwrap_or_default()
        .iter()
        .chain(
            interface
                .ipv6
                .as_ref()
                .and_then(|ipv6| ipv6.addresses.as_deref())
                .unwrap_or_default(),
        )
    {
        if address
            .valid_life_time
            .as_deref()
            .is_some_and(|value| !value.is_empty() && value != "forever")
        {
            continue;
        }
        addresses.push(
            zyri_model::IpPrefix::new(address.ip, address.prefix_length)
                .map_err(|error| invalid(error.message().to_owned()))?,
        );
    }
    Ok(addresses)
}

fn dhcp4(interface: &NetworkInterface) -> Option<Dhcp4Config> {
    let ipv4 = interface.ipv4.as_ref()?;
    if ipv4.enabled == Some(false) || ipv4.dhcp != Some(true) {
        return None;
    }
    let route_metric = ipv4
        .auto_route_metric
        .and_then(|metric| u32::try_from(metric).ok())
        .filter(|metric| *metric != 0)
        .unwrap_or(zyri_model::DHCP4_DEFAULT_ROUTE_METRIC);
    Some(Dhcp4Config {
        route_metric,
        ..Dhcp4Config::default()
    })
}

fn ipv6(interface: &NetworkInterface) -> Option<Ipv6Config> {
    let ipv6 = interface.ipv6.as_ref()?;
    if ipv6.enabled == Some(false) {
        return None;
    }
    let ra = ipv6.autoconf.unwrap_or(false);
    let dhcp6 = if ipv6.dhcp == Some(true) {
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
        ..Ipv6Config::default()
    })
}

fn wifi_cfg_profile(
    interface: &NetworkInterface,
    profiles: &BTreeMap<String, InterfaceProfile>,
    snapshot: Option<&ObservedSnapshot>,
) -> Result<(String, LinkSelector), Error> {
    let wifi = interface.wifi.as_ref().ok_or_else(|| {
        invalid(format!(
            "Wi-Fi configuration interface {:?} has no wifi section",
            interface.name
        ))
    })?;
    if let Some(base) =
        wifi.base_iface.as_deref().filter(|value| !value.is_empty())
    {
        let selector = profiles
            .get(base)
            .map(|profile| profile.selector.clone())
            .unwrap_or_else(|| LinkSelector::Name(base.to_owned()));
        return Ok((base.to_owned(), selector));
    }
    if let Some((profile_id, profile)) = profiles
        .iter()
        .find(|(_, profile)| profile.kind == InterfaceKind::Wifi)
    {
        return Ok((profile_id.clone(), profile.selector.clone()));
    }
    let selector = snapshot
        .and_then(|snapshot| {
            snapshot.links.iter().find(|link| link.wifi_phy.is_some())
        })
        .map(|link| {
            link.permanent_mac
                .as_deref()
                .or(link.hardware_address.as_deref())
                .filter(|value| !value.is_empty())
                .map_or_else(
                    || LinkSelector::Name(link.name.clone()),
                    |mac| LinkSelector::PermanentMac(mac.to_owned()),
                )
        })
        .unwrap_or_else(|| LinkSelector::Name("wlan0".to_owned()));
    Ok((interface.name.clone(), selector))
}

fn add_wifi_network(
    wifi_by_profile: &mut BTreeMap<String, WifiDesired>,
    profile_id: &str,
    interface: &NetworkInterface,
    _base_iface: &str,
) -> Result<(), Error> {
    let Some(wifi) = interface.wifi.as_ref() else {
        wifi_by_profile
            .entry(profile_id.to_owned())
            .or_insert(WifiDesired {
                profile: profile_id.to_owned(),
                enabled: false,
                networks: Vec::new(),
            });
        return Ok(());
    };
    if wifi.ssid.is_empty() {
        return Err(invalid(format!(
            "Wi-Fi interface {:?} has an empty SSID",
            interface.name
        )));
    }
    let desired =
        wifi_by_profile
            .entry(profile_id.to_owned())
            .or_insert(WifiDesired {
                profile: profile_id.to_owned(),
                enabled: true,
                networks: Vec::new(),
            });
    desired.enabled = true;
    let priority = desired
        .networks
        .iter()
        .filter(|network| network.ssid != wifi.ssid)
        .map(|network| network.priority)
        .max()
        .unwrap_or(0)
        .saturating_add(1);
    desired.networks.retain(|network| network.ssid != wifi.ssid);
    desired.networks.push(WifiProfile {
        ssid: wifi.ssid.clone(),
        security: if wifi.password.is_some() {
            WifiSecurity::Wpa2Psk
        } else {
            WifiSecurity::Open
        },
        password: wifi.password.clone(),
        priority,
        bssid: wifi.bssid.clone(),
        hidden: wifi.hidden,
        roaming: true,
        roaming_threshold_dbm: zyri_model::WIFI_DEFAULT_ROAM_THRESHOLD_DBM,
    });
    Ok(())
}

fn profile_aliases(state: &NetworkState) -> BTreeMap<String, String> {
    let mut aliases = BTreeMap::new();
    for interface in &state.interfaces {
        let profile_id = interface
            .profile_name
            .clone()
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| interface.name.clone());
        aliases.insert(interface.name.clone(), profile_id.clone());
        if !interface.kernel_iface_name.is_empty() {
            aliases.insert(
                interface.kernel_iface_name.clone(),
                profile_id.clone(),
            );
        }
        if let Some(profile_name) = &interface.profile_name {
            aliases.insert(profile_name.clone(), profile_id);
        }
    }
    aliases
}

fn desired_routes(
    routes: &NetworkRoutes,
    aliases: &BTreeMap<String, String>,
) -> Result<Vec<StaticRoute>, Error> {
    routes
        .config
        .as_deref()
        .unwrap_or_default()
        .iter()
        .filter(|route| {
            !matches!(
                route.state,
                Some(
                    NetworkRouteState::Absent
                        | NetworkRouteState::Ignore
                        | NetworkRouteState::Saved
                )
            )
        })
        .map(|route| {
            if route.route_type.is_some() {
                return Err(Error::new(
                    ErrorCode::UnsupportedCapability,
                    "non-unicast routes are not supported by Zyri",
                    Retryability::Never,
                ));
            }
            let profile =
                route.next_hop_interface.clone().ok_or_else(|| {
                    invalid("route is missing next-hop-interface")
                })?;
            let profile = aliases.get(&profile).cloned().unwrap_or(profile);
            let destination = route
                .destination
                .as_deref()
                .map(parse_prefix)
                .transpose()?
                .filter(|prefix| !is_default_prefix(*prefix));
            let gateway = route
                .next_hop_address
                .as_deref()
                .map(parse_optional_address)
                .transpose()?
                .flatten();
            let preferred_source = route
                .source
                .as_deref()
                .map(parse_optional_address)
                .transpose()?
                .flatten();
            let table = route
                .table_id
                .filter(|table| *table != 0)
                .unwrap_or(zyri_model::MAIN_ROUTE_TABLE);
            let metric = match route.metric {
                None | Some(-1) => None,
                Some(value) => Some(u32::try_from(value).map_err(|_| {
                    invalid(format!("route metric {value} is not supported"))
                })?),
            };
            Ok(StaticRoute {
                profile,
                destination,
                gateway,
                preferred_source,
                table,
                metric,
            })
        })
        .collect()
}

fn desired_rules(
    rules: Option<&NetworkRouteRules>,
) -> Result<Vec<StaticRule>, Error> {
    rules
        .and_then(|rules| rules.config.as_deref())
        .unwrap_or_default()
        .iter()
        .filter(|rule| !matches!(rule.state, Some(NetworkRouteState::Absent)))
        .map(|rule| {
            if rule.action.is_some() {
                return Err(Error::new(
                    ErrorCode::UnsupportedCapability,
                    "route-rule actions are not supported by Zyri",
                    Retryability::Never,
                ));
            }
            if rule.suppress_prefix_length.is_some() {
                return Err(Error::new(
                    ErrorCode::UnsupportedCapability,
                    "route-rule suppress-prefix-length is not supported by \
                     Zyri",
                    Retryability::Never,
                ));
            }
            let source =
                rule.source.as_deref().map(parse_prefix).transpose()?;
            let destination =
                rule.destination.as_deref().map(parse_prefix).transpose()?;
            let family = match rule.family {
                Some(NetworkAddressFamily::Ipv4) => IpFamily::Ipv4,
                Some(NetworkAddressFamily::Ipv6) => IpFamily::Ipv6,
                None => source
                    .map(|prefix| prefix.family())
                    .or_else(|| destination.map(|prefix| prefix.family()))
                    .ok_or_else(|| {
                        invalid("route-rule requires family, ip-from, or ip-to")
                    })?,
            };
            let priority = match rule.priority {
                Some(value) => u32::try_from(value).map_err(|_| {
                    invalid(format!("route-rule priority {value} is invalid"))
                })?,
                None => 30000,
            };
            let table = rule
                .table_id
                .filter(|table| *table != 0)
                .unwrap_or(zyri_model::MAIN_ROUTE_TABLE);
            if rule.fwmark.is_some() != rule.fwmask.is_some() {
                return Err(invalid(
                    "route-rule must set fwmark and fwmask together",
                ));
            }
            Ok(StaticRule {
                profile: None,
                family,
                priority: Some(priority),
                table,
                source,
                destination,
                iifname: rule.iif.clone(),
                oifname: None,
                fwmark: rule.fwmark,
                fwmask: rule.fwmask,
            })
        })
        .collect()
}

fn desired_resolver(client: &NetworkDnsClient) -> ResolverDesired {
    ResolverDesired {
        servers: client
            .server
            .as_deref()
            .unwrap_or_default()
            .iter()
            .filter_map(|server| server.parse().ok())
            .collect(),
        search_domains: client.search.clone().unwrap_or_default(),
        options: client.options.clone().unwrap_or_default(),
    }
}

fn desired_dns_cache(
    cache: &NetworkDnsCache,
) -> Result<Option<DnsCacheDesired>, Error> {
    if !cache.enabled {
        return Ok(None);
    }
    if cache.doh.is_some() {
        return Err(Error::new(
            ErrorCode::UnsupportedCapability,
            "DNS-over-HTTPS is not supported by Zyri",
            Retryability::Never,
        ));
    }
    let udp_bind = cache.bind.parse().map_err(|_| {
        invalid(format!("invalid DNS cache bind address {:?}", cache.bind))
    })?;
    let mut groups = cache
        .groups
        .iter()
        .filter(|group| !group.from_dhcp)
        .map(|group| {
            Ok(DnsGroupDesired {
                id: group.name.clone(),
                domains: group.domains.clone(),
                upstreams: group
                    .nameservers
                    .iter()
                    .map(|server| parse_dns_upstream(server))
                    .collect::<Result<Vec<_>, _>>()?,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    if groups.is_empty() && !cache.fallback.nameservers.is_empty() {
        groups.push(DnsGroupDesired {
            id: "default".to_owned(),
            domains: Vec::new(),
            upstreams: cache
                .fallback
                .nameservers
                .iter()
                .map(|server| parse_dns_upstream(server))
                .collect::<Result<Vec<_>, _>>()?,
        });
    }
    let Some(default_group) = groups.first().map(|group| group.id.clone())
    else {
        return Err(invalid(
            "DNS cache requires at least one group or fallback nameserver",
        ));
    };
    let defaults = DnsCacheDesired::default();
    Ok(Some(DnsCacheDesired {
        udp_bind,
        tcp_bind: None,
        max_entries: cache.max_cache_size,
        max_bytes: defaults.max_bytes,
        bind_resolver: true,
        default_group,
        groups,
    }))
}

fn parse_dns_upstream(value: &str) -> Result<DnsUpstreamDesired, Error> {
    let (value, interface) = value
        .split_once('%')
        .map_or((value, None), |(value, interface)| {
            (value, Some(interface.to_owned()))
        });
    if let Ok(address) = value.parse::<IpAddr>() {
        return Ok(DnsUpstreamDesired {
            address,
            port: zyri_model::DNS_DEFAULT_PORT,
            interface,
            mark: None,
        });
    }
    let address = value
        .parse::<std::net::SocketAddr>()
        .map_err(|_| invalid(format!("invalid DNS nameserver {value:?}")))?;
    Ok(DnsUpstreamDesired {
        address: address.ip(),
        port: address.port(),
        interface,
        mark: None,
    })
}

fn parse_prefix(value: &str) -> Result<zyri_model::IpPrefix, Error> {
    let (address, prefix) = value.split_once('/').unwrap_or((value, ""));
    let address = address
        .parse::<IpAddr>()
        .map_err(|_| invalid(format!("invalid IP prefix {value:?}")))?;
    let prefix_len = if prefix.is_empty() {
        if address.is_ipv4() { 32 } else { 128 }
    } else {
        prefix
            .parse::<u8>()
            .map_err(|_| invalid(format!("invalid IP prefix {value:?}")))?
    };
    zyri_model::IpPrefix::new(address, prefix_len)
}

fn parse_optional_address(value: &str) -> Result<Option<IpAddr>, Error> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    let address = value
        .parse::<IpAddr>()
        .map_err(|_| invalid(format!("invalid IP address {value:?}")))?;
    Ok((!address.is_unspecified()).then_some(address))
}

fn is_default_prefix(prefix: zyri_model::IpPrefix) -> bool {
    prefix.prefix_len == 0 && prefix.address.is_unspecified()
}

fn profile_identity(
    profile: &InterfaceProfile,
) -> (
    String,
    String,
    Option<String>,
    Option<NetworkInterfaceIdentifier>,
    Option<String>,
) {
    match &profile.selector {
        LinkSelector::Name(name) => (
            name.clone(),
            String::new(),
            (profile.id != *name).then(|| profile.id.clone()),
            None,
            None,
        ),
        LinkSelector::PermanentMac(mac) => (
            profile.id.clone(),
            String::new(),
            Some(profile.id.clone()),
            Some(NetworkInterfaceIdentifier::MacAddress),
            Some(mac.to_ascii_uppercase()),
        ),
        LinkSelector::SysfsPath(_) | LinkSelector::AlternativeName(_) => (
            profile.id.clone(),
            String::new(),
            Some(profile.id.clone()),
            None,
            None,
        ),
    }
}

fn ipv4_from_desired(profile: &InterfaceProfile) -> NetworkIpv4 {
    let addresses = profile
        .addresses
        .iter()
        .filter(|address| address.family() == IpFamily::Ipv4)
        .map(ip_addr_from_prefix)
        .collect::<Vec<_>>();
    let dhcp = profile.dhcp4.is_some();
    let enabled = dhcp || !addresses.is_empty();
    NetworkIpv4 {
        enabled: Some(enabled),
        dhcp: enabled.then_some(dhcp),
        addresses: (!addresses.is_empty()).then_some(addresses),
        auto_gateway: None,
        auto_dns: None,
        auto_dns_priority: None,
        auto_route_metric: profile
            .dhcp4
            .as_ref()
            .map(|dhcp| i64::from(dhcp.route_metric)),
    }
}

fn ipv6_from_desired(profile: &InterfaceProfile) -> NetworkIpv6 {
    let addresses = profile
        .addresses
        .iter()
        .filter(|address| address.family() == IpFamily::Ipv6)
        .map(ip_addr_from_prefix)
        .collect::<Vec<_>>();
    let enabled = profile.ipv6.is_some() || !addresses.is_empty();
    NetworkIpv6 {
        enabled: Some(enabled),
        dhcp: profile
            .ipv6
            .as_ref()
            .map(|ipv6| ipv6.dhcp6 != Dhcp6Mode::Off),
        autoconf: profile.ipv6.as_ref().map(|ipv6| ipv6.ra),
        addresses: (!addresses.is_empty()).then_some(addresses),
    }
}

fn ip_addr_from_prefix(prefix: &zyri_model::IpPrefix) -> NetworkIpAddr {
    NetworkIpAddr {
        ip: prefix.address,
        prefix_length: prefix.prefix_len,
        valid_life_time: None,
        preferred_life_time: None,
    }
}

fn route_from_desired(route: &StaticRoute) -> NetworkRoute {
    NetworkRoute {
        state: None,
        destination: Some(route.destination.map_or_else(
            || match route.family().expect("validated route family") {
                IpFamily::Ipv4 => "0.0.0.0/0".to_owned(),
                IpFamily::Ipv6 => "::/0".to_owned(),
            },
            |destination| destination.to_string(),
        )),
        next_hop_interface: Some(route.profile.clone()),
        next_hop_address: route.gateway.map(|gateway| gateway.to_string()),
        metric: route.metric.map(i64::from),
        table_id: Some(route.table),
        route_type: None,
        source: route.preferred_source.map(|source| source.to_string()),
    }
}

fn rule_from_desired(rule: &StaticRule) -> NetworkRouteRule {
    NetworkRouteRule {
        state: None,
        family: Some(match rule.family {
            IpFamily::Ipv4 => NetworkAddressFamily::Ipv4,
            IpFamily::Ipv6 => NetworkAddressFamily::Ipv6,
        }),
        source: rule.source.map(|source| source.to_string()),
        destination: rule
            .destination
            .map(|destination| destination.to_string()),
        priority: rule.priority.map(i64::from),
        table_id: Some(rule.table),
        fwmark: rule.fwmark,
        fwmask: rule.fwmask,
        action: None,
        iif: rule.iifname.clone(),
        suppress_prefix_length: None,
    }
}

fn dns_from_desired(resolver: &ResolverDesired) -> NetworkDnsClient {
    NetworkDnsClient {
        server: (!resolver.servers.is_empty()).then(|| {
            resolver.servers.iter().map(ToString::to_string).collect()
        }),
        search: (!resolver.search_domains.is_empty())
            .then(|| resolver.search_domains.clone()),
        options: (!resolver.options.is_empty())
            .then(|| resolver.options.clone()),
    }
}

fn dns_cache_from_desired(cache: &DnsCacheDesired) -> NetworkDnsCache {
    let mut fallback = NetworkDnsFallback::default();
    let mut groups = Vec::new();
    for group in &cache.groups {
        let nameservers = group
            .upstreams
            .iter()
            .map(dns_upstream_string)
            .collect::<Vec<_>>();
        if group.id == cache.default_group && group.domains.is_empty() {
            fallback.nameservers = nameservers;
        } else {
            groups.push(NetworkDnsGroup {
                name: group.id.clone(),
                domains: group.domains.clone(),
                nameservers,
                disable_ipv6: false,
                from_dhcp: false,
            });
        }
    }
    NetworkDnsCache {
        enabled: true,
        bind: cache.udp_bind.to_string(),
        max_cache_size: cache.max_entries,
        load_etc_hosts: true,
        auto_dns: true,
        fallback,
        doh: None,
        groups,
    }
}

fn dns_upstream_string(upstream: &DnsUpstreamDesired) -> String {
    let mut value = if upstream.port == zyri_model::DNS_DEFAULT_PORT {
        upstream.address.to_string()
    } else {
        format!("{}:{}", upstream.address, upstream.port)
    };
    if let Some(interface) = upstream.interface.as_deref() {
        value.push('%');
        value.push_str(interface);
    }
    value
}

impl Default for NetworkState {
    fn default() -> Self {
        Self::empty()
    }
}

/// Serialize a network state as YAML.
pub fn network_state_to_yaml(state: &NetworkState) -> Result<String, Error> {
    rmsd_yaml::to_string(state).map_err(|error| {
        Error::new(
            ErrorCode::Internal,
            format!("serialize running network state as YAML: {error}"),
            Retryability::Never,
        )
    })
}

impl NetworkState {
    /// Converts the public nipart-style state into Zyri's internal desired
    /// representation.
    pub fn to_desired(
        &self,
        snapshot: Option<&ObservedSnapshot>,
    ) -> Result<DesiredState, Error> {
        if self.version != NETWORK_STATE_VERSION {
            return Err(invalid(format!(
                "network state version {} is unsupported; expected {}",
                self.version, NETWORK_STATE_VERSION
            )));
        }
        let mut desired = DesiredState::empty();
        let mut profiles = BTreeMap::<String, InterfaceProfile>::new();
        let mut wifi_by_profile = BTreeMap::<String, WifiDesired>::new();

        let ordered_interfaces = self
            .interfaces
            .iter()
            .filter(|interface| {
                interface.iface_type != NetworkInterfaceType::WifiCfg
            })
            .chain(self.interfaces.iter().filter(|interface| {
                interface.iface_type == NetworkInterfaceType::WifiCfg
            }));
        for interface in ordered_interfaces {
            if matches!(
                interface.state,
                NetworkInterfaceState::Absent
                    | NetworkInterfaceState::Ignore
                    | NetworkInterfaceState::UpIgnore
                    | NetworkInterfaceState::DownIgnore
            ) {
                continue;
            }
            if interface.iface_type == NetworkInterfaceType::WifiCfg {
                let (profile_id, base_iface) =
                    wifi_cfg_profile(interface, &profiles, snapshot)?;
                let new_profile = InterfaceProfile {
                    id: profile_id.clone(),
                    selector: base_iface.clone(),
                    kind: InterfaceKind::Wifi,
                    up: interface.state == NetworkInterfaceState::Up,
                    auto_connect: auto_connect(interface),
                    mtu: mtu_value(interface.mtu)?,
                    mac_address: None,
                    addresses: static_addresses(interface)?,
                    dhcp4: dhcp4(interface),
                    ipv6: ipv6(interface),
                };
                let profile =
                    profiles.entry(profile_id.clone()).or_insert(new_profile);
                profile.up |= interface.state == NetworkInterfaceState::Up;
                add_wifi_network(
                    &mut wifi_by_profile,
                    &profile_id,
                    interface,
                    &profile_id,
                )?;
                continue;
            }
            let profile_id = interface
                .profile_name
                .clone()
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| interface.name.clone());
            let selector = match interface.identifier {
                Some(NetworkInterfaceIdentifier::MacAddress) => interface
                    .mac_address
                    .as_deref()
                    .map(|value| LinkSelector::PermanentMac(value.to_owned()))
                    .unwrap_or_else(|| {
                        LinkSelector::Name(interface.name.clone())
                    }),
                Some(NetworkInterfaceIdentifier::Name) | None => {
                    let name = if interface.kernel_iface_name.is_empty() {
                        interface.name.as_str()
                    } else {
                        interface.kernel_iface_name.as_str()
                    };
                    LinkSelector::Name(name.to_owned())
                }
            };
            let kind = match interface.iface_type {
                NetworkInterfaceType::Loopback => InterfaceKind::Loopback,
                NetworkInterfaceType::WifiPhy => InterfaceKind::Wifi,
                NetworkInterfaceType::Ethernet => InterfaceKind::Ethernet,
                unsupported => {
                    return Err(Error::new(
                        ErrorCode::UnsupportedCapability,
                        format!(
                            "interface type {unsupported:?} is not supported \
                             by Zyri apply"
                        ),
                        Retryability::Never,
                    ));
                }
            };
            let profile = InterfaceProfile {
                id: profile_id.clone(),
                selector,
                kind,
                up: interface.state == NetworkInterfaceState::Up,
                auto_connect: auto_connect(interface),
                mtu: mtu_value(interface.mtu)?,
                mac_address: interface.mac_address.clone(),
                addresses: static_addresses(interface)?,
                dhcp4: dhcp4(interface),
                ipv6: ipv6(interface),
            };
            profiles.insert(profile_id.clone(), profile);
            if interface.iface_type == NetworkInterfaceType::WifiPhy {
                add_wifi_network(
                    &mut wifi_by_profile,
                    &profile_id,
                    interface,
                    &interface.name,
                )?;
            }
        }

        desired.profiles = profiles.into_values().collect();
        desired.wifi = wifi_by_profile.into_values().collect();
        desired.routes = desired_routes(&self.routes, &profile_aliases(self))?;
        desired.rules = desired_rules(self.route_rules.as_ref())?;
        if let Some(dns) = &self.dns_resolver {
            desired.resolver = dns.config.as_ref().map(desired_resolver);
            desired.cache = match &dns.cache {
                Some(cache) => desired_dns_cache(cache)?,
                None => None,
            };
        }
        desired.validate()?;
        Ok(desired)
    }

    /// Converts Zyri's internal durable desired state into the public
    /// nipart-style state.
    #[must_use]
    pub fn from_desired(desired: &DesiredState) -> Self {
        let mut interfaces = Vec::new();
        let wifi = desired
            .wifi
            .iter()
            .map(|wifi| (wifi.profile.as_str(), wifi))
            .collect::<BTreeMap<_, _>>();
        for profile in &desired.profiles {
            let (name, kernel_iface_name, profile_name, identifier, mac) =
                profile_identity(profile);
            let wifi_desired = wifi.get(profile.id.as_str()).copied();
            let primary = wifi_desired.and_then(|wifi| {
                wifi.networks.iter().max_by_key(|network| network.priority)
            });
            let wifi_config = primary.map(|network| NetworkWifiConfig {
                ssid: network.ssid.clone(),
                state: None,
                auth_type: None,
                bssid: network.bssid.as_deref().map(str::to_ascii_uppercase),
                password: network.password.clone(),
                hidden: network.hidden,
                base_iface: (profile.kind == InterfaceKind::Wifi)
                    .then(|| name.clone()),
                generation: None,
                frequency_mhz: None,
                rx_bitrate_mb: None,
                tx_bitrate_mb: None,
                signal_dbm: None,
                signal_percent: None,
            });
            interfaces.push(NetworkInterface {
                name: name.clone(),
                kernel_iface_name,
                profile_name,
                iface_type: match profile.kind {
                    InterfaceKind::Loopback => NetworkInterfaceType::Loopback,
                    InterfaceKind::Ethernet => NetworkInterfaceType::Ethernet,
                    InterfaceKind::Wifi => NetworkInterfaceType::WifiPhy,
                },
                identifier,
                state: if profile.up {
                    NetworkInterfaceState::Up
                } else {
                    NetworkInterfaceState::Down
                },
                auto_connect: Some(NetworkAutoConnect::Bool(
                    profile.auto_connect,
                )),
                link_state: None,
                mtu: profile.mtu.map(u64::from),
                mac_address: mac,
                permanent_mac_address: None,
                ipv4: Some(ipv4_from_desired(profile)),
                ipv6: Some(ipv6_from_desired(profile)),
                wifi: wifi_config,
            });
            if let Some(wifi) = wifi_desired {
                for network in wifi
                    .networks
                    .iter()
                    .filter(|network| Some(*network) != primary)
                {
                    interfaces.push(NetworkInterface {
                        name: network.ssid.clone(),
                        kernel_iface_name: String::new(),
                        profile_name: None,
                        iface_type: NetworkInterfaceType::WifiCfg,
                        identifier: None,
                        state: if profile.up {
                            NetworkInterfaceState::Up
                        } else {
                            NetworkInterfaceState::Down
                        },
                        auto_connect: Some(NetworkAutoConnect::Bool(
                            profile.auto_connect,
                        )),
                        link_state: None,
                        mtu: None,
                        mac_address: None,
                        permanent_mac_address: None,
                        ipv4: None,
                        ipv6: None,
                        wifi: Some(NetworkWifiConfig {
                            ssid: network.ssid.clone(),
                            state: None,
                            auth_type: None,
                            bssid: network
                                .bssid
                                .as_deref()
                                .map(str::to_ascii_uppercase),
                            password: network.password.clone(),
                            hidden: network.hidden,
                            base_iface: Some(name.clone()),
                            generation: None,
                            frequency_mhz: None,
                            rx_bitrate_mb: None,
                            tx_bitrate_mb: None,
                            signal_dbm: None,
                            signal_percent: None,
                        }),
                    });
                }
            }
        }
        interfaces.sort_by(|left, right| left.name.cmp(&right.name));
        let routes = desired
            .routes
            .iter()
            .map(route_from_desired)
            .collect::<Vec<_>>();
        let rules = desired
            .rules
            .iter()
            .map(rule_from_desired)
            .collect::<Vec<_>>();
        let route_rules = (!rules.is_empty()).then_some(NetworkRouteRules {
            config: Some(rules),
        });
        let dns_resolver = (desired.resolver.is_some()
            || desired.cache.is_some())
        .then(|| NetworkDnsResolver {
            running: None,
            config: desired.resolver.as_ref().map(dns_from_desired),
            cache: desired.cache.as_ref().map(dns_cache_from_desired),
        });
        Self {
            version: NETWORK_STATE_VERSION,
            description: None,
            routes: NetworkRoutes {
                running: None,
                config: (!routes.is_empty()).then_some(routes),
            },
            route_rules,
            dns_resolver,
            interfaces,
        }
    }
}

/// nipart `routes` section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkRoutes {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub running: Option<Vec<NetworkRoute>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<Vec<NetworkRoute>>,
}

/// nipart `route-rules` section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkRouteRules {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<Vec<NetworkRouteRule>>,
}

/// nipart `dns-resolver` section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkDnsResolver {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub running: Option<NetworkDnsClient>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<NetworkDnsClient>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache: Option<NetworkDnsCache>,
}

/// nipart DNS cache configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkDnsCache {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_dns_bind")]
    pub bind: String,
    #[serde(default = "default_dns_cache_size")]
    pub max_cache_size: usize,
    #[serde(default = "default_true")]
    pub load_etc_hosts: bool,
    #[serde(default = "default_true")]
    pub auto_dns: bool,
    #[serde(default)]
    pub fallback: NetworkDnsFallback,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doh: Option<NetworkDnsDoh>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<NetworkDnsGroup>,
}

/// nipart DNS fallback upstreams.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkDnsFallback {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nameservers: Vec<String>,
    #[serde(default)]
    pub disable_ipv6: bool,
}

/// nipart DoH bootstrap nameservers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkDnsDoh {
    #[serde(default)]
    pub nameservers: Vec<IpAddr>,
    #[serde(default)]
    pub disable_ipv6: bool,
}

/// nipart DNS cache suffix group.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkDnsGroup {
    pub name: String,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub nameservers: Vec<String>,
    #[serde(default)]
    pub disable_ipv6: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub from_dhcp: bool,
}

fn default_dns_bind() -> String {
    "127.0.0.1:53".to_owned()
}

const fn default_dns_cache_size() -> usize {
    4096
}

const fn default_true() -> bool {
    true
}

/// Resolver-file content in nipart's `dns-resolver` schema.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkDnsClient {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub options: Option<Vec<String>>,
}

/// nipart interface schema used for the running state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkInterface {
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kernel_iface_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_name: Option<String>,
    #[serde(rename = "type")]
    pub iface_type: NetworkInterfaceType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifier: Option<NetworkInterfaceIdentifier>,
    pub state: NetworkInterfaceState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_connect: Option<NetworkAutoConnect>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_state: Option<NetworkLinkState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permanent_mac_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<NetworkIpv4>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<NetworkIpv6>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wifi: Option<NetworkWifiConfig>,
}

/// nipart interface type values emitted by Zyri.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkInterfaceType {
    Bond,
    Dummy,
    Ethernet,
    #[serde(rename = "ipvlan")]
    IpVlan,
    LinuxBridge,
    Loopback,
    #[serde(rename = "macsec")]
    MacSec,
    Tun,
    Veth,
    Vlan,
    Vrf,
    Vxlan,
    WifiPhy,
    WifiCfg,
    Wireguard,
}

/// nipart interface matching identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkInterfaceIdentifier {
    Name,
    MacAddress,
}

/// nipart `auto-connect` value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum NetworkAutoConnect {
    Bool(bool),
    Wifi {
        wifi: String,
    },
    WifiNot {
        #[serde(rename = "wifi-not")]
        wifi_not: String,
    },
}

/// nipart interface administrative state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkInterfaceState {
    Up,
    Down,
    Absent,
    Ignore,
    UpIgnore,
    DownIgnore,
}

/// nipart `link-state` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkLinkState {
    Up,
    Dormant,
    Down,
    LowerLayerDown,
    Testing,
    Unknown,
}

/// nipart IPv4 interface configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkIpv4 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dhcp: Option<bool>,
    #[serde(
        default,
        rename = "address",
        skip_serializing_if = "Option::is_none"
    )]
    pub addresses: Option<Vec<NetworkIpAddr>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_gateway: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_dns: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_dns_priority: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_route_metric: Option<i64>,
}

/// nipart IPv6 interface configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkIpv6 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dhcp: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autoconf: Option<bool>,
    #[serde(
        default,
        rename = "address",
        skip_serializing_if = "Option::is_none"
    )]
    pub addresses: Option<Vec<NetworkIpAddr>>,
}

/// nipart IP address entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkIpAddr {
    pub ip: IpAddr,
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

/// nipart running route entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkRoute {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<NetworkRouteState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_hop_interface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_hop_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_type: Option<NetworkRouteType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

/// nipart desired route state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkRouteState {
    Absent,
    Ignore,
    Saved,
}

/// nipart non-unicast route types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkRouteType {
    Blackhole,
    Unreachable,
    Prohibit,
}

/// nipart running route-rule entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkRouteRule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<NetworkRouteState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<NetworkAddressFamily>,
    #[serde(
        default,
        rename = "ip-from",
        skip_serializing_if = "Option::is_none"
    )]
    pub source: Option<String>,
    #[serde(
        default,
        rename = "ip-to",
        skip_serializing_if = "Option::is_none"
    )]
    pub destination: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<i64>,
    #[serde(
        default,
        rename = "route-table",
        skip_serializing_if = "Option::is_none"
    )]
    pub table_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fwmark: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fwmask: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<NetworkRouteRuleAction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iif: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suppress_prefix_length: Option<u32>,
}

/// nipart address family for route rules.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkAddressFamily {
    Ipv4,
    Ipv6,
}

/// nipart route-rule action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkRouteRuleAction {
    Blackhole,
    Unreachable,
    Prohibit,
}

/// nipart query-only Wi-Fi state values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkWifiState {
    Disconnected,
    Scanning,
    Connecting,
    Completed,
    Unknown,
}

/// nipart simplified Wi-Fi authentication type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetworkWifiAuthType {
    #[serde(rename = "OPEN")]
    Open,
    #[serde(rename = "WPA2-PSK")]
    Wpa2Psk,
    #[serde(rename = "WPA3-PSK")]
    Wpa3Psk,
    #[serde(rename = "unknown")]
    Unknown,
}

/// Wi-Fi details attached to one `wifi-phy` interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkWifiConfig {
    #[serde(default)]
    pub ssid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<NetworkWifiState>,
    #[serde(
        default,
        rename = "auth-type",
        skip_serializing_if = "Option::is_none"
    )]
    pub auth_type: Option<NetworkWifiAuthType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bssid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hidden: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_iface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frequency_mhz: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rx_bitrate_mb: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_bitrate_mb: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal_dbm: Option<i16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal_percent: Option<u8>,
}

fn interface_from_observed(
    link: &ObservedLink,
    snapshot: &ObservedSnapshot,
    wifi_links: &BTreeMap<&str, &crate::WifiLinkStatus>,
) -> NetworkInterface {
    let iface_type = if link.wifi_phy.is_some() {
        NetworkInterfaceType::WifiPhy
    } else {
        match link.kind.as_deref() {
            _ if link.name == "lo" => NetworkInterfaceType::Loopback,
            Some("bond") => NetworkInterfaceType::Bond,
            Some("bridge") => NetworkInterfaceType::LinuxBridge,
            Some("dummy") => NetworkInterfaceType::Dummy,
            Some("ipvlan") => NetworkInterfaceType::IpVlan,
            Some("macsec") => NetworkInterfaceType::MacSec,
            Some("tun") => NetworkInterfaceType::Tun,
            Some("veth") => NetworkInterfaceType::Veth,
            Some("vlan") => NetworkInterfaceType::Vlan,
            Some("vrf") => NetworkInterfaceType::Vrf,
            Some("vxlan") => NetworkInterfaceType::Vxlan,
            Some("wireguard") => NetworkInterfaceType::Wireguard,
            _ => NetworkInterfaceType::Ethernet,
        }
    };
    let wifi = wifi_links.get(link.name.as_str()).and_then(|wifi_link| {
        wifi_link
            .observed
            .as_ref()
            .map(|observed| NetworkWifiConfig {
                ssid: observed.ssid.clone(),
                state: Some(wifi_state(wifi_link.state)),
                auth_type: Some(wifi_auth_type(observed.security)),
                bssid: (!observed.bssid.is_empty())
                    .then(|| observed.bssid.to_ascii_uppercase()),
                password: None,
                hidden: false,
                base_iface: None,
                generation: None,
                frequency_mhz: observed.frequency_mhz,
                rx_bitrate_mb: None,
                tx_bitrate_mb: None,
                signal_dbm: observed
                    .signal_dbm
                    .and_then(|value| i16::try_from(value).ok()),
                signal_percent: observed
                    .signal_dbm
                    .and_then(|value| i16::try_from(value).ok())
                    .map(wifi_signal_percent),
            })
    });
    NetworkInterface {
        name: link.name.clone(),
        kernel_iface_name: String::new(),
        profile_name: None,
        iface_type,
        identifier: None,
        state: if link.admin_up {
            NetworkInterfaceState::Up
        } else {
            NetworkInterfaceState::Down
        },
        auto_connect: None,
        link_state: Some(link_state(&link.oper_state)),
        mtu: link.mtu.map(u64::from),
        mac_address: link.hardware_address.as_deref().map(uppercase_mac),
        permanent_mac_address: link.permanent_mac.as_deref().map(uppercase_mac),
        ipv4: Some(ipv4_from_observed(link.id, &snapshot.addresses)),
        ipv6: Some(ipv6_from_observed(link.id, &snapshot.addresses)),
        wifi,
    }
}

fn ipv4_from_observed(
    link: LinkId,
    addresses: &[ObservedAddress],
) -> NetworkIpv4 {
    let addresses = addresses
        .iter()
        .filter(|address| {
            address.link == link && address.family == IpFamily::Ipv4
        })
        .map(ip_addr_from_observed)
        .collect::<Vec<_>>();
    if addresses.is_empty() {
        return NetworkIpv4 {
            enabled: Some(false),
            dhcp: None,
            addresses: None,
            auto_gateway: None,
            auto_dns: None,
            auto_dns_priority: None,
            auto_route_metric: None,
        };
    }
    NetworkIpv4 {
        enabled: Some(true),
        dhcp: Some(
            addresses
                .iter()
                .any(|address| address.valid_life_time.is_some()),
        ),
        addresses: Some(addresses),
        auto_gateway: None,
        auto_dns: None,
        auto_dns_priority: None,
        auto_route_metric: None,
    }
}

fn ipv6_from_observed(
    link: LinkId,
    addresses: &[ObservedAddress],
) -> NetworkIpv6 {
    let observed = addresses
        .iter()
        .filter(|address| {
            address.link == link && address.family == IpFamily::Ipv6
        })
        .collect::<Vec<_>>();
    let addresses = observed
        .iter()
        .map(|address| ip_addr_from_observed(address))
        .collect::<Vec<_>>();
    if addresses.is_empty() {
        return NetworkIpv6 {
            enabled: Some(false),
            dhcp: None,
            autoconf: None,
            addresses: None,
        };
    }
    let dynamic = observed.iter().filter(|address| {
        address
            .valid_lifetime_seconds
            .is_some_and(|value| value != u32::MAX)
    });
    let mut dhcp = false;
    let mut autoconf = false;
    for address in dynamic {
        if address.prefix_len == 128 {
            dhcp = true;
        } else {
            autoconf = true;
        }
    }
    NetworkIpv6 {
        enabled: Some(true),
        dhcp: Some(dhcp),
        autoconf: Some(autoconf),
        addresses: Some(addresses),
    }
}

fn ip_addr_from_observed(address: &ObservedAddress) -> NetworkIpAddr {
    NetworkIpAddr {
        ip: address.address,
        prefix_length: address.prefix_len,
        valid_life_time: address
            .valid_lifetime_seconds
            .filter(|value| *value != u32::MAX)
            .map(|value| format!("{value}sec")),
        preferred_life_time: address
            .preferred_lifetime_seconds
            .filter(|value| *value != u32::MAX)
            .map(|value| format!("{value}sec")),
    }
}

fn route_from_observed(
    route: &ObservedRoute,
    links: &BTreeMap<LinkId, &ObservedLink>,
) -> Option<NetworkRoute> {
    if route.id.table == 255
        || !matches!(route.scope.as_str(), "universe" | "link")
        || !matches!(
            route.protocol.as_str(),
            "kernel"
                | "boot"
                | "static"
                | "ra"
                | "dhcp"
                | "mrouted"
                | "keepalived"
                | "babel"
        )
    {
        return None;
    }
    let route_type = match route.kind.as_str() {
        "unicast" => None,
        "blackhole" => Some(NetworkRouteType::Blackhole),
        "unreachable" => Some(NetworkRouteType::Unreachable),
        "prohibit" => Some(NetworkRouteType::Prohibit),
        _ => return None,
    };
    let next_hop_interface = route
        .output_link
        .and_then(|link| links.get(&link).map(|link| link.name.clone()));
    if route_type.is_none() && next_hop_interface.is_none() {
        return None;
    }
    let empty_next_hop = match route.id.family {
        IpFamily::Ipv4 => "0.0.0.0",
        IpFamily::Ipv6 => "::",
    };
    Some(NetworkRoute {
        state: None,
        destination: Some(route.destination.map_or_else(
            || match route.id.family {
                IpFamily::Ipv4 => "0.0.0.0/0".to_owned(),
                IpFamily::Ipv6 => "::/0".to_owned(),
            },
            |destination| destination.to_string(),
        )),
        next_hop_interface,
        next_hop_address: route_type.is_none().then(|| {
            route.gateway.map_or_else(
                || empty_next_hop.to_owned(),
                |gateway| gateway.to_string(),
            )
        }),
        metric: route.id.priority.map(i64::from),
        table_id: Some(route.id.table),
        route_type,
        source: route.source.map(|source| source.to_string()),
    })
}

fn rule_from_observed(rule: &zyri_model::ObservedRule) -> NetworkRouteRule {
    NetworkRouteRule {
        state: None,
        family: Some(match rule.id.family {
            IpFamily::Ipv4 => NetworkAddressFamily::Ipv4,
            IpFamily::Ipv6 => NetworkAddressFamily::Ipv6,
        }),
        source: rule.source.map(|source| source.to_string()),
        destination: rule
            .destination
            .map(|destination| destination.to_string()),
        priority: rule.id.priority.map(i64::from),
        table_id: Some(rule.id.table),
        fwmark: rule.fwmark,
        fwmask: rule.fwmask,
        action: match rule.action.as_str() {
            "blackhole" => Some(NetworkRouteRuleAction::Blackhole),
            "unreachable" => Some(NetworkRouteRuleAction::Unreachable),
            "prohibit" => Some(NetworkRouteRuleAction::Prohibit),
            _ => None,
        },
        iif: rule.iifname.clone(),
        suppress_prefix_length: None,
    }
}

fn link_state(oper_state: &str) -> NetworkLinkState {
    match oper_state.trim().to_ascii_lowercase().as_str() {
        "up" => NetworkLinkState::Up,
        "dormant" => NetworkLinkState::Dormant,
        "down" => NetworkLinkState::Down,
        "lowerlayerdown" | "lower-layer-down" => {
            NetworkLinkState::LowerLayerDown
        }
        "testing" => NetworkLinkState::Testing,
        _ => NetworkLinkState::Unknown,
    }
}

fn uppercase_mac(value: &str) -> String {
    value.to_ascii_uppercase()
}

fn wifi_state(state: WifiLinkState) -> NetworkWifiState {
    match state {
        WifiLinkState::Online
        | WifiLinkState::Verifying
        | WifiLinkState::AddressConfiguration => NetworkWifiState::Completed,
        WifiLinkState::Associating | WifiLinkState::Authenticating => {
            NetworkWifiState::Connecting
        }
        WifiLinkState::Scanning | WifiLinkState::Reconnecting => {
            NetworkWifiState::Scanning
        }
        WifiLinkState::Disabled
        | WifiLinkState::Degraded
        | WifiLinkState::Blocked => NetworkWifiState::Disconnected,
    }
}

fn wifi_auth_type(security: WifiSecurity) -> NetworkWifiAuthType {
    match security {
        WifiSecurity::Open => NetworkWifiAuthType::Open,
        WifiSecurity::Wpa2Psk => NetworkWifiAuthType::Wpa2Psk,
        WifiSecurity::Wpa3Psk => NetworkWifiAuthType::Wpa3Psk,
    }
}

/// Returns nipart's signal percentage for one dBm value.
#[must_use]
pub fn wifi_signal_percent(dbm: i16) -> u8 {
    let dbm = dbm.clamp(-100, -50);
    (100.0 * f64::from(-100 - dbm) / 50.0) as u8
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use zyri_model::{
        AddressId, DESIRED_STATE_VERSION, DesiredState, InterfaceKind,
        InterfaceProfile, IpFamily, IpPrefix, LinkId, LinkIncarnation,
        LinkSelector, LinkUdevState, NetworkNamespaceId, ObservationCounts,
        ObservedAddress, ObservedLink, ObservedRoute, ObservedSnapshot,
        RouteId, StaticRoute, StaticRule, UdevState,
    };

    use super::{NetworkState, network_state_to_yaml};
    use crate::WifiStatus;

    #[test]
    fn running_state_uses_nipart_schema_names() {
        let namespace = NetworkNamespaceId::new(1, 2);
        let link = LinkId::new(namespace, 7, LinkIncarnation::new(3));
        let address = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let snapshot = ObservedSnapshot {
            generation: 1,
            captured_at_unix_ms: 1,
            network_namespace: namespace,
            links: vec![ObservedLink {
                id: link,
                name: "eth0".to_owned(),
                alternative_names: Vec::new(),
                kind: Some("ethernet".to_owned()),
                mtu: Some(1500),
                hardware_address: Some("02:00:00:00:00:01".to_owned()),
                permanent_mac: Some("02:00:00:00:00:01".to_owned()),
                sysfs_path: None,
                admin_up: true,
                carrier: true,
                running: true,
                oper_state: "UP".to_owned(),
                udev: LinkUdevState {
                    state: UdevState::Ready,
                    identity: None,
                    initialized_usec: None,
                },
                wifi_phy: None,
                address_network_key: None,
                phy_authorized: true,
            }],
            addresses: vec![ObservedAddress {
                id: AddressId {
                    link,
                    address,
                    prefix_len: 24,
                },
                link,
                family: IpFamily::Ipv4,
                address,
                prefix_len: 24,
                scope: "universe".to_owned(),
                flags: 0,
                label: None,
                preferred_lifetime_seconds: Some(u32::MAX),
                valid_lifetime_seconds: Some(u32::MAX),
            }],
            routes: vec![ObservedRoute {
                id: RouteId {
                    network_namespace: namespace,
                    family: IpFamily::Ipv4,
                    destination: None,
                    table: 254,
                    priority: Some(100),
                },
                destination: None,
                gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
                source: None,
                output_link: Some(link),
                protocol: "dhcp".to_owned(),
                scope: "universe".to_owned(),
                kind: "unicast".to_owned(),
                flags: 0,
                lifetime_seconds: None,
            }],
            rules: Vec::new(),
            wifi_phys: Vec::new(),
            counts: ObservationCounts::default(),
            truncated: Vec::new(),
            warnings: Vec::new(),
        };
        let state =
            NetworkState::from_observed(&snapshot, &WifiStatus::default());
        let yaml = network_state_to_yaml(&state).expect("serialize state");
        assert!(yaml.contains("version: 1\n"), "{yaml}");
        assert!(yaml.contains("type: ethernet\n"), "{yaml}");
        assert!(yaml.contains("state: up\n"), "{yaml}");
        assert!(yaml.contains("link-state: up\n"), "{yaml}");
        assert!(yaml.contains("mac-address: 02:00:00:00:00:01\n"), "{yaml}");
        assert!(yaml.contains("prefix-length: 24\n"), "{yaml}");
        assert!(yaml.contains("next-hop-interface: eth0\n"), "{yaml}");
        assert!(yaml.contains("next-hop-address: 192.0.2.1\n"), "{yaml}");
        assert!(yaml.contains("table-id: 254\n"), "{yaml}");
    }

    #[test]
    fn desired_state_round_trips_through_nipart_yaml() {
        let address =
            IpPrefix::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 24)
                .expect("address");
        let destination =
            IpPrefix::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)), 24)
                .expect("destination");
        let desired = DesiredState {
            version: DESIRED_STATE_VERSION,
            profiles: vec![InterfaceProfile {
                id: "loopback".to_owned(),
                selector: LinkSelector::Name("lo".to_owned()),
                kind: InterfaceKind::Loopback,
                up: true,
                auto_connect: false,
                mtu: None,
                mac_address: None,
                addresses: vec![address],
                dhcp4: None,
                ipv6: None,
            }],
            wifi: Vec::new(),
            routes: vec![StaticRoute {
                profile: "loopback".to_owned(),
                destination: Some(destination),
                gateway: None,
                preferred_source: None,
                table: 100,
                metric: Some(42),
            }],
            rules: vec![StaticRule {
                profile: None,
                family: IpFamily::Ipv4,
                priority: Some(4242),
                table: 100,
                source: Some(destination),
                destination: None,
                iifname: None,
                oifname: None,
                fwmark: None,
                fwmask: None,
            }],
            resolver: None,
            cache: None,
        };
        let state = NetworkState::from_desired(&desired);
        let yaml = network_state_to_yaml(&state).expect("serialize desired");
        assert!(yaml.contains("routes:\n  config:\n"), "{yaml}");
        assert!(yaml.contains("route-rules:\n  config:\n"), "{yaml}");
        let parsed: NetworkState =
            crate::from_yaml(yaml.as_bytes()).expect("parse desired YAML");
        let decoded = parsed.to_desired(None).expect("decode desired");
        assert_eq!(decoded, desired);

        let empty = NetworkState::from_desired(&DesiredState::empty());
        let empty_yaml =
            network_state_to_yaml(&empty).expect("serialize empty state");
        assert!(empty_yaml.contains("version: 1\n"), "{empty_yaml}");
        assert!(empty_yaml.contains("interfaces: []\n"), "{empty_yaml}");
    }
}
