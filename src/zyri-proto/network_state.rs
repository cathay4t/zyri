//! Running network state using the nipart network-state schema.

use std::{collections::BTreeMap, net::IpAddr};

use serde::{Deserialize, Serialize};
use zyri_model::{
    IpFamily, LinkId, ObservedAddress, ObservedLink, ObservedRoute,
    ObservedSnapshot, WifiLinkState, WifiSecurity,
};

use crate::{Error, ErrorCode, Retryability, WifiStatus};

/// Network-state schema version emitted by `zyri show`.
pub const NETWORK_STATE_VERSION: u32 = 1;

/// Running network state compatible with nipart's version 1 YAML schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkState {
    #[serde(default = "network_state_version")]
    pub version: u32,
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
            routes: NetworkRoutes {
                running: Some(running),
            },
            route_rules,
            dns_resolver: None,
            interfaces,
        }
    }
}

/// Serialize a running network state as YAML.
pub fn network_state_to_yaml(state: &NetworkState) -> Result<String, Error> {
    rmsd_yaml::to_string(state).map_err(|error| {
        Error::new(
            ErrorCode::Internal,
            format!("serialize running network state as YAML: {error}"),
            Retryability::Never,
        )
    })
}

/// nipart `routes` section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkRoutes {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub running: Option<Vec<NetworkRoute>>,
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
    #[serde(rename = "type")]
    pub iface_type: NetworkInterfaceType,
    pub state: NetworkInterfaceState,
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
    Wireguard,
}

/// nipart interface administrative state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkInterfaceState {
    Up,
    Down,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_life_time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_life_time: Option<String>,
}

/// nipart running route entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkRoute {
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
    pub frequency_mhz: Option<u32>,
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
                frequency_mhz: observed.frequency_mhz,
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
        iface_type,
        state: if link.admin_up {
            NetworkInterfaceState::Up
        } else {
            NetworkInterfaceState::Down
        },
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
        AddressId, IpFamily, LinkId, LinkIncarnation, LinkUdevState,
        NetworkNamespaceId, ObservationCounts, ObservedAddress, ObservedLink,
        ObservedRoute, ObservedSnapshot, RouteId, UdevState,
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
}
