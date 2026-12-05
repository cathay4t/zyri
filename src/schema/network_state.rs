// SPDX-License-Identifier: Apache-2.0

//! Public version 1 YAML network-state schema.

use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
};

use serde::{Deserialize, Serialize};
use zyri::{
    BondMode as ZyriBondMode, BondOptions, BridgeOptions,
    DesiredState as ZyriDesiredState, Dhcp4Config, Dhcp6Mode, DnsCacheDesired,
    DnsGroupDesired, DnsUpstreamDesired, Error, ErrorCode, InterfaceKind,
    InterfaceProfile, IpFamily, Ipv6Config, LinkId, LinkSelector,
    ObservedAddress, ObservedLink, ObservedRoute, ObservedSnapshot,
    ResolverDesired, Retryability, StaticRoute, StaticRule, VirtualLinkConfig,
    VirtualLinkDesired, WifiDesired, WifiLinkState, WifiObserved, WifiProfile,
    WifiSecurity,
};

/// Network-state schema version emitted and accepted by Zyri.
pub const NETWORK_STATE_VERSION: u32 = 1;

/// Minimal Wi-Fi observation used when rendering the running state.
#[derive(Debug, Clone, Copy)]
pub struct WifiLinkView<'a> {
    pub interface: &'a str,
    pub state: WifiLinkState,
    pub observed: Option<&'a WifiObserved>,
}

/// Public version 1 network-state document.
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
    /// Converts one observed snapshot and its Wi-Fi overlay into the public
    /// running-state schema.
    #[must_use]
    pub fn from_observed(
        snapshot: &ObservedSnapshot,
        wifi: &[WifiLinkView<'_>],
    ) -> Self {
        let links = snapshot
            .links
            .iter()
            .map(|link| (link.id, link))
            .collect::<BTreeMap<_, _>>();
        let wifi_links = wifi
            .iter()
            .map(|link| (link.interface, link))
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
) -> Result<Vec<zyri::IpPrefix>, Error> {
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
            zyri::IpPrefix::new(address.ip, address.prefix_length)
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
        .unwrap_or(zyri::DHCP4_DEFAULT_ROUTE_METRIC);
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
        if let Some((profile_id, profile)) = profiles.get_key_value(base) {
            return Ok((profile_id.clone(), profile.selector.clone()));
        }
        if let Some(profile) = profiles.values().find(|profile| {
            profile.id == base
                || matches!(
                    &profile.selector,
                    LinkSelector::Name(name) if name == base
                )
        }) {
            return Ok((profile.id.clone(), profile.selector.clone()));
        }
        return Ok((base.to_owned(), LinkSelector::Name(base.to_owned())));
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
    desired.enabled |=
        !matches!(wifi.state, Some(NetworkWifiState::Disconnected));
    let priority = desired
        .networks
        .iter()
        .filter(|network| network.ssid != wifi.ssid)
        .map(|network| network.priority)
        .max()
        .unwrap_or(0)
        .saturating_add(1);
    desired.networks.retain(|network| network.ssid != wifi.ssid);
    let security = match wifi.auth_type {
        Some(NetworkWifiAuthType::Open) => WifiSecurity::Open,
        Some(NetworkWifiAuthType::Wpa3Psk) => WifiSecurity::Wpa3Psk,
        Some(NetworkWifiAuthType::Wpa2Psk)
        | Some(NetworkWifiAuthType::Unknown)
        | None => {
            if wifi.password.is_some() {
                WifiSecurity::Wpa2Psk
            } else {
                WifiSecurity::Open
            }
        }
    };
    desired.networks.push(WifiProfile {
        ssid: wifi.ssid.clone(),
        security,
        password: wifi.password.clone(),
        priority,
        bssid: wifi.bssid.clone(),
        hidden: wifi.hidden,
        roaming: true,
        roaming_threshold_dbm: zyri::WIFI_DEFAULT_ROAM_THRESHOLD_DBM,
    });
    Ok(())
}

fn remap_parent(
    config: &mut VirtualLinkConfig,
    aliases: &BTreeMap<String, String>,
) {
    let parent = match config {
        VirtualLinkConfig::Vlan { parent, .. }
        | VirtualLinkConfig::IpVlan { parent, .. }
        | VirtualLinkConfig::Vxlan { parent, .. } => Some(parent),
        _ => None,
    };
    if let Some(parent) = parent
        && let Some(profile) = aliases.get(parent.as_str())
    {
        *parent = profile.clone();
    }
}

fn bond_mode(mode: NetworkBondMode) -> ZyriBondMode {
    match mode {
        NetworkBondMode::BalanceRr => ZyriBondMode::BalanceRr,
        NetworkBondMode::ActiveBackup => ZyriBondMode::ActiveBackup,
        NetworkBondMode::BalanceXor => ZyriBondMode::BalanceXor,
        NetworkBondMode::Broadcast => ZyriBondMode::Broadcast,
        NetworkBondMode::Lacp => ZyriBondMode::Lacp,
        NetworkBondMode::BalanceTlb => ZyriBondMode::BalanceTlb,
        NetworkBondMode::BalanceAlb => ZyriBondMode::BalanceAlb,
    }
}

fn ipc_bond_mode(mode: ZyriBondMode) -> NetworkBondMode {
    match mode {
        ZyriBondMode::BalanceRr => NetworkBondMode::BalanceRr,
        ZyriBondMode::ActiveBackup => NetworkBondMode::ActiveBackup,
        ZyriBondMode::BalanceXor => NetworkBondMode::BalanceXor,
        ZyriBondMode::Broadcast => NetworkBondMode::Broadcast,
        ZyriBondMode::Lacp => NetworkBondMode::Lacp,
        ZyriBondMode::BalanceTlb => NetworkBondMode::BalanceTlb,
        ZyriBondMode::BalanceAlb => NetworkBondMode::BalanceAlb,
    }
}

fn virtual_link<'a>(
    desired: &'a ZyriDesiredState,
    profile: &str,
) -> Option<&'a VirtualLinkConfig> {
    desired
        .virtual_links
        .iter()
        .find(|link| link.profile == profile)
        .map(|link| &link.config)
}

fn network_veth(
    desired: &ZyriDesiredState,
    profile: &str,
) -> Option<NetworkVethConfig> {
    match virtual_link(desired, profile)? {
        VirtualLinkConfig::Veth { peer } => {
            Some(NetworkVethConfig { peer: peer.clone() })
        }
        _ => None,
    }
}

fn network_vlan(
    desired: &ZyriDesiredState,
    profile: &str,
) -> Option<NetworkVlanConfig> {
    let VirtualLinkConfig::Vlan { id, parent } =
        virtual_link(desired, profile)?
    else {
        return None;
    };
    Some(NetworkVlanConfig {
        id: *id,
        base_iface: Some(parent.clone()),
    })
}

fn network_ipvlan(
    desired: &ZyriDesiredState,
    profile: &str,
) -> Option<NetworkIpVlanConfig> {
    let VirtualLinkConfig::IpVlan { parent, mode } =
        virtual_link(desired, profile)?
    else {
        return None;
    };
    Some(NetworkIpVlanConfig {
        base_iface: Some(parent.clone()),
        mode: match mode {
            zyri::IpVlanMode::L2 => NetworkIpVlanMode::L2,
            zyri::IpVlanMode::L3 => NetworkIpVlanMode::L3,
            zyri::IpVlanMode::L3s => NetworkIpVlanMode::L3s,
        },
    })
}

fn network_vrf(
    desired: &ZyriDesiredState,
    profile: &str,
) -> Option<NetworkVrfConfig> {
    let VirtualLinkConfig::Vrf { table } = virtual_link(desired, profile)?
    else {
        return None;
    };
    Some(NetworkVrfConfig {
        table_id: *table,
        port: None,
    })
}

fn network_vxlan(
    desired: &ZyriDesiredState,
    profile: &str,
) -> Option<NetworkVxlanConfig> {
    let VirtualLinkConfig::Vxlan {
        id,
        parent,
        destination_port,
        local,
        remote,
        learning,
    } = virtual_link(desired, profile)?
    else {
        return None;
    };
    Some(NetworkVxlanConfig {
        id: *id,
        base_iface: Some(parent.clone()),
        local: *local,
        remote: *remote,
        dstport: Some(*destination_port),
        learning: Some(*learning),
    })
}

fn network_macsec(
    desired: &ZyriDesiredState,
    profile: &str,
) -> Option<NetworkMacsecConfig> {
    let VirtualLinkConfig::Macsec {
        parent,
        cak,
        ckn,
        key_server_priority,
        can_be_key_server,
        replay_window,
        encrypt,
        macsec_iface,
    } = virtual_link(desired, profile)?
    else {
        return None;
    };
    Some(NetworkMacsecConfig {
        cak: cak.expose().to_owned(),
        ckn: ckn.expose().to_owned(),
        key_server_priority: Some(*key_server_priority),
        can_be_key_server: *can_be_key_server,
        replay_window: *replay_window,
        encrypt: *encrypt,
        macsec_iface: macsec_iface.clone(),
        base_iface: Some(parent.clone()),
    })
}

fn network_wireguard(
    desired: &ZyriDesiredState,
    profile: &str,
) -> Option<NetworkWireguardConfig> {
    let VirtualLinkConfig::WireGuard {
        private_key,
        listen_port,
        fwmark,
        peers,
    } = virtual_link(desired, profile)?
    else {
        return None;
    };
    Some(NetworkWireguardConfig {
        private_key: Some(private_key.expose().to_owned()),
        listen_port: *listen_port,
        fwmark: *fwmark,
        peers: Some(
            peers
                .iter()
                .map(|peer| NetworkWireguardPeer {
                    public_key: peer.public_key.clone(),
                    preshared_key: peer
                        .preshared_key
                        .as_ref()
                        .map(|key| key.expose().to_owned()),
                    endpoint: peer.endpoint,
                    allowed_ips: Some(
                        peer.allowed_ips
                            .iter()
                            .map(ToString::to_string)
                            .collect(),
                    ),
                    persistent_keepalive: peer.persistent_keepalive,
                })
                .collect(),
        ),
    })
}

fn network_ovs_bridge(
    desired: &ZyriDesiredState,
    profile: &str,
) -> Option<NetworkBridgeConfig> {
    let VirtualLinkConfig::OvsBridge {
        ports,
        external_ids,
        fail_mode,
        datapath_type,
    } = virtual_link(desired, profile)?
    else {
        return None;
    };
    Some(NetworkBridgeConfig {
        ports: Some(
            ports
                .iter()
                .map(|port| NetworkBridgePort {
                    name: port.name.clone(),
                    vlan: port.vlan.as_ref().map(|vlan| NetworkOvsVlan {
                        tag: vlan.tag,
                        mode: vlan.mode.map(|mode| match mode {
                            zyri::OvsVlanMode::Trunk => "trunk".to_owned(),
                            zyri::OvsVlanMode::Access => "access".to_owned(),
                            zyri::OvsVlanMode::NativeTagged => {
                                "native-tagged".to_owned()
                            }
                            zyri::OvsVlanMode::NativeUntagged => {
                                "native-untagged".to_owned()
                            }
                        }),
                        trunks: vlan.trunks.clone(),
                    }),
                    link_aggregation: port.bond.as_ref().map(|bond| {
                        NetworkOvsBond {
                            mode: Some(bond.mode.clone()),
                            ports: bond
                                .ports
                                .iter()
                                .map(|name| NetworkBridgePort {
                                    name: name.clone(),
                                    vlan: None,
                                    link_aggregation: None,
                                    external_ids: None,
                                })
                                .collect(),
                            updelay: bond.updelay,
                            downdelay: bond.downdelay,
                        }
                    }),
                    external_ids: if port.external_ids.is_empty() {
                        None
                    } else {
                        Some(port.external_ids.clone())
                    },
                })
                .collect(),
        ),
        options: None,
        external_ids: if external_ids.is_empty() {
            None
        } else {
            Some(external_ids.clone())
        },
        fail_mode: fail_mode.clone(),
        datapath_type: datapath_type.clone(),
    })
}

fn network_bridge(
    desired: &ZyriDesiredState,
    profile: &str,
) -> Option<NetworkBridgeConfig> {
    let VirtualLinkConfig::Bridge { ports, options } =
        virtual_link(desired, profile)?
    else {
        return None;
    };
    Some(NetworkBridgeConfig {
        ports: Some(
            ports
                .iter()
                .map(|name| NetworkBridgePort {
                    name: name.clone(),
                    vlan: None,
                    link_aggregation: None,
                    external_ids: None,
                })
                .collect(),
        ),
        options: Some(NetworkBridgeOptions {
            stp: Some(NetworkBridgeStpOptions {
                enabled: Some(options.stp),
                forward_delay: options.forward_delay,
                hello_time: options.hello_time,
                max_age: options.max_age,
                priority: options.priority,
            }),
            vlan_filtering: Some(options.vlan_filtering),
            vlan_default_pvid: options.vlan_default_pvid,
            multicast_snooping: Some(options.multicast_snooping),
        }),
        external_ids: None,
        fail_mode: None,
        datapath_type: None,
    })
}

fn network_bond(
    desired: &ZyriDesiredState,
    profile: &str,
) -> Option<NetworkBondConfig> {
    let VirtualLinkConfig::Bond {
        ports,
        mode,
        options,
    } = virtual_link(desired, profile)?
    else {
        return None;
    };
    Some(NetworkBondConfig {
        mode: Some(ipc_bond_mode(*mode)),
        ports: Some(
            ports
                .iter()
                .map(|name| NetworkBondPort { name: name.clone() })
                .collect(),
        ),
        options: Some(NetworkBondOptions {
            miimon: options.miimon,
            updelay: options.updelay,
            downdelay: options.downdelay,
            min_links: options.min_links,
            use_carrier: Some(options.use_carrier),
        }),
    })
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
                .unwrap_or(zyri::MAIN_ROUTE_TABLE);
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
                .unwrap_or(zyri::MAIN_ROUTE_TABLE);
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
            port: zyri::DNS_DEFAULT_PORT,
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

fn parse_prefix(value: &str) -> Result<zyri::IpPrefix, Error> {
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
    zyri::IpPrefix::new(address, prefix_len)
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

fn is_default_prefix(prefix: zyri::IpPrefix) -> bool {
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

fn ipv4_from_network_state(profile: &InterfaceProfile) -> NetworkIpv4 {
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

fn ipv6_from_network_state(profile: &InterfaceProfile) -> NetworkIpv6 {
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

fn ip_addr_from_prefix(prefix: &zyri::IpPrefix) -> NetworkIpAddr {
    NetworkIpAddr {
        ip: prefix.address,
        prefix_length: prefix.prefix_len,
        valid_life_time: None,
        preferred_life_time: None,
    }
}

fn route_from_network_state(route: &StaticRoute) -> NetworkRoute {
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

fn rule_from_network_state(rule: &StaticRule) -> NetworkRouteRule {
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

fn dns_from_network_state(resolver: &ResolverDesired) -> NetworkDnsClient {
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

fn dns_cache_from_network_state(cache: &DnsCacheDesired) -> NetworkDnsCache {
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
    let mut value = if upstream.port == zyri::DNS_DEFAULT_PORT {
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

/// One top-level network-state section selected by `zyri show`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkStateSection {
    Dns,
    Route,
    RouteRules,
}

#[derive(Serialize)]
struct DnsSection<'a> {
    #[serde(rename = "dns-resolver")]
    dns_resolver: &'a Option<NetworkDnsResolver>,
}

#[derive(Serialize)]
struct RoutesSection<'a> {
    routes: &'a NetworkRoutes,
}

#[derive(Serialize)]
struct RouteRulesSection<'a> {
    #[serde(rename = "route-rules")]
    route_rules: &'a Option<NetworkRouteRules>,
}

/// Serializes only one top-level section so the output can be reused as an
/// apply input fragment.
pub fn network_state_section_to_yaml(
    state: &NetworkState,
    section: NetworkStateSection,
) -> Result<String, Error> {
    let result = match section {
        NetworkStateSection::Dns => rmsd_yaml::to_string(&DnsSection {
            dns_resolver: &state.dns_resolver,
        }),
        NetworkStateSection::Route => rmsd_yaml::to_string(&RoutesSection {
            routes: &state.routes,
        }),
        NetworkStateSection::RouteRules => {
            rmsd_yaml::to_string(&RouteRulesSection {
                route_rules: &state.route_rules,
            })
        }
    };
    result.map_err(|error| {
        Error::new(
            ErrorCode::Internal,
            format!("serialize network-state section as YAML: {error}"),
            Retryability::Never,
        )
    })
}

/// Merges one desired-state fragment into another.
///
/// Interfaces are matched by profile name and deep-merged so a later file can
/// override only the properties it defines. Route and rule lists are
/// appended without duplicate entries, and later DNS sections override
/// earlier ones.
pub fn merge_network_states(
    mut base: NetworkState,
    next: NetworkState,
) -> Result<NetworkState, Error> {
    if next.version != base.version {
        return Err(invalid(format!(
            "cannot combine network state versions {} and {}",
            base.version, next.version
        )));
    }
    if next.description.is_some() {
        base.description = next.description;
    }
    for interface in next.interfaces {
        if let Some(existing) = base
            .interfaces
            .iter_mut()
            .find(|existing| same_profile(existing, &interface))
        {
            *existing = merge_interface(existing, &interface)?;
        } else {
            base.interfaces.push(interface);
        }
    }
    append_option_vec(&mut base.routes.config, next.routes.config);
    if next.routes.running.is_some() {
        base.routes.running = next.routes.running;
    }
    match (base.route_rules.as_mut(), next.route_rules) {
        (Some(base_rules), Some(next_rules)) => {
            append_option_vec(&mut base_rules.config, next_rules.config);
        }
        (None, next_rules) => base.route_rules = next_rules,
        (Some(_), None) => {}
    }
    if let Some(next_dns) = next.dns_resolver {
        let mut dns = base.dns_resolver.take().unwrap_or_default();
        if next_dns.running.is_some() {
            dns.running = next_dns.running;
        }
        if next_dns.config.is_some() {
            dns.config = next_dns.config;
        }
        if next_dns.cache.is_some() {
            dns.cache = next_dns.cache;
        }
        base.dns_resolver = Some(dns);
    }
    Ok(base)
}

fn same_profile(left: &NetworkInterface, right: &NetworkInterface) -> bool {
    left.name == right.name
        || left
            .profile_name
            .as_deref()
            .is_some_and(|profile| profile == right.name)
        || right
            .profile_name
            .as_deref()
            .is_some_and(|profile| profile == left.name)
}

fn merge_interface(
    existing: &NetworkInterface,
    next: &NetworkInterface,
) -> Result<NetworkInterface, Error> {
    let old = serde_json::to_value(existing).map_err(|error| {
        invalid(format!("serialize merged interface: {error}"))
    })?;
    let new = serde_json::to_value(next).map_err(|error| {
        invalid(format!("serialize merged interface: {error}"))
    })?;
    serde_json::from_value(merge_json(old, new)).map_err(|error| {
        invalid(format!("merge interface configuration: {error}"))
    })
}

fn merge_json(
    old: serde_json::Value,
    new: serde_json::Value,
) -> serde_json::Value {
    match (old, new) {
        (
            serde_json::Value::Object(mut old),
            serde_json::Value::Object(new),
        ) => {
            for (key, value) in new {
                let merged = match old.remove(&key) {
                    Some(old) => merge_json(old, value),
                    None => value,
                };
                old.insert(key, merged);
            }
            serde_json::Value::Object(old)
        }
        (_, new) => new,
    }
}

fn append_option_vec<T>(target: &mut Option<Vec<T>>, values: Option<Vec<T>>)
where
    T: PartialEq,
{
    if let Some(values) = values {
        let target = target.get_or_insert_with(Vec::new);
        for value in values {
            if !target.contains(&value) {
                target.push(value);
            }
        }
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
    /// Converts the public schema state into Zyri's internal desired
    /// representation.
    pub fn to_network_state(
        &self,
        snapshot: Option<&ObservedSnapshot>,
    ) -> Result<ZyriDesiredState, Error> {
        if self.version != NETWORK_STATE_VERSION {
            return Err(invalid(format!(
                "network state version {} is unsupported; expected {}",
                self.version, NETWORK_STATE_VERSION
            )));
        }
        let mut desired = ZyriDesiredState::empty();
        let mut profiles = BTreeMap::<String, InterfaceProfile>::new();
        let mut wifi_by_profile = BTreeMap::<String, WifiDesired>::new();
        let mut desired_virtual_links = Vec::<VirtualLinkDesired>::new();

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
            let (kind, virtual_config) = match interface.iface_type {
                NetworkInterfaceType::Loopback => {
                    (InterfaceKind::Loopback, None)
                }
                NetworkInterfaceType::WifiPhy => (InterfaceKind::Wifi, None),
                NetworkInterfaceType::Ethernet => {
                    (InterfaceKind::Ethernet, None)
                }
                NetworkInterfaceType::Dummy => {
                    (InterfaceKind::Dummy, Some(VirtualLinkConfig::Dummy))
                }
                NetworkInterfaceType::Veth => {
                    let veth = interface.veth.as_ref().ok_or_else(|| {
                        invalid(format!(
                            "veth interface {:?} has no veth section",
                            interface.name
                        ))
                    })?;
                    (
                        InterfaceKind::Veth,
                        Some(VirtualLinkConfig::Veth {
                            peer: veth.peer.clone(),
                        }),
                    )
                }
                NetworkInterfaceType::LinuxBridge => {
                    let bridge = interface.bridge.clone().unwrap_or_default();
                    let ports = bridge
                        .ports
                        .unwrap_or_default()
                        .into_iter()
                        .map(|port| port.name)
                        .collect();
                    let options = bridge.options.unwrap_or_default();
                    let stp = options.stp.unwrap_or_default();
                    (
                        InterfaceKind::Bridge,
                        Some(VirtualLinkConfig::Bridge {
                            ports,
                            options: BridgeOptions {
                                stp: stp.enabled.unwrap_or(false),
                                forward_delay: stp.forward_delay,
                                hello_time: stp.hello_time,
                                max_age: stp.max_age,
                                priority: stp.priority,
                                vlan_filtering: options
                                    .vlan_filtering
                                    .unwrap_or(false),
                                vlan_default_pvid: options.vlan_default_pvid,
                                multicast_snooping: options
                                    .multicast_snooping
                                    .unwrap_or(false),
                            },
                        }),
                    )
                }
                NetworkInterfaceType::Bond => {
                    let bond = interface.bond.clone().ok_or_else(|| {
                        invalid(format!(
                            "bond interface {:?} has no bond section",
                            interface.name
                        ))
                    })?;
                    let mode = bond.mode.ok_or_else(|| {
                        invalid(format!(
                            "bond interface {:?} has no mode",
                            interface.name
                        ))
                    })?;
                    let ports = bond
                        .ports
                        .unwrap_or_default()
                        .into_iter()
                        .map(|port| port.name)
                        .collect();
                    let options = bond.options.unwrap_or_default();
                    (
                        InterfaceKind::Bond,
                        Some(VirtualLinkConfig::Bond {
                            ports,
                            mode: bond_mode(mode),
                            options: BondOptions {
                                miimon: options.miimon,
                                updelay: options.updelay,
                                downdelay: options.downdelay,
                                min_links: options.min_links,
                                use_carrier: options
                                    .use_carrier
                                    .unwrap_or(false),
                            },
                        }),
                    )
                }
                NetworkInterfaceType::Vlan => {
                    let vlan = interface.vlan.clone().ok_or_else(|| {
                        invalid(format!(
                            "VLAN interface {:?} has no vlan section",
                            interface.name
                        ))
                    })?;
                    let parent = vlan.base_iface.ok_or_else(|| {
                        invalid(format!(
                            "VLAN interface {:?} has no base-iface",
                            interface.name
                        ))
                    })?;
                    (
                        InterfaceKind::Vlan,
                        Some(VirtualLinkConfig::Vlan {
                            id: vlan.id,
                            parent,
                        }),
                    )
                }
                NetworkInterfaceType::IpVlan => {
                    let ipvlan = interface.ipvlan.clone().ok_or_else(|| {
                        invalid(format!(
                            "IPVLAN interface {:?} has no ipvlan section",
                            interface.name
                        ))
                    })?;
                    let parent = ipvlan.base_iface.ok_or_else(|| {
                        invalid(format!(
                            "IPVLAN interface {:?} has no base-iface",
                            interface.name
                        ))
                    })?;
                    (
                        InterfaceKind::IpVlan,
                        Some(VirtualLinkConfig::IpVlan {
                            parent,
                            mode: match ipvlan.mode {
                                NetworkIpVlanMode::L2 => zyri::IpVlanMode::L2,
                                NetworkIpVlanMode::L3 => zyri::IpVlanMode::L3,
                                NetworkIpVlanMode::L3s => zyri::IpVlanMode::L3s,
                            },
                        }),
                    )
                }
                NetworkInterfaceType::Vrf => {
                    let vrf = interface.vrf.clone().ok_or_else(|| {
                        invalid(format!(
                            "VRF interface {:?} has no vrf section",
                            interface.name
                        ))
                    })?;
                    (
                        InterfaceKind::Vrf,
                        Some(VirtualLinkConfig::Vrf {
                            table: vrf.table_id,
                        }),
                    )
                }
                NetworkInterfaceType::Vxlan => {
                    let vxlan = interface.vxlan.clone().ok_or_else(|| {
                        invalid(format!(
                            "VXLAN interface {:?} has no vxlan section",
                            interface.name
                        ))
                    })?;
                    let parent = vxlan.base_iface.ok_or_else(|| {
                        invalid(format!(
                            "VXLAN interface {:?} has no base-iface",
                            interface.name
                        ))
                    })?;
                    (
                        InterfaceKind::Vxlan,
                        Some(VirtualLinkConfig::Vxlan {
                            id: vxlan.id,
                            parent,
                            destination_port: vxlan.dstport.unwrap_or(4789),
                            local: vxlan.local,
                            remote: vxlan.remote,
                            learning: vxlan.learning.unwrap_or(false),
                        }),
                    )
                }
                NetworkInterfaceType::Wireguard => {
                    let wireguard =
                        interface.wireguard.clone().ok_or_else(|| {
                            invalid(format!(
                                "WireGuard interface {:?} has no wireguard \
                                 section",
                                interface.name
                            ))
                        })?;
                    let private_key = wireguard
                        .private_key
                        .ok_or_else(|| {
                            invalid(format!(
                                "WireGuard interface {:?} has no private-key",
                                interface.name
                            ))
                        })
                        .and_then(zyri::WireguardSecret::new)?;
                    let peers = wireguard
                        .peers
                        .unwrap_or_default()
                        .into_iter()
                        .map(|peer| {
                            Ok(zyri::WireguardPeer {
                                public_key: peer.public_key,
                                preshared_key: peer
                                    .preshared_key
                                    .map(zyri::WireguardSecret::new)
                                    .transpose()?,
                                endpoint: peer.endpoint,
                                allowed_ips: peer
                                    .allowed_ips
                                    .unwrap_or_default()
                                    .iter()
                                    .map(|prefix| parse_prefix(prefix))
                                    .collect::<Result<Vec<_>, _>>()?,
                                persistent_keepalive: peer.persistent_keepalive,
                            })
                        })
                        .collect::<Result<Vec<_>, Error>>()?;
                    (
                        InterfaceKind::WireGuard,
                        Some(VirtualLinkConfig::WireGuard {
                            private_key,
                            listen_port: wireguard.listen_port,
                            fwmark: wireguard.fwmark,
                            peers,
                        }),
                    )
                }
                NetworkInterfaceType::OvsBridge => {
                    let bridge = interface.bridge.clone().unwrap_or_default();
                    let mut ports = Vec::new();
                    for port in bridge.ports.unwrap_or_default() {
                        let bond =
                            port.link_aggregation.map(|bond| zyri::OvsBond {
                                mode: bond.mode.unwrap_or_else(|| {
                                    "balance-slb".to_owned()
                                }),
                                ports: bond
                                    .ports
                                    .into_iter()
                                    .map(|member| member.name)
                                    .collect(),
                                updelay: bond.updelay,
                                downdelay: bond.downdelay,
                            });
                        let vlan = port.vlan.map(|vlan| zyri::OvsVlan {
                            tag: vlan.tag,
                            mode: vlan.mode.as_deref().map(|mode| match mode {
                                "trunk" => zyri::OvsVlanMode::Trunk,
                                "access" => zyri::OvsVlanMode::Access,
                                "native-tagged" => {
                                    zyri::OvsVlanMode::NativeTagged
                                }
                                "native-untagged" => {
                                    zyri::OvsVlanMode::NativeUntagged
                                }
                                _ => zyri::OvsVlanMode::Access,
                            }),
                            trunks: vlan.trunks,
                        });
                        ports.push(zyri::OvsPort {
                            name: port.name.clone(),
                            interface: Some(port.name),
                            vlan,
                            external_ids: port.external_ids.unwrap_or_default(),
                            bond,
                        });
                    }
                    (
                        InterfaceKind::OvsBridge,
                        Some(VirtualLinkConfig::OvsBridge {
                            ports,
                            external_ids: bridge
                                .external_ids
                                .unwrap_or_default(),
                            fail_mode: bridge.fail_mode,
                            datapath_type: bridge.datapath_type,
                        }),
                    )
                }
                NetworkInterfaceType::MacSec => {
                    let macsec = interface.macsec.clone().ok_or_else(|| {
                        invalid(format!(
                            "MACsec interface {:?} has no macsec section",
                            interface.name
                        ))
                    })?;
                    let parent = macsec.base_iface.ok_or_else(|| {
                        invalid(format!(
                            "MACsec interface {:?} has no base-iface",
                            interface.name
                        ))
                    })?;
                    (
                        InterfaceKind::Macsec,
                        Some(VirtualLinkConfig::Macsec {
                            parent,
                            cak: zyri::MacsecSecret::new(macsec.cak)?,
                            ckn: zyri::MacsecCkn::new(macsec.ckn)?,
                            key_server_priority: macsec
                                .key_server_priority
                                .unwrap_or(0xff),
                            can_be_key_server: macsec.can_be_key_server,
                            replay_window: macsec.replay_window,
                            encrypt: macsec.encrypt,
                            macsec_iface: macsec.macsec_iface,
                        }),
                    )
                }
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
            if let Some(config) = virtual_config {
                desired_virtual_links.push(VirtualLinkDesired {
                    profile: profile_id.clone(),
                    config,
                });
            }
            if interface.iface_type == NetworkInterfaceType::WifiPhy {
                add_wifi_network(
                    &mut wifi_by_profile,
                    &profile_id,
                    interface,
                    &interface.name,
                )?;
            }
        }

        let aliases = profile_aliases(self);
        for link in &mut desired_virtual_links {
            remap_parent(&mut link.config, &aliases);
        }
        desired.profiles = profiles.into_values().collect();
        desired.wifi = wifi_by_profile.into_values().collect();
        desired.virtual_links = desired_virtual_links;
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
    /// public schema state.
    #[must_use]
    pub fn from_network_state(desired: &ZyriDesiredState) -> Self {
        let mut interfaces = Vec::new();
        let wifi = desired
            .wifi
            .iter()
            .map(|wifi| (wifi.profile.as_str(), wifi))
            .collect::<BTreeMap<_, _>>();
        let mut wifi_interfaces = Vec::new();
        for profile in &desired.profiles {
            let (name, kernel_iface_name, profile_name, identifier, mac) =
                profile_identity(profile);
            interfaces.push(NetworkInterface {
                name: name.clone(),
                kernel_iface_name,
                profile_name,
                iface_type: match profile.kind {
                    InterfaceKind::Loopback => NetworkInterfaceType::Loopback,
                    InterfaceKind::Ethernet => NetworkInterfaceType::Ethernet,
                    InterfaceKind::Wifi => NetworkInterfaceType::WifiPhy,
                    InterfaceKind::Dummy => NetworkInterfaceType::Dummy,
                    InterfaceKind::Veth => NetworkInterfaceType::Veth,
                    InterfaceKind::Bridge => NetworkInterfaceType::LinuxBridge,
                    InterfaceKind::Bond => NetworkInterfaceType::Bond,
                    InterfaceKind::Vlan => NetworkInterfaceType::Vlan,
                    InterfaceKind::IpVlan => NetworkInterfaceType::IpVlan,
                    InterfaceKind::Vrf => NetworkInterfaceType::Vrf,
                    InterfaceKind::Vxlan => NetworkInterfaceType::Vxlan,
                    InterfaceKind::WireGuard => NetworkInterfaceType::Wireguard,
                    InterfaceKind::Macsec => NetworkInterfaceType::MacSec,
                    InterfaceKind::OvsBridge => NetworkInterfaceType::OvsBridge,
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
                ipv4: Some(ipv4_from_network_state(profile)),
                ipv6: Some(ipv6_from_network_state(profile)),
                wifi: None,
                veth: network_veth(desired, &profile.id),
                bridge: if profile.kind == InterfaceKind::OvsBridge {
                    network_ovs_bridge(desired, &profile.id)
                } else {
                    network_bridge(desired, &profile.id)
                },
                bond: network_bond(desired, &profile.id),
                vlan: network_vlan(desired, &profile.id),
                ipvlan: network_ipvlan(desired, &profile.id),
                vrf: network_vrf(desired, &profile.id),
                vxlan: network_vxlan(desired, &profile.id),
                wireguard: network_wireguard(desired, &profile.id),
                macsec: network_macsec(desired, &profile.id),
            });
            if let Some(wifi) = wifi.get(profile.id.as_str()) {
                let mut networks = wifi.networks.iter().collect::<Vec<_>>();
                networks.sort_by_key(|network| network.priority);
                for network in networks {
                    wifi_interfaces.push(NetworkInterface {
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
                            state: (!wifi.enabled)
                                .then_some(NetworkWifiState::Disconnected),
                            auth_type: Some(match network.security {
                                WifiSecurity::Open => NetworkWifiAuthType::Open,
                                WifiSecurity::Wpa2Psk => {
                                    NetworkWifiAuthType::Wpa2Psk
                                }
                                WifiSecurity::Wpa3Psk => {
                                    NetworkWifiAuthType::Wpa3Psk
                                }
                            }),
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
                        veth: None,
                        bridge: None,
                        bond: None,
                        vlan: None,
                        ipvlan: None,
                        vrf: None,
                        vxlan: None,
                        wireguard: None,
                        macsec: None,
                    });
                }
            }
        }
        interfaces.sort_by(|left, right| left.name.cmp(&right.name));
        interfaces.extend(wifi_interfaces);
        let routes = desired
            .routes
            .iter()
            .map(route_from_network_state)
            .collect::<Vec<_>>();
        let rules = desired
            .rules
            .iter()
            .map(rule_from_network_state)
            .collect::<Vec<_>>();
        let route_rules = (!rules.is_empty()).then_some(NetworkRouteRules {
            config: Some(rules),
        });
        let dns_resolver = (desired.resolver.is_some()
            || desired.cache.is_some())
        .then(|| NetworkDnsResolver {
            running: None,
            config: desired.resolver.as_ref().map(dns_from_network_state),
            cache: desired.cache.as_ref().map(dns_cache_from_network_state),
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

    /// Removes Wi-Fi passwords from this state and returns a state containing
    /// only the removed secret material and the interface identity needed to
    /// merge it back.
    pub fn extract_secrets(&mut self) -> Self {
        let mut secrets = Self::empty();
        secrets.version = self.version;
        for interface in &mut self.interfaces {
            let has_wifi = interface
                .wifi
                .as_ref()
                .and_then(|wifi| wifi.password.as_ref())
                .is_some();
            let has_wireguard =
                interface.wireguard.as_ref().is_some_and(|wireguard| {
                    wireguard.private_key.is_some()
                        || wireguard.peers.as_ref().is_some_and(|peers| {
                            peers
                                .iter()
                                .any(|peer| peer.preshared_key.is_some())
                        })
                });
            let has_macsec = interface.macsec.as_ref().is_some_and(|macsec| {
                !macsec.cak.is_empty() || !macsec.ckn.is_empty()
            });
            if !has_wifi && !has_wireguard && !has_macsec {
                continue;
            }
            let mut secret_interface = interface.clone();
            secret_interface.identifier = None;
            secret_interface.auto_connect = None;
            secret_interface.link_state = None;
            secret_interface.mtu = None;
            secret_interface.mac_address = None;
            secret_interface.permanent_mac_address = None;
            secret_interface.ipv4 = None;
            secret_interface.ipv6 = None;
            secret_interface.veth = None;
            secret_interface.bridge = None;
            secret_interface.bond = None;
            secret_interface.vlan = None;
            secret_interface.ipvlan = None;
            secret_interface.vrf = None;
            secret_interface.vxlan = None;
            if let Some(wifi) = interface.wifi.as_mut()
                && let Some(password) = wifi.password.take()
            {
                secret_interface
                    .wifi
                    .as_mut()
                    .expect("checked Wi-Fi configuration")
                    .password = Some(password);
            }
            if has_macsec {
                let macsec = interface
                    .macsec
                    .as_mut()
                    .expect("checked MACsec configuration");
                let secret_macsec = secret_interface
                    .macsec
                    .as_mut()
                    .expect("checked MACsec configuration");
                secret_macsec.cak = std::mem::take(&mut macsec.cak);
                secret_macsec.ckn = std::mem::take(&mut macsec.ckn);
            }
            if let Some(wireguard) = interface.wireguard.as_mut() {
                let secret_wireguard = secret_interface
                    .wireguard
                    .as_mut()
                    .expect("checked WireGuard configuration");
                secret_wireguard.private_key = wireguard.private_key.take();
                if let (Some(peers), Some(secret_peers)) =
                    (wireguard.peers.as_mut(), secret_wireguard.peers.as_mut())
                {
                    for (peer, secret_peer) in
                        peers.iter_mut().zip(secret_peers.iter_mut())
                    {
                        secret_peer.preshared_key = peer.preshared_key.take();
                    }
                }
            }
            secrets.interfaces.push(secret_interface);
        }
        secrets
    }

    /// Merges passwords from a state previously produced by
    /// [`Self::extract_secrets`].
    pub fn merge_secrets(&mut self, secrets: &Self) -> Result<(), Error> {
        for secret_interface in &secrets.interfaces {
            let exact = self.interfaces.iter().position(|interface| {
                interface.name == secret_interface.name
                    && interface.kernel_iface_name
                        == secret_interface.kernel_iface_name
                    && interface.profile_name == secret_interface.profile_name
                    && interface.iface_type == secret_interface.iface_type
            });
            let index = exact.or_else(|| {
                self.interfaces.iter().position(|interface| {
                    interface.name == secret_interface.name
                        && interface.iface_type == secret_interface.iface_type
                })
            });
            let Some(index) = index else {
                return Err(invalid(format!(
                    "secret state references unknown interface {:?}",
                    secret_interface.name
                )));
            };
            let interface = &mut self.interfaces[index];
            if let Some(secret_wifi) = secret_interface.wifi.as_ref()
                && let Some(password) = secret_wifi.password.clone()
            {
                let Some(wifi) = interface.wifi.as_mut() else {
                    return Err(invalid(format!(
                        "secret state references non-Wi-Fi interface {:?}",
                        secret_interface.name
                    )));
                };
                if !secret_wifi.ssid.is_empty() && wifi.ssid != secret_wifi.ssid
                {
                    return Err(invalid(format!(
                        "secret state SSID {:?} does not match interface {:?}",
                        secret_wifi.ssid, secret_interface.name
                    )));
                }
                wifi.password = Some(password);
            }
            if let Some(secret_macsec) = secret_interface.macsec.as_ref()
                && (!secret_macsec.cak.is_empty()
                    || !secret_macsec.ckn.is_empty())
            {
                let Some(macsec) = interface.macsec.as_mut() else {
                    return Err(invalid(format!(
                        "secret state references non-MACsec interface {:?}",
                        secret_interface.name
                    )));
                };
                if !secret_macsec.cak.is_empty() {
                    macsec.cak = secret_macsec.cak.clone();
                }
                if !secret_macsec.ckn.is_empty() {
                    macsec.ckn = secret_macsec.ckn.clone();
                }
            }
            if let Some(secret_wireguard) = secret_interface.wireguard.as_ref()
            {
                let Some(wireguard) = interface.wireguard.as_mut() else {
                    return Err(invalid(format!(
                        "secret state references non-WireGuard interface {:?}",
                        secret_interface.name
                    )));
                };
                if let Some(private_key) = &secret_wireguard.private_key {
                    wireguard.private_key = Some(private_key.clone());
                }
                if let (Some(secret_peers), Some(peers)) =
                    (secret_wireguard.peers.as_ref(), wireguard.peers.as_mut())
                {
                    for (secret_peer, peer) in
                        secret_peers.iter().zip(peers.iter_mut())
                    {
                        if secret_peer.public_key != peer.public_key {
                            return Err(invalid(format!(
                                "secret state WireGuard peer {:?} does not \
                                 match interface {:?}",
                                secret_peer.public_key, secret_interface.name
                            )));
                        }
                        peer.preshared_key = secret_peer.preshared_key.clone();
                    }
                }
            }
        }
        Ok(())
    }
}

/// public `routes` section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkRoutes {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub running: Option<Vec<NetworkRoute>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<Vec<NetworkRoute>>,
}

/// public `route-rules` section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkRouteRules {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<Vec<NetworkRouteRule>>,
}

/// public `dns-resolver` section.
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

/// public DNS cache configuration.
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

/// public DNS fallback upstreams.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkDnsFallback {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nameservers: Vec<String>,
    #[serde(default)]
    pub disable_ipv6: bool,
}

/// public DoH bootstrap nameservers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkDnsDoh {
    #[serde(default)]
    pub nameservers: Vec<IpAddr>,
    #[serde(default)]
    pub disable_ipv6: bool,
}

/// public DNS cache suffix group.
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

/// Resolver-file content in public's `dns-resolver` schema.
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

/// public interface schema used for the running state.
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub veth: Option<NetworkVethConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bridge: Option<NetworkBridgeConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bond: Option<NetworkBondConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlan: Option<NetworkVlanConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipvlan: Option<NetworkIpVlanConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<NetworkVrfConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vxlan: Option<NetworkVxlanConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wireguard: Option<NetworkWireguardConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macsec: Option<NetworkMacsecConfig>,
}

const fn macsec_encrypt_default() -> bool {
    true
}

/// public MACsec configuration.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkMacsecConfig {
    pub cak: String,
    pub ckn: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_server_priority: Option<u8>,
    #[serde(default)]
    pub can_be_key_server: bool,
    #[serde(default)]
    pub replay_window: u32,
    #[serde(default = "macsec_encrypt_default")]
    pub encrypt: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macsec_iface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_iface: Option<String>,
}

impl std::fmt::Debug for NetworkMacsecConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NetworkMacsecConfig")
            .field("cak", &"[redacted]")
            .field("ckn", &"[redacted]")
            .field("key_server_priority", &self.key_server_priority)
            .field("can_be_key_server", &self.can_be_key_server)
            .field("replay_window", &self.replay_window)
            .field("encrypt", &self.encrypt)
            .field("macsec_iface", &self.macsec_iface)
            .field("base_iface", &self.base_iface)
            .finish()
    }
}

/// public VLAN configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkVlanConfig {
    pub id: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_iface: Option<String>,
}

/// public IPVLAN configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkIpVlanConfig {
    pub base_iface: Option<String>,
    pub mode: NetworkIpVlanMode,
}

/// public IPVLAN mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkIpVlanMode {
    L2,
    L3,
    L3s,
}

/// public VRF configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkVrfConfig {
    pub table_id: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<Vec<NetworkVrfPort>>,
}

/// public VRF port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkVrfPort {
    pub name: String,
}

/// public VXLAN configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkVxlanConfig {
    pub id: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_iface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dstport: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub learning: Option<bool>,
}

/// public WireGuard configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkWireguardConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fwmark: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peers: Option<Vec<NetworkWireguardPeer>>,
}

/// public WireGuard peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkWireguardPeer {
    pub public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preshared_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_ips: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persistent_keepalive: Option<u16>,
}

/// public veth configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkVethConfig {
    pub peer: String,
}

/// public Linux bridge configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkBridgeConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ports: Option<Vec<NetworkBridgePort>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub options: Option<NetworkBridgeOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ids: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub datapath_type: Option<String>,
}

/// public bridge port entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkBridgePort {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlan: Option<NetworkOvsVlan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_aggregation: Option<NetworkOvsBond>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ids: Option<BTreeMap<String, String>>,
}

/// public OVS port VLAN policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkOvsVlan {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default)]
    pub trunks: Vec<u16>,
}

/// public OVS port bond policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkOvsBond {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default)]
    pub ports: Vec<NetworkBridgePort>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updelay: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub downdelay: Option<u32>,
}

/// public bridge options used by Zyri.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkBridgeOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stp: Option<NetworkBridgeStpOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlan_filtering: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlan_default_pvid: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multicast_snooping: Option<bool>,
}

/// public bridge STP options used by Zyri.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkBridgeStpOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward_delay: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hello_time: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u16>,
}

/// public bond configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkBondConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<NetworkBondMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ports: Option<Vec<NetworkBondPort>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub options: Option<NetworkBondOptions>,
}

/// public bond port entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkBondPort {
    pub name: String,
}

/// public bond options used by Zyri.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkBondOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub miimon: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updelay: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub downdelay: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_links: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub use_carrier: Option<bool>,
}

/// public bond mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkBondMode {
    BalanceRr,
    ActiveBackup,
    BalanceXor,
    Broadcast,
    #[serde(rename = "802.3ad")]
    Lacp,
    BalanceTlb,
    BalanceAlb,
}

/// public interface type values emitted by Zyri.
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
    #[serde(rename = "ovs-bridge")]
    OvsBridge,
    Tun,
    Veth,
    Vlan,
    Vrf,
    Vxlan,
    WifiPhy,
    WifiCfg,
    Wireguard,
}

/// public interface matching identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkInterfaceIdentifier {
    Name,
    MacAddress,
}

/// public `auto-connect` value.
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

/// public interface administrative state.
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

/// public `link-state` values.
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

/// public IPv4 interface configuration.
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

/// public IPv6 interface configuration.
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

/// public IP address entry.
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

/// public running route entry.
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

/// public desired route state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkRouteState {
    Absent,
    Ignore,
    Saved,
}

/// public non-unicast route types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkRouteType {
    Blackhole,
    Unreachable,
    Prohibit,
}

/// public running route-rule entry.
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

/// public address family for route rules.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkAddressFamily {
    Ipv4,
    Ipv6,
}

/// public route-rule action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkRouteRuleAction {
    Blackhole,
    Unreachable,
    Prohibit,
}

/// public query-only Wi-Fi state values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkWifiState {
    Disconnected,
    Scanning,
    Connecting,
    Completed,
    Unknown,
}

/// public simplified Wi-Fi authentication type.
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
    wifi_links: &BTreeMap<&str, &WifiLinkView<'_>>,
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
            Some("openvswitch") | Some("ovs") => {
                NetworkInterfaceType::OvsBridge
            }
            Some("vxlan") => NetworkInterfaceType::Vxlan,
            Some("wireguard") => NetworkInterfaceType::Wireguard,
            _ => NetworkInterfaceType::Ethernet,
        }
    };
    let wifi = wifi_links.get(link.name.as_str()).and_then(|wifi_link| {
        wifi_link.observed.map(|observed| NetworkWifiConfig {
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
        veth: None,
        bridge: (matches!(
            iface_type,
            NetworkInterfaceType::LinuxBridge | NetworkInterfaceType::OvsBridge
        ))
        .then(|| NetworkBridgeConfig {
            ports: Some(
                snapshot
                    .links
                    .iter()
                    .filter(|item| item.controller == Some(link.id))
                    .map(|item| NetworkBridgePort {
                        name: item.name.clone(),
                        vlan: None,
                        link_aggregation: None,
                        external_ids: None,
                    })
                    .collect(),
            ),
            options: None,
            external_ids: None,
            fail_mode: None,
            datapath_type: None,
        }),
        bond: (iface_type == NetworkInterfaceType::Bond).then(|| {
            NetworkBondConfig {
                mode: None,
                ports: Some(
                    snapshot
                        .links
                        .iter()
                        .filter(|item| item.controller == Some(link.id))
                        .map(|item| NetworkBondPort {
                            name: item.name.clone(),
                        })
                        .collect(),
                ),
                options: None,
            }
        }),
        vlan: None,
        ipvlan: None,
        vrf: None,
        vxlan: None,
        wireguard: None,
        macsec: None,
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

fn rule_from_observed(rule: &zyri::ObservedRule) -> NetworkRouteRule {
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

/// Returns the shared signal percentage for one dBm value.
#[must_use]
pub fn wifi_signal_percent(dbm: i16) -> u8 {
    let dbm = dbm.clamp(-100, -50);
    (100.0 * f64::from(-100 - dbm) / 50.0) as u8
}

#[cfg(test)]
#[path = "unit_tests/network_state.rs"]
mod tests;
