// SPDX-License-Identifier: Apache-2.0

//! Public version 1 network-state schema and apply context input.

use std::{
    collections::{BTreeMap, HashSet},
    net::{IpAddr, SocketAddr},
};

use serde::{Deserialize, Serialize};
use zyri_derive::JsonDisplayHideSecrets;

use crate::{
    BaseInterface, BondConfig, BridgeConfig, BridgePort, DnsCacheDesired,
    DnsGroupDesired, DnsUpstreamDesired, Error, ErrorCode, EthernetInterface,
    Interface, InterfaceIdentifier, InterfaceState, InterfaceType, Interfaces,
    IpFamily, IpPrefix, Ipv4, Ipv6, LinkId, LoopbackInterface, ObservedAddress,
    ObservedLink, ObservedRoute, ObservedRule, ObservedSnapshot,
    ResolverDesired, Retryability, StaticRoute, StaticRule, UnknownInterface,
    VirtualLinkConfig, VirtualLinkDesired, WaitOnline, WifiAuthType,
    WifiDesired, WifiLinkState, WifiNetworkConfig, WifiObserved, WifiProfile,
    WifiSecurity, WifiState,
};

/// Network-state schema version emitted and accepted by Zyri.
pub const NETWORK_STATE_VERSION: u32 = 1;

const MAX_INTERFACES: usize = 128;
const MAX_ROUTES: usize = 2048;
const MAX_RULES: usize = 512;
const MAX_WIFI_PROFILES: usize = 64;
const MAX_PROFILE_ID_BYTES: usize = 128;

/// Minimal Wi-Fi observation used when rendering the running state.
#[derive(Debug, Clone, Copy)]
pub struct WifiLinkView<'a> {
    pub interface: &'a str,
    pub state: WifiLinkState,
    pub observed: Option<&'a WifiObserved>,
}

/// Public version 1 network-state document.
#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonDisplayHideSecrets,
)]
#[serde(deny_unknown_fields)]
pub struct NetworkState {
    #[serde(default = "network_state_version")]
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(
        default,
        rename = "wait-online",
        skip_serializing_if = "Option::is_none"
    )]
    pub wait_online: Option<WaitOnline>,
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
    pub interfaces: Interfaces,
}

const fn network_state_version() -> u32 {
    NETWORK_STATE_VERSION
}

impl Default for NetworkState {
    fn default() -> Self {
        Self::empty()
    }
}

impl NetworkState {
    /// Marker used in public output in place of secret material.
    pub const HIDE_SECRET_STR: &'static str = crate::HIDE_SECRET_STR;

    /// Creates an empty current-version network state.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            version: NETWORK_STATE_VERSION,
            description: None,
            wait_online: None,
            routes: NetworkRoutes {
                running: None,
                config: None,
            },
            route_rules: None,
            dns_resolver: None,
            interfaces: Interfaces::new(),
        }
    }

    /// Returns the configured profile with the requested stable ID.
    #[must_use]
    pub fn profile(&self, id: &str) -> Option<&Interface> {
        self.interfaces.get(id)
    }

    /// Iterates over managed interface profiles.
    pub fn profiles(&self) -> impl Iterator<Item = &Interface> {
        self.interfaces.profiles()
    }

    /// Creates a state from an ordered interface list.
    #[must_use]
    pub fn from_interfaces(interfaces: Vec<Interface>) -> Self {
        Self {
            interfaces: Interfaces::from_vec(interfaces),
            ..Self::empty()
        }
    }

    /// Replaces the configured route list.
    pub fn set_configured_routes(
        &mut self,
        routes: Vec<StaticRoute>,
    ) -> Result<(), Error> {
        let routes = routes
            .into_iter()
            .map(|route| {
                let destination = match route.destination {
                    Some(destination) => destination.to_string(),
                    None => match route.family()? {
                        IpFamily::Ipv4 => "0.0.0.0/0".to_owned(),
                        IpFamily::Ipv6 => "::/0".to_owned(),
                    },
                };
                Ok(NetworkRoute {
                    state: None,
                    destination: Some(destination),
                    next_hop_interface: Some(route.profile),
                    next_hop_address: route
                        .gateway
                        .map(|gateway| gateway.to_string()),
                    metric: route.metric.map(i64::from),
                    table_id: Some(route.table),
                    route_type: None,
                    source: route
                        .preferred_source
                        .map(|source| source.to_string()),
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        self.routes.config = (!routes.is_empty()).then_some(routes);
        Ok(())
    }

    /// Replaces the configured route-rule list.
    pub fn set_configured_rules(&mut self, rules: Vec<StaticRule>) {
        let rules = rules
            .into_iter()
            .map(|rule| NetworkRouteRule {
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
                iif: rule.iifname,
                suppress_prefix_length: None,
            })
            .collect::<Vec<_>>();
        self.route_rules = (!rules.is_empty()).then_some(NetworkRouteRules {
            config: Some(rules),
        });
    }

    /// Returns whether the state has no configured resources.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.interfaces.is_empty()
            && self.wait_online.is_none()
            && self.routes.config.as_ref().is_none_or(Vec::is_empty)
            && self
                .route_rules
                .as_ref()
                .and_then(|rules| rules.config.as_ref())
                .is_none_or(Vec::is_empty)
            && self
                .dns_resolver
                .as_ref()
                .is_none_or(|dns| dns.config.is_none() && dns.cache.is_none())
    }

    /// Returns whether this document contains no desired or running changes.
    #[must_use]
    pub fn is_diff_empty(&self) -> bool {
        self.interfaces.is_empty()
            && self.description.is_none()
            && self.wait_online.is_none()
            && self.routes.config.as_ref().is_none_or(Vec::is_empty)
            && self.routes.running.as_ref().is_none_or(Vec::is_empty)
            && self
                .route_rules
                .as_ref()
                .and_then(|rules| rules.config.as_ref())
                .is_none_or(Vec::is_empty)
            && self.dns_resolver.is_none()
    }

    /// Returns a list of virtual-link configurations derived from concrete
    /// interfaces and rewritten to profile identifiers.
    #[must_use]
    pub fn virtual_links(&self) -> Vec<VirtualLinkDesired> {
        let aliases = self.profile_aliases();
        let mut links = Vec::new();
        for interface in self.interfaces.profiles() {
            let Ok(Some(mut config)) = interface.virtual_link() else {
                continue;
            };
            remap_parent(&mut config, &aliases);
            links.push(VirtualLinkDesired {
                profile: interface.profile_id().to_owned(),
                config,
            });
        }
        links
    }

    /// Returns one virtual-link configuration by profile.
    #[must_use]
    pub fn virtual_link(&self, profile: &str) -> Option<VirtualLinkConfig> {
        let mut config = self.profile(profile)?.virtual_link().ok()??;
        remap_parent(&mut config, &self.profile_aliases());
        Some(config)
    }

    /// Selects the PHY used by an unbound `wifi-cfg`.
    ///
    /// Explicitly ignored, absent, or down PHYs are not eligible. Prefer a
    /// declared PHY that is currently observed, then any observed PHY that is
    /// not excluded by a desired profile, and finally a declared PHY or the
    /// `wlan0` fallback when no observation is available.
    fn unbound_wifi_phy(&self, observed: Option<&ObservedSnapshot>) -> String {
        let eligible = |interface: &Interface| {
            interface.iface_type() == InterfaceType::WifiPhy
                && interface.base().state == InterfaceState::Up
        };
        let observed_links = observed
            .map(|snapshot| {
                snapshot.links.iter().filter(|link| link.wifi_phy.is_some())
            })
            .into_iter()
            .flatten();
        let observed_links = observed_links.collect::<Vec<_>>();
        if !observed_links.is_empty() {
            for interface in
                self.profiles().filter(|interface| eligible(interface))
            {
                let Ok(selector) = interface.selector() else {
                    continue;
                };
                if observed_links.iter().any(|link| selector.matches(link)) {
                    return interface.profile_id().to_owned();
                }
            }
        }
        let ineligible_links = self
            .profiles()
            .filter(|interface| {
                interface.iface_type() == InterfaceType::WifiPhy
                    && !eligible(interface)
            })
            .filter_map(|interface| interface.selector().ok())
            .flat_map(|selector| {
                observed_links
                    .iter()
                    .filter(move |link| selector.matches(link))
                    .map(|link| link.name.as_str())
            })
            .collect::<std::collections::BTreeSet<_>>();
        if let Some(link) = observed_links
            .iter()
            .find(|link| !ineligible_links.contains(link.name.as_str()))
        {
            return link.name.clone();
        }
        if let Some(interface) =
            self.profiles().find(|interface| eligible(interface))
        {
            return interface.profile_id().to_owned();
        }
        "wlan0".to_owned()
    }

    /// Materializes implicit Wi-Fi physical profiles referenced by `wifi-cfg`
    /// documents.
    ///
    /// A `wifi-cfg` interface may pin itself to a PHY with `base-iface` even
    /// when that PHY is not otherwise declared in the desired document. An
    /// unbound `wifi-cfg` uses the first declared or observed Wi-Fi PHY.
    pub fn materialize_wifi_profiles(
        &mut self,
        observed: Option<&ObservedSnapshot>,
    ) {
        let first_phy = self.unbound_wifi_phy(observed);
        let mut aliases = self.profile_aliases();
        let mut cfg_indices = self
            .interfaces
            .iter()
            .enumerate()
            .filter_map(|(index, interface)| {
                (interface.iface_type() == InterfaceType::WifiCfg)
                    .then_some(index)
            })
            .collect::<Vec<_>>();
        let mut created = Vec::new();
        for index in cfg_indices.drain(..) {
            let Some(interface) = self.interfaces.as_slice().get(index) else {
                continue;
            };
            let Some(wifi) = interface.wifi().cloned() else {
                continue;
            };
            let requested = wifi
                .base_iface
                .clone()
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| first_phy.clone());
            let profile_id = aliases
                .get(&requested)
                .cloned()
                .unwrap_or_else(|| requested.clone());
            if self.profile(&profile_id).is_none()
                && !created.iter().any(|created| created == &profile_id)
            {
                let observed_link = observed.and_then(|snapshot| {
                    snapshot.links.iter().find(|link| {
                        link.wifi_phy.is_some()
                            && (link.name == requested
                                || link.name == profile_id)
                    })
                });
                let name = observed_link.map_or_else(
                    || profile_id.chars().take(15).collect::<String>(),
                    |link| link.name.clone(),
                );
                let permanent_mac = observed_link.and_then(|link| {
                    link.permanent_mac
                        .as_deref()
                        .or(link.hardware_address.as_deref())
                        .filter(|value| !value.is_empty())
                        .map(str::to_owned)
                });
                let identifier = permanent_mac
                    .as_ref()
                    .map(|_| InterfaceIdentifier::MacAddress);
                let base = BaseInterface {
                    name,
                    kernel_iface_name: observed_link
                        .map(|link| link.name.clone())
                        .unwrap_or_default(),
                    profile_name: Some(profile_id.clone()),
                    identifier,
                    state: interface.base().state,
                    auto_connect: interface.base().auto_connect.clone(),
                    mtu: interface.base().mtu,
                    permanent_mac_address: permanent_mac,
                    ipv4: interface.base().ipv4.clone(),
                    ipv6: interface.base().ipv6.clone(),
                    ..BaseInterface::default()
                };
                created.push(profile_id.clone());
                aliases.insert(requested.clone(), profile_id.clone());
                aliases.insert(profile_id.clone(), profile_id.clone());
                self.interfaces.push(Interface::WifiPhy(
                    crate::WifiPhyInterface { base, wifi: None },
                ));
            }
            if let Some(interface) =
                self.interfaces.as_mut_slice().get_mut(index)
                && let Interface::WifiCfg(cfg) = interface
                && let Some(wifi) = cfg.wifi.as_mut()
            {
                wifi.base_iface = Some(profile_id);
            }
        }
    }

    /// Returns Wi-Fi policy grouped by managed Wi-Fi interface profile.
    #[must_use]
    pub fn wifi(&self) -> Vec<WifiDesired> {
        let first_phy = self
            .interfaces
            .iter()
            .find(|interface| interface.iface_type() == InterfaceType::WifiPhy)
            .map(Interface::profile_id);
        let mut grouped = BTreeMap::<String, WifiDesired>::new();
        let mut wifi_profiles =
            self.interfaces.iter().filter_map(|interface| {
                if interface.iface_type() == InterfaceType::WifiPhy {
                    interface
                        .wifi()
                        .map(|wifi| (interface.profile_id().to_owned(), wifi))
                } else if interface.iface_type() == InterfaceType::WifiCfg {
                    let wifi = interface.wifi()?;
                    let profile = wifi
                        .base_iface
                        .as_deref()
                        .and_then(|base| {
                            self.profile(base)
                                .map(|iface| iface.profile_id().to_owned())
                        })
                        .or_else(|| first_phy.map(ToOwned::to_owned))
                        .unwrap_or_else(|| interface.profile_id().to_owned());
                    Some((profile, wifi))
                } else {
                    None
                }
            });
        if let Some((profile, wifi)) = wifi_profiles.next() {
            let entry = grouped.entry(profile).or_insert_with(|| WifiDesired {
                profile: String::new(),
                enabled: true,
                networks: Vec::new(),
            });
            add_wifi_network(entry, wifi);
        }
        for (profile, wifi) in wifi_profiles {
            let entry = grouped.entry(profile).or_insert_with(|| WifiDesired {
                profile: String::new(),
                enabled: true,
                networks: Vec::new(),
            });
            add_wifi_network(entry, wifi);
        }
        grouped
            .into_iter()
            .map(|(profile, mut wifi)| {
                wifi.profile = profile;
                for (priority, network) in wifi.networks.iter_mut().enumerate()
                {
                    network.priority =
                        u32::try_from(priority).unwrap_or(u32::MAX);
                }
                wifi
            })
            .collect()
    }

    /// Returns the Wi-Fi policy for one profile.
    #[must_use]
    pub fn wifi_for_profile(&self, profile: &str) -> Option<WifiDesired> {
        self.wifi().into_iter().find(|wifi| wifi.profile == profile)
    }

    /// Converts configured route entries into planner routes.
    pub fn configured_routes(&self) -> Result<Vec<StaticRoute>, Error> {
        let aliases = self.profile_aliases();
        self.routes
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
                    .unwrap_or(crate::MAIN_ROUTE_TABLE);
                let metric = match route.metric {
                    None | Some(-1) => None,
                    Some(value) => {
                        Some(u32::try_from(value).map_err(|_| {
                            invalid(format!(
                                "route metric {value} is not supported"
                            ))
                        })?)
                    }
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

    /// Converts configured policy rules into planner rules.
    pub fn configured_rules(&self) -> Result<Vec<StaticRule>, Error> {
        let aliases = self.kernel_profile_aliases();
        let rules = self
            .route_rules
            .as_ref()
            .and_then(|rules| rules.config.as_deref())
            .unwrap_or_default();
        rules
            .iter()
            .filter(|rule| {
                !matches!(rule.state, Some(NetworkRouteState::Absent))
            })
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
                        "route-rule suppress-prefix-length is not supported \
                         by Zyri",
                        Retryability::Never,
                    ));
                }
                let source =
                    rule.source.as_deref().map(parse_prefix).transpose()?;
                let destination = rule
                    .destination
                    .as_deref()
                    .map(parse_prefix)
                    .transpose()?;
                let family = match rule.family {
                    Some(NetworkAddressFamily::Ipv4) => IpFamily::Ipv4,
                    Some(NetworkAddressFamily::Ipv6) => IpFamily::Ipv6,
                    None => source
                        .map(|prefix| prefix.family())
                        .or_else(|| destination.map(|prefix| prefix.family()))
                        .ok_or_else(|| {
                            invalid(
                                "route-rule requires family, ip-from, or ip-to",
                            )
                        })?,
                };
                let priority = match rule.priority {
                    Some(value) => u32::try_from(value).map_err(|_| {
                        invalid(format!(
                            "route-rule priority {value} is invalid"
                        ))
                    })?,
                    None => 30000,
                };
                let table = rule
                    .table_id
                    .filter(|table| *table != 0)
                    .unwrap_or(crate::MAIN_ROUTE_TABLE);
                if rule.fwmark.is_some() != rule.fwmask.is_some() {
                    return Err(invalid(
                        "route-rule must set fwmark and fwmask together",
                    ));
                }
                Ok(StaticRule {
                    family,
                    priority: Some(priority),
                    table,
                    source,
                    destination,
                    iifname: rule.iif.as_ref().map(|iif| {
                        aliases.get(iif).cloned().unwrap_or_else(|| iif.clone())
                    }),
                    oifname: None,
                    fwmark: rule.fwmark,
                    fwmask: rule.fwmask,
                })
            })
            .collect()
    }

    /// Returns resolver-file ownership policy.
    #[must_use]
    pub fn resolver(&self) -> Option<ResolverDesired> {
        self.dns_resolver
            .as_ref()
            .and_then(|dns| dns.config.as_ref())
            .map(desired_resolver)
    }

    /// Returns DNS cache policy.
    pub fn cache(&self) -> Result<Option<DnsCacheDesired>, Error> {
        let Some(cache) = self
            .dns_resolver
            .as_ref()
            .and_then(|dns| dns.cache.as_ref())
            .filter(|cache| cache.enabled)
        else {
            return Ok(None);
        };
        desired_dns_cache(cache).map(Some)
    }

    /// Returns a redacted copy with all secret material replaced.
    #[must_use]
    pub fn redacted(&self) -> Self {
        let mut state = self.clone();
        state.hide_secrets();
        state
    }

    /// Returns the resource-level difference from `previous` to `self`.
    ///
    /// Added or changed interfaces, routes, and route rules are emitted in
    /// full. Resources present only in `previous` are emitted with
    /// `state: absent`. Callers must redact the result before display.
    #[must_use]
    pub fn diff(&self, previous: &Self) -> Self {
        if self == previous {
            return Self::empty();
        }
        let mut diff = Self::empty();
        diff.version = self.version;
        if self.description != previous.description {
            diff.description = self.description.clone();
        }
        if self.wait_online != previous.wait_online {
            diff.wait_online = self.wait_online.clone();
        }

        let mut matched_previous = vec![false; previous.interfaces.len()];
        for interface in self.interfaces.iter() {
            if let Some(index) = previous
                .interfaces
                .iter()
                .position(|old| same_profile(old, interface))
            {
                matched_previous[index] = true;
                if previous
                    .interfaces
                    .as_slice()
                    .get(index)
                    .is_some_and(|old| old != interface)
                {
                    diff.interfaces.push(interface.clone());
                }
            } else {
                diff.interfaces.push(interface.clone());
            }
        }
        for (index, old) in previous.interfaces.iter().enumerate() {
            if matched_previous[index] {
                continue;
            }
            let mut absent = old.clone();
            absent.base_mut().state = InterfaceState::Absent;
            diff.interfaces.push(absent);
        }

        diff.routes.config = diff_route_entries(
            previous.routes.config.as_deref(),
            self.routes.config.as_deref(),
        );
        diff.routes.running = diff_route_entries(
            previous.routes.running.as_deref(),
            self.routes.running.as_deref(),
        );

        let previous_rules = previous
            .route_rules
            .as_ref()
            .and_then(|rules| rules.config.as_deref())
            .unwrap_or_default();
        let rules = self
            .route_rules
            .as_ref()
            .and_then(|rules| rules.config.as_deref())
            .unwrap_or_default();
        for rule in rules {
            if !previous_rules.contains(rule) {
                diff.route_rules
                    .get_or_insert_with(NetworkRouteRules::default)
                    .config
                    .get_or_insert_with(Vec::new)
                    .push(rule.clone());
            }
        }
        for rule in previous_rules {
            if !rules.contains(rule) {
                let mut absent = rule.clone();
                absent.state = Some(NetworkRouteState::Absent);
                diff.route_rules
                    .get_or_insert_with(NetworkRouteRules::default)
                    .config
                    .get_or_insert_with(Vec::new)
                    .push(absent);
            }
        }

        if self.dns_resolver != previous.dns_resolver {
            diff.dns_resolver = self.dns_resolver.clone();
            if diff.dns_resolver.is_none() && previous.dns_resolver.is_some() {
                diff.dns_resolver = Some(NetworkDnsResolver::default());
            }
        }
        diff
    }

    /// Replaces all secret material with the public redaction marker.
    pub fn hide_secrets(&mut self) {
        self.interfaces.hide_secrets();
    }

    /// Removes secrets from this state and returns a state containing only the
    /// removed secret material and interface identity.
    pub fn extract_secrets(&mut self) -> Self {
        let mut secrets = Self::empty();
        secrets.version = self.version;
        for interface in self.interfaces.iter_mut() {
            if let Some(secret) = extract_interface_secrets(interface) {
                secrets.interfaces.push(secret);
            }
        }
        secrets
    }

    /// Merges passwords and keys from a state produced by
    /// [`Self::extract_secrets`].
    pub fn merge_secrets(&mut self, secrets: &Self) -> Result<(), Error> {
        for secret in secrets.interfaces.iter() {
            let index = self
                .interfaces
                .as_slice()
                .iter()
                .position(|interface| {
                    interface.name() == secret.name()
                        && interface.base().kernel_iface_name
                            == secret.base().kernel_iface_name
                        && interface.base().profile_name
                            == secret.base().profile_name
                        && interface.iface_type() == secret.iface_type()
                })
                .or_else(|| {
                    self.interfaces.as_slice().iter().position(|interface| {
                        interface.name() == secret.name()
                            && interface.iface_type() == secret.iface_type()
                    })
                })
                .ok_or_else(|| {
                    invalid(format!(
                        "secret state references unknown interface {:?}",
                        secret.name()
                    ))
                })?;
            merge_interface_secrets(
                &mut self.interfaces.as_mut_slice()[index],
                secret,
            )?;
        }
        Ok(())
    }

    /// Fills omitted WireGuard values from the saved configuration.
    pub fn inherit_wireguard_saved_values(&mut self, saved: &Self) {
        for interface in self.interfaces.iter_mut() {
            let Interface::Wireguard(desired) = interface else {
                continue;
            };
            let Some(desired_config) = desired.wireguard.as_mut() else {
                continue;
            };
            let Some(Interface::Wireguard(saved)) =
                saved.profile(desired.base.profile_id())
            else {
                continue;
            };
            let Some(saved_config) = saved.wireguard.as_ref() else {
                continue;
            };
            if desired_config.private_key.is_none() {
                desired_config.private_key = saved_config.private_key.clone();
            }
            if desired_config.peers.is_none() {
                desired_config.peers = saved_config.peers.clone();
            }
            let Some(desired_peers) = desired_config.peers.as_mut() else {
                continue;
            };
            for desired_peer in desired_peers {
                if desired_peer.preshared_key.is_some() {
                    continue;
                }
                if let Some(saved_peer) =
                    saved_config.peers.as_ref().and_then(|peers| {
                        peers.iter().find(|saved_peer| {
                            saved_peer.public_key == desired_peer.public_key
                        })
                    })
                {
                    desired_peer.preshared_key =
                        saved_peer.preshared_key.clone();
                }
            }
        }
    }

    /// Removes query-only WireGuard properties from a desired document.
    pub fn clear_wireguard_query_values(&mut self) {
        for interface in self.interfaces.iter_mut() {
            let Interface::Wireguard(wireguard) = interface else {
                continue;
            };
            if let Some(config) = wireguard.wireguard.as_mut() {
                config.clear_query_values();
            }
        }
    }

    /// Returns the durable state after removing profiles marked absent.
    #[must_use]
    pub fn without_absent_profiles(&self) -> Self {
        let absent = self
            .interfaces
            .iter()
            .filter(|interface| interface.base().state.is_absent())
            .flat_map(|interface| {
                [
                    interface.profile_id().to_owned(),
                    interface.name().to_owned(),
                    interface.base().kernel_iface_name.clone(),
                ]
            })
            .filter(|name| !name.is_empty())
            .collect::<HashSet<_>>();
        let mut state = self.clone();
        state.interfaces = Interfaces::from_vec(
            self.interfaces
                .iter()
                .filter(|interface| !interface.base().state.is_absent())
                .cloned()
                .collect(),
        );
        if let Some(routes) = state.routes.config.as_mut() {
            routes.retain(|route| {
                route
                    .next_hop_interface
                    .as_deref()
                    .is_none_or(|interface| !absent.contains(interface))
            });
        }
        if let Some(rules) = state
            .route_rules
            .as_mut()
            .and_then(|rules| rules.config.as_mut())
        {
            rules.retain(|rule| {
                rule.iif
                    .as_deref()
                    .is_none_or(|interface| !absent.contains(interface))
            });
        }
        state
    }

    /// Validates all schema-level and cross-resource constraints.
    pub fn validate(&self) -> Result<(), Error> {
        if self.version != NETWORK_STATE_VERSION {
            return Err(invalid(format!(
                "network-state version {} is unsupported; expected {}",
                self.version, NETWORK_STATE_VERSION
            )));
        }
        if self.interfaces.len() > MAX_INTERFACES {
            return Err(invalid(format!(
                "network state contains {} interfaces; maximum is \
                 {MAX_INTERFACES}",
                self.interfaces.len()
            )));
        }
        if self
            .routes
            .config
            .as_ref()
            .is_some_and(|routes| routes.len() > MAX_ROUTES)
        {
            return Err(invalid("network state contains too many routes"));
        }
        if self
            .route_rules
            .as_ref()
            .and_then(|rules| rules.config.as_ref())
            .is_some_and(|rules| rules.len() > MAX_RULES)
        {
            return Err(invalid("network state contains too many route rules"));
        }
        if self.wifi().len() > MAX_WIFI_PROFILES {
            return Err(invalid(
                "network state contains too many Wi-Fi profiles",
            ));
        }

        let mut profiles = HashSet::new();
        for interface in self.interfaces.profiles() {
            interface.validate()?;
            let profile = interface.profile_id();
            if profile.is_empty()
                || profile.len() > MAX_PROFILE_ID_BYTES
                || profile.chars().any(char::is_control)
            {
                return Err(invalid(
                    "profile ID must contain 1 to 128 printable bytes",
                ));
            }
            if !profiles.insert(profile) {
                return Err(invalid(format!(
                    "duplicate interface profile {profile:?}"
                )));
            }
        }
        for wifi in self.wifi() {
            wifi.validate()?;
            let Some(profile) = self.profile(&wifi.profile) else {
                return Err(invalid(format!(
                    "Wi-Fi desired state references unknown profile {:?}",
                    wifi.profile
                )));
            };
            if profile.iface_type() != InterfaceType::WifiPhy {
                return Err(invalid(format!(
                    "Wi-Fi desired state references non-Wi-Fi profile {:?}",
                    wifi.profile
                )));
            }
        }
        crate::virtual_link::validate_virtual_links(self)?;
        let mut route_ids = HashSet::new();
        for route in self.configured_routes()? {
            route.validate()?;
            // A partial apply may add a route to a profile that exists in the
            // saved configuration but is omitted from this document. The
            // merged apply validates affected route targets against the
            // effective interface set.
            if !route_ids.insert(route) {
                return Err(invalid("duplicate static route"));
            }
        }
        let mut rule_ids = HashSet::new();
        for rule in self.configured_rules()? {
            rule.validate()?;
            if !rule_ids.insert(rule.clone()) {
                return Err(invalid("duplicate static route rule"));
            }
        }
        if let Some(resolver) = self.resolver() {
            resolver.validate()?;
        }
        if let Some(cache) = self.cache()? {
            cache.validate()?;
            // Interface references are validated after merging with saved
            // configuration, because a partial DNS document may reference a
            // profile that is not repeated in the same document.
        }
        Ok(())
    }

    /// Validates route and DNS interface references against this state.
    ///
    /// This is separate from [`Self::validate`] because partial desired
    /// documents may reference profiles that only exist in the saved state.
    pub(crate) fn validate_resource_references(&self) -> Result<(), Error> {
        let profiles = self
            .profiles()
            .map(Interface::profile_id)
            .collect::<HashSet<_>>();
        for route in self.configured_routes()? {
            if !profiles.contains(route.profile.as_str()) {
                return Err(invalid(format!(
                    "static route references unknown profile {:?}",
                    route.profile
                )));
            }
        }
        if let Some(cache) = self.cache()? {
            cache.validate_references(&profiles)?;
        }
        Ok(())
    }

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
        interfaces.sort_by(|left, right| left.name().cmp(right.name()));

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
            wait_online: None,
            routes: NetworkRoutes {
                running: Some(running),
                config: None,
            },
            route_rules,
            dns_resolver: None,
            interfaces: Interfaces::from_vec(interfaces),
        }
    }

    fn profile_aliases(&self) -> BTreeMap<String, String> {
        let mut aliases = BTreeMap::new();
        for interface in self.interfaces.profiles() {
            let profile = interface.profile_id().to_owned();
            aliases.insert(interface.name().to_owned(), profile.clone());
            if !interface.base().kernel_iface_name.is_empty() {
                aliases.insert(
                    interface.base().kernel_iface_name.clone(),
                    profile.clone(),
                );
            }
            if let Some(profile_name) = &interface.base().profile_name {
                aliases.insert(profile_name.clone(), profile);
            }
        }
        aliases
    }

    fn kernel_profile_aliases(&self) -> BTreeMap<String, String> {
        let mut aliases = BTreeMap::new();
        for interface in self.interfaces.profiles() {
            let kernel = if interface.base().kernel_iface_name.is_empty() {
                interface.name().to_owned()
            } else {
                interface.base().kernel_iface_name.clone()
            };
            aliases.insert(interface.name().to_owned(), kernel.clone());
            aliases.insert(interface.profile_id().to_owned(), kernel);
            if !interface.base().kernel_iface_name.is_empty() {
                aliases.insert(
                    interface.base().kernel_iface_name.clone(),
                    interface.base().kernel_iface_name.clone(),
                );
            }
        }
        aliases
    }
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}

fn add_wifi_network(desired: &mut WifiDesired, wifi: &WifiNetworkConfig) {
    if wifi.ssid.is_empty() {
        return;
    }
    let security = match wifi.auth_type {
        Some(WifiAuthType::Open) => WifiSecurity::Open,
        Some(WifiAuthType::Wpa3Psk) => WifiSecurity::Wpa3Psk,
        Some(WifiAuthType::Wpa2Psk) | Some(WifiAuthType::Unknown) | None => {
            if wifi.password.is_some() {
                WifiSecurity::Wpa2Psk
            } else {
                WifiSecurity::Open
            }
        }
    };
    desired.enabled &= !matches!(wifi.state, Some(WifiState::Disconnected));
    desired.networks.retain(|network| network.ssid != wifi.ssid);
    desired.networks.push(WifiProfile {
        ssid: wifi.ssid.clone(),
        security,
        password: wifi.password.clone(),
        priority: desired.networks.len().try_into().unwrap_or(u32::MAX),
        bssid: wifi.bssid.clone(),
        hidden: wifi.hidden,
        roaming: true,
        roaming_threshold_dbm: crate::WIFI_DEFAULT_ROAM_THRESHOLD_DBM,
    });
}

fn remap_parent(
    config: &mut VirtualLinkConfig,
    aliases: &BTreeMap<String, String>,
) {
    let parent = match config {
        VirtualLinkConfig::Vlan { parent, .. }
        | VirtualLinkConfig::IpVlan { parent, .. }
        | VirtualLinkConfig::Vxlan { parent, .. }
        | VirtualLinkConfig::Macsec { parent, .. } => Some(parent),
        _ => None,
    };
    if let Some(parent) = parent
        && let Some(profile) = aliases.get(parent.as_str())
    {
        *parent = profile.clone();
    }
}

/// `routes` section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkRoutes {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub running: Option<Vec<NetworkRoute>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<Vec<NetworkRoute>>,
}

/// `route-rules` section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkRouteRules {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<Vec<NetworkRouteRule>>,
}

/// `dns-resolver` section.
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

/// DNS cache configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkDnsCache {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_dns_bind")]
    pub bind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cache_size: Option<u32>,
    #[serde(default)]
    pub load_etc_hosts: bool,
    #[serde(default)]
    pub auto_dns: bool,
    #[serde(default)]
    pub fallback: NetworkDnsFallback,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doh: Option<NetworkDnsDoh>,
    #[serde(default)]
    pub groups: Vec<NetworkDnsGroup>,
}

fn default_dns_bind() -> String {
    crate::DNS_DEFAULT_BIND.to_string()
}

impl Default for NetworkDnsCache {
    fn default() -> Self {
        Self {
            enabled: false,
            bind: default_dns_bind(),
            max_cache_size: None,
            load_etc_hosts: false,
            auto_dns: false,
            fallback: NetworkDnsFallback::default(),
            doh: None,
            groups: Vec::new(),
        }
    }
}

/// DNS fallback upstream group.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkDnsFallback {
    #[serde(default)]
    pub nameservers: Vec<String>,
}

/// DNS-over-HTTPS bootstrap configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkDnsDoh {
    pub url: String,
}

/// Split-DNS group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkDnsGroup {
    pub name: String,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub nameservers: Vec<String>,
    #[serde(default)]
    pub disable_ipv6: bool,
    #[serde(default)]
    pub from_dhcp: bool,
}

/// Resolver-file client configuration.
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
) -> Result<DnsCacheDesired, Error> {
    if !cache.enabled {
        return Err(invalid("DNS cache section must set enabled: true"));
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
    Ok(DnsCacheDesired {
        udp_bind,
        tcp_bind: None,
        max_entries: cache
            .max_cache_size
            .and_then(|value| usize::try_from(value).ok())
            .unwrap_or(crate::DNS_DEFAULT_CACHE_ENTRIES),
        max_bytes: defaults.max_bytes,
        bind_resolver: true,
        default_group,
        groups,
    })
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
            port: crate::DNS_DEFAULT_PORT,
            interface,
            mark: None,
        });
    }
    let address = value
        .parse::<SocketAddr>()
        .map_err(|_| invalid(format!("invalid DNS nameserver {value:?}")))?;
    Ok(DnsUpstreamDesired {
        address: address.ip(),
        port: address.port(),
        interface,
        mark: None,
    })
}

fn parse_prefix(value: &str) -> Result<IpPrefix, Error> {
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
    IpPrefix::new(address, prefix_len)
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

fn is_default_prefix(prefix: IpPrefix) -> bool {
    prefix.prefix_len == 0 && prefix.address.is_unspecified()
}

fn merge_interface_secrets(
    interface: &mut Interface,
    secret: &Interface,
) -> Result<(), Error> {
    match (interface, secret) {
        (Interface::WifiPhy(target), Interface::WifiPhy(source)) => {
            merge_wifi_secret(
                &mut target.wifi,
                &source.wifi,
                target.base.name.as_str(),
            )
        }
        (Interface::WifiCfg(target), Interface::WifiCfg(source)) => {
            merge_wifi_secret(
                &mut target.wifi,
                &source.wifi,
                target.base.name.as_str(),
            )
        }
        (Interface::Wireguard(target), Interface::Wireguard(source)) => {
            let (Some(target), Some(source)) =
                (target.wireguard.as_mut(), source.wireguard.as_ref())
            else {
                return Ok(());
            };
            if let Some(key) = &source.private_key {
                target.private_key = Some(key.clone());
            }
            if let (Some(target_peers), Some(source_peers)) =
                (target.peers.as_mut(), source.peers.as_ref())
            {
                for (peer, secret_peer) in
                    target_peers.iter_mut().zip(source_peers.iter())
                {
                    if peer.public_key != secret_peer.public_key {
                        return Err(invalid(
                            "secret state WireGuard peer does not match \
                             interface",
                        ));
                    }
                    peer.preshared_key = secret_peer.preshared_key.clone();
                }
            }
            Ok(())
        }
        (Interface::Macsec(target), Interface::Macsec(source)) => {
            let (Some(target), Some(source)) =
                (target.macsec.as_mut(), source.macsec.as_ref())
            else {
                return Ok(());
            };
            if !source.cak.is_empty() {
                target.cak = source.cak.clone();
            }
            if !source.ckn.is_empty() {
                target.ckn = source.ckn.clone();
            }
            Ok(())
        }
        _ => Err(invalid(format!(
            "secret state interface type does not match {:?}",
            secret.name()
        ))),
    }
}

fn merge_wifi_secret(
    target: &mut Option<WifiNetworkConfig>,
    source: &Option<WifiNetworkConfig>,
    name: &str,
) -> Result<(), Error> {
    let (Some(target), Some(source)) = (target.as_mut(), source.as_ref())
    else {
        return Ok(());
    };
    if !source.ssid.is_empty() && source.ssid != target.ssid {
        return Err(invalid(format!(
            "secret state SSID does not match interface {name:?}"
        )));
    }
    target.password = source.password.clone();
    Ok(())
}

fn extract_interface_secrets(interface: &mut Interface) -> Option<Interface> {
    let mut secret = secret_identity(interface);
    match interface {
        Interface::WifiPhy(target) => {
            extract_wifi_secret(&mut secret, &mut target.wifi)
        }
        Interface::WifiCfg(target) => {
            extract_wifi_secret(&mut secret, &mut target.wifi)
        }
        Interface::Wireguard(target) => {
            let config = target.wireguard.as_mut()?;
            if config.private_key.is_none()
                && config.peers.as_ref().is_none_or(|peers| {
                    peers.iter().all(|peer| peer.preshared_key.is_none())
                })
            {
                return None;
            }
            let Interface::Wireguard(secret_target) = &mut secret else {
                unreachable!()
            };
            secret_target.wireguard = Some(config.clone());
            config.private_key = None;
            for peer in config.peers.as_mut().into_iter().flatten() {
                peer.preshared_key = None;
            }
            Some(secret)
        }
        Interface::Macsec(target) => {
            let config = target.macsec.as_mut()?;
            if config.cak.is_empty() && config.ckn.is_empty() {
                return None;
            }
            let Interface::Macsec(secret_target) = &mut secret else {
                unreachable!()
            };
            secret_target.macsec = Some(config.clone());
            config.cak.clear();
            config.ckn.clear();
            Some(secret)
        }
        _ => None,
    }
}

fn extract_wifi_secret(
    secret: &mut Interface,
    config: &mut Option<WifiNetworkConfig>,
) -> Option<Interface> {
    let config = config.as_mut()?;
    let password = config.password.take()?;
    match secret {
        Interface::WifiPhy(secret) => {
            secret.wifi = Some(WifiNetworkConfig {
                ssid: config.ssid.clone(),
                password: Some(password),
                ..WifiNetworkConfig {
                    ssid: String::new(),
                    state: None,
                    auth_type: None,
                    bssid: None,
                    password: None,
                    hidden: false,
                    base_iface: None,
                    generation: None,
                    frequency_mhz: None,
                    rx_bitrate_mb: None,
                    tx_bitrate_mb: None,
                    signal_dbm: None,
                    signal_percent: None,
                }
            });
        }
        Interface::WifiCfg(secret) => {
            secret.wifi = Some(WifiNetworkConfig {
                ssid: config.ssid.clone(),
                password: Some(password),
                ..WifiNetworkConfig {
                    ssid: String::new(),
                    state: None,
                    auth_type: None,
                    bssid: None,
                    password: None,
                    hidden: false,
                    base_iface: None,
                    generation: None,
                    frequency_mhz: None,
                    rx_bitrate_mb: None,
                    tx_bitrate_mb: None,
                    signal_dbm: None,
                    signal_percent: None,
                }
            });
        }
        _ => return None,
    }
    Some(secret.clone())
}

fn secret_identity(interface: &Interface) -> Interface {
    let mut base = BaseInterface {
        name: interface.name().to_owned(),
        kernel_iface_name: interface.base().kernel_iface_name.clone(),
        profile_name: interface.base().profile_name.clone(),
        state: interface.base().state,
        ..BaseInterface::default()
    };
    base.auto_connect = None;
    match interface {
        Interface::WifiPhy(_) => {
            Interface::WifiPhy(crate::WifiPhyInterface { base, wifi: None })
        }
        Interface::WifiCfg(_) => {
            Interface::WifiCfg(crate::WifiCfgInterface { base, wifi: None })
        }
        Interface::Wireguard(_) => {
            Interface::Wireguard(crate::WireguardInterface {
                base,
                wireguard: None,
            })
        }
        Interface::Macsec(_) => {
            Interface::Macsec(crate::MacsecInterface { base, macsec: None })
        }
        _ => Interface::Unknown(UnknownInterface { base }),
    }
}

/// Serialize a network state as YAML.
pub fn network_state_to_yaml(state: &NetworkState) -> Result<String, Error> {
    rmsd_yaml::to_string(state).map_err(|error| {
        Error::new(
            ErrorCode::Internal,
            format!("serialize network state as YAML: {error}"),
            Retryability::Never,
        )
    })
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
    if next.wait_online.is_some() {
        base.wait_online = next.wait_online;
    }
    for interface in next.interfaces {
        if let Some(existing) = base
            .interfaces
            .as_mut_slice()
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
        if let Some(next_config) = next_dns.config {
            if next_config.server.is_none()
                && next_config.search.is_none()
                && next_config.options.is_none()
            {
                dns.config = Some(NetworkDnsClient::default());
            } else {
                let mut config = dns.config.take().unwrap_or_default();
                if next_config.server.is_some() {
                    config.server = next_config.server;
                }
                if next_config.search.is_some() {
                    config.search = next_config.search;
                }
                if next_config.options.is_some() {
                    config.options = next_config.options;
                }
                dns.config = Some(config);
            }
        }
        if next_dns.cache.is_some() {
            dns.cache = next_dns.cache;
        }
        base.dns_resolver = Some(dns);
    }
    Ok(base)
}

fn same_profile(left: &Interface, right: &Interface) -> bool {
    left.name() == right.name()
        || left.profile_id() == right.name()
        || right.profile_id() == left.name()
}

fn diff_route_entries(
    previous: Option<&[NetworkRoute]>,
    current: Option<&[NetworkRoute]>,
) -> Option<Vec<NetworkRoute>> {
    let previous = previous.unwrap_or_default();
    let current = current.unwrap_or_default();
    let mut changed = Vec::new();
    for route in current {
        if !previous.contains(route) {
            changed.push(route.clone());
        }
    }
    for route in previous {
        if !current.contains(route) {
            let mut absent = route.clone();
            absent.state = Some(NetworkRouteState::Absent);
            changed.push(absent);
        }
    }
    (!changed.is_empty()).then_some(changed)
}

fn merge_interface(
    existing: &Interface,
    next: &Interface,
) -> Result<Interface, Error> {
    if existing.iface_type() != next.iface_type() {
        return Ok(next.clone());
    }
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
        (old, new) if new.as_str().is_some_and(crate::is_hide_secret_str) => {
            old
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

/// Route state.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkRouteState {
    Absent,
    Ignore,
    Saved,
}

/// Non-unicast route type.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkRouteType {
    Blackhole,
    Unreachable,
    Prohibit,
}

/// One desired or running route entry.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize,
)]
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

/// One desired or running route rule.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NetworkRouteRule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<NetworkRouteState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<NetworkAddressFamily>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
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
    pub suppress_prefix_length: Option<u8>,
}

/// Address family used by route rules.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkAddressFamily {
    Ipv4,
    Ipv6,
}

/// Route-rule action.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkRouteRuleAction {
    Blackhole,
    Unreachable,
    Prohibit,
}

fn interface_from_observed(
    link: &ObservedLink,
    snapshot: &ObservedSnapshot,
    wifi_links: &BTreeMap<&str, &WifiLinkView<'_>>,
) -> Interface {
    let iface_type = if link.wifi_phy.is_some() {
        InterfaceType::WifiPhy
    } else {
        match link.kind.as_deref() {
            _ if link.name == "lo" => InterfaceType::Loopback,
            Some("bond") => InterfaceType::Bond,
            Some("bridge") => InterfaceType::LinuxBridge,
            Some("dummy") => InterfaceType::Dummy,
            Some("ipvlan") => InterfaceType::IpVlan,
            Some("macsec") => InterfaceType::Macsec,
            Some("tun") => InterfaceType::Tun,
            Some("veth") => InterfaceType::Veth,
            Some("vlan") => InterfaceType::Vlan,
            Some("vrf") => InterfaceType::Vrf,
            Some("openvswitch") | Some("ovs") => InterfaceType::OvsBridge,
            Some("vxlan") => InterfaceType::Vxlan,
            Some("wireguard") => InterfaceType::Wireguard,
            _ => InterfaceType::Ethernet,
        }
    };
    let wifi = wifi_links.get(link.name.as_str()).and_then(|wifi_link| {
        wifi_link.observed.map(|observed| WifiNetworkConfig {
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
    let base = BaseInterface {
        name: link.name.clone(),
        state: if link.admin_up {
            InterfaceState::Up
        } else {
            InterfaceState::Down
        },
        auto_connect: None,
        link_state: Some(link_state(&link.oper_state)),
        mtu: link.mtu.map(u64::from),
        mac_address: link.hardware_address.as_deref().map(uppercase_mac),
        permanent_mac_address: link.permanent_mac.as_deref().map(uppercase_mac),
        ipv4: Some(ipv4_from_observed(link.id, &snapshot.addresses)),
        ipv6: Some(ipv6_from_observed(link.id, &snapshot.addresses)),
        ..BaseInterface::default()
    };
    match iface_type {
        InterfaceType::Loopback => {
            Interface::Loopback(LoopbackInterface { base })
        }
        InterfaceType::WifiPhy => {
            Interface::WifiPhy(crate::WifiPhyInterface { base, wifi })
        }
        InterfaceType::Dummy => {
            Interface::Dummy(crate::DummyInterface { base })
        }
        InterfaceType::Veth => {
            Interface::Veth(crate::VethInterface { base, veth: None })
        }
        InterfaceType::LinuxBridge => {
            Interface::LinuxBridge(crate::LinuxBridgeInterface {
                base,
                bridge: Some(BridgeConfig {
                    ports: Some(
                        snapshot
                            .links
                            .iter()
                            .filter(|item| item.controller == Some(link.id))
                            .map(|item| BridgePort {
                                name: item.name.clone(),
                                vlan: None,
                                link_aggregation: None,
                                external_ids: None,
                            })
                            .collect(),
                    ),
                    ..BridgeConfig::default()
                }),
            })
        }
        InterfaceType::Bond => Interface::Bond(crate::BondInterface {
            base,
            bond: Some(BondConfig {
                mode: None,
                ports: Some(
                    snapshot
                        .links
                        .iter()
                        .filter(|item| item.controller == Some(link.id))
                        .map(|item| crate::BondPort {
                            name: item.name.clone(),
                        })
                        .collect(),
                ),
                options: None,
            }),
        }),
        InterfaceType::Vlan => {
            Interface::Vlan(crate::VlanInterface { base, vlan: None })
        }
        InterfaceType::IpVlan => {
            Interface::IpVlan(crate::IpVlanInterface { base, ipvlan: None })
        }
        InterfaceType::Vrf => {
            Interface::Vrf(crate::VrfInterface { base, vrf: None })
        }
        InterfaceType::Vxlan => {
            Interface::Vxlan(crate::VxlanInterface { base, vxlan: None })
        }
        InterfaceType::Wireguard => {
            Interface::Wireguard(crate::WireguardInterface {
                base,
                wireguard: None,
            })
        }
        InterfaceType::Macsec => {
            Interface::Macsec(crate::MacsecInterface { base, macsec: None })
        }
        InterfaceType::OvsBridge => {
            Interface::OvsBridge(crate::OvsBridgeInterface {
                base,
                bridge: Some(BridgeConfig {
                    ports: Some(
                        snapshot
                            .links
                            .iter()
                            .filter(|item| item.controller == Some(link.id))
                            .map(|item| BridgePort {
                                name: item.name.clone(),
                                vlan: None,
                                link_aggregation: None,
                                external_ids: None,
                            })
                            .collect(),
                    ),
                    ..BridgeConfig::default()
                }),
            })
        }
        InterfaceType::Ethernet => {
            Interface::Ethernet(EthernetInterface { base })
        }
        InterfaceType::Tun => Interface::Tun(UnknownInterface { base }),
        InterfaceType::WifiCfg | InterfaceType::Unknown => {
            Interface::Unknown(UnknownInterface { base })
        }
    }
}

fn ipv4_from_observed(link: LinkId, addresses: &[ObservedAddress]) -> Ipv4 {
    let addresses = addresses
        .iter()
        .filter(|address| {
            address.link == link && address.family == IpFamily::Ipv4
        })
        .map(ip_addr_from_observed)
        .collect::<Vec<_>>();
    if addresses.is_empty() {
        return Ipv4 {
            enabled: Some(false),
            ..Ipv4::default()
        };
    }
    Ipv4 {
        enabled: Some(true),
        dhcp: addresses
            .iter()
            .any(|address| address.valid_life_time.is_some())
            .then_some(true),
        addresses: Some(addresses),
        ..Ipv4::default()
    }
}

fn ipv6_from_observed(link: LinkId, addresses: &[ObservedAddress]) -> Ipv6 {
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
        return Ipv6 {
            enabled: Some(false),
            ..Ipv6::default()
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
    Ipv6 {
        enabled: Some(true),
        dhcp: dhcp.then_some(true),
        autoconf: autoconf.then_some(true),
        addresses: Some(addresses),
        ..Ipv6::default()
    }
}

fn ip_addr_from_observed(address: &ObservedAddress) -> crate::IpAddrConfig {
    crate::IpAddrConfig {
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

fn rule_from_observed(rule: &ObservedRule) -> NetworkRouteRule {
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

fn link_state(oper_state: &str) -> crate::LinkState {
    match oper_state.trim().to_ascii_lowercase().as_str() {
        "up" => crate::LinkState::Up,
        "dormant" => crate::LinkState::Dormant,
        "down" => crate::LinkState::Down,
        "lowerlayerdown" | "lower-layer-down" => {
            crate::LinkState::LowerLayerDown
        }
        "testing" => crate::LinkState::Testing,
        _ => crate::LinkState::Unknown,
    }
}

fn uppercase_mac(value: &str) -> String {
    value.to_ascii_uppercase()
}

fn wifi_state(state: WifiLinkState) -> WifiState {
    match state {
        WifiLinkState::Online
        | WifiLinkState::Verifying
        | WifiLinkState::AddressConfiguration => WifiState::Completed,
        WifiLinkState::Associating | WifiLinkState::Authenticating => {
            WifiState::Connecting
        }
        WifiLinkState::Scanning | WifiLinkState::Reconnecting => {
            WifiState::Scanning
        }
        WifiLinkState::Disabled
        | WifiLinkState::Degraded
        | WifiLinkState::Blocked => WifiState::Disconnected,
    }
}

fn wifi_auth_type(security: WifiSecurity) -> WifiAuthType {
    match security {
        WifiSecurity::Open => WifiAuthType::Open,
        WifiSecurity::Wpa2Psk => WifiAuthType::Wpa2Psk,
        WifiSecurity::Wpa3Psk => WifiAuthType::Wpa3Psk,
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
