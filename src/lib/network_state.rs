// SPDX-License-Identifier: Apache-2.0

//! Public version 1 network-state schema and apply context input.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use serde::{Deserialize, Serialize};
use zyri_derive::JsonDisplayHideSecrets;

use crate::{
    BaseInterface, DnsCacheDesired, DnsGroupDesired, DnsUpstreamDesired, Error,
    ErrorCode, Interface, InterfaceAutoConnect, InterfaceIdentifier,
    InterfaceState, InterfaceType, Interfaces, IpFamily, IpPrefix, LinkId,
    NipartInterface, NipartWaitOnline, RadioConfig, ResolverDesired,
    Retryability, StaticRoute, StaticRule, UnknownInterface, WifiConfig,
    WifiDesired, WifiProfile, WifiSecurity, WifiState, merge_radio_config,
};

/// Network-state schema version emitted and accepted by Zyri.
pub const NETWORK_STATE_VERSION: u32 = 1;

const MAX_INTERFACES: usize = 128;
const MAX_ROUTES: usize = 2048;
const MAX_RULES: usize = 512;
const MAX_WIFI_PROFILES: usize = 64;
const MAX_PROFILE_ID_BYTES: usize = 128;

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
    pub wait_online: Option<NipartWaitOnline>,
    #[serde(default)]
    pub routes: Routes,
    #[serde(
        default,
        rename = "route-rules",
        skip_serializing_if = "Option::is_none"
    )]
    pub route_rules: Option<RouteRules>,
    #[serde(
        default,
        rename = "dns-resolver",
        skip_serializing_if = "Option::is_none"
    )]
    pub dns_resolver: Option<DnsResolver>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub radio: Option<RadioConfig>,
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
    /// Creates an empty current-version network state.
    pub const fn empty() -> Self {
        Self {
            version: NETWORK_STATE_VERSION,
            description: None,
            wait_online: None,
            routes: Routes {
                running: None,
                config: None,
            },
            route_rules: None,
            dns_resolver: None,
            radio: None,
            interfaces: Interfaces::new(),
        }
    }

    /// Parses one public network-state YAML document.
    pub fn from_yaml(value: &[u8]) -> Result<Self, rmsd_yaml::Error> {
        rmsd_yaml::from_reader(value)
    }

    /// Returns one running interface by kernel ifindex identity.
    pub fn interface_by_id(&self, id: LinkId) -> Option<&Interface> {
        self.interfaces
            .iter()
            .find(|interface| interface.link_id() == id)
    }

    /// Returns one running interface by kernel interface name.
    pub fn interface_by_name(&self, name: &str) -> Option<&Interface> {
        self.interfaces
            .iter()
            .find(|interface| interface.name() == name)
    }

    /// Returns whether one running interface owns an address.
    pub fn interface_has_address(
        &self,
        id: LinkId,
        address: IpAddr,
        prefix_len: u8,
    ) -> bool {
        let Some(interface) = self.interface_by_id(id) else {
            return false;
        };
        let base = interface.base();
        base.ipv4
            .as_ref()
            .and_then(|ipv4| ipv4.addresses.as_deref())
            .into_iter()
            .flatten()
            .chain(
                base.ipv6
                    .as_ref()
                    .and_then(|ipv6| ipv6.addresses.as_deref())
                    .into_iter()
                    .flatten(),
            )
            .any(|item| item.ip == address && item.prefix_length == prefix_len)
    }

    /// Returns carrier state for one running interface.
    pub fn interface_carrier(&self, id: LinkId) -> Option<bool> {
        self.interface_by_id(id)
            .map(|interface| interface.base().carrier)
    }

    /// Returns the configured profile with the requested stable ID.
    pub fn profile(&self, id: &str) -> Option<&Interface> {
        self.interfaces.get(id)
    }

    /// Iterates over managed interface profiles.
    pub fn profiles(&self) -> impl Iterator<Item = &Interface> {
        self.interfaces.profiles()
    }

    /// Assigns the internal activation priority of every profile.
    ///
    /// Follows nipart/nmstate dependency ordering: a parent activates before
    /// its child and a controller before its ports. Standalone WireGuard VPN
    /// profiles are placed after every non-VPN profile. Lower values activate
    /// first; non-up profiles receive `None`.
    pub fn assign_up_priority(&mut self) {
        let up_ids = self
            .interfaces
            .iter()
            .filter(|interface| interface.up())
            .map(|interface| interface.profile_id().to_owned())
            .collect::<BTreeSet<_>>();
        let mut aliases = BTreeMap::new();
        for interface in self.interfaces.iter() {
            let profile = interface.profile_id().to_owned();
            aliases.insert(interface.name().to_owned(), profile.clone());
            aliases.insert(profile.clone(), profile.clone());
            if !interface.base().kernel_iface_name.is_empty() {
                aliases.insert(
                    interface.base().kernel_iface_name.clone(),
                    profile.clone(),
                );
            }
            if let Some(profile_name) = interface.base().profile_name.as_ref() {
                aliases.insert(profile_name.clone(), profile);
            }
        }

        let mut edges = Vec::new();
        for interface in self.interfaces.iter() {
            let profile_id = interface.profile_id();
            if !up_ids.contains(profile_id) {
                continue;
            }
            if let Some(parent) = interface.parent()
                && let Some(parent_id) = aliases.get(parent)
                && parent_id != profile_id
                && up_ids.contains(parent_id)
            {
                edges.push((parent_id.clone(), profile_id.to_owned()));
            }
            if interface.is_controller() {
                for port in interface.ports().into_iter().flatten() {
                    if let Some(port_id) = aliases.get(port)
                        && port_id != profile_id
                        && up_ids.contains(port_id)
                    {
                        edges.push((profile_id.to_owned(), port_id.clone()));
                    }
                }
            }
        }

        let mut priorities = up_ids
            .iter()
            .map(|profile| (profile.clone(), 0u32))
            .collect::<BTreeMap<_, _>>();
        relax_up_priority_edges(&edges, &mut priorities, up_ids.len());

        let vpn_ids = self
            .interfaces
            .iter()
            .filter(|interface| {
                interface.up()
                    && matches!(
                        interface,
                        Interface::Wireguard(_) | Interface::Ipsec(_)
                    )
            })
            .map(|interface| interface.profile_id().to_owned())
            .collect::<BTreeSet<_>>();
        if !vpn_ids.is_empty() {
            let vpn_base = priorities
                .iter()
                .filter(|(profile, _)| !vpn_ids.contains(*profile))
                .map(|(_, priority)| *priority)
                .max()
                .map_or(0, |priority| priority.saturating_add(1));
            for profile in &vpn_ids {
                if let Some(priority) = priorities.get_mut(profile) {
                    *priority = (*priority).max(vpn_base);
                }
            }
            relax_up_priority_edges(&edges, &mut priorities, up_ids.len());
        }

        for interface in self.interfaces.iter_mut() {
            interface.base_mut().up_priority = if interface.up() {
                priorities.get(interface.profile_id()).copied()
            } else {
                None
            };
        }
    }

    /// Creates a state from an ordered interface list.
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
                Ok(RouteEntry {
                    state: None,
                    destination: Some(destination),
                    next_hop_interface: route.profile.clone(),
                    next_hop_address: route
                        .gateway
                        .map(|gateway| gateway.to_string()),
                    metric: route.metric.map(i64::from),
                    table_id: Some(route.table),
                    weight: route.weight,
                    route_type: route.route_type,
                    cwnd: route.cwnd,
                    initcwnd: route.initcwnd,
                    initrwnd: route.initrwnd,
                    mtu: route.mtu,
                    quickack: route.quickack,
                    advmss: route.advmss,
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
            .map(|rule| RouteRuleEntry {
                state: None,
                family: Some(match rule.family {
                    IpFamily::Ipv4 => AddressFamily::Ipv4,
                    IpFamily::Ipv6 => AddressFamily::Ipv6,
                }),
                source: rule.source.map(|source| source.to_string()),
                destination: rule
                    .destination
                    .map(|destination| destination.to_string()),
                priority: rule.priority.map(i64::from),
                table_id: rule.action.is_none().then_some(rule.table),
                fwmark: rule.fwmark,
                fwmask: rule.fwmask.filter(|mask| *mask != u32::MAX),
                action: rule.action,
                iif: rule.iifname,
                suppress_prefix_length: rule.suppress_prefix_length,
            })
            .collect::<Vec<_>>();
        self.route_rules = (!rules.is_empty()).then_some(RouteRules {
            running: None,
            config: Some(rules),
        });
    }

    /// Returns whether the state has no configured resources.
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
            && self.radio.as_ref().is_none_or(RadioConfig::is_empty)
    }

    /// Returns whether this document contains no desired or running changes.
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
            && self.radio.as_ref().is_none_or(RadioConfig::is_empty)
    }

    /// Returns virtual-link interfaces with parent references rewritten to
    /// profile identifiers.
    pub fn virtual_links(&self) -> Vec<Interface> {
        let aliases = self.profile_aliases();
        let mut links = Vec::new();
        for interface in self.interfaces.profiles() {
            if !interface.is_virtual() {
                continue;
            }
            let mut interface = interface.clone();
            remap_virtual_parent(&mut interface, &aliases);
            links.push(interface);
        }
        links
    }

    /// Returns one virtual-link interface by profile.
    pub fn virtual_link(&self, profile: &str) -> Option<Interface> {
        let mut interface = self.profile(profile)?.clone();
        if !interface.is_virtual() {
            return None;
        }
        remap_virtual_parent(&mut interface, &self.profile_aliases());
        Some(interface)
    }

    /// Selects the PHY used by an unbound `wifi-cfg`.
    ///
    /// Explicitly ignored, absent, or down PHYs are not eligible. Prefer a
    /// declared PHY that is currently observed, then any observed PHY that is
    /// not excluded by a desired profile, and finally a declared PHY or the
    /// `wlan0` fallback when no observation is available.
    fn unbound_wifi_phy(&self, observed: Option<&NetworkState>) -> String {
        let eligible = |interface: &Interface| {
            interface.iface_type() == InterfaceType::WifiPhy
                && interface.base().state == InterfaceState::Up
        };
        let observed_links = observed
            .map(|state| {
                state.interfaces.iter().filter(|interface| {
                    interface.iface_type() == InterfaceType::WifiPhy
                })
            })
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();
        if !observed_links.is_empty() {
            for interface in
                self.profiles().filter(|interface| eligible(interface))
            {
                let Ok(selector) = interface.selector() else {
                    continue;
                };
                if observed_links
                    .iter()
                    .any(|observed| selector.matches(observed))
                {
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
                    .filter(move |observed| selector.matches(observed))
                    .map(|observed| observed.name())
            })
            .collect::<std::collections::BTreeSet<_>>();
        if let Some(link) = observed_links
            .iter()
            .find(|link| !ineligible_links.contains(link.name()))
        {
            return link.name().to_owned();
        }
        if let Some(interface) =
            self.profiles().find(|interface| eligible(interface))
        {
            return interface.profile_id().to_owned();
        }
        "wlan0".to_owned()
    }

    /// Materializes implicit Wi-Fi physical profiles referenced by `wifi-cfg`
    /// documents and copies their layer-3 configuration onto the bound PHY.
    ///
    /// A `wifi-cfg` interface may pin itself to a PHY with `base-iface` even
    /// when that PHY is not otherwise declared in the desired document. An
    /// unbound `wifi-cfg` uses the first declared or observed Wi-Fi PHY.
    ///
    /// This is the explicit-activation form. Persistent desired state should
    /// use [`Self::bind_wifi_profiles`] and
    /// [`Self::project_connected_wifi_profiles`] instead so a PHY never stores
    /// another profile's layer-3 intent.
    #[cfg(test)]
    pub(crate) fn materialize_wifi_profiles(
        &mut self,
        observed: Option<&NetworkState>,
    ) {
        for (index, profile_id) in self.bind_wifi_profiles(observed) {
            let Some(cfg) = self.interfaces.as_slice().get(index) else {
                continue;
            };
            if !cfg.up() {
                continue;
            }
            let cfg_ipv4 = cfg.base().ipv4.clone();
            let cfg_ipv6 = cfg.base().ipv6.clone();
            let Some(phy_index) = self.wifi_phy_index(&profile_id) else {
                continue;
            };
            let phy = self.interfaces.as_mut_slice()[phy_index].base_mut();
            // An explicitly ignored PHY must not be re-adopted merely
            // because a userspace profile still references it.
            if phy.state != InterfaceState::Ignore {
                phy.state = InterfaceState::Up;
                if phy.ipv4.is_none() {
                    phy.ipv4 = cfg_ipv4;
                }
                if phy.ipv6.is_none() {
                    phy.ipv6 = cfg_ipv6;
                }
            }
        }
    }

    /// Creates the physical profiles a `wifi-cfg` needs for Wi-Fi policy.
    ///
    /// The created `wifi-phy` carries the kernel identity and the target PHY
    /// state, but no layer-3 configuration. Bind every `wifi-cfg` before
    /// handing the state to the Wi-Fi worker; layer-3 intent is projected only
    /// onto the PHY that is currently associated with the matching SSID.
    ///
    /// Returns the `(cfg index, target profile ID)` pairs that were bound.
    pub fn bind_wifi_profiles(
        &mut self,
        observed: Option<&NetworkState>,
    ) -> Vec<(usize, String)> {
        let first_phy = self.unbound_wifi_phy(observed);
        let mut aliases = self.profile_aliases();
        let cfg_indices = self
            .interfaces
            .iter()
            .enumerate()
            .filter_map(|(index, interface)| {
                (interface.iface_type() == InterfaceType::WifiCfg)
                    .then_some(index)
            })
            .collect::<Vec<_>>();
        let mut bindings = Vec::with_capacity(cfg_indices.len());
        for index in cfg_indices {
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
            if self.profile(&profile_id).is_none() {
                let observed_link = observed.and_then(|state| {
                    state.interfaces.iter().find(|interface| {
                        interface.iface_type() == InterfaceType::WifiPhy
                            && (interface.name() == requested
                                || interface.name() == profile_id
                                || interface.profile_id() == profile_id)
                    })
                });
                self.create_wifi_phy_profile(&profile_id, index, observed_link);
                aliases.insert(requested.clone(), profile_id.clone());
                aliases.insert(profile_id.clone(), profile_id.clone());
            }
            if let Some(interface) =
                self.interfaces.as_mut_slice().get_mut(index)
                && let Interface::WifiCfg(cfg) = interface
                && let Some(wifi) = cfg.wifi.as_mut()
            {
                wifi.base_iface = Some(profile_id.clone());
            }
            bindings.push((index, profile_id));
        }
        bindings
    }

    /// Removes runtime-only `wifi-phy` profiles that are not backed by the
    /// durable saved document.
    ///
    /// The event path applies a synthetic PHY carrying the associated
    /// `wifi-cfg` layer-3 configuration in memory. Those profiles must not be
    /// retained in the reconciler's desired view after the association goes
    /// away; they are recreated on the next connection event.
    pub fn retain_saved_wifi_phys(&mut self, saved: &NetworkState) {
        let saved_phys = saved
            .interfaces
            .iter()
            .filter(|interface| {
                interface.iface_type() == InterfaceType::WifiPhy
            })
            .collect::<Vec<_>>();
        self.interfaces.retain(|interface| {
            if interface.iface_type() != InterfaceType::WifiPhy {
                return true;
            }
            saved_phys.iter().any(|saved| {
                saved.profile_id() == interface.profile_id()
                    || saved.name() == interface.name()
                    || (!saved.base().kernel_iface_name.is_empty()
                        && saved.base().kernel_iface_name
                            == interface.base().kernel_iface_name)
                    || saved
                        .selector()
                        .is_ok_and(|selector| selector.matches(interface))
            })
        });
    }

    /// Projects the layer-3 configuration of a `wifi-cfg` onto the Wi-Fi PHY
    /// that is currently associated with its SSID.
    ///
    /// This is the event-driven memory-only state: only the network that is
    /// actually connected owns the PHY's address and DHCP policy. A
    /// `wifi-phy` with its own `wifi` section keeps its configured layer-3
    /// state untouched.
    pub fn project_connected_wifi_profiles(&mut self, observed: &NetworkState) {
        let cfg_indices = self
            .interfaces
            .iter()
            .enumerate()
            .filter_map(|(index, interface)| {
                (interface.iface_type() == InterfaceType::WifiCfg)
                    .then_some(index)
            })
            .collect::<Vec<_>>();
        for index in cfg_indices {
            let Some(cfg) = self.interfaces.as_slice().get(index).cloned()
            else {
                continue;
            };
            if !cfg.up() {
                continue;
            }
            let Some(connected) = observed
                .interfaces
                .iter()
                .find(|link| wifi_cfg_targets_connected_phy(&cfg, link))
            else {
                continue;
            };
            let Some(profile_id) =
                self.ensure_observed_wifi_phy(connected, &cfg)
            else {
                continue;
            };
            let cfg_ipv4 = cfg.base().ipv4.clone();
            let cfg_ipv6 = cfg.base().ipv6.clone();
            if let Some(interface) =
                self.interfaces.as_mut_slice().get_mut(index)
                && let Interface::WifiCfg(cfg) = interface
                && let Some(wifi) = cfg.wifi.as_mut()
            {
                wifi.base_iface = Some(profile_id.clone());
            }
            if cfg_ipv4.is_none() && cfg_ipv6.is_none() {
                continue;
            }
            let Some(phy_index) = self.wifi_phy_index(&profile_id) else {
                continue;
            };
            let phy = &mut self.interfaces.as_mut_slice()[phy_index];
            // A PHY that owns its own `wifi` login information also owns its
            // layer-3 configuration.
            if phy.wifi().is_some() {
                continue;
            }
            let phy = phy.base_mut();
            if phy.state != InterfaceState::Ignore {
                phy.state = InterfaceState::Up;
                phy.ipv4 = cfg_ipv4;
                phy.ipv6 = cfg_ipv6;
            }
        }
    }

    fn wifi_phy_index(&self, profile_id: &str) -> Option<usize> {
        self.interfaces.iter().position(|interface| {
            interface.iface_type() == InterfaceType::WifiPhy
                && interface.profile_id() == profile_id
        })
    }

    fn create_wifi_phy_profile(
        &mut self,
        profile_id: &str,
        cfg_index: usize,
        observed_link: Option<&crate::Interface>,
    ) {
        let Some(cfg) = self.interfaces.as_slice().get(cfg_index) else {
            return;
        };
        let name = observed_link.map_or_else(
            || profile_id.chars().take(15).collect::<String>(),
            |interface| interface.name().to_owned(),
        );
        let permanent_mac = observed_link.and_then(|interface| {
            interface
                .base()
                .permanent_mac_address
                .as_deref()
                .or(interface.base().mac_address.as_deref())
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
        });
        let identifier = permanent_mac
            .as_ref()
            .map(|_| InterfaceIdentifier::MacAddress);
        let base = BaseInterface {
            name,
            kernel_iface_name: observed_link
                .map(|interface| interface.name().to_owned())
                .unwrap_or_default(),
            profile_name: Some(profile_id.to_owned()),
            identifier,
            state: cfg.base().state,
            auto_connect: cfg.base().auto_connect.clone(),
            mtu: cfg.base().mtu,
            permanent_mac_address: permanent_mac,
            ..BaseInterface::default()
        };
        self.interfaces
            .push(Interface::WifiPhy(crate::WifiPhyInterface {
                base,
                wifi: None,
            }));
    }

    fn ensure_observed_wifi_phy(
        &mut self,
        observed: &crate::Interface,
        cfg: &crate::Interface,
    ) -> Option<String> {
        if let Some(existing) = self.interfaces.profiles().find(|interface| {
            interface.iface_type() == InterfaceType::WifiPhy
                && (interface.profile_id() == observed.profile_id()
                    || interface.name() == observed.name()
                    || (!observed.base().kernel_iface_name.is_empty()
                        && interface.base().kernel_iface_name
                            == observed.base().kernel_iface_name))
        }) {
            return Some(existing.profile_id().to_owned());
        }
        let profile_id = observed.profile_id().to_owned();
        if profile_id.is_empty() || self.profile(&profile_id).is_some() {
            return None;
        }
        let permanent_mac = observed
            .base()
            .permanent_mac_address
            .as_deref()
            .or(observed.base().mac_address.as_deref())
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
        let identifier = permanent_mac
            .as_ref()
            .map(|_| InterfaceIdentifier::MacAddress);
        let base = BaseInterface {
            name: observed.name().to_owned(),
            kernel_iface_name: if observed.base().kernel_iface_name.is_empty() {
                observed.name().to_owned()
            } else {
                observed.base().kernel_iface_name.clone()
            },
            profile_name: Some(profile_id.clone()),
            identifier,
            state: InterfaceState::Up,
            auto_connect: cfg.base().auto_connect.clone(),
            mtu: cfg.base().mtu,
            permanent_mac_address: permanent_mac,
            ..BaseInterface::default()
        };
        self.interfaces
            .push(Interface::WifiPhy(crate::WifiPhyInterface {
                base,
                wifi: None,
            }));
        Some(profile_id)
    }

    /// Returns Wi-Fi policy grouped by managed Wi-Fi interface profile.
    pub fn wifi(&self) -> Vec<WifiDesired> {
        self.wifi_filtered(|_| true)
    }

    /// Returns Wi-Fi policy for the Wi-Fi worker.
    ///
    /// Profiles with `auto-connect: false` are manual and stay out of the
    /// worker's network list until an explicit apply or activation adds them
    /// to `manual_activations`. Otherwise shuli would reconnect them at daemon
    /// startup or as a fallback when no automatic network is visible.
    pub fn wifi_with_manual_activations(
        &self,
        manual_activations: &BTreeSet<String>,
    ) -> Vec<WifiDesired> {
        self.wifi_filtered(|interface| {
            !interface
                .base()
                .auto_connect
                .as_ref()
                .is_some_and(InterfaceAutoConnect::is_manual)
                || manual_activations.contains(interface.profile_id())
        })
    }

    fn wifi_filtered<F>(&self, include: F) -> Vec<WifiDesired>
    where
        F: Fn(&Interface) -> bool,
    {
        let first_phy = self
            .interfaces
            .iter()
            .find(|interface| interface.iface_type() == InterfaceType::WifiPhy)
            .map(Interface::profile_id);
        let mut grouped = BTreeMap::<String, WifiDesired>::new();
        let mut wifi_profiles =
            self.interfaces.iter().filter_map(|interface| {
                if !include(interface) {
                    return None;
                }
                if interface.iface_type() == InterfaceType::WifiPhy {
                    interface
                        .wifi()
                        .map(|wifi| (interface.profile_id().to_owned(), wifi))
                } else if interface.iface_type() == InterfaceType::WifiCfg {
                    // An explicitly down userspace profile must not keep its
                    // network in the PHY policy; otherwise it would be
                    // reconnected by the next policy refresh.
                    if !interface.up() {
                        return None;
                    }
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
    pub fn wifi_for_profile(&self, profile: &str) -> Option<WifiDesired> {
        self.wifi().into_iter().find(|wifi| wifi.profile == profile)
    }

    /// Converts configured route entries into planner routes.
    pub fn configured_routes(&self) -> Result<Vec<StaticRoute>, Error> {
        let aliases = self.route_profile_aliases();
        self.configured_routes_with_aliases(&aliases)
    }

    /// Converts the configured routes that are active on one live link.
    ///
    /// A route targeting a `wifi-cfg` profile only belongs to the physical
    /// PHY while that userspace profile is the one associated with the link.
    /// Saved profiles for other SSIDs must not install their routes on the
    /// currently connected PHY.
    pub(crate) fn configured_routes_for_profile(
        &self,
        profile: &Interface,
        observed_link: &Interface,
    ) -> Result<Vec<StaticRoute>, Error> {
        let aliases = self.route_aliases_for_profile(profile, observed_link);
        let profile_id = profile.profile_id();
        let mut routes = self.configured_routes_with_aliases(&aliases)?;
        routes.retain(|route| {
            route.route_type.is_none()
                && route.profile.as_deref() == Some(profile_id)
        });
        Ok(routes)
    }

    fn configured_routes_with_aliases(
        &self,
        aliases: &BTreeMap<String, String>,
    ) -> Result<Vec<StaticRoute>, Error> {
        let config_routes = self.routes.config.as_deref().unwrap_or_default();
        for route in config_routes {
            if let Some(destination) = route.destination.as_deref() {
                if destination.is_empty() {
                    return Err(invalid(format!(
                        "route has invalid destination {destination:?}"
                    )));
                }
                parse_prefix(destination)?;
            }
        }
        config_routes
            .iter()
            .filter(|route| {
                !matches!(
                    route.state,
                    Some(
                        RouteState::Absent
                            | RouteState::Ignore
                            | RouteState::Saved
                    )
                )
            })
            .map(|route| {
                let destination = route
                    .destination
                    .as_deref()
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| invalid("route is missing destination"))?;
                let destination = parse_prefix(destination)?;
                let is_non_unicast = route.route_type.is_some();
                let destination = if is_non_unicast {
                    Some(destination)
                } else {
                    (!is_default_prefix(destination)).then_some(destination)
                };
                let profile = match route
                    .next_hop_interface
                    .as_deref()
                    .filter(|value| !value.is_empty())
                {
                    Some(profile) if is_non_unicast => Some(profile.to_owned()),
                    Some(profile) => Some(
                        aliases
                            .get(profile)
                            .cloned()
                            .unwrap_or_else(|| profile.to_owned()),
                    ),
                    None if is_non_unicast => None,
                    None => {
                        return Err(invalid(
                            "route is missing next-hop-interface",
                        ));
                    }
                };
                let gateway = if is_non_unicast {
                    if route.next_hop_address.is_some() {
                        return Err(invalid(
                            "non-unicast route cannot have next-hop-address",
                        ));
                    }
                    None
                } else {
                    route
                        .next_hop_address
                        .as_deref()
                        .map(parse_optional_address)
                        .transpose()?
                        .flatten()
                };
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
                    weight: route.weight,
                    route_type: route.route_type,
                    cwnd: route.cwnd,
                    initcwnd: route.initcwnd,
                    initrwnd: route.initrwnd,
                    mtu: route.mtu,
                    quickack: route.quickack,
                    advmss: route.advmss,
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
            .filter(|rule| !matches!(rule.state, Some(RouteRuleState::Absent)))
            .map(|rule| {
                let source =
                    rule.source.as_deref().map(parse_prefix).transpose()?;
                let destination = rule
                    .destination
                    .as_deref()
                    .map(parse_prefix)
                    .transpose()?;
                let family = match rule.family {
                    Some(AddressFamily::Ipv4) => IpFamily::Ipv4,
                    Some(AddressFamily::Ipv6) => IpFamily::Ipv6,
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
                if rule.fwmask.is_some() && rule.fwmark.is_none() {
                    return Err(invalid("route-rule fwmask requires fwmark"));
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
                    fwmask: rule.fwmask.filter(|mask| *mask != u32::MAX),
                    action: rule.action,
                    suppress_prefix_length: rule.suppress_prefix_length,
                })
            })
            .collect()
    }

    /// Returns resolver-file ownership policy.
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
        if self.radio != previous.radio {
            diff.radio = self.radio.clone();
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
                    .get_or_insert_with(RouteRules::default)
                    .config
                    .get_or_insert_with(Vec::new)
                    .push(rule.clone());
            }
        }
        for rule in previous_rules {
            if !rules.contains(rule) {
                let mut absent = rule.clone();
                absent.state = Some(RouteRuleState::Absent);
                diff.route_rules
                    .get_or_insert_with(RouteRules::default)
                    .config
                    .get_or_insert_with(Vec::new)
                    .push(absent);
            }
        }

        if self.dns_resolver != previous.dns_resolver {
            diff.dns_resolver = self.dns_resolver.clone();
            if diff.dns_resolver.is_none() && previous.dns_resolver.is_some() {
                diff.dns_resolver = Some(DnsResolver::default());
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
                let duplicates = self
                    .interfaces
                    .iter()
                    .filter(|interface| interface.profile_id() == profile)
                    .map(|interface| {
                        format!(
                            "{} ({})",
                            interface.name(),
                            interface.iface_type().as_str()
                        )
                    })
                    .collect::<Vec<_>>();
                return Err(invalid(format!(
                    "duplicate interface profile {profile:?}: {}",
                    duplicates.join(", ")
                )));
            }
        }
        for wifi in self.wifi() {
            wifi.validate()?;
            let Some(profile) = self.profile(&wifi.profile) else {
                // An unbound userspace `wifi-cfg` has no kernel profile until
                // the daemon resolves it against the observed Wi-Fi PHYs.
                // The userspace profile itself was validated above.
                if self.interfaces.wifi_cfg(&wifi.profile).is_some() {
                    continue;
                }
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
        let mut special_routes: HashMap<
            (Option<IpPrefix>, u32, u32),
            crate::RouteType,
        > = HashMap::new();
        for route in self.configured_routes()? {
            route.validate()?;
            // A partial apply may add a route to a profile that exists in the
            // saved configuration but is omitted from this document. The
            // merged apply validates affected route targets against the
            // effective interface set.
            if let Some(route_type) = route.route_type {
                let metric = route.metric.unwrap_or(match route.family()? {
                    IpFamily::Ipv4 => 0,
                    IpFamily::Ipv6 => 1024,
                });
                let key = (route.destination, route.table, metric);
                if let Some(existing) = special_routes.get(&key) {
                    if *existing != route_type {
                        return Err(invalid(format!(
                            "multiple special routes to {} in table {} with \
                             metric {} are not allowed",
                            route.destination.map_or_else(
                                || "unknown".to_owned(),
                                |dst| dst.to_string()
                            ),
                            route.table,
                            metric
                        )));
                    }
                    continue;
                }
                special_routes.insert(key, route_type);
            }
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
        if let Some(dns) = self.dns_resolver.as_ref() {
            if let Some(config) = dns.config.as_ref() {
                validate_dns_resolver_client(config)?;
            }
            if let Some(cache_config) = dns.cache.as_ref() {
                let desired_cache = desired_dns_cache(cache_config)?;
                desired_cache.validate()?;
            }
            if let Some(cache) = self.cache()? {
                validate_cache_resolver_bind(dns.config.as_ref(), &cache)?;
                // Interface references are validated after merging with
                // saved configuration, because a partial DNS document may
                // reference a profile that is not repeated in the same
                // document.
            }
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
            if route.route_type.is_some() {
                continue;
            }
            let Some(target) = route.profile.as_deref() else {
                continue;
            };
            if profiles.contains(target) {
                continue;
            }
            // Routes may target a userspace `wifi-cfg` by name or SSID. The
            // target resolves to the connected PHY at apply time.
            if self
                .interfaces
                .wifi_profiles()
                .any(|profile| wifi_cfg_matches_name(profile, target))
            {
                continue;
            }
            return Err(invalid(format!(
                "static route references unknown profile {target:?}"
            )));
        }
        if let Some(cache) = self.cache()? {
            cache.validate_references(&profiles)?;
        }
        Ok(())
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

    /// Returns route aliases that currently resolve to one live link.
    fn route_aliases_for_profile(
        &self,
        profile: &Interface,
        observed_link: &Interface,
    ) -> BTreeMap<String, String> {
        let target = self.profile(profile.profile_id()).unwrap_or(profile);
        let profile_id = target.profile_id().to_owned();
        let mut aliases = BTreeMap::new();
        for name in [
            Some(target.name()),
            Some(target.profile_id()),
            target.base().profile_name.as_deref(),
            (!target.base().kernel_iface_name.is_empty())
                .then_some(target.base().kernel_iface_name.as_str()),
        ]
        .into_iter()
        .flatten()
        .filter(|name| !name.is_empty())
        {
            aliases.insert(name.to_owned(), profile_id.clone());
        }
        if target.iface_type() != InterfaceType::WifiPhy {
            return aliases;
        }
        let Some(observed_wifi) = observed_link.wifi() else {
            return aliases;
        };
        if observed_link.iface_type() != InterfaceType::WifiPhy
            || observed_wifi.state != Some(crate::WifiState::Completed)
            || observed_wifi.ssid.is_empty()
        {
            return aliases;
        }
        for cfg in self.interfaces.wifi_profiles() {
            if !cfg.up() {
                continue;
            }
            let Some(wifi) = cfg.wifi() else {
                continue;
            };
            if wifi.ssid != observed_wifi.ssid {
                continue;
            }
            if let Some(base) =
                wifi.base_iface.as_deref().filter(|base| !base.is_empty())
                && !wifi_phy_matches_base(target, base)
                && !wifi_phy_matches_base(observed_link, base)
            {
                continue;
            }
            for name in [
                Some(cfg.name()),
                Some(cfg.profile_id()),
                cfg.base().profile_name.as_deref(),
                Some(wifi.ssid.as_str()),
            ]
            .into_iter()
            .flatten()
            .filter(|name| !name.is_empty())
            {
                aliases.insert(name.to_owned(), profile_id.clone());
            }
        }
        aliases
    }

    /// Returns aliases that configured routes may use as next-hop targets.
    ///
    /// Routes cannot target a userspace `wifi-cfg` profile directly, so its
    /// names and SSID resolve to the physical PHY profile the profile is
    /// bound to.
    fn route_profile_aliases(&self) -> BTreeMap<String, String> {
        let mut aliases = self.profile_aliases();
        let default_phy = self
            .interfaces
            .profiles()
            .find(|interface| interface.iface_type() == InterfaceType::WifiPhy)
            .map(Interface::profile_id);
        for interface in self.interfaces.wifi_profiles() {
            let Some(wifi) = interface.wifi() else {
                continue;
            };
            let target = wifi
                .base_iface
                .as_deref()
                .filter(|base| !base.is_empty())
                .and_then(|base| {
                    aliases.get(base).cloned().or_else(|| {
                        self.profile(base)
                            .map(|profile| profile.profile_id().to_owned())
                    })
                })
                .or_else(|| default_phy.map(str::to_owned));
            let Some(target) = target else {
                continue;
            };
            for name in [
                Some(interface.name()),
                Some(interface.profile_id()),
                interface.base().profile_name.as_deref(),
                Some(wifi.ssid.as_str()),
            ]
            .into_iter()
            .flatten()
            .filter(|name| !name.is_empty())
            {
                aliases
                    .entry(name.to_owned())
                    .or_insert_with(|| target.clone());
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

fn wifi_phy_matches_base(phy: &crate::Interface, base: &str) -> bool {
    phy.name() == base
        || phy.profile_id() == base
        || phy.base().kernel_iface_name == base
        || phy.base().profile_name.as_deref() == Some(base)
        || phy
            .base()
            .permanent_mac_address
            .as_deref()
            .is_some_and(|mac| mac.eq_ignore_ascii_case(base))
        || phy
            .base()
            .mac_address
            .as_deref()
            .is_some_and(|mac| mac.eq_ignore_ascii_case(base))
}

fn wifi_cfg_matches_name(profile: &crate::Interface, name: &str) -> bool {
    profile.name() == name
        || profile.profile_id() == name
        || profile.base().profile_name.as_deref() == Some(name)
        || profile.wifi().is_some_and(|wifi| wifi.ssid == name)
}

fn wifi_cfg_targets_connected_phy(
    cfg: &crate::Interface,
    phy: &crate::Interface,
) -> bool {
    if phy.iface_type() != InterfaceType::WifiPhy {
        return false;
    }
    let Some(wifi) = cfg.wifi() else {
        return false;
    };
    let Some(phy_wifi) = phy.wifi() else {
        return false;
    };
    if wifi.ssid.is_empty()
        || phy_wifi.ssid != wifi.ssid
        || phy_wifi.state != Some(crate::WifiState::Completed)
    {
        return false;
    }
    match wifi.base_iface.as_deref().filter(|base| !base.is_empty()) {
        Some(base) => wifi_phy_matches_base(phy, base),
        None => true,
    }
}

fn add_wifi_network(desired: &mut WifiDesired, wifi: &WifiConfig) {
    if wifi.ssid.is_empty() {
        return;
    }
    // `auth-type` is query-only. On apply, the authentication mode is
    // discovered from the AP by shuli; the stored password only determines
    // whether this is an open or encrypted profile.
    let security = if wifi.password.is_some() {
        WifiSecurity::Wpa2Psk
    } else {
        WifiSecurity::Open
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

fn remap_virtual_parent(
    interface: &mut Interface,
    aliases: &BTreeMap<String, String>,
) {
    let parent = match interface {
        Interface::Vlan(iface) => iface
            .vlan
            .as_mut()
            .and_then(|vlan| vlan.base_iface.as_mut()),
        Interface::IpVlan(iface) => iface
            .ipvlan
            .as_mut()
            .and_then(|ipvlan| ipvlan.base_iface.as_mut()),
        Interface::Vxlan(iface) => iface
            .vxlan
            .as_mut()
            .and_then(|vxlan| vxlan.base_iface.as_mut()),
        Interface::IpTunnel(iface) => iface
            .ip_tunnel
            .as_mut()
            .and_then(|tunnel| tunnel.base_iface.as_mut()),
        Interface::Macsec(iface) => iface
            .macsec
            .as_mut()
            .and_then(|macsec| macsec.base_iface.as_mut()),
        Interface::Hsr(iface) => {
            if let Some(config) = iface.hsr.as_mut() {
                for name in [
                    config.port1.as_mut(),
                    config.port2.as_mut(),
                    config.interlink.as_mut(),
                ]
                .into_iter()
                .flatten()
                {
                    if let Some(profile) = aliases.get(name.as_str()) {
                        *name = profile.clone();
                    }
                }
            }
            None
        }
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
pub struct Routes {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub running: Option<Vec<RouteEntry>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<Vec<RouteEntry>>,
}

/// `route-rules` section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct RouteRules {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub running: Option<Vec<RouteRuleEntry>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<Vec<RouteRuleEntry>>,
}

/// `dns-resolver` section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct DnsResolver {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub running: Option<DnsResolverClient>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<DnsResolverClient>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache: Option<DnsCacheConfig>,
}

/// DNS cache configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct DnsCacheConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_dns_bind")]
    pub bind: String,
    #[serde(default = "default_dns_cache_size")]
    pub max_cache_size: Option<u32>,
    #[serde(default = "default_true")]
    pub load_etc_hosts: bool,
    #[serde(default)]
    pub fallback: NipartDnsFallback,
    #[serde(default)]
    pub groups: Vec<NipartDnsUpstreamGroup>,
}

fn default_dns_bind() -> String {
    crate::DNS_DEFAULT_BIND.to_string()
}

fn default_dns_cache_size() -> Option<u32> {
    Some(crate::DNS_DEFAULT_CACHE_ENTRIES as u32)
}

const fn default_true() -> bool {
    true
}

impl Default for DnsCacheConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind: default_dns_bind(),
            max_cache_size: default_dns_cache_size(),
            load_etc_hosts: true,
            fallback: NipartDnsFallback::default(),
            groups: Vec::new(),
        }
    }
}

/// DNS fallback upstream group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NipartDnsFallback {
    #[serde(default = "default_true")]
    pub auto_dns: bool,
    #[serde(default)]
    pub nameservers: Vec<String>,
    #[serde(default)]
    pub disable_ipv6: bool,
}

impl Default for NipartDnsFallback {
    fn default() -> Self {
        Self {
            auto_dns: true,
            nameservers: Vec::new(),
            disable_ipv6: false,
        }
    }
}

/// Split-DNS group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NipartDnsUpstreamGroup {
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
pub struct DnsResolverClient {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub options: Option<Vec<String>>,
}

fn desired_resolver(client: &DnsResolverClient) -> ResolverDesired {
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

fn validate_dns_resolver_client(
    client: &DnsResolverClient,
) -> Result<(), Error> {
    if let Some(servers) = client.server.as_ref() {
        for server in servers {
            server.parse::<IpAddr>().map_err(|_| {
                invalid(format!("invalid DNS resolver server {server:?}"))
            })?;
        }
    }
    desired_resolver(client).validate()
}

fn desired_dns_cache(cache: &DnsCacheConfig) -> Result<DnsCacheDesired, Error> {
    let udp_bind = cache.bind.parse().map_err(|_| {
        invalid(format!("invalid DNS cache bind address {:?}", cache.bind))
    })?;
    let fallback_upstreams = cache
        .fallback
        .nameservers
        .iter()
        .map(|server| parse_dns_upstream(server))
        .collect::<Result<Vec<_>, _>>()?;
    let mut groups = cache
        .groups
        .iter()
        .map(|group| {
            Ok(DnsGroupDesired {
                id: group.name.clone(),
                domains: group.domains.clone(),
                upstreams: group
                    .nameservers
                    .iter()
                    .map(|server| parse_dns_upstream(server))
                    .collect::<Result<Vec<_>, _>>()?,
                disable_ipv6: group.disable_ipv6,
                from_dhcp: group.from_dhcp,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    if let Some(default) = groups.iter_mut().find(|group| group.id == "default")
    {
        for upstream in fallback_upstreams {
            if !default.upstreams.contains(&upstream) {
                default.upstreams.push(upstream);
            }
        }
    } else {
        groups.insert(
            0,
            DnsGroupDesired {
                id: "default".to_owned(),
                domains: Vec::new(),
                upstreams: fallback_upstreams,
                disable_ipv6: cache.fallback.disable_ipv6,
                from_dhcp: false,
            },
        );
    }
    let default_group = "default".to_owned();
    Ok(DnsCacheDesired {
        udp_bind,
        tcp_bind: None,
        max_entries: cache
            .max_cache_size
            .and_then(|value| usize::try_from(value).ok())
            .unwrap_or(crate::DNS_DEFAULT_CACHE_ENTRIES),
        load_etc_hosts: cache.load_etc_hosts,
        fallback_auto_dns: cache.fallback.auto_dns,
        fallback_disable_ipv6: cache.fallback.disable_ipv6,
        bind_resolver: true,
        default_group,
        groups,
    })
}

fn validate_cache_resolver_bind(
    config: Option<&DnsResolverClient>,
    cache: &DnsCacheDesired,
) -> Result<(), Error> {
    let Some(server) = config
        .and_then(|config| config.server.as_ref())
        .and_then(|servers| servers.first())
    else {
        return Err(invalid(
            "DNS cache is enabled but dns-resolver.config.server is not \
             defined",
        ));
    };
    let first = server.parse::<IpAddr>().map_err(|_| {
        invalid(format!("invalid DNS resolver server {server:?}"))
    })?;
    if !cache_bind_matches_server(cache.udp_bind, first) {
        return Err(invalid(format!(
            "DNS cache bind address {} must be the first entry of \
             dns-resolver.config.server, but got {server}",
            cache.udp_bind
        )));
    }
    Ok(())
}

fn cache_bind_matches_server(bind: SocketAddr, server: IpAddr) -> bool {
    if bind.ip() == server {
        return true;
    }
    if bind.ip().is_unspecified() {
        return match bind.ip() {
            IpAddr::V4(_) => server == IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(_) => server == IpAddr::V6(Ipv6Addr::LOCALHOST),
        };
    }
    false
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
    let address = match address {
        IpAddr::V4(address) => {
            let mask = if prefix_len == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(prefix_len.min(32)))
            };
            IpAddr::V4(std::net::Ipv4Addr::from(u32::from(address) & mask))
        }
        IpAddr::V6(address) => {
            let mask = if prefix_len == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(prefix_len.min(128)))
            };
            IpAddr::V6(std::net::Ipv6Addr::from(u128::from(address) & mask))
        }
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
        (Interface::Ipsec(target), Interface::Ipsec(source)) => {
            let (Some(target), Some(source)) =
                (target.ipsec.as_mut(), source.ipsec.as_ref())
            else {
                return Ok(());
            };
            if let Some(psk) = source.psk.as_ref()
                && !psk.is_empty()
            {
                target.psk = Some(psk.clone());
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
    target: &mut Option<WifiConfig>,
    source: &Option<WifiConfig>,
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
        Interface::Ipsec(target) => {
            let config = target.ipsec.as_mut()?;
            let psk = config.psk.take()?;
            let Interface::Ipsec(secret_target) = &mut secret else {
                unreachable!()
            };
            let mut secret_config = config.clone();
            secret_config.psk = Some(psk);
            secret_target.ipsec = Some(secret_config);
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
    config: &mut Option<WifiConfig>,
) -> Option<Interface> {
    let config = config.as_mut()?;
    let password = config.password.take()?;
    match secret {
        Interface::WifiPhy(secret) => {
            secret.wifi = Some(WifiConfig {
                ssid: config.ssid.clone(),
                password: Some(password),
                ..WifiConfig {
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
            secret.wifi = Some(WifiConfig {
                ssid: config.ssid.clone(),
                password: Some(password),
                ..WifiConfig {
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
        Interface::Ipsec(_) => {
            Interface::Ipsec(Box::new(crate::IpsecInterface {
                base,
                ipsec: None,
            }))
        }
        _ => Interface::Unknown(UnknownInterface { base }),
    }
}

impl NetworkState {
    /// Serializes this network state as YAML.
    pub fn to_yaml(&self) -> Result<String, Error> {
        rmsd_yaml::to_string(self).map_err(|error| {
            Error::new(
                ErrorCode::Internal,
                format!("serialize network state as YAML: {error}"),
                Retryability::Never,
            )
        })
    }

    /// Serializes only one top-level section so the output can be reused as
    /// an apply input fragment.
    pub fn section_to_yaml(
        &self,
        section: NetworkStateSection,
    ) -> Result<String, Error> {
        let result = match section {
            NetworkStateSection::Dns => rmsd_yaml::to_string(&DnsSection {
                dns_resolver: &self.dns_resolver,
            }),
            NetworkStateSection::Radio => {
                rmsd_yaml::to_string(&RadioSection { radio: &self.radio })
            }
            NetworkStateSection::Route => {
                rmsd_yaml::to_string(&RoutesSection {
                    routes: &self.routes,
                })
            }
            NetworkStateSection::RouteRules => {
                rmsd_yaml::to_string(&RouteRulesSection {
                    route_rules: &self.route_rules,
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
}

/// One top-level network-state section selected by `zyri show`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkStateSection {
    Dns,
    Radio,
    Route,
    RouteRules,
}

#[derive(Serialize)]
struct DnsSection<'a> {
    #[serde(rename = "dns-resolver")]
    dns_resolver: &'a Option<DnsResolver>,
}

#[derive(Serialize)]
struct RadioSection<'a> {
    radio: &'a Option<RadioConfig>,
}

#[derive(Serialize)]
struct RoutesSection<'a> {
    routes: &'a Routes,
}

#[derive(Serialize)]
struct RouteRulesSection<'a> {
    #[serde(rename = "route-rules")]
    route_rules: &'a Option<RouteRules>,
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
    base.radio = merge_radio_config(base.radio.as_ref(), next.radio.as_ref());
    for mut interface in next.interfaces {
        if let Some(ethtool) = interface.base_mut().ethtool.as_mut() {
            ethtool.canonicalize()?;
        }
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
        if next_dns.running.is_none()
            && next_dns.config.is_none()
            && next_dns.cache.is_none()
        {
            base.dns_resolver = Some(DnsResolver::default());
        } else {
            let mut dns = base.dns_resolver.take().unwrap_or_default();
            if next_dns.running.is_some() {
                dns.running = next_dns.running;
            }
            if let Some(next_config) = next_dns.config {
                if next_config.server.is_none()
                    && next_config.search.is_none()
                    && next_config.options.is_none()
                {
                    dns.config = Some(DnsResolverClient::default());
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
    }
    Ok(base)
}

fn same_profile(left: &Interface, right: &Interface) -> bool {
    left.name() == right.name()
        || left.profile_id() == right.name()
        || right.profile_id() == left.name()
}

fn diff_route_entries(
    previous: Option<&[RouteEntry]>,
    current: Option<&[RouteEntry]>,
) -> Option<Vec<RouteEntry>> {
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
            absent.state = Some(RouteState::Absent);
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
    let mut merged: Interface = serde_json::from_value(merge_json(old, new))
        .map_err(|error| {
            invalid(format!("merge interface configuration: {error}"))
        })?;
    preserve_ipsec_required_fields(existing, next, &mut merged);
    reset_bond_on_mode_change(existing, next, &mut merged);
    crate::ifaces::linux_bridge::merge_linux_bridge_values(
        existing,
        next,
        &mut merged,
    );
    if let Interface::Ipsec(ipsec) = &mut merged {
        ipsec.sanitize(true);
    } else if let Interface::Bond(bond) = &mut merged {
        bond.normalize();
    } else if let Interface::LinuxBridge(bridge) = &mut merged {
        bridge.sanitize_merged();
    } else if let Interface::IpTunnel(tunnel) = &mut merged {
        tunnel.normalize();
    }
    if let Some(ethtool) = merged.base_mut().ethtool.as_mut() {
        ethtool.canonicalize()?;
    }
    Ok(merged)
}

fn preserve_ipsec_required_fields(
    saved: &Interface,
    desired: &Interface,
    merged: &mut Interface,
) {
    let (
        Interface::Ipsec(saved),
        Interface::Ipsec(desired),
        Interface::Ipsec(merged),
    ) = (saved, desired, merged)
    else {
        return;
    };
    let (Some(saved), Some(desired), Some(merged)) = (
        saved.ipsec.as_ref(),
        desired.ipsec.as_ref(),
        merged.ipsec.as_mut(),
    ) else {
        return;
    };
    if desired.remote.is_empty() && !saved.remote.is_empty() {
        merged.remote.clone_from(&saved.remote);
    }
}

fn reset_bond_on_mode_change(
    saved: &Interface,
    desired: &Interface,
    merged: &mut Interface,
) {
    let (
        Interface::Bond(saved),
        Interface::Bond(desired),
        Interface::Bond(merged),
    ) = (saved, desired, merged)
    else {
        return;
    };
    let (Some(saved_bond), Some(desired_bond), Some(merged_bond)) = (
        saved.bond.as_ref(),
        desired.bond.as_ref(),
        merged.bond.as_mut(),
    ) else {
        return;
    };
    let (Some(saved_mode), Some(desired_mode)) =
        (saved_bond.mode, desired_bond.mode)
    else {
        return;
    };
    if saved_mode == desired_mode {
        return;
    }
    merged_bond.options = desired_bond.options.clone();
    merged_bond.ports = desired_bond.ports.clone().or_else(|| {
        saved_bond.ports.as_ref().map(|ports| {
            ports
                .iter()
                .map(|port| crate::BondPortConfig {
                    name: port.name.clone(),
                    priority: None,
                    queue_id: None,
                })
                .collect()
        })
    });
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
pub enum RouteState {
    Absent,
    Ignore,
    Saved,
}

/// Non-unicast route type.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum RouteType {
    Blackhole,
    Unreachable,
    Prohibit,
}

/// One desired or running route entry.
#[derive(
    Debug,
    Clone,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Serialize,
    Deserialize,
)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct RouteEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<RouteState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_hop_interface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_hop_address: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_i64_or_string"
    )]
    pub metric: Option<i64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub table_id: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u16_or_string"
    )]
    pub weight: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_type: Option<RouteType>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub cwnd: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub initcwnd: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub initrwnd: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub mtu: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub quickack: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub advmss: Option<u32>,
}

/// Route-rule state.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum RouteRuleState {
    Absent,
    Ignore,
    Saved,
}

/// One desired or running route rule.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct RouteRuleEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<RouteRuleState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<AddressFamily>,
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
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_i64_or_string"
    )]
    pub priority: Option<i64>,
    #[serde(
        default,
        rename = "route-table",
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub table_id: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub fwmark: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub fwmask: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<RouteRuleAction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iif: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u8_or_string"
    )]
    pub suppress_prefix_length: Option<u8>,
}

/// Address family used by route rules.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum AddressFamily {
    Ipv4,
    Ipv6,
}

/// Route-rule action.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum RouteRuleAction {
    Blackhole,
    Unreachable,
    Prohibit,
}

fn relax_up_priority_edges(
    edges: &[(String, String)],
    priorities: &mut BTreeMap<String, u32>,
    profile_count: usize,
) {
    let limit = u32::try_from(profile_count).unwrap_or(u32::MAX);
    for _ in 0..=profile_count {
        let mut changed = false;
        for (dependency, dependent) in edges {
            let Some(dependency_priority) = priorities.get(dependency).copied()
            else {
                continue;
            };
            let Some(dependent_priority) = priorities.get(dependent).copied()
            else {
                continue;
            };
            let candidate = dependency_priority.saturating_add(1);
            if candidate > dependent_priority && candidate <= limit {
                priorities.insert(dependent.clone(), candidate);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
}

#[cfg(test)]
#[path = "unit_tests/network_state.rs"]
mod tests;
