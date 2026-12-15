// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet};

use zyri::{
    Error, ErrorCode, ErrorContext, Interface, InterfaceIdentifier,
    InterfaceKind, InterfaceType, LinkSelector, NetworkState, Retryability,
    WifiLinkState, classify_profile,
};
use zyri_ipc::{WifiLinkStatus, WifiStatus};
use zyri_netconf::{
    WifiEventSink, WifiInterfaceConfig, WifiLinkFacts, WifiService,
};

/// Owns the optional shuli client and the last applied interface policy.
pub(crate) struct WifiManager {
    service: Option<WifiService>,
    configs: Vec<WifiInterfaceConfig>,
    preferred_networks: BTreeSet<(String, String)>,
    enabled: bool,
    event_sink: Option<WifiEventSink>,
}

impl Default for WifiManager {
    fn default() -> Self {
        Self::new()
    }
}

impl WifiManager {
    pub(crate) fn new() -> Self {
        Self {
            service: None,
            configs: Vec::new(),
            preferred_networks: BTreeSet::new(),
            enabled: true,
            event_sink: None,
        }
    }

    /// Installs the sink used for shuli state-change wake-ups.
    ///
    /// It is applied when the Wi-Fi service starts. The daemon installs it
    /// before the initial Wi-Fi reconciliation.
    pub(crate) fn set_event_sink(&mut self, event_sink: Option<WifiEventSink>) {
        self.event_sink = event_sink;
    }

    /// Reconciles the desired Wi-Fi interfaces without caching runtime state.
    pub(crate) fn reconcile(
        &mut self,
        desired: &NetworkState,
        snapshot: &NetworkState,
        recovery_audit: bool,
    ) -> Result<(), Error> {
        if !self.enabled {
            self.shutdown();
            return Ok(());
        }
        let mut configs = configs_from_network_state(desired, snapshot);
        let previous_preferred = self.preferred_networks.clone();
        update_preferred_networks(
            &self.configs,
            &mut configs,
            &mut self.preferred_networks,
        );
        let reconnect_interfaces = self
            .preferred_networks
            .difference(&previous_preferred)
            .map(|(interface, _)| interface.clone())
            .collect::<BTreeSet<_>>();
        if configs.is_empty() || configs.iter().all(|config| !config.active()) {
            if let Some(mut service) = self.service.take() {
                service.shutdown();
            }
            self.configs = configs;
            self.preferred_networks.clear();
            return Ok(());
        }

        if let Some(service) = self.service.as_ref() {
            if configs == self.configs {
                if recovery_audit {
                    recover_interfaces(service, &configs)?;
                } else {
                    recover_present_missing_interfaces(
                        service, &configs, snapshot,
                    )?;
                }
                return Ok(());
            }
            service.configure(configs.clone())?;
            // shuli keeps a live association when its SSID is still in the
            // new network list. A profile that was just added must win over
            // that saved network, so restart the client and let the new
            // preference decide the first association.
            for interface in reconnect_interfaces {
                service.retry(&interface)?;
            }
            self.configs = configs;
            return Ok(());
        }

        let service = WifiService::start_with_event_sink(
            configs.clone(),
            self.event_sink.clone(),
        )?;
        self.service = Some(service);
        self.configs = configs;
        Ok(())
    }

    /// Forces a fresh association when an explicit activation targets an
    /// SSID other than the currently linked one.
    ///
    /// shuli intentionally keeps a live connection when a network-list update
    /// still contains that SSID, even if another SSID became preferred.
    /// Nipart's forced `up` clears and restores the network list to start a
    /// fresh selection; removing and re-adding the interface here has the
    /// same effect with the requested profile at the highest priority.
    pub(crate) fn reconnect_if_not_associated(
        &self,
        profile: &str,
        ssid: &str,
    ) -> Result<(), Error> {
        let Some(config) =
            self.configs.iter().find(|config| config.profile == profile)
        else {
            return Ok(());
        };
        let Some(service) = self.service.as_ref() else {
            return Ok(());
        };
        let linked = service
            .link(&config.interface)
            .and_then(|facts| facts.observed)
            .map(|observed| observed.ssid);
        if !wifi_ssid_needs_reconnect(linked.as_deref(), ssid) {
            return Ok(());
        }
        service.retry(&config.interface)
    }

    /// Applies the current Wi-Fi association overlay to an observed snapshot.
    pub(crate) fn overlay(&self, snapshot: &mut NetworkState) {
        if let Some(service) = self.service.as_ref() {
            service.overlay(snapshot);
        }
    }

    /// Enables or disables all Wi-Fi activity without changing desired state.
    pub(crate) fn control(
        &mut self,
        enabled: bool,
        desired: &NetworkState,
        snapshot: &NetworkState,
    ) -> Result<(), Error> {
        self.enabled = enabled;
        if enabled {
            self.reconcile(desired, snapshot, false)
        } else {
            self.shutdown();
            Ok(())
        }
    }

    /// Returns whether global Wi-Fi activity is enabled.
    pub(crate) fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Returns whether the requested profile is associated with `ssid`.
    pub(crate) fn associated_ssid(&self, profile: &str, ssid: &str) -> bool {
        let Some(config) =
            self.configs.iter().find(|config| config.profile == profile)
        else {
            return false;
        };
        self.service.as_ref().is_some_and(|service| {
            service.link(&config.interface).is_some_and(|facts| {
                facts
                    .observed
                    .as_ref()
                    .is_some_and(|observed| observed.ssid == ssid)
            })
        })
    }

    /// Returns the SSID the requested profile is currently associated with.
    pub(crate) fn linked_ssid(&self, profile: &str) -> Option<String> {
        let config = self
            .configs
            .iter()
            .find(|config| config.profile == profile)?;
        self.service
            .as_ref()?
            .link(&config.interface)?
            .observed
            .map(|observed| observed.ssid)
    }

    /// Returns a fatal connection error for the requested profile.
    pub(crate) fn connection_error(&self, profile: &str) -> Option<Error> {
        let config = self
            .configs
            .iter()
            .find(|config| config.profile == profile)?;
        let facts = self.service.as_ref()?.link(&config.interface)?;
        (facts.state == WifiLinkState::Degraded)
            .then_some(facts.error)
            .flatten()
    }

    /// Returns non-secret Wi-Fi status merged with current layer-3 facts.
    pub(crate) fn status<F>(
        &self,
        desired: &NetworkState,
        snapshot: &NetworkState,
        mut l3_status: F,
    ) -> WifiStatus
    where
        F: FnMut(&zyri::Interface, &Interface) -> (bool, Option<Error>),
    {
        let runtime = self
            .service
            .as_ref()
            .map(WifiService::status)
            .unwrap_or_default();
        let config = configs_from_network_state(desired, snapshot)
            .into_iter()
            .map(|config| (config.interface.clone(), config))
            .collect::<BTreeMap<_, _>>();
        let mut links = Vec::new();
        for wifi in &desired.wifi() {
            let Some(profile) = desired.profile(&wifi.profile) else {
                continue;
            };
            let interface = interface_name(profile, snapshot);
            let Some(interface) = interface else {
                continue;
            };
            let observed_link = snapshot.interfaces.iter().find(|link| {
                link.name() == interface
                    && link.iface_type() == zyri::InterfaceType::WifiPhy
            });
            let mut facts = runtime
                .links
                .get(&interface)
                .cloned()
                .or_else(|| {
                    config.get(&interface).map(WifiLinkFacts::for_config)
                })
                .unwrap_or_else(|| {
                    WifiLinkFacts::for_config(&WifiInterfaceConfig {
                        profile: profile.profile_id().to_owned(),
                        interface: interface.clone(),
                        enabled: profile.up() && wifi.enabled,
                        networks: wifi.networks.clone(),
                    })
                });
            if !self.enabled || !profile.up() || !wifi.enabled {
                facts.state = WifiLinkState::Disabled;
                facts.observed = None;
                facts.network_key = None;
                facts.error = None;
            } else if observed_link.is_none()
                && facts.state == WifiLinkState::Reconnecting
                && facts.error.is_none()
            {
                facts.state = WifiLinkState::Degraded;
                facts.error = Some(
                    Error::new(
                        ErrorCode::NotFound,
                        format!("Wi-Fi interface {interface:?} is not present"),
                        Retryability::AfterDelay,
                    )
                    .with_context(
                        ErrorContext::default()
                            .with_operation("wifi_status")
                            .with_interface(&interface)
                            .with_profile(profile.profile_id()),
                    ),
                );
            }
            let (l3_ready, l3_error) = observed_link
                .map_or((false, None), |link| l3_status(profile, link));
            let mut state = facts.state;
            let mut error = facts.error.clone();
            if state == WifiLinkState::AddressConfiguration {
                state = if l3_ready {
                    WifiLinkState::Online
                } else {
                    WifiLinkState::AddressConfiguration
                };
            }
            if l3_error.is_some()
                && state == WifiLinkState::AddressConfiguration
            {
                state = WifiLinkState::Degraded;
                error = l3_error;
            }
            links.push(WifiLinkStatus {
                profile: profile.profile_id().to_owned(),
                interface,
                link: observed_link.map(zyri::Interface::link_id),
                state,
                observed: facts.observed,
                network_key: facts.network_key,
                rfkill: facts.rfkill,
                scan_in_flight: facts.scan_in_flight,
                error,
            });
        }
        links.sort_by(|left, right| left.profile.cmp(&right.profile));
        WifiStatus { links }
    }

    /// Stops the shuli client and disconnects every managed interface.
    pub(crate) fn shutdown(&mut self) {
        if let Some(mut service) = self.service.take() {
            service.shutdown();
        }
        self.configs.clear();
        self.preferred_networks.clear();
    }
}

fn wifi_ssid_needs_reconnect(linked: Option<&str>, ssid: &str) -> bool {
    linked != Some(ssid)
}

fn network_keys(configs: &[WifiInterfaceConfig]) -> BTreeSet<(String, String)> {
    configs
        .iter()
        .flat_map(|config| {
            config.networks.iter().map(move |network| {
                (config.interface.clone(), network.ssid.clone())
            })
        })
        .collect()
}

/// Marks the networks a new apply introduced as preferred for shuli.
///
/// The durable state keeps saved profiles, so a partial apply that adds a
/// `wifi-cfg` profile leaves the previous ones in the PHY policy. The
/// network list order alone cannot tell shuli to switch to the newly
/// requested profile: boost profiles that were not part of the previous
/// policy. A reorder of existing networks is an explicit priority change,
/// so stale boosts are cleared and the new order decides.
fn update_preferred_networks(
    previous: &[WifiInterfaceConfig],
    configs: &mut [WifiInterfaceConfig],
    preferred: &mut BTreeSet<(String, String)>,
) {
    let previous_keys = network_keys(previous);
    let current_keys = network_keys(configs);
    if previous_keys.is_empty() {
        preferred.clear();
    } else {
        let added = current_keys
            .difference(&previous_keys)
            .cloned()
            .collect::<BTreeSet<_>>();
        if !added.is_empty() {
            *preferred = added;
        } else if existing_networks_reordered(previous, configs) {
            preferred.clear();
        } else {
            preferred.retain(|key| current_keys.contains(key));
        }
    }
    if preferred.is_empty() {
        return;
    }
    for config in configs.iter_mut() {
        let mut next = config
            .networks
            .iter()
            .map(|network| network.priority)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        for network in &mut config.networks {
            if preferred
                .contains(&(config.interface.clone(), network.ssid.clone()))
            {
                network.priority = next;
                next = next.saturating_add(1);
            }
        }
    }
}

fn existing_networks_reordered(
    previous: &[WifiInterfaceConfig],
    current: &[WifiInterfaceConfig],
) -> bool {
    for current_config in current {
        let Some(previous_config) = previous
            .iter()
            .find(|config| config.interface == current_config.interface)
        else {
            continue;
        };
        let common: BTreeSet<&str> = previous_config
            .networks
            .iter()
            .map(|network| network.ssid.as_str())
            .filter(|ssid| {
                current_config
                    .networks
                    .iter()
                    .any(|network| network.ssid == *ssid)
            })
            .collect();
        let previous_order = previous_config
            .networks
            .iter()
            .map(|network| network.ssid.as_str())
            .filter(|ssid| common.contains(*ssid))
            .collect::<Vec<_>>();
        let current_order = current_config
            .networks
            .iter()
            .map(|network| network.ssid.as_str())
            .filter(|ssid| common.contains(*ssid))
            .collect::<Vec<_>>();
        if previous_order != current_order {
            return true;
        }
    }
    false
}

fn recover_interfaces(
    service: &WifiService,
    configs: &[WifiInterfaceConfig],
) -> Result<(), Error> {
    let status = service.status();
    for config in configs.iter().filter(|config| config.active()) {
        let Some(facts) = status.links.get(&config.interface) else {
            service.retry(&config.interface)?;
            continue;
        };
        if should_retry(facts) {
            service.retry(&config.interface)?;
        }
    }
    Ok(())
}

/// Retries interfaces which were absent when the policy was last applied.
///
/// A saved `wifi-cfg` can be bound to a PHY that only appears after the apply
/// (driver probe or hotplug). shuli's `add_interface` failed with `NotFound`
/// at that time, so once the kernel PHY is observed the existing failed
/// handle must be recreated without disturbing healthy or transitioning
/// interfaces.
fn recover_present_missing_interfaces(
    service: &WifiService,
    configs: &[WifiInterfaceConfig],
    snapshot: &NetworkState,
) -> Result<(), Error> {
    for config in configs.iter().filter(|config| config.active()) {
        let present = snapshot.interfaces.iter().any(|interface| {
            interface.iface_type() == InterfaceType::WifiPhy
                && interface.name() == config.interface
        });
        if !present {
            continue;
        }
        let Some(facts) = service.link(&config.interface) else {
            continue;
        };
        if facts.error.as_ref().is_some_and(|error| {
            matches!(
                error.code(),
                ErrorCode::NotFound
                    | ErrorCode::DependencyUnavailable
                    | ErrorCode::Io
            )
        }) {
            service.retry(&config.interface)?;
        }
    }
    Ok(())
}

fn should_retry(facts: &WifiLinkFacts) -> bool {
    if matches!(
        facts.rfkill,
        zyri::WifiRfkillState::SoftBlocked | zyri::WifiRfkillState::HardBlocked
    ) {
        return false;
    }
    match facts.state {
        WifiLinkState::Reconnecting
        | WifiLinkState::Disabled
        | WifiLinkState::Blocked => true,
        WifiLinkState::Degraded => facts.error.as_ref().is_some_and(|error| {
            matches!(
                error.code(),
                ErrorCode::NotFound
                    | ErrorCode::DependencyUnavailable
                    | ErrorCode::Io
            )
        }),
        _ => false,
    }
}

/// Builds one Wi-Fi worker config per desired Wi-Fi interface profile.
pub(crate) fn configs_from_network_state(
    desired: &NetworkState,
    snapshot: &NetworkState,
) -> Vec<WifiInterfaceConfig> {
    let mut configs = BTreeMap::new();
    for wifi in &desired.wifi() {
        let Some(profile) = desired.profile(&wifi.profile) else {
            continue;
        };
        if profile.kind().ok() != Some(InterfaceKind::Wifi) {
            continue;
        }
        let Some(interface) = interface_name(profile, snapshot) else {
            continue;
        };
        configs.insert(
            interface.clone(),
            WifiInterfaceConfig {
                profile: profile.profile_id().to_owned(),
                interface,
                enabled: profile.up() && wifi.enabled,
                networks: wifi.networks.clone(),
            },
        );
    }
    configs.into_values().collect()
}

/// Resolves the kernel interface that should run this Wi-Fi policy.
///
/// A MAC-identified profile may request a different kernel name. Keep the
/// policy inactive until the rename has been observed, otherwise shuli would
/// start a worker on the old name that is about to disappear.
fn interface_name(
    profile: &Interface,
    snapshot: &NetworkState,
) -> Option<String> {
    let selector = profile.selector().ok()?;
    let name = match selector {
        LinkSelector::Name(name) => name,
        _ => classify_profile(profile, snapshot).link_name?,
    };
    if profile.base().identifier == Some(InterfaceIdentifier::MacAddress) {
        let requested = profile.base().kernel_iface_name.trim();
        if !requested.is_empty() && requested != name {
            return None;
        }
    }
    Some(name)
}

#[cfg(test)]
#[path = "unit_tests/wifi.rs"]
mod tests;
