// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;

use zyri::{
    ChangeNotify, Error, ErrorCode, ErrorContext, InterfaceKind, LinkSelector,
    NetworkState, ObservedLink, ObservedSnapshot, Retryability, WifiLinkState,
    engine::classify_profile,
};
use zyri_ipc::{WifiLinkStatus, WifiStatus};
use zyri_netconf::wifi::{
    WifiInterfaceConfig, WifiRuntimeLink, WifiService, unix_time_ms,
};

/// Owns the optional shuli worker and the last applied interface policy.
pub(crate) struct WifiManager {
    service: Option<WifiService>,
    configs: Vec<WifiInterfaceConfig>,
    enabled: bool,
    change: ChangeNotify,
}

impl Default for WifiManager {
    fn default() -> Self {
        Self::new(ChangeNotify::default())
    }
}

impl WifiManager {
    pub(crate) fn new(change: ChangeNotify) -> Self {
        Self {
            service: None,
            configs: Vec::new(),
            enabled: true,
            change,
        }
    }

    /// Reconciles the desired Wi-Fi interfaces without disturbing unchanged
    /// PHYs. Only a changed interface list or network policy is forwarded.
    pub(crate) fn reconcile(
        &mut self,
        desired: &NetworkState,
        snapshot: &ObservedSnapshot,
    ) -> Result<(), Error> {
        if !self.enabled {
            self.shutdown();
            return Ok(());
        }
        let configs = configs_from_network_state(desired, snapshot);
        if configs == self.configs {
            return Ok(());
        }
        if configs.is_empty() || configs.iter().all(|config| !config.active()) {
            if let Some(mut service) = self.service.take() {
                service.shutdown();
            }
            self.configs = configs;
            return Ok(());
        }
        let result = if let Some(service) = self.service.as_ref() {
            service.configure(configs.clone())
        } else {
            WifiService::start_with_change(configs.clone(), self.change.clone())
                .map(|service| {
                    self.service = Some(service);
                })
        };
        if result.is_ok() {
            self.configs = configs;
        }
        result
    }

    /// Applies the Wi-Fi association overlay to one observed snapshot.
    pub(crate) fn overlay(&self, snapshot: &mut ObservedSnapshot) {
        if let Some(service) = self.service.as_ref() {
            service.runtime().overlay(snapshot);
        }
    }

    /// Enables or disables all Wi-Fi activity without changing desired state.
    pub(crate) fn control(
        &mut self,
        enabled: bool,
        desired: &NetworkState,
        snapshot: &ObservedSnapshot,
    ) -> Result<(), Error> {
        self.enabled = enabled;
        if enabled {
            self.reconcile(desired, snapshot)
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
        self.service.as_ref().is_some_and(|service| {
            service.runtime().links.values().any(|link| {
                link.profile == profile
                    && link
                        .observed
                        .as_ref()
                        .is_some_and(|observed| observed.ssid == ssid)
            })
        })
    }

    /// Returns a fatal connection error for the requested profile.
    pub(crate) fn connection_error(&self, profile: &str) -> Option<Error> {
        let runtime = self.service.as_ref()?.runtime();
        runtime
            .links
            .values()
            .find(|link| link.profile == profile)
            .filter(|link| link.state == WifiLinkState::Degraded)
            .and_then(|link| link.error.clone())
    }

    /// Returns non-secret Wi-Fi status merged with current layer-3 facts.
    pub(crate) fn status<F>(
        &self,
        desired: &NetworkState,
        snapshot: &ObservedSnapshot,
        mut l3_status: F,
    ) -> WifiStatus
    where
        F: FnMut(&zyri::Interface, &ObservedLink) -> (bool, Option<Error>),
    {
        let now = unix_time_ms();
        let runtime = self
            .service
            .as_ref()
            .map(WifiService::runtime)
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
            let observed_link = snapshot
                .links
                .iter()
                .find(|link| link.name == interface && link.wifi_phy.is_some());
            let mut runtime_link = runtime
                .links
                .get(&interface)
                .cloned()
                .or_else(|| config.get(&interface).map(WifiRuntimeLink::new))
                .unwrap_or_else(|| {
                    WifiRuntimeLink::new(&WifiInterfaceConfig {
                        profile: profile.profile_id().to_owned(),
                        interface: interface.clone(),
                        enabled: profile.up() && wifi.enabled,
                        networks: wifi.networks.clone(),
                    })
                });
            if !self.enabled || !profile.up() || !wifi.enabled {
                runtime_link.disabled();
            } else if observed_link.is_none()
                && runtime_link.state == WifiLinkState::Reconnecting
                && runtime_link.error.is_none()
            {
                runtime_link.state = WifiLinkState::Degraded;
                runtime_link.error = Some(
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
            let mut state = runtime_link.display_state(l3_ready, now);
            let mut error = runtime_link.error.clone();
            if l3_error.is_some()
                && state == WifiLinkState::AddressConfiguration
            {
                state = WifiLinkState::Degraded;
                error = l3_error;
            }
            links.push(WifiLinkStatus {
                profile: profile.profile_id().to_owned(),
                interface,
                link: observed_link.map(|link| link.id),
                state,
                association_generation: runtime_link.association_generation,
                scan_generation: runtime_link.scan_generation,
                observed: runtime_link.observed.clone(),
                network_key: runtime_link.network_key.clone(),
                rfkill: runtime_link.rfkill,
                attempts: runtime_link.attempts,
                scan_in_flight: runtime_link.scan_in_flight,
                scan_queued: runtime_link.scan_queued,
                error,
            });
        }
        links.sort_by(|left, right| left.profile.cmp(&right.profile));
        WifiStatus { links }
    }

    /// Stops the shuli worker and disconnects every managed interface.
    pub(crate) fn shutdown(&mut self) {
        if let Some(mut service) = self.service.take() {
            service.shutdown();
        }
        self.configs.clear();
    }
}

/// Builds one Wi-Fi worker config per desired Wi-Fi interface profile.
#[must_use]
pub(crate) fn configs_from_network_state(
    desired: &NetworkState,
    snapshot: &ObservedSnapshot,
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

fn interface_name(
    profile: &zyri::Interface,
    snapshot: &ObservedSnapshot,
) -> Option<String> {
    let selector = profile.selector().ok()?;
    match selector {
        LinkSelector::Name(name) => Some(name),
        _ => classify_profile(profile, snapshot).link_name,
    }
}

#[cfg(test)]
#[path = "unit_tests/wifi.rs"]
mod tests;
