// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;

use zyri_engine::classify_profile;
use zyri_model::{
    DesiredState, Error, ErrorCode, ErrorContext, InterfaceKind, LinkSelector,
    ObservedLink, ObservedSnapshot, Retryability, WifiLinkState,
};
use zyri_proto::{WifiLinkStatus, WifiStatus};
use zyri_wifi::{
    WifiInterfaceConfig, WifiRuntimeLink, WifiService, unix_time_ms,
};

/// Owns the optional shuli worker and the last applied interface policy.
pub(crate) struct WifiManager {
    service: Option<WifiService>,
    configs: Vec<WifiInterfaceConfig>,
    enabled: bool,
}

impl Default for WifiManager {
    fn default() -> Self {
        Self {
            service: None,
            configs: Vec::new(),
            enabled: true,
        }
    }
}

impl WifiManager {
    /// Reconciles the desired Wi-Fi interfaces without disturbing unchanged
    /// PHYs. Only a changed interface list or network policy is forwarded.
    pub(crate) fn reconcile(
        &mut self,
        desired: &DesiredState,
        snapshot: &ObservedSnapshot,
    ) -> Result<(), Error> {
        if !self.enabled {
            self.shutdown();
            return Ok(());
        }
        let configs = configs_from_desired(desired, snapshot);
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
            WifiService::start(configs.clone()).map(|service| {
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
        desired: &DesiredState,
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
        desired: &DesiredState,
        snapshot: &ObservedSnapshot,
        mut l3_status: F,
    ) -> WifiStatus
    where
        F: FnMut(
            &zyri_model::InterfaceProfile,
            &ObservedLink,
        ) -> (bool, Option<Error>),
    {
        let now = unix_time_ms();
        let runtime = self
            .service
            .as_ref()
            .map(WifiService::runtime)
            .unwrap_or_default();
        let config = configs_from_desired(desired, snapshot)
            .into_iter()
            .map(|config| (config.interface.clone(), config))
            .collect::<BTreeMap<_, _>>();
        let mut links = Vec::new();
        for wifi in &desired.wifi {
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
                        profile: profile.id.clone(),
                        interface: interface.clone(),
                        enabled: profile.up && wifi.enabled,
                        networks: wifi.networks.clone(),
                    })
                });
            if !self.enabled || !profile.up || !wifi.enabled {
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
                            .with_profile(&profile.id),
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
                profile: profile.id.clone(),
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
pub(crate) fn configs_from_desired(
    desired: &DesiredState,
    snapshot: &ObservedSnapshot,
) -> Vec<WifiInterfaceConfig> {
    let mut configs = BTreeMap::new();
    for wifi in &desired.wifi {
        let Some(profile) = desired.profile(&wifi.profile) else {
            continue;
        };
        if profile.kind != InterfaceKind::Wifi {
            continue;
        }
        let Some(interface) = interface_name(profile, snapshot) else {
            continue;
        };
        configs.insert(
            interface.clone(),
            WifiInterfaceConfig {
                profile: profile.id.clone(),
                interface,
                enabled: profile.up && wifi.enabled,
                networks: wifi.networks.clone(),
            },
        );
    }
    configs.into_values().collect()
}

fn interface_name(
    profile: &zyri_model::InterfaceProfile,
    snapshot: &ObservedSnapshot,
) -> Option<String> {
    match &profile.selector {
        LinkSelector::Name(name) => Some(name.clone()),
        _ => classify_profile(profile, snapshot).link_name,
    }
}

#[cfg(test)]
mod tests {
    use zyri_model::{
        DESIRED_STATE_VERSION, DesiredState, InterfaceKind, InterfaceProfile,
        LinkId, LinkIncarnation, LinkSelector, LinkUdevState,
        NetworkNamespaceId, ObservationCounts, ObservedLink, ObservedSnapshot,
        UdevState, WifiDesired, WifiLinkState, WifiPhyObservation, WifiProfile,
        WifiSecurity,
    };

    use super::configs_from_desired;

    fn profile() -> InterfaceProfile {
        InterfaceProfile {
            id: "wlan".to_owned(),
            selector: LinkSelector::Name("wlan0".to_owned()),
            kind: InterfaceKind::Wifi,
            up: true,
            auto_connect: true,
            mtu: None,
            mac_address: None,
            addresses: Vec::new(),
            dhcp4: None,
            ipv6: None,
        }
    }

    fn desired() -> DesiredState {
        DesiredState {
            version: DESIRED_STATE_VERSION,
            profiles: vec![profile()],
            wifi: vec![WifiDesired {
                profile: "wlan".to_owned(),
                enabled: true,
                networks: vec![WifiProfile {
                    ssid: "Home".to_owned(),
                    security: WifiSecurity::Wpa2Psk,
                    password: Some("correct horse".to_owned()),
                    priority: 10,
                    bssid: None,
                    hidden: false,
                    roaming: true,
                    roaming_threshold_dbm: -70,
                }],
            }],
            routes: Vec::new(),
            rules: Vec::new(),
            resolver: None,
            cache: None,
        }
    }

    fn snapshot() -> ObservedSnapshot {
        ObservedSnapshot {
            generation: 1,
            captured_at_unix_ms: 1,
            network_namespace: NetworkNamespaceId::new(1, 2),
            links: vec![ObservedLink {
                id: LinkId::new(
                    NetworkNamespaceId::new(1, 2),
                    7,
                    LinkIncarnation::new(3),
                ),
                name: "wlan0".to_owned(),
                alternative_names: Vec::new(),
                kind: Some("wlan".to_owned()),
                mtu: Some(1500),
                hardware_address: Some("02:00:00:00:00:01".to_owned()),
                permanent_mac: Some("02:00:00:00:00:01".to_owned()),
                sysfs_path: Some("/sys/devices/wlan0".to_owned()),
                admin_up: true,
                carrier: false,
                running: false,
                oper_state: "DOWN".to_owned(),
                udev: LinkUdevState {
                    state: UdevState::Ready,
                    identity: None,
                    initialized_usec: None,
                },
                wifi_phy: Some(WifiPhyObservation {
                    name: "phy0".to_owned(),
                    index: Some(0),
                    device_path: None,
                    mac_address: Some("02:00:00:00:00:01".to_owned()),
                }),
                address_network_key: None,
                phy_authorized: true,
            }],
            addresses: Vec::new(),
            routes: Vec::new(),
            rules: Vec::new(),
            wifi_phys: Vec::new(),
            counts: ObservationCounts::default(),
            truncated: Vec::new(),
            warnings: Vec::new(),
        }
    }

    #[test]
    fn missing_phy_is_reported_without_secret_material() {
        let mut desired = desired();
        desired.profiles[0].selector =
            LinkSelector::Name("wlan-missing".to_owned());
        let snapshot = ObservedSnapshot {
            generation: 1,
            captured_at_unix_ms: 1,
            network_namespace: NetworkNamespaceId::new(1, 2),
            links: Vec::new(),
            addresses: Vec::new(),
            routes: Vec::new(),
            rules: Vec::new(),
            wifi_phys: Vec::new(),
            counts: ObservationCounts::default(),
            truncated: Vec::new(),
            warnings: Vec::new(),
        };
        let status = super::WifiManager::default().status(
            &desired,
            &snapshot,
            |_, _| (true, None),
        );
        assert_eq!(status.links.len(), 1);
        assert_eq!(status.links[0].profile, "wlan");
        assert_eq!(status.links[0].state, WifiLinkState::Degraded);
        assert_eq!(
            status.links[0].error.as_ref().map(|error| error.code()),
            Some(zyri_model::ErrorCode::NotFound)
        );
        assert!(!format!("{status:?}").contains("correct horse"));
    }

    #[test]
    fn desired_wifi_maps_to_one_worker_config_per_interface() {
        let configs = configs_from_desired(&desired(), &snapshot());
        assert_eq!(configs.len(), 1);
        assert_eq!(configs[0].profile, "wlan");
        assert_eq!(configs[0].interface, "wlan0");
        assert!(configs[0].enabled);
        assert_eq!(configs[0].networks[0].ssid, "Home");
    }

    #[test]
    fn down_profile_or_disabled_wifi_stays_attached_but_disabled() {
        let mut desired = desired();
        desired.profiles[0].up = false;
        let configs = configs_from_desired(&desired, &snapshot());
        assert!(!configs[0].enabled);

        desired.profiles[0].up = true;
        desired.wifi[0].enabled = false;
        let configs = configs_from_desired(&desired, &snapshot());
        assert!(!configs[0].enabled);
    }

    #[test]
    fn unrelated_profiles_do_not_change_wifi_configs() {
        let configs = configs_from_desired(&desired(), &snapshot());
        let mut unrelated = desired();
        unrelated.profiles.push(InterfaceProfile {
            id: "lan".to_owned(),
            selector: LinkSelector::Name("eth0".to_owned()),
            kind: InterfaceKind::Ethernet,
            up: true,
            auto_connect: false,
            mtu: None,
            mac_address: None,
            addresses: Vec::new(),
            dhcp4: None,
            ipv6: None,
        });
        assert_eq!(configs, configs_from_desired(&unrelated, &snapshot()));
    }
}
