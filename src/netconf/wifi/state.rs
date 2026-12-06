// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;

use zyri::{
    Error, Interface, LinkState, NetworkState, WifiAuthType, WifiLinkState,
    WifiNetworkConfig, WifiObserved, WifiProfile, WifiRfkillState,
};

/// Configuration for one Wi-Fi station interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WifiInterfaceConfig {
    /// Logical interface profile owning this PHY.
    pub profile: String,
    /// Current kernel interface name resolved from the profile selector.
    pub interface: String,
    /// Whether Zyri may drive this interface.
    pub enabled: bool,
    /// Configured network profiles for this interface.
    pub networks: Vec<WifiProfile>,
}

impl WifiInterfaceConfig {
    /// Returns whether this interface should be managed by shuli.
    #[must_use]
    pub fn active(&self) -> bool {
        self.enabled && !self.networks.is_empty()
    }
}

/// Wi-Fi facts returned by an on-demand shuli query.
///
/// This is not cached by Zyri. It exists only for the duration of one status,
/// overlay, or recovery decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WifiLinkFacts {
    pub interface: String,
    pub enabled: bool,
    pub state: WifiLinkState,
    pub observed: Option<WifiObserved>,
    pub network_key: Option<String>,
    pub rfkill: WifiRfkillState,
    pub error: Option<Error>,
    pub scan_in_flight: bool,
    pub state_revision: u64,
}

impl WifiLinkFacts {
    /// Builds the placeholder facts used before a shuli handle exists.
    #[must_use]
    pub fn for_config(config: &WifiInterfaceConfig) -> Self {
        Self {
            interface: config.interface.clone(),
            enabled: config.enabled,
            state: if config.active() {
                WifiLinkState::Reconnecting
            } else {
                WifiLinkState::Disabled
            },
            observed: None,
            network_key: None,
            rfkill: WifiRfkillState::Unknown,
            error: None,
            scan_in_flight: false,
            state_revision: 0,
        }
    }
}

/// Applies the authoritative Wi-Fi association overlay to kernel links.
///
/// Only links present in `links` are changed. Wired and unrelated links keep
/// the kernel-reported facts.
pub fn apply_wifi_overlay(
    state: &mut NetworkState,
    links: &BTreeMap<String, WifiLinkFacts>,
) {
    for interface in state.interfaces.iter_mut() {
        let Interface::WifiPhy(interface) = interface else {
            continue;
        };
        let Some(wifi) = links.get(interface.base.name.as_str()) else {
            continue;
        };
        let associated = wifi.observed.is_some() && wifi.network_key.is_some();
        interface.base.carrier = associated;
        interface.base.link_state = Some(if associated {
            LinkState::Up
        } else {
            LinkState::Down
        });
        interface.wifi =
            wifi.observed.as_ref().map(|observed| WifiNetworkConfig {
                ssid: observed.ssid.clone(),
                state: associated.then_some(zyri::WifiState::Completed),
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
                    .map(zyri::wifi_signal_percent),
            });
    }
}

fn wifi_auth_type(security: zyri::WifiSecurity) -> WifiAuthType {
    match security {
        zyri::WifiSecurity::Open => WifiAuthType::Open,
        zyri::WifiSecurity::Wpa2Psk => WifiAuthType::Wpa2Psk,
        zyri::WifiSecurity::Wpa3Psk => WifiAuthType::Wpa3Psk,
    }
}

#[cfg(test)]
#[path = "../unit_tests/wifi/state.rs"]
mod tests;
