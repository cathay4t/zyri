// SPDX-License-Identifier: Apache-2.0

use zyri::{
    Error, Interface, LinkState, NetworkState, WifiAuthType, WifiLinkState,
    WifiNetworkConfig, WifiObserved, WifiProfile, WifiRfkillState,
    wifi_network_key,
};

/// Time spent in the verification state before an associated link is online.
pub const WIFI_VERIFY_DELAY_MS: u64 = 250;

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

/// Non-secret runtime facts for one managed Wi-Fi interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WifiRuntimeLink {
    pub profile: String,
    pub interface: String,
    pub enabled: bool,
    pub state: WifiLinkState,
    pub association_generation: u64,
    pub scan_generation: u64,
    pub observed: Option<WifiObserved>,
    pub network_key: Option<String>,
    pub rfkill: WifiRfkillState,
    pub attempts: u32,
    pub error: Option<Error>,
    /// Wall-clock time at which the current association became usable.
    pub associated_at_unix_ms: Option<u64>,
    /// Whether shuli currently has a scan in flight.
    pub scan_in_flight: bool,
    /// Exactly one fresh scan is queued behind the current scan.
    pub scan_queued: bool,
}

impl WifiRuntimeLink {
    /// Creates an idle runtime record for one configured interface.
    #[must_use]
    pub fn new(config: &WifiInterfaceConfig) -> Self {
        Self {
            profile: config.profile.clone(),
            interface: config.interface.clone(),
            enabled: config.enabled,
            state: if config.active() {
                WifiLinkState::Reconnecting
            } else {
                WifiLinkState::Disabled
            },
            association_generation: 0,
            scan_generation: 0,
            observed: None,
            network_key: None,
            rfkill: WifiRfkillState::Unknown,
            attempts: 0,
            error: None,
            associated_at_unix_ms: None,
            scan_in_flight: false,
            scan_queued: false,
        }
    }

    fn clear_association(&mut self) -> bool {
        let was_associated = self.observed.is_some();
        if was_associated {
            self.association_generation =
                self.association_generation.wrapping_add(1).max(1);
        }
        self.observed = None;
        self.network_key = None;
        self.associated_at_unix_ms = None;
        was_associated
    }

    fn start_scan(&mut self) {
        if self.scan_in_flight {
            self.scan_queued = true;
        } else {
            self.scan_in_flight = true;
            self.scan_queued = false;
            self.scan_generation = self.scan_generation.wrapping_add(1).max(1);
        }
        self.state = WifiLinkState::Scanning;
    }

    /// Records an established association as lost.
    pub fn offline(&mut self) {
        let was_associated = self.clear_association();
        if was_associated {
            self.start_scan();
        } else if self.scan_in_flight && !self.scan_queued {
            // A second real offline notification while a scan is running
            // requests exactly one fresh scan without creating a concurrent
            // scan on the same PHY.
            self.scan_queued = true;
        } else {
            self.state = WifiLinkState::Scanning;
        }
    }

    /// Records the start of a scan initiated by shuli.
    pub fn scanning(&mut self) {
        if self.state != WifiLinkState::Scanning {
            self.start_scan();
        }
    }

    /// Records that shuli is associating with the selected BSS.
    pub fn associating(&mut self) {
        self.scan_in_flight = false;
        self.scan_queued = false;
        self.state = WifiLinkState::Associating;
    }

    /// Records that authentication or the four-way handshake is running.
    pub fn authenticating(&mut self) {
        self.scan_in_flight = false;
        self.scan_queued = false;
        self.state = WifiLinkState::Authenticating;
    }

    /// Records an association fact. A same-SSID BSSID change keeps the
    /// address-network key and therefore the DHCP/address epoch.
    pub fn associated(&mut self, observed: WifiObserved, now_unix_ms: u64) {
        let first_association = self.observed.is_none();
        let changed = self.observed.as_ref().is_none_or(|previous| {
            previous.ssid != observed.ssid
                || previous.bssid != observed.bssid
                || previous.security != observed.security
        });
        if first_association || changed {
            self.association_generation =
                self.association_generation.wrapping_add(1).max(1);
            self.associated_at_unix_ms = Some(now_unix_ms);
        }
        self.network_key = Some(wifi_network_key(&observed.ssid));
        self.observed = Some(observed);
        self.scan_in_flight = false;
        self.scan_queued = false;
        self.attempts = 0;
        self.error = None;
        self.state = WifiLinkState::AddressConfiguration;
    }

    /// Records a failed scan, association, authentication, or reconnect.
    pub fn failed(&mut self, error: Error, fatal: bool) {
        self.clear_association();
        self.scan_in_flight = false;
        self.scan_queued = false;
        self.attempts = self.attempts.saturating_add(1);
        self.error = Some(error);
        self.state = if fatal {
            WifiLinkState::Degraded
        } else {
            WifiLinkState::Reconnecting
        };
    }

    /// Records an rfkill transition.
    pub fn rfkill_changed(&mut self, state: WifiRfkillState) {
        self.rfkill = state;
        if !matches!(self.rfkill, WifiRfkillState::Unblocked) {
            self.clear_association();
            self.scan_in_flight = false;
            self.scan_queued = false;
            self.state = WifiLinkState::Blocked;
        } else if self.state == WifiLinkState::Blocked {
            self.error = None;
            self.state = WifiLinkState::Reconnecting;
        }
    }

    /// Marks the interface administratively disabled.
    pub fn disabled(&mut self) {
        self.clear_association();
        self.scan_in_flight = false;
        self.scan_queued = false;
        self.error = None;
        self.state = WifiLinkState::Disabled;
    }

    /// Returns the externally visible state after combining association and
    /// layer-3 readiness facts.
    #[must_use]
    pub fn display_state(
        &self,
        l3_ready: bool,
        now_unix_ms: u64,
    ) -> WifiLinkState {
        if self.state != WifiLinkState::AddressConfiguration {
            return self.state;
        }
        if !l3_ready {
            return WifiLinkState::AddressConfiguration;
        }
        let associated_at = self.associated_at_unix_ms.unwrap_or(now_unix_ms);
        if now_unix_ms.saturating_sub(associated_at) < WIFI_VERIFY_DELAY_MS {
            WifiLinkState::Verifying
        } else {
            WifiLinkState::Online
        }
    }
}

/// Applies the authoritative Wi-Fi association overlay to kernel links.
///
/// Only links managed by the Wi-Fi worker are changed. Wired and unrelated
/// links retain the kernel-reported facts.
pub fn apply_wifi_overlay(
    state: &mut NetworkState,
    runtime: &std::collections::BTreeMap<String, WifiRuntimeLink>,
) {
    for interface in state.interfaces.iter_mut() {
        let Interface::WifiPhy(interface) = interface else {
            continue;
        };
        let Some(wifi) = runtime.get(interface.base.name.as_str()) else {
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
