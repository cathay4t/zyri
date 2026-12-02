// SPDX-License-Identifier: Apache-2.0

use zyri_model::{
    Error, ObservedSnapshot, WifiLinkState, WifiObserved, WifiProfile,
    WifiRfkillState, wifi_network_key,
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
    snapshot: &mut ObservedSnapshot,
    runtime: &std::collections::BTreeMap<String, WifiRuntimeLink>,
) {
    for link in &mut snapshot.links {
        let Some(wifi) = runtime.get(&link.name) else {
            continue;
        };
        let associated = wifi.observed.is_some() && wifi.network_key.is_some();
        link.carrier = associated;
        link.running = associated;
        link.phy_authorized = associated;
        link.address_network_key = if associated {
            wifi.network_key.clone()
        } else {
            None
        };
    }
}

#[cfg(test)]
mod tests {
    use zyri_model::{
        Error, ErrorCode, LinkId, LinkIncarnation, LinkUdevState,
        NetworkNamespaceId, ObservedLink, ObservedSnapshot, Retryability,
        UdevState, WifiLinkState, WifiObserved, WifiPhyObservation,
        WifiProfile, WifiRfkillState, WifiSecurity,
    };

    use super::{
        WIFI_VERIFY_DELAY_MS, WifiInterfaceConfig, WifiRuntimeLink,
        apply_wifi_overlay,
    };

    fn config() -> WifiInterfaceConfig {
        WifiInterfaceConfig {
            profile: "wlan".to_owned(),
            interface: "wlan0".to_owned(),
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
        }
    }

    fn associated(ssid: &str, bssid: &str) -> WifiObserved {
        WifiObserved {
            ssid: ssid.to_owned(),
            bssid: bssid.to_owned(),
            security: WifiSecurity::Wpa2Psk,
            signal_dbm: Some(-45),
            frequency_mhz: Some(5180),
            beacon_interval: Some(100),
            dtim_period: Some(2),
            supported_rates_100kbps: vec![60, 120, 540],
        }
    }

    fn link() -> ObservedLink {
        ObservedLink {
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
        }
    }

    fn snapshot() -> ObservedSnapshot {
        ObservedSnapshot {
            generation: 1,
            captured_at_unix_ms: 1,
            network_namespace: NetworkNamespaceId::new(1, 2),
            links: vec![link()],
            addresses: Vec::new(),
            routes: Vec::new(),
            rules: Vec::new(),
            wifi_phys: vec![link().wifi_phy.expect("wifi phy")],
            counts: zyri_model::ObservationCounts::default(),
            truncated: Vec::new(),
            warnings: Vec::new(),
        }
    }

    #[test]
    fn same_ssid_roam_keeps_the_dhcp_key_but_advances_association_generation() {
        let mut runtime = WifiRuntimeLink::new(&config());
        runtime.associated(associated("Home", "02:00:00:00:00:01"), 1_000);
        let first_generation = runtime.association_generation;
        let first_key = runtime.network_key.clone();

        runtime.associated(associated("Home", "02:00:00:00:00:02"), 2_000);
        assert_ne!(runtime.association_generation, first_generation);
        assert_eq!(runtime.network_key, first_key);

        runtime.associated(associated("Office", "02:00:00:00:00:03"), 3_000);
        assert_ne!(runtime.network_key, first_key);
    }

    #[test]
    fn established_loss_starts_one_scan_and_a_second_offline_queues_one_more() {
        let mut runtime = WifiRuntimeLink::new(&config());
        runtime.associated(associated("Home", "02:00:00:00:00:01"), 1_000);
        runtime.offline();
        assert_eq!(runtime.state, WifiLinkState::Scanning);
        assert!(runtime.scan_in_flight);
        assert!(!runtime.scan_queued);
        let scan_generation = runtime.scan_generation;

        runtime.offline();
        assert_eq!(runtime.scan_generation, scan_generation);
        assert!(runtime.scan_queued);
        runtime.offline();
        assert!(runtime.scan_queued);
    }

    #[test]
    fn duplicate_scan_state_never_starts_a_concurrent_scan() {
        let mut runtime = WifiRuntimeLink::new(&config());
        runtime.scanning();
        let generation = runtime.scan_generation;
        runtime.scanning();
        assert_eq!(runtime.scan_generation, generation);
        assert!(runtime.scan_in_flight);
    }

    #[test]
    fn verify_and_online_states_follow_layer3_readiness() {
        let mut runtime = WifiRuntimeLink::new(&config());
        runtime.associated(associated("Home", "02:00:00:00:00:01"), 1_000);
        assert_eq!(
            runtime.display_state(false, 1_100),
            WifiLinkState::AddressConfiguration
        );
        assert_eq!(
            runtime.display_state(true, 1_000 + WIFI_VERIFY_DELAY_MS - 1),
            WifiLinkState::Verifying
        );
        assert_eq!(
            runtime.display_state(true, 1_000 + WIFI_VERIFY_DELAY_MS),
            WifiLinkState::Online
        );
    }

    #[test]
    fn failures_and_rfkill_clear_authorization_and_redact_details() {
        let mut runtime = WifiRuntimeLink::new(&config());
        runtime.associated(associated("Home", "02:00:00:00:00:01"), 1_000);
        runtime.failed(
            Error::new(
                ErrorCode::AuthenticationFailed,
                "wrong password",
                Retryability::AfterExternalChange,
            ),
            true,
        );
        assert_eq!(runtime.state, WifiLinkState::Degraded);
        assert!(runtime.observed.is_none());
        assert!(runtime.network_key.is_none());
        assert_eq!(runtime.attempts, 1);
        assert!(!format!("{runtime:?}").contains("correct horse"));

        runtime.rfkill_changed(WifiRfkillState::HardBlocked);
        assert_eq!(runtime.state, WifiLinkState::Blocked);
        runtime.rfkill_changed(WifiRfkillState::Unblocked);
        assert_eq!(runtime.state, WifiLinkState::Reconnecting);
    }

    #[test]
    fn overlay_authorizes_only_associated_wifi_links() {
        let mut runtime = std::collections::BTreeMap::new();
        let mut wifi = WifiRuntimeLink::new(&config());
        runtime.insert("wlan0".to_owned(), wifi.clone());
        let mut observed = snapshot();
        apply_wifi_overlay(&mut observed, &runtime);
        assert!(!observed.links[0].carrier);
        assert!(!observed.links[0].phy_authorized);
        assert!(observed.links[0].address_network_key.is_none());

        wifi.associated(associated("Home", "02:00:00:00:00:01"), 1_000);
        runtime.insert("wlan0".to_owned(), wifi);
        apply_wifi_overlay(&mut observed, &runtime);
        assert!(observed.links[0].carrier);
        assert!(observed.links[0].phy_authorized);
        assert_eq!(
            observed.links[0].address_network_key.as_deref(),
            Some("ssid:486f6d65")
        );
    }
}
