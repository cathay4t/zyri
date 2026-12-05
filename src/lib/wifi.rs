// SPDX-License-Identifier: Apache-2.0

use std::{collections::HashSet, fmt};

use serde::{Deserialize, Serialize};

use crate::{Error, ErrorCode, Retryability, parse_mac_address};

/// Default signal threshold at which shuli scans for a roaming BSS.
pub const WIFI_DEFAULT_ROAM_THRESHOLD_DBM: i32 = -70;

/// Marker used when a Wi-Fi credential is intentionally omitted from a reply.
pub const REDACTED_WIFI_SECRET: &str = crate::HIDE_SECRET_STR;

const MAX_WIFI_NETWORKS: usize = 64;
const MAX_SSID_BYTES: usize = 32;
const MIN_PSK_BYTES: usize = 8;
const MAX_PSK_BYTES: usize = 63;
const MIN_ROAM_THRESHOLD_DBM: i32 = -100;
const MAX_ROAM_THRESHOLD_DBM: i32 = -20;

/// Security mode configured for one Wi-Fi network.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum WifiSecurity {
    /// No authentication or link encryption.
    #[default]
    Open,
    /// WPA2-Personal with a pre-shared passphrase.
    Wpa2Psk,
    /// WPA3-Personal with SAE and a pre-shared passphrase.
    Wpa3Psk,
}

impl WifiSecurity {
    /// Returns whether this mode requires a pre-shared passphrase.
    #[must_use]
    pub const fn requires_password(self) -> bool {
        matches!(self, Self::Wpa2Psk | Self::Wpa3Psk)
    }
}

/// One configured Wi-Fi network profile.
///
/// The passphrase is secret material. Its `Debug` representation is always
/// redacted; only an authorized root reply may reveal the serialized value.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WifiProfile {
    /// Service-set identifier, encoded as UTF-8 in Zyri configuration.
    pub ssid: String,
    /// Required authentication and link security mode.
    #[serde(default)]
    pub security: WifiSecurity,
    /// WPA2/WPA3 passphrase, absent for open networks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Selection priority; a larger value is preferred.
    #[serde(default)]
    pub priority: u32,
    /// Optional hard BSSID pin in colon- or dash-separated form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bssid: Option<String>,
    /// Probe for a non-broadcast SSID.
    #[serde(default)]
    pub hidden: bool,
    /// Allow shuli to roam between BSSes of this SSID.
    #[serde(default = "default_roaming")]
    pub roaming: bool,
    /// Signal level below which a roaming scan is requested.
    #[serde(default = "default_roam_threshold")]
    pub roaming_threshold_dbm: i32,
}

impl fmt::Debug for WifiProfile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WifiProfile")
            .field("ssid", &self.ssid)
            .field("security", &self.security)
            .field(
                "password",
                &self.password.as_ref().map(|_| REDACTED_WIFI_SECRET),
            )
            .field("priority", &self.priority)
            .field("bssid", &self.bssid)
            .field("hidden", &self.hidden)
            .field("roaming", &self.roaming)
            .field("roaming_threshold_dbm", &self.roaming_threshold_dbm)
            .finish()
    }
}

impl WifiProfile {
    /// Removes the secret passphrase while preserving the network metadata.
    #[must_use]
    pub fn redacted(&self) -> Self {
        let mut profile = self.clone();
        profile.password = profile
            .password
            .as_ref()
            .map(|_| REDACTED_WIFI_SECRET.to_owned());
        profile
    }

    /// Returns the stable per-SSID address-network identity.
    ///
    /// BSSID and signal data are deliberately excluded so a same-SSID roam
    /// keeps the DHCP and IPv6 address epoch.
    #[must_use]
    pub fn address_network_key(&self) -> String {
        wifi_network_key(&self.ssid)
    }

    fn validate(&self) -> Result<(), Error> {
        if self.ssid.is_empty() || self.ssid.len() > MAX_SSID_BYTES {
            return Err(invalid(format!(
                "Wi-Fi SSID must contain 1 to {MAX_SSID_BYTES} UTF-8 bytes"
            )));
        }
        if self.ssid.chars().any(char::is_control) {
            return Err(invalid(
                "Wi-Fi SSID must not contain control characters",
            ));
        }
        match (self.security, self.password.as_deref()) {
            (WifiSecurity::Open, None) => {}
            (WifiSecurity::Open, Some(_)) => {
                return Err(invalid(
                    "open Wi-Fi network must not set a password",
                ));
            }
            (WifiSecurity::Wpa2Psk | WifiSecurity::Wpa3Psk, None) => {
                return Err(invalid(format!(
                    "Wi-Fi SSID {:?} requires a passphrase",
                    self.ssid
                )));
            }
            (WifiSecurity::Wpa2Psk | WifiSecurity::Wpa3Psk, Some(password)) => {
                if password.len() < MIN_PSK_BYTES
                    || password.len() > MAX_PSK_BYTES
                    || password.chars().any(char::is_control)
                {
                    return Err(invalid(format!(
                        "Wi-Fi SSID {:?} passphrase must contain \
                         {MIN_PSK_BYTES} to {MAX_PSK_BYTES} printable bytes",
                        self.ssid
                    )));
                }
            }
        }
        if let Some(bssid) = &self.bssid {
            parse_mac_address(bssid).map_err(|error| {
                invalid(format!(
                    "Wi-Fi SSID {:?} has invalid BSSID: {}",
                    self.ssid,
                    error.message()
                ))
            })?;
        }
        if !(MIN_ROAM_THRESHOLD_DBM..=MAX_ROAM_THRESHOLD_DBM)
            .contains(&self.roaming_threshold_dbm)
        {
            return Err(invalid(format!(
                "Wi-Fi SSID {:?} roaming threshold {} is outside \
                 {MIN_ROAM_THRESHOLD_DBM}..={MAX_ROAM_THRESHOLD_DBM} dBm",
                self.ssid, self.roaming_threshold_dbm
            )));
        }
        Ok(())
    }
}

/// Wi-Fi policy derived for one managed Wi-Fi interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WifiDesired {
    /// Interface profile whose selector identifies the managed PHY link.
    pub profile: String,
    /// Whether Zyri may drive this Wi-Fi interface.
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    /// Networks evaluated by one scan schedule for this interface.
    #[serde(default)]
    pub networks: Vec<WifiProfile>,
}

impl WifiDesired {
    pub(crate) fn validate(&self) -> Result<(), Error> {
        if self.profile.is_empty() {
            return Err(invalid("Wi-Fi desired state has an empty profile ID"));
        }
        if self.networks.len() > MAX_WIFI_NETWORKS {
            return Err(invalid(format!(
                "Wi-Fi desired state contains {} networks; maximum is \
                 {MAX_WIFI_NETWORKS}",
                self.networks.len()
            )));
        }
        if self.enabled && self.networks.is_empty() {
            return Err(invalid(format!(
                "Wi-Fi profile {:?} is enabled without a network",
                self.profile
            )));
        }
        let mut ssids = HashSet::new();
        for network in &self.networks {
            network.validate()?;
            if !ssids.insert(network.ssid.as_str()) {
                return Err(invalid(format!(
                    "Wi-Fi profile {:?} configures SSID {:?} more than once",
                    self.profile, network.ssid
                )));
            }
        }
        Ok(())
    }
}

/// Association and radio facts reported by shuli for one current link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WifiObserved {
    pub ssid: String,
    #[serde(default)]
    pub bssid: String,
    #[serde(default)]
    pub security: WifiSecurity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal_dbm: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frequency_mhz: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub beacon_interval: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dtim_period: Option<u8>,
    #[serde(default)]
    pub supported_rates_100kbps: Vec<u16>,
}

/// Kernel rfkill state for one managed Wi-Fi PHY.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum WifiRfkillState {
    /// No rfkill switch currently blocks the radio.
    #[default]
    Unblocked,
    /// The radio can be enabled but is currently soft-blocked.
    SoftBlocked,
    /// A hardware switch blocks the radio.
    HardBlocked,
    /// No matching rfkill record could be read.
    Unknown,
}

/// Explicit lifecycle of one managed Wi-Fi link.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum WifiLinkState {
    /// Radio control or administrative policy disabled the link.
    #[default]
    Disabled,
    /// An active or scheduled scan is running.
    Scanning,
    /// A BSS has been selected and association is in progress.
    Associating,
    /// Authentication or the four-way handshake is in progress.
    Authenticating,
    /// Association succeeded and layer-3 configuration is in progress.
    AddressConfiguration,
    /// Address and route results are being verified.
    Verifying,
    /// The link is associated and layer-3 configuration is usable.
    Online,
    /// Reconnect is in progress after a transient failure.
    Reconnecting,
    /// Credentials, policy, or rfkill prevent progress.
    Degraded,
    /// Hard rfkill or an unrecoverable error stopped the state machine.
    Blocked,
}

/// Returns the stable address-network key for an associated SSID.
#[must_use]
pub fn wifi_network_key(ssid: &str) -> String {
    let mut key = String::with_capacity(5 + ssid.len() * 2);
    key.push_str("ssid:");
    for byte in ssid.as_bytes() {
        use std::fmt::Write;
        let _ = write!(key, "{byte:02x}");
    }
    key
}

const fn default_roaming() -> bool {
    true
}

const fn default_roam_threshold() -> i32 {
    WIFI_DEFAULT_ROAM_THRESHOLD_DBM
}

const fn default_enabled() -> bool {
    true
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}

#[cfg(test)]
#[path = "unit_tests/wifi.rs"]
mod tests;
