// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};
use zyri_derive::{DebugHideSecrets, JsonDisplayHideSecrets};

use super::BaseInterface;

/// Wi-Fi physical interface.
#[derive(
    Debug,
    Clone,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    JsonDisplayHideSecrets,
)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct WifiPhyInterface {
    #[serde(flatten)]
    pub base: BaseInterface,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wifi: Option<WifiConfig>,
}

/// Userspace-only Wi-Fi profile.
#[derive(
    Debug,
    Clone,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    JsonDisplayHideSecrets,
)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct WifiCfgInterface {
    #[serde(flatten)]
    pub base: BaseInterface,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wifi: Option<WifiConfig>,
}

/// Query-only Wi-Fi state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WifiState {
    Disconnected,
    Scanning,
    Connecting,
    Completed,
    Unknown,
}

/// Simplified Wi-Fi authentication type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WifiAuthType {
    #[serde(rename = "OPEN")]
    Open,
    #[serde(rename = "WPA2-PSK")]
    Wpa2Psk,
    #[serde(rename = "WPA3-PSK")]
    Wpa3Psk,
    #[serde(rename = "unknown")]
    Unknown,
}

/// Wi-Fi details attached to one `wifi-phy` or `wifi-cfg` interface.
#[derive(
    Clone,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    DebugHideSecrets,
    JsonDisplayHideSecrets,
)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct WifiConfig {
    #[serde(
        default,
        deserialize_with = "crate::deserializer::number_as_string"
    )]
    pub ssid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<WifiState>,
    #[serde(
        default,
        rename = "auth-type",
        skip_serializing_if = "Option::is_none"
    )]
    pub auth_type: Option<WifiAuthType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bssid: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_number_as_string"
    )]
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

impl WifiConfig {
    /// Converts one signal strength in dBm to a percentage.
    pub fn signal_dbm_to_percent(dbm: i16) -> u8 {
        let dbm = dbm.clamp(-100, -50);
        (100.0 * f64::from(dbm + 100) / 50.0) as u8
    }

    /// Replaces the configured passphrase with the public redaction marker.
    pub(crate) fn hide_secrets(&mut self) {
        if self.password.is_some() {
            self.password = Some(crate::HIDE_SECRET_STR.to_owned());
        }
    }
}

impl WifiPhyInterface {
    /// Replaces the configured passphrase with the public redaction marker.
    pub(crate) fn hide_secrets(&mut self) {
        if let Some(wifi) = self.wifi.as_mut() {
            wifi.hide_secrets();
        }
    }
}

impl WifiCfgInterface {
    /// Replaces the configured passphrase with the public redaction marker.
    pub(crate) fn hide_secrets(&mut self) {
        if let Some(wifi) = self.wifi.as_mut() {
            wifi.hide_secrets();
        }
    }
}
