// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use serde::{Deserialize, Serialize};

use crate::{Error, ErrorCode, Retryability};

/// Requested or observed power state of one rfkill radio subsystem.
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
#[serde(rename_all = "snake_case")]
pub enum RadioPower {
    On,
    Off,
}

impl RadioPower {
    /// Returns whether this state enables the radio.
    pub const fn is_on(self) -> bool {
        matches!(self, Self::On)
    }

    /// Returns whether this state soft-blocks the radio.
    pub const fn is_blocked(self) -> bool {
        matches!(self, Self::Off)
    }

    /// Returns the public YAML/CLI spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::Off => "off",
        }
    }
}

impl fmt::Display for RadioPower {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A kernel rfkill radio subsystem supported by Zyri.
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
#[serde(rename_all = "snake_case")]
pub enum RadioSubsystem {
    Wifi,
    Bluetooth,
    Wwan,
    Gps,
    Fm,
    Nfc,
    Uwb,
}

impl RadioSubsystem {
    /// All supported subsystems in stable display order.
    pub const ALL: [Self; 7] = [
        Self::Wifi,
        Self::Bluetooth,
        Self::Wwan,
        Self::Gps,
        Self::Fm,
        Self::Nfc,
        Self::Uwb,
    ];

    /// Returns the public YAML name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wifi => "wifi",
            Self::Bluetooth => "bluetooth",
            Self::Wwan => "wwan",
            Self::Gps => "gps",
            Self::Fm => "fm",
            Self::Nfc => "nfc",
            Self::Uwb => "uwb",
        }
    }

    /// Parses a public name, including the CLI `bth` alias.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "wifi" => Some(Self::Wifi),
            "bluetooth" | "bth" => Some(Self::Bluetooth),
            "wwan" => Some(Self::Wwan),
            "gps" => Some(Self::Gps),
            "fm" => Some(Self::Fm),
            "nfc" => Some(Self::Nfc),
            "uwb" => Some(Self::Uwb),
            _ => None,
        }
    }
}

impl fmt::Display for RadioSubsystem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Top-level radio power policy.
///
/// `all` is a selector or derived aggregate, not an independent kernel
/// switch. Explicit subsystem fields override `all` for the same document.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RadioConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub all: Option<RadioPower>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wifi: Option<RadioPower>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bluetooth: Option<RadioPower>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wwan: Option<RadioPower>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gps: Option<RadioPower>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fm: Option<RadioPower>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nfc: Option<RadioPower>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uwb: Option<RadioPower>,
}

impl RadioConfig {
    /// Creates a policy which targets every present rfkill subsystem.
    pub const fn with_all(power: RadioPower) -> Self {
        Self {
            all: Some(power),
            wifi: None,
            bluetooth: None,
            wwan: None,
            gps: None,
            fm: None,
            nfc: None,
            uwb: None,
        }
    }

    /// Creates a policy which targets one subsystem.
    pub const fn with_subsystem(
        subsystem: RadioSubsystem,
        power: RadioPower,
    ) -> Self {
        let mut config = Self {
            all: None,
            wifi: None,
            bluetooth: None,
            wwan: None,
            gps: None,
            fm: None,
            nfc: None,
            uwb: None,
        };
        config.set_subsystem(subsystem, Some(power));
        config
    }

    /// Returns whether no radio selector is configured.
    pub const fn is_empty(&self) -> bool {
        self.all.is_none()
            && self.wifi.is_none()
            && self.bluetooth.is_none()
            && self.wwan.is_none()
            && self.gps.is_none()
            && self.fm.is_none()
            && self.nfc.is_none()
            && self.uwb.is_none()
    }

    /// Returns the explicitly configured state for one subsystem.
    pub const fn subsystem(
        &self,
        subsystem: RadioSubsystem,
    ) -> Option<RadioPower> {
        match subsystem {
            RadioSubsystem::Wifi => self.wifi,
            RadioSubsystem::Bluetooth => self.bluetooth,
            RadioSubsystem::Wwan => self.wwan,
            RadioSubsystem::Gps => self.gps,
            RadioSubsystem::Fm => self.fm,
            RadioSubsystem::Nfc => self.nfc,
            RadioSubsystem::Uwb => self.uwb,
        }
    }

    /// Sets one subsystem selector.
    pub const fn set_subsystem(
        &mut self,
        subsystem: RadioSubsystem,
        power: Option<RadioPower>,
    ) {
        match subsystem {
            RadioSubsystem::Wifi => self.wifi = power,
            RadioSubsystem::Bluetooth => self.bluetooth = power,
            RadioSubsystem::Wwan => self.wwan = power,
            RadioSubsystem::Gps => self.gps = power,
            RadioSubsystem::Fm => self.fm = power,
            RadioSubsystem::Nfc => self.nfc = power,
            RadioSubsystem::Uwb => self.uwb = power,
        }
    }

    /// Returns the effective state for one subsystem, considering `all`.
    pub const fn power_for(
        &self,
        subsystem: RadioSubsystem,
    ) -> Option<RadioPower> {
        match self.subsystem(subsystem) {
            Some(power) => Some(power),
            None => self.all,
        }
    }

    /// Returns the effective Wi-Fi power state.
    pub const fn wifi_power(&self) -> Option<RadioPower> {
        self.power_for(RadioSubsystem::Wifi)
    }

    /// Resolves this selector against the subsystems present on the host.
    ///
    /// An explicit subsystem request is an error when no separate rfkill
    /// switch for that subsystem exists. `all` targets every present
    /// subsystem without requiring absent hardware to exist.
    pub fn resolve_targets(
        &self,
        present: &BTreeSet<RadioSubsystem>,
    ) -> Result<BTreeMap<RadioSubsystem, RadioPower>, Error> {
        let mut targets = BTreeMap::new();
        if self.is_empty() {
            return Ok(targets);
        }
        if let Some(power) = self.all {
            if present.is_empty() {
                return Err(Error::new(
                    ErrorCode::NotFound,
                    "rfkill exposes no supported radio switches",
                    Retryability::Never,
                ));
            }
            for subsystem in RadioSubsystem::ALL {
                if present.contains(&subsystem) {
                    targets.insert(subsystem, power);
                }
            }
        }
        for subsystem in RadioSubsystem::ALL {
            let Some(power) = self.subsystem(subsystem) else {
                continue;
            };
            if !present.contains(&subsystem) {
                return Err(Error::new(
                    ErrorCode::UnsupportedCapability,
                    format!(
                        "rfkill does not expose a separate {subsystem} \
                         switch; independent control is not supported"
                    ),
                    Retryability::Never,
                ));
            }
            targets.insert(subsystem, power);
        }
        Ok(targets)
    }
}

/// Merges a partial radio request into saved radio policy.
///
/// An explicit `all` starts a new baseline and clears saved per-subsystem
/// overrides; explicit subsystem fields in the same request override that
/// baseline. Without `all`, only the listed subsystems change.
pub fn merge_radio_config(
    saved: Option<&RadioConfig>,
    desired: Option<&RadioConfig>,
) -> Option<RadioConfig> {
    let Some(desired) = desired else {
        return saved.cloned();
    };
    let mut merged = if desired.all.is_some() {
        RadioConfig {
            all: desired.all,
            ..RadioConfig::default()
        }
    } else {
        saved.cloned().unwrap_or_default()
    };
    for subsystem in RadioSubsystem::ALL {
        if let Some(power) = desired.subsystem(subsystem) {
            merged.set_subsystem(subsystem, Some(power));
        }
    }
    (!merged.is_empty()).then_some(merged)
}

#[cfg(test)]
#[path = "unit_tests/radio.rs"]
mod tests;
