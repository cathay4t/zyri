// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::BTreeMap, fmt, iter::FromIterator, marker::PhantomData,
};

use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{MapAccess, Visitor},
};

use crate::{Error, ErrorCode, Retryability};

/// CLI aliases accepted for ethtool feature names.
pub(crate) const ETHTOOL_FEATURE_CLI_ALIAS: [(&str, &str); 19] = [
    ("rx", "rx-checksum"),
    ("rx-checksumming", "rx-checksum"),
    ("ufo", "tx-udp-fragmentation"),
    ("tso", "tx-tcp-segmentation"),
    ("tcp-segmentation-offload", "tx-tcp-segmentation"),
    ("gso", "tx-generic-segmentation"),
    ("generic-segmentation-offload", "tx-generic-segmentation"),
    ("gro", "rx-gro"),
    ("generic-receive-offload", "rx-gro"),
    ("lro", "rx-lro"),
    ("large-receive-offload", "rx-lro"),
    ("rxvlan", "rx-vlan-hw-parse"),
    ("rx-vlan-offload", "rx-vlan-hw-parse"),
    ("txvlan", "tx-vlan-hw-insert"),
    ("tx-vlan-offload", "tx-vlan-hw-insert"),
    ("ntuple", "rx-ntuple-filter"),
    ("ntuple-filters", "rx-ntuple-filter"),
    ("rxhash", "rx-hashing"),
    ("receive-hashing", "rx-hashing"),
];

const ETH_GSTRING_LEN: usize = 32;

/// Ethtool configuration for an interface.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct EthtoolConfig {
    /// Changeable protocol offload and other device features.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "parse_ethtool_feature"
    )]
    pub feature: Option<EthtoolFeatureConfig>,
    /// Interrupt coalescing configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coalesce: Option<EthtoolCoalesceConfig>,
    /// Receive and transmit ring configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ring: Option<EthtoolRingConfig>,
    /// Forward Error Correction configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fec: Option<EthtoolFecConfig>,
}

impl EthtoolConfig {
    /// Returns whether no ethtool setting is configured.
    pub fn is_empty(&self) -> bool {
        self.feature.is_none()
            && self.coalesce.is_none()
            && self.ring.is_none()
            && self.fec.is_none()
    }

    /// Validates every configured ethtool subsection.
    pub(crate) fn validate(&self) -> Result<(), Error> {
        if let Some(feature) = self.feature.as_ref() {
            feature.validate()?;
        }
        Ok(())
    }

    /// Normalizes aliases and query-only values for apply and persistence.
    pub(crate) fn canonicalize(&mut self) -> Result<(), Error> {
        if let Some(feature) = self.feature.take() {
            self.feature = Some(feature.canonicalized()?);
        }
        if let Some(ring) = self.ring.take() {
            let mut ring = ring;
            ring.canonicalize();
            if !ring.is_empty() {
                self.ring = Some(ring);
            }
        }
        if let Some(fec) = self.fec.take() {
            let mut fec = fec;
            fec.canonicalize();
            if !fec.is_empty() {
                self.fec = Some(fec);
            }
        }
        Ok(())
    }
}

/// Ethtool interrupt coalescing configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct EthtoolCoalesceConfig {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub adaptive_rx: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub adaptive_tx: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub pkt_rate_high: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub pkt_rate_low: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub rx_frames: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub rx_frames_high: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub rx_frames_irq: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub rx_frames_low: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub rx_usecs: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub rx_usecs_high: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub rx_usecs_irq: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub rx_usecs_low: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub sample_interval: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub stats_block_usecs: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub tx_frames: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub tx_frames_high: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub tx_frames_irq: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub tx_frames_low: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub tx_usecs: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub tx_usecs_high: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub tx_usecs_irq: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub tx_usecs_low: Option<u32>,
}

impl EthtoolCoalesceConfig {
    /// Returns whether no coalescing field is configured.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// Ethtool receive and transmit ring configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct EthtoolRingConfig {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub rx: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub rx_max: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub rx_jumbo: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub rx_jumbo_max: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub rx_mini: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub rx_mini_max: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub tx: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub tx_max: Option<u32>,
}

impl EthtoolRingConfig {
    /// Returns whether no ring field is configured.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Drops query-only maximum fields before apply or persistence.
    pub(crate) fn canonicalize(&mut self) {
        self.rx_max = None;
        self.rx_jumbo_max = None;
        self.rx_mini_max = None;
        self.tx_max = None;
    }
}

/// Forward Error Correction configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct EthtoolFecConfig {
    /// Request driver automatic FEC mode selection.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub auto: Option<bool>,
    /// Desired FEC mode on apply and active FEC mode when queried.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<EthtoolFecMode>,
}

impl EthtoolFecConfig {
    /// Returns whether no FEC field is configured.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Drops `mode` when desired auto selection is enabled.
    pub(crate) fn canonicalize(&mut self) {
        if self.auto == Some(true) {
            self.mode = None;
        }
    }
}

/// Forward Error Correction mode.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum EthtoolFecMode {
    #[default]
    Off,
    Rs,
    Baser,
    Llrs,
}

/// Changeable ethtool feature map.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EthtoolFeatureConfig {
    features: BTreeMap<String, bool>,
}

impl EthtoolFeatureConfig {
    /// Creates an empty feature configuration.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns one feature value.
    pub fn get(&self, name: &str) -> Option<&bool> {
        self.features.get(name)
    }

    /// Inserts or updates one feature value.
    pub fn insert(
        &mut self,
        name: impl Into<String>,
        value: bool,
    ) -> Option<bool> {
        self.features.insert(name.into(), value)
    }

    /// Removes one feature value.
    pub fn remove(&mut self, name: &str) -> Option<bool> {
        self.features.remove(name)
    }

    /// Returns whether no feature is configured.
    pub fn is_empty(&self) -> bool {
        self.features.is_empty()
    }

    /// Returns the number of configured features.
    pub fn len(&self) -> usize {
        self.features.len()
    }

    /// Iterates over feature names and values in sorted order.
    pub fn iter(&self) -> impl Iterator<Item = (&String, &bool)> {
        self.features.iter()
    }

    /// Returns a canonicalized copy with CLI aliases replaced by kernel names.
    pub(crate) fn canonicalized(&self) -> Result<Self, Error> {
        let mut result = BTreeMap::new();
        for (name, value) in &self.features {
            validate_feature_name(name)?;
            let canonical = canonical_feature_name(name);
            if let Some(existing) = result.get(canonical)
                && existing != value
            {
                return Err(invalid(format!(
                    "conflicting ethtool feature {name:?} and alias for \
                     {canonical:?}"
                )));
            }
            result.insert(canonical.to_owned(), *value);
        }
        Ok(Self { features: result })
    }

    /// Validates every feature name and alias conflict.
    pub(crate) fn validate(&self) -> Result<(), Error> {
        self.canonicalized().map(|_| ())
    }
}

impl From<BTreeMap<String, bool>> for EthtoolFeatureConfig {
    fn from(features: BTreeMap<String, bool>) -> Self {
        Self { features }
    }
}

impl FromIterator<(String, bool)> for EthtoolFeatureConfig {
    fn from_iter<I>(iter: I) -> Self
    where
        I: IntoIterator<Item = (String, bool)>,
    {
        Self {
            features: iter.into_iter().collect(),
        }
    }
}

impl<'a> IntoIterator for &'a EthtoolFeatureConfig {
    type Item = (&'a String, &'a bool);
    type IntoIter = std::collections::btree_map::Iter<'a, String, bool>;

    fn into_iter(self) -> Self::IntoIter {
        self.features.iter()
    }
}

impl Serialize for EthtoolFeatureConfig {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.features.serialize(serializer)
    }
}

fn parse_ethtool_feature<'de, D>(
    deserializer: D,
) -> Result<Option<EthtoolFeatureConfig>, D::Error>
where
    D: Deserializer<'de>,
{
    struct FeatureVisitor(PhantomData<fn() -> Option<EthtoolFeatureConfig>>);

    impl<'de> Visitor<'de> for FeatureVisitor {
        type Value = Option<EthtoolFeatureConfig>;

        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
            formatter.write_str("a map of feature name to boolean")
        }

        fn visit_map<M>(
            self,
            mut access: M,
        ) -> Result<Option<EthtoolFeatureConfig>, M::Error>
        where
            M: MapAccess<'de>,
        {
            let mut features = BTreeMap::new();
            while let Some((name, value)) =
                access.next_entry::<String, serde_json::Value>()?
            {
                let value = parse_feature_bool(&value).map_err(|message| {
                    serde::de::Error::custom(format!(
                        "invalid ethtool feature {name:?} value: {message}"
                    ))
                })?;
                features.insert(name, value);
            }
            Ok(Some(EthtoolFeatureConfig { features }))
        }
    }

    deserializer.deserialize_any(FeatureVisitor(PhantomData))
}

fn parse_feature_bool(value: &serde_json::Value) -> Result<bool, &'static str> {
    match value {
        serde_json::Value::Bool(value) => Ok(*value),
        serde_json::Value::Number(number) => match number.as_u64() {
            Some(0) => Ok(false),
            Some(1) => Ok(true),
            _ => Err("expected boolean, 0, or 1"),
        },
        serde_json::Value::String(value) => {
            match value.to_ascii_lowercase().as_str() {
                "0" | "false" | "no" | "off" | "n" => Ok(false),
                "1" | "true" | "yes" | "on" | "y" => Ok(true),
                _ => Err("expected boolean-like string"),
            }
        }
        _ => Err("expected boolean"),
    }
}

fn canonical_feature_name(name: &str) -> &str {
    ETHTOOL_FEATURE_CLI_ALIAS
        .iter()
        .find_map(|(alias, canonical)| (*alias == name).then_some(*canonical))
        .unwrap_or(name)
}

fn validate_feature_name(name: &str) -> Result<(), Error> {
    if name.is_empty()
        || name.len() > ETH_GSTRING_LEN
        || name.chars().any(char::is_control)
        || name.contains('\0')
    {
        return Err(invalid(format!(
            "invalid ethtool feature name {name:?}: must contain 1 to \
             {ETH_GSTRING_LEN} printable bytes"
        )));
    }
    Ok(())
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}

#[cfg(test)]
#[path = "../unit_tests/ethtool.rs"]
mod tests;
