// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};

use super::BaseInterface;
use crate::{Error, Retryability, format_mac_address, parse_mac_address};

/// High-availability Seamless Redundancy or Parallel Redundancy Protocol
/// interface.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct HsrInterface {
    #[serde(flatten)]
    pub base: BaseInterface,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hsr: Option<HsrConfig>,
}

impl HsrInterface {
    /// Returns whether applying this HSR interface requires recreating the
    /// link.
    pub(crate) fn config_differs_from(&self, current: &Self) -> bool {
        let Some(desired) = self.hsr.as_ref() else {
            return false;
        };
        let Some(current) = current.hsr.as_ref() else {
            return true;
        };
        let port_differs =
            |desired: &Option<String>, current: &Option<String>| {
                desired
                    .as_deref()
                    .is_some_and(|port| current.as_deref() != Some(port))
            };
        port_differs(&desired.port1, &current.port1)
            || port_differs(&desired.port2, &current.port2)
            || desired.interlink.as_deref().is_some_and(|interlink| {
                current.interlink.as_deref() != Some(interlink)
            })
            || desired.multicast_spec.is_some_and(|multicast_spec| {
                current.multicast_spec.unwrap_or(0) != multicast_spec
            })
            || desired.protocol.is_some_and(|protocol| {
                current.protocol.unwrap_or(HsrProtocol::Hsr) != protocol
            })
    }

    /// Returns whether changing to the desired HSR interface requires deleting
    /// the existing link first.
    pub(crate) fn need_delete_before_change(&self, current: &Self) -> bool {
        self.config_differs_from(current)
            || match (
                self.base.mac_address.as_deref(),
                current.base.mac_address.as_deref(),
            ) {
                (Some(desired), Some(current)) => {
                    !mac_addresses_equal(desired, current)
                }
                (Some(_), None) => true,
                _ => false,
            }
    }

    /// Removes query-only fields from desired input.
    pub(crate) fn sanitize(&mut self) {
        if let Some(config) = self.hsr.as_mut() {
            config.supervision_address = None;
        }
    }

    /// Returns the two HSR slave port names.
    pub(crate) fn ports(&self) -> Option<Vec<&str>> {
        self.hsr.as_ref().map(|config| {
            [config.port1.as_deref(), config.port2.as_deref()]
                .into_iter()
                .flatten()
                .collect()
        })
    }

    /// Returns every interface referenced by this HSR link.
    pub(crate) fn dependencies(&self) -> Vec<&str> {
        let mut dependencies = Vec::new();
        let Some(config) = self.hsr.as_ref() else {
            return dependencies;
        };
        if let Some(port) = config.port1.as_deref() {
            dependencies.push(port);
        }
        if let Some(port) = config.port2.as_deref() {
            dependencies.push(port);
        }
        if let Some(interlink) = config.interlink.as_deref() {
            dependencies.push(interlink);
        }
        dependencies
    }

    /// Returns the normalized supervision address for validation.
    pub(crate) fn normalize_supervision_address(
        address: &str,
    ) -> Result<String, Error> {
        let components = address.split(':').collect::<Vec<_>>();
        if components.len() != 6
            || components.iter().any(|component| component.len() != 2)
        {
            return Err(invalid(format!(
                "HSR supervision-address {address:?} must contain six \
                 two-digit hexadecimal octets"
            )));
        }
        let mut octets = [0_u8; 6];
        for (index, component) in components.into_iter().enumerate() {
            octets[index] =
                u8::from_str_radix(component, 16).map_err(|_| {
                    invalid(format!(
                        "HSR supervision-address {address:?} is not \
                         hexadecimal"
                    ))
                })?;
        }
        Ok(format_mac_address(octets).to_ascii_uppercase())
    }
}

/// HSR/PRP configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct HsrConfig {
    /// First HSR slave interface name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port1: Option<String>,
    /// Second HSR slave interface name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port2: Option<String>,
    /// Optional interlink interface name for HSR SAN connectivity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interlink: Option<String>,
    /// Read-only supervision multicast address reported by the kernel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supervision_address: Option<String>,
    /// Last byte of the supervision multicast address.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u8_or_string"
    )]
    pub multicast_spec: Option<u8>,
    /// HSR/PRP protocol.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<HsrProtocol>,
}

/// HSR/PRP protocol selection.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum HsrProtocol {
    /// HSR 2010 protocol. `hsr-2010` is accepted as an alias.
    #[default]
    #[serde(alias = "hsr-2010")]
    Hsr,
    /// HSR 2012 protocol (version 1).
    #[serde(rename = "hsr-2012")]
    Hsr2012,
    /// Parallel Redundancy Protocol.
    Prp,
}

impl HsrProtocol {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Hsr => "hsr",
            Self::Hsr2012 => "hsr-2012",
            Self::Prp => "prp",
        }
    }
}

impl std::fmt::Display for HsrProtocol {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

fn mac_addresses_equal(left: &str, right: &str) -> bool {
    match (parse_mac_address(left), parse_mac_address(right)) {
        (Ok(left), Ok(right)) => left == right,
        _ => left.eq_ignore_ascii_case(right),
    }
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(
        crate::ErrorCode::InvalidRequest,
        message,
        Retryability::Never,
    )
}
