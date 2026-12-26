// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};

use super::BaseInterface;
use crate::VlanProtocol;

/// 802.1Q VLAN interface.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct VlanInterface {
    #[serde(flatten)]
    pub base: BaseInterface,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlan: Option<VlanConfig>,
}

impl VlanInterface {
    /// Returns whether applying this VLAN requires recreating the link.
    pub(crate) fn config_differs_from(&self, current: &Self) -> bool {
        let Some(desired) = self.vlan.as_ref() else {
            return false;
        };
        let Some(current) = current.vlan.as_ref() else {
            return true;
        };
        if desired
            .base_iface
            .as_deref()
            .is_some_and(|base| current.base_iface.as_deref() != Some(base))
        {
            return true;
        }
        if desired.id.is_some_and(|id| current.id != Some(id)) {
            return true;
        }
        if desired.protocol.is_some_and(|protocol| {
            protocol != current.protocol.unwrap_or(VlanProtocol::Ieee8021Q)
        }) {
            return true;
        }
        if desired.registration_protocol.is_some_and(|protocol| {
            protocol
                != current
                    .registration_protocol
                    .unwrap_or(VlanRegistrationProtocol::None)
        }) {
            return true;
        }
        if desired.reorder_headers.is_some_and(|value| {
            value != current.reorder_headers.unwrap_or(true)
        }) {
            return true;
        }
        if desired.loose_binding.is_some_and(|value| {
            value != current.loose_binding.unwrap_or(false)
        }) {
            return true;
        }
        if desired.bridge_binding.is_some_and(|value| {
            value != current.bridge_binding.unwrap_or(false)
        }) {
            return true;
        }
        qos_map_differs(
            desired.ingress_qos_map.as_deref(),
            current.ingress_qos_map.as_deref(),
        ) || qos_map_differs(
            desired.egress_qos_map.as_deref(),
            current.egress_qos_map.as_deref(),
        )
    }
}

fn qos_map_differs(
    desired: Option<&[VlanQosMapping]>,
    current: Option<&[VlanQosMapping]>,
) -> bool {
    let Some(desired) = desired else {
        return false;
    };
    let mut desired = desired.to_vec();
    desired.sort_unstable();
    desired.dedup();
    let mut current = current.unwrap_or_default().to_vec();
    current.sort_unstable();
    current.dedup();
    desired != current
}

/// VLAN configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct VlanConfig {
    /// Change existing VLAN base interface will cause VLAN to be recreated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_iface: Option<String>,
    /// Change existing VLAN ID will cause VLAN to be recreated.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u16_or_string"
    )]
    pub id: Option<u16>,
    /// Could be `802.1q` or `802.1ad`. Default to `802.1q` if not defined.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<VlanProtocol>,
    /// Could be `gvrp`, `mvrp` or `none`. Default to none if not defined.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_protocol: Option<VlanRegistrationProtocol>,
    /// Reordering of output packet headers. Default to true if not defined.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub reorder_headers: Option<bool>,
    /// Loose binding of the interface to its master device's operating state.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub loose_binding: Option<bool>,
    /// VLAN device link state tracks the state of bridge ports that are
    /// members of the VLAN.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub bridge_binding: Option<bool>,
    /// Mapping VLAN header priority to Linux internal packet priority for
    /// incoming packets. Each entry maps `from` (VLAN PCP value, 0-7) to
    /// `to` (Linux internal packet priority).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingress_qos_map: Option<Vec<VlanQosMapping>>,
    /// Mapping Linux internal packet priority to VLAN header priority for
    /// outgoing packets. Each entry maps `from` (Linux internal packet
    /// priority, 0-15) to `to` (VLAN PCP value, 0-7).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_qos_map: Option<Vec<VlanQosMapping>>,
}

impl VlanConfig {
    pub(crate) fn normalize(&mut self) {
        if let Some(map) = self.ingress_qos_map.as_mut() {
            map.sort_unstable();
            map.dedup();
        }
        if let Some(map) = self.egress_qos_map.as_mut() {
            map.sort_unstable();
            map.dedup();
        }
    }
}

/// VLAN registration protocol.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum VlanRegistrationProtocol {
    /// GARP VLAN Registration Protocol.
    Gvrp,
    /// Multiple VLAN Registration Protocol.
    Mvrp,
    /// No registration protocol.
    #[default]
    None,
}

impl std::fmt::Display for VlanRegistrationProtocol {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Gvrp => formatter.write_str("gvrp"),
            Self::Mvrp => formatter.write_str("mvrp"),
            Self::None => formatter.write_str("none"),
        }
    }
}

/// VLAN QoS priority mapping.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Serialize,
    Deserialize,
)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct VlanQosMapping {
    #[serde(deserialize_with = "crate::deserializer::u32_or_string")]
    pub from: u32,
    #[serde(deserialize_with = "crate::deserializer::u32_or_string")]
    pub to: u32,
}

impl std::fmt::Display for VlanQosMapping {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}:{}", self.from, self.to)
    }
}
