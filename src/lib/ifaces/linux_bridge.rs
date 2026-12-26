// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeSet;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use super::BaseInterface;

/// Linux bridge controller.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct LinuxBridgeInterface {
    #[serde(flatten)]
    pub base: BaseInterface,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bridge: Option<LinuxBridgeConfig>,
}

impl LinuxBridgeInterface {
    /// Returns whether VLAN filtering is enabled for this bridge.
    ///
    /// An explicit `vlan-filtering` option wins. Otherwise the presence of
    /// non-empty VLAN filtering configuration enables filtering, matching
    /// nipart and nmstate.
    pub fn vlan_filtering_enabled(&self) -> bool {
        self.vlan_filtering_setting().unwrap_or(false)
    }

    /// Returns the explicitly configured or inferred VLAN filtering setting.
    ///
    /// `None` means the bridge section does not mention VLAN filtering at all
    /// and an existing bridge setting should be preserved.
    pub(crate) fn vlan_filtering_setting(&self) -> Option<bool> {
        let bridge = self.bridge.as_ref()?;
        if let Some(explicit) = bridge
            .options
            .as_ref()
            .and_then(|options| options.vlan_filtering)
        {
            return Some(explicit);
        }
        if !bridge_has_vlan_configuration(bridge) {
            return None;
        }
        Some(bridge_has_non_empty_vlan_configuration(bridge))
    }

    /// Normalizes apply-time values for stable persisted and observed state.
    pub(crate) fn sanitize_merged(&mut self) {
        let Some(bridge) = self.bridge.as_mut() else {
            return;
        };
        if let Some(options) = bridge.options.as_mut() {
            if let Some(address) = options.group_addr.as_mut() {
                address.make_ascii_uppercase();
            }
            if let Some(stp) = options.stp.as_mut()
                && stp.enabled == Some(false)
            {
                stp.forward_delay = None;
                stp.hello_time = None;
                stp.max_age = None;
                stp.priority = None;
            }
        }
        if let Some(ports) = bridge.ports.as_mut() {
            ports.sort_by(|left, right| left.name.cmp(&right.name));
            for port in ports {
                if let Some(vlan) = port.vlan.as_mut() {
                    vlan.normalize();
                }
            }
        }
        if let Some(vlan) = bridge.vlan.as_mut() {
            vlan.normalize();
        }
    }

    pub(crate) fn options_need_recreate(&self, current: &Self) -> bool {
        let Some(desired) = self.bridge.as_ref() else {
            return false;
        };
        let current_bridge = current.bridge.as_ref();
        if let Some(options) = desired.options.as_ref() {
            let Some(current_options) =
                current_bridge.and_then(|bridge| bridge.options.as_ref())
            else {
                return true;
            };
            let (Ok(desired_value), Ok(current_value)) = (
                serde_json::to_value(options),
                serde_json::to_value(current_options),
            ) else {
                return true;
            };
            if !json_subset_matches(&desired_value, &current_value) {
                return true;
            }
        }
        if let Some(desired_filtering) = self.vlan_filtering_setting() {
            let current_filtering = current_bridge
                .and_then(|bridge| bridge.options.as_ref())
                .and_then(|options| options.vlan_filtering)
                .unwrap_or(false);
            if desired_filtering != current_filtering {
                return true;
            }
        }
        false
    }
}

fn bridge_has_vlan_configuration(bridge: &LinuxBridgeConfig) -> bool {
    bridge.vlan.is_some()
        || bridge
            .ports
            .as_ref()
            .is_some_and(|ports| ports.iter().any(|port| port.vlan.is_some()))
}

fn bridge_has_non_empty_vlan_configuration(bridge: &LinuxBridgeConfig) -> bool {
    bridge.vlan.as_ref().is_some_and(|vlan| !vlan.is_empty())
        || bridge.ports.as_ref().is_some_and(|ports| {
            ports.iter().any(|port| {
                port.vlan.as_ref().is_some_and(|vlan| !vlan.is_empty())
            })
        })
}

/// Linux bridge configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct LinuxBridgeConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ports: Option<Vec<LinuxBridgePortConfig>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub options: Option<LinuxBridgeOptions>,
    /// VLAN filtering configuration for the bridge itself.
    ///
    /// Setting this to an empty map or struct removes all bridge VLANs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlan: Option<LinuxBridgePortVlan>,
}

/// Linux bridge port entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct LinuxBridgePortConfig {
    pub name: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub stp_hairpin_mode: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub stp_path_cost: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u16_or_string"
    )]
    pub stp_priority: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlan: Option<LinuxBridgePortVlan>,
}

/// Linux bridge VLAN filtering configuration.
///
/// Used both for bridge ports and for the bridge itself.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct LinuxBridgePortVlan {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub enable_native: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<LinuxBridgeVlanMode>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u16_or_string"
    )]
    pub tag: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trunk_tags: Option<Vec<LinuxBridgeVlanTrunkTag>>,
}

impl LinuxBridgePortVlan {
    /// Returns whether no VLAN filtering property was defined.
    pub fn is_empty(&self) -> bool {
        self.enable_native.is_none()
            && self.mode.is_none()
            && self.tag.is_none()
            && self.trunk_tags.is_none()
    }

    /// Returns the effective VLAN mode, defaulting to access.
    pub(crate) fn effective_mode(&self) -> LinuxBridgeVlanMode {
        self.mode.unwrap_or_else(|| {
            if self.trunk_tags.is_some() {
                LinuxBridgeVlanMode::Trunk
            } else {
                LinuxBridgeVlanMode::Access
            }
        })
    }

    pub(crate) fn normalize(&mut self) {
        let Some(tags) = self.trunk_tags.as_mut() else {
            return;
        };
        if tags.is_empty() {
            return;
        }
        let mut ids = BTreeSet::new();
        for tag in tags.iter() {
            match tag {
                LinuxBridgeVlanTrunkTag::Id(id) => {
                    if *id == 0 || *id > 4094 {
                        return;
                    }
                    ids.insert(*id);
                }
                LinuxBridgeVlanTrunkTag::IdRange(range) => {
                    if range.min == 0
                        || range.max > 4094
                        || range.min > range.max
                    {
                        return;
                    }
                    for id in range.min..=range.max {
                        ids.insert(id);
                    }
                }
            }
        }
        let mut normalized = Vec::new();
        let mut start: Option<u16> = None;
        let mut previous: Option<u16> = None;
        for id in ids {
            match (start, previous) {
                (None, _) => {
                    start = Some(id);
                    previous = Some(id);
                }
                (Some(_), Some(prev)) if id == prev.saturating_add(1) => {
                    previous = Some(id);
                }
                (Some(first), Some(prev)) => {
                    push_trunk_range(&mut normalized, first, prev);
                    start = Some(id);
                    previous = Some(id);
                }
                _ => {}
            }
        }
        if let (Some(first), Some(last)) = (start, previous) {
            push_trunk_range(&mut normalized, first, last);
        }
        *tags = normalized;
    }
}

fn push_trunk_range(
    target: &mut Vec<LinuxBridgeVlanTrunkTag>,
    first: u16,
    last: u16,
) {
    if first == last {
        target.push(LinuxBridgeVlanTrunkTag::Id(first));
    } else {
        target.push(LinuxBridgeVlanTrunkTag::IdRange(LinuxBridgeVlanRange {
            min: first,
            max: last,
        }));
    }
}

/// Linux bridge VLAN filtering mode.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum LinuxBridgeVlanMode {
    #[default]
    Access,
    Trunk,
}

impl std::fmt::Display for LinuxBridgeVlanMode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Access => formatter.write_str("access"),
            Self::Trunk => formatter.write_str("trunk"),
        }
    }
}

/// One bridge VLAN trunk tag entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinuxBridgeVlanTrunkTag {
    Id(u16),
    IdRange(LinuxBridgeVlanRange),
}

impl LinuxBridgeVlanTrunkTag {
    pub(crate) fn vlan_ids(&self) -> Result<Vec<u16>, String> {
        match self {
            Self::Id(id) => {
                if !(1..=4094).contains(id) {
                    return Err(format!(
                        "bridge VLAN trunk tag id {id} is outside 1..=4094"
                    ));
                }
                Ok(vec![*id])
            }
            Self::IdRange(range) => {
                if range.min == 0 || range.max > 4094 || range.min > range.max {
                    return Err(format!(
                        "bridge VLAN trunk tag range {}..{} is invalid",
                        range.min, range.max
                    ));
                }
                Ok((range.min..=range.max).collect())
            }
        }
    }
}

impl std::fmt::Display for LinuxBridgeVlanTrunkTag {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Id(id) => write!(formatter, "id {id}"),
            Self::IdRange(range) => {
                write!(formatter, "id-range {}..{}", range.min, range.max)
            }
        }
    }
}

impl Serialize for LinuxBridgeVlanTrunkTag {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        #[derive(Serialize)]
        #[serde(rename_all = "kebab-case")]
        struct TrunkTagOutput<'a> {
            #[serde(skip_serializing_if = "Option::is_none")]
            id: Option<u16>,
            #[serde(skip_serializing_if = "Option::is_none")]
            id_range: Option<&'a LinuxBridgeVlanRange>,
        }
        match self {
            Self::Id(id) => TrunkTagOutput {
                id: Some(*id),
                id_range: None,
            }
            .serialize(serializer),
            Self::IdRange(range) => TrunkTagOutput {
                id: None,
                id_range: Some(range),
            }
            .serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for LinuxBridgeVlanTrunkTag {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "kebab-case", deny_unknown_fields)]
        struct TrunkTagInput {
            #[serde(
                default,
                deserialize_with = "crate::deserializer::option_u16_or_string"
            )]
            id: Option<u16>,
            #[serde(default)]
            id_range: Option<LinuxBridgeVlanRange>,
        }
        let input = TrunkTagInput::deserialize(deserializer)?;
        match (input.id, input.id_range) {
            (Some(id), None) => Ok(Self::Id(id)),
            (None, Some(range)) => Ok(Self::IdRange(range)),
            (Some(_), Some(_)) => Err(de::Error::custom(
                "bridge VLAN trunk tag cannot define both `id` and `id-range`",
            )),
            (None, None) => Err(de::Error::custom(
                "bridge VLAN trunk tag must define either `id` or `id-range`",
            )),
        }
    }
}

/// Inclusive VLAN ID range for a bridge trunk tag.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct LinuxBridgeVlanRange {
    #[serde(deserialize_with = "crate::deserializer::u16_or_string")]
    pub min: u16,
    #[serde(deserialize_with = "crate::deserializer::u16_or_string")]
    pub max: u16,
}

/// Linux bridge options used by Zyri.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct LinuxBridgeOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stp: Option<LinuxBridgeStpOptions>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub vlan_filtering: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u16_or_string"
    )]
    pub vlan_default_pvid: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_addr: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "group-forward-mask",
        deserialize_with = "crate::deserializer::option_u16_or_string"
    )]
    pub group_fwd_mask: Option<u16>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub hash_max: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub mac_ageing_time: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub multicast_last_member_count: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u64_or_string"
    )]
    pub multicast_last_member_interval: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u64_or_string"
    )]
    pub multicast_membership_interval: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub multicast_querier: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u64_or_string"
    )]
    pub multicast_querier_interval: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u64_or_string"
    )]
    pub multicast_query_interval: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u64_or_string"
    )]
    pub multicast_query_response_interval: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub multicast_query_use_ifaddr: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_enum_string_or_integer"
    )]
    pub multicast_router: Option<LinuxBridgeMulticastRouterType>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub multicast_snooping: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub multicast_startup_query_count: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u64_or_string"
    )]
    pub multicast_startup_query_interval: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_enum_string_or_integer"
    )]
    pub vlan_protocol: Option<VlanProtocol>,
}

/// Linux bridge STP options used by Zyri.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct LinuxBridgeStpOptions {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub enabled: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub forward_delay: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub hello_time: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    pub max_age: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::deserializer::option_u16_or_string"
    )]
    pub priority: Option<u16>,
}

/// Linux bridge multicast router type.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
#[repr(u8)]
pub enum LinuxBridgeMulticastRouterType {
    #[default]
    #[serde(alias = "1")]
    Auto = 1,
    #[serde(alias = "0")]
    Disabled = 0,
    #[serde(alias = "2")]
    Enabled = 2,
}

/// VLAN encapsulation protocol.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize,
)]
pub enum VlanProtocol {
    #[serde(rename = "802.1q", alias = "802.1Q")]
    #[default]
    Ieee8021Q,
    #[serde(rename = "802.1ad", alias = "802.1AD")]
    Ieee8021Ad,
}

impl std::fmt::Display for VlanProtocol {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ieee8021Q => formatter.write_str("802.1q"),
            Self::Ieee8021Ad => formatter.write_str("802.1ad"),
        }
    }
}

/// Alias used by callers that refer to the shared bridge VLAN configuration.
pub type BridgeVlanConfig = LinuxBridgePortVlan;
/// Alias for [`LinuxBridgeVlanMode`].
pub type BridgeVlanMode = LinuxBridgeVlanMode;
/// Alias for [`LinuxBridgeVlanTrunkTag`].
pub type BridgeVlanTrunkTag = LinuxBridgeVlanTrunkTag;
/// Alias for [`LinuxBridgeVlanRange`].
pub type BridgeVlanRange = LinuxBridgeVlanRange;

/// Merge saved/desired bridge values that do not follow plain JSON merging.
pub(crate) fn merge_linux_bridge_values(
    saved: &super::Interface,
    desired: &super::Interface,
    merged: &mut super::Interface,
) {
    let (
        super::Interface::LinuxBridge(saved),
        super::Interface::LinuxBridge(desired),
        super::Interface::LinuxBridge(merged),
    ) = (saved, desired, merged)
    else {
        return;
    };
    let (Some(saved_bridge), Some(desired_bridge), Some(merged_bridge)) = (
        saved.bridge.as_ref(),
        desired.bridge.as_ref(),
        merged.bridge.as_mut(),
    ) else {
        return;
    };
    if desired_bridge.vlan.is_some() {
        merged_bridge.vlan.clone_from(&desired_bridge.vlan);
    }
    let Some(desired_ports) = desired_bridge.ports.as_ref() else {
        return;
    };
    let Some(merged_ports) = merged_bridge.ports.as_mut() else {
        return;
    };
    for (desired_port, merged_port) in desired_ports.iter().zip(merged_ports) {
        if desired_port.vlan.is_some() {
            merged_port.vlan.clone_from(&desired_port.vlan);
        } else if let Some(saved_port) =
            saved_bridge.ports.as_ref().and_then(|ports| {
                ports.iter().find(|port| port.name == desired_port.name)
            })
        {
            merged_port.vlan.clone_from(&saved_port.vlan);
        }
    }
}

fn json_subset_matches(
    desired: &serde_json::Value,
    current: &serde_json::Value,
) -> bool {
    match (desired, current) {
        (
            serde_json::Value::Object(desired),
            serde_json::Value::Object(current),
        ) => desired.iter().all(|(key, desired)| {
            current
                .get(key)
                .is_some_and(|current| json_subset_matches(desired, current))
        }),
        (
            serde_json::Value::Array(desired),
            serde_json::Value::Array(current),
        ) => {
            desired.len() == current.len()
                && desired.iter().zip(current).all(|(desired, current)| {
                    json_subset_matches(desired, current)
                })
        }
        (desired, current) => desired == current,
    }
}

pub(crate) fn bridge_vlan_config_equal(
    left: Option<&LinuxBridgePortVlan>,
    right: Option<&LinuxBridgePortVlan>,
) -> bool {
    canonical_bridge_vlan(left) == canonical_bridge_vlan(right)
}

fn canonical_bridge_vlan(
    vlan: Option<&LinuxBridgePortVlan>,
) -> (LinuxBridgeVlanMode, Option<u16>, bool, BTreeSet<u16>) {
    let Some(vlan) = vlan else {
        return (LinuxBridgeVlanMode::Access, None, false, BTreeSet::new());
    };
    let mode = vlan.effective_mode();
    let mut trunk_ids = BTreeSet::new();
    if let Some(tags) = vlan.trunk_tags.as_ref() {
        for tag in tags {
            match tag {
                LinuxBridgeVlanTrunkTag::Id(id) => {
                    trunk_ids.insert(*id);
                }
                LinuxBridgeVlanTrunkTag::IdRange(range) => {
                    if range.min > 0
                        && range.min <= range.max
                        && range.max <= 4094
                    {
                        for id in range.min..=range.max {
                            trunk_ids.insert(id);
                        }
                    }
                }
            }
        }
    }
    (
        mode,
        vlan.tag,
        vlan.enable_native.unwrap_or(false),
        trunk_ids,
    )
}
