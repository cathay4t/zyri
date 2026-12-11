// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::BaseInterface;

/// Linux bridge controller.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct LinuxBridgeInterface {
    #[serde(flatten)]
    pub base: BaseInterface,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bridge: Option<BridgeConfig>,
}

/// Linux bridge or OVS bridge configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct BridgeConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ports: Option<Vec<BridgePort>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) options: Option<BridgeOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) external_ids: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) fail_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) datapath_type: Option<String>,
}

/// Bridge port entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct BridgePort {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlan: Option<OvsVlan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_aggregation: Option<OvsBond>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ids: Option<BTreeMap<String, String>>,
}

/// OVS port VLAN policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct OvsVlan {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) tag: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) mode: Option<String>,
    #[serde(default)]
    pub(crate) trunks: Vec<u16>,
}

/// OVS port bond policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct OvsBond {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) mode: Option<String>,
    #[serde(default)]
    pub(crate) ports: Vec<BridgePort>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) updelay: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) downdelay: Option<u32>,
}

/// Bridge options used by Zyri.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct BridgeOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) stp: Option<BridgeStpOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) vlan_filtering: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) vlan_default_pvid: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) multicast_snooping: Option<bool>,
}

/// Bridge STP options used by Zyri.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct BridgeStpOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) forward_delay: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) hello_time: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) max_age: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) priority: Option<u16>,
}
