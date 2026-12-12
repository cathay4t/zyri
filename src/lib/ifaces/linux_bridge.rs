// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};

use super::{BaseInterface, ovs_bridge::OvsVlan};

/// Linux bridge controller.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct LinuxBridgeInterface {
    #[serde(flatten)]
    pub base: BaseInterface,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bridge: Option<LinuxBridgeConfig>,
}

/// Linux bridge configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct LinuxBridgeConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ports: Option<Vec<LinuxBridgePortConfig>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub options: Option<LinuxBridgeOptions>,
}

/// Linux bridge port entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct LinuxBridgePortConfig {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlan: Option<OvsVlan>,
}

/// Linux bridge options used by Zyri.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct LinuxBridgeOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) stp: Option<LinuxBridgeStpOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) vlan_filtering: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) vlan_default_pvid: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) multicast_snooping: Option<bool>,
}

/// Linux bridge STP options used by Zyri.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct LinuxBridgeStpOptions {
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
