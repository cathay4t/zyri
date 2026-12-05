// SPDX-License-Identifier: Apache-2.0

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use super::BaseInterface;

/// VXLAN tunnel interface.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct VxlanInterface {
    #[serde(flatten)]
    pub base: BaseInterface,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vxlan: Option<VxlanConfig>,
}

/// VXLAN configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct VxlanConfig {
    pub id: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_iface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dstport: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub learning: Option<bool>,
}
