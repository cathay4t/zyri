// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};

use super::BaseInterface;

/// Linux bonding controller.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct BondInterface {
    #[serde(flatten)]
    pub base: BaseInterface,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bond: Option<BondConfig>,
}

/// Bond configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct BondConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<BondMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ports: Option<Vec<BondPortConfig>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub options: Option<BondOptions>,
}

/// Bond port entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct BondPortConfig {
    pub name: String,
}

/// Bond options used by Zyri.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct BondOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) miimon: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) updelay: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) downdelay: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) min_links: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) use_carrier: Option<bool>,
}

/// Bond mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BondMode {
    BalanceRr,
    ActiveBackup,
    BalanceXor,
    Broadcast,
    #[serde(rename = "802.3ad")]
    Lacp,
    BalanceTlb,
    BalanceAlb,
}
