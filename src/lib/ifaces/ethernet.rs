// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};

use super::BaseInterface;

/// Ethernet interface.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct EthernetInterface {
    #[serde(flatten)]
    pub base: BaseInterface,
}

/// Veth pair local endpoint.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct VethInterface {
    #[serde(flatten)]
    pub base: BaseInterface,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub veth: Option<VethConfig>,
}

/// Veth peer configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct VethConfig {
    pub(crate) peer: String,
}
