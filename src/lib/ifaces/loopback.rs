// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};

use super::BaseInterface;

/// Linux loopback interface.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct LoopbackInterface {
    #[serde(flatten)]
    pub base: BaseInterface,
}
