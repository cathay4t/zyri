// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};

use super::BaseInterface;

/// Linux dummy interface.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct DummyInterface {
    #[serde(flatten)]
    pub base: BaseInterface,
}
