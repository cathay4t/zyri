// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};
use zyri::{ContractVersion, Error};

use crate::{
    constants::{PROTOCOL_VERSION, model_contract_version},
    error::protocol_error,
};

/// Client opening message sent exactly once per connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientHello {
    pub protocol_version: u16,
    pub model_version: ContractVersion,
}

impl ClientHello {
    /// Constructs the hello for the protocol implemented by this crate.
    #[must_use]
    pub const fn current() -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            model_version: model_contract_version(),
        }
    }
}

/// Server handshake result. Rejections still identify the daemon's versions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ServerHello {
    Accepted {
        protocol_version: u16,
        model_version: ContractVersion,
    },
    Rejected {
        protocol_version: u16,
        model_version: ContractVersion,
        error: Box<Error>,
    },
}

impl ServerHello {
    /// Builds an acceptance for the current protocol.
    #[must_use]
    pub const fn accepted() -> Self {
        Self::Accepted {
            protocol_version: PROTOCOL_VERSION,
            model_version: model_contract_version(),
        }
    }

    /// Builds a version-incompatibility rejection.
    #[must_use]
    pub fn rejected(message: impl Into<String>) -> Self {
        Self::rejected_with(protocol_error(message))
    }

    /// Builds a rejection carrying an existing typed error.
    #[must_use]
    pub fn rejected_with(error: Error) -> Self {
        Self::Rejected {
            protocol_version: PROTOCOL_VERSION,
            model_version: model_contract_version(),
            error: Box::new(error),
        }
    }
}
