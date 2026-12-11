// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};
use zyri::{Error, NETWORK_STATE_VERSION};

use crate::error::protocol_error;

/// Client opening message sent exactly once per connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientHello {
    pub network_state_version: u32,
}

impl ClientHello {
    /// Constructs the hello for the schema implemented by this crate.
    pub const fn current() -> Self {
        Self {
            network_state_version: NETWORK_STATE_VERSION,
        }
    }
}

/// Server handshake result. Rejections still identify the daemon's version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ServerHello {
    Accepted {
        network_state_version: u32,
    },
    Rejected {
        network_state_version: u32,
        error: Box<Error>,
    },
}

impl ServerHello {
    /// Builds an acceptance for the current network-state schema.
    pub const fn accepted() -> Self {
        Self::Accepted {
            network_state_version: NETWORK_STATE_VERSION,
        }
    }

    /// Builds a schema-incompatibility rejection.
    pub fn rejected(message: impl Into<String>) -> Self {
        Self::rejected_with(protocol_error(message))
    }

    /// Builds a rejection carrying an existing typed error.
    pub fn rejected_with(error: Error) -> Self {
        Self::Rejected {
            network_state_version: NETWORK_STATE_VERSION,
            error: Box::new(error),
        }
    }
}
