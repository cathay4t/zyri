// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};
use zyri::{Error, ErrorCode, Retryability};

/// Typed connection-level failure used before a request can be associated
/// with a request ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionFailure {
    pub error: Error,
}

/// Creates a stable protocol error.
#[must_use]
pub fn protocol_error(message: impl Into<String>) -> Error {
    Error::new(
        ErrorCode::Protocol,
        message,
        Retryability::AfterExternalChange,
    )
}
