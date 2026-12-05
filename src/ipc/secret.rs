// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::constants::REDACTED_SECRET;

/// Serialization-time secret wrapper.
///
/// A redacted value retains no serialized secret material. The daemon only
/// constructs a revealed value after root authorization.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretValue {
    value: String,
    revealed: bool,
}

impl std::fmt::Debug for SecretValue {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SecretValue")
            .field("value", &REDACTED_SECRET)
            .field("revealed", &self.revealed)
            .finish()
    }
}

impl SecretValue {
    /// Stores secret material but serializes only the redaction marker.
    #[must_use]
    pub fn redacted(value: impl Into<String>) -> Self {
        Self {
            value: value.into(),
            revealed: false,
        }
    }

    /// Marks secret material for exposure. Callers must enforce root access.
    #[must_use]
    pub fn revealed(value: impl Into<String>) -> Self {
        Self {
            value: value.into(),
            revealed: true,
        }
    }

    /// Returns whether serialization exposes the underlying value.
    #[must_use]
    pub const fn is_revealed(&self) -> bool {
        self.revealed
    }

    /// Returns the serialized representation.
    #[must_use]
    pub fn serialized(&self) -> &str {
        if self.revealed {
            &self.value
        } else {
            REDACTED_SECRET
        }
    }
}

impl Serialize for SecretValue {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.serialized())
    }
}

impl<'de> Deserialize<'de> for SecretValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        let revealed = value != REDACTED_SECRET;
        Ok(Self { value, revealed })
    }
}
