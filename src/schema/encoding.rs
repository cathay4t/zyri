// SPDX-License-Identifier: Apache-2.0

use serde::{Serialize, de::DeserializeOwned};

/// Serializes a value as YAML for configuration and state files.
pub fn to_yaml<T: Serialize>(value: &T) -> Result<String, rmsd_yaml::Error> {
    rmsd_yaml::to_string(value)
}

/// Decodes one YAML configuration or state document.
pub fn from_yaml<T: DeserializeOwned>(
    value: &[u8],
) -> Result<T, rmsd_yaml::Error> {
    rmsd_yaml::from_reader(value)
}
