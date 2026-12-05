// SPDX-License-Identifier: Apache-2.0

use serde::{Serialize, de::DeserializeOwned};

/// Serializes a status-style reply as pretty JSON for the command line.
pub fn to_json_pretty<T: Serialize + ?Sized>(
    value: &T,
) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(value)
}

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
