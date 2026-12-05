// SPDX-License-Identifier: Apache-2.0

use serde::Serialize;

/// Serializes a status-style reply as pretty JSON for the command line.
pub fn to_json_pretty<T: Serialize + ?Sized>(
    value: &T,
) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(value)
}
