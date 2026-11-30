#![forbid(unsafe_code)]
//! Versioned API contracts for the `zyri` client and `zyrid` daemon.

use zyri_model::ContractVersion;

/// Version of the wire protocol. It is independent of the model version.
pub const PROTOCOL_VERSION: u16 = 1;

/// Returns the model contract used by this protocol version.
#[must_use]
pub const fn model_contract_version() -> ContractVersion {
    ContractVersion::CURRENT
}
