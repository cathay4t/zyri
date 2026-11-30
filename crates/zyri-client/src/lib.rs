#![forbid(unsafe_code)]
//! Synchronous client foundation for the `zyri` command-line binary.

use zyri_model::ContractVersion;

/// Returns the wire protocol version expected by this client.
#[must_use]
pub const fn protocol_version() -> u16 {
    zyri_proto::PROTOCOL_VERSION
}

/// Returns the model contract expected by this client.
#[must_use]
pub const fn model_contract_version() -> ContractVersion {
    zyri_proto::model_contract_version()
}
