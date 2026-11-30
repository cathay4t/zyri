#![forbid(unsafe_code)]
//! Wi-Fi integration boundary.
//!
//! Shuli integration and the Wi-Fi state machine are introduced in M10.

use zyri_model::ContractVersion;

/// Model contract consumed by the Wi-Fi feature.
pub const MODEL_CONTRACT_VERSION: ContractVersion = ContractVersion::CURRENT;
