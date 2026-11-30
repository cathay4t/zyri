#![forbid(unsafe_code)]
//! DNS cache and resolver-file ownership boundary.
//!
//! Runtime DNS behavior is introduced in M11 and M12.

use zyri_model::ContractVersion;

/// Model contract consumed by the DNS feature.
pub const MODEL_CONTRACT_VERSION: ContractVersion = ContractVersion::CURRENT;
