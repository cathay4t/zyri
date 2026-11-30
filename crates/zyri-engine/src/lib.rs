#![forbid(unsafe_code)]
//! Planning and transaction engine boundary.
//!
//! Validation, planning, execution, and rollback are introduced in later
//! milestones. M01 intentionally contains no mutation behavior.

use zyri_model::ContractVersion;

/// Model contract consumed by the engine.
pub const MODEL_CONTRACT_VERSION: ContractVersion = ContractVersion::CURRENT;

/// Wire protocol consumed by the engine.
pub const PROTOCOL_VERSION: u16 = zyri_proto::PROTOCOL_VERSION;
