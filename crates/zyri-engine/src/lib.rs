#![forbid(unsafe_code)]
//! Pure planning, resource leasing, activation, and transaction execution.

use zyri_model::ContractVersion;

mod activation;
pub mod leases;
pub mod planner;
pub mod transaction;

pub use activation::{ActivationCandidate, ActivationTracker};
pub use leases::{ResourceLease, ResourceLeaseKey, ResourceLeaseManager};
pub use planner::{
    ManagedRoute, ManagedRule, NetworkExpectation, NetworkOperation, Plan,
    PlannedOperation, ResourcePlan, operation_is_satisfied, plan_apply,
    plan_carrier_activation, resolve_profile, verify_plan,
};
pub use transaction::{
    SimpleHooks, TransactionAdapter, TransactionHooks, TransactionOutcome,
    execute_plan,
};

/// Model contract consumed by the engine.
pub const MODEL_CONTRACT_VERSION: ContractVersion = ContractVersion::CURRENT;

/// Wire protocol consumed by the engine.
pub const PROTOCOL_VERSION: u16 = zyri_proto::PROTOCOL_VERSION;
