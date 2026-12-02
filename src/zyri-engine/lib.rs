// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]
//! Pure planning, resource leasing, activation, and transaction execution.

use zyri_model::ContractVersion;

mod activation;
pub mod dhcp;
pub mod ipv6;
pub mod leases;
pub mod planner;
pub mod session;
pub mod transaction;

pub use activation::{ActivationCandidate, ActivationTracker};
pub use dhcp::{
    Dhcp4GenerationTracker, Dhcp4SessionIdentity, Dhcp4SessionSelection,
    dhcp4_network_key, dhcp4_profile_generation, dhcp4_session_identity,
};
pub use ipv6::{
    Dhcp6GenerationTracker, Ipv6KernelState, Ipv6ManagedAddress, Ipv6MtuState,
    Ipv6SessionIdentity, Ipv6SessionSelection, RaGenerationTracker,
    dhcp6_address_prefix, dhcp6_iaid, dhcp6_kernel_state,
    dhcp6_onlink_prefixes, dhcp6_session_identity, ipv6_network_key,
    ipv6_profile_generation, plan_ipv6_kernel_state, ra_kernel_state,
    ra_session_identity, slaac_address,
};
pub use leases::{ResourceLease, ResourceLeaseKey, ResourceLeaseManager};
pub use planner::{
    ManagedAddress, ManagedRoute, ManagedRouteProtocol, ManagedRule,
    NetworkExpectation, NetworkOperation, Plan, PlannedOperation,
    ProfileBootObservation, ProfileBootState, ResourcePlan, classify_profile,
    operation_is_satisfied, plan_apply, plan_boot_rules,
    plan_carrier_activation, plan_dhcp4_lease, plan_global_rules,
    plan_profile_restore, resolve_profile, verify_plan,
};
pub use session::{
    SessionGenerationTracker, SessionIdentity, SessionSelection,
};
pub use transaction::{
    SimpleHooks, TransactionAdapter, TransactionHooks, TransactionOutcome,
    execute_plan,
};

/// Model contract consumed by the engine.
pub const MODEL_CONTRACT_VERSION: ContractVersion = ContractVersion::CURRENT;

/// Wire protocol consumed by the engine.
pub const PROTOCOL_VERSION: u16 = zyri_proto::PROTOCOL_VERSION;
