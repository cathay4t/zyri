// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]
//! Pure planning, resource leasing, activation, and transaction execution.

mod activation;
pub(crate) mod boot;
pub(crate) mod dhcp;
pub(crate) mod ipv6;
pub(crate) mod leases;
pub(crate) mod planner;
pub(crate) mod session;
pub(crate) mod transaction;
pub(crate) mod virtual_links;

pub use activation::{ActivationCandidate, ActivationTracker};
pub use boot::{
    BootNonNicSelection, boot_desired_state, select_boot_non_nic_state,
};
pub use dhcp::{
    Dhcp4GenerationTracker, Dhcp4SessionIdentity, Dhcp4SessionSelection,
    dhcp4_network_key, dhcp4_session_identity,
};
pub use ipv6::{
    Dhcp6GenerationTracker, Ipv6KernelState, Ipv6ManagedAddress,
    Ipv6SessionIdentity, Ipv6SessionSelection, RaGenerationTracker,
    dhcp6_address_prefix, dhcp6_iaid, dhcp6_kernel_state,
    dhcp6_onlink_prefixes, dhcp6_session_identity, plan_ipv6_kernel_state,
    ra_kernel_state, ra_session_identity,
};
pub use leases::{ResourceLeaseKey, ResourceLeaseManager};
pub use planner::{
    LiveLink, ManagedAddress, ManagedRoute, ManagedRouteProtocol, ManagedRule,
    ManagedVirtualLink, NetworkExpectation, NetworkOperation, Plan,
    PlannedOperation, ProfileBootObservation, ProfileBootState, ResourcePlan,
    classify_profile, plan_apply, plan_boot_rules, plan_carrier_activation,
    plan_dhcp4_lease, plan_link_renames, plan_profile_restore, resolve_profile,
};
pub use session::{
    SessionGenerationTracker, SessionIdentity, SessionSelection,
};
pub use transaction::{
    SimpleHooks, TransactionAdapter, TransactionHooks, TransactionOutcome,
    execute_plan, execute_plan_without_verify,
};
pub use virtual_links::{
    plan_boot_virtual_link_phase, plan_controller_phase,
    plan_virtual_link_phase, plan_wireguard_phase,
};

pub use crate::MergedNetworkState;
