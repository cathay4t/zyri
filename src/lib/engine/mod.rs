// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]
//! Pure planning, resource leasing, activation, and transaction execution.

pub(crate) mod activation;
pub(crate) mod boot;
pub(crate) mod dhcp;
pub(crate) mod ipv6;
pub(crate) mod leases;
pub(crate) mod planner;
pub(crate) mod session;
pub(crate) mod transaction;
pub(crate) mod virtual_links;

#[cfg(test)]
pub(crate) use boot::{boot_desired_state, select_boot_non_nic_state};
pub(crate) use leases::ResourceLeaseKey;
#[cfg(test)]
pub(crate) use planner::NetworkOperation;
#[cfg(test)]
pub(crate) use virtual_links::{
    plan_boot_virtual_link_phase, plan_controller_phase,
    plan_virtual_link_phase, plan_wireguard_phase,
};
