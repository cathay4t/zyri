// SPDX-License-Identifier: Apache-2.0

//! Foreground `zyrid` control plane and lifecycle support.

mod access;
mod apply_endpoint;
mod activation;
mod boot;
mod capabilities;
mod carrier_activation;
mod configuration;
mod control;
mod dhcp;
mod dhcp4_endpoint;
mod dhcp6_endpoint;
mod dhcp_session;
mod event;
mod features;
mod ipv6;
mod ipv6_plan;
mod jobs;
mod leases;
pub(crate) mod logging;
mod monitor;
mod notify;
mod observation;
mod operation;
mod persistence;
mod resume;
mod server;
mod session;
mod switch;
mod transaction;
mod virtual_links;
mod wifi;

pub use capabilities::{
    InterfaceCapability, command_capabilities, interface_capabilities,
    validate_configuration as validate_capabilities,
};
pub use features::{enabled_features, version_summary};
pub use ipv6_plan::{Ipv6KernelState, plan_ipv6_kernel_state, ra_kernel_state};
pub use jobs::{JobManager, JobManagerConfig, RuntimeEvent};
pub use notify::{notify_ready, notify_stopping};
pub use server::{DEFAULT_CONFIG_DIRECTORY, Daemon, DaemonConfig, StopHandle};

#[cfg(test)]
#[path = "unit_tests/workspace_contract.rs"]
mod workspace_contract_tests;

#[cfg(test)]
#[path = "unit_tests/support.rs"]
mod test_support;
