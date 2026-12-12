// SPDX-License-Identifier: Apache-2.0

//! Foreground `zyrid` control plane and lifecycle support.

mod access;
mod activation;
mod capabilities;
mod configuration;
mod dhcp;
mod event;
mod features;
mod ipv6;
mod jobs;
pub(crate) mod logging;
mod notify;
mod observation;
mod persistence;
mod resume;
mod server;
mod wifi;

pub use capabilities::{
    InterfaceCapability, command_capabilities, interface_capabilities,
    validate_configuration as validate_capabilities,
};
pub use features::{enabled_features, version_summary};
pub use jobs::{JobManager, JobManagerConfig, RuntimeEvent};
pub use notify::{notify_ready, notify_stopping};
pub use server::{DEFAULT_CONFIG_DIRECTORY, Daemon, DaemonConfig, StopHandle};

#[cfg(test)]
#[path = "unit_tests/workspace_contract.rs"]
mod workspace_contract_tests;

#[cfg(test)]
#[path = "unit_tests/support.rs"]
mod test_support;
