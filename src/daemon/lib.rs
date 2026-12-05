// SPDX-License-Identifier: Apache-2.0

//! Foreground `zyrid` control plane and lifecycle support.

mod access;
mod capabilities;
mod configuration;
#[cfg(feature = "core-network")]
mod dhcp;
#[cfg(feature = "core-network")]
mod event;
mod features;
#[cfg(feature = "core-network")]
mod ipv6;
mod jobs;
pub(crate) mod logging;
mod notify;
mod observation;
mod persistence;
mod server;
mod signals;
#[cfg(all(feature = "wifi", feature = "core-network"))]
mod wifi;

pub use capabilities::{
    InterfaceCapability, build_profiles, command_capabilities,
    interface_capabilities, validate_configuration as validate_capabilities,
};
pub use features::{enabled_features, version_summary};
pub use jobs::{JobManager, JobManagerConfig, RuntimeEvent};
pub use notify::{notify_ready, notify_stopping};
pub use server::{DEFAULT_CONFIG_DIRECTORY, Daemon, DaemonConfig};
pub use signals::{install_signal_handlers, signal_requested};
#[cfg(feature = "dns-cache")]
pub use zyri_netconf::dns as dns_backend;
#[cfg(feature = "ipsec")]
pub use zyri_netconf::ipsec as ipsec_backend;
#[cfg(feature = "core-network")]
pub use zyri_netconf::linux as linux_backend;
#[cfg(feature = "macsec")]
pub use zyri_netconf::macsec as macsec_backend;
#[cfg(feature = "ovs")]
pub use zyri_netconf::ovs as ovs_backend;
#[cfg(feature = "wifi")]
pub use zyri_netconf::wifi as wifi_backend;

#[cfg(test)]
#[path = "unit_tests/workspace_contract.rs"]
mod workspace_contract_tests;
