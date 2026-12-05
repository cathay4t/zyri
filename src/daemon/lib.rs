// SPDX-License-Identifier: Apache-2.0

//! Foreground `zyrid` control plane and lifecycle support.

mod access;
mod capabilities;
mod configuration;
#[cfg(feature = "core-network")]
mod dhcp;
#[cfg(feature = "core-network")]
mod event;
#[cfg(feature = "core-network")]
mod ipv6;
mod jobs;
pub(crate) mod logging;
mod notify;
mod observation;
mod persistence;
mod server;
#[cfg(all(feature = "wifi", feature = "core-network"))]
mod wifi;

use std::sync::atomic::{AtomicBool, Ordering};

pub use capabilities::{
    InterfaceCapability, build_profiles, command_capabilities,
    interface_capabilities, validate_configuration as validate_capabilities,
};
pub use jobs::{JobManager, JobManagerConfig, RuntimeEvent};
pub use notify::{notify_ready, notify_stopping};
pub use server::{DEFAULT_CONFIG_DIRECTORY, Daemon, DaemonConfig};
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

static SIGNAL_REQUESTED: AtomicBool = AtomicBool::new(false);

const ENABLED_FEATURES: &[&str] = &[
    #[cfg(feature = "core-network")]
    "core-network",
    #[cfg(feature = "virtual-l2")]
    "virtual-l2",
    #[cfg(feature = "virtual-l3")]
    "virtual-l3",
    #[cfg(feature = "wifi")]
    "wifi",
    #[cfg(feature = "dns-cache")]
    "dns-cache",
    #[cfg(feature = "ovs")]
    "ovs",
    #[cfg(feature = "macsec")]
    "macsec",
    #[cfg(feature = "ipsec")]
    "ipsec",
];

/// Returns the build features linked into this daemon.
#[must_use]
pub fn enabled_features() -> Vec<String> {
    ENABLED_FEATURES.iter().map(ToString::to_string).collect()
}

/// Returns the stable daemon version line used by packaging checks.
#[must_use]
pub fn version_summary() -> String {
    let enabled = enabled_features();
    let enabled = if enabled.is_empty() {
        "no optional features".to_owned()
    } else {
        enabled.join(",")
    };
    format!(
        "zyrid {} (protocol {}, model {}; {enabled})",
        env!("CARGO_PKG_VERSION"),
        zyri_ipc::PROTOCOL_VERSION,
        zyri_ipc::model_contract_version()
    )
}

/// Installs SIGINT and SIGTERM handlers for graceful foreground shutdown.
pub fn install_signal_handlers() -> std::io::Result<()> {
    SIGNAL_REQUESTED.store(false, Ordering::Release);
    install_signal(libc::SIGINT)?;
    install_signal(libc::SIGTERM)?;
    Ok(())
}

/// Returns whether SIGINT or SIGTERM requested daemon shutdown.
#[must_use]
pub fn signal_requested() -> bool {
    SIGNAL_REQUESTED.load(Ordering::Acquire)
}

fn install_signal(signal: libc::c_int) -> std::io::Result<()> {
    // SAFETY: the handler only performs a lock-free atomic store, which is
    // valid in an asynchronous signal context.
    let previous = unsafe {
        libc::signal(
            signal,
            handle_shutdown_signal as *const () as libc::sighandler_t,
        )
    };
    if previous == libc::SIG_ERR {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

extern "C" fn handle_shutdown_signal(_signal: libc::c_int) {
    SIGNAL_REQUESTED.store(true, Ordering::Release);
}

#[cfg(test)]
#[path = "unit_tests/workspace_contract.rs"]
mod workspace_contract_tests;
