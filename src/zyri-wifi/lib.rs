// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]
//! Shuli integration, Wi-Fi profile conversion, and the per-PHY state machine.

mod config;
mod scan;
mod service;
mod state;

pub use config::{highest_priority_network, shuli_config};
pub use scan::scan;
pub use service::{
    WifiRuntimeSnapshot, WifiService, map_shuli_error, resume_detected,
    unix_time_ms,
};
pub use state::{
    WIFI_VERIFY_DELAY_MS, WifiInterfaceConfig, WifiRuntimeLink,
    apply_wifi_overlay,
};
use zyri_model::ContractVersion;

/// Model contract consumed by the Wi-Fi feature.
pub const MODEL_CONTRACT_VERSION: ContractVersion = ContractVersion::CURRENT;
