// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]
//! Shuli integration, Wi-Fi profile conversion, and on-demand state queries.

mod config;
mod contract;
mod scan;
mod service;
mod state;

pub use config::{highest_priority_network, shuli_config};
pub use contract::MODEL_CONTRACT_VERSION;
pub use scan::scan;
pub use service::{WifiService, WifiSnapshot, map_shuli_error};
pub use state::{WifiInterfaceConfig, WifiLinkFacts, apply_wifi_overlay};
