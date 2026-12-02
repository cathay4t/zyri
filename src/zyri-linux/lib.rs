// SPDX-License-Identifier: Apache-2.0

#![deny(unsafe_code)]
//! Linux host integration boundary.

mod dhcp;
#[cfg(feature = "dns-cache")]
mod dns_probe;
mod executor;
mod ipv6;
mod observer;

pub use dhcp::{Dhcp4Client, Dhcp4ExchangeRequest};
#[cfg(feature = "dns-cache")]
pub use dns_probe::lookup_route_path;
pub use executor::NetworkExecutor;
pub use ipv6::{
    Dhcp6Client, Dhcp6ExchangeRequest, Ipv6Host, RaClient, RaSolicitRequest,
};
pub use observer::{ObserverConfig, ObserverHandle};
use zyri_model::ContractVersion;

/// Model contract consumed by the Linux adapter.
pub const MODEL_CONTRACT_VERSION: ContractVersion = ContractVersion::CURRENT;
