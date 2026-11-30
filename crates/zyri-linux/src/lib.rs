#![forbid(unsafe_code)]
//! Linux host integration boundary.

mod executor;
mod observer;

pub use executor::NetworkExecutor;
pub use observer::{ObserverConfig, ObserverHandle};
use zyri_model::ContractVersion;

/// Model contract consumed by the Linux adapter.
pub const MODEL_CONTRACT_VERSION: ContractVersion = ContractVersion::CURRENT;
