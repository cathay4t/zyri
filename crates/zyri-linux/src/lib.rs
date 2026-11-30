#![forbid(unsafe_code)]
//! Linux host integration boundary.

mod observer;

pub use observer::{ObserverConfig, ObserverHandle};
use zyri_model::ContractVersion;

/// Model contract consumed by the Linux adapter.
pub const MODEL_CONTRACT_VERSION: ContractVersion = ContractVersion::CURRENT;
