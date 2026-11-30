#![forbid(unsafe_code)]
//! Linux host integration boundary.
//!
//! This crate intentionally contains no netlink, DHCP, or mutation code yet.

use zyri_model::ContractVersion;

/// Model contract consumed by the Linux adapter.
pub const MODEL_CONTRACT_VERSION: ContractVersion = ContractVersion::CURRENT;
