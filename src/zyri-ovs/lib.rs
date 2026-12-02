// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]
//! Open vSwitch integration boundary.
//!
//! OVSDB and interface behavior is deferred to M13.

use zyri_model::ContractVersion;

/// Model contract consumed by the OVS feature.
pub const MODEL_CONTRACT_VERSION: ContractVersion = ContractVersion::CURRENT;
