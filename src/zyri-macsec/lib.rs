// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]
//! MACsec, EAPOL, and MKA integration boundary.
//!
//! Security protocol behavior is deferred to M14.

use zyri_model::ContractVersion;

/// Model contract consumed by the MACsec feature.
pub const MODEL_CONTRACT_VERSION: ContractVersion = ContractVersion::CURRENT;
