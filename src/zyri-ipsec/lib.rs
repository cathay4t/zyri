// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]
//! IPsec and XFRM integration boundary.
//!
//! IKEv2 and XFRM behavior is deferred to M15.

use zyri_model::ContractVersion;

/// Model contract consumed by the IPsec feature.
pub const MODEL_CONTRACT_VERSION: ContractVersion = ContractVersion::CURRENT;
