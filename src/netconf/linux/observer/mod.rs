// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]
//! Current-network-namespace observation policy and lifecycle.

mod dump;
pub(crate) mod lifecycle;
mod monitor;
mod udev;

pub(super) use lifecycle::Shared;
