// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]
//! Current-network-namespace observation policy and lifecycle.

mod dump;
mod incarnation;
mod lifecycle;
mod monitor;
mod udev;

pub(super) use lifecycle::{
    ALL_FACETS, FACET_ADDRESSES, FACET_LINKS, FACET_ROUTES, FACET_RULES,
    FACET_WIFI_PHYS, Shared,
};
pub use lifecycle::{ObserverConfig, ObserverHandle};
