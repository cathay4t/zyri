// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]
//! DNS resolver-file ownership and the embedded `mudz` cache server.
//!
//! Resolver-file replacement and the UDP/TCP cache are independent
//! capabilities. The cache server itself is provided by the `mudz` crate;
//! this module converts the desired-state policy into `mudz::MudzConfig`
//! and reports route-path status.

mod contract;
mod resolver;
mod route;
mod server;

pub use contract::MODEL_CONTRACT_VERSION;
pub use resolver::{RESOLVER_MARKER, ResolverFile, ResolverSnapshot};
pub use route::{DnsEnvironment, RoutePath};
pub use server::{DnsServer, DnsServerOptions};
