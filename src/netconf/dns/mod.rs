// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]
//! DNS cache and resolver-file ownership.
//!
//! Resolver-file replacement and the embedded UDP/TCP cache are independent
//! capabilities. Neither adds TLS, HTTP, or certificate dependencies.

mod cache;
mod codec;
mod contract;
mod group;
mod resolver;
mod route;
mod server;
mod upstream;

pub use contract::MODEL_CONTRACT_VERSION;
pub use resolver::{RESOLVER_MARKER, ResolverFile, ResolverSnapshot};
pub use route::{DnsEnvironment, RoutePath};
pub use server::{DnsServer, DnsServerOptions};
