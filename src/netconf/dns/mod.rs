// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]
//! DNS resolver-file ownership and the embedded `mudz` cache server.
//!
//! Resolver-file replacement and the UDP/TCP cache are independent
//! capabilities. The cache server itself is provided by the `mudz` crate;
//! this module converts the desired-state policy into `mudz::MudzConfig`
//! and reports route-path status.

pub(crate) mod resolver;
pub(crate) mod route;
pub(crate) mod server;
