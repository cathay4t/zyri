// SPDX-License-Identifier: Apache-2.0

use zyri_model::{Error, IpFamily, LinkId, ObservedSnapshot};

/// Kernel-selected path to one upstream nameserver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoutePath {
    /// A route selected by the kernel lookup.
    Unicast {
        family: IpFamily,
        table: u32,
        output_interface: Option<LinkId>,
        source: Option<std::net::IpAddr>,
        gateway: Option<std::net::IpAddr>,
        metric: Option<u32>,
        kind: String,
    },
    /// The kernel reports that the destination is unreachable.
    Unreachable { family: IpFamily, reason: String },
}

/// Host services used by the DNS cache.
pub trait DnsEnvironment: Send + Sync {
    /// Resolves an interface profile ID to the current kernel device name.
    fn resolve_interface(
        &self,
        profile: &str,
        observed: Option<&ObservedSnapshot>,
    ) -> Option<String>;

    /// Performs one kernel route lookup for the upstream.
    fn route_path(
        &self,
        address: std::net::IpAddr,
        interface: Option<&str>,
        mark: Option<u32>,
        observed: Option<&ObservedSnapshot>,
    ) -> Result<RoutePath, Error>;
}
