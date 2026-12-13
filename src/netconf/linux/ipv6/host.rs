// SPDX-License-Identifier: Apache-2.0

use std::{fs, io};

use zyri::{Error, ErrorCode, Interface, Retryability};

/// Linux host preparation for kernel IPv6 autoconfiguration.
#[derive(Debug, Clone, Copy, Default)]
pub struct Ipv6Host;

impl Ipv6Host {
    /// Creates a stateless host helper.
    pub const fn new() -> Self {
        Self
    }

    /// Enables IPv6 on one link before enabling router advertisement
    /// processing. Writing `accept_ra` has no effect while IPv6 is disabled.
    pub fn enable_ipv6(&self, link: &Interface) -> Result<(), Error> {
        self.write_sysctl(link, "disable_ipv6", "0")
    }

    /// Enables kernel IPv6 router advertisement processing for one link.
    ///
    /// `accept_ra=2` accepts router advertisements even when IPv6 forwarding
    /// is enabled, matching nipart's `autoconf` behavior. `autoconf=1` is
    /// written explicitly because older zyri versions disabled it; nipart
    /// can rely on the kernel default.
    pub fn enable_autoconf(&self, link: &Interface) -> Result<(), Error> {
        self.write_sysctl(link, "accept_ra", "2")?;
        self.write_sysctl(link, "autoconf", "1")
    }

    fn write_sysctl(
        &self,
        link: &Interface,
        setting: &str,
        value: &str,
    ) -> Result<(), Error> {
        let path = format!("/proc/sys/net/ipv6/conf/{}/{setting}", link.name());
        match fs::write(&path, value.as_bytes()) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                Err(Error::new(
                    ErrorCode::DependencyUnavailable,
                    format!(
                        "IPv6 is unavailable on link {:?}: {path} is missing",
                        link.name()
                    ),
                    Retryability::Never,
                )
                .with_cause(zyri::ErrorCause::new(error.to_string())))
            }
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                Err(Error::new(
                    ErrorCode::PermissionDenied,
                    format!("writing {path} requires root or CAP_NET_ADMIN"),
                    Retryability::Never,
                )
                .with_cause(zyri::ErrorCause::new(error.to_string())))
            }
            Err(error) => Err(Error::from_io(
                format!("configure kernel IPv6 autoconf {path}"),
                &error,
            )),
        }
    }
}
