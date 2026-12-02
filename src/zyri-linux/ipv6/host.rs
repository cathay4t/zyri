// SPDX-License-Identifier: Apache-2.0

use std::{fs, io};

use zyri_model::{Error, ErrorCode, ObservedLink, Retryability};

/// Linux host preparation for userspace IPv6 autoconfiguration.
#[derive(Debug, Clone, Copy, Default)]
pub struct Ipv6Host;

impl Ipv6Host {
    /// Creates a stateless host helper.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Disables kernel router advertisement processing for one link so zyri
    /// is the only component that installs RA-derived state.
    pub fn disable_kernel_autoconf(
        &self,
        link: &ObservedLink,
    ) -> Result<(), Error> {
        for setting in ["accept_ra", "autoconf"] {
            let path =
                format!("/proc/sys/net/ipv6/conf/{}/{}", link.name, setting);
            match fs::write(&path, b"0") {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    return Err(Error::new(
                        ErrorCode::DependencyUnavailable,
                        format!(
                            "IPv6 is unavailable on link {:?}: {path} is \
                             missing",
                            link.name
                        ),
                        Retryability::Never,
                    )
                    .with_cause(
                        zyri_model::ErrorCause::new(error.to_string()),
                    ));
                }
                Err(error)
                    if error.kind() == io::ErrorKind::PermissionDenied =>
                {
                    return Err(Error::new(
                        ErrorCode::PermissionDenied,
                        format!(
                            "writing {path} requires root or CAP_NET_ADMIN"
                        ),
                        Retryability::Never,
                    )
                    .with_cause(
                        zyri_model::ErrorCause::new(error.to_string()),
                    ));
                }
                Err(error) => {
                    return Err(Error::from_io(
                        format!("disable kernel IPv6 autoconf {path}"),
                        &error,
                    ));
                }
            }
        }
        Ok(())
    }
}
