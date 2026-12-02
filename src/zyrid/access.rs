//! Linux peer-credential extraction and command authorization.

use std::{
    io,
    os::{fd::AsRawFd, unix::net::UnixStream},
};

use zyri_model::{Error, ErrorCode, ErrorContext, Retryability};
use zyri_proto::{AccessInfo, Command};

/// Credentials captured by the kernel for a connected Unix peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerIdentity {
    pid: i32,
    uid: u32,
    gid: u32,
}

impl PeerIdentity {
    /// Constructs an identity, primarily for policy unit tests.
    #[must_use]
    pub const fn new(pid: i32, uid: u32, gid: u32) -> Self {
        Self { pid, uid, gid }
    }

    /// Returns the peer effective UID.
    #[must_use]
    pub const fn uid(self) -> u32 {
        self.uid
    }

    /// Only effective UID 0 is privileged.
    #[must_use]
    pub const fn is_root(self) -> bool {
        self.uid == 0
    }

    /// Returns the public access description included in status.
    #[must_use]
    pub const fn access_info(self) -> AccessInfo {
        AccessInfo {
            pid: self.pid,
            uid: self.uid,
            gid: self.gid,
            privileged: self.is_root(),
        }
    }
}

/// Reads `SO_PEERCRED` for a connected Unix stream.
pub fn peer_identity(stream: &UnixStream) -> io::Result<PeerIdentity> {
    #[cfg(target_os = "linux")]
    {
        linux_peer_identity(stream)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = stream;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "SO_PEERCRED is only implemented on Linux",
        ))
    }
}

#[cfg(target_os = "linux")]
fn linux_peer_identity(stream: &UnixStream) -> io::Result<PeerIdentity> {
    let mut credentials = std::mem::MaybeUninit::<libc::ucred>::uninit();
    let mut length = libc::socklen_t::try_from(
        std::mem::size_of::<libc::ucred>(),
    )
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "SO_PEERCRED structure is too large",
        )
    })?;

    // SAFETY: the file descriptor is owned by `stream` for this call, the
    // output pointer is valid for `length` bytes, and Linux initializes a
    // `ucred` when getsockopt returns success.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            credentials.as_mut_ptr().cast(),
            &mut length,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    if length
        != libc::socklen_t::try_from(std::mem::size_of::<libc::ucred>())
            .unwrap_or(libc::socklen_t::MAX)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "kernel returned an unexpected SO_PEERCRED size",
        ));
    }

    // SAFETY: success and the exact expected length above establish that the
    // kernel initialized the complete `ucred` value.
    let credentials = unsafe { credentials.assume_init() };
    Ok(PeerIdentity::new(
        credentials.pid,
        credentials.uid,
        credentials.gid,
    ))
}

/// Enforces root-only secrets and mutations.
pub fn authorize(peer: PeerIdentity, command: &Command) -> Result<(), Error> {
    if command.requires_root() && !peer.is_root() {
        return Err(Error::new(
            ErrorCode::PermissionDenied,
            format!("{} requires effective UID 0", command.operation_name()),
            Retryability::Never,
        )
        .with_context(
            ErrorContext::default()
                .with_operation(command.operation_name())
                .with_resource_id(format!("peer uid {}", peer.uid())),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use zyri_model::ErrorCode;
    use zyri_proto::{Command, JobId};

    use super::{PeerIdentity, authorize};

    #[test]
    fn non_root_can_query_redacted_state() {
        let peer = PeerIdentity::new(42, 1000, 1000);
        for command in [
            Command::Ping,
            Command::Status {
                include_secrets: false,
                fresh: false,
            },
            Command::Capabilities,
            Command::Jobs,
            Command::JobStatus {
                job_id: JobId::new(1),
            },
            Command::WaitForJob {
                job_id: JobId::new(1),
            },
            Command::ShowConfig,
            Command::ShowRunning,
            Command::WifiScan {
                interface: None,
                hidden_ssids: Vec::new(),
                dump: true,
            },
        ] {
            authorize(peer, &command).expect("read-only command");
        }
    }

    #[test]
    fn non_root_cannot_request_secrets_or_mutate() {
        let peer = PeerIdentity::new(42, 1000, 1000);
        for command in [
            Command::Status {
                include_secrets: true,
                fresh: false,
            },
            Command::Cancel {
                job_id: JobId::new(1),
            },
            Command::StartControlJob {
                stage_delay_ms: 1,
                job_deadline_ms: 100,
            },
            Command::Apply {
                configuration: Box::new(zyri_model::DesiredState::empty()),
                job_deadline_ms: 100,
            },
            Command::WifiScan {
                interface: None,
                hidden_ssids: Vec::new(),
                dump: false,
            },
            Command::WifiControl { enabled: false },
            Command::WifiConnect {
                ssid: "test".to_owned(),
                password: None,
                hidden: false,
                job_deadline_ms: 100,
            },
        ] {
            let error = authorize(peer, &command).expect_err("denied");
            assert_eq!(error.code(), ErrorCode::PermissionDenied);
        }
    }

    #[test]
    fn root_can_use_every_command() {
        let peer = PeerIdentity::new(7, 0, 0);
        assert!(peer.is_root());
        for command in [
            Command::Ping,
            Command::Status {
                include_secrets: true,
                fresh: false,
            },
            Command::Capabilities,
            Command::Jobs,
            Command::JobStatus {
                job_id: JobId::new(1),
            },
            Command::WaitForJob {
                job_id: JobId::new(1),
            },
            Command::Cancel {
                job_id: JobId::new(1),
            },
            Command::StartControlJob {
                stage_delay_ms: 1,
                job_deadline_ms: 100,
            },
            Command::Apply {
                configuration: Box::new(zyri_model::DesiredState::empty()),
                job_deadline_ms: 100,
            },
            Command::ShowConfig,
            Command::ShowRunning,
            Command::WifiScan {
                interface: None,
                hidden_ssids: Vec::new(),
                dump: false,
            },
            Command::WifiControl { enabled: true },
            Command::WifiConnect {
                ssid: "test".to_owned(),
                password: None,
                hidden: false,
                job_deadline_ms: 100,
            },
        ] {
            authorize(peer, &command).expect("root command");
        }
    }
}
