// SPDX-License-Identifier: Apache-2.0

use std::{os::fd::AsFd, sync::Arc};

use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use udev::{Device, MonitorBuilder, MonitorSocket};
use zyri_model::{
    Error, ErrorCode, LinkUdevState, ObservationFacet, ObservationSource,
    Retryability, UdevState,
};

use super::Shared;

pub(crate) struct UdevProbe {
    pub state: LinkUdevState,
    pub warning: Option<String>,
}

pub(crate) fn open_monitor() -> Option<MonitorSocket> {
    MonitorBuilder::new()
        .ok()?
        .match_subsystem("net")
        .ok()?
        .listen()
        .ok()
}

pub(crate) fn spawn_watcher(shared: Arc<Shared>, socket: MonitorSocket) {
    drop(tokio::task::spawn_blocking(move || {
        watch(shared, socket);
    }));
}

fn watch(shared: Arc<Shared>, socket: MonitorSocket) {
    while !shared.stop_requested() {
        let mut descriptors = [PollFd::new(
            socket.as_fd(),
            PollFlags::POLLIN | PollFlags::POLLERR,
        )];
        match poll(&mut descriptors, PollTimeout::from(100_u16)) {
            Ok(0) => continue,
            Ok(_) => {}
            Err(nix::errno::Errno::EINTR) => continue,
            Err(error) => {
                shared.set_udev_available(false);
                shared.fail(Error::new(
                    ErrorCode::DependencyUnavailable,
                    format!("poll udev monitor failed: {error}"),
                    Retryability::AfterDelay,
                ));
                return;
            }
        };
        let mut observed = false;
        loop {
            let Some(event) = socket.iter().next() else {
                break;
            };
            let _device = event.device();
            observed = true;
            shared.observation(
                ObservationSource::Udev,
                &[ObservationFacet::Links],
                None,
            );
        }
        if !observed
            && descriptors[0]
                .revents()
                .is_some_and(|flags| flags.contains(PollFlags::POLLERR))
        {
            shared.set_udev_available(false);
            shared.fail(Error::new(
                ErrorCode::DependencyUnavailable,
                "udev monitor became unavailable",
                Retryability::AfterDelay,
            ));
            return;
        }
    }
}

pub(crate) fn probe(name: &str, available: bool) -> UdevProbe {
    if !available {
        return UdevProbe {
            state: LinkUdevState {
                state: UdevState::Unavailable,
                identity: None,
                initialized_usec: None,
            },
            warning: None,
        };
    }

    let device =
        match Device::from_subsystem_sysname("net".to_owned(), name.to_owned())
        {
            Ok(device) => device,
            Err(error) => {
                return UdevProbe {
                    state: LinkUdevState {
                        state: UdevState::KernelSeen,
                        identity: None,
                        initialized_usec: None,
                    },
                    warning: Some(format!(
                        "udev data for link {name} is not available: {error}"
                    )),
                };
            }
        };

    let initialized_usec = device
        .property_value("USEC_INITIALIZED")
        .and_then(|value| value.to_str())
        .and_then(|value| value.parse().ok());
    let identity = device.syspath().display().to_string();
    let name_matches = device
        .property_value("ID_NET_NAME")
        .and_then(|value| value.to_str())
        .is_none_or(|value| value == name);
    let state = readiness_state(device.is_initialized(), name_matches);
    let warning = (!name_matches).then(|| {
        format!("udev data for link {name} names a different current interface")
    });

    UdevProbe {
        state: LinkUdevState {
            state,
            identity: Some(identity),
            initialized_usec,
        },
        warning,
    }
}

fn readiness_state(initialized: bool, name_matches: bool) -> UdevState {
    if initialized && name_matches {
        UdevState::Ready
    } else {
        UdevState::Pending
    }
}

#[cfg(test)]
mod tests {
    use zyri_model::{LinkUdevState, UdevState};

    use super::{probe, readiness_state};

    #[test]
    fn unavailable_udev_never_marks_a_link_ready() {
        let probe = probe("eth0", false);
        assert_eq!(probe.state.state, UdevState::Unavailable);
        assert!(!probe.state.is_ready());
    }

    #[test]
    fn link_remains_pending_until_current_udev_processing_finishes() {
        assert!(
            !LinkUdevState {
                state: UdevState::KernelSeen,
                identity: None,
                initialized_usec: None,
            }
            .is_ready()
        );
        assert_eq!(readiness_state(false, true), UdevState::Pending);
        assert_eq!(readiness_state(true, false), UdevState::Pending);
        assert_eq!(readiness_state(true, true), UdevState::Ready);
    }
}
