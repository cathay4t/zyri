// SPDX-License-Identifier: Apache-2.0

use std::sync::Arc;

use nl_udev::{UdevError, UdevMonitor};
use udev::Device;
use zyri::{
    Error, ErrorCode, LinkUdevState, ObservationFacet, ObservationSource,
    Retryability, UdevState,
};

use super::Shared;

pub(crate) struct UdevProbe {
    pub state: LinkUdevState,
    pub warning: Option<String>,
}

pub(crate) fn open_monitor() -> Result<UdevMonitor, UdevError> {
    let mut monitor = UdevMonitor::new();
    monitor.effective_receive_buffer_size()?;
    Ok(monitor)
}

pub(crate) fn spawn_watcher(shared: Arc<Shared>, monitor: UdevMonitor) {
    drop(tokio::spawn(watch(shared, monitor)));
}

async fn watch(shared: Arc<Shared>, mut monitor: UdevMonitor) {
    loop {
        if shared.stop_requested() {
            return;
        }
        let event = tokio::select! {
            _ = shared.shutdown.notified() => return,
            event = monitor.poll() => event,
        };
        match event {
            Ok(event) => {
                let events_lost = event.is_events_lost();
                if events_lost {
                    shared.fail(Error::new(
                        ErrorCode::DependencyUnavailable,
                        "udev monitor reported event loss",
                        Retryability::AfterDelay,
                    ));
                }
                if event_requires_refresh(events_lost, event.subsystem()) {
                    shared.observation(
                        ObservationSource::Udev,
                        &[ObservationFacet::Links],
                        None,
                    );
                }
            }
            Err(error) if error.is_recoverable() => {
                shared.fail(Error::new(
                    ErrorCode::DependencyUnavailable,
                    format!("udev monitor rejected an event: {error}"),
                    Retryability::Immediate,
                ));
            }
            Err(error) => {
                shared.set_udev_available(false);
                shared.fail(Error::new(
                    ErrorCode::DependencyUnavailable,
                    format!("udev monitor failed: {error}"),
                    Retryability::AfterDelay,
                ));
                return;
            }
        }
    }
}

fn event_requires_refresh(
    is_events_lost: bool,
    subsystem: Option<&str>,
) -> bool {
    is_events_lost || subsystem == Some("net")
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
#[path = "../../unit_tests/linux/observer_udev.rs"]
mod tests;
