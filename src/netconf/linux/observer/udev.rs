// SPDX-License-Identifier: Apache-2.0

use std::sync::Arc;

use nl_udev::{UdevError, UdevMonitor};
use udev::Device;
use zyri::{
    Error, ErrorCode, ObservationFacet, ObservationSource, Retryability,
};

use super::Shared;

pub(crate) struct UdevProbe {
    pub ready: bool,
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
            ready: true,
            warning: None,
        };
    }

    let device =
        match Device::from_subsystem_sysname("net".to_owned(), name.to_owned())
        {
            Ok(device) => device,
            Err(error) => {
                return UdevProbe {
                    ready: false,
                    warning: Some(format!(
                        "udev data for link {name} is not available: {error}"
                    )),
                };
            }
        };

    let name_matches = device
        .property_value("ID_NET_NAME")
        .and_then(|value| value.to_str())
        .is_none_or(|value| value == name);
    let warning = (!name_matches).then(|| {
        format!("udev data for link {name} names a different current interface")
    });

    UdevProbe {
        ready: device.is_initialized() && name_matches,
        warning,
    }
}

#[cfg(test)]
#[path = "../../unit_tests/linux/observer_udev.rs"]
mod tests;
