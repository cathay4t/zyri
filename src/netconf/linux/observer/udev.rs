// SPDX-License-Identifier: Apache-2.0

use std::{ffi::OsStr, path::Path, sync::Arc, time::Duration};

use nl_udev::{UdevError, UdevMonitor};
use udev::Device;
use zyri::{Error, ErrorCode, ObservationSource, Retryability};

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

pub(super) async fn watch(shared: Arc<Shared>, monitor: UdevMonitor) {
    let mut monitor = Some(monitor);
    loop {
        if shared.stop_requested() {
            return;
        }
        if !shared.monitor_active() {
            // Release the udev netlink socket while idle. Readiness probes
            // use a direct device query and do not need the event stream.
            monitor = None;
            while !shared.monitor_active() {
                tokio::select! {
                    _ = shared.wait_for_shutdown() => return,
                    _ = shared.monitor_wake.notified() => {}
                }
            }
            match open_monitor() {
                Ok(next) => {
                    monitor = Some(next);
                    shared.set_udev_available(true);
                }
                Err(error) => {
                    shared.set_udev_available(false);
                    shared.fail(Error::new(
                        ErrorCode::DependencyUnavailable,
                        format!("reopen udev monitor failed: {error}"),
                        Retryability::AfterDelay,
                    ));
                    tokio::select! {
                        _ = shared.wait_for_shutdown() => return,
                        _ = tokio::time::sleep(Duration::from_millis(100)) => {}
                    }
                }
            }
            continue;
        }
        let Some(active_monitor) = monitor.as_mut() else {
            continue;
        };
        let event = tokio::select! {
            _ = shared.wait_for_shutdown() => return,
            _ = shared.monitor_wake.notified() => {
                if !shared.monitor_active() {
                    continue;
                }
                continue;
            }
            event = active_monitor.poll() => event,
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
                    shared.observation(ObservationSource::Udev);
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

pub(crate) fn probe(
    sysfs_path: Option<&Path>,
    name: &str,
    available: bool,
) -> UdevProbe {
    if !available {
        return UdevProbe {
            ready: true,
            warning: None,
        };
    }

    let device = match sysfs_path {
        Some(path) => Device::from_syspath(path),
        None => {
            Device::from_subsystem_sysname("net".to_owned(), name.to_owned())
        }
    };
    let device = match device {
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

    let name_matches = device.sysname() == OsStr::new(name)
        && device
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
