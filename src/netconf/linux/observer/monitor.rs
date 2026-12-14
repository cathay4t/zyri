// SPDX-License-Identifier: Apache-2.0

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use futures_util::StreamExt;
use rtnetlink::{
    MulticastGroup, NetlinkMessageStream, new_multicast_connection,
    packet_core::NetlinkPayload, packet_route::RouteNetlinkMessage,
    proto::Connection,
};
use zyri::{
    Error, ErrorCause, ErrorCode, ObservationFacet, ObservationSource,
    Retryability,
};

use super::{Shared, lifecycle::ObserverConfig};

const MONITOR_GROUPS: &[MulticastGroup] = &[
    MulticastGroup::Link,
    MulticastGroup::Ipv4Ifaddr,
    MulticastGroup::Ipv4Route,
    MulticastGroup::Ipv4Rule,
    MulticastGroup::Ipv6Ifaddr,
    MulticastGroup::Ipv6Route,
    MulticastGroup::Ipv6Rule,
    MulticastGroup::Ipv6Prefix,
];

pub(crate) struct MonitorSession {
    connection: Connection<RouteNetlinkMessage>,
    messages: NetlinkMessageStream,
}

pub(crate) async fn connect_until(
    shared: &Shared,
    deadline: Instant,
) -> Result<MonitorSession, Error> {
    loop {
        match open_session() {
            Ok(session) => return Ok(session),
            Err(error) => {
                shared.fail(error.clone());
                if Instant::now() >= deadline || shared.stop_requested() {
                    return Err(Error::new(
                        ErrorCode::DependencyUnavailable,
                        "rtnetlink monitor did not connect before startup \
                         deadline",
                        Retryability::AfterDelay,
                    )
                    .with_cause(ErrorCause::new(error.to_string())));
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

pub(crate) async fn supervise(
    shared: Arc<Shared>,
    config: ObserverConfig,
    session: MonitorSession,
) {
    let mut session = Some(session);
    let mut delay = config.initial_reconnect_delay;
    let mut reconnected = false;
    loop {
        if shared.stop_requested() {
            shared.set_monitor_connected(false, false);
            return;
        }
        if !shared.monitor_active() {
            // Drop the multicast socket while the monitor is idle. A new wait
            // or the idle scanner wakes this task and reopens it.
            session = None;
            shared.set_monitor_connected(false, false);
            tokio::select! {
                _ = shared.shutdown.notified() => return,
                _ = shared.monitor_wake.notified() => {}
            }
            continue;
        }
        let Some(current) = session.take() else {
            match open_session() {
                Ok(next) => {
                    session = Some(next);
                    reconnected = true;
                    delay = config.initial_reconnect_delay;
                }
                Err(error) => {
                    shared.fail(error);
                    shared.set_monitor_connected(false, false);
                    if sleep_or_shutdown(&shared, delay).await {
                        return;
                    }
                    delay = next_reconnect_delay(
                        delay,
                        config.maximum_reconnect_delay,
                    );
                    continue;
                }
            }
            continue;
        };

        shared.set_monitor_connected(true, reconnected);
        shared.observation(
            ObservationSource::Rtnetlink,
            &[
                ObservationFacet::Links,
                ObservationFacet::Addresses,
                ObservationFacet::Routes,
                ObservationFacet::Rules,
                ObservationFacet::WifiPhys,
            ],
            None,
        );

        let MonitorSession {
            connection,
            mut messages,
        } = current;
        let mut driver = tokio::spawn(connection);
        let mut paused = false;
        loop {
            tokio::select! {
                _ = shared.shutdown.notified() => {
                    driver.abort();
                    shared.set_monitor_connected(false, false);
                    return;
                }
                _ = shared.force_disconnect.notified() => {
                    break;
                }
                _ = shared.monitor_wake.notified() => {
                    if !shared.monitor_active() {
                        paused = true;
                        driver.abort();
                        break;
                    }
                }
                message = messages.next() => {
                    let Some((message, _address)) = message else {
                        break;
                    };
                    process_message(&shared, message.payload);
                }
                result = &mut driver => {
                    if let Err(error) = result {
                        shared.fail(Error::new(
                            ErrorCode::Internal,
                            format!("rtnetlink monitor task failed: {error}"),
                            Retryability::AfterDelay,
                        ));
                    }
                    break;
                }
            }
        }
        shared.set_monitor_connected(false, false);
        if paused {
            delay = config.initial_reconnect_delay;
            continue;
        }
        shared.fail(Error::new(
            ErrorCode::DependencyUnavailable,
            "rtnetlink monitor disconnected",
            Retryability::AfterDelay,
        ));
        if sleep_or_shutdown(&shared, delay).await {
            return;
        }
        delay = next_reconnect_delay(delay, config.maximum_reconnect_delay);
        reconnected = true;
    }
}

fn open_session() -> Result<MonitorSession, Error> {
    let (connection, _handle, messages) =
        new_multicast_connection(MONITOR_GROUPS).map_err(|error| {
            Error::new(
                ErrorCode::DependencyUnavailable,
                format!("open rtnetlink monitor failed: {error}"),
                Retryability::AfterDelay,
            )
            .with_cause(ErrorCause::new(error.to_string()))
        })?;
    Ok(MonitorSession {
        connection,
        messages,
    })
}

async fn sleep_or_shutdown(shared: &Shared, delay: Duration) -> bool {
    tokio::select! {
        _ = shared.shutdown.notified() => true,
        _ = tokio::time::sleep(delay) => shared.stop_requested(),
    }
}

fn process_message(
    shared: &Shared,
    payload: NetlinkPayload<RouteNetlinkMessage>,
) {
    match payload {
        NetlinkPayload::InnerMessage(message) => {
            if let Some((facets, retired_ifindex)) = classify(&message) {
                shared.observation(
                    ObservationSource::Rtnetlink,
                    &facets,
                    retired_ifindex,
                );
            }
        }
        NetlinkPayload::Overrun(_) => {
            shared.fail(Error::new(
                ErrorCode::DependencyUnavailable,
                "rtnetlink monitor reported event overrun",
                Retryability::AfterDelay,
            ));
            shared.observation(
                ObservationSource::Rtnetlink,
                &[
                    ObservationFacet::Links,
                    ObservationFacet::Addresses,
                    ObservationFacet::Routes,
                    ObservationFacet::Rules,
                ],
                None,
            );
        }
        NetlinkPayload::Error(error) => {
            shared.fail(Error::new(
                ErrorCode::DependencyUnavailable,
                format!("rtnetlink monitor error: {error:?}"),
                Retryability::AfterDelay,
            ));
        }
        NetlinkPayload::Done(_) | NetlinkPayload::Noop => {}
        _ => {}
    }
}

fn classify(
    message: &RouteNetlinkMessage,
) -> Option<(Vec<ObservationFacet>, Option<u32>)> {
    match message {
        RouteNetlinkMessage::NewLink(_) | RouteNetlinkMessage::SetLink(_) => {
            Some((vec![ObservationFacet::Links], None))
        }
        RouteNetlinkMessage::DelLink(link) => Some((
            vec![
                ObservationFacet::Links,
                ObservationFacet::Addresses,
                ObservationFacet::Routes,
            ],
            Some(link.header.index),
        )),
        RouteNetlinkMessage::NewAddress(_)
        | RouteNetlinkMessage::DelAddress(_) => {
            Some((vec![ObservationFacet::Addresses], None))
        }
        RouteNetlinkMessage::NewRoute(_) | RouteNetlinkMessage::DelRoute(_) => {
            Some((vec![ObservationFacet::Routes], None))
        }
        RouteNetlinkMessage::NewRule(_) | RouteNetlinkMessage::DelRule(_) => {
            Some((vec![ObservationFacet::Rules], None))
        }
        RouteNetlinkMessage::NewPrefix(_) => Some((
            vec![ObservationFacet::Addresses, ObservationFacet::Routes],
            None,
        )),
        _ => None,
    }
}

fn next_reconnect_delay(current: Duration, maximum: Duration) -> Duration {
    current.saturating_mul(2).min(maximum)
}

#[cfg(test)]
#[path = "../../unit_tests/linux/observer_monitor.rs"]
mod tests;
