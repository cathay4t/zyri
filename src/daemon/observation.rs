// SPDX-License-Identifier: Apache-2.0

use std::{sync::Arc, time::Duration};

use zyri::{
    ChangeNotify, Error, ErrorCode, Interface, LinkSelector, NetworkState,
    NipartInterface, ObservationHealth, Retryability,
};

use crate::{
    event::{EventReceiver, EventSender},
    operation::PendingObservationQueries,
    switch::{
        EventPayload, ObservationSnapshot, ObserveEvent, ObserveMode, TaskId,
    },
};

/// Bridge between the control plane and Linux observation.
pub(crate) struct ObservationService {
    inner: Arc<zyri_netconf::ObserverHandle>,
}

impl ObservationService {
    #[cfg(test)]
    pub(crate) async fn start() -> Result<Self, Error> {
        Self::start_with_change(ChangeNotify::default()).await
    }

    pub(crate) async fn start_with_change(
        change: ChangeNotify,
    ) -> Result<Self, Error> {
        Ok(Self {
            inner: Arc::new(
                zyri_netconf::ObserverHandle::start(
                    zyri_netconf::ObserverConfig {
                        change,
                        ..zyri_netconf::ObserverConfig::default()
                    },
                )
                .await?,
            ),
        })
    }

    pub(crate) async fn shutdown(&self, timeout: Duration) {
        self.inner.shutdown(timeout).await;
    }

    pub(crate) fn set_link_interest_selectors(
        &self,
        selectors: Option<Vec<LinkSelector>>,
    ) {
        self.inner.set_link_interest(selectors);
    }

    /// Pauses or resumes the long-lived rtnetlink monitor.
    pub(crate) fn set_link_monitor_active(&self, active: bool) {
        self.inner.set_link_monitor_active(active);
    }

    /// Pauses or resumes the long-lived udev event monitor.
    pub(crate) fn set_udev_monitor_active(&self, active: bool) {
        self.inner.set_udev_monitor_active(active);
    }

    #[cfg(test)]
    pub(crate) fn fresh(
        &self,
        deadline: Duration,
    ) -> Result<(NetworkState, ObservationHealth), Error> {
        let snapshot = self.inner.fresh(deadline)?;
        Ok((snapshot, self.inner.health()))
    }

    pub(crate) async fn fresh_async(
        &self,
        deadline: Duration,
    ) -> Result<(NetworkState, ObservationHealth), Error> {
        let snapshot = self.inner.fresh_async(deadline).await?;
        Ok((snapshot, self.inner.health()))
    }

    #[cfg(test)]
    pub(crate) fn fresh_for_reconcile(
        &self,
        deadline: Duration,
    ) -> Result<(NetworkState, ObservationHealth), Error> {
        let snapshot = self.inner.fresh_for_reconcile(deadline)?;
        Ok((snapshot, self.inner.health()))
    }

    pub(crate) async fn fresh_for_reconcile_async(
        &self,
        deadline: Duration,
    ) -> Result<(NetworkState, ObservationHealth), Error> {
        let snapshot = self.inner.fresh_for_reconcile_async(deadline).await?;
        Ok((snapshot, self.inner.health()))
    }
}

/// Async request/reply client for live network-state observation.
///
/// Production callers send an [`ObserveEvent`](crate::switch::ObserveEvent)
/// to the commander and wait for its correlated reply. No kernel state is
/// cached here; every call requests one fresh netlink/sysfs snapshot.
#[derive(Clone)]
pub(crate) struct ObservationClient {
    inner: Arc<ObservationClientInner>,
}

enum ObservationClientInner {
    Event {
        to_switch: EventSender,
        pending: Arc<PendingObservationQueries>,
    },
    #[cfg(test)]
    Direct(Arc<ObservationService>),
}

impl ObservationClient {
    pub(crate) fn new(
        to_switch: EventSender,
        pending: Arc<PendingObservationQueries>,
    ) -> Self {
        Self {
            inner: Arc::new(ObservationClientInner::Event {
                to_switch,
                pending,
            }),
        }
    }

    #[cfg(test)]
    pub(crate) fn direct(observation: Arc<ObservationService>) -> Self {
        Self {
            inner: Arc::new(ObservationClientInner::Direct(observation)),
        }
    }

    /// Requests one full kernel snapshot without blocking the caller's async
    /// worker.
    #[allow(dead_code)]
    pub(crate) async fn fresh_async(
        &self,
        deadline: Duration,
    ) -> Result<(NetworkState, ObservationHealth), Error> {
        self.query_async(deadline, ObserveMode::Full).await
    }

    /// Blocking boundary for synchronous API, apply, and protocol workers.
    ///
    /// It sends the same commander-routed request and waits for its reply.
    pub(crate) fn fresh(
        &self,
        deadline: Duration,
    ) -> Result<(NetworkState, ObservationHealth), Error> {
        self.query_blocking(deadline, ObserveMode::Full)
    }

    pub(crate) async fn fresh_for_reconcile_async(
        &self,
        deadline: Duration,
    ) -> Result<(NetworkState, ObservationHealth), Error> {
        self.query_async(deadline, ObserveMode::Reconcile).await
    }

    pub(crate) fn fresh_for_reconcile(
        &self,
        deadline: Duration,
    ) -> Result<(NetworkState, ObservationHealth), Error> {
        self.query_blocking(deadline, ObserveMode::Reconcile)
    }

    pub(crate) fn set_link_interest(&self, desired: Option<&NetworkState>) {
        let selectors = link_interest(desired);
        match self.inner.as_ref() {
            ObservationClientInner::Event { to_switch, .. } => {
                to_switch.set_observation_link_interest(selectors);
            }
            #[cfg(test)]
            ObservationClientInner::Direct(observation) => {
                observation.set_link_interest_selectors(selectors);
            }
        }
    }

    pub(crate) fn set_link_monitor_active(&self, active: bool) {
        match self.inner.as_ref() {
            ObservationClientInner::Event { to_switch, .. } => {
                to_switch.set_observation_link_monitor_active(active);
            }
            #[cfg(test)]
            ObservationClientInner::Direct(observation) => {
                observation.set_link_monitor_active(active);
            }
        }
    }

    pub(crate) fn set_udev_monitor_active(&self, active: bool) {
        match self.inner.as_ref() {
            ObservationClientInner::Event { to_switch, .. } => {
                to_switch.set_observation_udev_monitor_active(active);
            }
            #[cfg(test)]
            ObservationClientInner::Direct(observation) => {
                observation.set_udev_monitor_active(active);
            }
        }
    }

    async fn query_async(
        &self,
        deadline: Duration,
        mode: ObserveMode,
    ) -> Result<(NetworkState, ObservationHealth), Error> {
        match self.inner.as_ref() {
            ObservationClientInner::Event { to_switch, pending } => {
                let remaining = remaining(deadline)?;
                let task_id = TaskId::new();
                let reply = pending.register_async(task_id);
                to_switch.query_observation(task_id, remaining, mode);
                match tokio::time::timeout(remaining, reply).await {
                    Ok(Ok(Ok(snapshot))) => Ok(unpack(snapshot)),
                    Ok(Ok(Err(error))) => Err(error),
                    Ok(Err(_)) => Err(worker_unavailable()),
                    Err(_) => {
                        pending.remove(task_id);
                        Err(query_timeout(remaining))
                    }
                }
            }
            #[cfg(test)]
            ObservationClientInner::Direct(observation) => match mode {
                ObserveMode::Full => observation.fresh_async(deadline).await,
                ObserveMode::Reconcile => {
                    observation.fresh_for_reconcile_async(deadline).await
                }
            },
        }
    }

    fn query_blocking(
        &self,
        deadline: Duration,
        mode: ObserveMode,
    ) -> Result<(NetworkState, ObservationHealth), Error> {
        match self.inner.as_ref() {
            ObservationClientInner::Event { to_switch, pending } => {
                let remaining = remaining(deadline)?;
                let task_id = TaskId::new();
                let reply = pending.register_blocking(task_id);
                to_switch.query_observation(task_id, remaining, mode);
                match reply.recv_timeout(remaining) {
                    Ok(Ok(snapshot)) => Ok(unpack(snapshot)),
                    Ok(Err(error)) => Err(error),
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        pending.remove(task_id);
                        Err(query_timeout(remaining))
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                        pending.remove(task_id);
                        Err(worker_unavailable())
                    }
                }
            }
            #[cfg(test)]
            ObservationClientInner::Direct(observation) => match mode {
                ObserveMode::Full => observation.fresh(deadline),
                ObserveMode::Reconcile => {
                    observation.fresh_for_reconcile(deadline)
                }
            },
        }
    }
}

fn unpack(snapshot: ObservationSnapshot) -> (NetworkState, ObservationHealth) {
    (*snapshot.state, snapshot.health)
}

fn remaining(deadline: Duration) -> Result<Duration, Error> {
    if deadline.is_zero() {
        Err(query_timeout(deadline))
    } else {
        Ok(deadline)
    }
}

fn query_timeout(deadline: Duration) -> Error {
    Error::new(
        ErrorCode::Timeout,
        format!(
            "fresh observed-state query exceeded its {deadline:?} deadline"
        ),
        Retryability::AfterDelay,
    )
}

fn worker_unavailable() -> Error {
    Error::new(
        ErrorCode::DependencyUnavailable,
        "commander stopped before replying to the observed-state query",
        Retryability::AfterDelay,
    )
}

/// Receive endpoint for correlated commander observation replies.
struct ObservationEndpoint {
    events: EventReceiver,
    to_switch: EventSender,
    pending: Arc<PendingObservationQueries>,
}

impl ObservationEndpoint {
    async fn run(mut self) {
        while let Some(event) = self.events.recv_event().await {
            match event.payload {
                EventPayload::Shutdown => break,
                EventPayload::Observe(ObserveEvent::Reply { result }) => {
                    self.pending.complete(event.task_id, result);
                }
                _ => {}
            }
        }
        self.to_switch.notify_stopped();
    }
}

/// Starts the endpoint that completes pending live-observation queries.
pub(crate) fn start_observation_endpoint(
    events: EventReceiver,
    to_switch: EventSender,
    pending: Arc<PendingObservationQueries>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(
        ObservationEndpoint {
            events,
            to_switch,
            pending,
        }
        .run(),
    )
}

fn link_interest(desired: Option<&NetworkState>) -> Option<Vec<LinkSelector>> {
    let Some(desired) = desired else {
        return Some(Vec::new());
    };
    // An unbound `wifi-cfg` has no kernel name to request. Observe every link
    // so the daemon can discover the Wi-Fi PHYs and resolve the profile
    // against the PHY that actually associates.
    if desired.interfaces.wifi_profiles().any(|interface| {
        interface.wifi().is_some_and(|wifi| {
            wifi.base_iface.as_deref().is_none_or(str::is_empty)
        })
    }) {
        return None;
    }
    let mut selectors = Vec::new();
    for profile in desired.profiles() {
        if let Ok(selector) = profile.selector() {
            push_selector(&mut selectors, selector);
        }
    }
    for link in desired.virtual_links() {
        if let Interface::Veth(iface) = &link
            && let Some(veth) = iface.veth.as_ref()
        {
            push_name(&mut selectors, &veth.peer);
        }
        if matches!(
            link,
            Interface::Vlan(_)
                | Interface::IpVlan(_)
                | Interface::Vxlan(_)
                | Interface::IpTunnel(_)
                | Interface::Macsec(_)
        ) && let Some(parent) = link.parent()
        {
            push_name(&mut selectors, parent);
        }
        if matches!(
            link,
            Interface::LinuxBridge(_) | Interface::Bond(_) | Interface::Hsr(_)
        ) {
            for port in link.ports().into_iter().flatten() {
                push_name(&mut selectors, port);
            }
        }
        if matches!(link, Interface::Hsr(_)) {
            for dependency in link.dependencies() {
                push_name(&mut selectors, dependency);
            }
        }
    }
    for route in desired.routes.config.iter().flatten() {
        if let Some(interface) = route.next_hop_interface.as_deref() {
            push_name(&mut selectors, interface);
        }
    }
    for rule in desired
        .route_rules
        .iter()
        .flat_map(|rules| rules.config.iter().flatten())
    {
        if let Some(interface) = rule.iif.as_deref() {
            push_name(&mut selectors, interface);
        }
    }
    for interface in desired.interfaces.wifi_profiles() {
        if let Some(base) = interface
            .wifi()
            .and_then(|wifi| wifi.base_iface.as_deref())
            .filter(|base| !base.is_empty())
        {
            push_name(&mut selectors, base);
        }
    }
    Some(selectors)
}

fn push_name(selectors: &mut Vec<LinkSelector>, name: &str) {
    push_selector(selectors, LinkSelector::Name(name.to_owned()));
}

fn push_selector(selectors: &mut Vec<LinkSelector>, selector: LinkSelector) {
    if !selectors.contains(&selector) {
        selectors.push(selector);
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{Arc, atomic::AtomicBool},
        time::Duration,
    };

    use tokio::sync::Notify;
    use zyri::{
        BaseInterface, Interface, InterfaceState, Interfaces, NetworkState,
        ObservationHealth, RouteEntry, Routes, VethConfig, VethInterface,
    };

    use super::{
        ObservationClient, ObservationSnapshot, ObserveEvent, ObserveMode,
        PendingObservationQueries, link_interest, start_observation_endpoint,
    };
    use crate::{
        event::EventBus,
        switch::{Endpoint, EventPayload},
    };

    fn start_switch(
        bus: &mut EventBus,
    ) -> (
        Arc<AtomicBool>,
        Arc<Notify>,
        std::thread::JoinHandle<Result<(), crate::switch::SwitchError>>,
    ) {
        let switch = bus.take_switch();
        let stop = Arc::new(AtomicBool::new(false));
        let notify = Arc::new(Notify::new());
        let stop_for_thread = Arc::clone(&stop);
        let notify_for_thread = Arc::clone(&notify);
        let handle = std::thread::spawn(move || {
            switch.run(stop_for_thread, notify_for_thread)
        });
        (stop, notify, handle)
    }

    fn empty_snapshot(source_events: u64) -> ObservationSnapshot {
        ObservationSnapshot {
            state: Box::new(NetworkState::empty()),
            health: ObservationHealth {
                source_events,
                ..ObservationHealth::default()
            },
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn observation_client_round_trips_async_and_blocking_queries() {
        let mut bus = EventBus::new();
        let mut commander_events = bus.take_receiver(Endpoint::Commander);
        let observation_events = bus.take_receiver(Endpoint::Observe);
        let observation_tx = bus.sender(Endpoint::Observe);
        let commander_tx = bus.sender(Endpoint::Commander);
        let pending = Arc::new(PendingObservationQueries::default());
        let observation_endpoint = start_observation_endpoint(
            observation_events,
            observation_tx.clone(),
            Arc::clone(&pending),
        );
        let (_, _, switch_thread) = start_switch(&mut bus);
        let client = ObservationClient::new(
            observation_tx.clone(),
            Arc::clone(&pending),
        );

        let responder_tx = commander_tx.clone();
        let responder = tokio::spawn(async move {
            for (index, expected_mode) in
                [ObserveMode::Full, ObserveMode::Reconcile]
                    .into_iter()
                    .enumerate()
            {
                let event = commander_events
                    .recv_event_until(Duration::from_secs(1))
                    .await
                    .expect("observe query");
                assert_eq!(event.src, Endpoint::Observe);
                assert_eq!(event.dst, Endpoint::Commander);
                let EventPayload::Observe(ObserveEvent::Query { mode }) =
                    event.payload
                else {
                    panic!("unexpected observe payload: {event:?}");
                };
                assert_eq!(mode, expected_mode);
                responder_tx.reply_observation(
                    event.src,
                    event.task_id,
                    Ok(empty_snapshot(index as u64)),
                );
            }
            commander_events
        });

        let (_, first_health) = client
            .fresh_async(Duration::from_secs(1))
            .await
            .expect("async observation");
        assert_eq!(first_health.source_events, 0);

        let blocking_client = client.clone();
        let (_, second_health) = tokio::task::spawn_blocking(move || {
            blocking_client.fresh_for_reconcile(Duration::from_secs(1))
        })
        .await
        .expect("blocking query task")
        .expect("blocking observation");
        assert_eq!(second_health.source_events, 1);

        commander_events = responder.await.expect("responder");
        commander_tx.shutdown_to(Endpoint::Observe);
        let stopped = commander_events
            .recv_event_until(Duration::from_secs(1))
            .await
            .expect("observation endpoint stopped");
        assert!(matches!(
            stopped.payload,
            EventPayload::EndpointStopped(Endpoint::Observe)
        ));
        observation_endpoint.await.expect("observation endpoint");

        drop(client);
        drop(observation_tx);
        drop(commander_tx);
        drop(commander_events);
        bus.close();
        switch_thread
            .join()
            .expect("switch thread")
            .expect("switch");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn timed_out_query_is_removed_before_late_reply() {
        let mut bus = EventBus::new();
        let mut commander_events = bus.take_receiver(Endpoint::Commander);
        let observation_events = bus.take_receiver(Endpoint::Observe);
        let observation_tx = bus.sender(Endpoint::Observe);
        let commander_tx = bus.sender(Endpoint::Commander);
        let pending = Arc::new(PendingObservationQueries::default());
        let observation_endpoint = start_observation_endpoint(
            observation_events,
            observation_tx.clone(),
            Arc::clone(&pending),
        );
        let (_, _, switch_thread) = start_switch(&mut bus);
        let client = ObservationClient::new(
            observation_tx.clone(),
            Arc::clone(&pending),
        );

        let error = client
            .fresh_async(Duration::from_millis(25))
            .await
            .expect_err("query must time out");
        assert_eq!(error.code(), zyri::ErrorCode::Timeout);
        let first = commander_events
            .recv_event_until(Duration::from_secs(1))
            .await
            .expect("first observe query");

        let second_client = client.clone();
        let second_query = tokio::spawn(async move {
            second_client.fresh_async(Duration::from_secs(1)).await
        });
        let second = commander_events
            .recv_event_until(Duration::from_secs(1))
            .await
            .expect("second observe query");
        assert_ne!(first.task_id, second.task_id);

        commander_tx.reply_observation(
            first.src,
            first.task_id,
            Ok(empty_snapshot(99)),
        );
        commander_tx.reply_observation(
            second.src,
            second.task_id,
            Ok(empty_snapshot(7)),
        );
        let (_, health) = second_query
            .await
            .expect("second query task")
            .expect("second observation");
        assert_eq!(health.source_events, 7);

        commander_tx.shutdown_to(Endpoint::Observe);
        let stopped = commander_events
            .recv_event_until(Duration::from_secs(1))
            .await
            .expect("observation endpoint stopped");
        assert!(matches!(
            stopped.payload,
            EventPayload::EndpointStopped(Endpoint::Observe)
        ));
        observation_endpoint.await.expect("observation endpoint");

        drop(client);
        drop(observation_tx);
        drop(commander_tx);
        drop(commander_events);
        bus.close();
        switch_thread
            .join()
            .expect("switch thread")
            .expect("switch");
    }

    #[test]
    fn link_interest_includes_profiles_virtual_peers_and_route_targets() {
        let base = BaseInterface {
            name: "veth0".to_owned(),
            kernel_iface_name: "veth0".to_owned(),
            state: InterfaceState::Up,
            ..BaseInterface::default()
        };
        let desired = NetworkState {
            interfaces: Interfaces::from_vec(vec![Interface::Veth(
                VethInterface {
                    base,
                    veth: Some(VethConfig {
                        peer: "veth1".to_owned(),
                    }),
                },
            )]),
            routes: Routes {
                config: Some(vec![RouteEntry {
                    state: None,
                    destination: None,
                    next_hop_interface: Some("eth2".to_owned()),
                    next_hop_address: None,
                    metric: None,
                    table_id: None,
                    route_type: None,
                    source: None,

                    ..Default::default()
                }]),
                running: None,
            },
            ..NetworkState::default()
        };
        let interest =
            link_interest(Some(&desired)).expect("filtered link interest");
        for name in ["veth0", "veth1", "eth2"] {
            assert!(
                interest.contains(&zyri::LinkSelector::Name(name.to_owned())),
                "missing interest for {name}: {interest:?}"
            );
        }
    }
}
