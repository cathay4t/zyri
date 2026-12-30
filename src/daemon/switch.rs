// SPDX-License-Identifier: Apache-2.0

//! Dedicated event switch for daemon endpoints.
//!
//! Every daemon component has one `to_switch` sender clone and one dedicated
//! `from_switch` receiver. The switch thread forwards events by destination.
//! It is a stateless router: task state, retries and policy live in the
//! endpoints.

use std::{
    fmt,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use tokio::sync::{
    Notify,
    mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel},
};
use uuid::{Timestamp, Uuid};
use zyri::{
    DhcpLease4, DhcpLease6, LinkId, LinkSelector, NetworkState,
    ObservationHealth,
};
use zyri_ipc::{Reply, Request};

use crate::access::PeerIdentity;

/// One routable daemon endpoint.
#[repr(usize)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum Endpoint {
    Api = 0,
    Commander = 1,
    Monitor = 2,
    Dhcp4 = 3,
    Dhcp6 = 4,
    Wifi = 5,
    Macsec = 6,
    Ipsec = 7,
    Apply = 8,
    Log = 9,
    Observe = 10,
}

impl Endpoint {
    pub(crate) const COUNT: usize = 11;
    pub(crate) const ALL: [Self; Self::COUNT] = [
        Self::Api,
        Self::Commander,
        Self::Monitor,
        Self::Dhcp4,
        Self::Dhcp6,
        Self::Wifi,
        Self::Macsec,
        Self::Ipsec,
        Self::Apply,
        Self::Log,
        Self::Observe,
    ];

    pub(crate) const fn index(self) -> usize {
        self as usize
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Api => "api",
            Self::Commander => "commander",
            Self::Monitor => "monitor",
            Self::Dhcp4 => "dhcp4",
            Self::Dhcp6 => "dhcp6",
            Self::Wifi => "wifi",
            Self::Macsec => "macsec",
            Self::Ipsec => "ipsec",
            Self::Apply => "apply",
            Self::Observe => "observe",
            Self::Log => "log",
        };
        formatter.write_str(name)
    }
}

/// Unique identity of one concrete event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct EventId(Uuid);

impl EventId {
    pub(crate) fn new() -> Self {
        Self(uuid_v6())
    }

    #[allow(dead_code)]
    pub(crate) const fn nil() -> Self {
        Self(Uuid::nil())
    }

    #[allow(dead_code)]
    pub(crate) const fn is_nil(self) -> bool {
        self.0.is_nil()
    }
}

impl fmt::Display for EventId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

/// Identity of one request/reply conversation or one-way notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct TaskId(Uuid);

impl TaskId {
    pub(crate) fn new() -> Self {
        Self(uuid_v6())
    }

    #[allow(dead_code)]
    pub(crate) const fn nil() -> Self {
        Self(Uuid::nil())
    }

    #[allow(dead_code)]
    pub(crate) const fn is_nil(self) -> bool {
        self.0.is_nil()
    }

    #[allow(dead_code)]
    pub(crate) const fn as_uuid(self) -> Uuid {
        self.0
    }
}

impl fmt::Display for TaskId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

/// Event class used for routing diagnostics and endpoint admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(dead_code)]
pub(crate) enum EventClass {
    Request,
    Reply,
    Progress,
    Notification,
    Log,
    Control,
}

impl fmt::Display for EventClass {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Request => "request",
            Self::Reply => "reply",
            Self::Progress => "progress",
            Self::Notification => "notification",
            Self::Log => "log",
            Self::Control => "control",
        };
        formatter.write_str(name)
    }
}

/// Kind of daemon-level reconciliation hint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReconcileKind {
    Observation,
    #[cfg(test)]
    TaskActivity,
    #[cfg(test)]
    OperationResult,
    #[allow(dead_code)]
    Control,
}

impl ReconcileKind {
    pub(crate) const fn class(self) -> EventClass {
        match self {
            Self::Observation => EventClass::Notification,
            #[cfg(test)]
            Self::TaskActivity => EventClass::Notification,
            #[cfg(test)]
            Self::OperationResult => EventClass::Progress,
            Self::Control => EventClass::Control,
        }
    }
}

/// One control-plane request or reply crossing the switch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ApiEvent {
    /// A client request received by the API endpoint.
    Request {
        request: Request,
        peer: PeerIdentity,
    },
    /// The terminal reply for an API task.
    Reply { reply: Reply },
    /// Fire-and-forget cancellation for an API task.
    Cancel { operation: &'static str },
}

/// Link observation and wait events exchanged with the monitor endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LinkEvent {
    /// The observation snapshot gained a newer generation.
    Observation { generation: u64 },
    /// Wait until a physical link satisfies the link-up predicate.
    WaitUp {
        selector: LinkSelector,
        hold_for: Option<Duration>,
    },
    /// Wait until carrier has been continuously down for `hold_for`.
    WaitDown {
        selector: LinkSelector,
        hold_for: Duration,
    },
    /// The monitor satisfied a registered wait.
    Satisfied {
        link: Option<LinkId>,
        name: String,
        up: bool,
    },
}

/// Scope of one live network-state query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ObserveMode {
    /// Return every interface in the current network namespace.
    Full,
    /// Apply the observer's active reconciliation link filter.
    Reconcile,
}

/// One live snapshot returned by the commander.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ObservationSnapshot {
    pub(crate) state: Box<NetworkState>,
    pub(crate) health: ObservationHealth,
}

/// Live observation requests and observer control messages.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum ObserveEvent {
    /// Query current kernel state through the commander.
    Query { mode: ObserveMode },
    /// Correlated response to [`Self::Query`].
    Reply {
        result: Result<ObservationSnapshot, zyri::Error>,
    },
    /// Update the interface selector used by reconciliation observations.
    SetLinkInterest {
        selectors: Option<Vec<LinkSelector>>,
    },
    /// Pause or resume the long-lived rtnetlink link monitor.
    SetLinkMonitorActive { active: bool },
    /// Pause or resume the long-lived udev event monitor.
    SetUdevMonitorActive { active: bool },
}

/// Desired long-lived DHCPv4 session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Dhcp4SessionSpec {
    pub profile: String,
    pub link: zyri::Interface,
    pub config: zyri::Dhcp4Config,
    /// Resolved base metric for routes learned from this session's leases.
    pub route_metric: u32,
    pub network_key: String,
    pub profile_generation: u64,
    pub generation: u64,
    pub previous_lease: Option<DhcpLease4>,
}

/// DHCPv4 session and lease events.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum Dhcp4Event {
    Sync {
        sessions: Vec<Dhcp4SessionSpec>,
    },
    Release {
        profile: String,
    },
    Query,
    Status(Box<zyri_ipc::Dhcp4Status>),
    SessionStarted {
        profile: String,
        link: LinkId,
    },
    LeaseChanged {
        previous: Option<Box<DhcpLease4>>,
        lease: Box<DhcpLease4>,
    },
    LeaseExpired {
        profile: String,
        link: LinkId,
        lease: Box<DhcpLease4>,
    },
    SessionStopped {
        profile: String,
        link: LinkId,
    },
    Failed {
        profile: String,
        link: LinkId,
        error: zyri::Error,
    },
}

/// Desired long-lived DHCPv6 session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Dhcp6SessionSpec {
    pub profile: String,
    pub link: zyri::Interface,
    pub network_key: String,
    pub profile_generation: u64,
    pub generation: u64,
    pub iaid: u32,
    pub stateless: bool,
    pub request_prefix_delegation: bool,
    pub previous_lease: Option<DhcpLease6>,
}

/// DHCPv6 session and lease events.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum Dhcp6Event {
    Sync {
        sessions: Vec<Dhcp6SessionSpec>,
    },
    Release {
        profile: String,
    },
    Query,
    Status(Box<zyri_ipc::Ipv6Status>),
    SessionStarted {
        profile: String,
        link: LinkId,
    },
    LeaseChanged {
        previous: Option<Box<DhcpLease6>>,
        lease: Box<DhcpLease6>,
    },
    LeaseExpired {
        profile: String,
        link: LinkId,
        lease: Box<DhcpLease6>,
    },
    SessionStopped {
        profile: String,
        link: LinkId,
    },
    Failed {
        profile: String,
        link: LinkId,
        error: zyri::Error,
    },
}

/// Wi-Fi association events and commands handled by the Wi-Fi endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum WifiEvent {
    /// shuli confirmed that its configured state changed.
    Configured,
    /// shuli completed an association.
    LinkUp {
        phy: String,
        profile: String,
        ssid: String,
        network_key: String,
    },
    /// shuli lost an association.
    LinkDown {
        phy: String,
        profile: Option<String>,
        ssid: Option<String>,
    },
    /// shuli reported an association or configuration failure.
    Failed {
        phy: String,
        profile: Option<String>,
        error: zyri::Error,
    },
    /// Query Wi-Fi status for one observed snapshot.
    QueryStatus {
        snapshot: Option<Box<zyri::NetworkState>>,
    },
    /// Scan Wi-Fi interfaces using one observed snapshot.
    QueryScan {
        snapshot: Box<zyri::NetworkState>,
        interface: Option<String>,
        hidden_ssids: Vec<String>,
        dump: bool,
    },
    /// Run one explicit Wi-Fi connect transaction.
    Connect {
        ssid: String,
        password: Option<String>,
        hidden: bool,
        snapshot: Box<zyri::NetworkState>,
    },
    /// Cancel the running connect operation for the event's task.
    Cancel,
    /// Reply to a status or scan command.
    Reply(Result<WifiReply, zyri::Error>),
}

impl WifiEvent {
    /// Returns whether this event is a shuli transition notification.
    pub(crate) const fn is_notification(&self) -> bool {
        matches!(
            self,
            Self::Configured
                | Self::LinkUp { .. }
                | Self::LinkDown { .. }
                | Self::Failed { .. }
        )
    }
}

/// Successful body of a Wi-Fi endpoint query.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum WifiReply {
    Status {
        status: Box<zyri_ipc::WifiStatus>,
        observed: Option<Box<zyri::NetworkState>>,
    },
    Scan {
        results: Vec<zyri_ipc::WifiScanResult>,
        active_ssids: Vec<String>,
    },
}

/// One command handled by the supervised MACsec endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum MacsecEvent {
    /// Reconcile the complete worker set at one desired-state generation.
    Sync {
        generation: u64,
        configs: Vec<zyri_netconf::MacsecInterfaceConfig>,
    },
    /// Query non-secret worker status.
    Status,
    /// Result of a generation-fenced synchronization.
    SyncResult {
        generation: u64,
        result: Result<(), zyri::Error>,
    },
    /// Result of a status query.
    StatusResult(Box<zyri_ipc::MacsecStatus>),
}

/// One command handled by the supervised IPsec endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum IpsecEvent {
    /// Reconcile the complete connection set at one desired-state generation.
    Sync {
        generation: u64,
        configs: Vec<zyri_netconf::IpsecInterfaceConfig>,
    },
    /// Query non-secret connection status.
    Status,
    /// Result of a generation-fenced synchronization.
    SyncResult {
        generation: u64,
        result: Result<(), zyri::Error>,
    },
    /// Result of a status query.
    StatusResult(Box<zyri_ipc::IpsecStatus>),
}

/// Progress or terminal result of one apply operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OperationEvent {
    Progress {
        operation: u64,
        stage: String,
    },
    Completed {
        operation: u64,
        result: Result<(), zyri::Error>,
    },
}

/// Work submitted to the apply executor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ApplyEvent {
    Apply {
        desired: Box<zyri::NetworkState>,
        options: zyri_ipc::ApplyOptions,
    },
    Up {
        name: String,
        snapshot: Box<zyri::NetworkState>,
    },
    Down {
        name: String,
        snapshot: Box<zyri::NetworkState>,
    },
    Cancel,
}

/// Diagnostic line carried by a log event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LogEvent {
    /// Event described by this line, when known.
    pub(crate) for_event_id: Option<EventId>,
    pub(crate) level: log::Level,
    pub(crate) target: String,
    pub(crate) message: String,
}

/// Payload carried by the daemon event switch.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum EventPayload {
    /// Temporary reconciliation hint retained during the migration.
    Reconcile(ReconcileKind),
    Observe(ObserveEvent),
    Api(ApiEvent),
    Link(LinkEvent),
    Dhcp4(Dhcp4Event),
    Dhcp6(Dhcp6Event),
    Wifi(WifiEvent),
    Macsec(MacsecEvent),
    Ipsec(IpsecEvent),
    Operation(OperationEvent),
    Apply(ApplyEvent),
    Log(LogEvent),
    Ping {
        nonce: u64,
    },
    Pong {
        nonce: u64,
    },
    Shutdown,
    /// Confirms that one endpoint finished its shutdown sequence.
    EndpointStopped(Endpoint),
    /// Final internal request to stop the switch after endpoints stopped.
    StopSwitch,
}

/// One event routed by the switch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Event {
    pub(crate) event_id: EventId,
    pub(crate) task_id: TaskId,
    pub(crate) src: Endpoint,
    pub(crate) dst: Endpoint,
    pub(crate) timeout: Option<Duration>,
    pub(crate) generation: u64,
    pub(crate) class: EventClass,
    pub(crate) observed_at: Instant,
    pub(crate) payload: EventPayload,
}

impl EventPayload {
    pub(crate) const fn variant_name(&self) -> &'static str {
        match self {
            Self::Reconcile(_) => "reconcile",
            Self::Observe(_) => "observe",
            Self::Api(_) => "api",
            Self::Link(_) => "link",
            Self::Dhcp4(_) => "dhcp4",
            Self::Dhcp6(_) => "dhcp6",
            Self::Wifi(_) => "wifi",
            Self::Macsec(_) => "macsec",
            Self::Ipsec(_) => "ipsec",
            Self::Operation(_) => "operation",
            Self::Apply(_) => "apply",
            Self::Log(_) => "log",
            Self::Ping { .. } => "ping",
            Self::Pong { .. } => "pong",
            Self::Shutdown => "shutdown",
            Self::EndpointStopped(_) => "endpoint-stopped",
            Self::StopSwitch => "stop-switch",
        }
    }
}

impl Event {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        event_id: EventId,
        task_id: TaskId,
        src: Endpoint,
        dst: Endpoint,
        timeout: Option<Duration>,
        generation: u64,
        class: EventClass,
        payload: EventPayload,
    ) -> Self {
        Self {
            event_id,
            task_id,
            src,
            dst,
            timeout,
            generation,
            class,
            observed_at: Instant::now(),
            payload,
        }
    }

    pub(crate) fn reconcile(
        src: Endpoint,
        dst: Endpoint,
        generation: u64,
        kind: ReconcileKind,
    ) -> Self {
        Self::new(
            EventId::new(),
            TaskId::new(),
            src,
            dst,
            None,
            generation,
            kind.class(),
            EventPayload::Reconcile(kind),
        )
    }

    pub(crate) fn api_request(
        src: Endpoint,
        dst: Endpoint,
        task_id: TaskId,
        generation: u64,
        timeout: Duration,
        request: Request,
        peer: PeerIdentity,
    ) -> Self {
        Self::new(
            EventId::new(),
            task_id,
            src,
            dst,
            Some(timeout),
            generation,
            EventClass::Request,
            EventPayload::Api(ApiEvent::Request { request, peer }),
        )
    }

    pub(crate) fn api_reply(
        src: Endpoint,
        dst: Endpoint,
        task_id: TaskId,
        generation: u64,
        reply: Reply,
    ) -> Self {
        Self::new(
            EventId::new(),
            task_id,
            src,
            dst,
            None,
            generation,
            EventClass::Reply,
            EventPayload::Api(ApiEvent::Reply { reply }),
        )
    }

    pub(crate) fn api_cancel(
        src: Endpoint,
        dst: Endpoint,
        task_id: TaskId,
        operation: &'static str,
    ) -> Self {
        Self::new(
            EventId::new(),
            task_id,
            src,
            dst,
            None,
            0,
            EventClass::Notification,
            EventPayload::Api(ApiEvent::Cancel { operation }),
        )
    }

    pub(crate) fn link_event(
        src: Endpoint,
        dst: Endpoint,
        task_id: TaskId,
        generation: u64,
        class: EventClass,
        payload: LinkEvent,
    ) -> Self {
        Self::new(
            EventId::new(),
            task_id,
            src,
            dst,
            None,
            generation,
            class,
            EventPayload::Link(payload),
        )
    }

    pub(crate) fn log(
        src: Endpoint,
        dst: Endpoint,
        task_id: TaskId,
        generation: u64,
        payload: LogEvent,
    ) -> Self {
        Self::new(
            EventId::new(),
            task_id,
            src,
            dst,
            None,
            generation,
            EventClass::Log,
            EventPayload::Log(payload),
        )
    }
}

/// One endpoint's two switch-channel ends.
pub(crate) struct EndpointPort {
    pub(crate) tx: UnboundedSender<Event>,
    pub(crate) rx: UnboundedReceiver<Event>,
}

/// Counters exposed through daemon status.
#[derive(Debug, Default)]
pub(crate) struct SwitchCounters {
    received: AtomicU64,
    routed: AtomicU64,
    fatal: AtomicU64,
    disconnected: AtomicU64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct SwitchStatus {
    pub(crate) received: u64,
    pub(crate) routed: u64,
    pub(crate) fatal: u64,
    pub(crate) disconnected: u64,
}

impl SwitchCounters {
    pub(crate) fn record_received(&self) {
        self.received.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_routed(&self) {
        self.routed.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_fatal(&self) {
        self.fatal.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_disconnected(&self) {
        self.disconnected.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn snapshot(&self) -> SwitchStatus {
        SwitchStatus {
            received: self.received.load(Ordering::Relaxed),
            routed: self.routed.load(Ordering::Relaxed),
            fatal: self.fatal.load(Ordering::Relaxed),
            disconnected: self.disconnected.load(Ordering::Relaxed),
        }
    }
}

/// Static switch router.
pub(crate) struct Switch {
    ingress: UnboundedReceiver<Event>,
    egress: [Option<UnboundedSender<Event>>; Endpoint::COUNT],
    counters: Arc<SwitchCounters>,
    shutting_down: Arc<AtomicBool>,
}

/// Build the static endpoint table and return the switch plus every port.
pub(crate) fn switch(
    endpoints: &[Endpoint],
    shutting_down: Arc<AtomicBool>,
) -> (
    Switch,
    [Option<EndpointPort>; Endpoint::COUNT],
    Arc<SwitchCounters>,
) {
    let (ingress_tx, ingress_rx) = unbounded_channel();
    let counters = Arc::new(SwitchCounters::default());
    let mut egress = std::array::from_fn(|_| None);
    let mut ports = std::array::from_fn(|_| None);
    for endpoint in endpoints {
        let (tx, rx) = unbounded_channel();
        egress[endpoint.index()] = Some(tx.clone());
        ports[endpoint.index()] = Some(EndpointPort {
            tx: ingress_tx.clone(),
            rx,
        });
    }
    (
        Switch {
            ingress: ingress_rx,
            egress,
            counters: Arc::clone(&counters),
            shutting_down,
        },
        ports,
        counters,
    )
}

impl Switch {
    /// Runs the switch until the shared ingress closes or routing fails.
    ///
    /// Shutdown events are routed like any other control event. The switch
    /// itself stops only after every sender is dropped, so endpoints can
    /// continue to publish terminal events during shutdown. Routing failure is
    /// fatal: the switch marks the daemon stop flag and wakes the accept loop
    /// before returning the error.
    pub(crate) fn run(
        mut self,
        stop: Arc<AtomicBool>,
        stop_notify: Arc<Notify>,
    ) -> Result<(), crate::switch::SwitchError> {
        while let Some(event) = self.ingress.blocking_recv() {
            self.counters.record_received();
            if matches!(event.payload, EventPayload::StopSwitch) {
                break;
            }
            // Events are routed by value. Do not wrap them in `Arc` just to
            // keep a copy for diagnostics; a failed send returns the event.
            let Some(destination) = self.egress[event.dst.index()].as_ref()
            else {
                self.counters.record_fatal();
                stop.store(true, Ordering::Release);
                stop_notify.notify_one();
                return Err(SwitchError::UnknownDestination {
                    event_id: event.event_id,
                    destination: event.dst,
                });
            };
            match destination.send(event) {
                Ok(()) => {
                    self.counters.record_routed();
                }
                Err(error) => {
                    let event = error.0;
                    if self.shutting_down.load(Ordering::Acquire) {
                        // Endpoints stop in parallel during shutdown. Any
                        // event routed after its destination stopped is no
                        // longer actionable and must not abort the daemon.
                        log::debug!(
                            target: "zyrid",
                            "dropping event {} from {} to {} during \
                             shutdown: destination stopped",
                            event.event_id,
                            event.src,
                            event.dst
                        );
                        continue;
                    }
                    if event.dst == Endpoint::Commander
                        && matches!(
                            event.payload,
                            EventPayload::EndpointStopped(_)
                        )
                    {
                        // An endpoint may finish shutting down after the
                        // commander has already stopped waiting. A late stop
                        // acknowledgement is not a routing fault.
                        log::debug!(
                            target: "zyrid",
                            "dropping late endpoint-stop event {} from {}: \
                             commander is already stopped",
                            event.event_id,
                            event.src
                        );
                        continue;
                    }
                    self.counters.record_fatal();
                    stop.store(true, Ordering::Release);
                    stop_notify.notify_one();
                    log::error!(
                        target: "zyrid",
                        "event switch destination {} disconnected: event {} \
                         from {} class {} payload {}",
                        event.dst,
                        event.event_id,
                        event.src,
                        event.class,
                        event.payload.variant_name()
                    );
                    return Err(SwitchError::DisconnectedDestination {
                        event_id: event.event_id,
                        source: event.src,
                        destination: event.dst,
                        payload: event.payload.variant_name(),
                    });
                }
            }
        }
        self.counters.record_disconnected();
        Ok(())
    }
}

/// Fatal switch routing failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SwitchError {
    UnknownDestination {
        event_id: EventId,
        destination: Endpoint,
    },
    DisconnectedDestination {
        event_id: EventId,
        source: Endpoint,
        destination: Endpoint,
        payload: &'static str,
    },
}

impl fmt::Display for SwitchError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownDestination {
                event_id,
                destination,
            } => write!(
                formatter,
                "event {event_id} has unregistered destination {destination}"
            ),
            Self::DisconnectedDestination {
                event_id,
                source,
                destination,
                payload,
            } => write!(
                formatter,
                "event {event_id} from {source} to {destination} ({payload}) \
                 is disconnected"
            ),
        }
    }
}

impl std::error::Error for SwitchError {}

fn node_id() -> [u8; 6] {
    static NODE_ID: OnceLock<[u8; 6]> = OnceLock::new();
    *NODE_ID.get_or_init(|| {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let mix = (now as u64) ^ ((u64::from(std::process::id())) << 32);
        let bytes = mix.to_be_bytes();
        [bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]]
    })
}

fn uuid_v6() -> Uuid {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let counter = COUNTER.fetch_add(1, Ordering::Relaxed) & 0x3fff;
    let timestamp = Timestamp::from_unix_time(
        now.as_secs(),
        now.subsec_nanos(),
        u128::from(counter),
        14,
    );
    Uuid::new_v6(timestamp, &node_id())
}

/// Test-only allocation counter to make identity tests meaningful without
/// depending on UUID randomness.
#[cfg(test)]
pub(crate) fn uuid_version(id: EventId) -> Option<usize> {
    id.0.get_version_num().into()
}

#[cfg(test)]
pub(crate) fn task_uuid_version(id: TaskId) -> Option<usize> {
    id.0.get_version_num().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_ports() -> (
        Switch,
        UnboundedSender<Event>,
        UnboundedReceiver<Event>,
        Arc<SwitchCounters>,
    ) {
        let (switch, mut ports, counters) = switch(
            &[Endpoint::Commander, Endpoint::Api],
            Arc::new(AtomicBool::new(false)),
        );
        let ingress = ports[Endpoint::Api.index()]
            .as_ref()
            .expect("API port")
            .tx
            .clone();
        let commander = ports
            .get_mut(Endpoint::Commander.index())
            .and_then(Option::take)
            .expect("commander port")
            .rx;
        (switch, ingress, commander, counters)
    }

    #[test]
    fn uuidv6_and_nil_identities() {
        let event = EventId::new();
        let task = TaskId::new();
        assert_eq!(uuid_version(event), Some(6));
        assert_eq!(task_uuid_version(task), Some(6));
        assert!(!event.is_nil());
        assert!(!task.is_nil());
        assert!(EventId::nil().is_nil());
        assert!(TaskId::nil().is_nil());
    }

    #[test]
    fn endpoint_table_is_dense_and_indexed_by_variant() {
        assert_eq!(Endpoint::ALL.len(), Endpoint::COUNT);
        for (index, endpoint) in Endpoint::ALL.into_iter().enumerate() {
            assert_eq!(endpoint.index(), index);
        }
    }

    #[test]
    fn switch_routes_shared_ingress_by_destination() {
        let (switch, ingress, mut commander, counters) = test_ports();
        let event = Event::new(
            EventId::new(),
            TaskId::new(),
            Endpoint::Api,
            Endpoint::Commander,
            None,
            1,
            EventClass::Request,
            EventPayload::Ping { nonce: 7 },
        );
        let expected = event.clone();
        ingress.send(event).expect("send");
        drop(ingress);
        let stop = Arc::new(AtomicBool::new(false));
        let notify = Arc::new(Notify::new());
        let handle = std::thread::spawn(move || switch.run(stop, notify));
        let received = commander.blocking_recv().expect("routed event");
        assert_eq!(received, expected);
        assert!(handle.join().expect("switch").is_ok());
        assert_eq!(counters.snapshot().routed, 1);
    }

    #[test]
    fn unknown_destination_is_fatal() {
        let (switch, ingress, _commander, counters) = test_ports();
        let event = Event::new(
            EventId::new(),
            TaskId::new(),
            Endpoint::Api,
            Endpoint::Log,
            None,
            1,
            EventClass::Log,
            EventPayload::Shutdown,
        );
        ingress.send(event).expect("send");
        drop(ingress);
        let stop = Arc::new(AtomicBool::new(false));
        let notify = Arc::new(Notify::new());
        let result = switch.run(Arc::clone(&stop), notify);
        assert!(matches!(
            result,
            Err(SwitchError::UnknownDestination { .. })
        ));
        assert!(stop.load(Ordering::Acquire));
        assert_eq!(counters.snapshot().fatal, 1);
    }

    #[test]
    fn stop_switch_stops_the_router_while_senders_remain() {
        let (switch, ingress, _commander, _counters) = test_ports();
        let stop = Arc::new(AtomicBool::new(false));
        let notify = Arc::new(Notify::new());
        let handle = std::thread::spawn(move || switch.run(stop, notify));
        ingress
            .send(Event::new(
                EventId::new(),
                TaskId::new(),
                Endpoint::Api,
                Endpoint::Log,
                None,
                0,
                EventClass::Control,
                EventPayload::StopSwitch,
            ))
            .expect("send stop");
        handle.join().expect("switch").expect("switch");
    }

    #[test]
    fn stop_switch_drains_earlier_events_first() {
        let (switch, ingress, mut commander, _counters) = test_ports();
        let stop = Arc::new(AtomicBool::new(false));
        let notify = Arc::new(Notify::new());
        let handle = std::thread::spawn(move || switch.run(stop, notify));
        ingress
            .send(Event::new(
                EventId::new(),
                TaskId::new(),
                Endpoint::Api,
                Endpoint::Commander,
                None,
                8,
                EventClass::Notification,
                EventPayload::Ping { nonce: 42 },
            ))
            .expect("send normal event");
        ingress
            .send(Event::new(
                EventId::new(),
                TaskId::new(),
                Endpoint::Api,
                Endpoint::Log,
                None,
                0,
                EventClass::Control,
                EventPayload::StopSwitch,
            ))
            .expect("send stop");
        let event = commander.blocking_recv().expect("earlier event");
        assert!(matches!(event.payload, EventPayload::Ping { nonce: 42 }));
        assert!(commander.blocking_recv().is_none());
        handle.join().expect("switch").expect("switch");
    }

    #[test]
    fn disconnected_destination_recovers_the_event_for_diagnostics() {
        let (switch, mut ports, counters) = switch(
            &[Endpoint::Api, Endpoint::Commander],
            Arc::new(AtomicBool::new(false)),
        );
        let ingress = ports[Endpoint::Api.index()]
            .as_ref()
            .expect("API port")
            .tx
            .clone();
        drop(
            ports[Endpoint::Commander.index()]
                .take()
                .expect("commander port"),
        );
        let event_id = EventId::new();
        ingress
            .send(Event::new(
                event_id,
                TaskId::new(),
                Endpoint::Api,
                Endpoint::Commander,
                None,
                13,
                EventClass::Notification,
                EventPayload::Ping { nonce: 1 },
            ))
            .expect("send");
        let stop = Arc::new(AtomicBool::new(false));
        let notify = Arc::new(Notify::new());
        let error = switch.run(stop, notify).expect_err("closed destination");
        assert_eq!(
            error,
            SwitchError::DisconnectedDestination {
                event_id,
                source: Endpoint::Api,
                destination: Endpoint::Commander,
                payload: "ping",
            }
        );
        assert_eq!(counters.snapshot().fatal, 1);
    }

    #[test]
    fn late_endpoint_stop_to_a_stopped_commander_is_ignored() {
        let (switch, mut ports, counters) = switch(
            &[Endpoint::Api, Endpoint::Commander],
            Arc::new(AtomicBool::new(false)),
        );
        let ingress = ports[Endpoint::Api.index()]
            .as_ref()
            .expect("API port")
            .tx
            .clone();
        drop(
            ports[Endpoint::Commander.index()]
                .take()
                .expect("commander port"),
        );
        ingress
            .send(Event::new(
                EventId::new(),
                TaskId::new(),
                Endpoint::Api,
                Endpoint::Commander,
                None,
                0,
                EventClass::Control,
                EventPayload::EndpointStopped(Endpoint::Wifi),
            ))
            .expect("send");
        drop(ingress);
        drop(ports);
        let stop = Arc::new(AtomicBool::new(false));
        let notify = Arc::new(Notify::new());
        switch.run(stop, notify).expect("late stop acknowledgement");
        assert_eq!(counters.snapshot().fatal, 0);
    }

    #[test]
    fn late_events_during_shutdown_are_ignored() {
        let shutting_down = Arc::new(AtomicBool::new(true));
        let (switch, mut ports, counters) = switch(
            &[Endpoint::Commander, Endpoint::Observe],
            Arc::clone(&shutting_down),
        );
        let ingress = ports[Endpoint::Commander.index()]
            .as_ref()
            .expect("commander port")
            .tx
            .clone();
        drop(
            ports[Endpoint::Observe.index()]
                .take()
                .expect("observe port"),
        );
        ingress
            .send(Event::new(
                EventId::new(),
                TaskId::new(),
                Endpoint::Commander,
                Endpoint::Observe,
                None,
                0,
                EventClass::Notification,
                EventPayload::Observe(ObserveEvent::Query {
                    mode: ObserveMode::Full,
                }),
            ))
            .expect("send");
        drop(ingress);
        drop(ports);
        let stop = Arc::new(AtomicBool::new(false));
        let notify = Arc::new(Notify::new());
        switch.run(stop, notify).expect("shutdown event");
        assert_eq!(counters.snapshot().fatal, 0);
    }

    #[test]
    fn unbounded_switch_queues_many_events_without_blocking() {
        let (switch, ingress, mut commander, counters) = test_ports();
        let stop = Arc::new(AtomicBool::new(false));
        let notify = Arc::new(Notify::new());
        let handle = std::thread::spawn(move || switch.run(stop, notify));
        for nonce in 0..10_000 {
            ingress
                .send(Event::new(
                    EventId::new(),
                    TaskId::new(),
                    Endpoint::Api,
                    Endpoint::Commander,
                    None,
                    nonce,
                    EventClass::Notification,
                    EventPayload::Ping { nonce },
                ))
                .expect("send");
        }
        drop(ingress);
        let mut received = 0;
        while let Some(event) = commander.blocking_recv() {
            assert_eq!(event.dst, Endpoint::Commander);
            received += 1;
        }
        assert!(handle.join().expect("switch").is_ok());
        assert_eq!(received, 10_000);
        assert_eq!(counters.snapshot().routed, 10_000);
    }
}
