// SPDX-License-Identifier: Apache-2.0

use std::{
    io::{ErrorKind, Read, Write},
    net::{
        IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream,
        UdpSocket,
    },
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc::{self, SyncSender, TrySendError},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use zyri_model::{
    DnsCacheDesired, DnsCacheStatus, DnsGroupStatus, DnsUpstreamStatus, Error,
    ErrorCode, ErrorContext, IpFamily, ObservedSnapshot, Retryability,
    RoutePathStatus,
};

use crate::{
    cache::{CacheInsert, CacheKey, CacheStore},
    codec::{
        DNS_RCODE_SERVFAIL, Query, append_edns_ack, error_response,
        parse_query, parse_response, response_matches_query, rewrite_cached,
        truncated_response,
    },
    group::{GroupTable, Upstream},
    route::{DnsEnvironment, RoutePath},
    upstream,
};

const UDP_WORKER_COUNT: usize = 4;
const UDP_QUEUE_CAPACITY: usize = 256;
const MAX_TCP_CONNECTIONS: usize = 32;
const DEFAULT_UPSTREAM_TIMEOUT: Duration = Duration::from_millis(800);
const DEFAULT_QUERY_TIMEOUT: Duration = Duration::from_secs(4);
const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(20);
const RECEIVE_POLL_INTERVAL: Duration = Duration::from_millis(10);
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_CACHE_TTL_SECONDS: u32 = 86_400;
const MAX_UPSTREAM_BACKOFF: Duration = Duration::from_secs(30);
const TCP_ACCEPT_BACKLOG: i32 = 128;
const MAX_UDP_QUERY_BYTES: usize = 4096;

/// Runtime timing and capacity overrides for the DNS cache server.
#[derive(Debug, Clone)]
pub struct DnsServerOptions {
    /// Overrides the configured UDP bind address, mainly for tests.
    pub udp_bind: Option<SocketAddr>,
    /// Overrides the configured TCP bind address, mainly for tests.
    pub tcp_bind: Option<SocketAddr>,
    pub upstream_timeout: Duration,
    pub query_timeout: Duration,
    pub udp_workers: usize,
    pub max_tcp_connections: usize,
}

impl Default for DnsServerOptions {
    fn default() -> Self {
        Self {
            udp_bind: None,
            tcp_bind: None,
            upstream_timeout: DEFAULT_UPSTREAM_TIMEOUT,
            query_timeout: DEFAULT_QUERY_TIMEOUT,
            udp_workers: UDP_WORKER_COUNT,
            max_tcp_connections: MAX_TCP_CONNECTIONS,
        }
    }
}

/// Embedded UDP/TCP caching DNS server.
pub struct DnsServer {
    shared: Arc<Shared>,
    threads: Mutex<Vec<JoinHandle<()>>>,
    connections: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl std::fmt::Debug for DnsServer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DnsServer")
            .field("udp", &self.shared.udp_address)
            .field("tcp", &self.shared.tcp_address)
            .finish()
    }
}

impl DnsServer {
    /// Validates, binds, and starts the cache server.
    pub fn start(
        desired: &DnsCacheDesired,
        environment: Arc<dyn DnsEnvironment>,
        observed: Option<ObservedSnapshot>,
    ) -> Result<Self, Error> {
        Self::start_with_options(
            desired,
            environment,
            observed,
            DnsServerOptions::default(),
        )
    }

    /// Starts the cache server with explicit runtime overrides.
    pub fn start_with_options(
        desired: &DnsCacheDesired,
        environment: Arc<dyn DnsEnvironment>,
        observed: Option<ObservedSnapshot>,
        options: DnsServerOptions,
    ) -> Result<Self, Error> {
        desired.validate()?;
        if options.udp_workers == 0 || options.max_tcp_connections == 0 {
            return Err(invalid(
                "DNS server worker and connection limits must be positive",
            ));
        }
        if options.upstream_timeout.is_zero() || options.query_timeout.is_zero()
        {
            return Err(invalid(
                "DNS server upstream and query timeouts must be positive",
            ));
        }
        let udp_bind = options.udp_bind.unwrap_or(desired.udp_bind);
        let tcp_bind = options.tcp_bind.unwrap_or(desired.effective_tcp_bind());
        let udp = bind_udp(udp_bind)?;
        let tcp = bind_tcp(tcp_bind)?;
        let udp_address = udp.local_addr().map_err(|error| {
            Error::from_io("read DNS UDP listener address", &error)
        })?;
        let tcp_address = tcp.local_addr().map_err(|error| {
            Error::from_io("read DNS TCP listener address", &error)
        })?;
        let groups = GroupTable::new(desired);
        let group_states = (0..groups.groups().len())
            .map(|index| GroupRuntime {
                path_generation: 1,
                dirty: true,
                upstreams: groups.groups()[index]
                    .upstreams
                    .iter()
                    .map(|_| UpstreamRuntime::default())
                    .collect(),
            })
            .collect();
        let shared = Arc::new(Shared {
            groups,
            environment,
            state: Mutex::new(State {
                cache: CacheStore::new(desired.max_entries, desired.max_bytes),
                groups: group_states,
                hits: 0,
                misses: 0,
                upstream_failures: 0,
                dropped_requests: 0,
            }),
            observed: RwLock::new(observed.map(Arc::new)),
            stop: AtomicBool::new(false),
            udp,
            udp_address,
            tcp_address,
            options,
            last_error: Mutex::new(None),
        });
        reconcile_shared(&shared, shared.observed_snapshot().as_deref());
        let mut threads = Vec::new();
        let connections = Arc::new(Mutex::new(Vec::new()));

        let (sender, receiver) = mpsc::sync_channel(UDP_QUEUE_CAPACITY);
        let receiver = Arc::new(Mutex::new(receiver));
        push_thread(
            &mut threads,
            &shared,
            spawn_named("zyri-dns-udp", {
                let shared = Arc::clone(&shared);
                move || udp_listener(&shared, sender)
            }),
        )?;
        for index in 0..shared.options.udp_workers {
            push_thread(
                &mut threads,
                &shared,
                spawn_named(format!("zyri-dns-udp-{index}"), {
                    let shared = Arc::clone(&shared);
                    let receiver = Arc::clone(&receiver);
                    move || udp_worker(&shared, &receiver)
                }),
            )?;
        }
        push_thread(
            &mut threads,
            &shared,
            spawn_named("zyri-dns-tcp", {
                let shared = Arc::clone(&shared);
                let connections = Arc::clone(&connections);
                move || tcp_listener(&shared, tcp, &connections)
            }),
        )?;

        Ok(Self {
            shared,
            threads: Mutex::new(threads),
            connections,
        })
    }

    /// Updates the observed snapshot and group path generations.
    pub fn reconcile(&self, observed: Option<&ObservedSnapshot>) {
        reconcile_shared(&self.shared, observed);
    }

    /// Returns the bound UDP and TCP listener addresses.
    #[must_use]
    pub fn bound_addresses(&self) -> (SocketAddr, SocketAddr) {
        (self.shared.udp_address, self.shared.tcp_address)
    }

    /// Returns cache listener addresses suitable for `resolv.conf`.
    #[must_use]
    pub fn resolver_bind_addresses(&self) -> Vec<IpAddr> {
        resolver_bind_addresses(self.shared.udp_address)
    }

    /// Returns non-secret cache status.
    #[must_use]
    pub fn status(&self) -> DnsCacheStatus {
        let state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        let unix_now = unix_time_ms();
        let group_counts = state.cache.group_counts();
        let groups = self
            .shared
            .groups
            .groups()
            .iter()
            .zip(state.groups.iter())
            .map(|(group, runtime)| DnsGroupStatus {
                id: group.id.clone(),
                domains: group
                    .domains
                    .iter()
                    .map(crate::codec::Name::as_key)
                    .collect(),
                path_generation: runtime.path_generation,
                dirty: runtime.dirty,
                entries: group_counts.get(&group.id).copied().unwrap_or(0),
                upstreams: group
                    .upstreams
                    .iter()
                    .zip(runtime.upstreams.iter())
                    .map(|(upstream, runtime)| DnsUpstreamStatus {
                        address: upstream.address,
                        port: upstream.port,
                        interface: upstream.interface.clone(),
                        mark: upstream.mark,
                        path: runtime.path.as_ref().map(route_path_status),
                        failure_count: runtime.failure_count,
                        retry_after_unix_ms: runtime.retry_after.map(|retry| {
                            unix_now.saturating_add(
                                retry.saturating_duration_since(now).as_millis()
                                    as u64,
                            )
                        }),
                        error: runtime.error.clone(),
                    })
                    .collect(),
            })
            .collect();
        DnsCacheStatus {
            enabled: true,
            udp_bind: Some(self.shared.udp_address),
            tcp_bind: Some(self.shared.tcp_address),
            max_entries: state.cache.max_entries(),
            max_bytes: state.cache.max_bytes(),
            entries: state.cache.len(),
            bytes: state.cache.bytes(),
            hits: state.hits,
            misses: state.misses,
            evictions: state.cache.evictions(),
            insertions: state.cache.insertions(),
            upstream_failures: state.upstream_failures,
            dropped_requests: state.dropped_requests,
            groups,
            error: self
                .shared
                .last_error
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
        }
    }

    /// Stops all listeners and worker threads.
    pub fn shutdown(self) {
        self.shared.stop.store(true, Ordering::Release);
        {
            let mut threads = self
                .threads
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for thread in threads.drain(..) {
                let _ = thread.join();
            }
        }
        let mut connections = self
            .connections
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .drain(..)
            .collect::<Vec<_>>();
        for thread in connections.drain(..) {
            let _ = thread.join();
        }
    }
}

impl Drop for DnsServer {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Release);
    }
}

struct Shared {
    groups: GroupTable,
    environment: Arc<dyn DnsEnvironment>,
    state: Mutex<State>,
    observed: RwLock<Option<Arc<ObservedSnapshot>>>,
    stop: AtomicBool,
    udp: UdpSocket,
    udp_address: SocketAddr,
    tcp_address: SocketAddr,
    options: DnsServerOptions,
    last_error: Mutex<Option<Error>>,
}

impl Shared {
    fn observed_snapshot(&self) -> Option<Arc<ObservedSnapshot>> {
        self.observed
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

struct State {
    cache: CacheStore,
    groups: Vec<GroupRuntime>,
    hits: u64,
    misses: u64,
    upstream_failures: u64,
    dropped_requests: u64,
}

struct GroupRuntime {
    path_generation: u64,
    dirty: bool,
    upstreams: Vec<UpstreamRuntime>,
}

#[derive(Default)]
struct UpstreamRuntime {
    path: Option<RoutePath>,
    failure_count: u32,
    retry_after: Option<Instant>,
    error: Option<Error>,
}

struct UdpJob {
    packet: Vec<u8>,
    peer: SocketAddr,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Transport {
    Udp,
    Tcp,
}

fn spawn_named(
    name: impl Into<String>,
    task: impl FnOnce() + Send + 'static,
) -> Result<JoinHandle<()>, Error> {
    thread::Builder::new()
        .name(name.into())
        .spawn(task)
        .map_err(|error| Error::from_io("spawn DNS cache thread", &error))
}

fn push_thread(
    threads: &mut Vec<JoinHandle<()>>,
    shared: &Arc<Shared>,
    result: Result<JoinHandle<()>, Error>,
) -> Result<(), Error> {
    match result {
        Ok(thread) => {
            threads.push(thread);
            Ok(())
        }
        Err(error) => {
            shared.stop.store(true, Ordering::Release);
            for thread in threads.drain(..) {
                let _ = thread.join();
            }
            Err(error)
        }
    }
}

fn udp_listener(shared: &Arc<Shared>, sender: SyncSender<UdpJob>) {
    let mut buffer = vec![0_u8; 65_535];
    while !shared.stop.load(Ordering::Acquire) {
        match shared.udp.recv_from(&mut buffer) {
            Ok((length, peer)) => {
                if length > MAX_UDP_QUERY_BYTES {
                    let mut state = shared
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    state.dropped_requests =
                        state.dropped_requests.saturating_add(1);
                    continue;
                }
                let packet = buffer[..length].to_vec();
                match sender.try_send(UdpJob { packet, peer }) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_)) => {
                        let mut state = shared
                            .state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        state.dropped_requests =
                            state.dropped_requests.saturating_add(1);
                    }
                    Err(TrySendError::Disconnected(_)) => break,
                }
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                thread::sleep(RECEIVE_POLL_INTERVAL);
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => {
                record_fatal(shared, "receive DNS UDP datagram", &error);
                thread::sleep(RECEIVE_POLL_INTERVAL);
            }
        }
    }
}

fn udp_worker(
    shared: &Arc<Shared>,
    receiver: &Arc<Mutex<mpsc::Receiver<UdpJob>>>,
) {
    loop {
        let job = {
            let receiver = receiver
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            receiver.recv()
        };
        let Ok(job) = job else {
            return;
        };
        let _ = catch_unwind(AssertUnwindSafe(|| {
            if let Some(response) =
                process_query(shared, &job.packet, Transport::Udp)
            {
                let _ = shared.udp.send_to(&response, job.peer);
            }
        }));
    }
}

fn tcp_listener(
    shared: &Arc<Shared>,
    listener: TcpListener,
    connections: &Arc<Mutex<Vec<JoinHandle<()>>>>,
) {
    let active = Arc::new(AtomicUsize::new(0));
    while !shared.stop.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _peer)) => {
                if !try_acquire(&active, shared.options.max_tcp_connections) {
                    drop(stream);
                    continue;
                }
                let guard = ConnectionGuard {
                    active: Arc::clone(&active),
                };
                let worker_shared = Arc::clone(shared);
                let handle = thread::Builder::new()
                    .name("zyri-dns-tcp-conn".to_owned())
                    .spawn(move || {
                        let _guard = guard;
                        let _ = catch_unwind(AssertUnwindSafe(|| {
                            handle_connection(&worker_shared, stream);
                        }));
                    });
                match handle {
                    Ok(handle) => {
                        let mut connections = connections
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        connections.retain(|thread| !thread.is_finished());
                        connections.push(handle);
                    }
                    Err(error) => {
                        record_fatal(
                            shared,
                            "spawn DNS TCP connection",
                            &error,
                        );
                    }
                }
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                thread::sleep(ACCEPT_POLL_INTERVAL);
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => {
                record_fatal(shared, "accept DNS TCP connection", &error);
                thread::sleep(ACCEPT_POLL_INTERVAL);
            }
        }
    }
}

struct ConnectionGuard {
    active: Arc<AtomicUsize>,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

// The non-deprecated `try_update` spelling is newer than the project MSRV.
#[allow(deprecated)]
fn try_acquire(active: &AtomicUsize, maximum: usize) -> bool {
    active
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
            (current < maximum).then_some(current + 1)
        })
        .is_ok()
}

fn handle_connection(shared: &Arc<Shared>, mut stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(TCP_IDLE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(TCP_IDLE_TIMEOUT));
    loop {
        if shared.stop.load(Ordering::Acquire) {
            return;
        }
        let mut length = [0_u8; 2];
        match stream.read_exact(&mut length) {
            Ok(()) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::UnexpectedEof
                        | ErrorKind::ConnectionReset
                        | ErrorKind::ConnectionAborted
                        | ErrorKind::BrokenPipe
                        | ErrorKind::TimedOut
                        | ErrorKind::WouldBlock
                ) =>
            {
                return;
            }
            Err(_) => return,
        }
        let length = usize::from(u16::from_be_bytes(length));
        if length == 0 {
            return;
        }
        let mut packet = vec![0_u8; length];
        if stream.read_exact(&mut packet).is_err() {
            return;
        }
        let Some(response) = process_query(shared, &packet, Transport::Tcp)
        else {
            return;
        };
        let Ok(length) = u16::try_from(response.len()) else {
            return;
        };
        if stream.write_all(&length.to_be_bytes()).is_err()
            || stream.write_all(&response).is_err()
        {
            return;
        }
    }
}

fn process_query(
    shared: &Arc<Shared>,
    packet: &[u8],
    transport: Transport,
) -> Option<Vec<u8>> {
    let query = parse_query(packet).ok()?;
    let group_index = shared.groups.select_index(&query.name);
    let key = CacheKey::from_query(&query);
    let now = Instant::now();
    let (group_id, generation) = {
        let mut state = shared
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let runtime = &state.groups[group_index];
        let group_id = shared.groups.groups()[group_index].id.clone();
        let generation = runtime.path_generation;
        if query.cacheable
            && !runtime.dirty
            && let Some(hit) = state.cache.get(&key, &group_id, generation, now)
        {
            state.hits = state.hits.saturating_add(1);
            let mut response = rewrite_cached(
                &hit.stored,
                &hit.ttl_offsets,
                &query,
                hit.elapsed_seconds,
            );
            append_edns_ack(&mut response, &query);
            return Some(limit_for_transport(
                response, &query, packet, transport,
            ));
        }
        state.misses = state.misses.saturating_add(1);
        if state.misses % 1024 == 1 {
            state.cache.gc(now);
        }
        (group_id, generation)
    };

    let observed = shared.observed_snapshot();
    let response = match exchange_group(
        shared,
        group_index,
        &query,
        packet,
        observed.as_deref(),
    ) {
        Ok(response) => response,
        Err(_) => error_response(&query, DNS_RCODE_SERVFAIL),
    };
    if query.cacheable
        && let Ok(parsed) = parse_response(&response)
        && !parsed.truncated
        && response_matches_query(&parsed, &query)
        && let Some(ttl) = parsed.cache_ttl()
        && ttl > 0
    {
        let stored = parsed.without_opt(&response);
        if let Ok(stored_response) = parse_response(&stored) {
            let mut state = shared
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let runtime = &state.groups[group_index];
            if !runtime.dirty && runtime.path_generation == generation {
                state.cache.insert(CacheInsert {
                    key,
                    group: &group_id,
                    generation,
                    stored,
                    ttl_offsets: stored_response.ttl_offsets(),
                    ttl: ttl.min(MAX_CACHE_TTL_SECONDS),
                    now: Instant::now(),
                });
            }
        }
    }
    Some(limit_for_transport(response, &query, packet, transport))
}

fn limit_for_transport(
    mut response: Vec<u8>,
    query: &Query,
    original: &[u8],
    transport: Transport,
) -> Vec<u8> {
    if transport == Transport::Udp && response.len() > query.udp_payload_size()
    {
        response = truncated_response(query, original);
    }
    response
}

fn exchange_group(
    shared: &Arc<Shared>,
    group_index: usize,
    query: &Query,
    packet: &[u8],
    observed: Option<&ObservedSnapshot>,
) -> Result<Vec<u8>, Error> {
    let group = shared.groups.groups()[group_index].clone();
    let deadline = Instant::now() + shared.options.query_timeout;
    let mut last_error = None;
    let mut last_response = None;
    for (index, upstream) in group.upstreams.iter().enumerate() {
        let now = Instant::now();
        let remaining = deadline.saturating_duration_since(now);
        if remaining.is_zero() {
            last_error = Some(timeout_error(&group.id));
            break;
        }
        if upstream_in_backoff(shared, group_index, index, now) {
            last_error = Some(backoff_error(&group.id));
            continue;
        }
        let interface = upstream.interface.as_ref().and_then(|profile| {
            shared.environment.resolve_interface(profile, observed)
        });
        if upstream.interface.is_some() && interface.is_none() {
            let error = interface_error(upstream);
            record_failure(shared, group_index, index, now, &error);
            last_error = Some(error);
            continue;
        }
        let attempt_deadline =
            now + shared.options.upstream_timeout.min(remaining);
        match upstream::exchange(
            packet,
            upstream.address,
            upstream.port,
            interface.as_deref(),
            upstream.mark,
            attempt_deadline,
        ) {
            Ok(response) => {
                let parsed = match parse_response(&response) {
                    Ok(parsed)
                        if parsed.id == query.id
                            && response_matches_query(&parsed, query) =>
                    {
                        parsed
                    }
                    _ => {
                        let error = protocol_error(&group.id);
                        record_failure(shared, group_index, index, now, &error);
                        last_error = Some(error);
                        continue;
                    }
                };
                if matches!(parsed.rcode, 1 | 2 | 4 | 5) {
                    let error = upstream_rcode_error(&group.id, parsed.rcode);
                    record_failure(shared, group_index, index, now, &error);
                    last_error = Some(error);
                    last_response = Some(response);
                    continue;
                }
                record_success(shared, group_index, index);
                return Ok(response);
            }
            Err(error) => {
                record_failure(shared, group_index, index, now, &error);
                last_error = Some(error);
            }
        }
    }
    if let Some(response) = last_response {
        return Ok(response);
    }
    Err(last_error.unwrap_or_else(|| {
        Error::new(
            ErrorCode::DependencyUnavailable,
            format!("DNS group {:?} has no usable upstream", group.id),
            Retryability::AfterDelay,
        )
    }))
}

fn upstream_in_backoff(
    shared: &Arc<Shared>,
    group_index: usize,
    upstream_index: usize,
    now: Instant,
) -> bool {
    let state = shared
        .state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    state.groups[group_index].upstreams[upstream_index]
        .retry_after
        .is_some_and(|retry_after| retry_after > now)
}

fn record_failure(
    shared: &Arc<Shared>,
    group_index: usize,
    upstream_index: usize,
    now: Instant,
    error: &Error,
) {
    let mut state = shared
        .state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    state.upstream_failures = state.upstream_failures.saturating_add(1);
    let upstream = &mut state.groups[group_index].upstreams[upstream_index];
    upstream.failure_count = upstream.failure_count.saturating_add(1);
    let exponent = upstream.failure_count.saturating_sub(1).min(5);
    let backoff =
        Duration::from_secs(1_u64 << exponent).min(MAX_UPSTREAM_BACKOFF);
    upstream.retry_after = Some(now + backoff);
    upstream.error = Some(error.clone());
}

fn record_success(
    shared: &Arc<Shared>,
    group_index: usize,
    upstream_index: usize,
) {
    let mut state = shared
        .state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let upstream = &mut state.groups[group_index].upstreams[upstream_index];
    upstream.failure_count = 0;
    upstream.retry_after = None;
    upstream.error = None;
}

fn reconcile_shared(shared: &Arc<Shared>, observed: Option<&ObservedSnapshot>) {
    {
        let mut observed_lock = shared
            .observed
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *observed_lock = observed.cloned().map(Arc::new);
    }
    let groups = shared.groups.groups().to_vec();
    {
        let mut state = shared
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for runtime in &mut state.groups {
            runtime.dirty = true;
        }
    }
    let mut results = Vec::with_capacity(groups.len());
    for group in &groups {
        let mut paths = Vec::with_capacity(group.upstreams.len());
        let mut errors = Vec::with_capacity(group.upstreams.len());
        for upstream in &group.upstreams {
            let interface = upstream.interface.as_ref().and_then(|profile| {
                shared.environment.resolve_interface(profile, observed)
            });
            let result = if upstream.interface.is_some() && interface.is_none()
            {
                Ok(RoutePath::Unreachable {
                    family: IpFamily::of(upstream.address),
                    reason: format!(
                        "interface profile {:?} is unavailable",
                        upstream.interface
                    ),
                })
            } else {
                shared.environment.route_path(
                    upstream.address,
                    interface.as_deref(),
                    upstream.mark,
                    observed,
                )
            };
            match result {
                Ok(path) => {
                    paths.push(Some(path));
                    errors.push(None);
                }
                Err(error) => {
                    paths.push(None);
                    errors.push(Some(error));
                }
            }
        }
        results.push((paths, errors));
    }
    let mut state = shared
        .state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let State {
        cache,
        groups: runtimes,
        ..
    } = &mut *state;
    for (index, (paths, errors)) in results.into_iter().enumerate() {
        let runtime = &mut runtimes[index];
        let mut next_paths = runtime
            .upstreams
            .iter()
            .map(|upstream| upstream.path.clone())
            .collect::<Vec<_>>();
        let mut changed = false;
        for (upstream_index, path) in paths.into_iter().enumerate() {
            if path.is_some() && next_paths[upstream_index] != path {
                next_paths[upstream_index] = path;
                changed = true;
            }
            if let Some(error) = &errors[upstream_index] {
                runtime.upstreams[upstream_index].error = Some(error.clone());
            } else {
                runtime.upstreams[upstream_index].error = None;
            }
        }
        if changed {
            runtime.path_generation =
                runtime.path_generation.wrapping_add(1).max(1);
            let group_id = &groups[index].id;
            cache.flush_group(group_id);
            for upstream in &mut runtime.upstreams {
                upstream.failure_count = 0;
                upstream.retry_after = None;
                upstream.error = None;
            }
        }
        for (upstream, path) in runtime.upstreams.iter_mut().zip(next_paths) {
            upstream.path = path;
        }
        runtime.dirty = false;
    }
}

fn route_path_status(path: &RoutePath) -> RoutePathStatus {
    match path {
        RoutePath::Unicast {
            family,
            table,
            output_interface,
            source,
            gateway,
            metric,
            kind,
        } => RoutePathStatus::Unicast {
            family: *family,
            table: *table,
            output_interface: *output_interface,
            source: *source,
            gateway: *gateway,
            metric: *metric,
            kind: kind.clone(),
        },
        RoutePath::Unreachable { family, reason } => {
            RoutePathStatus::Unreachable {
                family: *family,
                reason: reason.clone(),
            }
        }
    }
}

fn resolver_bind_addresses(address: SocketAddr) -> Vec<IpAddr> {
    if address.port() != 53 {
        return Vec::new();
    }
    match address.ip() {
        IpAddr::V4(ip) if ip == Ipv4Addr::UNSPECIFIED => {
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]
        }
        IpAddr::V6(ip) if ip == Ipv6Addr::UNSPECIFIED => {
            vec![IpAddr::V6(Ipv6Addr::LOCALHOST)]
        }
        ip => vec![ip],
    }
}

fn bind_udp(address: SocketAddr) -> Result<UdpSocket, Error> {
    let socket = Socket::new(
        Domain::for_address(address),
        Type::DGRAM,
        Some(Protocol::UDP),
    )
    .map_err(|error| bind_error("UDP", address, &error))?;
    socket
        .bind(&SockAddr::from(address))
        .map_err(|error| bind_error("UDP", address, &error))?;
    let socket: UdpSocket = socket.into();
    socket
        .set_read_timeout(Some(Duration::from_millis(100)))
        .map_err(|error| {
            Error::from_io("set DNS UDP listener timeout", &error)
        })?;
    Ok(socket)
}

fn bind_tcp(address: SocketAddr) -> Result<TcpListener, Error> {
    let socket = Socket::new(
        Domain::for_address(address),
        Type::STREAM,
        Some(Protocol::TCP),
    )
    .map_err(|error| bind_error("TCP", address, &error))?;
    socket
        .set_reuse_address(true)
        .map_err(|error| Error::from_io("set DNS TCP reuse address", &error))?;
    socket
        .bind(&SockAddr::from(address))
        .map_err(|error| bind_error("TCP", address, &error))?;
    socket
        .listen(TCP_ACCEPT_BACKLOG)
        .map_err(|error| Error::from_io("listen on DNS TCP socket", &error))?;
    let listener: TcpListener = socket.into();
    listener.set_nonblocking(true).map_err(|error| {
        Error::from_io("set DNS TCP listener nonblocking", &error)
    })?;
    Ok(listener)
}

fn bind_error(
    protocol: &str,
    address: SocketAddr,
    error: &std::io::Error,
) -> Error {
    if error.kind() == ErrorKind::AddrInUse {
        Error::new(
            ErrorCode::AlreadyExists,
            format!("DNS {protocol} listener {address} is already in use"),
            Retryability::AfterExternalChange,
        )
        .with_context(
            ErrorContext::default()
                .with_operation("bind_dns_listener")
                .with_resource_id(address.to_string()),
        )
    } else if error.kind() == ErrorKind::PermissionDenied {
        Error::new(
            ErrorCode::PermissionDenied,
            format!(
                "permission denied binding DNS {protocol} listener {address}: \
                 {error}"
            ),
            Retryability::Never,
        )
    } else {
        Error::from_io(format!("bind DNS {protocol} listener {address}"), error)
    }
}

fn record_fatal(shared: &Arc<Shared>, operation: &str, error: &std::io::Error) {
    let error = Error::from_io(operation, error);
    *shared
        .last_error
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(error);
}

fn interface_error(upstream: &Upstream) -> Error {
    Error::new(
        ErrorCode::DependencyUnavailable,
        format!(
            "DNS upstream {}:{} interface profile {:?} is not available",
            upstream.address, upstream.port, upstream.interface
        ),
        Retryability::AfterExternalChange,
    )
}

fn protocol_error(group: &str) -> Error {
    Error::new(
        ErrorCode::Protocol,
        format!("DNS group {group:?} received a malformed upstream response"),
        Retryability::AfterDelay,
    )
}

fn upstream_rcode_error(group: &str, rcode: u8) -> Error {
    Error::new(
        ErrorCode::DependencyUnavailable,
        format!("DNS group {group:?} upstream returned rcode {rcode}"),
        Retryability::AfterDelay,
    )
}

fn timeout_error(group: &str) -> Error {
    Error::new(
        ErrorCode::Timeout,
        format!("DNS group {group:?} exceeded its query deadline"),
        Retryability::AfterDelay,
    )
}

fn backoff_error(group: &str) -> Error {
    Error::new(
        ErrorCode::DependencyUnavailable,
        format!("DNS group {group:?} upstreams are in failure backoff"),
        Retryability::AfterDelay,
    )
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}

fn unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_millis() as u64)
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        io::{Read, Write},
        net::{
            IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket,
        },
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        thread::{self, JoinHandle},
        time::Duration,
    };

    use zyri_model::{
        DnsCacheDesired, DnsGroupDesired, DnsUpstreamDesired, Error, IpFamily,
        ObservedSnapshot, RoutePathStatus,
    };

    use super::{
        DEFAULT_QUERY_TIMEOUT, DNS_RCODE_SERVFAIL, DnsServer, DnsServerOptions,
        RoutePath,
    };
    use crate::{
        codec::{
            FLAG_QR, FLAG_RA, FLAG_RD, FLAG_TC, parse_query, parse_response,
        },
        route::DnsEnvironment,
    };

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Wire {
        Udp,
        Tcp,
    }

    type Handler = Arc<dyn Fn(&[u8], Wire) -> Vec<u8> + Send + Sync>;

    struct TestUpstream {
        address: SocketAddr,
        queries: Arc<AtomicUsize>,
        stop: Arc<AtomicBool>,
        handles: Vec<JoinHandle<()>>,
    }

    impl TestUpstream {
        fn start(handler: Handler) -> Self {
            Self::start_on(Ipv4Addr::LOCALHOST, handler)
        }

        fn start_on(ip: Ipv4Addr, handler: Handler) -> Self {
            let (udp, tcp) = (0..50)
                .find_map(|_| {
                    let udp =
                        UdpSocket::bind((ip, 0)).expect("bind upstream UDP");
                    let address = udp.local_addr().expect("upstream address");
                    match TcpListener::bind(address) {
                        Ok(tcp) => Some((udp, tcp)),
                        Err(error)
                            if error.kind()
                                == std::io::ErrorKind::AddrInUse =>
                        {
                            None
                        }
                        Err(error) => panic!("bind upstream TCP: {error}"),
                    }
                })
                .expect("find a shared upstream UDP/TCP port");
            udp.set_read_timeout(Some(Duration::from_millis(50)))
                .expect("set upstream UDP timeout");
            let address = udp.local_addr().expect("upstream address");
            tcp.set_nonblocking(true).expect("nonblocking upstream TCP");
            let queries = Arc::new(AtomicUsize::new(0));
            let stop = Arc::new(AtomicBool::new(false));

            let udp_queries = Arc::clone(&queries);
            let udp_stop = Arc::clone(&stop);
            let udp_handler = Arc::clone(&handler);
            let udp_handle = thread::spawn(move || {
                let mut buffer = vec![0_u8; 65_535];
                while !udp_stop.load(Ordering::Acquire) {
                    match udp.recv_from(&mut buffer) {
                        Ok((length, peer)) => {
                            udp_queries.fetch_add(1, Ordering::AcqRel);
                            let response =
                                udp_handler(&buffer[..length], Wire::Udp);
                            if !response.is_empty() {
                                let _ = udp.send_to(&response, peer);
                            }
                        }
                        Err(error)
                            if matches!(
                                error.kind(),
                                std::io::ErrorKind::WouldBlock
                                    | std::io::ErrorKind::TimedOut
                            ) => {}
                        Err(_) => break,
                    }
                }
            });

            let tcp_queries = Arc::clone(&queries);
            let tcp_stop = Arc::clone(&stop);
            let tcp_handler = Arc::clone(&handler);
            let tcp_handle = thread::spawn(move || {
                while !tcp_stop.load(Ordering::Acquire) {
                    let (mut stream, _) = match tcp.accept() {
                        Ok(connection) => connection,
                        Err(error)
                            if error.kind()
                                == std::io::ErrorKind::WouldBlock =>
                        {
                            thread::sleep(Duration::from_millis(10));
                            continue;
                        }
                        Err(_) => break,
                    };
                    let _ =
                        stream.set_read_timeout(Some(Duration::from_secs(1)));
                    let _ =
                        stream.set_write_timeout(Some(Duration::from_secs(1)));
                    let mut length = [0_u8; 2];
                    if stream.read_exact(&mut length).is_err() {
                        continue;
                    }
                    let mut packet =
                        vec![0_u8; usize::from(u16::from_be_bytes(length))];
                    if packet.is_empty()
                        || stream.read_exact(&mut packet).is_err()
                    {
                        continue;
                    }
                    tcp_queries.fetch_add(1, Ordering::AcqRel);
                    let response = tcp_handler(&packet, Wire::Tcp);
                    if let Ok(length) = u16::try_from(response.len())
                        && stream.write_all(&length.to_be_bytes()).is_ok()
                    {
                        let _ = stream.write_all(&response);
                    }
                }
            });

            Self {
                address,
                queries,
                stop,
                handles: vec![udp_handle, tcp_handle],
            }
        }

        fn queries(&self) -> usize {
            self.queries.load(Ordering::Acquire)
        }
    }

    impl Drop for TestUpstream {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            for handle in self.handles.drain(..) {
                let _ = handle.join();
            }
        }
    }

    struct FakeEnvironment {
        paths: Mutex<HashMap<IpAddr, RoutePath>>,
        default_path: RoutePath,
        interface: Mutex<Option<String>>,
    }

    impl FakeEnvironment {
        fn new() -> Self {
            Self {
                paths: Mutex::new(HashMap::new()),
                default_path: unicast_path(None),
                interface: Mutex::new(Some("eth0".to_owned())),
            }
        }

        fn set_path(&self, address: IpAddr, path: RoutePath) {
            self.paths.lock().expect("paths").insert(address, path);
        }
    }

    impl DnsEnvironment for FakeEnvironment {
        fn resolve_interface(
            &self,
            _profile: &str,
            _observed: Option<&ObservedSnapshot>,
        ) -> Option<String> {
            self.interface.lock().expect("interface").clone()
        }

        fn route_path(
            &self,
            address: IpAddr,
            _interface: Option<&str>,
            _mark: Option<u32>,
            _observed: Option<&ObservedSnapshot>,
        ) -> Result<RoutePath, Error> {
            Ok(self
                .paths
                .lock()
                .expect("paths")
                .get(&address)
                .cloned()
                .unwrap_or_else(|| self.default_path.clone()))
        }
    }

    fn unicast_path(gateway: Option<Ipv4Addr>) -> RoutePath {
        RoutePath::Unicast {
            family: IpFamily::Ipv4,
            table: 254,
            output_interface: None,
            source: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            gateway: gateway.map(IpAddr::V4),
            metric: Some(100),
            kind: "unicast".to_owned(),
        }
    }

    fn group(
        id: &str,
        domains: &[&str],
        upstream: SocketAddr,
    ) -> DnsGroupDesired {
        DnsGroupDesired {
            id: id.to_owned(),
            domains: domains.iter().map(|value| (*value).to_owned()).collect(),
            upstreams: vec![DnsUpstreamDesired {
                address: upstream.ip(),
                port: upstream.port(),
                interface: None,
                mark: None,
            }],
        }
    }

    fn desired(
        default_group: &str,
        groups: Vec<DnsGroupDesired>,
        max_entries: usize,
    ) -> DnsCacheDesired {
        DnsCacheDesired {
            default_group: default_group.to_owned(),
            groups,
            max_entries,
            ..DnsCacheDesired::default()
        }
    }

    fn start_server(
        desired: &DnsCacheDesired,
        environment: Arc<FakeEnvironment>,
        options: DnsServerOptions,
    ) -> DnsServer {
        DnsServer::start_with_options(
            desired,
            environment,
            None,
            DnsServerOptions {
                udp_bind: Some((Ipv4Addr::LOCALHOST, 0).into()),
                tcp_bind: Some((Ipv4Addr::LOCALHOST, 0).into()),
                upstream_timeout: Duration::from_millis(200),
                query_timeout: DEFAULT_QUERY_TIMEOUT,
                ..options
            },
        )
        .expect("start DNS server")
    }

    fn encode_name(name: &str) -> Vec<u8> {
        let mut encoded = Vec::new();
        for label in name.split('.').filter(|label| !label.is_empty()) {
            encoded.push(u8::try_from(label.len()).expect("label"));
            encoded.extend_from_slice(label.as_bytes());
        }
        encoded.push(0);
        encoded
    }

    fn query(name: &str, id: u16, edns: bool) -> Vec<u8> {
        let mut packet = Vec::new();
        packet.extend_from_slice(&id.to_be_bytes());
        packet.extend_from_slice(&FLAG_RD.to_be_bytes());
        packet.extend_from_slice(&1_u16.to_be_bytes());
        packet.extend_from_slice(&0_u16.to_be_bytes());
        packet.extend_from_slice(&0_u16.to_be_bytes());
        packet.extend_from_slice(&u16::from(edns).to_be_bytes());
        packet.extend_from_slice(&encode_name(name));
        packet.extend_from_slice(&1_u16.to_be_bytes());
        packet.extend_from_slice(&1_u16.to_be_bytes());
        if edns {
            packet.push(0);
            packet.extend_from_slice(&41_u16.to_be_bytes());
            packet.extend_from_slice(&512_u16.to_be_bytes());
            packet.extend_from_slice(&0_u32.to_be_bytes());
            packet.extend_from_slice(&0_u16.to_be_bytes());
        }
        packet
    }

    fn answer_response(query: &[u8], ttl: u32, answers: u16) -> Vec<u8> {
        let parsed = parse_query(query).expect("query");
        let mut response = Vec::new();
        response.extend_from_slice(&parsed.id.to_be_bytes());
        response
            .extend_from_slice(&(FLAG_QR | FLAG_RD | FLAG_RA).to_be_bytes());
        response.extend_from_slice(&1_u16.to_be_bytes());
        response.extend_from_slice(&answers.to_be_bytes());
        response.extend_from_slice(&0_u16.to_be_bytes());
        response.extend_from_slice(&0_u16.to_be_bytes());
        response.extend_from_slice(&query[12..parsed.question_end]);
        for index in 0..answers {
            response.extend_from_slice(&[0xc0, 0x0c]);
            response.extend_from_slice(&1_u16.to_be_bytes());
            response.extend_from_slice(&1_u16.to_be_bytes());
            response.extend_from_slice(&ttl.to_be_bytes());
            response.extend_from_slice(&4_u16.to_be_bytes());
            response.extend_from_slice(&[
                192,
                0,
                2,
                u8::try_from(index % 250).expect("octet"),
            ]);
        }
        response
    }

    fn negative_response(query: &[u8], soa_minimum: u32) -> Vec<u8> {
        let parsed = parse_query(query).expect("query");
        let mut response = Vec::new();
        response.extend_from_slice(&parsed.id.to_be_bytes());
        response.extend_from_slice(
            &(FLAG_QR | FLAG_RD | FLAG_RA | 3).to_be_bytes(),
        );
        response.extend_from_slice(&1_u16.to_be_bytes());
        response.extend_from_slice(&0_u16.to_be_bytes());
        response.extend_from_slice(&1_u16.to_be_bytes());
        response.extend_from_slice(&0_u16.to_be_bytes());
        response.extend_from_slice(&query[12..parsed.question_end]);
        // SOA owner, type, class, TTL, RDLENGTH
        response.extend_from_slice(&[0xc0, 0x0c]);
        response.extend_from_slice(&6_u16.to_be_bytes());
        response.extend_from_slice(&1_u16.to_be_bytes());
        response.extend_from_slice(&300_u32.to_be_bytes());
        response.extend_from_slice(&22_u16.to_be_bytes());
        response.push(0);
        response.push(0);
        response.extend_from_slice(&1_u32.to_be_bytes());
        response.extend_from_slice(&3600_u32.to_be_bytes());
        response.extend_from_slice(&600_u32.to_be_bytes());
        response.extend_from_slice(&86_400_u32.to_be_bytes());
        response.extend_from_slice(&soa_minimum.to_be_bytes());
        response
    }

    fn truncated_response(query: &[u8]) -> Vec<u8> {
        let parsed = parse_query(query).expect("query");
        let mut response = query[..parsed.question_end].to_vec();
        response[2..4].copy_from_slice(
            &(FLAG_QR | FLAG_RD | FLAG_RA | FLAG_TC).to_be_bytes(),
        );
        response
    }

    fn udp_query(address: SocketAddr, packet: &[u8]) -> Vec<u8> {
        let socket =
            UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind client UDP");
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("client timeout");
        socket.send_to(packet, address).expect("send query");
        let mut buffer = vec![0_u8; 65_535];
        let length = socket.recv(&mut buffer).expect("receive reply");
        buffer.truncate(length);
        buffer
    }

    fn tcp_query(address: SocketAddr, packet: &[u8]) -> Vec<u8> {
        let mut stream = TcpStream::connect(address).expect("connect TCP");
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("TCP timeout");
        stream
            .write_all(
                &u16::try_from(packet.len())
                    .expect("query length")
                    .to_be_bytes(),
            )
            .expect("write length");
        stream.write_all(packet).expect("write query");
        let mut length = [0_u8; 2];
        stream.read_exact(&mut length).expect("read length");
        let mut response = vec![0_u8; usize::from(u16::from_be_bytes(length))];
        stream.read_exact(&mut response).expect("read reply");
        response
    }

    fn answer_handler(ttl: u32) -> Handler {
        Arc::new(move |query: &[u8], _wire: Wire| {
            answer_response(query, ttl, 1)
        })
    }

    #[test]
    fn cache_hits_group_matching_and_only_changed_group_flushes() {
        let default = TestUpstream::start(answer_handler(300));
        let corp = TestUpstream::start_on(
            Ipv4Addr::new(127, 0, 0, 2),
            answer_handler(300),
        );
        let environment = Arc::new(FakeEnvironment::new());
        let server = start_server(
            &desired(
                "default",
                vec![
                    group("default", &[], default.address),
                    group("corp", &["example.test"], corp.address),
                ],
                64,
            ),
            Arc::clone(&environment),
            DnsServerOptions {
                udp_workers: 2,
                max_tcp_connections: 8,
                ..DnsServerOptions::default()
            },
        );
        let (udp, _tcp) = server.bound_addresses();

        let first = udp_query(udp, &query("host.example.test", 1, false));
        assert_eq!(parse_response(&first).expect("response").rcode, 0);
        assert_eq!(corp.queries(), 1);
        assert_eq!(default.queries(), 0);

        let _ = udp_query(udp, &query("host.example.test", 2, false));
        assert_eq!(corp.queries(), 1, "cache hit must not reach upstream");
        let _ = udp_query(udp, &query("other.test", 3, false));
        assert_eq!(default.queries(), 1);
        let _ = udp_query(udp, &query("host.example.test.evil", 4, false));
        assert_eq!(default.queries(), 2, "suffix must be label-aligned");

        // Unchanged paths do not flush.
        server.reconcile(None);
        let _ = udp_query(udp, &query("host.example.test", 5, false));
        assert_eq!(corp.queries(), 1);

        // A changed corp path flushes only corp.
        environment.set_path(
            corp.address.ip(),
            unicast_path(Some(Ipv4Addr::new(192, 0, 2, 1))),
        );
        server.reconcile(None);
        let _ = udp_query(udp, &query("host.example.test", 6, false));
        assert_eq!(corp.queries(), 2);
        let _ = udp_query(udp, &query("other.test", 7, false));
        assert_eq!(default.queries(), 2, "default cache must survive");

        let status = server.status();
        assert!(status.enabled);
        assert_eq!(status.groups.len(), 2);
        assert!(status.groups[1].path_generation >= 3);
        assert!(!status.groups[1].dirty);
        assert!(status.hits >= 2);
    }

    #[test]
    fn negative_and_ttl_zero_caching() {
        let negative =
            TestUpstream::start(Arc::new(|query: &[u8], _wire: Wire| {
                negative_response(query, 60)
            }));
        let environment = Arc::new(FakeEnvironment::new());
        let server = start_server(
            &desired(
                "default",
                vec![group("default", &[], negative.address)],
                64,
            ),
            environment,
            DnsServerOptions::default(),
        );
        let (udp, _tcp) = server.bound_addresses();
        let first = udp_query(udp, &query("missing.test", 1, false));
        assert_eq!(parse_response(&first).expect("response").rcode, 3);
        let _ = udp_query(udp, &query("missing.test", 2, false));
        assert_eq!(negative.queries(), 1, "negative response was not cached");

        let zero = TestUpstream::start(answer_handler(0));
        let server = start_server(
            &desired("default", vec![group("default", &[], zero.address)], 64),
            Arc::new(FakeEnvironment::new()),
            DnsServerOptions::default(),
        );
        let (udp, _tcp) = server.bound_addresses();
        let _ = udp_query(udp, &query("zero.test", 1, false));
        let _ = udp_query(udp, &query("zero.test", 2, false));
        assert_eq!(zero.queries(), 2, "TTL zero must not be cached");
    }

    #[test]
    fn truncated_udp_uses_tcp_and_respects_client_payload_size() {
        let upstream =
            TestUpstream::start(Arc::new(|query: &[u8], wire: Wire| {
                if wire == Wire::Udp {
                    truncated_response(query)
                } else {
                    answer_response(query, 300, 40)
                }
            }));
        let server = start_server(
            &desired(
                "default",
                vec![group("default", &[], upstream.address)],
                64,
            ),
            Arc::new(FakeEnvironment::new()),
            DnsServerOptions::default(),
        );
        let (udp, tcp) = server.bound_addresses();

        let response = tcp_query(tcp, &query("large.test", 1, true));
        let parsed = parse_response(&response).expect("TCP response");
        assert!(!parsed.truncated);
        assert_eq!(parsed.records.len(), 40);

        let response = udp_query(udp, &query("large.test", 2, true));
        let parsed = parse_response(&response).expect("UDP response");
        assert!(parsed.truncated);
        assert!(parsed.flags & FLAG_TC != 0);
    }

    #[test]
    fn malformed_packets_do_not_terminate_the_server() {
        let upstream = TestUpstream::start(answer_handler(300));
        let server = start_server(
            &desired(
                "default",
                vec![group("default", &[], upstream.address)],
                64,
            ),
            Arc::new(FakeEnvironment::new()),
            DnsServerOptions::default(),
        );
        let (udp, _tcp) = server.bound_addresses();
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("client");
        socket.send_to(&[0xff; 3], udp).expect("malformed send");
        socket
            .send_to(&[0xc0, 0x0c, 0, 0], udp)
            .expect("second malformed send");
        let response = udp_query(udp, &query("example.test", 1, false));
        assert_eq!(parse_response(&response).expect("response").rcode, 0);
    }

    #[test]
    fn disabled_cache_forwards_every_query() {
        let upstream = TestUpstream::start(answer_handler(300));
        let server = start_server(
            &desired(
                "default",
                vec![group("default", &[], upstream.address)],
                0,
            ),
            Arc::new(FakeEnvironment::new()),
            DnsServerOptions::default(),
        );
        let (udp, _tcp) = server.bound_addresses();
        let _ = udp_query(udp, &query("example.test", 1, false));
        let _ = udp_query(udp, &query("example.test", 2, false));
        assert_eq!(upstream.queries(), 2);
        assert_eq!(server.status().max_entries, 0);
    }

    #[test]
    fn bind_conflict_returns_actionable_error() {
        let upstream = TestUpstream::start(answer_handler(300));
        let server = start_server(
            &desired(
                "default",
                vec![group("default", &[], upstream.address)],
                64,
            ),
            Arc::new(FakeEnvironment::new()),
            DnsServerOptions::default(),
        );
        let (udp, _tcp) = server.bound_addresses();
        let error = DnsServer::start_with_options(
            &desired(
                "default",
                vec![group("default", &[], upstream.address)],
                64,
            ),
            Arc::new(FakeEnvironment::new()),
            None,
            DnsServerOptions {
                udp_bind: Some(udp),
                tcp_bind: Some((Ipv4Addr::LOCALHOST, 0).into()),
                ..DnsServerOptions::default()
            },
        )
        .expect_err("bind conflict");
        assert_eq!(error.code(), zyri_model::ErrorCode::AlreadyExists);
        assert!(error.message().contains(&udp.to_string()));
    }

    #[test]
    fn upstream_failure_backoff_recovers_after_expiry() {
        let respond = Arc::new(AtomicBool::new(false));
        let handler_respond = Arc::clone(&respond);
        let upstream = TestUpstream::start(Arc::new(move |query, _wire| {
            if handler_respond.load(Ordering::Acquire) {
                answer_response(query, 300, 1)
            } else {
                Vec::new()
            }
        }));
        let server = start_server(
            &desired(
                "default",
                vec![group("default", &[], upstream.address)],
                64,
            ),
            Arc::new(FakeEnvironment::new()),
            DnsServerOptions {
                upstream_timeout: Duration::from_millis(50),
                ..DnsServerOptions::default()
            },
        );
        let (udp, _tcp) = server.bound_addresses();
        let response = udp_query(udp, &query("example.test", 1, false));
        assert_eq!(
            parse_response(&response).expect("response").rcode,
            DNS_RCODE_SERVFAIL
        );
        let status = server.status();
        assert_eq!(status.upstream_failures, 1);
        assert_eq!(status.groups[0].upstreams[0].failure_count, 1);

        respond.store(true, Ordering::Release);
        thread::sleep(Duration::from_millis(1_100));
        let response = udp_query(udp, &query("example.test", 2, false));
        assert_eq!(parse_response(&response).expect("response").rcode, 0);
        assert_eq!(server.status().groups[0].upstreams[0].failure_count, 0);
    }

    #[test]
    fn in_flight_response_spanning_generation_change_is_not_cached() {
        let arrived = Arc::new(std::sync::Barrier::new(2));
        let release = Arc::new(std::sync::Barrier::new(2));
        let arrived_handler = Arc::clone(&arrived);
        let release_handler = Arc::clone(&release);
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_handler = Arc::clone(&calls);
        let upstream = TestUpstream::start(Arc::new(move |query, _wire| {
            if calls_handler.fetch_add(1, Ordering::AcqRel) == 0 {
                arrived_handler.wait();
                release_handler.wait();
            }
            answer_response(query, 300, 1)
        }));
        let environment = Arc::new(FakeEnvironment::new());
        let server = Arc::new(start_server(
            &desired(
                "default",
                vec![group("default", &[], upstream.address)],
                64,
            ),
            Arc::clone(&environment),
            DnsServerOptions {
                upstream_timeout: Duration::from_secs(2),
                ..DnsServerOptions::default()
            },
        ));
        let (udp, _tcp) = server.bound_addresses();
        let packet = query("race.test", 1, false);
        let handle = thread::spawn(move || udp_query(udp, &packet));
        arrived.wait();
        environment.set_path(
            upstream.address.ip(),
            unicast_path(Some(Ipv4Addr::new(192, 0, 2, 1))),
        );
        server.reconcile(None);
        release.wait();
        let response = handle.join().expect("query thread");
        assert_eq!(parse_response(&response).expect("response").rcode, 0);
        assert_eq!(upstream.queries(), 1);

        let response = udp_query(udp, &query("race.test", 2, false));
        assert_eq!(parse_response(&response).expect("response").rcode, 0);
        assert_eq!(
            upstream.queries(),
            2,
            "in-flight old-generation response must not be cached"
        );
    }

    #[test]
    fn status_exposes_route_paths_and_interface_failures() {
        let upstream = TestUpstream::start(answer_handler(300));
        let environment = Arc::new(FakeEnvironment::new());
        *environment.interface.lock().expect("interface") = None;
        let mut group = group("default", &[], upstream.address);
        group.upstreams[0].interface = Some("wan".to_owned());
        let server = start_server(
            &desired("default", vec![group], 64),
            Arc::clone(&environment),
            DnsServerOptions::default(),
        );
        let status = server.status();
        let path = status.groups[0].upstreams[0]
            .path
            .as_ref()
            .expect("path status");
        assert!(matches!(path, RoutePathStatus::Unreachable { .. }));
        assert!(!status.groups[0].dirty);

        *environment.interface.lock().expect("interface") =
            Some("eth0".to_owned());
        server.reconcile(None);
        let status = server.status();
        assert!(matches!(
            status.groups[0].upstreams[0].path,
            Some(RoutePathStatus::Unicast { .. })
        ));
    }
}
