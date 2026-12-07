# Asynchronous Events and Reconciliation

## Contents

- [Status](#status)
- [Purpose](#purpose)
- [Design at a Glance](#design-at-a-glance)
- [State Model](#state-model)
- [Event Model](#event-model)
- [Event Emission](#event-emission)
- [Ingress and Backpressure](#ingress-and-backpressure)
- [Handling Pipeline](#handling-pipeline)
- [API Request and Reply Routing](#api-request-and-reply-routing)
- [Resource Identity and Generations](#resource-identity-and-generations)
- [Apply Semantics Relevant to Events](#apply-semantics-relevant-to-events)
- [Representative Flows](#representative-flows)
- [Error and Retry Model](#error-and-retry-model)
- [Observability](#observability)
- [Testing](#testing)
- [Current Implementation Status](#current-implementation-status)

## Status

Target design. The repository contains the foundational event types, but the
daemon is still migrating from periodic reconciliation and per-domain state
locks to the model described here.

## Purpose

Zyri uses an actor and reducer design for asynchronous network work. A single
state owner owns desired, runtime and observed state, while a pure reconciler
decides what should happen next. Event producers report changes and results;
they do not mutate shared state or perform follow-up network I/O themselves.

The design is not event sourcing. Events are messages and state-change hints.
The authoritative state is the current snapshot held by the daemon. Correctness
comes from resource generations and sequence checks, not from replaying a log.

The model has these goals:

- react to kernel, udev and protocol changes without continuous full polling;
- keep the daemon responsive during long link, DHCP and security operations;
- bound memory, queue depth, idle CPU use and thread count;
- reject stale link, association, DHCP and monitor results;
- make concurrent work on links, Wi-Fi, DHCP, MACsec and IPsec safe;
- recover deterministically when notifications are lost or delayed;
- keep status reads cheap and independent of the mutation path.

It is explicitly not a general job system, a plugin system, or a durable event
log. There are no per-interface rtnetlink monitors, no thread per event or
timeout, and no separate priority event channels in phase one.

## Design at a Glance

```text
API/control -----------+
rtnetlink monitor -----+
udev monitor ----------+
Wi-Fi/DHCP/RA workers -+----> normalize, filter, coalesce, admit
MACsec/IPsec workers --+                 |
timer manager ---------+                 v
apply/cleanup workers -+       bounded FIFO MPSC ingress
                                         |
                                         v
                         single state owner and reducer
                           desired/runtime/observed state
                                         |
                                         v
                          pure reconciler and timer planner
                                         |
                                         v
                     executor, protocol workers, monitor supervisor
                                         |
                                         +----> result events
```

The main rules are:

1. Only the API may change desired state.
2. Runtime and observed state are daemon-owned and are never written back as
   administrator intent.
3. Event handlers are fast reducers. They validate identity, update state, mark
   resources dirty and schedule timers; they do not apply kernel state or sleep.
4. The reconciler is synchronous and free of I/O. It produces a plan from the
   current state, dirty resources and timer deadlines.
5. Executors and protocol workers perform long operations and report terminal
   results as new events.
6. Resource generations decide whether an event is current. Event IDs provide
   tracing, not ordering or correctness.
7. All event sources share one bounded FIFO ingress. Admission policy depends
   on the event class, not on a separate priority queue.
8. Observation bursts are filtered and coalesced before they reach the state
   owner.

## State Model

### Desired state

Desired state is the committed administrator intent. It is an immutable
revision, validated before acceptance, persisted unless `memory_only` is set,
and identified by a monotonically increasing `desired_revision`.

Only an authorized API request may change it. Link, Wi-Fi, DHCP, RA and timer
events must never rewrite desired configuration. Status replies should share an
`Arc` to the current revision instead of copying the full document.

### Runtime state

Runtime state is owned by the daemon and contains execution state that is not
desired configuration:

- active apply operations and their stages;
- protocol worker sessions and leases;
- link and Wi-Fi activation history;
- monitor registry and generations;
- timers, backoff and resource leases;
- health, last error and next retry per resource.

Some runtime facts, such as DHCP leases, may be persisted separately for restart
recovery. Persisted leases remain recovery hints, not desired state.

### Observed state

Observed state contains external facts reported by the kernel, udev, shuli and
other workers: links, addresses, routes, rules, device identity, Wi-Fi
association and protocol results. Snapshots should be immutable and shared with
`Arc` where possible.

### Reconciliation view

The reconciler evaluates the following logical input:

```text
(desired revision, runtime state, observed snapshot, dirty resources, timers)
```

Its output is a plan containing kernel operations, protocol worker commands,
monitor ensure or stop actions, timer schedule or cancel actions, and status
updates. The plan itself performs no I/O.

## Event Model

### Event envelope

Every event carries consistent metadata:

| Field | Meaning |
| --- | --- |
| `event_id` | Unique identifier for this concrete event |
| `root_event_id` | Identifier shared by one causal chain |
| `resource` | Resource key, such as a link, profile, namespace or global |
| `generation` | Generation of the resource or session the event describes |
| `source_sequence` | Monotonic sequence within one monitor, when supported |
| `observed_at` | Monotonic timestamp |
| `kind` | Typed event payload |

A root event sets `root_event_id` equal to its own `event_id`. A derived event
gets a new `event_id` and copies the parent root ID. An optional parent event ID
may be added later for exact parent-child tracing.

The two identifiers have different purposes:

- `event_id` identifies one concrete event;
- `root_event_id` groups all events caused by one operation or root cause.

A UUID or event ID is for tracing only. It does not make a stale event valid.
Generation, sequence and resource identity perform that role.

### Event payloads

The payload is a typed enum. The broad categories are:

- `DesiredChange`: an API request proposing a new desired revision;
- `Observation`: a link, address, route, rule, udev or Wi-Fi observation;
- `ProtocolResult`: a DHCP, RA, MACsec or IPsec result;
- `MonitorControl`: ensure, cancel, started, failed or exited monitors;
- `TimerFired`: a central timer deadline expired;
- `OperationResult`: apply, cleanup or verification completion;
- `ReconcileHint`: a coalescible request to reconcile one resource;
- `Control`: shutdown or administrative control.

Payloads stay small. Derived events reference revisions and session identities
instead of embedding full configuration documents.

### Causality

An apply request starts a new causal chain. Events that directly result from
that operation copy its `root_event_id`.

A physical link-up, link-down, udev notification or timer that is not part of an
active operation starts a new root event. It may reference the current desired
revision, profile ID, link incarnation and previous session generation as
context, but it does not reuse an unrelated apply root.

Derived events never inherit a reply channel from the original API request. Only
the request-scoped operation may reply to that request.

### Ordering

The ingress provides a total processing order, but not a total real-world order:
multiple monitor producers can interleave. Ordering rules are:

- each source provides a monotonic `source_sequence` when it can;
- a source overrun or sequence gap triggers a full or targeted resync;
- the current resource generation decides whether an event is current;
- events from an older link incarnation, Wi-Fi association or DHCP session are
  ignored for mutation;
- arrival order must never overwrite newer observed facts.

## Event Emission

### Producers

The main event producers are:

| Producer | Emits | Event class |
| --- | --- | --- |
| API/control server | Apply, shutdown, monitor commands | Control |
| rtnetlink monitor | Link, address, route and rule observations | Observation |
| udev monitor | Device readiness and link identity observations | Observation |
| Wi-Fi worker | Association, roam and disconnect results | ProtocolResult |
| DHCP/DHCPv6/RA workers | Lease, prefix and session results | ProtocolResult |
| MACsec/IPsec workers | SA state, rotation, failure and teardown | ProtocolResult |
| Timer manager | Renewal, expiry, purge and retry deadlines | Timer |
| Apply/cleanup workers | Terminal operation outcomes | OperationResult |

Kernel and udev monitors are long-lived and shared. Protocol workers are
per-session tasks, not OS threads per session. Timer deadlines are centralized
and do not create a thread each.

MACsec and IPsec workers are long-lived protocol actors with both a command
channel and an event output channel. They support start, stop, update, key
rotation where applicable, cancellation, failure reporting and teardown.

### Emitter responsibilities

Before publishing, an emitter should:

1. normalize the raw notification;
2. identify the network namespace and resource key;
3. attach the relevant resource or session generation;
4. reject resources outside the daemon's active interest;
5. coalesce repeated pending changes for the same resource;
6. select the admission policy for its event class;
7. publish a small event or mark the resource dirty and request one wake-up.

Emitters do not own reducer state and do not perform follow-up operations such
as applying an address or starting a protocol session.

## Ingress and Backpressure

Phase one uses one bounded FIFO MPSC channel. Accepted events are reduced in
channel order. The ordered apply queue is a separate executor queue, not a
second event channel.

When the ingress is full, the event class determines what happens:

| Class | Examples | Behavior when full |
| --- | --- | --- |
| Control | Apply, shutdown, monitor ensure | `try_send`; return retryable Busy |
| Observation | Link, address, route, udev, Wi-Fi hint | Mark dirty, drop raw event |
| Protocol result | DHCP lease or failure, RA result | Producer waits for capacity |
| Operation result | Apply, rollback or cleanup completion | Producer waits for capacity |
| Timer | T1, T2, expiry, purge deadline | Keep pending, retry later |
| Reconcile hint | Resource became dirty | Coalesce before enqueue |

Control, protocol, operation-result and timer events must never be silently
dropped. A producer that cannot enqueue one must wait while its deadline remains
active, retry, or report a typed failure.

Observation events may be dropped only after the affected resource is marked
dirty and a wake-up is scheduled. The state owner then reads the latest snapshot
or performs a targeted refresh.

### Filtering and coalescing

Filtering happens before the shared ingress. The filter is based on active
interest, which includes configured desired selectors and links that may appear
later. A new link is matched against selectors before it is discarded as
unmanaged.

Monitors may also select narrower kernel multicast groups. A kernel packet
filter is optional, and correctness does not depend on it.

For high-rate observations:

- merge multiple pending changes for one resource;
- keep the latest state and newest generation;
- set a per-resource dirty bit when publication cannot keep up;
- ensure exactly one pending wake-up for that dirty resource;
- perform a targeted refresh or resync when sequence information reports loss.

### Udev readiness

Identity-sensitive link events are gated by udev readiness. If a link is not
initialized yet, its event is not published as ready and is also not forgotten.
The latest pending event is retained by namespace, ifindex and link incarnation.

Readiness is retried when another relevant udev event arrives, when an
activation monitor queries the link, and through bounded monitor audits. A
newer event replaces the pending one; a delete notification is emitted
immediately.

Loopback, Ethernet and Wi-Fi profiles require readiness. Virtual links created
through rtnetlink do not wait for unrelated udev readiness. If udev is
unavailable, the daemon reports degraded health and keeps readiness-dependent
profiles pending while allowing independent virtual-link work.

### Link transition stabilization

A link observation does not immediately run a full reconcile or start expensive
protocol work. The first transition opens a five-second stabilization window.
Later transitions replace the pending latest state without opening another
window or running another reconcile pass.

At expiry, the reconciler uses the latest transition. This coalesces interface
bursts and prevents a flapping link from repeatedly starting and stopping
workers.

Safety actions are not debounced. Link-down still immediately fences DHCP and RA
sessions whose link generation became stale. Only activation, general
reconciliation and worker startup wait for stabilization.

## Handling Pipeline

### Batching

The event loop drains all immediately available events before reconciling:

1. drain accepted events in FIFO order;
2. reduce each observation into the latest state;
3. accumulate dirty resource keys;
4. retain control, timer and completion events in their FIFO positions;
5. run one reconcile pass for the batch;
6. compute the next timer deadline;
7. block until the next event or deadline.

This avoids one reconcile pass per raw netlink or Wi-Fi message.

### State owner

The state owner:

- owns desired, runtime and observed state;
- validates event identity and generations;
- reduces events into state changes;
- publishes immutable snapshots to status readers;
- computes dirty resources;
- invokes the pure reconciler;
- dispatches the plan;
- manages the nearest timer deadline.

It must not perform long network I/O or wait for protocol exchange.

### Event reducers

Per-kind handlers such as `on_link_event`, `on_wifi_event` and
`on_dhcp_result` are allowed. They may validate identity, update observed or
runtime state, mark resources dirty, schedule or cancel timers and enqueue a
reconcile hint.

They must not apply kernel state, read netlink synchronously, rewrite desired
configuration, or sleep waiting for a link or protocol result.

### Reconciler

The reconciler is synchronous and I/O-free. It is the only component that
decides:

- which desired and runtime resources should exist;
- which resources should be withdrawn;
- which DHCP, RA, MACsec or IPsec session should start, continue or stop;
- which monitor should be running;
- which timer should be scheduled or canceled;
- which operation should be dispatched next.

Resource leases may be claimed while planning, but execution happens elsewhere.

### Executor

The executor applies kernel changes, runs transaction verification and rollback,
performs cleanup, and starts or stops protocol work when a worker does not own
that lifecycle. Every terminal outcome is reported as an operation result
event. Resource leases serialize conflicting operations on the same link or
namespace.

### Monitor supervisor

The monitor supervisor owns both shared source monitors and finite per-interface
activation monitors. Monitor keys are stable and idempotent, repeated ensure
requests return the existing monitor, and start and stop requests carry
generations. Stale starts are ignored.

The supervisor registers a monitor key before spawning the worker so early
events can be matched. Monitor exit or failure emits an event and is restarted
with bounded backoff. Shutdown waits for a bounded time before canceling or
detaching safely.

### Per-interface activation monitor

`StartMonitorIface(link)` is a finite activation monitor, not a new rtnetlink or
udev socket. It is keyed by namespace, ifindex, link incarnation and generation.

It treats matching multicast events as the fast path and also queries the
specific link at 1, 2, 4, 8, 16, 32 and 64 seconds, then every 64 seconds until
it stops.

It stops when the link is up, the link disappears, the profile no longer needs
activation, its generation becomes stale, or the daemon shuts down. The central
timer manager holds all query deadlines, so watching many links does not create
one thread or one timer thread per link.

These queries recover missed notifications. They are separate from the shared
monitor crash and restart backoff.

### Timer manager

A single timer manager, or the event loop itself, owns timers. Every timer has a
timer ID, resource key and generation. An expired timer becomes an event; it is
not a callback that mutates state directly.

One nearest-deadline sleep serves all local timers. Expired timers remain
pending until accepted or invalidated, and stale timer events are ignored when
reduced. No thread is created per timeout.

Local scheduling and ordering use monotonic time. DHCP lease expiry is
wall-clock based because the lease timers originate from the server. Timers are
re-evaluated after a system clock change, suspend or resume, and daemon restart.

### Runtime and task model

Phase one uses one process-wide Tokio multi-thread runtime with ten worker
threads. The event loop, source monitors, executor work and per-session protocol
workers are tasks, not one OS thread each.

Tokio blocking-pool threads and explicitly created OS threads must also have
documented and bounded limits. If a strict ten-OS-thread total is required,
blocking protocol clients must be converted to async or fit inside that
accounted budget. No OS thread is created per API connection, event, link flap,
session or timeout.

## API Request and Reply Routing

The API connection task owns the Unix socket. The socket itself is never placed
in an event.

For one apply request:

1. the connection task reads and validates the request;
2. it creates a one-shot reply channel;
3. it sends a control event with a new root event, expected desired revision,
   options and the reply sender;
4. the request-scoped apply worker executes, verifies or rolls back;
5. the worker sends the final response through the reply sender;
6. the connection task writes the response.

If one connection may have multiple requests in flight, it keeps a local map of
`request_event_id` to `reply_sender`. The map stores senders, not sockets, and
entries are removed on reply, timeout, cancellation or disconnect.

The request event ID is the reply rendezvous key. There is no separate request
or job ID in this phase.

Derived events share the root event ID but never inherit the reply sender.

The daemon owns the `timeout_sec` deadline. If the client disconnects, the reply
becomes undeliverable, but an accepted apply continues. Disconnect does not
cancel execution or verification and does not trigger rollback.

## Resource Identity and Generations

Generation checks are mandatory before mutating state.

| Resource | Identity and generation |
| --- | --- |
| Link | Namespace, ifindex and link incarnation; carrier generation for transitions |
| Profile | Stable fingerprint of runtime-relevant desired fields |
| DHCP/RA session | Profile, link incarnation, network key, family, profile generation, session generation |
| Desired state | Monotonically increasing desired revision |
| Apply | Request root event, expected revision, absolute deadline |
| Monitor | Monitor key and monitor generation |

A link name or ifindex alone is unsafe because either can be reused. A late ACK
from an old DHCP session, an old Wi-Fi association or an event from a previous
monitor generation must never modify current state.

Apply requests carry the expected current desired revision. A mismatch is a
conflict unless the client explicitly requested replacement without a version
check.

## Apply Semantics Relevant to Events

An apply carries desired state, request options, expected desired revision,
event metadata and a reply handle. `NetworkStateOption` controls whether
verification is skipped, whether desired state is memory-only, and the total
server-side timeout.

Accepted applies enter one ordered FIFO apply queue with an absolute deadline.
Queue wait counts against `timeout_sec`. The executor skips expired entries
before starting and checks deadline and abort state at stage boundaries.

Execution and verification are separate:

1. read the previous committed desired state;
2. read a fresh observed snapshot;
3. build `MergedNetworkState`;
4. generate the apply, verification, save and revert projections;
5. execute operations and start asynchronous workers;
6. verify explicit expectations every second while budget remains;
7. reapply only unsatisfied operations once at 5 seconds;
8. commit and persist on success, or roll back on failure or timeout.

Verification must collect all failed expectations, not just the first
difference. A fatal authentication or configuration error aborts verification
immediately. The global kernel monitor remains active during apply; resource
generations make self-generated events safe.

The only cancellation triggers for an accepted apply are its deadline expiry and
daemon shutdown. A client disconnect is not a cancellation trigger.

No public or queued `CancelEvent` exists in this phase. A future job system may
introduce one keyed by job ID.

A durable save failure must not be reported as success. If rollback itself
fails, the daemon reports a degraded or state-corrupt outcome with diagnostic
context instead of only logging the failure. On success, the reply contains a
managed-resource diff computed from observed snapshots and redacts secrets.

## Representative Flows

### Startup

1. Load desired configuration without changing the network.
2. Start the rtnetlink and udev monitors.
3. Capture the initial observed snapshot.
4. Publish readiness.
5. Run initial reconciliation.
6. Start lazy protocol workers only for eligible resources.

Readiness means the API, core observation and initial snapshot are available.
It does not mean every interface or DHCP session is online. Udev degradation is
reported separately.

### Link up

1. A multicast notification or activation query observes link-up.
2. The state owner updates observed state and marks the link dirty.
3. The finite activation monitor stops.
4. The stabilization window records the latest transition.
5. At expiry, the reconciler validates incarnation, carrier and udev readiness.
6. It activates administrative and static state and starts eligible workers.

A link event never generates a full desired-state apply. A later link-up may
repair missing static state; a successful activation must not suppress future
reconciliation for the same link incarnation forever.

### Link down

1. Carrier loss is recorded with a new carrier generation.
2. Affected runtime sessions are marked stale.
3. DHCP and RA workers are fenced immediately.
4. Stabilization may be replaced by a link-up.
5. If the link remains down, a purge timer may be scheduled.
6. Desired configuration is unchanged.
7. At purge, only policy-selected dynamic kernel state is withdrawn.
8. The runtime lease becomes stale but remains a recovery hint.
9. The persisted lease and its expiry timer remain active.
10. A link-up before expiry cancels the purge and revalidates the lease.

### Wi-Fi association and disconnect

An association updates Wi-Fi runtime state and the observed overlay, then marks
the link eligible for DHCP or static work. A same-SSID BSSID change is a roam
and keeps the network key; an SSID change creates a new network key and
invalidates address sessions.

Shuli is authoritative for association state. The kernel SSID is not sufficient
because it may appear before authentication has completed.

A disconnect clears association state, invalidates DHCP and RA sessions, fences
workers and cleans dynamic state according to policy. Duplicate disconnect
events must not create duplicate cleanup. No DHCP release is sent through a
different network or association.

### DHCP lease and expiry

The DHCP worker emits a lease with session identity and generation. A stale
session result is ignored. A current lease updates runtime state even if the
later kernel apply fails, and the reconciler plans only DHCP-owned addresses,
routes, MTU and DNS changes. The worker never applies kernel state itself.

T1, T2 and expiry timers are rescheduled from the lease. On expiry, the
reconciler withdraws lease-owned kernel state, removes runtime and persisted
lease records, and starts a new acquisition only if the profile is still
enabled and the link is eligible. The lease file is removed when no records
remain.

RA and DHCPv6 use the same session, result-event, stale-result and timer model.

Lease persistence is checkpointed rather than event-logged. Acquisition and
material lease changes are persisted, renewal writes are coalesced with a dirty
flag and debounce timer, and unchanged serialized content is not written. Link
transitions and verification checks do not trigger lease-file writes.

### Monitor start and shutdown

The reconciler sends idempotent ensure requests. The supervisor registers the
monitor and generation before start, reports started or failed, and rejects
events from old generations after restart.

On shutdown the daemon stops new mutations and reconciliation, stops monitors
and workers with bounded deadlines, handles active applies, releases dynamic
kernel state according to policy, flushes durable state, restores external files
owned by the daemon and safely joins or detaches runtime tasks.

## Error and Retry Model

Errors identify the resource, operation, event IDs, protocol session, generation
and retryability. Retry policy belongs to the reconciler and timer manager, not
to hidden sleeps inside reducers.

- Observation loss is repaired by targeted resync or audit.
- Unready udev events stay pending and are retried.
- Protocol failures use bounded backoff.
- Monitor failures emit events and restart with bounded backoff.
- Activation queries follow the 1 to 64 second schedule.
- Transaction failure triggers rollback and an operation result.
- Stale results are ignored without changing current state.
- Fatal authentication or configuration errors do not enter tight retry loops.

## Observability

The daemon should expose:

- current desired revision and observed snapshot generation;
- per-link and per-session runtime state;
- active apply stages and their deadlines;
- monitor registry, health and next query deadline;
- last error and next retry per resource;
- a bounded recent-event trace with both event IDs;
- ingress saturation, busy, dropped and coalesced counters;
- filtered observation and debounced transition counters;
- pending udev readiness entries.

A bounded ring buffer is sufficient for recent-event diagnosis. Full event
history is not retained in memory.

## Testing

Deterministic event injection should cover at least:

- unmanaged-link filtering and FIFO ingress admission;
- Busy responses for saturated control events;
- dirty-resource wake-up when observations are dropped;
- backpressure for protocol and operation results;
- five-second link stabilization and latest-state-wins behavior;
- udev readiness gating, replacement of pending events and degraded operation;
- stale link, Wi-Fi association, DHCP and monitor generations;
- activation queries at 1, 2, 4, 8, 16, 32 and 64 seconds;
- monitor failure, restart and stale events;
- link-down purge versus persisted-lease expiry;
- late DHCP results after link-down or SSID change;
- duplicate Wi-Fi disconnect events and same-SSID roaming;
- clock jumps, suspend/resume and restart timer recovery;
- desired revision conflicts and FIFO apply ordering;
- queued-apply expiry, running-apply timeout and rollback;
- complete verification failure reports and delta repair;
- monitor availability throughout a long apply;
- persistence failure after verification;
- reply failure after client disconnect without canceling the apply;
- shutdown with active applies and workers.

## Current Implementation Status

The repository defines `EventId`, `RootEventId`, `EventClass`, `EventMetadata`
and `ChangeNotify`. The daemon ingress carries typed `ReconcileEvent`
envelopes with event metadata and class-specific admission: observations and
detached-job hints coalesce, control events report a retryable busy error,
and terminal job results and shutdown wait for capacity. Ingress counters are
exposed through `zyri status`. The control socket uses Tokio listeners and
streams, one spawned task per connection, async frame I/O, and the bounded
Tokio mpsc ingress. The reconciliation owner is a Tokio task. The remaining
state-owner and protocol-worker migration is tracked below. Detached jobs now
run as a bounded set of Tokio worker tasks; their synchronous operation bodies
are dispatched through the runtime's blocking pool rather than an owned
OS-thread pool. At most `worker_count` job bodies execute concurrently.

The observer coordinator, udev watcher and rtnetlink supervisor also run on the
daemon runtime. Observer startup is asynchronous, and shutdown waits for the
observer and its child tasks within a bounded timeout before aborting them.

Observed link transitions are coalesced by link identity, carry a daemon-assigned
incarnation so reused ifindices do not alias, and open one five-second
stabilization window. Physical Ethernet and Wi-Fi activation waits for udev
readiness while virtual links do not. Link-down bypasses stabilization. A
central finite activation-monitor registry queries eligible links at 1, 2, 4,
8, 16, 32 and 64 seconds and then every 64 seconds; the registry is exposed in
status replies. The observer publishes filtered reconciliation snapshots
that retain only configured profile selectors, virtual-link parents and
ports, and route or rule targets. Full snapshots remain available for status
and explicit running-state queries.

The remaining migration work is tracked in `TODO.md` under the
`Event Rewrite Checklist` section: a single state owner, one-shot apply reply
routing, generation-fenced Wi-Fi and security worker results, and
deterministic event-injection tests. Until that migration is complete, this
document describes the target contract rather than the full current behavior.
