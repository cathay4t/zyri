# Daemon Event Switch

## Status

The event-switch transport, API task routing, link waits, DHCPv4/DHCPv6
endpoints, Wi-Fi commands and association notifications, MACsec supervision,
the apply executor, boot activation and commander-routed live observation are
implemented, including client-visible log relay and IPsec connection
supervision through the event switch.

## Goals

- route every daemon event through one dedicated event-switch thread;
- give every endpoint an explicit identity and an explicit destination;
- keep request/reply correlation local to the requesting endpoint;
- react to kernel, udev, shuli and protocol changes without continuous polling;
- keep a stable network idle at low CPU and memory cost;
- make routing failures fatal instead of silently falling back;
- keep query handling independent of the apply lock.
- make every live network-state read an explicit request/reply event handled
  by the commander.

## Events, tasks and operations

- An **event** is one immutable message routed by the switch. It carries an
  event ID and a task ID.
- A **task** is one request/reply conversation or one one-way causal
  notification, identified by `TaskId`. A task is an identity, not a spawned
  thread and not a retained status record.
- An **operation** is the work an endpoint executes for a task, such as an
  apply transaction or one DHCP lease application.

The switch does not create tasks. The endpoint that starts a causal unit
allocates the `TaskId`: the API endpoint for a client request, the `Observe`
endpoint for a live state query, or a protocol endpoint for a one-way
notification. Events carry that ID; they do not generate a task object.

## Topology

There is one event-switch thread. Every endpoint owns a stable `to_switch`
sender clone and one dedicated `from_switch` receiver.

```text
 Api    Commander  Monitor  Dhcp4  Dhcp6  Wifi  Macsec  Apply  Observe  Log
  |         |         |       |      |      |       |       |       |      |
  +---------+---------+-------+------+------+-------+-------+-------+------+
                                  |
                      shared switch ingress (MPSC)
                                  |
                         [ event switch thread ]
                                  |
      +---------+---------+-------+------+------+-------+-------+-------+------+
      |         |         |       |      |      |       |       |       |      |
     from_switch receivers (one per endpoint)
      |         |         |       |      |      |       |       |       |      |
     Api    Commander  Monitor  Dhcp4  Dhcp6  Wifi  Macsec  Apply  Observe  Log
```

The endpoint table is created at startup and never changes. There is no
dynamic registration, no worker restart and no fallback destination.

All switch channels are unbounded. Senders never block; the switch caches
in-flight events in memory. Queue depth and endpoint health must stay
observable through status.

## Event Envelope

```rust
struct Event {
    event_id: EventId,      // UUIDv6, unique per message
    task_id: TaskId,        // UUIDv6; nil only for internal non-API logs
    src: Endpoint,          // immediate sender
    dst: Endpoint,          // explicit destination, never optional
    timeout: Option<Duration>,
    generation: u64,
    class: EventClass,
    observed_at: Instant,
    payload: EventPayload,
}
```

`event_id` is for tracing. `task_id` correlates a request with its reply or
identifies one one-way notification. Resource generations decide whether an
event is current; neither UUID does.

Event classes are `Request`, `Reply`, `Progress`, `Notification`, `Log` and
`Control`. A request and its direct reply share one task ID. A subtask gets a
new task ID and the creator keeps a local child-to-operation map. Each DHCP
lease update and each Wi-Fi connect, disconnect or roam is a new one-way task
with a new event ID and task ID.

`TaskId::nil()` is reserved for internal log events not caused by an API
request. The commander writes those lines to daemon stderr.

## Payloads

The switch carries typed domain payloads:

- API request, reply and cancellation;
- live observation requests, replies, link-interest updates and monitor
  activation controls;
- link wait requests, satisfied replies and observation hints;
- DHCPv4/DHCPv6 session and lease events;
- Wi-Fi configured, link-up, link-down and failure events;
- Wi-Fi status, scan and control commands and replies;
- MACsec synchronization, status and generation-fenced result events;
- structured log lines;
- shutdown and the remaining reconciliation hints used during migration.

A payload never contains a socket, a reply channel or another endpoint's
private state.

## Routing Rules

- `dst` is mandatory.
- The switch forwards unicast events only.
- Any endpoint may send directly to any other endpoint.
- The commander is not a required relay. For example, a DHCP thread may send a
  `WaitDown` request directly to the monitor and receive the reply itself.
- Live network-state queries are the exception: callers send them to the
  commander, which performs one fresh netlink/sysfs observation and returns a
  task-correlated reply. Raw kernel network state is never cached.
- An unregistered destination is fatal.
- A closed destination channel is fatal.
- The switch never retries, never buffers policy state and never drops an
  event by policy.

## Switch Thread and Event Ownership

The dedicated switch thread is retained. Direct routing through a static
sender table would remove one thread, but it would also distribute ordering and
fatal-destination handling across every producer. The switch gives the daemon
one total ingress order, one place to enforce endpoint registration, and one
place to stop the process when a destination disappears. Those properties are
more valuable than the thread it costs.

Routing keeps `Event` by value. The switch moves the event into the destination
channel and recovers it from `SendError` when a send fails, so diagnostics do
not require a clone on every successful route. Do not replace this with
`Arc<Event>` unless profiling demonstrates a concrete need.

## API Endpoint

The API endpoint owns the Unix listener, the accepted connections and:

```rust
pending: HashMap<TaskId, Arc<PendingApiRequest>>
```

For each accepted client request:

1. validate the request ID and deadline;
2. allocate a UUIDv6 task ID;
3. register a local waiter before publishing the request;
4. send `ApiRequest` to the commander;
5. wait for `ApiReply` with the same task ID, or enforce the client timeout;
6. on timeout, write the typed timeout reply and send a fire-and-forget
   cancellation;
7. on disconnect, remove the pending entry; a late reply is silently dropped.

The API endpoint also performs the one-time readiness self-check against the
real control socket. `READY=1` is sent only after that Ping/Pong succeeds. It
does not wait for saved configuration to be applied or for the network to be
online.

Diagnostic lines correlated with an API task are relayed to the waiting API
connection. The daemon writes a `ServerFrame::Log` before the terminal
`ServerFrame::Reply` for the same request; the client prints the line through
the normal logging filters. Internal logs use the nil task ID and stay on the
daemon's standard error stream.

## Commander Endpoint

The commander owns saved and boot desired state, the current revision, client
operations, local subtasks, boot phase and wait purposes. It does not retain
live link state, DHCP leases or Wi-Fi association facts.

The commander's event loop answers `Observe` queries without taking the apply
gate. It forwards API work and all mutating actions to forked blocking workers,
so a slow apply cannot block live state queries or replies. The commander uses
a local MACsec client to request generation-fenced worker synchronization and
status; the MACsec endpoint owns the service.

Reconciliation runs in a coalescing worker task outside the commander loop.
That worker requests each reconciliation snapshot through the same
commander-routed `Observe` request/reply path, then runs its planning and
side-effecting work off the commander task. State that can be read directly
from netlink or sysfs is always re-read; only DHCP and Wi-Fi runtime state may
remain in memory to speed subsystem queries.

The `Observe` endpoint is the client boundary for those requests. It registers
a pending waiter using the event task ID, sends the query to the commander,
and completes the waiter from the correlated `ObserveEvent::Reply`. Both async
callers and blocking apply workers use the same request/reply transport;
timeouts remove their pending entry and late replies are ignored.

## Monitor Endpoint

The monitor accepts wait requests from any endpoint:

- `WaitUp { selector, hold_for }` completes when the link satisfies the
  link-up predicate;
- `WaitDown { selector, hold_for }` completes after carrier has been down
  continuously for the requested duration.

The link-up predicate is:

```text
(IFF_LOWER_UP || IFF_RUNNING) and udev initialized
```

A Wi-Fi PHY is associated by shuli, not by kernel carrier alone. Its wait is
therefore satisfied once the PHY exists and udev has initialized it; shuli
association notifications drive the later carrier and layer-3 transitions.

The monitor requests a fresh kernel observation from the commander
immediately when a wait is registered and whenever an observation event
arrives. A satisfied wait produces a reply addressed to the original requester.
Hold deadlines schedule one more fresh observation; there is no periodic audit
while the link is idle.

The rtnetlink multicast monitor stays active while any wait is pending and is
released when every registered wait is satisfied. One-shot observations still
work while paused. A new wait request resumes the rtnetlink monitor immediately
and performs the first fresh observation synchronously.

The udev event monitor is only kept during startup boot activation. After boot
activation completes it is released permanently, even if waits remain pending.
Runtime device discovery relies on rtnetlink link multicast events. If a wait
matches a link whose `/run/udev/data/n<ifindex>` entry is not initialized yet,
the monitor retries the fresh observation after 5 seconds until udev finishes
initialization; an idle network with no such pending wait does not poll.

## Boot Activation

Startup is separate from configuration activation:

1. create the switch and endpoint channels;
2. start the switch, observer, monitor and commander;
3. load and validate saved configuration without applying it;
4. start the API endpoint and complete the Ping/Pong self-check;
5. send `READY=1`;
6. start boot activation asynchronously.

Boot activation:

1. load saved configuration and lease recovery hints;
2. derive one boot desired state:
   - remove `auto-connect: false` profiles;
   - remove dependents whose parent was removed;
   - remove routes and route rules explicitly bound to removed profiles;
   - assign internal `up_priority` values: parent before child, controller
     before port, and standalone WireGuard VPN profiles after all non-VPN
     profiles;
3. register one-shot link-up waits for eligible physical profiles;
4. admin-up eligible physical links with L2-only rtnetlink requests;
5. apply the ready profiles from that derived boot state.

Step 5 starts after step 4 has recorded its ACKs or failures. It does not wait
for physical carrier. Profile activation follows `up_priority` and dependency
order. Boot virtual work runs as one operation with one commit and one
compensation boundary. `up_priority` is internal daemon state and is not part
of the YAML schema.

A controller with `auto-connect: true` attaches all of its declared ports even
when a port profile is manual. A manual port does not remove its controller and
a manual controller does not remove its ports.

## Protocol Endpoints

The target model is:

- one OS thread owns all DHCPv4 clients on a current-thread runtime;
- one separate OS thread owns all DHCPv6 clients; stateful sessions use mozim
  and stateless sessions use the socket-level Information-Request client;
- one OS thread owns shuli and all Wi-Fi PHY work;
- protocol endpoints never mutate kernel state;
- the commander applies leases under the apply lock.

Wi-Fi association reporting is implemented: shuli state changes are converted
to typed `LinkUp`/`LinkDown` notifications only after shuli reports a completed
association, and every transition gets a new event/task UUID. The commander
wakes the layer-3 reconciliation path on those events.

DHCPv4 and DHCPv6 run on their dedicated endpoint threads and report typed
lease and session events. Lease application remains serialized under the
global apply lock. DHCPv6 stateless mode uses an Information-Request exchange
and reports DNS and search-domain facts without installing an address.

Wi-Fi Configure, Control, Scan and status commands are sent to the Wi-Fi
endpoint. The endpoint owns the blocking shuli/nl80211 calls and returns a task
correlated `WifiEvent::Reply`. Explicit connects run as cancellable worker
threads behind the global apply lock; they no longer live in the apply
endpoint.

MACsec commands are sent to a supervised endpoint that owns the only
`MacsecService`. Synchronization commands carry a desired-state generation;
an endpoint rejects a generation older than the last accepted one and returns
`MacsecEvent::SyncResult` with that generation. Reconcile commands are
fire-and-forget so the commander never blocks its own event loop; apply and
status callers use a local query waiter.

## Apply Execution

An apply executor owns one operation per request. It spawns a new apply
thread, acquires one global apply lock, executes one transaction with
verification and rollback, publishes progress and the final reply, then
releases the lock.

The global `apply_gate` serializes applies, and observation queries do not take
it. Every apply path is forked off the commander loop before acquiring that
gate, so queries remain responsive while an apply is queued or running. The
former detached-work scheduler and its public status/cancel commands have been
removed. There is no retained work registry: each apply is correlated by
`TaskId` and `OperationEvent`.

Boot virtual restoration, boot resource restoration and carrier activation
also take the same gate. They run on background tasks, so without that
serialization they could hold a resource lease while a new explicit apply is
building its plan.

## Shutdown

1. main requests shutdown;
2. the commander stops accepting new mutations and drains any active
   reconciliation pass while continuing to answer observation queries;
3. protocol, monitor, and apply endpoints stop their timers and work;
4. pending observation queries and apply work finish or are cancelled within
   the shutdown deadline;
5. durable state is flushed;
6. the switch is stopped last.

The observation client endpoint stops after apply, protocol, and monitor
endpoints so their in-flight state queries can still receive replies.

The switch must never be stopped while an endpoint may still publish an event.

## Generation Rules

- Link events carry a `LinkId` including incarnation.
- DHCP notifications carry profile, link, network key, profile generation and
  session/link generation.
- Wi-Fi notifications carry PHY, association generation, SSID and network key.
- Wait events carry task ID, link generation and hold duration.
- Apply results carry task ID, revision and operation ID.
- MACsec synchronization carries the desired-state generation and returns it
  with the result; the endpoint rejects older generations.
- Stale events are ignored for mutation but may still be logged.

## Implementation Status

Implemented:

- dedicated switch thread, static endpoint table, unbounded ingress and
  per-endpoint egress;
- UUIDv6 event/task IDs and explicit source/destination routing;
- fatal unknown and disconnected destinations, with endpoint shutdown
  acknowledgements before the commander exits;
- typed API, link, log, DHCPv4/DHCPv6, Wi-Fi, operation and apply payloads;
- commander-routed live observation request/reply payloads with async and
  blocking callers, timeout cleanup and late-reply dropping;
- reconciliation in a coalescing worker outside the commander event loop;
- API endpoint local pending map, timeouts, cancellation and closed-client
  reply dropping;
- `ServerFrame::Log` relay to the waiting API connection with request-ID
  correlation and client-side log filtering;
- end-to-end API readiness Ping/Pong on the real control socket;
- `TaskId::nil()` log handling through the commander to daemon stderr;
- monitor wait registration, fresh predicate checks, hold deadlines, direct
  endpoint-to-endpoint replies and idle sleep/wake;
- boot link-up wait registration and L2-only admin-up ordering;
- shuli-confirmed Wi-Fi `LinkUp`/`LinkDown` notifications with new task IDs;
- one dedicated DHCPv4 endpoint thread driving all mozim clients;
- one dedicated DHCPv6 endpoint thread driving all stateful mozim clients and
  stateless Information-Request sessions;
- DHCPv6 stateless Information-Request support through the socket-level client;
- direct DHCPv4/DHCPv6 status queries from the commander;
- apply executor threads behind one global apply lock;
- Wi-Fi Configure, Control, Scan and status commands routed through the Wi-Fi
  switch endpoint;
- MACsec workers supervised by a switch endpoint with generation-fenced
  synchronization results;
- IPsec connections supervised by a switch endpoint with generation-fenced
  synchronization results;
- event-driven commander without a periodic reconciliation timer or the
  legacy activation-monitor registry;
- one boot virtual transaction with a single commit and compensation
  boundary;
- deterministic event-injection coverage for ordering, stale generations, link
  flaps, timeouts and shutdown.

