# Daemon Event Switch

## Status

The event-switch transport, API task routing, link waits, DHCPv4/DHCPv6
endpoints, Wi-Fi association notifications, the apply executor and boot
activation are implemented. MACsec/IPsec supervision, Wi-Fi command routing and
client-visible log relay remain. This document describes the contract and marks
the remaining work.

## Goals

- route every daemon event through one dedicated event-switch thread;
- give every endpoint an explicit identity and an explicit destination;
- keep request/reply correlation local to the requesting endpoint;
- react to kernel, udev, shuli and protocol changes without continuous polling;
- keep a stable network idle at low CPU and memory cost;
- make routing failures fatal instead of silently falling back;
- keep query handling independent of the apply lock.

## Events, tasks and operations

- An **event** is one immutable message routed by the switch. It carries an
  event ID and a task ID.
- A **task** is one request/reply conversation or one one-way causal
  notification, identified by `TaskId`. A task is an identity, not a spawned
  thread and not a retained status record.
- An **operation** is the work an endpoint executes for a task, such as an
  apply transaction or one DHCP lease application.

The switch does not create tasks. The endpoint that starts a causal unit
allocates the `TaskId`: the API endpoint for a client request, or a protocol
endpoint for a one-way notification. Events carry that ID; they do not generate
a task object.

## Topology

There is one event-switch thread. Every endpoint owns a stable `to_switch`
sender clone and one dedicated `from_switch` receiver.

```text
 Api       Commander     Monitor      Dhcp4       Dhcp6       Wifi      Apply      Log
  |            |            |           |           |           |          |         |
  +------------+------------+-----------+-----------+-----------+----------+---------+
                                      |
                          shared switch ingress (MPSC)
                                      |
                             [ event switch thread ]
                                      |
      +------------+------------+-----------+-----------+-----------+----------+---------+
      |            |            |           |           |           |          |         |
 from_switch  from_switch  from_switch from_switch from_switch from_switch from_switch from_switch
      |            |            |           |           |           |          |         |
     Api       Commander     Monitor      Dhcp4       Dhcp6       Wifi      Apply      Log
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
- link wait requests, satisfied replies and observation hints;
- DHCPv4/DHCPv6 session and lease events;
- Wi-Fi configured, link-up, link-down and failure events;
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
- An unregistered destination is fatal.
- A closed destination channel is fatal.
- The switch never retries, never buffers policy state and never drops an
  event by policy.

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

Client-visible streaming logs are not part of the current IPC frame contract.
Internal logs already use the nil task ID. API-correlated log relay is a
remaining item.

## Commander Endpoint

The commander owns saved and boot desired state, the current revision, client
operations, local subtasks, boot phase and wait purposes. It does not own live
link state, DHCP leases or Wi-Fi association facts.

Today the commander loop also runs the remaining reconciliation pass. API
requests are executed on blocking workers and their replies are published back
to the API endpoint with the original task ID.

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

The monitor checks the current cached snapshot immediately when a wait is
registered. A satisfied wait produces a reply addressed to the original
requester. While waits exist, the monitor audits the observed state every 65
seconds. With no waits it uses a 60-second lightweight scanner.

When every registered wait is satisfied, the monitor pauses the long-lived
rtnetlink multicast session and the udev event monitor. One-shot snapshot
queries still work while paused. The 60-second idle scanner performs a
lightweight fresh query; a new wait request, or a scanner result that shows a
registered link changed, resumes the long-lived monitors immediately.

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
2. derive the boot view:
   - remove `auto-connect: false` profiles;
   - remove dependents whose parent was removed;
   - remove routes and route rules explicitly bound to removed profiles;
3. register one-shot link-up waits for eligible physical profiles;
4. admin-up eligible physical links with L2-only rtnetlink requests;
5. apply the ready virtual profiles.

Step 5 starts after step 4 has recorded its ACKs or failures. It does not wait
for physical carrier. Virtual profiles are ordered by `up_priority` and
dependency order. Boot virtual work runs as one operation with one commit and
one compensation boundary.

A controller with `auto-connect: true` attaches all of its declared ports even
when a port profile is manual. A manual port does not remove its controller and
a manual controller does not remove its ports.

## Protocol Endpoints

The target model is:

- one OS thread owns all DHCPv4 clients on a current-thread runtime;
- one separate OS thread owns all DHCPv6 clients using mozim;
- one OS thread owns shuli and all Wi-Fi PHY work;
- protocol endpoints never mutate kernel state;
- the commander applies leases under the apply lock.

Wi-Fi association reporting is implemented: shuli state changes are converted
to typed `LinkUp`/`LinkDown` notifications only after shuli reports a completed
association, and every transition gets a new event/task UUID. The commander
wakes the layer-3 reconciliation path on those events.

DHCPv4 and DHCPv6 run on their dedicated endpoint threads and report typed
lease and session events. Lease application remains serialized under the
global apply lock.

## Apply Execution

An apply executor owns one operation per request. It spawns a new apply
thread, acquires one global apply lock, executes one transaction with
verification and rollback, publishes progress and the final reply, then
releases the lock.

The global `apply_gate` serializes applies, and queries do not take it. The
former detached-work scheduler and its public status/cancel commands have
been removed. There is no retained work registry: each apply is correlated by
`TaskId` and `OperationEvent`.

## Shutdown

1. main requests shutdown;
2. the commander stops accepting new mutations;
3. endpoints stop their timers and protocol work;
4. apply work finishes or is cancelled within the shutdown deadline;
5. durable state is flushed;
6. the switch is stopped last.

The switch must never be stopped while an endpoint may still publish an event.

## Generation Rules

- Link events carry a `LinkId` including incarnation.
- DHCP notifications carry profile, link, network key, profile generation and
  session/link generation.
- Wi-Fi notifications carry PHY, association generation, SSID and network key.
- Wait events carry task ID, link generation and hold duration.
- Apply results carry task ID, revision and operation ID.
- Stale events are ignored for mutation but may still be logged.

## Implementation Status

Implemented:

- dedicated switch thread, static endpoint table, unbounded ingress and
  per-endpoint egress;
- UUIDv6 event/task IDs and explicit source/destination routing;
- fatal unknown and disconnected destinations, with endpoint shutdown
  acknowledgements before the commander exits;
- typed API, link, log, DHCPv4/DHCPv6, Wi-Fi, operation and apply payloads;
- API endpoint local pending map, timeouts, cancellation and closed-client
  reply dropping;
- end-to-end API readiness Ping/Pong on the real control socket;
- `TaskId::nil()` log handling through the commander to daemon stderr;
- monitor wait registration, immediate predicate checks, hold time,
  65-second audit, direct endpoint-to-endpoint replies and idle sleep/wake;
- boot link-up wait registration and L2-only admin-up ordering;
- shuli-confirmed Wi-Fi `LinkUp`/`LinkDown` notifications with new task IDs;
- one dedicated DHCPv4 endpoint thread driving all mozim clients;
- one dedicated DHCPv6 endpoint thread driving all mozim clients;
- direct DHCPv4/DHCPv6 status queries from the commander;
- apply executor threads behind one global apply lock;
- event-driven commander without a periodic reconciliation timer or the
  legacy activation-monitor registry;
- one boot virtual transaction with a single commit and compensation
  boundary;

Remaining:

- client-visible log relay to the waiting API connection;
- MACsec/IPsec supervised switch workers;
- Wi-Fi command routing through a switch endpoint;
- DHCPv6 stateless mode support (pinned mozim has no Information-Request
  mode);
- deterministic event-injection tests for ordering, stale generations, link
  flaps, timeouts and shutdown.
