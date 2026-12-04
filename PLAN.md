# Zyri Implementation Plan

Status: Draft

## Purpose

Zyri is a Linux networking daemon for three primary use cases:

- Daily laptop Wi-Fi connectivity.
- General Linux server networking.
- Deterministic networking on robotic Linux systems.

It should be fast, small, predictable, and easy to operate. It should own
the network stack it manages rather than coordinate with another network
manager.

The daemon binary is `zyrid`. The command-line binary is `zyri`.

Nipart provides useful behavioral references and regression tests, but its
architecture should not be copied wholesale. Its kernel logic, DHCP and
DNS edge-case handling, verification model, and integration tests should
be preserved selectively.

## Product constraints

The following decisions are fixed for this design:

- Zyri does not attempt to coexist with NetworkManager or
  systemd-resolved.
- When DNS management is configured, Zyri owns `/etc/resolv.conf`.
- The DNS cache supports UDP and TCP DNS only.
- DNS forwarding supports longest-suffix group matching.
- Wi-Fi uses shuli only.
- There is no wpa_supplicant or iwd backend.
- Zyri does not coordinate with another Wi-Fi manager.
- Non-root users may query non-secret state and configuration.
- Only root may query secrets or modify state.
- Capability reduction is deferred until after the initial implementation.
- The default build supports and compiles every implemented interface type.
- The default build targets laptop and server users.
- Embedded users use Cargo features to disable unwanted capabilities.
- Only `zyrid` and `zyri` are installed as executables.

## Goals

- Start quickly and remain idle with negligible CPU use.
- Provide a complete default build for laptop and server users.
- Provide a substantially smaller opt-in build for embedded systems.
- Make status queries fast and available without loading the apply path.
- Make configuration changes transactional and observable.
- Keep Wi-Fi reconnect, DHCP, routing, and DNS updates event-driven.
- Support operation inside a network namespace over time.
- Create a stable machine-readable API for robotics automation.

## Non-goals

- Coexisting with another DNS or network manager.
- Supporting multiple Wi-Fi supplicant implementations.
- DNS-over-TLS or DNS-over-HTTPS in the cache.
- A public third-party binary plugin ABI.
- Separate helper executables for optional interface types.
- Runtime loading of interface implementations.
- Capability-based sandboxing in the first milestone.

## Implementation Priorities

The plan ships core host connectivity before specialized topology and
security features.

### P0 - Core Host Connectivity

P0 features are one release priority. Dependency order within this group
is defined by the milestone index.

- IP addresses: static IPv4 and IPv6, DHCPv4, SLAAC, and basic DHCPv6.
- Routes: static routes, route rules, default gateways, and route repair
  after address, DHCP, or router-advertisement changes.
- DNS: resolver-file ownership and an internal cache that accepts and
  forwards only UDP and TCP DNS.
- Wi-Fi: scan, profile selection, WPA2-PSK and WPA3-PSK, reconnect,
  suspend/resume, and rfkill through shuli.

### P1 - Advanced Networking

Bridge, bond, VLAN, IPVLAN, VRF, VXLAN, Open vSwitch, WireGuard,
MACsec, IPsec, and other specialized interface or security types follow
the first core release. They must not delay the P0 milestones.

Each P1 milestone must preserve the feature-isolation and release
hardening contracts established by the P0 milestones.

## Current Nipart Review

Nipart currently has about 49k production Rust lines, 23k Rust test lines,
222 lockfile packages, and roughly 65 MB of release binaries. The large
binary size comes primarily from dependency and crate coupling rather than
from the core network operations.

Specific issues to correct:

- The monolithic `nipart` library makes the CLI link netlink, DHCP, Wi-Fi,
  and other engine code.
- The daemon uses a fixed ten-thread Tokio runtime.
- Core Wi-Fi runs as a generic out-of-process plugin.
- Managers call each other and perform hidden transactions.
- One global mutex serializes unrelated interface operations.
- Desired settings and live observations share schema types.
- Task channels are mostly unbounded.
- The IPC path parses JSON into a generic value and deserializes again.
- Runtime state files are not written as one atomic snapshot.
- Corrupt saved state is deleted automatically.
- IPC and manager messages use a string-only error model.

## Proposed Architecture

```text
zyri CLI
   |
   | versioned Unix IPC
   v
zyrid
   |
   +-- API and authorization
   +-- job manager
   +-- event-driven reconciler
   +-- desired graph and observed snapshot
   +-- planner, executor, verifier, rollback
   |
   +-- rtnetlink and nl80211 adapters
   +-- DHCP workers
   +-- shuli Wi-Fi worker
   +-- UDP/TCP DNS cache
   +-- resolver-file writer
   +-- compiled interface and security feature modules
```

The reconciler is the only component that turns observed events and
desired configuration into network changes. Adapters report facts and
execute plans. They do not call each other.

Example facts:

```text
LinkChanged
AddressChanged
RouteChanged
WifiAssociated
DhcpLeaseAcquired
RaAdvertisementReceived
GatewayChanged
SuspendResumed
ResolverChanged
```

The planner is synchronous and free of kernel I/O. It produces an ordered
action plan. The executor applies the plan, verifies the result, and either
commits or rolls back.

## Crate Boundaries

Use a small number of internal crates:

- `zyri-model`: profiles, desired state, observed state, events, and errors.
- `zyri-proto`: versioned API commands, replies, and event subscriptions.
- `zyri-client`: synchronous Unix socket client for the CLI.
- `zyri-engine`: validation, dependency graph, planning, and transactions.
- `zyri-linux`: rtnetlink, nl80211, DHCP, resolver, and host integration.
- `zyri-wifi`: shuli integration and the Wi-Fi state machine.
- `zyri-dns`: UDP/TCP cache and resolver-file ownership.
- `zyri-ovs`: Open vSwitch integration.
- `zyri-macsec`: MACsec, EAPOL, and MKA integration.
- `zyri-ipsec`: IKEv2 and XFRM integration.
- `zyri-integ-tests`: dev-only integration-test package and fixtures.
- `zyrid`: daemon binary.
- `zyri`: CLI binary.

Feature crates are linked into `zyrid`. They do not produce additional
executables and do not use helper sockets.

The CLI must not link Tokio, netlink, shuli, DNS cache code, or platform
adapters.

`integ_tests/` is a standalone test package excluded from the production
workspace. It is never linked into production binaries or installed.

## State Model

Keep desired, runtime, and observed state separate.

- Desired state is durable administrator intent.
- Runtime state is selected profiles, jobs, leases, and state-machine
  progress.
- Observed state is what the kernel and external systems currently report.

Wi-Fi must use separate types:

- `WifiProfile`: SSID, security material, priority, and BSSID pin.
- `WifiDesired`: selected profiles and link policy.
- `WifiObserved`: association, authentication, BSS, signal, and rates.

Do not mix query-only signal and bitrate fields into the configuration
type.

## Transaction Model

Every change follows this sequence:

1. Validate desired configuration.
2. Obtain a short commit lock.
3. Capture relevant preconditions and a runtime snapshot.
4. Compile affected resources into an action plan.
5. Execute only actions for affected resources.
6. Verify the post-apply state.
7. Commit durable state, or run the inverse plan.

Use resource leases keyed by network namespace and stable interface
identity. A long Wi-Fi operation on `wlan0` must not block unrelated work
on `eth0`.

Every operation has a deadline. There are no ten-minute RPC calls. An
apply creates a job, and a client may explicitly wait for that job.

## API and Jobs

The public API should expose:

- `status`
- `show --config`
- `jobs`
- `job status`
- `apply`
- `cancel`
- `events`
- `wait-online`

An apply returns a job ID immediately. `zyri apply --wait` is a convenience
for scripts that need synchronous behavior.

Version the protocol at connection setup. Use bounded message sizes,
bounded channels, request IDs, and explicit deadlines. JSON is acceptable
for the first implementation because message volume is low, but decode
typed messages directly instead of decoding into a generic value and then
deserializing a second time.

## Event-Driven Runtime

Use a current-thread Tokio runtime by default. Add worker threads only where
measurements show a need.

- Keep one long-lived rtnetlink monitor per monitored network namespace.
- Reuse long-lived control handles where practical.
- Maintain an event-updated observed snapshot.
- Query only affected resources after an event.
- Allow an explicit fresh query for diagnostics.
- Use bounded channels with backpressure.
- Coalesce bursts of link or address events.

Daemon startup must not wait for plugin discovery. Supported capabilities
are fixed at build time.

### Event Ownership

Raw kernel, udev, shuli, DHCP, and resolver notifications are observations,
not commands. An adapter may update the observed snapshot and mark affected
resources dirty. Only the reconciler turns those observations into planned
and executed changes.

Every normalized event carries:

- The network namespace and a namespace-local resource key.
- A source sequence or observation generation.
- An optional cause, including the job and plan step for changes initiated by
  Zyri itself.
- The observed facts and the resource facets they invalidate.

Resource keys must not rely on kernel interface names alone:

- `LinkId` is the netns, ifindex, and a link incarnation unique for that
  presence of the interface. A name or ifindex can be reused after deletion.
- A `LinkSelector` from configuration may match a persistent identity such as
  permanent MAC or sysfs device path, or an explicitly configured current
  name or alternate name. Selector resolution is retried when a matching link
  appears.
- A DHCP session ID includes the link incarnation, Wi-Fi network key when
  applicable, address family, and profile generation.
- A DNS cache group has a stable configured group ID and a path generation.

Raw events from independent sources may arrive out of order. The reconciler
must decide from the resulting facts and generations, not from arrival order.
An event that is stale for its resource is ignored without regressing the
snapshot.

### Startup and Device Readiness

The boot path uses one kernel monitor for all links instead of opening a
socket per configured NIC. Per-NIC logical watches are registered against
`LinkSelector`s because the final interface name and ifindex may not exist
when `zyrid` starts.

The startup sequence is:

1. Load and validate desired configuration without mutating the network.
2. Create the rtnetlink multicast subscription before collecting the initial
   link, address, route, and rule dump.
3. Start the udev network-device observation before enumerating already
   present network devices.
4. Build an observed snapshot with an explicit snapshot generation.
5. Resolve every configured physical-link selector into one of `Absent`,
   `KernelSeen`, `UdevPending`, or `Ready`.
6. Apply only resources whose dependencies are ready. A configured NIC that
   is absent or still being processed remains pending without blocking the
   control socket, DNS cache, or unrelated interfaces.

The historical `systemd-udev-settle.service` is deliberately not a startup
dependency. It waits for unrelated devices and still cannot guarantee that a
future hotplug has completed. Instead, the link is gated until its udev
processing is complete and a later `add` or `change` event can release the
same logical watch. If no later event is emitted when udev finishes, the
pending link is rechecked until it becomes ready. The readiness check must
validate the current sysfs/udev identity, not just treat an ifindex-keyed
udev-database file as forever valid after index reuse.

The systemd unit should be ordered after `systemd-udevd.service` and
`network-pre.target`, before `network.target`, and use readiness notification.
`READY=1` means configuration is loaded, the control API is available, and
the monitors plus initial snapshot are installed. It does not mean every
physical NIC has appeared or every auto-connect profile is online; those are
reported by boot activation status and `wait-online`.

### Reconciliation Rules

- A link becomes applicable only after the kernel has exposed it and its
  udev processing is complete.
- For an auto-connect physical profile whose desired state is up, first bring
  the link administratively up, then gate layer-3 configuration on carrier.
  Wi-Fi layer-3 configuration is gated on association instead.
- Do not trust only `operstate` for carrier. For non-Wi-Fi links, use the
  `IFF_LOWER_UP` or carrier attribute as the prompt carrier signal and
  reconcile any later operational-state change.
- A burst may coalesce dirty resources, but it must not discard the latest
  generation. If a new observation arrives while an apply is running, the
  resource remains dirty and is reconciled again.
- Apply actions under a resource lease. Independent links, PHYs, DHCP
  sessions, and DNS groups may progress concurrently.
- Do not pause the kernel monitor while applying. Prefix events caused by
  Zyri's own operation with its job and plan-step cause, then still reconcile
  the observed result after the operation.
- Ignore wireless-only `RTM_NEWLINK` telemetry that has no association
  information and cannot change link state. Shuli is authoritative for Wi-Fi
  association facts.
- Bound missed-notification damage with a periodic full reconciliation. Use
  a short interval while resources are pending and a longer idle interval;
  this is recovery, not the primary activation mechanism.

### Required Event Policies

| Trigger | Required policy |
| --- | --- |
| Configured NIC appears, initially or by hotplug | Resolve its selector and incarnation. Wait for udev completion, bind the logical watch, and bring the desired administrative state up. Selector binding and activation are idempotent; carrier or association controls the later layer-3 step. |
| Wi-Fi transitions from an established link to offline | Immediately clear stale retry/scan backoff for that PHY and request an active scan. If a scan is already in flight, queue exactly one fresh rescan after it. Cancel the queued scan if association returns first. Only the connected-to-offline transition starts this recovery; duplicate offline events do not. |
| Wi-Fi association changes to a different SSID | Retire the old address-configuration epoch, cancel its DHCP workers, reject late results from the old epoch, withdraw old DHCP-learned state, and start the selected profile plus a fresh DHCP exchange for the new network. Do not send a release to the old lease through the new SSID. A BSSID change or roam within the same SSID does not restart DHCP. |
| Non-Wi-Fi carrier transitions up | If the matching profile has `auto-connect: true`, activate its saved configuration. This is an internal saved-config reconciliation, not a rewrite of desired state. Record the link incarnation, profile generation, and activation outcome so duplicate carrier events do not repeatedly start DHCP. `auto-connect: false` is only activated by an explicit request. |
| Route or policy rule change can alter the path to a DNS group's upstreams | Mark candidate groups dirty before further cache use, resolve the current route for each upstream, and compare path fingerprints. Increment only the changed group's path generation, flush its positive and negative entries, and clear its upstream failure cooldown. An unrelated route change that leaves every fingerprint unchanged causes no flush. |

Carrier loss on a wired link stops the active address-configuration session
and marks its dynamic state stale, but does not erase the saved profile. On
the next carrier-up event the profile is reconciled again. A valid saved DHCP
lease may be renewed or rebound after a same-network reconnect; a changed
Wi-Fi SSID always starts a new DHCP session.

### Wi-Fi Event Contract

Shuli remains authoritative for association, authentication, scan, and
disconnect state. The Wi-Fi worker attaches a monotonically increasing
association generation to every emitted association fact.

- `WifiOffline` includes the PHY link identity, reason, previous SSID and
  BSSID, and association generation.
- `WifiAssociated` includes the PHY link identity, SSID bytes, BSSID, security
  mode, selected profile, and association generation.
- Every scan request has a scan generation tied to the association
  generation that caused it. Scan results from an obsolete generation are
  discarded.
- The transition from offline to scan is immediate. Bounded backoff applies
  only after failed scan or connection attempts; it must never carry across
  a transition from an established connection.

`WifiNetworkKey` is based on the associated SSID and the profile that owns the
connection. A different key invalidates the IP configuration epoch as
described above. A same-SSID BSSID change is treated as roaming, not as a new
network.

### DNS Group Invalidation

For each DNS group and upstream nameserver, maintain a route-path fingerprint
derived from the kernel's actual route lookup, including:

- Address family, route table, VRF or rules that select the table.
- Output interface incarnation, source address, gateway or next hop, metric,
  and route type.
- The group's required upstream binding, when configured.

Any link, address, route, or route-rule observation can change this path.
The reconciler marks candidate groups dirty first, then performs targeted
route lookups and compares fingerprints. While a group is dirty, its old
cache entries must not be served. A group whose fingerprint changed gets a
new path generation; only its entries and failure state are invalidated.
Responses started under an older generation may be returned to their
existing waiter but must not populate the new generation's cache.

Cache entries therefore need to record the group ID and path generation.
The current reference `mudz` cache is globally keyed and its network-change
notification only resets upstream failure state, so Zyri must add or wrap a
group-scoped invalidation capability rather than assume that notification
refreshes cached answers.

## Wi-Fi

Shuli is the only Wi-Fi implementation. There is no supplicant backend
trait, no wpa_supplicant integration, and no iwd integration.

Run shuli in the daemon or in a dedicated internal Wi-Fi worker without a
generic plugin protocol. The worker should own long-lived per-PHY state and
expose typed commands and events to the reconciler.

Model Wi-Fi as an explicit state machine:

```text
Disabled -> Scanning -> Selected -> Associating -> Authenticating
         -> AddressConfiguration -> Verifying -> Online
         -> Degraded -> Reconnecting
```

Requirements:

- Per-PHY serialization, with independent PHYs allowed to progress in
  parallel.
- Bounded association, authentication, and DHCP deadlines.
- Immediate reaction to netlink carrier and association changes.
- Reconnect after AP loss without stale backoff.
- Resume handling after system suspend.
- rfkill and radio control.
- Hidden SSID, BSSID pin, roaming threshold, and profile priority support.
- Secret values excluded from normal logs and non-root replies.

Zyri assumes the operator has disabled any other Wi-Fi manager. The code
does not inspect or coordinate with one.

## DNS Resolver

When DNS management is configured, Zyri is the sole owner of
`/etc/resolv.conf`.

- Replace the path atomically with the Zyri-generated file.
- If the path is a symlink, replace the symlink itself.
- Do not call or coordinate with systemd-resolved.
- Do not merge entries owned by other network managers.
- The generated file contains exactly the resolver state selected by
  Zyri.
- Report an error if the file cannot be replaced, but do not fall back to
  another manager.

The resolver state must include static servers, DHCP-learned servers,
DHCPv6 or RA-learned servers where implemented, search domains, and
options.

## DNS Cache

The internal cache supports UDP and TCP DNS only.

It must support:

- UDP client transport.
- TCP client transport for truncated UDP responses.
- UDP and TCP listeners.
- Positive and negative caching.
- TTL decrement on cache hits.
- TTL zero handling.
- OPT/EDNS parsing without caching OPT records.
- Bounded memory and eviction.
- `/etc/hosts` loading when configured.
- Search and routing groups with longest-suffix matching.
- Per-link or per-interface upstream binding where needed.
- Explicit invalidation when the network path for a group changes.

Do not implement DNS-over-TLS or DNS-over-HTTPS. The DNS cache module must
not add TLS, HTTP, or certificate dependencies. Other enabled features may
use TLS when their protocol requires it.

Use one DNS codec. If `mudz` remains the implementation source, disable its
default features and expose only UDP/TCP and caching. Pin a release or a
specific revision.

## Persistence and Recovery

Use these locations:

- `/etc/zyri`: administrator-owned configuration.
- `/var/lib/zyri`: durable runtime state, secrets, and leases.
- `/run/zyri`: sockets and other ephemeral runtime state.

Persist runtime state as one versioned snapshot:

1. Write a temporary file.
2. Flush and `fsync` the file.
3. Rename it over the previous snapshot.
4. `fsync` the containing directory.

Keep the last known-good snapshot. Quarantine corrupt state instead of
deleting it. In laptop mode, start from the last good state and report
degraded status. In robotics mode, use a configurable fail-closed policy.

Persist DHCP leases so a daemon restart does not force an immediate
full DHCP discovery when an existing lease is still valid.

## Privilege Model

The initial daemon runs as root.

- A peer with UID 0 may query secrets and submit changes.
- A non-root peer may query non-secret runtime state and configuration.
- Secrets are excluded at serialization time, not removed by the client.
- Mutating operations are rejected for non-root peers.
- Peer identity is obtained with `SO_PEERCRED`.

No group-based roles or Polkit integration are required initially.

Later capability work should move from full root toward the minimum Linux
capabilities needed for rtnetlink, nl80211, DHCP, resolver-file updates,
and enabled feature modules.

## Error Model

Replace string-only errors with:

- A stable machine-readable error code.
- A human-readable message.
- Operation context such as interface, profile, and resource ID.
- Retryability.
- An optional underlying cause.
- A transaction or job ID.

Do not classify every I/O error as a programming bug.

## Compile-Time Feature Strategy

### Decision

Remove the generic plugin system completely.

- There is no public plugin API.
- There is no plugin discovery.
- There are no helper executables.
- There is no runtime loading of interface implementations.
- There are no plugin sockets or companion daemons.

All interface and security implementations are native Zyri libraries
linked into `zyrid` according to compile-time features.

### Default Build

The default Cargo feature set is intended for laptop and server users. It
supports and compiles every implemented interface type, including:

- Ethernet and veth.
- Loopback and dummy.
- Linux bridge and bond.
- Open vSwitch bridge and interfaces.
- VLAN, IPVLAN, VRF, and VXLAN.
- WireGuard and MACsec.
- Wi-Fi physical and configuration interfaces.
- IPsec and XFRM.
- Static addresses, routes, route rules, DHCP, and DNS.

The supported type list follows the final support matrix. An interface
type is included in the default build once its implementation is part of
a release.

An illustrative feature layout:

```toml
[features]
default = ["full"]

full = [
  "core-network",
  "wifi",
  "dns-cache",
  "ovs",
  "macsec",
  "ipsec",
]

core-network = []
wifi = ["dep:shuli-wifi"]
dns-cache = ["dep:mudz"]
ovs = []
macsec = ["dep:shuli-wired"]
ipsec = ["dep:shuli-ipsec"]
```

The actual feature layout will separate kernel virtual interface types if
that produces a useful embedded build without fragmenting the common
source.

### Embedded Builds

Embedded users may remove unwanted capabilities at compile time. For a
Wi-Fi-only appliance:

```console
cargo build --release --package zyrid --no-default-features \
  --features core-network,wifi,dns-cache
```

The binary is still named `zyrid`. The CLI is still named `zyri`.

Requirements for feature isolation:

- Optional schema types must be behind the same features as their
  implementations.
- Optional protocol messages and configuration parsers must be feature
  gated.
- Shared crates must not unconditionally reference disabled features.
- `zyri capabilities` reports the capabilities compiled into `zyrid`.
- Configuration containing a disabled interface type fails with a clear
  unsupported-capability error.
- The CLI does not require network engine, crypto, or netlink features.

### Cost Model

The default full build accepts a larger binary in exchange for supporting
laptop and server users without separate packages or processes.

The M10 implementation measured the local shuli libraries directly. The
default daemon resolves 108 production packages and produces an approximately
11.11 MB release binary. The embedded `core-network,wifi,dns-cache` profile
resolves 105 packages and produces an approximately 11.11 MB release binary.
The CLI grows to about 2.27 MB because the shared Wi-Fi schema is available to
configuration replies.

Production builds disable shuli-wifi's enterprise feature, so the daemon
retains the personal-network crypto stack without rustls. `shuli-ap` and its
enterprise/test dependencies are dev-only and do not enter installed binaries.

These are measured release sizes, not final targets. They show that the
correct embedded strategy remains feature removal, not process separation.

### Failure Domain

All enabled features share the `zyrid` process and failure domain.

- Feature modules must not panic on malformed external input.
- Protocol parsers must be fuzzed.
- Feature failures must return typed errors.
- One failed feature must not corrupt core state or terminate `zyrid`.
- Disabled features must start no tasks and allocate no runtime state.

There is no supported third-party binary interface. Vendors may contribute
a native feature upstream or maintain a downstream build.

## Dependency Rules

- The default CLI depends only on the model, protocol, and synchronous
  client.
- The default daemon includes every released interface capability.
- Embedded builds include only explicitly selected capabilities.
- Tokio features are declared per crate.
- YAML parsing and emission uses `rmsd_yaml`.
- Netlink encoding, transport, route access, generic-netlink, and
  nl80211 access use the rust-netlink crates.
- One netlink protocol stack generation is used at a time.
- Duplicate major versions in the production dependency graph are treated
  as defects unless documented.
- Git dependencies are pinned or replaced by releases.
- Optional features must not silently activate heavy default features.
- Dependency growth requires a documented reason.

Track these budgets in CI:

- Binary size for `zyri`, the default `zyrid`, and embedded `zyrid`
  profiles.
- Production dependency count for the default feature set.
- Production dependency count for a minimal embedded feature set.
- Cold startup time.
- Idle CPU and wakeups.
- Status query latency.
- Apply planning latency.
- DNS cache hit latency.
- Peak memory use.

## Testing Strategy

Use three test layers:

1. Pure unit tests for models, validation, planning, verification, and
   error mapping. Unit tests live in `src/<crate>/unit_tests/` and must run
   with plain `cargo test` without root privileges or real network changes.
2. Integration tests for links, addresses, routes, DHCP, DNS, OVS,
   MACsec, and resolver-file replacement. Integration test code lives in
   `integ_tests/`, grouped by area, for example
   `integ_tests/ip/dhcpv4_test.rs` and
   `integ_tests/wifi/wpa2_test.rs`.
3. Wi-Fi tests using `mac80211_hwsim` and `shuli-ap` directly.

The `integ_tests` package is outside the production workspace. It uses
`rstest` for named fixtures and parameterized cases. Shared fixtures live
in `integ_tests/src/fixtures.rs` and provide scoped guards for temporary
state, daemon processes, network namespaces, veth pairs, dummy links,
privileged execution, and `shuli-ap`.

Use function-scoped fixtures by default and RAII for teardown. The
`netns` fixture re-executes a test inside a private network and mount
namespace; the `root` fixture re-executes a host-namespace test as root.
Unit tests are run with:

```console
make unit-test
```

Integration tests are run single-threaded and include ignored cases:

```console
make integ-test
```

The integration suite requires passwordless sudo, `dnsmasq`, a working
OVS kernel datapath, and `mac80211_hwsim` for the live cases. Do not depend
on the `shuli-apd` or `shuli-apctl` binaries. Pytest is not part of the
Rust test framework; Python policy helpers use the standard-library
`unittest` runner. `make check` runs both unit and integration tests.

Port relevant nipart tests as behavioral tests rather than preserving its
internal module structure.

Required fault tests:

- Service boot with physical NICs absent or still udev-pending.
- Link and udev notification races and ifindex reuse.
- Wi-Fi association loss and reconnect.
- Wi-Fi offline during an existing scan.
- Wi-Fi SSID change during an active DHCP session.
- Wrong Wi-Fi password.
- Suspend and resume.
- DHCP lease renewal and daemon restart with a saved lease.
- Route removal caused by address expiry.
- Default gateway replacement and DNS group invalidation.
- Unrelated route change without false DNS group invalidation.
- Corrupt state snapshot.
- Interrupted atomic state write.
- Client disconnect during a long operation.
- DNS upstream failure and recovery.
- Truncated UDP response over TCP.
- OVS daemon unavailable.
- MACsec state and key lifecycle failure.
- IPsec state and key lifecycle failure.
- Disabled feature configuration.

Fuzz the DNS packet parser and configuration decoders.

## Milestones

### Milestone Execution Contract

Every milestone must be executable by a fresh worker with no prior chat
history. Before starting work, the worker must:

1. Read `AGENTS.md` and the relevant sections of this plan.
2. Inspect the current source for crates and APIs named by the milestone.
3. Check the working tree and preserve unrelated changes.
4. Run the existing relevant tests before changing code.
5. Implement only the current milestone.
6. Add tests for every new behavior and failure path.
7. Run formatting, linting, unit tests, and applicable integration tests.
8. Update this plan if an implementation fact invalidates a contract.
9. Avoid implementing work assigned to later milestones in the milestone
   index.
10. Avoid creating a git commit unless the user explicitly requests one.
11. Mark the milestone in progress before implementation.
12. Mark it complete only after recording handoff notes.

A milestone is complete only when all of its exit criteria are met. Passing
local tests alone is not sufficient if documentation, feature isolation,
or cleanup requirements remain.

The following rules apply to every milestone:

- `zyrid` is the only daemon executable.
- `zyri` is the only CLI executable.
- Optional interface implementations are Cargo features, not executables.
- Runtime loading and plugin discovery are prohibited.
- The default feature build includes every implemented capability.
- Embedded feature builds must compile without disabled dependencies.
- Non-root peers receive non-secret state only.
- Root is required for secrets and mutations.
- Errors use stable machine-readable codes and typed context.
- Long-running operations expose jobs and deadlines.
- Disabled features must not create tasks or allocate runtime state.

### Milestone Index

Milestone IDs are stable labels. The table order is authoritative for
execution priority; detailed sections below remain ordered by ID.

| Priority | ID | Outcome | Depends on | Status |
| --- | --- | --- | --- | --- |
| P0 | M01 | Workspace and core contracts | - | Complete |
| P0 | M02 | IPC, daemon, CLI, and jobs | M01 | Complete |
| P0 | M03 | Kernel observed state | M02 | Complete |
| P0 | M04 | Transactions and static networking | M03 | Complete |
| P0 | M05 | Persistence and recovery | M04 | Complete |
| P0 | M08 | DHCPv4 lifecycle | M04, M05 | Complete |
| P0 | M09 | IPv6 lifecycle | M08 | Complete |
| P0 | M10 | Wi-Fi through shuli | M03, M08, M09 | Complete |
| P0 | M11 | Resolver-file ownership | M08, M09 | Complete |
| P0 | M12 | UDP/TCP DNS cache | M11 | Complete |
| P0 | M16 | Core feature isolation and embedded builds | M08-M12 | Complete |
| P0 | M17 | Core release hardening and privilege reduction | M16 | Complete |
| P1 | M06 | Virtual L2 interfaces | M04, M05 | Complete |
| P1 | M07 | Virtual L3, tunnels, and WireGuard | M06 | Complete |
| P1 | M13 | Open vSwitch | M06, M07 | Complete |
| P1 | M14 | MACsec and MKA | M07 | Complete |
| P1 | M15 | IPsec and XFRM | M04, M07 | Planned |

### M01 - Workspace and Core Contracts

Depends on: none.

Goal: Create a stable workspace and define the contracts used by all later
milestones.

Deliverables:

- Define the workspace members described in Crate Boundaries.
- Create the `zyrid` and `zyri` binary targets.
- Define the error code, context, retryability, and cause model.
- Define feature names and the default full feature set.
- Add formatting, lint, test, and dependency checks.
- Establish dependency budgets and duplicate-version checks.

Exit criteria:

- The default workspace builds without networking functionality.
- An embedded feature selection builds.
- Only `zyrid` and `zyri` are generated as installed binaries.
- Public error types are serializable and machine-readable.
- No kernel operation, plugin code, or helper executable exists.

Tests:

- Model and error serialization round trips.
- Feature matrix smoke builds.
- Binary name and installation-layout checks.

Excluded:

- Unix socket protocol.
- Netlink.
- Interface mutation.
- DHCP, DNS, Wi-Fi, OVS, MACsec, or IPsec behavior.

### M02 - IPC, Daemon, CLI, and Jobs

Depends on: M01.

Goal: Provide the control-plane skeleton used by every feature.

Deliverables:

- Versioned Unix socket handshake and bounded message framing.
- Peer identity checks through `SO_PEERCRED`.
- Root and non-root command policy.
- Secret redaction at serialization time.
- Synchronous `zyri` client without Tokio or netlink.
- `zyrid` foreground lifecycle and signal handling.
- `ping`, `status`, `capabilities`, `jobs`, `job status`, and `cancel`.
- Bounded event and job channels with explicit deadlines.

Exit criteria:

- A non-root client can query redacted status and capabilities.
- A non-root client cannot query secrets or mutate state.
- Root can use all implemented commands.
- Oversized, malformed, timed-out, and incompatible frames fail cleanly.
- Client disconnects cancel or detach jobs according to policy.

Tests:

- Protocol version mismatch.
- Frame size limits and truncated messages.
- Peer credential policy.
- Secret redaction.
- Client disconnect during a job.
- Bounded queue saturation.

Excluded:

- Reading kernel network state.
- Applying any interface configuration.
- Wi-Fi, DHCP, or DNS behavior.

### M03 - Kernel Observed State

Depends on: M02.

Goal: Build the read-only observed-state foundation.

Deliverables:

- Long-lived rtnetlink monitor per network namespace with reconnect handling.
- Udev network-device adapter with an explicit settled/ready state.
- Monitor-before-dump startup barrier and fallback reconciliation.
- Link, address, route, rule, and network namespace identifiers.
- Stable link-incarnation identity plus durable selector matching.
- Event coalescing and snapshot generations.
- Cached status query and explicit fresh query.
- Read-only representation of Wi-Fi PHY information.

Exit criteria:

- `zyri status` reports current links, addresses, and routes.
- Status uses the observed snapshot by default.
- A fresh query detects changes made outside `zyrid`.
- Interface deletion and re-creation are handled without stale identity.
- A link is not reported as ready before its udev processing is complete.
- Events arriving between subscription and the initial dump are not lost.
- Unsupported or unreadable attributes are reported without aborting.

Tests:

- Network namespace link, address, and route changes.
- Link addition before udev completion followed by the ready event.
- Link and udev events delivered in either order.
- Service start with configured links absent and later hotplugged.
- Netlink disconnect and reconnect.
- Burst event coalescing.
- Interface index reuse.
- Snapshot generation consistency.

Excluded:

- Any mutation.
- DHCP or address lifecycle.
- Wi-Fi connection control.
- DNS resolution.

### M04 - Transactions and Static Networking

Depends on: M03.

Goal: Implement the first end-to-end configuration transaction.

Deliverables:

- Pure desired-state validation and planning.
- Resource leases keyed by netns and stable interface identity.
- Apply, verify, commit, and rollback pipeline.
- Loopback and Ethernet state, MTU, MAC, and static IP support.
- Internal activation of an auto-connect profile on non-Wi-Fi carrier up when
  `auto-connect: true`.
- Static IPv4 and IPv6 addresses.
- Static routes and route rules.
- Short commit lock with independent per-resource operations.

Exit criteria:

- Applying an unchanged state is a no-op.
- A failed verification restores the prior network state.
- A slow operation affects only its resource set.
- A job reports stage, attempts, deadline, and final result.
- A daemon restart does not leave an in-memory lock held.
- A carrier-up event activates an auto-connect profile once per link
  incarnation and does not mutate the saved configuration.
- Duplicate carrier events and reconciliation events are idempotent.

Tests:

- Pure planner and inverse-plan tests.
- Successful apply and idempotent re-apply.
- Verification failure and rollback.
- Interrupted operation.
- Unrelated interface concurrency.
- Partial route and address failures.

Excluded:

- Persisting desired state across daemon restart.
- Virtual interfaces.
- DHCP or IPv6 autoconfiguration.
- Wi-Fi, DNS, OVS, MACsec, or IPsec.

### M05 - Persistence and Recovery

Depends on: M04.

Goal: Make desired state durable and recovery deterministic.

Deliverables:

- Versioned configuration snapshot.
- Atomic temporary-file, `fsync`, rename, and directory-`fsync` writes.
- Separate non-secret and secret storage with restrictive modes.
- Last-known-good fallback and corrupt-state quarantine.
- Startup restore using the normal planner, executor, and verifier, split
  into per-resource boot activation work rather than one global transaction.
- Boot activation states for absent, kernel-seen, udev-pending, and ready
  links.
- Configurable laptop/server degraded mode and robotics fail-closed mode.

Exit criteria:

- A power-loss simulation cannot produce a partially written snapshot.
- Corrupt state is retained for diagnosis and never silently deleted.
- The last known-good state can be restored.
- Secrets are absent from non-secret logs and API output.
- Startup behavior is explicit when no state exists.
- Service readiness is independent from waiting for physical NICs.
- Missing NICs and unfinished udev processing stay visible and do not block
  unrelated resources or client operations.

Tests:

- Atomic write interruption at every stage.
- Corrupt primary and last-known-good files.
- Secret file permission checks.
- Restore success and failed-restore policy.
- Boot with absent NICs followed by hotplug.
- Boot with a NIC visible before udev has finished.
- Boot with unrelated slow udev devices.
- Concurrent readers during snapshot replacement.

Excluded:

- DHCP lease persistence behavior.
- Interface-specific feature implementations.
- Capability-based sandboxing.

### M06 - Virtual L2 Interfaces

Depends on: M04 and M05.

Goal: Support common server and robotics L2 topologies.

Deliverables:

- Dummy and veth interfaces.
- Linux bridge and bridge ports.
- Bond and bond ports.
- Dependency ordering for controllers and ports.
- Deletion and absent-state semantics.

Exit criteria:

- Interfaces and relationships are created, changed, and removed
  idempotently.
- Missing ports and cyclic dependencies fail before mutation.
- Rollback restores the previous controller and port relationships.
- Query output reports saved and observed state distinctly.

Tests:

- Create, modify, and delete for every supported type.
- Controller dependency cycles.
- Port move between controllers.
- Absent parent and absent port.
- Rollback after partial controller creation.

Excluded:

- VLAN, VXLAN, VRF, IPVLAN, OVS, and MACsec.
- DHCP and Wi-Fi.

### M07 - Virtual L3, Tunnels, and WireGuard

Depends on: M06.

Goal: Complete the non-security-specialized virtual network types.

Deliverables:

- VLAN and IPVLAN.
- VRF and VRF membership.
- VXLAN.
- WireGuard link, peer, and key configuration.
- Stable ordering across controllers, tunnels, addresses, and routes.

Exit criteria:

- Every supported type can be created, queried, changed, and removed.
- Addresses and routes follow their parent link lifecycle.
- WireGuard secrets are redacted and persisted separately.
- Apply and rollback handle dependent interface graphs.

Tests:

- Per-type create, query, update, and delete.
- VRF and tunnel route isolation.
- WireGuard peer updates and secret redaction.
- Parent deletion with dependents.
- Multi-level dependency rollback.

Excluded:

- OVS, MACsec, and IPsec.
- Wi-Fi and DHCP.

### M08 - DHCPv4 Lifecycle

Depends on: M04 and M05.

Goal: Add reliable DHCPv4-managed addressing and routing.

Deliverables:

- DHCPv4 start, renew, expiry, release, and shutdown.
- Link readiness and PHY authorization gating.
- Per-session generation IDs used to reject late worker results.
- DHCP restart on a changed Wi-Fi network key, without releasing the old
  lease through the new network.
- Address, route, MTU, and DNS-information facts.
- Persisted lease reuse after daemon restart.
- Central reconciler ownership of all resulting kernel changes.
- DHCP state exposed through status and jobs.

Exit criteria:

- No DHCP worker directly mutates unrelated network state.
- Lease renewal repairs routes removed with an expired address.
- Restart with a valid saved lease avoids unnecessary full discovery.
- A changed address-network key starts a fresh DHCP session and a delayed
  result from the previous session cannot alter the new interface state.
- A same-SSID BSSID roam does not restart DHCP.
- DHCP DNS facts are available to the resolver milestone.
- Failure and retry state is visible.

Tests:

- Acquire, renew, expire, and release.
- Saved lease restore.
- Session network-key change during an active lease.
- Late DHCP reply from an obsolete session.
- Same-SSID roam.
- Server unavailable and delayed server.
- Default-route replacement.
- DNS option and domain-search parsing.
- Shutdown with an active lease.

Excluded:

- IPv6 DHCP or RA.
- DNS cache behavior.
- Wi-Fi implementation.

### M09 - IPv6 Lifecycle

Depends on: M08.

Goal: Add production IPv6 host behavior.

Deliverables:

- Router discovery and SLAAC.
- DHCPv6 address and prefix information where supported.
- RA route, MTU, RDNSS, and DNSSL facts.
- Duplicate address handling.
- IPv6 default-route selection and DNS facts.

Exit criteria:

- IPv4 and IPv6 DHCP can run together without blocking.
- Address and route lifetimes are reflected in observed state.
- RA DNS information reaches the common resolver model.
- Expiry and route changes are reconciled.

Tests:

- RA with and without RDNSS and DNSSL.
- SLAAC address lifecycle.
- DHCPv6 address and prefix updates.
- Duplicate address detection.
- Simultaneous DHCPv4 and IPv6.
- Router disappearance and reappearance.

Excluded:

- DNS cache serving.
- Wi-Fi connection control.
- IPsec.

### M10 - Wi-Fi Through Shuli

Depends on: M03, M08, and M09.

Goal: Provide the laptop Wi-Fi state machine using only shuli.

Deliverables:

- Wi-Fi scan and profile selection.
- Open, WPA2-PSK, and WPA3-PSK connections.
- Hidden SSID, BSSID pin, priority, and roaming policy.
- Per-PHY serialization with parallel independent PHYs.
- Association generations and single-flight scan generations.
- Immediate offline-to-scan transition with coalescing of duplicate offline
  events.
- Wi-Fi network-key change detection that restarts address configuration.
- Association, authentication, address, verify, and online states.
- Carrier loss, reconnect, suspend, resume, and rfkill handling.
- Secret-safe status and logs.

Exit criteria:

- Connect, disconnect, reconnect, and scan have bounded deadlines.
- A disconnect triggers immediate recovery without stale backoff.
- An offline event while a scan is already running queues one fresh scan and
  never starts a concurrent scan on the same PHY.
- An SSID change retires the previous DHCP/address epoch while a BSSID-only
  roam keeps it.
- Suspend and resume re-check kernel association.
- No wpa_supplicant, iwd, plugin, or helper path exists.
- Wi-Fi profile changes preserve unrelated interfaces.

Tests:

- `mac80211_hwsim` open, WPA2, WPA3, and hidden networks.
- Wrong password and unsupported security.
- AP loss and reappearance.
- Duplicate and out-of-order offline/association events.
- Offline during an existing scan.
- SSID change during a connection and BSSID-only roam.
- SSID change during an active DHCP lease.
- Suspend and resume.
- Multiple PHY operations.
- Secret redaction and missing PHY behavior.

Excluded:

- Enterprise Wi-Fi unless added by a separate milestone.
- Non-shuli supplicant integration.
- DNS cache implementation.

### M11 - Resolver-File Ownership

Depends on: M08 and M09.

Goal: Make Zyri the sole owner of `/etc/resolv.conf` when configured.

Deliverables:

- Atomic resolver-file replacement.
- Symlink replacement instead of target modification.
- Static, DHCPv4, RA, DHCPv6, and cache-bind entries.
- Search-domain and resolver-option generation.
- No preservation or coordination of entries owned by other managers.
- Explicit failure when ownership cannot be established.

Exit criteria:

- The generated file exactly matches desired resolver state.
- A symlinked `resolv.conf` is replaced by a Zyri file.
- Interrupted writes cannot leave a partial resolver file.
- DNS facts changing through DHCP or RA update the file.
- Disabling resolver management restores a defined policy.

Tests:

- Static and dynamic source merge.
- Search-list ordering and truncation.
- Symlink and permission cases.
- Interrupted replacement.
- DHCP and RA updates.
- No systemd-resolved or NetworkManager integration path.

Excluded:

- DNS cache server.
- DNS-over-TLS or DNS-over-HTTPS.
- External resolver-manager integration.

### M12 - UDP/TCP DNS Cache

Depends on: M11.

Goal: Implement the embedded caching resolver.

Deliverables:

- UDP and TCP listeners.
- UDP forwarding and TCP retry for truncation.
- Positive and negative caching.
- Cache entries tagged by DNS group and path generation.
- TTL decrement, TTL zero, and OPT handling.
- Bounded cache and deterministic eviction.
- Longest-suffix domain groups.
- Interface or link scoped upstreams.
- Route-path fingerprints for each group upstream.
- Group-scoped cache and upstream-failure invalidation when a path changes.

Exit criteria:

- The cache has no TLS, HTTP, or certificate dependency.
- Group matching selects only the most specific matching domain.
- Cached responses decrement TTLs correctly.
- Malformed packets cannot terminate `zyrid`.
- Bind conflicts produce actionable errors.
- A changed route to one group's upstream flushes that group only.
- A route change which leaves the selected upstream paths unchanged does not
  flush the cache.
- Disabling the cache leaves the configured resolver behavior.

Tests:

- Cache hit, expiry, eviction, and disabled cache.
- NXDOMAIN and other negative responses.
- TTL zero and EDNS OPT handling.
- Truncated UDP response over TCP.
- Longest-suffix and overlapping groups.
- Default-route replacement, more-specific upstream route replacement,
  policy-rule change, interface down, and source-address change.
- Multiple groups whose upstreams use different interfaces and route tables.
- In-flight responses spanning a path-generation change.
- Network change and upstream failure recovery.
- Parser fuzz targets.

Excluded:

- DNS-over-TLS.
- DNS-over-HTTPS.
- DNSSEC validation unless separately scoped.

### M13 - Open vSwitch

Depends on: M06 and M07.

Goal: Support OVS natively through the common reconciler.

Deliverables:

- OVSDB JSON-RPC client.
- OVS bridge, port, interface, bond, VLAN, and external-ID support.
- OVSDB query and single-transaction apply.
- Relationship mapping between kernel and OVS interfaces.
- Explicit handling when ovsdb-server is unavailable.

Exit criteria:

- No OVS helper process or plugin socket exists.
- OVS changes use one OVSDB transaction.
- OVS and kernel interface state merge into one query result.
- Failed transactions do not leave partial logical changes.
- Disabling the `ovs` feature removes OVS dependencies and code.

Tests:

- OVSDB JSON-RPC framing and transaction errors.
- Bridge, port, bond, and VLAN operations.
- System and internal interface mapping.
- Missing ovsdb-server.
- Partial transaction failure.
- Cross-feature dependency and rollback.

Excluded:

- Third-party OVS plugins.
- Helper executables.

### M14 - MACsec and MKA

Depends on: M07.

Goal: Integrate `shuli-wired` natively.

Deliverables:

- MACsec netdev configuration.
- EAPOL and MKA session lifecycle.
- CAK, CKN, key-server, replay-window, and encryption settings.
- Secure-associated state reporting.
- Secret-safe persistence and diagnostics.

Exit criteria:

- MKA state is owned by a bounded `zyrid` worker.
- Key rotation and shutdown release kernel state correctly.
- Invalid keys fail before interface mutation.
- No MACsec helper process exists.
- Disabling the `macsec` feature removes its code and dependencies.

Tests:

- MKA key agreement with a test peer.
- Key rotation and replay-window behavior.
- Invalid key lengths and missing parent.
- Peer loss and recovery.
- Netdev deletion and shutdown cleanup.
- Secret redaction.

Excluded:

- Wi-Fi EAP.
- IPsec.
- Helper processes.

### M15 - IPsec and XFRM

Depends on: M04 and M07.

Goal: Integrate `shuli-ipsec` natively.

Deliverables:

- IKEv2 connection lifecycle.
- XFRM interface, state, and policy management.
- Point-to-point and site-to-site topology.
- Pre-shared-key and certificate authentication as scoped.
- Rekey, DPD, child-SA removal, and shutdown handling.
- Secret-safe status and persistence.

Exit criteria:

- IPsec state is owned by bounded `zyrid` tasks.
- XFRM state is reconciled after daemon restart.
- Authentication and timeout failures are surfaced as typed job errors.
- No IPsec helper process exists.
- Disabling the `ipsec` feature removes IKE, XFRM, and crypto code.

Tests:

- IKEv2 negotiation and child-SA creation.
- PSK and certificate failure cases.
- Rekey and DPD.
- XFRM policy and route interaction.
- Daemon restart reconciliation.
- Shutdown and child-SA cleanup.
- Parser and state-machine fuzzing.

Excluded:

- StrongSwan integration.
- Helper processes.
- Features not exposed by the selected `shuli-ipsec` contract.

### M16 - Core Feature Isolation and Embedded Builds

Depends on: M08 through M12.

Goal: Prove that the core-release default and reduced embedded builds are
both correct.

Deliverables:

- Audit every optional schema, protocol, task, and dependency.
- Feature-gate disabled interface types and protocol messages.
- Add `zyri capabilities`.
- Add unsupported-feature errors to configuration validation.
- Define supported minimal build profiles.
- Publish binary-size and dependency reports.

Exit criteria:

- The default build contains every implemented interface capability.
- Embedded builds contain no disabled feature symbols or dependencies.
- Disabled features start no tasks and allocate no runtime state.
- The same CLI and daemon names work for every feature combination.
- Configuration for a disabled feature fails before any mutation.

Tests:

- Compile selected feature combinations.
- Symbol and dependency inspection for disabled features.
- Capability mismatch between `zyri` and `zyrid`.
- Minimal Wi-Fi profile.
- Server full profile.
- Empty-core status and error behavior.

Excluded:

- Plugin or helper fallback.
- Runtime feature installation.

### M17 - Core Release Hardening and Privilege Reduction

Depends on: M16.

Goal: Prepare the core host-connectivity release for supervised
production deployment.

Deliverables:

- Resource usage and latency benchmarks.
- Long-running soak and crash-recovery tests.
- systemd unit with restart and filesystem hardening.
- systemd ordering after `systemd-udevd.service` and
  `network-pre.target`, before `network.target`, without
  `systemd-udev-settle.service`.
- Readiness notification after monitor and initial-snapshot installation,
  independent of physical NIC arrival.
- Minimum Linux capability analysis and deployment.
- Structured logs and transaction correlation.
- Packaging that installs only `zyrid` and `zyri`.
- Release notes and operator documentation.

Exit criteria:

- Default and embedded builds meet their agreed budgets.
- Idle operation has no unnecessary polling or thread churn.
- No known crash, data-loss, or rollback defect remains.
- Missing capabilities and permissions produce actionable errors.
- The service recovers from daemon and feature-worker failures.
- Only the two intended executables are installed.

Tests:

- Cold start, idle, status, apply, and reconnect benchmarks.
- Multi-hour soak with link and DHCP churn.
- Daemon termination during apply.
- Permission and capability denial.
- systemd restart and journald integration.
- Package-content inspection.

Excluded:

- New interface types not already in the support matrix.
- Runtime plugin support.

### Milestone Handoff Log

Each completed milestone adds an entry in this section. A clean-context
worker should use these entries to learn the implemented state without
reconstructing prior conversations.

Required fields per entry:

- Milestone ID and completion date.
- Implemented outcomes.
- Important deviations from this plan.
- Known limitations and deferred work.
- Relevant tests and how to rerun them.
- Recommended next milestone.

### M01 - Workspace and Core Contracts (2026-11-30)

Implemented outcomes:

- Created a virtual Cargo workspace with model, protocol, client, engine,
  Linux, Wi-Fi, DNS, OVS, MACsec, IPsec, CLI, and daemon packages.
- Added exactly two binary targets: `zyri` and `zyrid`. Installation checks
  reject helper executables and production use of `zyri-integ-tests`.
- Added serializable error codes, typed operation context, retryability,
  deterministic I/O classification, optional underlying causes, and
  transaction/job identifiers in `zyri-model`.
- Added the `default = ["full"]` feature set. `full` enables
  `core-network`, `wifi`, `dns-cache`, `ovs`, `macsec`, and `ipsec`.
- Added formatting, Clippy, test, feature-matrix, binary-layout,
  dependency-budget, production duplicate-major, license, and source checks
  through `make check` and CI.
- Set Rust 1.89 as the initial workspace MSRV and on the CI toolchain.
  M10 raised the MSRV to 1.96 to match the shuli dependency.
- Enforced an explicit runtime/build package allowlist for the CLI so
  netlink, shuli, crypto, engine, and platform code cannot enter
  transitively.
- Locked the initial dependency graph and established production package
  count and release binary size budgets.

Important deviations:

- The `core-network` feature gates both `zyri-engine` and `zyri-linux` so an
  empty embedded daemon does not link the engine.
- Workspace path dependencies declare the internal crate version explicitly
  so the wildcard-dependency policy can remain strict.
- Current budgets are M01 placeholder baselines and should be tightened
  with measured feature implementations rather than silently broadened.

Known limitations and deferred work:

- All feature crates are boundaries only. They contain no IPC, kernel,
  DHCP, DNS, Wi-Fi, OVS, MACsec, IPsec, or mutation behavior.
- The binaries only validate and print version and enabled-feature
  contracts. Runtime capability reporting belongs to M16.
- Dependency advisories and runtime startup, CPU, latency, and memory
  budgets remain release-hardening work.

Relevant tests and how to rerun them:

From the `dev` host, run the complete gate:

```console
cd /home/fge/Source/zyri_codex_work
RUSTUP_TOOLCHAIN=1.96.0 make check
```

The gate includes 12 Rust tests and 18 Python policy regression tests,
including rejection tests for forbidden dependencies and invalid layouts.
It executes `zyri` and `zyrid` runtime contracts, including `zyrid` under
default, empty, and embedded features, and checks their version and
capability output.
Targeted checks are `make unit-test`, `make integ-test`,
`make feature-matrix`, `make binary-layout`, `make dependencies`, and
`make deny`. The feature matrix includes the documented embedded command:

```console
cargo build --package zyrid --no-default-features \
  --features core-network,wifi,dns-cache
```

Recommended next milestone: M02 - IPC, Daemon, CLI, and Jobs.

### M02 - IPC, Daemon, CLI, and Jobs (2026-11-30)

Implemented outcomes:

- Added protocol version 1 with a typed client/server handshake, 4-byte
  big-endian length framing, a 64 KiB frame limit, request IDs, request
  deadlines, and direct serde decoding into protocol types without an
  intermediate generic JSON value.
- Added a synchronous `zyri` client using `std::os::unix::net::UnixStream`
  with no Tokio, netlink, engine, platform-adapter, or feature-crate
  dependency.
- Added `SO_PEERCRED` peer capture in `zyrid`. Effective UID 0 may request
  secrets, start control jobs, and cancel jobs. Non-root peers may ping,
  query redacted status, read capabilities, list jobs, inspect job status,
  and wait for a job.
- Made secret redaction part of serialization. Unauthorized values serialize
  as `[redacted]`, and secret debug output is also redacted.
- Added a foreground `zyrid` lifecycle with SIGINT/SIGTERM shutdown, stale
  socket handling, trusted parent-directory validation, inode-checked
  socket cleanup, a 64-client limit, and typed startup errors.
- Added `zyri ping`, `status`, `status --secrets`, `capabilities`, `jobs`,
  `job status`, `job status --wait`, and `cancel` commands with JSON output
  and stable typed errors.
- Added a two-worker, 32-entry bounded job channel and a 256-entry bounded
  event channel. Job history retains at most 256 entries. Queue saturation
  returns a retryable error; event overflow increments a status counter.
- Added five-stage control-plane jobs with bounded deadlines and explicit
  cancellation. Jobs are detached from client connections: disconnect does
  not cancel work, while `cancel` does. Waiting is bounded by the request
  deadline and does not alter the job.
- Added clean handling for incompatible handshakes, zero or oversized
  frames, invalid JSON, truncated/disconnected frames, expired requests,
  missing jobs, and saturated queues.
- Added `libc` as an intentional daemon runtime dependency and `serde_json`
  as an intentional protocol runtime dependency. The CLI allowlist now
  explicitly includes the `serde_json` transitive stack. Tightened
  production package ceilings to 18 for `zyri`, 28 for default `zyrid`, and
  24 for embedded `zyrid`.

Important deviations:

- The protocol includes a root-only `StartControlJob` operation that performs
  only staged sleeps. It exists to exercise the job substrate before M04 has
  a real apply operation and is not exposed by the `zyri` CLI.
- Status includes one in-memory control-plane secret sentinel so the redaction
  and root secret-query path are executable. Real persisted secret storage is
  deferred to M05.
- The large M01 error context and cause payloads are boxed internally to keep
  Rust result values small. Their serialized error contract is unchanged.
- M02 uses bounded blocking standard-library I/O and native worker threads
  for the control plane. The current-thread Tokio event runtime is deferred
  to M03, where kernel monitors and normalized events are introduced.

Known limitations and deferred work:

- There is no event subscription command yet. M02 provides the bounded,
  overflow-counted internal event channel needed by later milestones.
- Jobs are in-memory, control-plane-only, not durable across restart, and
  have a fixed five-stage shape. Apply jobs, network work, rollback, and
  durable job recovery belong to M04 and M05.
- The daemon performs no kernel inspection and no interface, DHCP, DNS,
  Wi-Fi, or mutation behavior. `status` reports no loaded configuration.
- `SO_PEERCRED` is Linux-specific. Production service deployment must launch
  `zyrid` as root; M02 does not yet include the systemd unit or a hard
  unprivileged-startup refusal because it has no privileged operations.
- Active frame reads have an absolute five-second deadline. A signal-driven
  shutdown can wait for a partially received frame to reach that deadline.
- The complete integration gate requires a non-root UID with passwordless
  sudo available so both real non-root and real root `SO_PEERCRED` paths are
  mandatory.

Relevant tests and how to rerun them:

From the `dev` host, run the complete Rust 1.96 gate:

```console
cd /home/fge/Source/zyri_codex_work
RUSTUP_TOOLCHAIN=1.96.0 make check
```

The complete gate covers formatting, all-feature and empty-feature Clippy,
47 Rust tests, 19 Python policy tests, the full feature/build/runtime matrix,
daemon/CLI end-to-end commands, exact binary installation layout, dependency
counts and binary sizes, duplicate-major checks, and `cargo deny`. The IPC
integration suite includes real root/non-root peer credentials, version
mismatch, oversized, malformed and truncated frames, serialization
redaction, absolute frame read/write deadlines, request timeout, client
disconnect, and SIGTERM lifecycle tests.

Targeted commands:

```console
RUSTUP_TOOLCHAIN=1.96.0 cargo test --package zyrid --all-features
RUSTUP_TOOLCHAIN=1.96.0 cargo test --package zyri-proto
RUSTUP_TOOLCHAIN=1.96.0 python3 scripts/check_feature_matrix.py
RUSTUP_TOOLCHAIN=1.96.0 python3 scripts/check_dependency_budgets.py
```

Recommended next milestone: M04 - Transactions and Static Networking.

### M03 - Kernel Observed State (2026-11-30)

Implemented outcomes:

- Added model and protocol version 2 observed-state contracts: network
  namespace and link-incarnation identities, durable link selectors,
  normalized link/address/route/rule records, Wi-Fi PHY facts, observation
  warnings, counts, generations, and source health.
- Added a current-thread Tokio observer in `zyri-linux`. It establishes a
  long-lived rtnetlink multicast subscription and udev monitor before the
  initial link, address, route, and rule dump, then publishes one consistent
  initial snapshot.
- Monitor disconnects are reconciled immediately and reconnected with bounded
  exponential backoff. Periodic full reconciliation repairs missed
  notifications. Dirty facet bursts coalesce into one refresh, while events
  that arrive during a dump force another generation before reconciliation
  settles.
- Link changes query only the affected link, address, route, rule, or Wi-Fi
  PHY facets and merge them into the cached snapshot. Explicit fresh queries
  and periodic fallback reconciliation dump the complete state.
- Link identities remain stable while a link exists and are retired on kernel
  deletion, so immediate ifindex reuse receives a new incarnation. Durable
  selectors can match permanent MAC, sysfs path, current name, or an
  alternative name.
- Added a libudev network-device adapter. Each link is explicitly `Pending`,
  `Ready`, or `Unavailable`; only current initialized udev data can make a
  link ready. udev events and periodic reconciliation release links when
  udev processing finishes after the kernel link event.
- `zyri status` reports the cached observed snapshot by default.
  `zyri status --fresh` performs a direct kernel query. The wired status frame
  limit increased to 256 KiB and snapshots truncate oversized facets with
  explicit warnings instead of failing status.
- Unsupported link, address, route, and rule attributes are retained as
  warnings without aborting the snapshot.
- Removed `Cargo.lock` from version control, added it to `.gitignore`, and
  removed `--locked` from build, test, CI-policy, and handoff commands.

Important deviations:

- The observer monitors the daemon's current network namespace. Starting
  additional monitors for other mounted namespaces remains a future extension
  for when the daemon manages more than one namespace simultaneously.
- If udev is absent or inaccessible, links remain explicitly unavailable for
  configuration. Read-only status still succeeds.
- The current `syn` 2 and 3 build-dependency majors are documented and
  allowlisted because current serde/tokio/futures macros require `syn` 3
  while `zerocopy-derive` still requires `syn` 2. Neither enters an installed
  binary.

Relevant tests and how to rerun them:

From the `c10s` host, run the complete Rust 1.96 gate:

```console
cd /home/fge/Source/zyri_codex_work
RUSTUP_TOOLCHAIN=1.96.0 make check
```

The M03 suite includes a real root network-namespace child covering cached
link/address/route changes, explicit fresh queries, link deletion and
re-creation, incarnation replacement, snapshot consistency, udev readiness
ordering, coalesced source events, and forced monitor disconnect/reconnect.
IPC tests additionally assert that cached and fresh status both include
kernel-observed state.

Targeted commands:

```console
RUSTUP_TOOLCHAIN=1.96.0 cargo test --package zyri-linux --all-targets
RUSTUP_TOOLCHAIN=1.96.0 cargo test --package zyrid --test ipc --all-features
RUSTUP_TOOLCHAIN=1.96.0 python3 scripts/check_feature_matrix.py
RUSTUP_TOOLCHAIN=1.96.0 python3 scripts/check_dependency_budgets.py
```

### M04 - Transactions and Static Networking (2026-11-30)

Implemented outcomes:

- Added model and protocol version 3 desired-state contracts for loopback and
  Ethernet profiles, static IPv4/IPv6 addresses, routes, and policy rules.
  Configuration decoding rejects unknown fields, duplicate resources, invalid
  address families, unsafe unicast values, ambiguous MAC addresses, invalid
  tables, route prefixes with host bits, and unbounded documents before any
  kernel operation. Rules can be global or associated with a profile for
  carrier gating.
- Added a pure `zyri-engine` planner that resolves durable link selectors,
  compares committed and observed state, emits reversible operation groups,
  and verifies explicit expectations. Unchanged state compiles to no kernel
  operations, while removing a profile or changing its selector cleans up
  resources previously managed on the old link. Carrier-down auto-connect
  profiles remove stale L3 resources immediately and defer only additions.
- Added per-link and namespace-rule leases. Independent links can execute
  concurrently; overlapping operations conflict before mutation, and all
  leases are in-memory so a daemon restart cannot preserve a stale lock.
- Added transaction execution stages for apply, verify, commit, and rollback.
  Verification failure, cancellation, deadline expiry, operation failure, or
  commit conflict executes inverse operations in reverse order. Failed
  operations are probed before rollback so a lost acknowledgement cannot hide
  an applied mutation. A rollback failure is surfaced as `state_corrupt` with
  the original transaction failure retained as its cause.
- Added an rtnetlink executor for administrative state, MTU, MAC address,
  IPv4/IPv6 addresses, static routes, and route rules. Operations verify the
  active network namespace and live link incarnation before mutation. Route
  adds never replace conflicting kernel state, and conflicts fail during pure
  planning. Missing resources are idempotent for removals, and IPv6 `via`
  gateways are now normalized by the observer.
- Generalized daemon jobs from control-only sleeps to detached network
  operations. Apply jobs report declared stages, attempts, absolute job
  deadlines, cancellation, and typed terminal errors while continuing after a
  client disconnect.
- Added root-only `apply` and non-root-readable `show --config` protocol and
  CLI commands. `zyri apply --file` accepts bounded JSON and `--wait` follows
  the detached job across multiple bounded requests through the job deadline.
  A daemon that is not running with effective UID 0 neither advertises nor
  accepts apply. The wire frame limit increased to 1 MiB for bounded
  configuration documents.
- Added a short configuration commit lock. Kernel execution never holds this
  lock; it covers only revision comparison and the in-memory desired state
  update. A conflicting commit rolls network state back.
- Added generation-based observer notifications and an event-driven
  auto-connect reconciler. A non-Wi-Fi Ethernet profile is activated once per
  link incarnation and configuration revision after carrier-up, without
  rewriting the committed configuration. A stale carrier observation releases
  an unused activation attempt so a later event can reconcile it.
- Status now reports the committed configuration revision and a non-secret
  summary. Full desired configuration remains available through
  `show --config`.

Important deviations:

- Desired state is intentionally in-memory until M05. The M04 commit updates
  only daemon memory.
- Configuration input is JSON. YAML decoding and administrator-owned config
  files remain outside the M04 API.
- Apply replaces the complete desired configuration. Concurrent applies may
  execute unrelated resource operations, but only one can commit a new global
  revision; the other rolls back with a conflict.
- Auto-connect activation is attempted once per link incarnation and
  configuration revision. A failed activation remains visible as a job but is
  retried only after a new revision or link incarnation.
- Only the daemon's current network namespace and loopback or Ethernet links
  are supported. DHCP, IPv6 autoconfiguration, persistence, and virtual links
  remain deferred.
- Network apply requires both an effective root peer and a root-running
  `zyrid`; hard non-root startup refusal remains part of later service
  hardening.
- The root-only `StartControlJob` diagnostic operation remains for job
  substrate regression coverage and is not exposed by the CLI.

Relevant tests and how to rerun them:

From the `c10s` host, run the complete Rust 1.96 gate:

```console
cd /home/fge/Source/zyri_codex_work
RUSTUP_TOOLCHAIN=1.96.0 make check
```

The M04 suite covers pure validation and inverse planning, unchanged-state
no-op behavior, address/route/profile cleanup, selector changes, verification
failure rollback, partial address and route failures, interruption rollback,
unrelated-link concurrency, lease release, carrier activation identity and
duplication, detached apply jobs, failed-plan non-commit, and idempotent
re-apply. Real namespace tests cover link state, MTU, MAC, IPv4/IPv6 addresses,
static routes, route rules, daemon apply/verify/commit, and managed-state
cleanup.

Targeted commands:

```console
RUSTUP_TOOLCHAIN=1.96.0 cargo test --package zyri-engine --all-targets
RUSTUP_TOOLCHAIN=1.96.0 cargo test --package zyri-linux --all-targets
RUSTUP_TOOLCHAIN=1.96.0 cargo test --package zyrid --test apply --all-features
RUSTUP_TOOLCHAIN=1.96.0 python3 scripts/check_feature_matrix.py
```

### M05 - Persistence and Recovery (2026-12-01)

Implemented outcomes:

- Added a versioned durable configuration snapshot containing the committed
  revision and complete desired state. The default state directory is
  `/var/lib/zyri`; `zyrid --state-dir` and `ZYRI_SOCKET` support isolated
  daemon instances.
- Added content-addressed secret sidecars for the current and last-known-good
  snapshots. Configuration files contain only sidecar paths, never secret
  values. The state directory and secret directory are `0700`;
  snapshots and secret files are `0600`, regular files, owned by the effective
  UID, and bounded in size.
- Added atomic snapshot writes using an exclusive temporary file, restrictive
  mode before writing, flush and file `fsync`, same-directory rename, and
  directory `fsync`. Interruption checkpoints cover every operation in the
  sequence.
- Added validate-before-use loading. Current configuration is tried first,
  then the last-known-good configuration. Invalid files are renamed into a
  private quarantine directory with their original bytes retained.
- Added `degraded` and `fail-closed` restore policies. Degraded mode uses the
  last-known-good snapshot or starts with no configuration while reporting the
  reason. Fail-closed mode rejects missing, invalid, or unsafe state.
- Persistence now completes inside the existing transaction commit callback.
  A write, `fsync`, rename, or validation failure fails the job and triggers
  the normal inverse network plan. In-memory state changes only after durable
  state succeeds.
- Added an atomic per-job pending-transaction journal before kernel mutation.
  Startup compensates any valid pending target back to the committed snapshot,
  then removes the journal. This repairs resources left behind when power is
  lost after a partial apply but before the durable commit.
- Moved configuration loading ahead of rtnetlink and udev observation startup.
  An empty state directory has an explicit `no_state` result rather than an
  implied empty configuration.
- Added per-profile boot classification for `absent`, `kernel_seen`,
  `udev_pending`, `udev_unavailable`, `ambiguous`, and `ready` selectors.
  Missing or pending links do not prevent the control socket or unrelated
  profiles from operating.
- Added independent startup activation jobs per link resource and one
  namespace-rules resource. Each job uses the existing planner, resource lease,
  executor, verifier, rollback, and revision checks rather than one global
  startup transaction.
- Boot activation status reports link identity, latest job, terminal error,
  and states including `applying`, `active`, `waiting_carrier`, and `failed`.
  Later observation generations reclassify absent or pending selectors and
  enqueue newly ready resources for hotplug and udev-completion recovery.
- Added persistence and boot status to the protocol status response. Secret
  values remain redacted from normal status and are persisted separately for
  root-only retrieval.
- Bumped the protocol and model contracts to version 4 for the new persistence
  and boot-status fields.

Important deviations:

- M05 persists desired static configuration and the control-plane secret
  sentinel. DHCP leases and interface-specific secrets remain excluded until
  their owning milestones.
- Startup still targets the daemon's current network namespace and the
  loopback or Ethernet profiles implemented by M04.
- The current readiness surface is the Unix control socket. A systemd unit and
  readiness notification are part of later service hardening.
- Secret sidecars are content-addressed and reused across unchanged secret
  material. Explicit secret rotation and old-sidecar garbage collection are
  deferred until a feature introduces rotatable secrets.

Relevant tests and how to rerun them:

From the `dev` host, run the complete Rust 1.96 gate:

```console
cd /home/fge/Source/zyri
rustup run stable make check
```

The M05 suite covers write interruption at every atomic stage, concurrent
readers during repeated snapshot replacement, corrupt current and
last-known-good fallback, independent secret-sidecar recovery, secret and
directory permissions, degraded and fail-closed missing-state behavior,
quarantine byte preservation, absent and udev-pending boot visibility, and a
real network-namespace daemon restart. That test verifies absent and pending
selectors become ready, removes the previous address, route, and rule, and
checks startup restoration through the normal planner, executor, and verifier.
It also injects a pending transaction and stale address to verify compensating
recovery.

Targeted commands:

```console
rustup run 1.96 cargo test --package zyri-engine --all-targets
rustup run 1.96 cargo test --package zyrid --all-features
rustup run 1.96 cargo test --package zyrid --test apply --all-features
rustup run 1.96 python3 scripts/check_feature_matrix.py
```

### M08 - DHCPv4 Lifecycle (2026-12-01)

Implemented outcomes:

- Added an optional `dhcp4` policy to Ethernet profiles. It supports a
  stable client identifier, hostname, and configurable route metric while
  retaining the existing static address and route configuration model.
- Added a bounded DHCPv4 codec and socket client. Discovery and selecting
  requests use an `AF_PACKET` broadcast frame with source `0.0.0.0`, avoiding
  dependence on another interface's source address or the host reverse-path
  filter. Renewal and release use the current lease address.
- Parse subnet mask, server identifier, lease, T1/T2 timers, router,
  classless static route option 121, DNS option 6, MTU option 26, domain name,
  and RFC 3397 domain-search compression.
- Added session identities containing link incarnation, profile generation,
  DHCP address family, and a durable network key. Wired keys use permanent MAC,
  sysfs path, or name fallbacks; Wi-Fi keys exclude BSSID so same-SSID roaming
  does not restart DHCP.
- Added monotonic per-session generations. Every detached worker checks its
  generation before mutation and again at commit, so delayed results from a
  retired address network cannot alter current state.
- Added job-backed acquire, renew, rebind, expire, release, and cleanup work.
  Link readiness, carrier, udev readiness, and PHY authorization are checked
  before starting or validating a session.
- The DHCP worker reports facts only. All address, route, and MTU changes pass
  through the existing planner, lease manager, executor, verifier, rollback,
  and commit path.
- DHCP-learned routes use Linux's DHCP route protocol and protocol-aware
  matching, so an external static route with the same destination and metric
  is never treated as owned DHCP state. DHCP option 26 is ignored when the
  profile has an explicit MTU.
- Renewal verifies existing DHCP expectations, so an address that remains
  configured but lost its default or classless routes is repaired before the
  renewal exchange. If the lease address itself disappeared, the reconciler
  restores the owned address and routes first so renewal remains possible.
- Added atomic `dhcp4-leases.json` persistence in the private runtime-state
  directory. Saved leases are matched by durable network key and profile
  generation, remapped to the current link incarnation after daemon restart,
  and restored through the normal transaction path without discovery.
- New lease targets are persisted before DHCP kernel mutation and restored to
  the previous per-profile value if the transaction rolls back. This closes
  the crash window between adding DHCP state and recording its ownership.
  Expired or orphaned saved leases are withdrawn through the same transaction
  path instead of being silently ignored.
- Added DHCP session status with generation, lifecycle state, job, attempts,
  retry time, errors, lease address, routes, MTU, DNS servers, and search
  domains. `jobs` continues to expose each detached exchange and transaction.
- Graceful shutdown cancels active exchange jobs, sends DHCPRELEASE only while
  the original address network is still current, waits for each worker to
  stop, withdraws managed routes, address, and MTU, and removes the saved
  lease. Explicit DHCP disable or profile removal performs the same release
  path. A changed network key never sends the old lease's release through the
  new network.
- Bumped the protocol and model contracts to version 5 for DHCP configuration,
  session state, lease facts, and link address-network authorization fields.

Important deviations:

- M08 implements Ethernet DHCPv4. The Wi-Fi worker remains in M10; it will
  populate the new authorized PHY and stable address-network-key observations
  already consumed by the DHCP session model.
- DHCP DNS servers and search domains are reported as lease facts but are not
  yet written to the resolver file. Resolver ownership remains M11.
- IPv6 DHCP, router advertisements, DHCPv6, and DHCP-learned NTP or SIP
  options remain outside this milestone.
- The initial DHCP broadcast sender needs one narrowly scoped Linux
  `sendto(2)` safety boundary to construct `sockaddr_ll`. `zyri-linux` changed
  from `forbid(unsafe_code)` to `deny(unsafe_code)` so this single reviewed
  function can override the lint; every other production module remains
  unsafe-free.

Relevant tests and how to rerun them:

From the `dev` host, run the complete Rust 1.96 gate:

```console
cd /home/fge/Source/zyri
rustup run stable make check
```

The M08 suite covers packet option and domain-search parsing, classless route
replacement, default-route replacement, expiry cleanup, route repair during
renewal, session network-key changes, obsolete reply rejection, same-SSID
roaming, persistence corruption and round trips, PHY gating, saved lease
remapping, and shutdown with an active lease. The ignored live suite runs a
real DHCP exchange against dnsmasq in isolated network namespaces:

```console
rustup run 1.96 cargo test --package zyri-linux --test dhcp_live \
  -- --ignored --nocapture
```

That test covers acquisition, renewal, unavailable and delayed servers, DNS
and search-domain facts, release, and default reverse-path filtering. A manual
daemon test additionally verified apply, status, route and MTU installation,
crash-style restart without a new discovery, saved kernel-state restore, and
explicit DHCP disable/release, re-enable, and graceful shutdown cleanup with an
active lease.

Targeted commands:

```console
rustup run 1.96 cargo test --package zyri-model --all-targets
rustup run 1.96 cargo test --package zyri-engine --all-targets
rustup run 1.96 cargo test --package zyri-linux --all-targets
rustup run 1.96 cargo test --package zyrid --all-features
rustup run 1.96 python3 scripts/check_feature_matrix.py
```

### M10 - Wi-Fi Through Shuli (2026-12-01)

Implemented outcomes:

- Added `WifiProfile`, `WifiDesired`, `WifiObserved`, `WifiLinkState`, and
  `WifiSecurity` contracts plus the `wifi` `InterfaceKind`. Profiles carry
  open, WPA2-PSK, or WPA3-PSK policy, priority, hidden-SSID, BSSID pin,
  roaming threshold, and optional passphrase data.
- Wi-Fi passphrases use a redacted `Debug` implementation and are replaced
  with `[redacted]` in non-root `show_config` replies. Status exposes only
  SSID, BSSID, security, signal, frequency, association generations, network
  key, state, attempts, and typed errors.
- Switched to the local unpinned `shuli-wifi` source and added `shuli-ap` as a
  dev dependency. Raised the workspace MSRV and CI toolchain to Rust 1.96 and
  committed `Cargo.lock` to pin registry and git transitive dependencies.
- Migrated Zyri's rtnetlink adapter to the netlink 1.0 stack shared with
  shuli, including message-based address and rule requests and the public
  netlink message stream.
- Added a dedicated `zyrid-wifi` worker with one Tokio current-thread runtime,
  one shuli client per network namespace, per-interface configuration diffing,
  and parallel independent PHY progress. Disabled or absent interfaces do not
  start shuli.
- Added explicit lifecycle tracking for disabled, scanning, associating,
  authenticating, address configuration, verifying, online, reconnecting,
  degraded, and blocked states. Association and scan generations are
  monotonic; the first established-to-offline transition starts recovery and
  a second offline notification queues at most one fresh scan.
- Wi-Fi association is authoritative for link carrier and layer-3
  authorization. The worker overlays `address_network_key`,
  `phy_authorized`, carrier, and running facts into the observed snapshot.
  Static and DHCP layer-3 work is gated until shuli reports an association.
- The address-network key is derived from SSID bytes only. An SSID change
  retires the DHCP/address epoch, while a BSSID-only roam advances the
  association generation but preserves the DHCP session and lease.
- Added rfkill polling through sysfs and resume detection by comparing wall
  clock progress with the monotonic clock. Blocked radios remove only that
  shuli interface; unblocking and resume call shuli's kernel association
  re-check path without disturbing unrelated PHYs.
- Added Wi-Fi status to the protocol response, including rfkill state, scan
  in-flight and queued flags, association and scan generations, observed BSS
  facts, and secret-safe errors. Layer-3 readiness upgrades an associated link
  from address configuration to verifying and online.
- Bumped the protocol and model contracts to version 7.

Important deviations:

- The live hwsim test runs the `shuli-ap` library in-process. No hostapd,
  `wpa_supplicant`, iwd, plugin, helper, or companion daemon is used.
- The compatible local shuli revision does not yet expose negotiated BSS rate
  information through `WifiClient`. `WifiObserved.supported_rates_100kbps`
  remains present but empty until that API is available.
- At the time of implementation, local shuli `main` imported wl-nl80211 types
  not present in local wl-nl80211 `main`. The live suite was validated with
  shuli at `2e1cfe5` and wl-nl80211 at `0edceb6`; the unpinned path dependency
  will follow later local revisions once those repositories are compatible.
  CI checks out that compatible pair before running `make check`.
- Wi-Fi connection attempts are a long-lived state machine rather than one
  detached job per connect attempt. Status reports attempts, generations, and
  typed errors, but `jobs` does not list a Wi-Fi association job. Shuli's
  internal scan, authentication, and handshake timeouts still bound each
  attempt.
- Suspend/resume detection, event coalescing, and duplicate offline behavior
  are covered by deterministic unit tests. The live test covers AP loss and
  reappearance but does not perform a real host suspend.

Relevant tests and how to rerun them:

From the `dev` host, run the complete Rust 1.96-or-newer gate:

```console
cd /home/fge/Source/zyri
rustup run stable make check
```

The unit suite covers priority ordering, hidden SSID, BSSID pin, security and
passphrase validation, association generations, same-SSID roam key stability,
SSID key changes, scan single-flight and queued rescan behavior, verify and
online transitions, rfkill, resume detection, overlay authorization, missing
PHY behavior, non-root configuration redaction, and Wi-Fi-aware planning.

The ignored live suite runs mac80211_hwsim plus the `shuli-ap` library as
root:

```console
sudo cargo test --package zyri-wifi --test wifi_live \
  -- --ignored --nocapture
```

It covers wrong-password rejection, corrected WPA2 credentials, AP loss and
reappearance, hidden WPA3, open networks, and configuration updates through
the same long-lived worker.

### M11 - Resolver-File Ownership (2026-12-01)

Implemented outcomes:

- Added a `resolver` desired-state section with static nameservers, search
  domains, and resolver options. Its presence means Zyri owns the configured
  resolver file; absence disables ownership.
- Added atomic resolver-file replacement through a same-directory temporary
  file, file `fsync`, rename, and parent-directory `fsync`. A symlinked
  resolver path is replaced by a regular Zyri-owned file rather than its
  target being modified.
- Added a durable pre-takeover snapshot in the private state directory. File
  content and mode and symlink targets are captured once when Zyri first takes
  ownership. Disabling resolver management, applying a configuration without
  a resolver section, or gracefully stopping `zyrid` restores that saved
  state. If the path did not exist before takeover, the owned file is
  removed. A foreign replacement is never overwritten or removed.
- Generated content contains only the selected desired resolver state:
  static servers plus DHCPv4, DHCPv6, and RA facts in stable order, search
  domains, and options. Dynamic facts are deduplicated against static entries.
  Dynamic search domains are canonicalized and validated before rendering, so
  DHCP or RA data cannot inject arbitrary lines into the resolver file.
  Search lines are truncated to the traditional six-domain and 256-byte
  glibc limits.
- The resolver file writer is serialized against the reconciler and the
  transaction commit path, so a status reconcile cannot re-install an old
  resolver state between a commit's file replacement and its in-memory state
  update. The daemon binds its control socket before taking over the resolver
  file and restores the saved state on both graceful shutdown and drop.
- When the DNS cache binds port 53, the resolver file uses the cache listener
  instead of upstream servers. With the cache disabled, the same file is
  regenerated from the configured static and learned servers.
- Added resolver-file ownership status with the managed path and the latest
  replacement or restore error.
- Bumped the model and protocol contracts to version 8.

Important deviations:

- The restore policy is to restore the exact pre-takeover path state captured
  by Zyri. This is a defined rollback policy and does not merge or coordinate
  entries from another running resolver manager.
- Cache-bind resolver entries are only generated when the cache listens on
  port 53. `resolv.conf` has no port syntax, so a cache on a non-standard port
  is not advertised through the resolver file.

Known limitations and deferred work:

- `/etc/hosts` integration remains deferred.
- DNSSEC validation remains outside resolver-file ownership and the cache.

Relevant tests and how to rerun them:

```console
cd /home/fge/Source/zyri
cargo test -p zyri-dns
cargo test -p zyrid --no-default-features \
  --features core-network,dns-cache --test dns -- --nocapture
```

The DNS integration test replaces a resolver symlink, verifies the exact
generated content, disables ownership and checks symlink restoration, enables
the cache and checks that the resolver file points at it, disables the cache
while retaining ownership, and verifies graceful-shutdown restoration.

### M12 - UDP/TCP DNS Cache (2026-12-01)

Implemented outcomes:

- Added an embedded UDP and TCP DNS caching server with no TLS, HTTP, or
  certificate dependencies. The cache uses a focused in-crate wire-format
  walker instead of adding the `mudz` server dependency; the `mudz` cache is
  globally keyed and cannot flush one configured group without restarting the
  whole resolver.
- UDP and TCP listeners use bounded worker queues and bounded concurrent TCP
  connections. Malformed packets are dropped without terminating `zyrid`, and
  parse failures are panic-isolated in the request workers.
- Added transparent forwarding, UDP-to-TCP retry on truncated upstream
  replies, client payload-size enforcement, and truncated-response generation
  for oversized UDP replies. A TCP client receives the complete answer.
- Added positive and negative caching. Positive entries use the minimum TTL
  across stored records. NXDOMAIN and NODATA entries use the SOA minimum and
  are not cached without an SOA. TTL zero responses are not cached. Cache hits
  decrement every stored TTL and rewrite the request ID and RD flag.
- Added EDNS OPT parsing and per-client OPT acknowledgement synthesis. OPT
  pseudo-records are stripped before storage and never age as DNS records.
  Queries and responses carrying cache-sensitive EDNS options such as COOKIE,
  ECS, or other non-padding options bypass the cache.
- Added deterministic bounded eviction (LRU, then insertion sequence, then
  lexical key), a configurable entry budget, a configurable byte budget so a
  small number of large responses cannot exhaust memory, group-scoped cache
  flushing, and cache statistics including retained bytes.
- Added longest-suffix domain group matching with label-aligned comparison,
  explicit default-group routing, overlapping groups, and stable group IDs.
- Added upstream configuration with optional interface-profile binding,
  firewall mark, and port. Interface binding uses `SO_BINDTODEVICE`; route
  selection uses the configured mark and the kernel policy-rule lookup.
- Added `RTM_GETROUTE`-based route-path fingerprints with strict netlink
  checking. Fingerprints include address family, selected table, output link
  incarnation, preferred source, gateway, priority when the kernel returns it,
  and route type. Link or interface removal is represented as an unreachable
  path so it flushes changed groups.
- Added group-scoped path generations. A changed fingerprint increments only
  that group's generation, flushes only its entries, and clears its upstream
  failure cooldown. Unchanged fingerprints do not flush. Groups are marked
  dirty during probing so stale entries are not served; in-flight responses
  spanning a generation change are returned to their waiter but are not
  inserted into the new generation's cache.
- Added bounded upstream failure backoff with recovery after the cooldown,
  per-upstream error status, and a synthesized SERVFAIL response when no
  upstream is usable. TCP upstream connect, read, and write operations use
  absolute deadlines so a blackholed or slow peer cannot exceed the query
  budget.
- Added `dns_cache` cache status to the control API, including listeners,
  counters, group generations, dirty state, upstream paths, failures, and
  retry times.
- Wired cache lifecycle into apply transactions: a new cache is bound as part
  of apply preparation, a failed apply rolls the previous cache back, bind
  conflicts fail the apply with an `already_exists` error naming the address,
  and disabling the cache leaves the configured resolver state active.

Important deviations:

- The implementation does not use `mudz`. This avoids pulling its Tokio-based
  server, DoH/DoT feature stack, and globally keyed cache into `zyri-dns`.
  The plan permits an alternative single codec.
- Upstream route metrics are included only when the kernel route lookup
  returns `RTA_PRIORITY`; IPv4 `RTM_GETROUTE` normally omits it. The selected
  table, output link incarnation, source, gateway, and route type are always
  included.
- `Command::Apply.configuration` is boxed to keep the protocol enum bounded.
  Its JSON wire shape is unchanged.
- The DNS cache is only advertised in the resolver file when it can bind port
  53. A configured non-standard port still serves queries but is not written
  to `resolv.conf`.
- EDNS options such as EDE are not cached; responses with an extended RCODE
  are forwarded but not cached. OPT is acknowledged per client.

Known limitations and deferred work:

- `/etc/hosts` loading is deferred.
- DNSSEC validation, DNS-over-TLS, and DNS-over-HTTPS remain out of scope.
- Cache persistence across daemon restart is not implemented.
- A standalone libFuzzer/cargo-fuzz target is deferred; deterministic packet
  mutation coverage runs in the `zyri-dns` unit suite.
- The live route test covers route replacement, policy-rule changes,
  unrelated-route stability, source changes, and interface-down path changes.
  The cache-flush behavior for those paths is covered with a deterministic
  fake environment in the server unit tests.
- Route probes open a short-lived rtnetlink connection per upstream on each
  observed snapshot generation. A dedicated long-lived probe worker is a
  future performance optimization.

Relevant tests and how to rerun them:

```console
cd /home/fge/Source/zyri
cargo test -p zyri-dns
cargo test -p zyri-linux --features dns-cache
cargo test -p zyrid --no-default-features \
  --features core-network,dns-cache --test dns -- --nocapture
sudo cargo test -p zyri-linux --features dns-cache \
  --test dns_route_live -- --ignored --nocapture
```

The unit suite covers cache hit, expiry, deterministic eviction, disabled
cache, NXDOMAIN and NODATA TTLs, TTL zero, EDNS stripping and acknowledgement,
truncated UDP retry over TCP, longest-suffix and overlapping groups,
group-scoped path invalidation, in-flight responses spanning a generation
change, signed-packet cache bypass, upstream backoff recovery, malformed
packet fuzzing, resolver symlink and permission cases, atomic replacement
semantics, and resolver restore behavior.

The ignored live route test creates dummy interfaces in a private network
namespace and verifies that route replacement, a more-specific policy rule,
an unrelated route, a preferred-source change, and interface down each alter
the fingerprint only when the selected path changes.

The complete gate from the `dev` host is:

```console
cd /home/fge/Source/zyri
rustup run stable make check
```

### M16 - Core Feature Isolation and Embedded Builds (2026-12-02)

Implemented outcomes:

- Added a published capability catalog covering compiled features,
  configurable interface types, available commands, and stable
  `embedded-minimal`, `embedded-wifi`, `embedded-router`, `laptop`,
  `server`, and `full` build profiles.
- `zyri capabilities` now reports interface types, build profiles, and only
  the commands available to the connected authorization role and compiled
  feature set.
- Added centralized pre-apply capability validation. Configurations that
  request disabled interface, Wi-Fi, resolver, cache, route, or rule support
  fail with `unsupported_capability` before a job is created or any runtime
  state is allocated. Restored durable state is checked at daemon startup.
- Extended the feature matrix to inspect the production dependency graph for
  every reduced build. Disabled `core-network`, `wifi`, and `dns-cache`
  features no longer leak their implementation crates into a selected build.
- Documented the published profiles and verification commands in
  `BUILD_PROFILES.md`.
- Added deterministic tests for feature catalogs, command authorization,
  build profiles, disabled-feature rejection, DNS capability gating, empty
  core state, and complete full-build configuration.

Known limitations and deferred work:

- Protocol message variants remain shared across builds so one CLI binary can
  report a typed `unsupported_capability` from any daemon build. The daemon
  advertises only the commands and interface types it actually supports.
- Physical binary symbol inspection is represented by production dependency
  graph inspection; release binary sizes continue to be checked by
  `scripts/check_dependency_budgets.py`.

Relevant tests and how to rerun them:

```console
cd /home/fge/Source/zyri
cargo test -p zyri-daemon --all-features capabilities
python3 scripts/check_feature_matrix.py
rustup run stable make check
```

### M17 - Core Release Hardening and Privilege Reduction (2026-12-02)

Implemented outcomes:

- Added a dependency-free `sd_notify` path. `zyrid` sends `READY=1` only after
  the control socket, feature workers, and initial observed snapshot are
  installed, and sends `STOPPING=1` during graceful shutdown.
- Updated `package/zyri.service` to `Type=notify`, with the required
  `After` and `Before` ordering, no `systemd-udev-settle.service`, restart
  policy, bounded start/stop timeouts, and the minimum capability set
  `CAP_NET_ADMIN`, `CAP_NET_RAW`, and `CAP_NET_BIND_SERVICE`.
- Added structured key-value lifecycle and transaction logs. Apply records
  carry `job_id`, configuration revision, and typed error codes without
  exposing secrets.
- Added a daemon hardening integration test for readiness notification,
  forced-termination restart, stale-socket recovery, typed permission denial,
  structured logs, and clean shutdown. Existing pending-transaction and
  interrupted-apply tests continue to cover crash recovery.
- Added `scripts/benchmark.py` for cold start, status latency, idle RSS and
  thread count, optional apply latency, and shutdown time.
- Added `scripts/soak.py` for bounded status/apply churn with peak resource
  reporting, suitable for multi-hour deployment runs.
- Extended packaging checks to inspect the systemd unit, reject helper
  executables, and verify readiness, ordering, sandboxing, and capability
  directives.
- Added `OPERATIONS.md` and `RELEASE_NOTES.md` with deployment, privilege,
  logging, benchmark, soak, and crash-recovery guidance.

Measured on the `dev` host during this milestone:

- Cold start to control readiness: about 27 ms.
- Status latency: about 19-21 ms per CLI round trip.
- Idle daemon: about 8.7 MB RSS and 6 threads.
- Graceful shutdown: about 214 ms.

Known limitations and deferred work:

- The multi-hour soak is an operator-run script rather than part of
  `make check`; the checked gate runs a short smoke variant of the same
  workload.
- systemd journal integration is covered by structured stderr records and
  service-unit inspection. The full release gate remains the source of truth
  for restart and capability behavior.

Relevant tests and how to rerun them:

```console
cd /home/fge/Source/zyri
cargo test -p zyri-daemon --all-features --test hardening
python3 scripts/benchmark.py
python3 scripts/soak.py --duration 60
python3 scripts/check_binary_layout.py
rustup run stable make check
```

### M06 - Virtual L2 Interfaces (2026-12-02)

Implemented outcomes:

- Added dummy, veth, Linux bridge, and bond profiles plus nipart-compatible
  YAML sections for `veth`, `bridge`, and `bond`.
- Added virtual-link validation for missing ports, duplicate ownership,
  self-reference, dependency cycles, invalid names, bond options, and
  bridge options. Validation runs before any job or kernel mutation.
- Added topological creation ordering so port links are created before
  their controllers.
- Added reversible create, delete, and controller-attach operations to the
  common planner and rtnetlink executor. Removed profiles delete their
  virtual links, and removed controller ports are detached.
- Added `virtual-l2` as an independent build feature. It implies core
  network support and removes virtual-link schema and execution when
  disabled.
- Extended observed links with their current controller identity. Link-kind
  discovery now uses netlink link info before falling back to sysfs, and
  link incarnation identity remains stable for virtual links that change
  MAC addresses as bridge ports are attached.
- Apply now performs virtual-link creation and controller reconciliation
  before layer-3 planning, then re-observes and applies the normal
  transaction. Later-phase failures compensate controller and link changes.
- Extended status and running-state output to expose bridge and bond ports
  from the observed controller graph.

Important deviations:

- Virtual-link graph phases use one namespace-level lease because a link
  that does not exist yet has no `LinkId`. Layer-3 resources remain leased
  per live link.
- Bridge and bond option updates are applied by controlled recreation. This
  keeps rollback deterministic and is the same path used for bond mode and
  veth peer changes.
- Supported bond options are `miimon`, `updelay`, `downdelay`,
  `min_links`, and `use_carrier`. Other kernel bond options remain future
  work.
- Virtual links do not wait for udev readiness because Zyri owns their
  creation. Physical and Wi-Fi links retain the existing udev gate.

Relevant tests and how to rerun them:

```console
cd /home/fge/Source/zyri
cargo test -p zyri virtual_link
cargo test -p zyri-ipc virtual_l2_interfaces_round_trip
cargo test -p zyri-netconf --test virtual_links_live
cargo test -p zyri-daemon --test virtual_links
rustup run stable make check
```

The live tests create dummy, veth, bridge, and bond interfaces in a private
network namespace, attach and detach bridge and bond ports, and verify
removal. The daemon test applies the nipart schema end to end and verifies
that applying an empty state removes the managed links.

### M07 - Virtual L3, Tunnels, and WireGuard (2026-12-02)

Implemented outcomes:

- Added VLAN, IPVLAN, VRF, VXLAN, and WireGuard link profiles with
  nipart-compatible YAML sections and parent-profile references.
- Added virtual-link dependency ordering across parents, ports, and
  controllers. Parent links are created before VLAN, IPVLAN, and VXLAN
  children, and removal runs in reverse dependency order.
- Added native rtnetlink creation for VLAN, IPVLAN, VRF, VXLAN, and
  WireGuard links. VLAN and IPVLAN parents are resolved by durable profile
  selector, and VXLAN supports local and remote endpoint addresses.
- Integrated the local `nl-wireguard` crate for WireGuard device and peer
  configuration through generic netlink. Peer replacement is deterministic
  and does not require a helper process.
- WireGuard private keys and peer pre-shared keys use a redacted `Debug`
  representation, are removed from non-root state, and are persisted only in
  the private `applied.secrets.yml` sidecar.
- Apply now runs virtual L3 creation, controller reconciliation, WireGuard
  configuration, and then the normal layer-3 transaction. Compensation
  covers failures in the earlier phases.
- Added feature isolation for `virtual-l3`; the feature depends on
  `virtual-l2` and the WireGuard netlink implementation.

Important deviations:

- VRF table assignment is implemented through link creation. Route
  isolation is expressed through the existing route table support rather
  than a VRF-specific route schema.
- WireGuard endpoint and allowed-IP replacement uses the kernel's
  `ReplacePeers` and `ReplaceAllowedIps` semantics. A peer removed from the
  desired list is removed by replacement rather than by a separate public
  API operation.
- WireGuard live coverage requires the kernel WireGuard module and a private
  network namespace.

Relevant tests and how to rerun them:

```console
cd /home/fge/Source/zyri
cargo test -p zyri virtual_l3
cargo test -p zyri-ipc virtual_l3_and_wireguard
cargo test -p zyri-daemon --all-features wireguard_private_material \
  -- --nocapture
cargo test -p zyri-netconf --all-features --test virtual_l3_live
cargo test -p zyri-daemon --all-features --test virtual_l3
rustup run stable make check
```

The live netconf test creates every M07 link type, applies a WireGuard peer,
queries the kernel configuration through `nl-wireguard`, and removes the
graph. The daemon test applies the same graph through the public YAML API
and verifies removal.

### M13 - Open vSwitch (2026-12-02)

Implemented outcomes:

- Replaced the OVS boundary stub with a synchronous OVSDB JSON-RPC client
  using the OVSDB Unix socket. Requests are bounded, replies are typed, and
  missing `ovsdb-server` connections return `dependency_unavailable`.
- Added OVS bridge and inline port configuration for ports, bond members,
  VLAN tag/mode/trunk policy, external IDs, fail mode, and datapath type.
- Bridge creation uses one OVSDB transaction containing all Bridge, Port,
  Interface, and Open_vSwitch root-table mutations, including the bridge
  internal port. Bridge deletion queries owned rows and removes them through
  one transaction.
- Added OVS status queries and IPC status reporting. The running-state
  output maps OVS interfaces into the existing nipart-style interface model.
- Added `ovs` capability reporting and feature isolation. The OVS client and
  its serde dependency are absent from builds without the `ovs` feature.
- Added deterministic OVSDB framing and transaction-error tests plus a live
  root test that creates a bridge and port, queries it, and removes it.

Known limitations and deferred work:

- The OVSDB client currently queries Bridge, Port, and Interface rows through
  separate selects; applying a bridge is a single transaction.
- OVS datapath-specific options beyond the supported bridge and port fields
  remain deferred.
- OVS integration requires an already running `ovsdb-server`; Zyri does not
  start or supervise it.

Relevant tests and how to rerun them:

```console
cd /home/fge/Source/zyri
cargo test -p zyri-netconf --all-features ovs:: -- --nocapture
cargo test -p zyri-netconf --all-features --test ovs_live -- --nocapture
cargo test -p zyri-daemon --all-features --test ovs -- --nocapture
rustup run stable make check
```

### M14 - MACsec and MKA (2026-12-02)

Implemented outcomes:

- Added a `Macsec` virtual-link configuration and nipart-style `macsec`
  interface sections for the parent, CAK, CKN, key-server priority,
  key-server eligibility, replay window, encryption, and optional MACsec
  netdev name.
- Validated CAK and CKN as hex byte strings, tolerating colon and
  whitespace separators. Invalid key lengths, missing parents, missing
  parent profiles, and invalid netdev names fail before any worker or
  kernel state is created.
- Redacted CAK and CKN in `Debug`, desired-state redaction, and non-secret
  status output. `extract_secrets` moves both values into the secret
  sidecar and `merge_secrets` restores them.
- Added a bounded `MacsecService` with one named worker thread and
  current-thread Tokio runtime per MACsec interface. Worker reconfiguration
  is driven by full configuration equality; a changed key set restarts the
  worker, and shutdown removes the MACsec netdev.
- Integrated worker lifecycle with the reconciler and apply path. Apply
  synchronizes workers against the job's desired state after parent links
  exist and waits for the kernel netdev before address planning. An apply
  gate prevents the reconciler from stopping workers using the previous
  committed state during a transaction.
- Added MACsec status reporting to the daemon `Status` reply and
  capability reporting for the `macsec` feature.
- Added feature isolation for `shuli-wired`, `nl-macsec`, and
  `netlink-packet-macsec`; builds without `macsec` do not link them.

Known limitations and deferred work:

- The live test runs two MKA peers in a private network namespace over a
  veth pair and drives the secured data path with raw Ethernet frames.
- In-place SAK rekey remains owned by `shuli-wired`. Zyri covers CAK/CKN
  rotation by restarting workers, peer loss, and peer recovery.
- A failed worker initialization is retried on the next reconciliation
  pass. The number of workers remains bounded by the configured MACsec
  interface count.
- A MACsec parent profile must use a name selector. The `macsec` feature
  alone does not imply `virtual-l2`; capability validation requires both
  for a MACsec virtual link.
- EAP-based wired 802.1X and Wi-Fi EAP are not exposed through M14.

Relevant tests and how to rerun them:

```console
cd /home/fge/Source/zyri
cargo test -p zyri macsec
cargo test -p zyri-ipc macsec
cargo test -p zyri-netconf --all-features macsec:: -- --nocapture
cargo test -p zyri-netconf --all-features --test macsec_live -- --nocapture
cargo test -p zyri-daemon --all-features --test macsec -- --nocapture
rustup run stable make check
```

The live netconf test creates a veth pair, connects two MKA workers,
verifies the kernel replay window and encryption settings through
`nl-macsec`, exercises the secured data path with raw frames, rotates the
CAK, observes peer loss and recovery, and confirms netdev removal on
shutdown. The daemon test applies two MACsec peers through the public YAML
API, checks connected status and secret redaction, rotates keys, and
removes the MACsec links.

M14 completion state (2026-12-03):

- M14 is complete. The full `rustup run stable make check` gate passed on
  the `dev` VM, including the live MACsec/MKA namespace test and the
  daemon apply, rotation, status, and removal test.
- The Wi-Fi integration was migrated to the current persistent
  `shuli_wifi::WifiClient` API before the all-features gate.
- `cargo install` checks now use `--locked` so Git dependencies resolve
  from the committed lockfile instead of a floating upstream revision.
- Dependency and binary budgets were updated for the MKA crypto stack:
  120 production packages and an 18 MiB default `zyrid` release binary.

M15 resume notes:

- No M15 code has been written. The local reference implementation is
  `/home/fge/Source/shuli/src/ipsec`, especially `config.rs`, `client.rs`,
  `tests.rs`, and `examples/nipart_flow.rs`.
- The `shuli` workspace already declares `shuli-ipsec` and
  `netlink-packet-xfrm` dependencies. Re-inspect their public contracts
  after the current `shuli` refactor lands; do not assume the API captured
  by this plan is final.
- Follow the M14 ownership pattern: a bounded worker per connection,
  typed job errors, secret-safe persistence and status, feature isolation,
  and no helper processes.

## First Release Scope

The first release is the P0 core host-connectivity release and must not
wait for P1 features. It should support:

- Loopback and Ethernet.
- Static IPv4 and IPv6 addresses.
- Static routes, route rules, and default-gateway selection.
- IPv4 DHCP.
- IPv6 SLAAC and basic DHCPv6.
- Wi-Fi personal networks through shuli.
- `/etc/resolv.conf` ownership.
- UDP/TCP DNS caching with group matching.
- Durable state and leases.
- Non-root redacted status queries.

Advanced P1 scope for later releases includes:

- Dummy, veth, bridge, bond, VLAN, IPVLAN, VRF, and VXLAN.
- Open vSwitch bridge and interfaces.
- WireGuard.
- MACsec and MKA.
- IPsec and XFRM.

These features are not release blockers for the first core release. Once
implemented, they must preserve the default-build and embedded-build
contracts. Embedded releases may disable any implemented interface
feature at build time. A generic extension mechanism remains out of
scope permanently.
