# Service Operations

## Contents

- [Service lifecycle](#service-lifecycle)
- [Health and capabilities](#health-and-capabilities)
- [Configuration and operations](#configuration-and-operations)
- [Access control](#access-control)
- [Persistence and recovery](#persistence-and-recovery)
- [Boot activation](#boot-activation)
- [Diagnostics](#diagnostics)

Zyri runs as one daemon, `zyrid`, and one command-line client, `zyri`. This
page covers service lifecycle, health inspection, configuration operations,
access control, and recovery.

## Service lifecycle

The packaged service is `zyri.service`.

```bash
sudo systemctl enable --now zyri.service
systemctl status zyri.service
sudo systemctl restart zyri.service
sudo systemctl stop zyri.service
```

The packaged unit starts `zyrid` after `network-pre.target` and
`systemd-udevd.service`, and before `network.target`. Readiness is sent after
the control socket, feature workers, and the initial network observation are
available. A physical NIC that has not appeared yet does not block readiness.

The optional `zyri-wait-online.service` invokes `zyri wait-online` for
`network-online.target`:

```bash
sudo systemctl enable zyri-wait-online.service
sudo systemctl start zyri-wait-online.service
systemctl status zyri-wait-online.service
```

The unit requires `zyri.service` and waits for the saved `wait-online`
conditions. See [Wait Online](features/wait-online.md) for the YAML settings.

## Health and capabilities

```bash
zyri
zyri ping
zyri capabilities
zyri show --all
```

`zyri` without a subcommand prints a brief summary of configured interfaces.
`zyri ping` checks only the control connection. `zyri capabilities` reports
the compiled feature groups, interface types, and commands available to the
connected user. `zyri show --all` performs a fresh kernel observation and
returns the complete running network state.

Running-state and saved-config output are redacted by default. Only an
authorized root client can reveal saved profile secrets with
`zyri show --show-secrets`.

## Configuration and operations

```bash
sudo zyri apply host.yml
zyri show --all
zyri show -s
sudo zyri edit eth1
```

An apply is a partial desired document. It is merged into the committed
configuration, validates the effective result, executes one task through the
event switch, applies changes in dependency order, verifies the result, and
commits or rolls back. Omitted resources keep their saved configuration.

`zyri edit` starts from the saved configuration of the selected interface or
profile. If that interface has no saved configuration, it starts from the
interface's current running state and saves the edited result.

`zyri apply` and `zyri edit` wait for the terminal reply and print a
`NetworkState` diff after a successful operation. Added and changed resources
are shown in full; removed resources use `state: absent`. No-op operations
print `Nothing changed`.

There is no retained scheduler queue or operation-status command. The request
itself is the task, and its terminal reply is the result. `--timeout` bounds
the operation. A client disconnect does not cancel an operation that has
already started.

## Access control

Read-only commands are available to non-root clients:

```bash
zyri
zyri ping
zyri show
zyri show --all
zyri show -s
zyri capabilities
```

Mutation requires root privileges:

```bash
sudo zyri apply host.yml
sudo zyri edit eth1
sudo zyri wifi connect ExampleNetwork
sudo zyri radio wifi off
```

Denied mutations return a typed permission error and do not change kernel or
resolver state.

## Persistence and recovery

`/var/lib/zyri` stores only DHCPv4 and DHCPv6 lease snapshots. Applied
configuration and its secret sidecar live under `/etc/zyri`. The default
control socket is `/run/zyri/zyri.sock`; transaction journals and the resolver
backup use `/run/zyri` and do not survive a reboot.

On restart, Zyri restores only `applied.yml` and `applied.secrets.yml`. There
is no last-known-good fallback and no internal configuration snapshot under
`/var/lib/zyri`. If `applied.yml` is missing or invalid, the daemon logs the
error, loads no desired configuration, and performs no restore action. In
degraded mode the control plane remains available so an operator can inspect
state and apply a replacement configuration. In fail-closed mode startup is
refused.

## Radio control

```bash
zyri radio
sudo zyri radio all on
sudo zyri radio all off
sudo zyri radio wifi on
sudo zyri radio wifi off
sudo zyri radio bluetooth on
sudo zyri radio bluetooth off
```

`radio all` applies to every rfkill-supported subsystem present on the host.
A subsystem command changes only that subsystem. These commands are
runtime-only; persist policy with a top-level `radio:` section through
`zyri apply`. At boot, saved radio policy is applied before Wi-Fi activation.

## Boot activation

Saved profiles are activated according to `auto-connect`:

- `true`: physical interfaces follow carrier state, virtual interfaces activate
  at boot or apply time.
- `false`: the profile is not activated by boot or link events.

At daemon startup, Zyri derives one boot desired state from the saved
configuration, registers link-up waits for eligible physical profiles,
admin-ups those links with L2-only requests, and then applies saved non-NIC
state: virtual interfaces whose parents and ports already exist, plus routes
and route rules whose target interfaces are available.

After activation, event-driven reconciliation only checks the administrative
up/down state of managed links. It does not enforce the rest of the saved
configuration, so extra addresses, routes, rules, or other changes made by
external applications after Zyri's apply are left untouched. Profiles carry an
internal `up_priority` so dependencies activate in order; standalone WireGuard
profiles are placed after non-VPN profiles. Virtual activation starts after the
physical admin-up requests are acknowledged; it does not wait for physical
carrier.

Profiles with `auto-connect: false`, their dependents, and routes or route rules
targeting them remain saved-only. A virtual interface whose parent or port is
absent is deferred and created when that dependency appears. A virtual
interface with no dependency, such as WireGuard, is not recreated merely
because it was deleted outside Zyri after boot.

Daemon diagnostics report boot activation state for each saved profile,
including interfaces that are waiting for udev, carrier, or a device to
appear.

## Diagnostics

Useful checks:

```bash
zyri show --all
zyri show -s
ip link show
ip address show
ip route show
ip rule show
cat /etc/resolv.conf
```

Daemon lifecycle and transaction records are written through the logger on
standard error, for example:

```text
[INFO  zyrid] zyrid event="apply_start" operation_id="7" revision="12"
[INFO  zyrid] zyrid event="apply_commit" operation_id="7" revision="12"
```

The journal correlates apply records with the operation and configuration
revision without logging secret material.

Logging uses the `log` crate and writes to standard error. The default level
is `debug`; set `RUST_LOG` to select another level, for example
`RUST_LOG=info` or `RUST_LOG=trace`. Trace records include the complete
control-plane request and reply YAML after passwords, WireGuard keys, and
MACsec CAK/CKN values have been replaced. The underlying YAML parser's trace
logs are disabled because they can contain unredacted input.
