# Service Operations

## Contents

- [Service lifecycle](#service-lifecycle)
- [Status and capabilities](#status-and-capabilities)
- [Configuration and operations](#configuration-and-operations)
- [Access control](#access-control)
- [Persistence and recovery](#persistence-and-recovery)
- [Boot activation](#boot-activation)
- [Diagnostics](#diagnostics)

Zyri runs as one daemon, `zyrid`, and one command-line client, `zyri`. This
page covers service lifecycle, status inspection, configuration operations,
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

## Status and capabilities

```bash
zyri ping
zyri status
zyri capabilities
```

`zyri ping` checks only the control connection. `zyri status` reports daemon
version, network state version, uptime, configuration revision, event-switch
health, persistence state, DHCP and IPv6 sessions, Wi-Fi state, resolver
state, DNS cache state, and observation health.

`zyri status` performs a fresh kernel observation. `zyri capabilities` reports
the compiled feature groups, interface types, and commands available to the
connected user.

Status and saved-config output are redacted by default. Only an authorized
root client can reveal saved profile secrets with `zyri show --show-secrets`.
`zyri status --secrets` reveals only an in-memory control-plane secret
sentinel; it does not reveal profile passwords or keys.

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

There is no retained scheduler queue or status command. The request itself is
the task, and its terminal reply is the result. `--timeout` bounds the
operation. A client disconnect does not cancel an operation that has already
started.

## Access control

Read-only commands are available to non-root clients:

```bash
zyri ping
zyri status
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
status and apply a replacement configuration. In fail-closed mode startup is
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
- `{wifi: SSID}` and `{wifi-not: SSID}`: Wi-Fi association controls activation.

At daemon startup, Zyri registers link-up waits for eligible physical
profiles, admin-ups those links with L2-only requests, and then applies saved
non-NIC state: virtual interfaces whose parents and ports already exist, plus
routes and route rules whose target interfaces are available. Virtual
activation starts after the physical admin-up requests are acknowledged; it
does not wait for physical carrier.

Profiles with `auto-connect: false`, their dependents, and routes or route rules
targeting them remain saved-only. A virtual interface whose parent or port is
absent is deferred and created when that dependency appears. A virtual
interface with no dependency, such as WireGuard, is not recreated merely
because it was deleted outside Zyri after boot.

`zyri status` reports boot activation state for each saved profile, including
interfaces that are waiting for udev, carrier, or a device to appear.

## Diagnostics

Useful checks:

```bash
zyri status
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
