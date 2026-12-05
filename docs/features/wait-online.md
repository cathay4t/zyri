# Wait Online

## Contents

- [Configuration](#configuration)
- [Command behavior](#command-behavior)
- [Systemd integration](#systemd-integration)
- [Conditions](#conditions)

`zyri wait-online` waits for Zyri to configure the network and reach an
online state. The packaged `zyri-wait-online.service` uses this command for
systemd `network-online.target`.

## Configuration

```yaml
version: 1
wait-online:
  timeout-sec: 30
  conditions:
  - gateway4
  - gateway6
```

`wait-online` is a top-level document section. A partial apply that defines it
replaces the saved section. An apply that omits it preserves the saved value.

If `timeout-sec` is omitted, it defaults to 30 seconds. If `conditions` is
omitted, it defaults to `gateway`. An explicit empty list marks the network
online immediately.

`timeout-sec: 0` performs one readiness check. If the conditions are not met,
the command exits immediately with a timeout error.

## Command behavior

```bash
zyri wait-online
```

The command reads the saved `wait-online` configuration, then polls fresh
running state once per second. It prints `Network is online` and exits with
code 0 when all conditions are met.

On timeout it exits with code 124, matching `/usr/bin/timeout` and the nipart
behavior. Readiness is not cached by the command: each invocation evaluates
the state again. The systemd unit uses `RemainAfterExit=yes` so later network
changes do not change the unit result.

## Systemd integration

Install and enable the packaged unit with `zyri.service`:

```bash
sudo systemctl enable zyri.service zyri-wait-online.service
sudo systemctl start zyri.service zyri-wait-online.service
```

The unit has `Requires=zyri.service`, starts after it, and runs before
`network-online.target`. Units that need configured connectivity should use
`Wants=network-online.target` and `After=network-online.target`.

## Conditions

| Condition | Description |
|---|---|
| `gateway` | IPv4 or IPv6 default gateway on an interface with a usable link |
| `gateway4` | IPv4 default gateway on an interface with a usable link |
| `gateway6` | IPv6 default gateway on an interface with a usable link |

A default route only counts when its next-hop interface has `link-state: up`,
or `link-state: unknown` for carrier-less virtual links such as tunnels,
WireGuard, and dummy interfaces. A stale default route on a disconnected link
does not report the network as online.
