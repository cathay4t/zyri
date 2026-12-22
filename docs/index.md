# Zyri

## Contents

- [Design principles](#design-principles)
- [Quick start](#quick-start)
- [Common command groups](#common-command-groups)
- [Features](#features)
- [Scope](#scope)
- [Building this book](#building-this-book)

Zyri is a Rust-based Linux network management service. It provides one
long-running daemon, `zyrid`, and one command-line client, `zyri`.

Zyri uses the version 1 YAML schema shared by nipart and nmstate. A single
document describes interfaces, addresses, routes, route rules, radio state,
resolver settings, and Wi-Fi profiles. Each apply is merged into the committed
configuration, so omitted resources keep their saved value. Zyri applies the
effective document transactionally, persists the merged state, and restores it
after a daemon restart.

Unlike nipart, Zyri has no plugin loading model. All supported capabilities
are built into the daemon and reported by `zyri capabilities`. Zyri is a
daemon-only implementation: it has no daemonless apply mode.

## Design principles

- Declarative configuration: users describe the intended network state.
- Transactional apply: validation, apply, verification, and commit are one
  operation; a failed operation rolls back.
- Durable state: committed configuration is stored locally and restored at
  boot or after a crash.
- Typed results: every failure is returned as a stable error code with a
  retry hint and context.
- Root-only mutation: read-only inspection is available to non-root clients;
  changing host state requires root privileges.

Zyri is intended to be the only network and resolver manager on a host. Do not
run it alongside another manager that changes the same interfaces, routes, or
resolver files.

## Quick start

Create `static-host.yml`:

```yaml
version: 1
interfaces:
- name: eth1
  type: ethernet
  state: up
  ipv4:
    enabled: true
    dhcp: false
    address:
    - ip: 192.0.2.10
      prefix-length: 24
  ipv6:
    enabled: false
routes:
  config:
  - destination: 0.0.0.0/0
    next-hop-interface: eth1
    next-hop-address: 192.0.2.1
    metric: 100
```

Start the service and apply the configuration:

```bash
sudo systemctl enable --now zyri.service
sudo zyri apply static-host.yml
```

Enable boot-time online waiting for `network-online.target`:

```bash
sudo systemctl enable zyri-wait-online.service
```

Inspect the result:

```bash
zyri
zyri ping
zyri wait-online
zyri show
zyri show --all
zyri show -s
```

`zyri` without a subcommand prints a brief summary of configured interfaces.
`zyri show` is the YAML overview. `zyri show --all` returns the full running
state. `zyri show -s` returns the durable saved configuration. See the
[Quick User Guide](quick-guide.md) for targeted show commands.

## Common command groups

```bash
# Daemon and capability discovery
zyri ping
zyri wait-online
zyri capabilities

# State inspection
zyri
zyri show
zyri show --all
zyri show eth1
zyri show dns
zyri show route
zyri show -s
sudo zyri show --show-secrets

# Configuration
sudo zyri apply <file.yml> [file2.yml ...]
sudo zyri edit <profile-or-interface>

# Radio
zyri radio
sudo zyri radio all on
sudo zyri radio all off
sudo zyri radio wifi on
sudo zyri radio wifi off
sudo zyri radio bluetooth on
sudo zyri radio bluetooth off

# Wi-Fi
zyri wifi
zyri wifi scan wlan0
zyri wifi scan --yaml wlan0
sudo zyri wifi connect <SSID>
sudo zyri up <SSID>
sudo zyri down <SSID>
```

The default control socket is `/run/zyri/zyri.sock`. Use `--socket PATH` when
the daemon was started with a different path.

## Features

- [Base Interface](features/base.md)
- [IP Address](features/ip.md)
- [Route](features/route.md)
- [Route Rules](features/route-rules.md)
- [DNS Resolver](features/dns.md)
- [Radio Control](features/radio.md)
- [Wi-Fi](features/wifi.md)
- [Conditional Activation](features/conditional-activation.md)
- [MAC Address Identifier](features/mac-identifier.md)
- [VLAN](features/vlan.md)
- [VXLAN](features/vxlan.md)
- [Bond](features/bond.md)
- [Linux Bridge](features/bridge.md)
- [WireGuard](features/wireguard.md)
- [MACsec](features/macsec.md)

Operations documentation:

- [Service Operations](operations.md)

Feature pages describe common YAML configurations and the complete property
set for the feature. Features with dedicated commands, such as Wi-Fi, also
include CLI examples.

## Scope

This book documents host network configuration, name resolution, interface
activation, and service operations. It does not describe plugin development or
a daemonless mode because Zyri has neither.

## Building this book

Build the HTML book with either command:

```bash
mdbook build docs
make docs
```

Preview it locally with:

```bash
make doc-serv
```

The `doc-serv` target runs `mdbook serve --open docs`, rebuilds on changes,
and opens the rendered book in the default browser.
