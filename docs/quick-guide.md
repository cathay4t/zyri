# Quick User Guide

## Contents

- [Show brief running state](#show-brief-running-state)
- [Show full running state](#show-full-running-state)
- [Show one interface or section](#show-one-interface-or-section)
- [Show saved state](#show-saved-state)
- [Apply desired state](#apply-desired-state)
  - [Verification and rollback](#verification-and-rollback)

This guide covers the most common ways to inspect and apply network state.

## Show brief running state

```bash
zyri show
```

The default `zyri show` output follows the same limitation as `npt`: it lists
the saved configuration together with a brief running state for interfaces
that currently exist. It is an overview, not a full state dump.

Use the default form when you need a quick inventory of saved profiles and the
current state of present interfaces.

## Show full running state

```bash
zyri show --all
```

`--all` returns the full running network state, including the complete
properties of existing interfaces, routes, rules, DNS state, and other
available sections.

Use it for diagnostics, comparisons, and collecting a complete state snapshot.

## Show one interface or section

```bash
# Show the running state of one interface
zyri show eth1

# Show the running DNS resolver state
zyri show dns

# Show the running route state
zyri show route
```

If an interface is named `route` or `dns`, the name is ambiguous with the
section keyword. Use `--iface` to force an interface lookup:

```bash
zyri show --iface route
zyri show --iface dns
```

## Show saved state

```bash
# Show the complete saved configuration
zyri show -s

# Show the saved configuration of one interface
zyri show eth1 -s

# Show only the saved DNS configuration
zyri show dns -s
```

`-s` selects the durable saved configuration. Without `-s`, `zyri show` reads
current running state, subject to the brief-output limitation described above.

## Apply desired state

```bash
zyri apply host.yml
zyri apply host.yml dns.yml
zyri apply host.yml dns.yml --timeout 60s
```

One or more YAML files can be passed to a single apply. The files are combined
into one desired-state operation.

An apply is partial: resources and properties omitted from the supplied files
keep their saved configuration, and an empty document is a no-op. Use
`state: absent` to remove an interface, route, or route rule. Use an explicit
empty `dns-resolver: {}` object to stop resolver ownership.

### Verification and rollback

By default, Zyri verifies the resulting state after applying it. If apply or
verification fails, the transaction is rolled back and the previous
configuration remains in effect.

```bash
# Skip post-apply verification
zyri apply host.yml --no-verify

# Apply without committing the result to durable state
zyri apply host.yml --memory-only

# Bound the apply operation by a timeout
zyri apply host.yml --timeout 60s
```

- `--no-verify` skips the post-apply verification step. Use it only when the
  target state cannot be verified immediately, for example when a Wi-Fi access
  point is expected to appear later.
- `--memory-only` applies the desired state without persisting it. The change
  is lost after a daemon restart.
- `--timeout` limits the total apply operation. If the operation does not
  finish before the timeout, the transaction must not leave a partial change
  committed.
