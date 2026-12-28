# YAML Conventions

## Contents

- [Top-level sections](#top-level-sections)
- [Partial-apply semantics](#partial-apply-semantics)
- [Interface fields](#interface-fields)
- [Address fields](#address-fields)
- [Route fields](#route-fields)
- [Naming and values](#naming-and-values)
- [Apply semantics](#apply-semantics)

Zyri accepts a version 1 document with this shape:

```yaml
version: 1
description: Optional human-readable description
wait-online:
  timeout-sec: 30
  conditions: [gateway]
interfaces: []
routes:
  config: []
route-rules:
  config: []
dns-resolver:
  config: {}
  cache: {}
radio:
  all: on
  wifi: on
  bluetooth: on
```

## Top-level sections

- `interfaces` describes links, addresses, Wi-Fi profiles, and virtual
  interfaces.
- `routes.config` describes static routes. `state: absent` removes a route.
- `route-rules.config` describes policy-routing rules. `state: absent` removes
  a rule.
- `dns-resolver.config` describes the resolver file that Zyri owns.
- `dns-resolver.cache` describes the built-in DNS cache.
- `radio` describes rfkill power policy for `all`, `wifi`, `bluetooth`,
  `wwan`, `gps`, `fm`, `nfc`, and `uwb`.
- `wait-online` describes the conditions used by `zyri wait-online` and the
  packaged `network-online.target` unit.

`routes.running` and `dns-resolver.running` are query-only sections emitted by
`zyri show`. Desired input should use `config`, not `running`.

## Partial-apply semantics

An apply is merged into the committed saved configuration. Resources and
properties omitted from the document keep their saved value. A fragment that
contains only the resource being changed is valid and does not remove unrelated
interfaces, routes, rules, or DNS configuration.

An empty document is a no-op. The merge rules are:

- `interfaces`: only the listed profiles are touched. Undefined properties of a
  listed profile are inherited from its saved profile.
- `routes.config` and `route-rules.config`: additive. Listed entries are added
  or updated. `state: absent` removes matching entries. An omitted or empty
  `config` list preserves the saved entries.
- `dns-resolver.config`: field-level merge. An omitted `server`, `search`, or
  `options` field keeps its saved value; `config: {}` clears all three.
- `dns-resolver.cache`: an omitted cache keeps the saved cache. Set
  `cache.enabled: false` to disable it.
- `description`: an omitted description keeps the saved description.
- `wait-online`: a defined section replaces the saved section. An omitted
  section keeps the saved `wait-online` settings.
- `radio`: field-level merge. An explicit `all` sets a fresh baseline and
  clears saved subsystem overrides; explicit subsystem fields in the same
  fragment override it. Without `all`, omitted subsystem fields keep their
  saved values.

Use `state: absent` to remove an interface, route, or route rule. To stop DNS
resolver ownership, apply an explicit empty `dns-resolver: {}` object.

## Interface fields

Every interface entry has the following common fields:

```yaml
interfaces:
- name: eth1
  type: ethernet
  state: up
```

- `name` is the logical profile name. For a name-identified interface, it is
  also the kernel interface name.
- `type` selects the interface implementation, for example `ethernet`,
  `vlan`, `bond`, `linux-bridge`, `vxlan`, `wireguard`, or `wifi-phy`.
- `state` is one of `up`, `down`, `absent`, `ignore`, `up-ignore`, or
  `down-ignore`.
- `identifier: mac-address` selects an interface by MAC address, which is
  useful when the kernel name is not stable.
- `auto-connect` controls boot and link-event activation. It accepts `true` or
  `false`.

Use `state: absent` to remove a managed profile or restore a physical
interface to an unmanaged state.

## Address fields

IPv4 and IPv6 use the same address entry shape:

```yaml
ipv4:
  enabled: true
  dhcp: false
  address:
  - ip: 192.0.2.10
    prefix-length: 24
ipv6:
  enabled: true
  dhcp: false
  autoconf: false
  address:
  - ip: 2001:db8:1::10
    prefix-length: 64
```

`dhcp: true` requests DHCPv4 or DHCPv6 service. `autoconf: true` requests IPv6
router advertisements and SLAAC. DHCPv6 does not install an IPv6 default
route; use router advertisements for the default route. `ipv4.forwarding`
controls per-interface IPv4 forwarding and is not supported for IPv6.

## Route fields

```yaml
routes:
  config:
  - destination: 0.0.0.0/0
    next-hop-interface: eth1
    next-hop-address: 192.0.2.1
    metric: 100
    table-id: 254
```

Use `state: absent` to delete a route. Unset fields in an absent route act as
wildcards. Use `table-id` for policy routing and `route-type` for `blackhole`,
`unreachable`, or `prohibit` routes.

Route rules use nipart and nmstate names:

```yaml
route-rules:
  config:
  - family: ipv4
    ip-from: 192.0.2.10/32
    route-table: 100
    priority: 100
```

## Naming and values

- YAML keys use kebab-case, for example `next-hop-interface`,
  `prefix-length`, and `dns-resolver`.
- Interface type names use kebab-case, for example `linux-bridge` and
  `wifi-phy`.
- Unknown keys are rejected rather than ignored.
- Interface names, route destinations, and addresses are case-sensitive
  except for MAC-address matching, which is case-insensitive.
- Secret values are shown as `<_hidden_>` in ordinary running-state and
  saved-config output. Only an authorized root client may request secret
  material with `zyri show --show-secrets`. The legacy
  `zyri show --saved --secrets` form is still accepted.

## Apply semantics

Each apply is a partial desired document. Listed resources are merged with the
saved configuration, and `state: absent` removes resources. The daemon
validates the effective merged document before changing the kernel.

Apply one or more YAML files as one desired-state operation:

```bash
sudo zyri apply host.yml dns.yml
```

Use `--no-verify` to skip post-apply verification or `--timeout` to bound the
operation. The default apply verifies the result and rolls back the transaction
when apply or verification fails.
