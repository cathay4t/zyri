# Route Rules

## Contents

- [Common YAML configurations](#common-yaml-configurations)
  - [Source-based policy routing](#source-based-policy-routing)
  - [Match by firewall mark](#match-by-firewall-mark)
  - [Remove a rule](#remove-a-rule)
- [Properties](#properties)
  - [config: Desired route rules](#config-desired-route-rules)
  - [state: Rule state](#state-rule-state)
  - [family: Address family](#family-address-family)
  - [ip-from: Source prefix](#ip-from-source-prefix)
  - [ip-to: Destination prefix](#ip-to-destination-prefix)
  - [priority: Rule priority](#priority-rule-priority)
  - [route-table: Routing table ID](#route-table-routing-table-id)
  - [fwmark: Firewall mark](#fwmark-firewall-mark)
  - [fwmask: Firewall mark mask](#fwmask-firewall-mark-mask)
  - [action: Terminal rule action](#action-terminal-rule-action)
  - [iif: Incoming interface](#iif-incoming-interface)
  - [suppress-prefix-length: Prefix suppression](#suppress-prefix-length-prefix-suppression)
- [Behavior notes](#behavior-notes)

Route rules select which routing table the kernel uses for matching traffic.
They are the policy-routing companion to `routes.config` and use the nipart and
nmstate `route-rules` schema.

## Common YAML configurations

The examples below focus on this feature. They can be applied as a partial
document; resources and properties omitted from it keep their saved
configuration.

### Source-based policy routing

```yaml
version: 1
interfaces:
- name: eth0
  type: ethernet
  state: up
  ipv4:
    enabled: true
    dhcp: false
    address:
    - ip: 192.0.2.10
      prefix-length: 24
- name: eth1
  type: ethernet
  state: up
  ipv4:
    enabled: true
    dhcp: false
    address:
    - ip: 198.51.100.10
      prefix-length: 24
routes:
  config:
  - destination: 0.0.0.0/0
    next-hop-interface: eth0
    next-hop-address: 192.0.2.1
    table-id: 254
  - destination: 0.0.0.0/0
    next-hop-interface: eth1
    next-hop-address: 198.51.100.1
    table-id: 100
route-rules:
  config:
  - family: ipv4
    ip-from: 198.51.100.10/32
    priority: 100
    route-table: 100
```

### Match by firewall mark

```yaml
version: 1
route-rules:
  config:
  - family: ipv4
    fwmark: 16
    fwmask: 255
    priority: 100
    route-table: 100
```

### Remove a rule

```yaml
version: 1
route-rules:
  config:
  - family: ipv4
    ip-from: 198.51.100.10/32
    route-table: 100
    state: absent
```

Apply `state: absent` in a partial document. Unset match fields act as
wildcards for selecting rules to remove.

## Properties

### `config`: Desired route rules

The policy-routing rules requested by the document. Rules are additive: a
listed rule is added or updated, and omitted rules are preserved. A rule uses
the match fields in this list and selects `route-table` or an `action`.

When a rule is no longer needed, mark the matching entry with
`state: absent`.

### `state`: Rule state

Used when applying a partial document:

- `absent`: remove a rule matching the specified fields.
- `ignore`: leave a rule unmanaged by Zyri.

Fields that are omitted from an absent rule act as wildcards. To avoid deleting
unrelated rules, include the most specific match fields available.

### `family`: Address family

The rule address family:

- `ipv4`
- `ipv6`

If omitted, the family can be inferred from `ip-from` or `ip-to`, but setting it
explicitly is recommended for rules that only use `fwmark`, `iif`, or a table.

### `ip-from`: Source prefix

The source address or prefix to match. Examples are `192.0.2.10/32`,
`192.0.2.0/24`, and `2001:db8:1::/64`.

This field is named `ip-from` in YAML even though it describes the packet
source address.

### `ip-to`: Destination prefix

The destination address or prefix to match. Both source and destination matches
can be used in one rule.

### `priority`: Rule priority

The numeric rule priority. Lower values are evaluated first. Use explicit
priorities to keep ordering deterministic across interfaces and applies.

### `route-table`: Routing table ID

The routing table selected when the rule matches. The table should contain a
route that can handle the matching traffic. A rule pointing at an empty table
does not provide a working path.

### `fwmark`: Firewall mark

The packet mark value to match. `fwmark` is commonly used with firewall policy
that classifies traffic before routing.

### `fwmask`: Firewall mark mask

The mask applied when comparing `fwmark`. For example, `fwmark: 16` with
`fwmask: 255` matches packets whose low eight mark bits equal 16.

### `action`: Terminal rule action

Instead of selecting a table, a rule can terminate routing with:

- `blackhole`: silently discard matching packets.
- `unreachable`: return an ICMP unreachable result.
- `prohibit`: return an ICMP administratively prohibited result.

When `action` is set, `route-table` is not used to forward traffic.

### `iif`: Incoming interface

The name of the incoming interface to match. This is useful for rules that
classify traffic entering from a specific link.

### `suppress-prefix-length`: Prefix suppression

Suppresses more specific routes that would otherwise override the selected
route for this rule. The value is a prefix length appropriate for the rule
address family.

## Behavior notes

- Route rules and their target routes should be applied in the same
  transaction so the kernel never uses a rule with no usable route.
- Avoid overlapping rules with the same priority unless the wildcard behavior
  is intentional.
- Rule ordering is part of the policy. Review priorities when adding a rule
  that must run before or after an existing rule.
- Removing a rule does not remove routes from the target table. Remove unused
  routes explicitly with `state: absent`.
