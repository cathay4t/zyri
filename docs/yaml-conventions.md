# YAML Conventions

## Contents

- [Top-level sections](#top-level-sections)
- [Complete-document semantics](#complete-document-semantics)
- [Interface fields](#interface-fields)
- [Address fields](#address-fields)
- [Route fields](#route-fields)
- [Naming and values](#naming-and-values)
- [Apply semantics](#apply-semantics)

Zyri accepts a version 1 document with this shape:

```yaml
version: 1
description: Optional human-readable description
interfaces: []
routes:
  config: []
route-rules:
  config: []
dns-resolver:
  config: {}
  cache: {}
```

## Top-level sections

- `interfaces` describes links, addresses, Wi-Fi profiles, and virtual
  interfaces.
- `routes.config` describes static routes. `state: absent` removes a route.
- `route-rules.config` describes policy-routing rules. `state: absent` removes
  a rule.
- `dns-resolver.config` describes the resolver file that Zyri owns.
- `dns-resolver.cache` describes the built-in DNS cache.

`routes.running` and `dns-resolver.running` are query-only sections emitted by
`zyri show`. Desired input should use `config`, not `running`.

## Complete-document semantics

Each apply replaces the complete committed desired configuration. Resources
omitted from the document are no longer desired and are removed during the
transaction. To change one resource, start from the output of
`zyri show -s`, edit that document, and apply the complete result.

Do not apply a fragment that contains only the resource being changed. A
fragment would remove the other managed resources that are absent from it.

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
  `vlan`, `bond`, `linux-bridge`, `vxlan`, `wireguard`, `wifi-phy`, or
  `ovs-bridge`.
- `state` is one of `up`, `down`, `absent`, `ignore`, `up-ignore`, or
  `down-ignore`.
- `identifier: mac-address` selects an interface by MAC address, which is
  useful when the kernel name is not stable.
- `auto-connect` controls boot and link-event activation. It accepts `true`,
  `false`, `wifi: SSID`, or `wifi-not: SSID`.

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
route; use router advertisements for the default route.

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
- Secret values are shown as `<_hidden_>` in ordinary status and saved-config
  output. Only an authorized root client may request secret material with
  `zyri status --secrets` or `zyri show --saved --secrets`.

## Apply semantics

Each apply is a complete desired document. Use explicit entries for resources
that must exist and `state: absent` for resources that must be removed. The
daemon validates the complete document before changing the kernel.

Apply one or more YAML files as one desired-state operation:

```bash
sudo zyri apply host.yml dns.yml
```

Use `--no-verify` to skip post-apply verification or `--timeout` to bound the
operation. The default apply verifies the result and rolls back the transaction
when apply or verification fails.
