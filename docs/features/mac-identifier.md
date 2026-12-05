# MAC Address Identifier

## Contents

- [Common YAML configurations](#common-yaml-configurations)
- [Matching behavior](#matching-behavior)
- [Route using a logical name](#route-using-a-logical-name)
- [Remove a profile by MAC address](#remove-a-profile-by-mac-address)
- [Properties](#properties)
  - [identifier: Identity selector](#identifier-identity-selector)
  - [mac-address: Matching MAC address](#mac-address-matching-mac-address)
  - [kernel-iface-name: Rename the matched interface](#kernel-iface-name-rename-the-matched-interface)
  - [alt-names: Preserve old names](#alt-names-preserve-old-names)
  - [state: Absent profiles](#state-absent-profiles)
- [Matching rules](#matching-rules)
- [Limitations](#limitations)
- [Renaming the matched interface](#renaming-the-matched-interface)

A physical NIC can be identified by its MAC address instead of its kernel
interface name. This keeps profiles stable across NIC replacement, kernel
renames, and predictable-name changes.

## Common YAML configurations

The examples below focus on this feature. They can be applied as a partial
document; resources and properties omitted from it keep their saved
configuration.

```yaml
version: 1
interfaces:
- name: my-uplink
  type: ethernet
  identifier: mac-address
  mac-address: 02:00:00:00:00:0b
  state: up
  ipv4:
    enabled: true
    dhcp: false
    address:
    - ip: 192.0.2.99
      prefix-length: 24
routes:
  config:
  - destination: 0.0.0.0/0
    next-hop-interface: my-uplink
    next-hop-address: 192.0.2.1
    metric: 100
```

## Matching behavior

On apply:

1. Zyri scans the current network state for an interface holding the
   specified MAC address.
2. The `name` and `kernel-iface-name` of the desired interface are
   overwritten with the found kernel interface name.
3. The original logical name is preserved as `profile-name`.
4. The interface type is resolved from `ethernet` to the actual kernel
   interface type when `type: unknown` is used.

## Route using a logical name

The logical name can also be used as `next-hop-interface` in routes. Zyri
will resolve it to the actual kernel interface name:

```yaml
---
interfaces:
  - name: my-gw-iface
    type: ethernet
    identifier: mac-address
    mac-address: 02:00:00:00:00:0b
    state: up
    ipv4:
      enabled: true
      dhcp: false
routes:
  config:
    - destination: 0.0.0.0/0
      next-hop-interface: my-gw-iface
      next-hop-address: 198.51.100.254
      table-id: 254
```

## Remove a profile by MAC address

The `identifier: mac-address` can also be used with `state: absent` to remove
the stored profile and route configuration associated with the logical name.
Absent interfaces are skipped during MAC resolution and matched by their
logical name instead:

```yaml
---
interfaces:
  - name: my-gw-iface
    type: ethernet
    identifier: mac-address
    mac-address: 02:00:00:00:00:0b
    state: absent
routes:
  config:
    - destination: 0.0.0.0/0
      next-hop-interface: my-gw-iface
      next-hop-address: 198.51.100.254
      state: absent
      table-id: 254
```

## Properties

### `identifier`: Identity selector

Set `identifier: mac-address` to select the interface by MAC address instead
of by kernel name. The profile `name` remains the logical name used by routes
and later applies.

### `mac-address`: Matching MAC address

The MAC address used to find the kernel interface. It is required when
`identifier: mac-address` is set. Current and permanent MAC addresses are
checked, with the permanent address preferred.

### `kernel-iface-name`: Rename the matched interface

When set, the matched interface is renamed to this kernel name. Without it,
the matched interface keeps its current kernel name.

### `alt-names`: Preserve old names

When an interface is renamed, its previous kernel name can be preserved as an
alternative name so existing references keep resolving.

### `state`: Absent profiles

An entry with `state: absent` is not used for MAC lookup. Zyri matches the
stored profile by its logical name and removes the profile and its routes.

## Matching rules

The `identifier: mac-address` property can be used with these interface types:

- `type: ethernet` (most common)
- `type: unknown` (when the interface type is not known in advance)

Key points:

- The `mac-address` field is required when using `identifier: mac-address`.
- Both `mac-address` and `permanent-mac-address` of the current state are
  checked, with `permanent-mac-address` preferred.
- The MAC address matching is case-insensitive.
- Interfaces with `state: absent` are skipped and not resolved.
- When `type: unknown` is used, the interface type is automatically
  resolved to the actual type of the matched kernel interface.

## Limitations

- The `identifier: mac-address` is only supported on ethernet and unknown
  interface types.
- The matched kernel interface must exist in the current running state.
- If multiple interfaces share the same MAC address, the first match is
  used.
- When the matched interface is enslaved by a bond, the `mac-address` is
  treated as an identifier only, not applied nor verified, because the
  bond kernel driver controls the MAC address of its ports (e.g. in
  active-backup mode the kernel assigns the bond's MAC to every slave).
- Zyri is daemon-only, so MAC matching is available for every apply.

## Renaming the matched interface

When the config also specifies `kernel-iface-name`, the matched interface
is renamed to that name:

```yaml
interfaces:
  - name: port1
    type: ethernet
    identifier: mac-address
    mac-address: 02:00:00:00:00:08
    kernel-iface-name: eth0
```

The original kernel name is kept as an alt-name so existing references
keep resolving, unless `alt-names` is defined explicitly in the desired
or saved state.  Without `kernel-iface-name`, the interface keeps its
current kernel name.
