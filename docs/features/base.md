# Base Interface

## Contents

- [Common YAML configurations](#common-yaml-configurations)
  - [Ethernet interface with common properties](#ethernet-interface-with-common-properties)
  - [Interface down or absent](#interface-down-or-absent)
  - [Interface selected by MAC address](#interface-selected-by-mac-address)
  - [Interface attached to a controller](#interface-attached-to-a-controller)
- [Properties](#properties)
  - [name: Interface name](#name-interface-name)
  - [kernel-iface-name: Kernel interface name](#kernel-iface-name-kernel-interface-name)
  - [profile-name: Logical profile name](#profile-name-logical-profile-name)
  - [identifier: Interface identity selector](#identifier-interface-identity-selector)
  - [type: Interface type](#type-interface-type)
  - [description - Interface description](#description---interface-description)
  - [iface-index - Interface index](#iface-index---interface-index)
  - [state - Interface state](#state---interface-state)
  - [link-state: Link state](#link-state-link-state)
  - [controller - Controller interface](#controller---controller-interface)
  - [mac-address - MAC address](#mac-address---mac-address)
  - [permanent-mac-address - Permanent MAC address](#permanent-mac-address---permanent-mac-address)
  - [mtu - MTU](#mtu---mtu)
  - [min-mtu - Minimum MTU](#min-mtu---minimum-mtu)
  - [max-mtu - Maximum MTU](#max-mtu---maximum-mtu)
  - [ipv4 and ipv6 - IP configuration](#ipv4-and-ipv6---ip-configuration)
  - [auto-connect: Activation policy](#auto-connect-activation-policy)
  - [alt-names - Alternative names](#alt-names---alternative-names)

Every interface in a Zyri document shares the same base fields. Feature pages
describe the type-specific section, such as `ipv4`, `wifi`, `bond`, or `vxlan`.
The base section defines identity, administrative state, link selection, and
common link properties.

## Common YAML configurations

The examples below focus on this feature. They can be applied as a partial
document; resources and properties omitted from it keep their saved
configuration.

### Ethernet interface with common properties

```yaml
version: 1
interfaces:
- name: eth1
  type: ethernet
  state: up
  description: Primary uplink
  mtu: 1500
  mac-address: 02:00:00:00:00:0b
  ipv4:
    enabled: false
  ipv6:
    enabled: false
```

### Interface down or absent

```yaml
version: 1
interfaces:
- name: eth2
  type: ethernet
  state: down
- name: eth3
  type: ethernet
  state: absent
```

`state: down` keeps the profile and administratively disables the link.
`state: absent` removes the managed profile or restores a physical interface
to an unmanaged state.

### Interface selected by MAC address

```yaml
version: 1
interfaces:
- name: uplink
  type: ethernet
  identifier: mac-address
  mac-address: 02:00:00:00:00:0b
  state: up
```

See [MAC Address Identifier](mac-identifier.md) for matching and renaming
details.

### Interface attached to a controller

```yaml
version: 1
interfaces:
- name: br0
  type: linux-bridge
  state: up
  bridge:
    ports:
    - name: eth1
- name: eth1
  type: ethernet
  state: up
  controller: br0
```

## Properties

The following sections describe every base interface property. Properties
that are marked query-only are emitted by `zyri show` and are not used to
request a kernel change.

### `name`: Interface name

The kernel interface name.

### `kernel-iface-name`: Kernel interface name

The actual kernel interface name. For a name-identified profile it is usually
the same as `name`. It differs when a profile is selected by MAC address or
when the profile requests a kernel rename.

### `profile-name`: Logical profile name

Query-only property containing the logical profile name when `name` and the
kernel interface name differ. It is commonly set for MAC-identified
interfaces.

### `identifier`: Interface identity selector

Selects how Zyri matches a profile to a kernel interface:

- `name`: match by the interface name.
- `mac-address`: match by `mac-address`.

Use `mac-address` for NIC replacement and stable server profiles. See
[MAC Address Identifier](mac-identifier.md).

### `type`: Interface type

The interface implementation. Supported values include:

- `ethernet`
- `loopback`
- `dummy`
- `veth`
- `bond`
- `linux-bridge`
- `vlan`
- `ipvlan`
- `vrf`
- `vxlan`
- `wireguard`
- `macsec`
- `wifi-phy`
- `wifi-cfg`
- `ovs-bridge`
- `ovs-interface`
- `unknown`

The exact set available on a host is reported by `zyri capabilities`.

### `description` - Interface description

Save-only property. It is stored in the saved state and surfaced in the
running-state query, but never applied to the kernel nor checked during
verification.

Setting it to an empty string clears the saved description.

### `iface-index` - Interface index

The kernel index of the interface. Query only property.

### `state` - Interface state

The management state of the interface:
- `up`: the interface is administratively up
- `down`: the interface is administratively down
- `absent`: apply only property, request Zyri to delete this interface or
   restore physical interface to kernel default state
- `ignore`: not managed by Zyri. The entry is persisted in saved state;
  later applies, link events, and Wi-Fi profile binding leave the interface
  untouched until a later apply requests another state (`up`, `down`, or
  `absent`).
- `up-ignore`: Interface is administratively up but not managed by Zyri
- `down-ignore`: Interface is administratively down but not managed by Zyri

### `link-state`: Link state

Query only property. Interface carrier state:
- `up`: the interface has carrier
- `down`: the interface does not have carrier
- `dormant`: the interface is dormant, e.g. a wireless interface in power
   saving mode
- `lower-layer-down`: the interface is down due to lower layer failure, e.g. a
   physical interface is down
- `testing`: the interface is in testing mode

### `controller` - Controller interface

The kernel interface name of the controller interface.

When applying, setting this property to empty string means detach from its
current controller.
When applying, setting this property to a non-empty string means attach to the
controller interface.


### `mac-address` - MAC address

The current MAC address of the interface.

When applying, setting this property to empty string means restore the
permanent MAC address.
When applying, setting this property to a non-empty string means set the MAC
address.

### `permanent-mac-address` - Permanent MAC address

Query only property. The permanent MAC address of the interface


### `mtu` - MTU

MTU of the interface

### `min-mtu` - Minimum MTU

Query only property. The minimum MTU supported by the interface

### `max-mtu` - Maximum MTU

Query only property. The maximum MTU supported by the interface

### `ipv4` and `ipv6` - IP configuration

Please check [IP configuration](./ip.md) for details.

### `auto-connect`: Activation policy

Controls whether the profile is activated by boot, carrier, or Wi-Fi events.
The value can be `true`, `false`, `{wifi: SSID}`, or `{wifi-not: SSID}`. See
[Conditional Activation](conditional-activation.md) for details.

### `alt-names` - Alternative names

List of alternative names of the interface.  An entry with `state: absent`
removes that alternative name:

```yaml
interfaces:
  - name: port1
    type: ethernet
    identifier: mac-address
    mac-address: 02:00:00:00:00:08
    alt-names:
      - name: port1
      - name: primary
```

Only the listed entries are touched on apply (incremental semantic, same as
nmstate): other existing alt-names (e.g. systemd's auto-generated ones) are
left alone.  Unlike nmstate, no systemd link files are created - Zyri is a
daemon and re-applies the saved alt-names from its own saved state at boot.
