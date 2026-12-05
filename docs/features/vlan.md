# VLAN

## Contents

- [Common YAML configurations](#common-yaml-configurations)
  - [VLAN with a static address](#vlan-with-a-static-address)
  - [VLAN over a bond](#vlan-over-a-bond)
- [Properties](#properties)
  - [base-iface: Base interface](#base-iface-base-interface)
  - [id: VLAN ID](#id-vlan-id)
  - [protocol: VLAN protocol](#protocol-vlan-protocol)
  - [registration-protocol: VLAN registration protocol](#registration-protocol-vlan-registration-protocol)
  - [reorder-headers: Reorder output packet headers](#reorder-headers-reorder-output-packet-headers)
  - [loose-binding: Loose binding](#loose-binding-loose-binding)
  - [bridge-binding: Bridge binding](#bridge-binding-bridge-binding)
  - [ingress-qos-map: Ingress QoS mapping](#ingress-qos-map-ingress-qos-mapping)
  - [egress-qos-map: Egress QoS mapping](#egress-qos-map-egress-qos-mapping)

A VLAN interface adds an 802.1Q or 802.1ad tag to traffic over a parent
interface. Zyri creates the VLAN link, configures its IP stack, and restores it
from durable state.

## Common YAML configurations

The examples below focus on this feature. They can be applied as a partial
document; resources and properties omitted from it keep their saved
configuration.

### VLAN with a static address

```yaml
version: 1
interfaces:
- name: eth1.100
  type: vlan
  state: up
  vlan:
    base-iface: eth1
    id: 100
  ipv4:
    enabled: true
    dhcp: false
    address:
    - ip: 192.0.2.100
      prefix-length: 24
```

### VLAN over a bond

```yaml
version: 1
interfaces:
- name: bond0
  type: bond
  state: up
  bond:
    mode: active-backup
    ports:
    - name: eth1
    - name: eth2
- name: bond0.200
  type: vlan
  state: up
  vlan:
    base-iface: bond0
    id: 200
  ipv4:
    enabled: true
    dhcp: true
```

## Properties

### `base-iface`: Base interface

The physical or parent interface name on which the VLAN is created, e.g.
`eth1`.

Mandatory when creating a new VLAN interface. When applying changes to an
existing VLAN, leaving this unset preserves the current base interface.

### `id`: VLAN ID

The VLAN identifier. Valid range is 0 to 4094.

Mandatory when creating a new VLAN interface. When applying changes to an
existing VLAN, leaving this unset preserves the current ID.

### `protocol`: VLAN protocol

The VLAN encapsulation protocol:
- `802.1q`: Standard IEEE 802.1Q VLAN tagging (default).
- `802.1ad`: Provider Bridging (Q-in-Q) IEEE 802.1ad.

Defaults to `802.1q` if not defined.

### `registration-protocol`: VLAN registration protocol

The registration protocol used for VLAN pruning:
- `gvrp`: GARP VLAN Registration Protocol.
- `mvrp`: Multiple VLAN Registration Protocol.
- `none`: No registration protocol (default).

### `reorder-headers`: Reorder output packet headers

When set to `true`, the VLAN device will reorder the output packet headers to
move the VLAN tag before any hardware-specific headers. Defaults to `true`.

### `loose-binding`: Loose binding

When set to `true`, the VLAN device operates in loose binding mode, where the
VLAN device state is not strictly tied to the master device's operating state.

### `bridge-binding`: Bridge binding

When set to `true`, the VLAN device link state tracks the state of bridge ports
that are members of the VLAN.

### `ingress-qos-map`: Ingress QoS mapping

Maps VLAN header PCP (Priority Code Point) values to Linux internal packet
priority for incoming packets. Each entry maps `from` (VLAN PCP value, 0-7)
to `to` (Linux internal packet priority).

### `egress-qos-map`: Egress QoS mapping

Maps Linux internal packet priority to VLAN header PCP values for outgoing
packets. Each entry maps `from` (Linux internal packet priority, 0-15) to
`to` (VLAN PCP value, 0-7).

The VLAN PCP field is 3 bits, so the maximum PCP value is 7 according to the
802.1Q-2018 PCP field definition.
