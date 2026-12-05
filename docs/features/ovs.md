# Open vSwitch

## Contents

- [Common YAML configurations](#common-yaml-configurations)
  - [Bridge with two physical ports](#bridge-with-two-physical-ports)
  - [Access port](#access-port)
  - [Trunk port](#trunk-port)
  - [OVS port aggregation](#ovs-port-aggregation)
- [Properties](#properties)
  - [type: ovs-bridge](#type-ovs-bridge)
  - [bridge.ports: Bridge ports](#bridgeports-bridge-ports)

    - [ports\[\].vlan](#portsvlan)
    - [ports\[\].link-aggregation](#portslink-aggregation)
    - [ports\[\].external-ids](#portsexternal-ids)
  - [bridge.external-ids: Bridge external IDs](#bridgeexternal-ids-bridge-external-ids)
  - [bridge.fail-mode: Bridge fail mode](#bridgefail-mode-bridge-fail-mode)
  - [bridge.datapath-type: Datapath type](#bridgedatapath-type-datapath-type)
  - [type: ovs-interface](#type-ovs-interface)
  - [controller: OVS controller](#controller-ovs-controller)
  - [ipv4 and ipv6](#ipv4-and-ipv6)
- [Limitations](#limitations)
Zyri can create and manage Open vSwitch bridges and their ports. An OVS bridge
has three parts:

- the `ovs-bridge` interface, which represents the bridge itself;
- one `ovs-interface` with the same name as the bridge, which is the internal
  interface that owns the host IP address;
- one `ovs-interface` entry for each port attached to the bridge.

Open vSwitch support requires the `ovs` capability. Query
`zyri capabilities` before relying on OVS commands or interface types.

## Common YAML configurations

The examples below focus on this feature. They can be applied as a partial
document; resources and properties omitted from it keep their saved
configuration.

### Bridge with two physical ports

```yaml
version: 1
interfaces:
- name: br0
  type: ovs-bridge
  state: up
  bridge:
    ports:
    - name: eth1
    - name: eth2
- name: br0
  type: ovs-interface
  state: up
  controller: br0
  ipv4:
    enabled: true
    dhcp: false
    address:
    - ip: 192.0.2.30
      prefix-length: 24
- name: eth1
  type: ovs-interface
  state: up
  controller: br0
- name: eth2
  type: ovs-interface
  state: up
  controller: br0
```

The internal `br0` interface owns the host address. The physical ports `eth1`
and `eth2` are attached to the bridge with `controller: br0`.

### Access port

```yaml
version: 1
interfaces:
- name: br0
  type: ovs-bridge
  state: up
  bridge:
    ports:
    - name: eth1
      vlan:
        mode: access
        tag: 100
- name: eth1
  type: ovs-interface
  state: up
  controller: br0
```

### Trunk port

```yaml
version: 1
interfaces:
- name: br0
  type: ovs-bridge
  state: up
  bridge:
    ports:
    - name: eth1
      vlan:
        mode: trunk
        trunks:
        - 100
        - 200
- name: eth1
  type: ovs-interface
  state: up
  controller: br0
```

### OVS port aggregation

```yaml
version: 1
interfaces:
- name: br0
  type: ovs-bridge
  state: up
  bridge:
    ports:
    - name: bond0
      link-aggregation:
        mode: active-backup
        ports:
        - name: eth1
        - name: eth2
- name: br0
  type: ovs-interface
  state: up
  controller: br0
```

Support for OVS link aggregation depends on the deployed Open vSwitch version
and datapath. Use it only after confirming the capability with the target
host.

## Properties

### `type: ovs-bridge`

Marks an interface as the OVS bridge. The bridge configuration lives in the
`bridge` section.

### `bridge.ports`: Bridge ports

The list of ports attached to the bridge. Each entry supports:

- `name`: interface name of the port.
- `vlan`: VLAN policy for the port.
- `link-aggregation`: OVS port bond configuration.
- `external-ids`: port-level OVS external IDs.

#### `ports[].vlan`

The VLAN policy for a port:

- `tag`: access or native VLAN ID.
- `mode`: access or trunk mode.
- `trunks`: allowed VLAN IDs for trunk mode.

The exact accepted mode values are defined by the OVS schema used by the
deployment.

#### `ports[].link-aggregation`

The OVS port bond configuration:

- `mode`: aggregation mode, for example `active-backup`.
- `ports`: member ports.
- `updelay`: delay before enabling a member port.
- `downdelay`: delay before disabling a member port.

#### `ports[].external-ids`

Arbitrary key-value metadata stored on the OVS port.

### `bridge.external-ids`: Bridge external IDs

Arbitrary key-value metadata stored on the OVS bridge. This is useful for
integration with controllers and orchestration systems.

### `bridge.fail-mode`: Bridge fail mode

The OVS fail mode for the bridge. The value is passed to Open vSwitch and is
useful when an external controller becomes unavailable.

### `bridge.datapath-type`: Datapath type

The OVS datapath type. The valid values depend on the Open vSwitch installation
and kernel modules.

### `type: ovs-interface`

An interface that belongs to an OVS bridge. Use it for the internal bridge
interface and for physical ports.

### `controller`: OVS controller

The bridge that owns the OVS interface. For a port, set `controller` to the
bridge name. For the internal bridge interface, use the same name as the
bridge.

### `ipv4` and `ipv6`

The internal `ovs-interface` supports the normal IP stack and base interface
properties. Physical port interfaces normally do not need an IP address.

## Limitations

- OVS patch ports and DPDK interfaces are outside the basic OVS bridge use
  case.
- OVS port aggregation support depends on the OVS version and datapath.
- A port cannot belong to two bridges at the same time.
- Removing an OVS bridge removes its ports and internal interface. Review the
  effect on other profiles before marking a bridge `state: absent`.
- OVS state is not available when the `ovs` capability is disabled.
