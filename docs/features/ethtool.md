# Ethtool

## Contents

- [Common YAML configurations](#common-yaml-configurations)
  - [Feature toggles](#feature-toggles)
  - [Interrupt coalescing](#interrupt-coalescing)
  - [Ring sizes](#ring-sizes)
- [Properties](#properties)
  - [feature: Device features](#feature-device-features)
  - [coalesce: Interrupt coalescing](#coalesce-interrupt-coalescing)
  - [ring: Ring sizes](#ring-ring-sizes)
- [Behavior notes](#behavior-notes)

Zyri configures NIC driver parameters through the Linux ethtool generic
netlink interface. The `ethtool` section is attached to an interface and can
be applied as part of a partial document.

## Common YAML configurations

The examples below focus on this feature. They can be applied as a partial
document; resources and properties omitted from it keep their saved
configuration.

### Feature toggles

```yaml
version: 1
interfaces:
- name: eth1
  type: ethernet
  state: up
  ethtool:
    feature:
      rx-gro: true
      tx-generic-segmentation: false
```

### Interrupt coalescing

```yaml
version: 1
interfaces:
- name: eth1
  type: ethernet
  state: up
  ethtool:
    coalesce:
      adaptive-rx: false
      rx-usecs: 10
      rx-frames: 32
      tx-usecs: 10
      tx-frames: 32
```

### Ring sizes

```yaml
version: 1
interfaces:
- name: eth1
  type: ethernet
  state: up
  ethtool:
    ring:
      rx: 512
      rx-mini: 0
      rx-jumbo: 0
      tx: 512
```

## Properties

### `feature`: Device features

A map of changeable device feature names to booleans. Query output contains
the changeable features reported by the kernel and their current active
values.

Feature names use kernel names such as `rx-gro`, `rx-lro`,
`tx-tcp-segmentation`, and `hw-tc-offload`. The common ethtool CLI aliases
are accepted on apply and normalized to kernel names:

- `rx` and `rx-checksumming` map to `rx-checksum`.
- `gro` and `generic-receive-offload` map to `rx-gro`.
- `lro` and `large-receive-offload` map to `rx-lro`.
- `gso` and `generic-segmentation-offload` map to
  `tx-generic-segmentation`.
- `tso` and `tcp-segmentation-offload` map to `tx-tcp-segmentation`.
- `rxvlan` and `rx-vlan-offload` map to `rx-vlan-hw-parse`.
- `txvlan` and `tx-vlan-offload` map to `tx-vlan-hw-insert`.
- `ntuple` and `ntuple-filters` map to `rx-ntuple-filter`.
- `rxhash` and `receive-hashing` map to `rx-hashing`.

Only listed features are changed; other changeable features keep their
current value. A feature that the link does not report as changeable is
rejected before any kernel change.

### `coalesce`: Interrupt coalescing

The `coalesce` section sets interrupt coalescing parameters. Only listed
fields are changed; omitted fields preserve the current kernel value.

- `adaptive-rx` and `adaptive-tx`: boolean adaptive moderation switches.
- `rx-frames`, `rx-frames-high`, `rx-frames-irq`, `rx-frames-low`: RX frame
  counts for normal, high-rate, IRQ, and low-rate moderation.
- `rx-usecs`, `rx-usecs-high`, `rx-usecs-irq`, `rx-usecs-low`: RX timers in
  microseconds.
- `tx-frames`, `tx-frames-high`, `tx-frames-irq`, `tx-frames-low`: TX frame
  counts.
- `tx-usecs`, `tx-usecs-high`, `tx-usecs-irq`, `tx-usecs-low`: TX timers in
  microseconds.
- `pkt-rate-high` and `pkt-rate-low`: packet-rate thresholds.
- `sample-interval`: rate sampling interval.
- `stats-block-usecs`: statistics update delay.

Numeric values accept native integers or decimal strings. A field that the
driver does not report cannot be changed safely and is rejected before any
kernel change.

### `ring`: Ring sizes

The `ring` section sets receive and transmit ring sizes:

- `rx`, `rx-mini`, `rx-jumbo`, and `tx`: configured ring sizes.
- `rx-max`, `rx-mini-max`, `rx-jumbo-max`, and `tx-max`: query-only maximum
  sizes reported by the driver.

Query-only maximum fields are reported in running state but ignored on
apply and omitted from saved configuration. Numeric values accept native
integers or decimal strings.

## Behavior notes

- Feature changes are applied as one masked bitset request for each
  interface.
- Coalesce changes are sent as one request containing only the changed
  fields.
- Ring changes are sent as one request containing only the changed settable
  fields.
- The previous feature values are captured so a failed transaction rolls
  back the changed features.
- Post-apply verification checks every requested feature against a fresh
  observation.
