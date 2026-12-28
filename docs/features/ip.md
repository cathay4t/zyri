# IP Address

## Contents

- [Common YAML configurations](#common-yaml-configurations)
  - [Static IPv4 and IPv6 addresses](#static-ipv4-and-ipv6-addresses)
  - [DHCPv4](#dhcpv4)
  - [IPv4 forwarding](#ipv4-forwarding)
  - [IPv6 router advertisements and DHCPv6](#ipv6-router-advertisements-and-dhcpv6)
- [Properties](#properties)
  - [enabled: Enable IP stack](#enabled-enable-ip-stack)
  - [dhcp: Enable DHCP](#dhcp-enable-dhcp)
  - [address: IP address configuration](#address-ip-address-configuration)
  - [forwarding: Enable IPv4 forwarding](#forwarding-enable-ipv4-forwarding)
  - [autoconf: Enable IPv6 autoconfiguration](#autoconf-enable-ipv6-autoconfiguration)
  - [auto-gateway: Install the automatic default route](#auto-gateway-install-the-automatic-default-route)
  - [auto-dns: Use automatically learned DNS](#auto-dns-use-automatically-learned-dns)
  - [auto-dns-priority: Automatic DNS priority](#auto-dns-priority-automatic-dns-priority)
  - [auto-route-metric: Automatic route metric](#auto-route-metric-automatic-route-metric)

IPv4 and IPv6 configuration is attached to an interface through the `ipv4` and
`ipv6` sections. Zyri supports static addresses, DHCPv4, IPv6 router
advertisements, SLAAC, and DHCPv6.

## Common YAML configurations

The examples below focus on this feature. They can be applied as a partial
document; resources and properties omitted from it keep their saved
configuration.

### Static IPv4 and IPv6 addresses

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
    enabled: true
    dhcp: false
    autoconf: false
    address:
    - ip: 2001:db8:1::10
      prefix-length: 64
```

### DHCPv4

```yaml
version: 1
interfaces:
- name: eth1
  type: ethernet
  state: up
  ipv4:
    enabled: true
    dhcp: true
    auto-gateway: true
    auto-dns: true
    auto-route-metric: 100
```

### IPv4 forwarding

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
    forwarding: true
```

### IPv6 router advertisements and DHCPv6

```yaml
version: 1
interfaces:
- name: eth1
  type: ethernet
  state: up
  ipv6:
    enabled: true
    autoconf: true
    dhcp: true
```

Router advertisements provide the IPv6 default route and can provide SLAAC
addresses. Router discovery, SLAAC, and router-advertised route management are
performed by the kernel. DHCPv6 can provide additional addresses and DNS
information, but it does not install an IPv6 default route.

## Properties

### `enabled`: Enable IP stack

When set to `false`, the IP stack will be disabled for the interface. This
means that the interface will not be able to send or receive IP packets.

### `dhcp`: Enable DHCP

When set to `true`, the interface will attempt to obtain an IP address via
DHCP. This is only applicable if `enabled` is set to `true`.

**NOTE**: DHCPv6 cannot set IPv6 route. Use `autoconf` to obtain IPv6 address
and route via IPv6 Route Advertisement instead.

### `address`: IP address configuration

The `address` field is a list of IP address configurations for the interface.

Each entry in the list should contain the following fields:
- `ip`: The IP address to assign to the interface.
- `prefix-length`: The prefix length (subnet mask) for the IP address.
- `valid-life-time`: (Optional) The valid lifetime of the IP address in
  seconds. If not specified, the IP address will be considered as static IP and
  valid indefinitely.
- `preferred-life-time`: (Optional) The preferred lifetime of the IP address in
  seconds. If not specified, the IP address will be considered as static IP and
  preferred indefinitely.

### `forwarding`: Enable IPv4 forwarding

IPv4-only. Controls per-interface IPv4 forwarding through the
`net.ipv4.conf.<interface>.forwarding` sysctl. Accepts a boolean or a
boolean-like string such as `"true"` or `"false"`. When IPv4 is disabled,
`forwarding: true` is ignored. The field is not supported under `ipv6`.

### `autoconf`: Enable IPv6 autoconfiguration

When set to `true`, the interface will attempt to obtain an IPv6 address and
default route through IPv6 router advertisements. This is only applicable when
`ipv6.enabled` is `true`.

### `auto-gateway`: Install the automatic default route

IPv4-only. When `true`, a DHCPv4-provided default gateway is installed as a
default route. Set it to `false` when the default route is managed by static
routes or another interface.

### `auto-dns`: Use automatically learned DNS

IPv4-only. When `true`, DNS servers learned from DHCPv4 are made available to
the resolver. Static DNS configuration can still take priority.

### `auto-dns-priority`: Automatic DNS priority

IPv4-only. Controls the priority of DNS servers learned from DHCPv4 relative to
other automatic DNS sources. Lower values are preferred where the schema uses
numeric priority ordering.

### `auto-route-metric`: Automatic route metric

The base metric for automatic routes on this interface: routes installed from
the DHCPv4 lease and static routes without an explicit `metric`. For IPv6 it
applies to static routes without an explicit `metric`; router-advertised
routes remain kernel-managed.

When omitted or set to `-1`, Zyri chooses a base metric from the interface type,
matching NetworkManager's ordering: WireGuard/VPN `50`, Ethernet/veth `100`,
MACsec `125`, bond `300`, HSR/PRP `350`, VLAN `400`, bridge `425`, IP tunnel
`450`, VRF `470`, VXLAN `500`, dummy `550`, and Wi-Fi `600`. If that base metric is already
occupied, Zyri selects the next available metric. Multiple default routes
learned in the same
DHCPv4 lease receive successive metrics above the base.

Valid explicit values are `0` to `4294967295`; `0` is a valid IPv4 metric.
