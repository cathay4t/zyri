# Wi-Fi Hotspot API

## Contents

- [Model](#model)
- [YAML configuration](#yaml-configuration)
- [Interface types](#interface-types)
- [Wi-Fi AP fields](#wi-fi-ap-fields)
- [Shared IPv4 fields](#shared-ipv4-fields)
- [Query-only fields](#query-only-fields)
- [Validation rules](#validation-rules)
- [Coexistence with station mode](#coexistence-with-station-mode)
- [Runtime behavior](#runtime-behavior)
- [CLI](#cli)
- [Limitations](#limitations)

## Model

A Zyri hotspot follows the same composition as a NetworkManager hotspot,
but represents the AP as its own kernel-backed interface profile:

- A `wifi-phy` profile owns the physical radio (`wlan0`) and may carry a
  station connection.
- A `wifi-cfg` profile is a userspace-only station profile. It has no
  AP configuration.
- A `wifi-ap` profile creates or uses a separate AP netdev on a wiphy
  selected by `wifi-ap.base-iface`. Its kernel netdev is named by
  `kernel-iface-name`.

The hotspot functionality is composed from AP mode, shared IPv4 service,
and the normal IP stack. The AP profile carries its own `ipv4` and
`ipv6` sections; no AP configuration is stored on `wifi-phy`.

A single netdev is never simultaneously a station and an AP. A wiphy can
run both roles concurrently only when nl80211 advertises a valid
interface combination containing `station` and `AP`. The AP must use a
different netdev name from the base station interface.

## YAML configuration

Example configuration:

```yaml
version: 1
interfaces:
- name: wlan0
  type: wifi-phy
  state: up
  wifi:
    ssid: OfficeNetwork
    password: example-password

- name: office-hotspot
  type: wifi-ap
  state: up
  kernel-iface-name: wlan0_ap
  auto-connect: false
  wifi-ap:
    base-iface: wlan0
    ssid: OfficeHotspot
    security: wpa2-psk
    password: hotspot-password
    band: 2.4ghz
    channel: 6
    channel-width: 20
    hidden: false
    ap-isolation: false
  ipv4:
    enabled: true
    address:
    - ip: 10.42.0.1
      prefix-length: 24
    shared: true
    shared-dhcp-range: "10.42.0.10,10.42.0.200"
    shared-dhcp-lease-time: 3600
  ipv6:
    enabled: false
```

## Interface types

### `wifi-phy`

The kernel Wi-Fi physical interface, for example `wlan0`. It represents
the radio and station interface only. AP-specific fields are rejected
on `wifi-phy`.

### `wifi-cfg`

A userspace-only station profile. It may be bound to a `wifi-phy` with
`wifi.base-iface` or left unbound. It has no kernel interface and no AP
settings.

### `wifi-ap`

A profile with its own kernel AP netdev on a wiphy. Base interface
fields:

| Field | Description |
|---|---|
| `name` | Logical profile name. |
| `type` | `wifi-ap`. |
| `state` | `up`, `down`, or `absent`. |
| `kernel-iface-name` | Required kernel name of the AP netdev, for example `wlan0_ap`. It must differ from the base `wifi-phy` kernel interface name. |
| `auto-connect` | Whether the hotspot is activated at boot or on link events. |
| `description` | Optional profile description. |
| `mac-address` | Optional MAC address/BSSID for the AP interface. |
| `ipv4` | IPv4 configuration. Hotspots use the shared IPv4 fields below. |
| `ipv6` | IPv6 configuration. Initial hotspot support keeps IPv6 disabled or ignored. |

## Wi-Fi AP fields

The `wifi-ap` section contains the AP radio and security settings.

### Required and core fields

| Field | Description |
|---|---|
| `base-iface` | Required. Name of the `wifi-phy` profile or kernel interface whose wiphy hosts this AP netdev. |
| `ssid` | Required, 1 to 32 bytes. |
| `security` | `open`, `wpa2-psk`, or `wpa3-sae`. Defaults to `open` when omitted. |
| `password` | Required for `wpa2-psk` and `wpa3-sae`; forbidden for `open`. Redacted in ordinary output. |
| `band` | `auto` (default), `2.4ghz`, `5ghz`, or `6ghz`. |
| `channel` | Optional primary channel. When omitted, automatic channel selection or the driver default is used. |
| `channel-width` | `20`, `40`, `80`, `160`, or `320` MHz. Default `20`. |
| `hidden` | Hide the SSID in beacons. Default `false`. |
| `ap-isolation` | Prevent direct station-to-station forwarding inside the BSS. Default `false`. |
| `bssid` | Optional explicit BSSID for this AP netdev or BSS. |

### Optional radio fields

| Field | Description |
|---|---|
| `country` | Two-letter regulatory country code. |
| `hw-mode` | Legacy mode: `a`, `b`, or `g`. |
| `acs` | Enable automatic channel selection. |
| `ieee80211n` | Enable HT. |
| `ieee80211ac` | Enable VHT. |
| `ieee80211ax` | Enable HE. |
| `ieee80211be` | Enable EHT. |
| `beacon-interval` | Beacon interval in 802.11 time units. |
| `max-num-sta` | Maximum associated stations. |

## Shared IPv4 fields

The `ipv4` section of a `wifi-ap` interface supports shared IPv4
service:

| Field | Description |
|---|---|
| `enabled` | Must be `true` for an active hotspot. |
| `address` | Optional single gateway address and prefix, for example `10.42.0.1/24`. When omitted, Zyri allocates a unique `10.42.x.1/24`. |
| `shared` | Must be `true` to enable the gateway, DHCPv4 server, DNS forwarding, IPv4 forwarding, and NAT for hotspot clients. Mutually exclusive with `dhcp: true`. |
| `shared-dhcp-range` | Optional `START,END` pool inside the subnet, excluding network, broadcast, and gateway addresses. |
| `shared-dhcp-lease-time` | Optional DHCPv4 lease time in seconds. Default `3600`. |

IPv4 options such as `auto-gateway` and `auto-dns` are client DHCP
options and are not applicable to a shared server.

## Query-only fields

Running state reports these fields under `wifi-ap`:

| Field | Description |
|---|---|
| `state` | `disconnected`, `connecting`, `completed`, or `unknown`. |
| `bssid` | Active AP BSSID. |
| `frequency-mhz` | Active operating frequency in MHz. |

The configured `password` is omitted or replaced with `<_hidden_>` in
ordinary running-state and saved-config output. Authorized root clients
can request secret values explicitly.

## Validation rules

- `wifi-phy` and `wifi-cfg` reject AP-only fields. There is no
  `wifi.mode: ap` on `wifi-phy`.
- `wifi-ap` requires both `kernel-iface-name` and
  `wifi-ap.base-iface`.
- `wifi-ap.base-iface` must resolve to a `wifi-phy` profile or
  interface.
- `kernel-iface-name` must be a valid kernel interface name of at most
  15 bytes and must differ from the base `wifi-phy` kernel interface
  name.
- Two profiles must not claim the same `kernel-iface-name`.
- `security: open` must not set `password`. `wpa2-psk` and `wpa3-sae`
  require a valid password.
- `band`, `channel`, and `channel-width` must form a valid combination
  for the base wiphy and the active regulatory domain.
- `shared: true` requires IPv4 enabled, at most one IPv4 address, and a
  valid DHCP range and lease time.
- `state: absent` removes the AP profile and tears down all hotspot
  runtime state.

## Coexistence with station mode

A `wifi-ap` profile does not take over the station netdev. If the base
wiphy supports a valid nl80211 interface combination containing both
`station` and `AP`, the station interface and AP netdev can be active at
the same time, subject to the advertised channel, count, and band
constraints.

If the wiphy does not advertise a suitable combination, the two roles
are mutually exclusive. Applying a hotspot while a station profile is
active on that wiphy fails with a conflict error instead of converting
or disrupting the station interface.

The AP netdev must always use a distinct `kernel-iface-name` so the
station interface is never converted to AP mode.

## Runtime behavior

When a `wifi-ap` profile is activated with `shared: true`, Zyri:

1. Validates AP capability, nl80211 interface combinations, regulatory
   settings, security, and address configuration.
2. Creates or reuses the AP netdev on the base wiphy and starts the
   userspace AP on it.
3. Applies the gateway address and waits for address readiness.
4. Starts the DHCPv4 server with the configured range and lease time.
5. Starts DNS forwarding for hotspot clients and advertises the gateway
   as router and DNS server.
6. Enables IPv4 forwarding and installs nftables NAT/firewall rules
   for the hotspot subnet. Hotspot firewalling uses an nftables-only
   backend; firewalld integration and iptables rules are not supported.
7. Verifies the resulting state and commits the configuration.

Unchanged configurations do not restart the AP or DHCP server. Changes
that only affect DHCP range or lease time restart only the DHCP server;
AP SSID, security, or channel changes restart the affected AP; address
changes update the address, DHCP configuration, DNS, and NAT rules.

On `state: down`, `state: absent`, Wi-Fi radio-off, or daemon shutdown,
Zyri stops the AP, DHCP server, and DNS forwarder, removes the NAT
rules, restores forwarding sysctls, removes the gateway address, and
releases the address reservation. A failed apply rolls back all steps in
reverse order.

Auto-allocated gateway addresses are not stored in the durable profile.
Configured addresses, SSID, security, and credentials are persisted as
normal profile state.

## CLI

The declarative YAML interface is the source of truth. The CLI provides
a convenience command analogous to `nmcli device wifi hotspot`:

```bash
zyri wifi hotspot wlan0 \
  --kernel-iface-name wlan0_ap \
  --ssid OfficeHotspot \
  --password hotspot-password \
  --band 2.4ghz \
  --channel 6
```

`zyri wifi hotspot` creates a saved `wifi-ap` profile and activates it.
When `--ssid` or `--password` is omitted, Zyri generates a default SSID
and a strong WPA2 password. The created profile defaults to
`auto-connect: false`, matching the one-shot hotspot behavior of
`nmcli`. Saved hotspots are activated with `zyri up` and stopped with
`zyri down`.

All hotspot mutation commands require root privileges. Ordinary queries
redact secrets.

## Limitations

- IPv6 shared service, router advertisements, prefix delegation, and
  DHCPv6 server support are separate future work. Hotspots use IPv4 only
  initially.
- Legacy WEP and WPA1/TKIP hotspots are not supported. Devices that only
  support those modes return an unsupported error instead of silently
  downgrading security.
- Concurrent station and AP operation depends on driver and firmware
  interface combinations; it is not guaranteed for all Wi-Fi hardware.
- Multiple AP profiles on one wiphy are allowed only when the wiphy
  advertises compatible interface combinations.
- Hotspot NAT and firewall rules use nftables only. firewalld is not
  supported, and there is no iptables fallback backend.
