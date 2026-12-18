# Conditional Activation

## Contents

- [Common YAML configurations](#common-yaml-configurations)
  - [Follow carrier state](#follow-carrier-state)
  - [Require an explicit apply](#require-an-explicit-apply)
  - [Activate when a Wi-Fi SSID is connected](#activate-when-a-wi-fi-ssid-is-connected)
  - [Activate when away from a Wi-Fi SSID](#activate-when-away-from-a-wi-fi-ssid)
- [Properties](#properties)
  - [auto-connect: Activation policy](#auto-connect-activation-policy)
  - [Boot and manual behavior](#boot-and-manual-behavior)
  - [Wi-Fi conditions](#wi-fi-conditions)
  - [Interaction with radio wifi off](#interaction-with-radio-wifi-off)
- [Behavior notes](#behavior-notes)

The `auto-connect` property controls when Zyri activates an interface. It is
useful for physical links that should follow carrier state, for profiles that
should wait for an explicit apply, and for VPNs that should start only outside a
trusted Wi-Fi network.

## Common YAML configurations

The examples below focus on this feature. They can be applied as a partial
document; resources and properties omitted from it keep their saved
configuration.

### Follow carrier state

```yaml
version: 1
interfaces:
- name: eth1
  type: ethernet
  state: up
  auto-connect: true
  ipv4:
    enabled: true
    dhcp: false
    address:
    - ip: 192.0.2.50
      prefix-length: 24
```

For a physical interface, `auto-connect: true` applies the profile when carrier
appears. For a virtual interface, the profile is activated at boot or apply
time.

### Require an explicit apply

```yaml
version: 1
interfaces:
- name: eth1
  type: ethernet
  state: up
  auto-connect: false
  ipv4:
    enabled: true
    dhcp: true
```

The apply that submits this document activates the profile once. After a
daemon restart or a link event, the profile remains inactive until an explicit
activation request.

### Activate when a Wi-Fi SSID is connected

```yaml
version: 1
interfaces:
- name: vpn0
  type: wireguard
  state: up
  auto-connect:
    wifi: OfficeWifi
```

The profile is up while `OfficeWifi` is connected and down at other times.

### Activate when away from a Wi-Fi SSID

```yaml
version: 1
interfaces:
- name: wg0
  type: wireguard
  state: up
  auto-connect:
    wifi-not: HomeWifi
  ipv4:
    enabled: true
    dhcp: false
    address:
    - ip: 10.200.0.2
      prefix-length: 24
  wireguard:
    private-key: 6LTHiAM4vgKEgi5vm30f/EBIEWFDmySkTc9EWCcIqEs=
    listen-port: 51820
    peers:
    - public-key: 8bdQrVLqiw3ZoHCucNh1YfH0iCWuyStniRr8t7H24Fk=
      endpoint: 198.51.100.20:51820
      allowed-ips:
      - ip: 10.200.0.0
        prefix-length: 24
routes:
  config:
  - destination: 10.200.0.0/24
    next-hop-interface: wg0
    metric: 100
```

The profile is down while `HomeWifi` is connected. It is brought up when the
host disconnects from `HomeWifi` or joins another SSID.

## Properties

### `auto-connect`: Activation policy

The property accepts:

- `true`: activate automatically. A physical interface follows carrier state;
  a virtual interface is activated at boot or apply time.
- `false`: activate only for an explicit apply or profile activation. The
  profile is not activated by boot, carrier, or Wi-Fi events.
- `{wifi: SSID}`: activate while the named SSID is connected.
- `{wifi-not: SSID}`: activate while the named SSID is not connected.

If the property is omitted, the default is `true`.

### Boot and manual behavior

A profile with `auto-connect: false` is still saved and visible in
`zyri show -s`. It is activated by the apply that submits it, but it is
not automatically activated by later boot, carrier, or Wi-Fi events.

Use `zyri up <profile>` or an apply that includes the profile to activate it
again. Use
`zyri down <profile>` to deactivate it without deleting the saved profile.

### Wi-Fi conditions

`wifi` and `wifi-not` match the currently connected SSID. The condition is
evaluated when Wi-Fi association changes.

If no Wi-Fi PHY is available, the condition remains pending instead of
flapping the profile between active and inactive states. When a PHY appears,
the saved profile is evaluated again.

### Interaction with `radio wifi off`

`zyri radio wifi off` disables Wi-Fi activity but does not delete profiles. A
Wi-Fi-conditioned profile remains in a reported wait state while the Wi-Fi
radio is off. `zyri radio wifi on` re-evaluates saved profiles.

## Behavior notes

- A profile is activated only after its parent interfaces and controller
  dependencies are ready.
- A transient carrier flap does not create duplicate addresses, routes, or
  operations.
- A failed activation preserves the previous active profile and records the
  failure in profile status.
- Conditional activation never changes the saved document. It only decides
  whether the saved profile is active.
