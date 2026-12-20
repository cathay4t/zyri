# Wi-Fi

## Contents

- [CLI use cases](#cli-use-cases)
  - [Scan](#scan)
  - [Connect](#connect)
  - [Activate saved profiles](#activate-saved-profiles)
  - [Global Wi-Fi control](#global-wi-fi-control)
  - [Inspect](#inspect)
- [Common YAML configurations](#common-yaml-configurations)
  - [Wi-Fi PHY with DHCP](#wi-fi-phy-with-dhcp)
  - [Wi-Fi PHY with a static address](#wi-fi-phy-with-a-static-address)
  - [Unbound reusable profile](#unbound-reusable-profile)
  - [Pin a profile to a PHY](#pin-a-profile-to-a-phy)
  - [Hidden network](#hidden-network)
  - [Open network](#open-network)
  - [Pin an access point](#pin-an-access-point)
- [Properties](#properties)
  - [ssid: Service set identifier](#ssid-service-set-identifier)
  - [state: Connection state](#state-connection-state)
  - [bssid: Basic service set identifier](#bssid-basic-service-set-identifier)
  - [password: Pre-shared key](#password-pre-shared-key)
  - [hidden: Hidden network](#hidden-hidden-network)
  - [base-iface: Base Wi-Fi PHY](#base-iface-base-wi-fi-phy)
  - [auth-type: Authentication type](#auth-type-authentication-type)
  - [generation: Wi-Fi generation](#generation-wi-fi-generation)
  - [frequency-mhz: Frequency](#frequency-mhz-frequency)
  - [rx-bitrate-mb: Receive bitrate](#rx-bitrate-mb-receive-bitrate)
  - [tx-bitrate-mb: Transmit bitrate](#tx-bitrate-mb-transmit-bitrate)
  - [signal-dbm: Signal level](#signal-dbm-signal-level)
  - [signal-percent: Signal strength percentage](#signal-percent-signal-strength-percentage)
- [Scan result schema](#scan-result-schema)
- [Behavior notes](#behavior-notes)

Zyri manages Wi-Fi through two interface types:

- `wifi-phy`: a kernel Wi-Fi physical interface such as `wlan0`. Use it when
  the physical interface name is known and the profile belongs to that PHY.
- `wifi-cfg`: a userspace-only Wi-Fi profile. It has no kernel index and can
  be bound to a PHY with `base-iface` or left unbound for any eligible PHY.

A Wi-Fi profile combines the SSID, authentication data, and the normal IP
stack. The profile can use DHCP, static addresses, routes, and DNS like any
other interface.

## CLI use cases

### Scan

```bash
# Show the cached scan results in table form
zyri wifi

# Actively scan all Wi-Fi PHYs
zyri wifi scan

# Scan one PHY
zyri wifi scan wlan0

# Print YAML instead of a table
zyri wifi scan --yaml wlan0

# Probe a hidden SSID
zyri wifi scan --with-hidden HiddenNetwork wlan0
```

`zyri wifi` prints the current scan cache. `zyri wifi scan` performs an active
scan and prints columns similar to `nmcli device wifi list`.

### Connect

```bash
# Connect and prompt for a password
sudo zyri wifi connect ExampleNetwork

# Connect to a hidden network
sudo zyri wifi connect HiddenNetwork --hidden

# Connect to an open network without prompting
sudo zyri wifi connect GuestNetwork --nopass
```

`zyri wifi connect` waits for association and authentication before it reports
success. A failed connection is rolled back and the previous saved profile
remains available.

### Activate saved profiles

```bash
# Activate a saved Wi-Fi profile by profile name or SSID
sudo zyri up ExampleNetwork

# Deactivate a saved Wi-Fi profile without deleting it
sudo zyri down ExampleNetwork
```

`zyri up` and `zyri down` operate on saved profiles and do not modify the
durable configuration. They are useful after a profile was added with
`zyri wifi connect` or applied from YAML.

### Wi-Fi radio control

```bash
sudo zyri radio wifi off
sudo zyri radio wifi on
```

`radio wifi off` soft-blocks all WLAN rfkill switches and stops Wi-Fi activity
without changing saved profiles. `radio wifi on` unblocks WLAN and allows saved
profiles to scan, connect, and reconnect again. Other radio subsystems are not
changed. See [Radio Control](radio.md) for the complete policy and command
surface.

### Inspect

```bash
zyri show wlan0
zyri show --all
zyri show -s
zyri status
```

`zyri show wlan0` reports the current association and IP state for one PHY.
`zyri radio` and `zyri show` report the top-level radio state. `zyri show
--all` returns the full running state. `zyri show -s` reports saved Wi-Fi
profiles. `zyri status` reports association state, scan state, rfkill state,
and retry information.

## Common YAML configurations

The examples below focus on this feature. They can be applied as a partial
document; resources and properties omitted from it keep their saved
configuration.

### Wi-Fi PHY with DHCP

```yaml
version: 1
interfaces:
- name: wlan0
  type: wifi-phy
  state: up
  ipv4:
    enabled: true
    dhcp: true
    auto-gateway: true
    auto-dns: true
  wifi:
    ssid: ExampleNetwork
    password: example-password
```

### Wi-Fi PHY with a static address

```yaml
version: 1
interfaces:
- name: wlan0
  type: wifi-phy
  state: up
  mtu: 1492
  ipv4:
    enabled: true
    dhcp: false
    address:
    - ip: 192.0.2.6
      prefix-length: 24
  wifi:
    ssid: ExampleNetwork
    bssid: 02:00:00:00:00:11
    password: example-password
routes:
  config:
  - destination: 0.0.0.0/0
    next-hop-interface: wlan0
    next-hop-address: 192.0.2.1
    metric: 100
```

### Unbound reusable profile

```yaml
version: 1
interfaces:
- name: example-network
  type: wifi-cfg
  state: up
  ipv4:
    enabled: true
    dhcp: true
  wifi:
    ssid: ExampleNetwork
    password: example-password
```

The unbound profile can use any eligible Wi-Fi PHY. Use a bound profile when
the host has multiple radios and the connection should stay on one of them.

### Pin a profile to a PHY

```yaml
version: 1
interfaces:
- name: office-network
  type: wifi-cfg
  state: up
  ipv4:
    enabled: true
    dhcp: true
  wifi:
    ssid: OfficeNetwork
    base-iface: wlan1
    password: example-password
```

### Hidden network

```yaml
version: 1
interfaces:
- name: hidden-network
  type: wifi-cfg
  state: up
  ipv4:
    enabled: true
    dhcp: true
  wifi:
    ssid: HiddenNetwork
    hidden: true
    password: example-password
```

### Open network

```yaml
version: 1
interfaces:
- name: guest-network
  type: wifi-cfg
  state: up
  ipv4:
    enabled: true
    dhcp: true
  wifi:
    ssid: GuestNetwork
```

Omit `password` for an open network. Use an explicit password for WPA2 or WPA3
personal networks.

### Pin an access point

```yaml
version: 1
interfaces:
- name: pinned-network
  type: wifi-cfg
  state: up
  ipv4:
    enabled: true
    dhcp: true
  wifi:
    ssid: ExampleNetwork
    bssid: 02:00:00:00:00:11
    password: example-password
```

`bssid` restricts the profile to one access point. Omit it to allow any access
point advertising the SSID.

## Properties

### `ssid`: Service set identifier

The Wi-Fi network name to connect to. The field is required for a desired
Wi-Fi profile.

### `state`: Connection state

Query-only property describing the current Wi-Fi connection state:

- `disconnected`: no BSS is associated.
- `scanning`: Zyri is scanning for the SSID.
- `connecting`: association or authentication is in progress.
- `completed`: the data connection is fully operational.
- `unknown`: the state could not be determined.

### `bssid`: Basic service set identifier

The MAC address of the access point. When set, Zyri only connects to that AP.
When omitted, any AP advertising the SSID may be selected.

### `password`: Pre-shared key

The password or pre-shared key for WPA2-PSK or WPA3-PSK authentication. The
value is redacted as `<_hidden_>` in ordinary status and query output. Use
`sudo zyri show --show-secrets` when the saved value must be reviewed
explicitly.

Omit the field for an open network. Do not use an empty string as a substitute
for an open network.

### `hidden`: Hidden network

Set to `true` when the AP does not include the SSID in its beacon frames. Zyri
then performs a directed probe for the SSID. The corresponding CLI flow is
`zyri wifi connect <SSID> --hidden` or
`zyri wifi scan --with-hidden <SSID>`.

### `base-iface`: Base Wi-Fi PHY

The kernel name of the Wi-Fi PHY that should own the profile:

- For `wifi-phy`, this defaults to the interface `name`.
- For `wifi-cfg`, setting `base-iface` pins the profile to that PHY.
- For an unbound `wifi-cfg`, Zyri may use any eligible Wi-Fi PHY.

### `auth-type`: Authentication type

Query-only simplified authentication type:

- `OPEN`: no authentication.
- `WPA2-PSK`: WPA2 personal.
- `WPA3-PSK`: WPA3 personal using SAE.
- `unknown`: authentication could not be determined.

The value is ignored when applying.

### `generation`: Wi-Fi generation

Query-only Wi-Fi generation, for example `6` for Wi-Fi 6.

### `frequency-mhz`: Frequency

Query-only operating frequency in MHz. For scan results, this field describes
the access-point channel.

### `rx-bitrate-mb`: Receive bitrate

Query-only receive bitrate in megabits per second.

### `tx-bitrate-mb`: Transmit bitrate

Query-only transmit bitrate in megabits per second.

### `signal-dbm`: Signal level

Query-only signal strength in dBm.

### `signal-percent`: Signal strength percentage

Query-only signal strength as a percentage from 0 to 100.

## Scan result schema

`zyri wifi` and `zyri wifi scan` report scan entries with SSID, BSSID, channel,
band, signal, and security. `zyri wifi scan --yaml` emits the same data in YAML,
including detailed authentication types:

```yaml
- ssid: ExampleNetwork
  base-iface: wlan0
  bssid: 02:00:00:00:00:11
  frequency-mhz: 5180
  signal-dbm: -45
  signal-percent: 78
  auth-types:
  - auth-type: WPA2-PSK
    akm:
    - PSK
    cipher:
    - CCMP
```

## Behavior notes

- `zyri wifi connect` waits until association and authentication complete. A
  wrong password returns an authentication error and does not persist the bad
  profile.
- Unsupported security modes, such as a TKIP-only WPA/WPA2 network, are
  rejected rather than joined insecurely.
- A saved profile reconnects after a daemon restart when its PHY and AP are
  available.
- After system resume, the Wi-Fi owner uses a clock-change timerfd filtered by
  `CLOCK_BOOTTIME` and `CLOCK_MONOTONIC` to notify shuli. This rechecks stale
  associations and pending retry delays without periodic polling.
- After a Wi-Fi disconnect, the `wifi-phy` IP is kept for a short grace period
  so a brief reconnect can reuse it. If the link stays disconnected or
  reconnects to a different SSID, the old IP state is purged and the matching
  profile's IP configuration is applied again.
- If an AP appears later, a saved profile remains queued for activation and
  connects when the PHY observes it.
- `radio wifi off` disables Wi-Fi activity without deleting profiles.
  `radio wifi on` resumes saved profile handling. `zyri up <SSID>` fails while
  the Wi-Fi radio is off or hard-blocked.
- `state: ignore`, `state: up-ignore`, and `state: down-ignore` for PHYs are
  reserved for profiles that must remain untouched by Wi-Fi activation.
