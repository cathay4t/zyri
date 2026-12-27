# IPsec

## Contents

- [Common YAML configurations](#common-yaml-configurations)
  - [Pre-shared key tunnel](#pre-shared-key-tunnel)
  - [Certificate tunnel](#certificate-tunnel)
- [Properties](#properties)
  - [remote: Remote endpoint](#remote-remote-endpoint)
  - [remote-id: Remote identity](#remote-id-remote-identity)
  - [remote-pubkey: Remote public key](#remote-pubkey-remote-public-key)
  - [remote-cert: Remote certificate](#remote-cert-remote-certificate)
  - [local: Local endpoint](#local-local-endpoint)
  - [local-id: Local identity](#local-id-local-identity)
  - [local-pubkey: Local public key](#local-pubkey-local-public-key)
  - [local-cert: Local certificate](#local-cert-local-certificate)
  - [psk: Pre-shared key](#psk-pre-shared-key)
  - [ike-rekey-time: IKE SA rekey time](#ike-rekey-time-ike-sa-rekey-time)
  - [child-life-time: Child SA lifetime](#child-life-time-child-sa-lifetime)
  - [proposals: IKE proposals](#proposals-ike-proposals)
  - [esp-proposals: ESP proposals](#esp-proposals-esp-proposals)
  - [dpd-delay: DPD interval](#dpd-delay-dpd-interval)
  - [dpd-timeout: DPD timeout](#dpd-timeout-dpd-timeout)
  - [dpd-action: DPD action](#dpd-action-dpd-action)
  - [ipsec-interface: XFRM interface name](#ipsec-interface-xfrm-interface-name)
  - [local-ts: Local traffic selectors](#local-ts-local-traffic-selectors)
  - [remote-ts: Remote traffic selectors](#remote-ts-remote-traffic-selectors)
  - [send-cert: Send local certificate](#send-cert-send-local-certificate)
  - [remote-ca: Remote CA](#remote-ca-remote-ca)
- [Behavior notes](#behavior-notes)

IPsec establishes authenticated and encrypted IKEv2 tunnels between hosts or
sites. Zyri uses the `ipsec` interface type with an `ipsec` connection section
and implements the data plane with strongSwan.

IPsec requires the `ipsec` capability, strongSwan's `charon` IKE daemon and
`swanctl` control tool.

## Common YAML configurations

The examples below focus on this feature. They can be applied as a partial
document; resources and properties omitted from it keep their saved
configuration.

### Pre-shared key tunnel

```yaml
version: 1
interfaces:
- name: site-a
  type: ipsec
  state: up
  ipv4:
    enabled: true
    dhcp: true
  ipsec:
    local: 192.0.2.251
    local-id: '@hosta.example.org'
    remote: 192.0.2.252
    remote-id: '@hostb.example.org'
    local-ts:
    - 10.10.0.0/24
    remote-ts:
    - 10.20.0.0/24
    psk: example-pre-shared-key
    ike-rekey-time: 24h
    child-life-time: 24h
```

### Certificate tunnel

```yaml
version: 1
interfaces:
- name: hosta_conn
  type: ipsec
  state: up
  ipv4:
    enabled: true
    dhcp: false
    address:
    - ip: 10.10.0.2
      prefix-length: 32
  ipsec:
    local: 192.0.2.251
    local-id: '%fromcert'
    local-cert: hosta.example.org
    remote: 192.0.2.252
    remote-id: '%fromcert'
    remote-cert: hostb.example.org
    ipsec-interface: ipsec9
    remote-ts:
    - 10.20.0.0/24
```

## Properties

### `remote`: Remote endpoint

Required remote address, hostname, or `%any` wildcard of the peer.

### `remote-id`: Remote identity

Expected IKE identity of the remote peer, for example `@hostb.example.org`,
an IP address, or `%fromcert` to accept the identity from the peer
certificate.

### `remote-pubkey`: Remote public key

Raw RSA public key of the remote peer, or `%cert` to use the peer
certificate's key.

### `remote-cert`: Remote certificate

Remote X.509 certificate name or path for certificate authentication.

### `local`: Local endpoint

Local source address or hostname used for IKE communication.

### `local-id`: Local identity

Local IKE identity sent to the peer, for example `@hosta.example.org`.
`%fromcert` uses the identity from the local certificate.

### `local-pubkey`: Local public key

Raw RSA public key of the local peer, or `%cert` to use the local
certificate's key.

### `local-cert`: Local certificate

Local X.509 certificate name or path for certificate authentication.

### `psk`: Pre-shared key

Pre-shared secret used for IKE authentication. When omitted, certificate or
raw public-key authentication is used.

The PSK is secret. It is redacted in ordinary running-state and saved-config
output. Applying `<_hidden_>` keeps the currently saved PSK unchanged.

### `ike-rekey-time`: IKE SA rekey time

Time after which the IKE security association is rekeyed, for example `3h` or
`24h`.

### `child-life-time`: Child SA lifetime

Lifetime of the IPsec child security association, for example `1h` or `24h`.

### `proposals`: IKE proposals

Comma-separated IKE encryption, integrity, PRF and Diffie-Hellman proposals in
strongSwan syntax.

### `esp-proposals`: ESP proposals

Comma-separated ESP encryption and integrity proposals in strongSwan syntax.

### `dpd-delay`: DPD interval

Interval in seconds between Dead Peer Detection probes.

### `dpd-timeout`: DPD timeout

Timeout in seconds after which an unresponsive peer is considered dead.

### `dpd-action`: DPD action

Action to take after DPD detects a dead peer, such as `clear`, `trap`, or
`restart`.

### `ipsec-interface`: XFRM interface name

Optional name of the XFRM kernel interface backing this connection. When set,
Zyri creates the named XFRM interface, binds the child SA to its interface ID,
and applies the profile's static IPv4/IPv6 addresses to it. Removing or
bringing down the profile removes the interface.

### `local-ts`: Local traffic selectors

List of local traffic selectors protected by the tunnel. Each entry is a
CIDR prefix or `%dynamic`, optionally followed by a strongSwan protocol/port
selector in brackets, for example `10.10.0.0/24[icmp]` or
`10.10.0.0/24[tcp/443]`.

### `remote-ts`: Remote traffic selectors

List of remote traffic selectors protected by the tunnel. Use `0.0.0.0/0` or
`::/0` for a default route selector.

### `send-cert`: Send local certificate

Controls when the local certificate is sent: `never`/`no`, `ifasked`, or
`always`/`yes`.

### `remote-ca`: Remote CA

Certificate authority name or `%same` to accept the same CA as the local
certificate.

## Behavior notes

- Zyri renders the connection into a private `swanctl.conf`, loads it through
  the strongSwan VICI interface, and owns an isolated `charon` process. It
  refuses to replace an already running system strongSwan daemon.
- Connections use IKEv2 tunnel mode.
- Connections without `ipsec-interface` use policy-based IPsec.
- `state: up` loads the connection and initiates it. `state: down` keeps the
  configuration loaded as a responder without initiating it. `state: absent`
  removes the connection.
- `ipv4.dhcp: true` or `ipv6.dhcp: true` requests a virtual IP address from the
  peer using IKEv2 configuration payloads.
- Mismatched PSKs or certificates keep the connection in a failed or
  connecting state and do not install XFRM state or policy.
- The PSK is written only to a mode-0600 private configuration and the saved
  configuration secret sidecar. Debug output, status replies, running state,
  and ordinary saved-config output never contain it.
- Removing an IPsec profile terminates its IKE and child SAs and removes its
  XFRM interface.
