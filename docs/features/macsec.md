# MACsec

## Contents

- [Common YAML configurations](#common-yaml-configurations)
  - [MACsec link with an IP address](#macsec-link-with-an-ip-address)
  - [MACsec with software offload](#macsec-with-software-offload)
- [Properties](#properties)
  - [base-iface: Parent interface](#base-iface-parent-interface)
  - [encrypt: Encrypt transmitted traffic](#encrypt-encrypt-transmitted-traffic)
  - [mka-cak: Connectivity association key](#mka-cak-connectivity-association-key)
  - [mka-ckn: Connectivity association key name](#mka-ckn-connectivity-association-key-name)
  - [port: SCI port](#port-sci-port)
  - [validation: Frame validation mode](#validation-frame-validation-mode)
  - [send-sci: Include the SCI](#send-sci-include-the-sci)
  - [offload: MACsec offload mode](#offload-macsec-offload-mode)
- [Behavior notes](#behavior-notes)

MACsec protects Ethernet traffic between two directly connected peers with
integrity checks and optional encryption. Zyri configures the MACsec link,
MKA key material, validation mode, SCI behavior, and offload policy.

MACsec requires the `macsec` capability and a peer with matching MKA
configuration.

## Common YAML configurations

The examples below focus on this feature. They can be applied as a partial
document; resources and properties omitted from it keep their saved
configuration.

### MACsec link with an IP address

```yaml
version: 1
interfaces:
- name: eth1
  type: ethernet
  state: up
- name: macsec0
  type: macsec
  state: up
  macsec:
    encrypt: true
    base-iface: eth1
    mka-cak: 50b71a8ef0bd5751ea76de6d6c98c03a
    mka-ckn: f2b4297d39da7330910a74abc0449feb45b5c0b9fc23df1430e1898fcf1c4550
    port: 0
    validation: strict
    send-sci: true
  ipv4:
    enabled: true
    dhcp: false
    address:
    - ip: 192.0.2.40
      prefix-length: 24
```

### MACsec with software offload

```yaml
version: 1
interfaces:
- name: eth1
  type: ethernet
  state: up
- name: macsec0
  type: macsec
  state: up
  macsec:
    encrypt: true
    base-iface: eth1
    mka-cak: 50b71a8ef0bd5751ea76de6d6c98c03a
    mka-ckn: f2b4297d39da7330910a74abc0449feb45b5c0b9fc23df1430e1898fcf1c4550
    port: 0
    validation: strict
    send-sci: true
    offload: off
  ipv4:
    enabled: true
    dhcp: true
```

## Properties

### `base-iface`: Parent interface

The Ethernet interface that carries the protected link. The MACsec interface
is created on top of this parent.

### `encrypt`: Encrypt transmitted traffic

When `true`, transmitted frames are encrypted. When `false`, traffic can still
be integrity-protected according to the peer and kernel configuration.

Use the same security expectations on both ends of the link.

### `mka-cak`: Connectivity association key

The pre-shared CAK used by MACsec Key Agreement. The value must be a
32-character hexadecimal string.

The CAK is secret. It is redacted in ordinary running-state and saved-config
output.

### `mka-ckn`: Connectivity association key name

The CKN used with the CAK. The value must be hexadecimal with an even number of
characters, between 2 and 64 characters.

### `port`: SCI port

The port component of the Secure Channel Identifier. Set the same value on
both peers unless the peer configuration requires a different port.

### `validation`: Frame validation mode

The incoming frame validation mode:

- `disabled`: do not validate received frames.
- `check`: validate frames when possible.
- `strict`: require strict validation.

`strict` is the recommended mode when both peers support it.

### `send-sci`: Include the SCI

When `true`, the Secure Channel Identifier is included in every packet. Some
peers require this field; use the same setting on both ends.

### `offload`: MACsec offload mode

The cryptographic offload policy:

- `off`: software processing.
- `phy`: PHY offload.
- `mac`: MAC offload.

Availability depends on the NIC driver and kernel. Use `off` when the hardware
does not advertise a supported offload mode.

## Behavior notes

- MACsec requires a working parent link. The protected link is removed when
  the parent is removed.
- A mismatched CAK or CKN prevents the secure association from becoming
  connected. Zyri must not report the link as healthy in that case.
- MKA key rotation updates the secure association without exposing keys in
  ordinary running-state output.
- Only an authorized root client can reveal saved MACsec keys with
  `zyri show --show-secrets`.
- Removing the MACsec profile removes the protected link while leaving the
  parent interface in place.
