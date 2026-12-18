# Radio Control

## Contents

- [YAML configuration](#yaml-configuration)
- [Command line](#command-line)
- [Behavior](#behavior)

Zyri controls radio signals through the kernel rfkill subsystem. Radio state
is queried on demand and is never cached.

## YAML configuration

```yaml
version: 1
radio:
  all: on
  wifi: off
  bluetooth: on
  wwan: off
  gps: off
  fm: off
  nfc: off
  uwb: off
```

`on` soft-unblocks the radio and `off` soft-blocks it.

`all` is a selector and a derived summary, not an independent kernel switch.
On input, it sets the baseline for all rfkill subsystems; explicit subsystem
fields in the same document override it. On output, `all` is shown only when
every present subsystem agrees. When subsystems differ, `all` is omitted and
the individual states are shown instead.

Only subsystems with rfkill hardware are included in running output. For
example, a host without NFC or UWB hardware never shows `nfc` or `uwb`.

Supported subsystems are `wifi` (kernel type `wlan`), `bluetooth`, `wwan`,
`gps`, `fm`, `nfc`, and `uwb` (kernel type `ultrawideband`). The deprecated
`wimax` subsystem is not controlled.

A partial apply updates only the listed fields. An explicit `all` starts a
fresh baseline and clears saved subsystem overrides; a subsystem-only fragment
preserves the saved `all` baseline and other overrides.

## Command line

```bash
# Show current radio state
zyri radio
zyri r

# Control all present rfkill-supported radios
sudo zyri radio all on
sudo zyri radio all off

# Control one subsystem
sudo zyri radio wifi on
sudo zyri radio wifi off
sudo zyri radio bluetooth off
sudo zyri r bth on
sudo zyri radio wwan off
sudo zyri radio gps off
sudo zyri radio fm off
sudo zyri radio nfc off
sudo zyri radio uwb off
```

`radio` has the alias `r`, and `bluetooth` has the alias `bth`. Every
`on|off` command is root-only. `zyri radio` without arguments is read-only.

The command-line controls change runtime state only and do not rewrite the
saved YAML configuration. Use `zyri apply` with a `radio:` section to persist
a policy across daemon restarts.

`zyri show` includes the same `radio` block at the top level, and
`zyri show radio` prints only that section.

## Behavior

- Hardware-blocked radios (`hard: 1`) cannot be enabled from software. An
  `on` request fails with an explicit hard-block error instead of reporting
  success.
- Every switch of the selected subsystem is updated. If a subsystem has
  multiple rfkill switches, all must reach the requested state.
- Changing one subsystem must not change another. If rfkill exposes coupled
  Wi-Fi and Bluetooth behavior, Zyri reports that the radios are not
  independently separable, rolls the change back, and returns a typed error.
- If no separate rfkill switch exists for an explicitly requested subsystem,
  the request fails with an unsupported-capability error. `all` operates only
  on the switches that are actually present.
- `zyri status` reports available subsystems, per-switch soft/hard state, and
  whether Wi-Fi and Bluetooth have separate rfkill controls.
- `zyri up <SSID>` fails before changing any profile when the Wi-Fi radio is
  off or hard-blocked. Wi-Fi auto-connect and active scans are gated by the same
  radio state.
- Turning Wi-Fi radio off does not delete saved Wi-Fi profiles or change
  interface administrative state; turning it on resumes saved-profile
  reconciliation.
