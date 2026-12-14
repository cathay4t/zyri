# Zyri 0.1.0 Core Connectivity Release

Zyri 0.1.0 is the first core host-connectivity release. It provides a
single daemon, `zyrid`, and one command-line client, `zyri`.

## Included

- Static IPv4 and IPv6 addresses, routes, route rules, and default gateways.
- Partial applies: omitted interfaces, routes, rules, and DNS settings keep
  their saved configuration.
- DHCPv4 acquisition, renewal, expiry, release, and saved-lease recovery.
- IPv6 router advertisements, SLAAC, and basic DHCPv6.
- Wi-Fi personal networks through shuli, including reconnect and resume
  handling.
- Zyri-owned resolver-file replacement with rollback.
- UDP and TCP DNS caching with group matching and route-path invalidation.
- `zyri wait-online` and the packaged `zyri-wait-online.service` for
  `network-online.target`.
- Durable YAML configuration, transaction journals, and crash recovery.
- Non-root redacted status queries and root-only mutation.

## Operational Notes

- Zyri must be the only network and resolver manager on the host.
- Root privileges and the capabilities listed in `OPERATIONS.md` are required
  for mutation.
- The systemd unit uses readiness notification after the control socket,
  event switch, API self-check, and initial observation are available. Boot
  activation and protocol work continue asynchronously after readiness.
- Physical NICs may appear after the service becomes ready; `wait-online` and
  boot activation status report their progress.

## Deferred

- P1 virtual interface, OVS, MACsec, and IPsec milestones.
- DNSSEC validation and DNS-over-TLS or DNS-over-HTTPS.
- Runtime plugin loading or helper executables.
