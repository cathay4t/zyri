## Known Issues

- `wifi connect` has no PHY selector. With multiple Wi-Fi PHYs it creates the
  profile on the first Wi-Fi PHY in the observed snapshot.
- Running-state Wi-Fi `generation`, `rx-bitrate-mb`, and `tx-bitrate-mb` are
  not populated.

## Event Switch Remaining Work

- [ ] Relay client-visible log events to the waiting API connection.
- [ ] Move MACsec and IPsec to supervised switch workers with
      generation-fenced result events.
- [ ] Route Wi-Fi Configure, Control and status commands through the Wi-Fi
      switch endpoint instead of direct manager calls.
- [ ] Restore DHCPv6 stateless (Information-Request) support. The pinned
      mozim release has no stateless mode, so `dhcp6: stateless` currently
      falls back to kernel RA-provided data.
- [ ] Add deterministic event-injection tests for ordering, stale generations,
      link flaps, timeouts and shutdown.
