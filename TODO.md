## Known Issues

- DHCPv6 over Wi-Fi: the first DHCPv6 send races the IPv6 link-local address
  (`EADDRNOTAVAIL`), and the retry can fail with "DHCPv6 server did not
  advertise" even though the DHCPv6 server keeps sending Advertise.
- `wifi connect` has no PHY selector. With multiple Wi-Fi PHYs it creates the
  profile on the first Wi-Fi PHY in the observed snapshot.
- `MergedNetworkState` only provides per-resource `for_apply` views for
  interfaces. Routes, route rules, and DNS are still applied from whole
  document lists.
- `zyri up <profile>` and `zyri down <profile>` are documented but not
  implemented in the CLI; changing activation currently requires a complete
  apply.
- Omitted `auto-connect` currently behaves as `false`, while
  `docs/features/conditional-activation.md` documents a default of `true`.
- Running-state Wi-Fi `generation`, `rx-bitrate-mb`, and `tx-bitrate-mb` are
  not populated.

## Event Rewrite Checklist

- [ ] Replace the remaining per-domain mutexes with the single global state
  owner lock.
- [ ] Add observation filtering, dirty-resource coalescing, and the five-second
  link stabilization window.
- [ ] Add monitor supervision and finite per-interface activation checks at
  1, 2, 4, 8, 16, 32, and 64 seconds.
- [ ] Add one-shot apply reply routing and remove public job/cancel APIs.
- [ ] Add explicit verification expectations, delta repair, and rollback on
  every failure.
- [ ] Move DHCPv6/RA, Wi-Fi, MACsec, and IPsec work to supervised workers
  with generation-fenced result events.
- [ ] Add deterministic event-injection tests for ordering, backpressure,
  coalescing, stale generations, timers, link flaps, and shutdown.
