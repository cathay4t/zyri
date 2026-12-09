## Known Issues

- DHCPv6 over Wi-Fi: the first DHCPv6 send races the IPv6 link-local address
  (`EADDRNOTAVAIL`), and the retry can fail with "DHCPv6 server did not
  advertise" even though the DHCPv6 server keeps sending Advertise.
- `wifi connect` has no PHY selector. With multiple Wi-Fi PHYs it creates the
  profile on the first Wi-Fi PHY in the observed snapshot.
- Omitted `auto-connect` currently behaves as `false`, while
  `docs/features/conditional-activation.md` documents a default of `true`.
- Running-state Wi-Fi `generation`, `rx-bitrate-mb`, and `tx-bitrate-mb` are
  not populated.
- The observer emits one "link N contains unsupported attributes" warning per
  link per full dump. Investigate deduplicating or demoting these warnings
  while keeping the underlying unsupported-attribute data available.

## Event Rewrite Checklist

- [ ] Move protocol workers from owned OS threads to Tokio tasks.
- [ ] Replace the remaining per-domain mutexes with the single global state
  owner lock.
- [ ] Add one-shot apply reply routing and remove public job/cancel APIs.
- [ ] Move Wi-Fi, MACsec, and IPsec work to supervised workers with
  generation-fenced result events.
- [ ] Add deterministic event-injection tests for ordering, backpressure,
  coalescing, stale generations, timers, link flaps, and shutdown.
