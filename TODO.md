## Known Issues

- DHCPv6 over Wi-Fi: the first DHCPv6 send races the IPv6 link-local address
  (`EADDRNOTAVAIL`), and the retry can fail with "DHCPv6 server did not
  advertise" even though the DHCPv6 server keeps sending Advertise.
- `state: ignore`, `up-ignore`, and `down-ignore` for Wi-Fi PHYs are parsed
  but skipped when building the desired state, so nipart's ignored-PHY
  scenarios are not supported.
- Unbound `wifi-cfg` profiles without `base-iface` bind to the first observed
  Wi-Fi PHY (falling back to `wlan0`) instead of selecting any eligible PHY.
- `wifi connect` has no PHY selector. With multiple Wi-Fi PHYs it creates the
  profile on the first Wi-Fi PHY in the observed snapshot.

## Documentation

- Use mdbook to create document. Mimic nipart document but keep English only.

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
