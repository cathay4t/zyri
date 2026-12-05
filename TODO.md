- The `lib.rs` and `mod.rs` should not hold real code.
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
