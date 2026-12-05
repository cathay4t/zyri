- The `lib.rs` and `mod.rs` should not hold real code.
- Use mdbook to create document. Mimic nipart document but keep English only.

## Event Architecture Decisions

These decisions are authoritative for the event/reconciliation rewrite.

- [x] The event design and this TODO supersede `PLAN.md`. The old plan must
  not be used as an implementation source.
- [x] Implement the full target event architecture without compatibility
  shims. Remove the 100 ms reconciler polling completely.
- [x] Use one global state lock, similar to nipart. `Arc<Mutex<...>>` is
  sufficient because Zyri has no plugin system.
- [x] Support only the daemon's current network namespace.
- [x] Bound API connections at 64. Excess connections receive
  `TooManyConnection`.
- [x] Use one bounded event ingress with capacity 1024.
- [x] Do not impose a hard interface limit in one apply, but log a warning
  when a desired state contains more than 1000 interfaces.
- [x] Roll back on every apply failure, except when only the final reply to a
  disconnected client fails.
- [x] On link removal, retain saved desired/runtime recovery state. Purge only
  userspace running state for that link, such as DHCP workers.
- [x] `auto-connect` is a `BaseInterface` property for every interface type.
  It controls whether Zyri applies the configuration when the interface or
  SSID is discovered.
- [x] DHCP T2/rebind behavior is delegated to mozim. Follow the normal lease
  update path for returned leases.
- [x] Wi-Fi roaming within the same SSID emits no event to Zyri. The DHCP
  worker stores optional link-layer identity and starts a new session only
  when the SSID/network key changes.
- [x] Do not expose internal event inspection through the CLI in this phase.

## Event Rewrite Checklist

- [x] Add typed event envelope, event classes, causal IDs, generations, and
  bounded ingress.
- [x] Replace the 100 ms reconciler polling with a bounded event ingress and
  nearest-deadline reconciliation loop.
- [ ] Replace the remaining per-domain mutexes with the single global state
  owner lock.
- [ ] Add observation filtering, dirty-resource coalescing, and the five-second
  link stabilization window.
- [ ] Add monitor supervision and finite per-interface activation checks at
  1, 2, 4, 8, 16, 32, and 64 seconds.
- [ ] Add one-shot apply reply routing and remove public job/cancel APIs.
- [x] Honor `auto-connect` for every interface type, including Wi-Fi.
- [x] Emit Wi-Fi owner notifications only for association/network-key changes;
  same-SSID roaming does not wake the reconciler.
- [x] Retain saved DHCP/IPv6 state on link removal and cancel only the active
  userspace worker for the disappeared link.
- [ ] Add explicit verification expectations, delta repair, and rollback on
  every failure.
- [ ] Replace the in-tree DHCP exchange with the mozim worker and move
  DHCPv6/RA, Wi-Fi, MACsec, and IPsec work to supervised workers
  with generation-fenced result events.
- [ ] Add deterministic event-injection tests for ordering, backpressure,
  coalescing, stale generations, timers, link flaps, and shutdown.
