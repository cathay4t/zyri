## Known Issues

- `wifi connect` has no PHY selector. With multiple Wi-Fi PHYs it creates the
  profile on the first Wi-Fi PHY in the observed snapshot.
- Running-state Wi-Fi `generation`, `rx-bitrate-mb`, and `tx-bitrate-mb` are
  not populated.

## Event Switch Remaining Work

- [ ] Replace the DHCPv4 job path with one dedicated thread driving all mozim
      clients and emitting a typed lease event per update.
- [ ] Replace the DHCPv6 job path with one dedicated mozim thread and the same
      lease-notification task model.
- [ ] Drive DHCP start, stop and purge directly from Wi-Fi `LinkUp`/`LinkDown`
      events instead of the remaining reconciliation pass.
- [ ] Replace the job-manager apply path with a newly spawned apply thread and
      the existing global apply lock.
- [ ] Convert boot virtual activation to one transaction ordered by
      `up_priority` and dependency order with one rollback boundary.
- [ ] Remove the periodic reconciler and the 1/2/4/8/16/32/64-second
      activation-monitor registry once endpoints own their waits and timers.
- [ ] Relay client-visible log events to the waiting API connection.
- [ ] Remove the remaining reconciliation hints and public job/cancel APIs once
      all producers use typed switch events directly.
- [ ] Move MACsec and IPsec to supervised workers with generation-fenced result
      events.
- [ ] Add deterministic event-injection tests for ordering, stale generations,
      link flaps, timeouts and shutdown.
