## Known Issues

- `wifi connect` has no PHY selector. With multiple Wi-Fi PHYs it creates the
  profile on the first Wi-Fi PHY in the observed snapshot.
- Running-state Wi-Fi `generation`, `rx-bitrate-mb`, and `tx-bitrate-mb` are
  not populated.

## Reconciliation

- [ ] Derive the reconciliation desired view once per pass.
      `reconcile_snapshot()` calls `reconciler_desired()` from six steps and
      re-reads `show()`/`show_saved()` elsewhere, cloning the full
      `NetworkState` more than a dozen times per pass. Compute one view
      before `overlay_wifi()` and one after it (the overlay mutates the
      snapshot) and pass them down by reference. Keep the views scoped to the
      pass; do not retain them between passes. Preserve the existing
      revision/generation checks on spawned work.

- [ ] Remove the duplicate monitor/reconciler fresh observation without
      sharing state. While a link wait is pending, one coalesced source
      event makes both `MonitorEndpoint::refresh_and_check_waits()` and the
      reconcile worker dump the kernel. Sharing the result would be a cache
      or carry `NetworkState` in events. Instead consider a link-only
      `ObserveMode` for the monitor and implement the ignored `_facets`
      argument in `dump::read_snapshot()`, or remove the dead `FACET_*`
      plumbing.

- [ ] Remove the retained `NetworkState` from `DnsServer`: the `observed`
      field in `netconf/dns/server.rs` is only used inside `reconcile()`;
      pass `&NetworkState` to `reconcile_paths()` instead. Reuse one
      rtnetlink connection for a path-reconciliation batch instead of
      opening one per upstream in `lookup_route_path()`. Keep MACsec sync
      (`MacsecService::configure()` reaps and restarts dead workers) and the
      resolver-file read (foreign-edit check).

## Background Work

- [ ] Replace the per-deadline `zyri-wifi-wake-*` OS threads with Tokio
      timers, and drive boot retry deadlines from the same timer, so
      deadline wakes do not sleep an OS thread.
