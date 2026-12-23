## Known Issues

- `wifi connect` has no PHY selector. With multiple Wi-Fi PHYs it creates the
  profile on the first Wi-Fi PHY in the observed snapshot.
- Running-state Wi-Fi `generation`, `rx-bitrate-mb`, and `tx-bitrate-mb` are
  not populated.

## Event Switch Remaining Work

- [ ] Add an IPsec/XFRM worker and supervise it through the event switch. The
      current `zyri_netconf::ipsec` module is only a placeholder, so the
      IKEv2/XFRM ownership model still needs a product decision. MACsec is
      already supervised by its own switch endpoint with generation-fenced
      result events.

## Reconciliation

- [ ] Propagate the observer's netlink facet classification to the commander.
      `netconf/linux/observer/monitor.rs::classify()` already computes
      `(ObservationFacet, Option<ifindex>)` for each `RTM_*` message, but
      `process_message()` discards it. Forward that raw metadata through
      `ChangeNotify`, `LinkEvent::Observation` and the reconcile event so the
      commander can skip clearly unrelated steps (for example a rules-only
      change does not need MACsec/Wi-Fi/DHCP session sync). Do not filter
      events by desired/saved state in the observer; that remains commander
      policy. This cannot avoid the fresh snapshot, and link facets still
      touch most steps.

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
      opening one per upstream in `lookup_route_path()`. Keep the per-pass
      boot restore planning (`clear_boot_retries()` is the drift check),
      MACsec sync (`MacsecService::configure()` reaps and restarts dead
      workers), and resolver-file read (foreign-edit check). Gating DNS path
      lookups on event facets depends on the facet propagation task above.

## Background Work

- [ ] Replace the per-deadline `zyri-wifi-wake-*` OS threads with Tokio
      timers, and drive boot retry deadlines from the same timer, so
      deadline wakes do not sleep an OS thread.
