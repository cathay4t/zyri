# Operator Guide

## Service

Install only the two release executables and the provided units:

```console
install -m 0755 zyrid /usr/bin/zyrid
install -m 0755 zyri /usr/bin/zyri
install -m 0644 package/zyri.service /etc/systemd/system/zyri.service
install -m 0644 package/zyri-wait-online.service \
  /etc/systemd/system/zyri-wait-online.service
systemctl daemon-reload
systemctl enable --now zyri.service
systemctl enable zyri-wait-online.service
```

`zyri.service` starts after `systemd-udevd.service` and `network-pre.target`,
before `network.target`, and deliberately does not depend on
`systemd-udev-settle.service`. `READY=1` is sent after the control socket,
event switch, core endpoints and the API Ping/Pong self-check are available.
Readiness does not wait for saved configuration to be applied, for a missing
physical NIC, or for the network to be online. Use `zyri wait-online` when a
service needs configured connectivity.

`zyri-wait-online.service` is a one-shot unit for
`network-online.target`. It starts `zyri wait-online`, which reads the saved
`wait-online` configuration and polls fresh running state until all conditions
are met. Services that require configured connectivity should order themselves
after `network-online.target` and pull that target in with `Wants=`.

## Required Privileges

The default service uses this capability set:

```text
CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE
```

`CAP_NET_ADMIN` is required for links, addresses, routes, rules, XFRM, and
other kernel network state. `CAP_NET_RAW` is required for DHCP and DNS
packet I/O. `CAP_NET_BIND_SERVICE` is required when the DNS cache listens on
port 53. The resolver-file writer also needs write access to `/etc`, provided
by `ReadWritePaths=/etc` in the unit.

Missing capabilities produce typed `permission_denied` errors. They do not
cause a best-effort mutation or a silent fallback.

## Health and Logs

Use `zyri status`, `zyri status --fresh`, or `zyri capabilities` for
structured control-plane queries. Daemon lifecycle and transaction
records are emitted through the logger on standard error, for example:

```text
[INFO  zyrid] zyrid event="apply_start" operation_id="7" revision="12"
[INFO  zyrid] zyrid event="apply_commit" operation_id="7" revision="12"
```

The journal therefore correlates apply logs with the operation and
configuration revision without logging secrets.

Logging uses the `log` crate and writes to standard error. The default level
is `info`; set `RUST_LOG` to select another level, for example
`RUST_LOG=debug` or `RUST_LOG=trace`. The levels are:

- `error`: failures the operator must address.
- `warn`: non-fatal conditions or degraded internal behavior.
- `info`: brief lifecycle and transaction events.
- `debug`: human-readable internal control flow.
- `trace`: complete control-plane request and reply YAML. Secret values are
  replaced before rendering. The YAML parser's own trace logs are disabled
  because they can contain unredacted input.

## Verification

The complete gate is:

```console
rustup run stable make check
```

Unit tests run with plain `cargo test` and do not require root:

```console
make unit-test
```

The integration suite lives in `integ_tests/` and runs serially, including
tests marked ignored for optional host resources. It requires passwordless
sudo, `dnsmasq`, a working Open vSwitch datapath, and `mac80211_hwsim` for
the live cases:

```console
make integ-test
```

`make check` runs formatting, Clippy, unit tests, integration tests, and
the repository policy checks.

Latency and idle-resource measurements:

```console
python3 scripts/benchmark.py
```

A short soak smoke test, or a longer deployment soak:

```console
python3 scripts/soak.py --duration 60 --apply
python3 scripts/soak.py --duration 14400 --apply
```

The soak test fails if the daemon exits unexpectedly and reports peak RSS and
thread count. Crash recovery is covered by the pending-transaction tests and
the daemon restart integration test.
