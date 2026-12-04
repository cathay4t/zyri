# Operator Guide

## Service

Install only the two release executables and the provided unit:

```console
install -m 0755 zyrid /usr/bin/zyrid
install -m 0755 zyri /usr/bin/zyri
install -m 0644 package/zyri.service /etc/systemd/system/zyri.service
systemctl daemon-reload
systemctl enable --now zyri.service
```

`zyri.service` starts after `systemd-udevd.service` and `network-pre.target`,
before `network.target`, and deliberately does not depend on
`systemd-udev-settle.service`. `READY=1` is sent after the control socket,
feature workers, and initial observed snapshot are installed. A missing
physical NIC does not block readiness.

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

Use `zyri status`, `zyri status --fresh`, `zyri jobs`, or `zyri capabilities`
for structured control-plane queries. Daemon lifecycle and transaction
records are emitted as key-value lines on standard error, for example:

```text
zyrid event="apply_start" job_id="7" revision="12"
zyrid event="apply_commit" job_id="7" revision="12"
```

The journal therefore correlates apply logs with the job and configuration
revision without logging secrets.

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
