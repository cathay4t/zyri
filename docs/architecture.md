# Architecture

## Contents

- [Components](#components)
- [Transaction model](#transaction-model)
- [Daemon lifecycle](#daemon-lifecycle)
- [No plugins](#no-plugins)
- [Privileges](#privileges)

Zyri has a single control plane and a built-in network engine:

```text
+-------------+        UNIX socket        +-----------------------------+
|  zyri CLI   | <-----------------------> |           zyrid             |
+-------------+                           |                             |
                                          |  IPC / authorization        |
                                          |  configuration store        |
                                          |  event switch               |
                                          |  observers and workers      |
                                          +--------------+--------------+
                                                         |
                                                         v
                                          +-----------------------------+
                                          | Linux kernel and userspace  |
                                          | network state               |
                                          +-----------------------------+
```

## Components

The `zyri` client:

- parses commands and YAML files;
- connects to the daemon over a UNIX socket;
- waits for the terminal reply to each request;
- prints YAML, JSON, or Wi-Fi scan output;
- reports typed errors and exits with a non-zero status on failure.

The `zyrid` daemon:

- owns the durable desired-state configuration;
- authorizes non-root reads and root-only mutations;
- routes typed events through one dedicated event switch thread;
- routes live network-state queries through the commander without caching
  kernel state;
- validates and schedules apply work under one global apply lock;
- applies kernel and resolver changes through built-in workers;
- observes links, addresses, routes, udev events, and Wi-Fi state;
- verifies the result and commits or rolls back the transaction;
- writes state, journals, and recovery metadata to disk.

The kernel and userspace state includes:

- links, addresses, routes, route rules, and virtual interfaces;
- DHCPv4, IPv6 router advertisements, SLAAC, and DHCPv6;
- Wi-Fi association and rfkill state;
- resolver files and the DNS cache;
- MACsec state where its capability group is enabled;
- IPsec connections and named XFRM interfaces when the `ipsec` group is
  enabled.

## Transaction model

Every mutation follows the same high-level sequence:

1. Parse and validate the YAML document.
2. Check capabilities, privileges, and resource limits.
3. Build the set of required operations.
4. Apply operations in dependency order.
5. Verify the observed result against the requested result.
6. Commit the durable configuration and close the transaction.

If a step fails, the operation returns a typed error. Kernel changes and
resolver-file changes are rolled back to the last committed state. A pending
transaction journal in the runtime directory allows recovery after a crash.
The applied configuration is loaded only from `/etc/zyri/applied.yml` and its
secret sidecar. A missing or corrupt applied configuration is reported in
daemon logs and is never replaced from a fallback copy.

## Daemon lifecycle

The packaged service starts `zyrid` with:

```text
/usr/bin/zyrid --state-dir /var/lib/zyri \
  --config-dir /etc/zyri --socket /run/zyri/zyri.sock
```

The service becomes ready after the control socket, event switch, core
endpoints and the API Ping/Pong self-check are available. Readiness does not
wait for saved configuration to be applied, for a physical NIC, or for the
network to be online. Boot activation starts asynchronously after `READY=1`.
Daemon diagnostics report boot activation state for interfaces that are
waiting for udev, carrier, or a device to appear.

## No plugins

Capabilities are compiled into both binaries. There is no helper process,
plugin socket, or third-party plugin API. `zyri capabilities` reports the
compiled feature groups, configurable interface types, and commands available
to the connected user. This makes the runtime surface deterministic and keeps
the apply path inside one process.

## Privileges

The packaged unit uses:

```text
CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE
```

`CAP_NET_ADMIN` is needed for links, addresses, routes, rules, XFRM, and
virtual interfaces. `CAP_NET_RAW` is needed for DHCP and DNS packet I/O.
`CAP_NET_BIND_SERVICE` is needed when the DNS cache listens on port 53.
Resolver-file replacement requires write access to `/etc`, and an owned
strongSwan `charon` writes its PID and control sockets under `/run`; the
package service grants both with `ReadWritePaths=/etc /run`.

Missing privileges produce a typed `permission_denied` error. They never
produce a silent best-effort change.
