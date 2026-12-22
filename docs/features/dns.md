# DNS Resolver

## Contents

- [Common YAML configurations](#common-yaml-configurations)
  - [Standard resolver file](#standard-resolver-file)
  - [Cached resolver with split DNS](#cached-resolver-with-split-dns)
- [Properties](#properties)
  - [running: Current resolver state](#running-current-resolver-state)
  - [config: Desired resolver file](#config-desired-resolver-file)
  - [cache.enabled: Enable the DNS cache](#cacheenabled-enable-the-dns-cache)
  - [cache.bind: Cache bind address](#cachebind-cache-bind-address)
  - [cache.max-cache-size: Maximum cached responses](#cachemax-cache-size-maximum-cached-responses)
  - [cache.load-etc-hosts: Use local hosts entries](#cacheload-etc-hosts-use-local-hosts-entries)
  - [cache.fallback: Fallback upstream group](#cachefallback-fallback-upstream-group)
  - [cache.doh: DNS-over-HTTPS bootstrap](#cachedoh-dns-over-https-bootstrap)
  - [cache.groups: Split-DNS groups](#cachegroups-split-dns-groups)

    - [name](#name)
    - [domains](#domains)
    - [nameservers](#nameservers)
    - [disable-ipv6](#disable-ipv6)
    - [from-dhcp](#from-dhcp)
- [Behavior notes](#behavior-notes)
Zyri can own `/etc/resolv.conf` and can run a local DNS cache. The resolver
configuration has two layers:

- `dns-resolver.config` describes the resolver file that Zyri owns.
- `dns-resolver.cache` enables the local cache and its upstream groups.

An omitted `dns-resolver` section or `config` field preserves the saved value.
Fields inside `config` merge independently. `config: {}` clears the static
resolver content, and an explicit empty `dns-resolver: {}` object stops
resolver ownership. An omitted `cache` preserves the saved cache; set
`cache.enabled: false` to disable it.

The cache is a daemon feature. Zyri is daemon-only, so both the standard
resolver and the cache are available through `zyrid`.

## Common YAML configurations

The examples below focus on this feature. They can be applied as a partial
document; resources and properties omitted from it keep their saved
configuration.

### Standard resolver file

```yaml
version: 1
dns-resolver:
  config:
    search:
    - example.org
    - example.net
    server:
    - 2001:db8:1::250
    - 192.0.2.250
    options:
    - trust-ad
    - rotate
```

### Cached resolver with split DNS

```yaml
version: 1
dns-resolver:
  config:
    search:
    - example.org
    server:
    - 127.0.0.1
    options:
    - trust-ad
  cache:
    enabled: true
    bind: 127.0.0.1:53
    max-cache-size: 4096
    load-etc-hosts: true
    fallback:
      auto-dns: true
      nameservers:
      - 192.0.2.53
    groups:
    - name: corp
      domains:
      - corp.example.org
      nameservers:
      - 192.0.2.54
```

## Properties

### `running`: Current resolver state

Query-only section emitted by `zyri show`. It describes the resolver state that
is currently in use. It can combine static configuration with information
learned from DHCP, IPv6 router advertisements, and VPNs.

Do not set `running` in a desired document. Use `config`.

### `config`: Desired resolver file

The resolver file that Zyri should write. Undefined fields keep their saved
value; set a field to an empty list to clear just that field. The section
supports:

- `search`: DNS search domains.
- `server`: resolver nameservers in priority order.
- `options`: resolver options such as `trust-ad` or `rotate`.

When a DNS cache is enabled, the cache bind address must be the first entry in
`server`. If it is not first, clients would not reach the cache and the apply
is rejected.

### `cache.enabled`: Enable the DNS cache

Set to `true` to run the local cache. An omitted cache preserves the saved
cache; `enabled: false` disables it. A disabled cache still allows Zyri to
manage the standard resolver file.

### `cache.bind`: Cache bind address

The address and port where the cache listens. It normally matches the first
entry in `dns-resolver.config.server`, for example `127.0.0.1:53`.

The cache accepts both UDP and TCP queries.

### `cache.max-cache-size`: Maximum cached responses

The maximum number of responses retained by the cache. The default is `4096`.
Set it to `0` to keep forwarding queries without retaining responses.

### `cache.load-etc-hosts`: Use local hosts entries

When `true`, the cache answers matching names from `/etc/hosts` before querying
an upstream. The default is `true`.

### `cache.fallback`: Fallback upstream group

The fallback group handles domains that do not match a more specific `groups`
entry.

- `auto-dns`: include dynamically learned DNS nameservers from DHCP, IPv6
  router advertisements, VPNs, and other automatic sources.
- `nameservers`: explicit fallback nameservers.
- `disable-ipv6`: disable IPv6 transport for this fallback group.

A nameserver entry can be a plain IP address, an `IP:PORT` pair, or a
DNS-over-HTTPS URL. A plain IP address uses port 53.

### `cache.doh`: DNS-over-HTTPS bootstrap

When a fallback or group nameserver is a DNS-over-HTTPS URL, `cache.doh`
provides the IP nameservers used to resolve the DoH hostname when it is not
present in `/etc/hosts`.

- `nameservers`: bootstrap IP addresses.
- `disable-ipv6`: disable IPv6 transport for bootstrap queries.

### `cache.groups`: Split-DNS groups

Each group selects a nameserver list for a set of domains.

#### `name`

The group name. It is used in running state and diagnostics.

#### `domains`

Domains handled by the group. Matching is by longest suffix, so a more specific
domain wins over a parent domain in another group.

#### `nameservers`

Nameservers for matching domains. An empty list creates a blocking group:
matching queries receive `NXDOMAIN` without an upstream query.

#### `disable-ipv6`

When `true`, the group uses only IPv4 transport for upstream queries.

#### `from-dhcp`

When `true`, the group can include DNS nameservers learned from DHCP for
matching domains. Explicit nameservers can still be listed.

## Behavior notes

- The resolver file is replaced atomically. A failed apply restores the
  previous file.
- The cache keeps cached replies while a route-path change is detected. It
  retries upstream groups that failed on the previous path after a default
  gateway or route update.
- A group with no nameservers deliberately blocks matching domains.
- DoH hostnames need either a matching `/etc/hosts` entry or a `cache.doh`
  bootstrap list.
- Resolver-file ownership requires write access to `/etc` and root privileges.
- Ordinary running-state and saved-config output redacts secret material.
  Only an authorized root client can request saved secrets with
  `zyri show --show-secrets`.
