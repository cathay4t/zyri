# Network Schema Design

## Status

Implemented for interfaces, routes, route rules, DNS resolver state, and
wait-online policy. Partial applications are merged into the saved
configuration and only the affected resources are planned.

## Contents

- [Problem](#problem)
- [Goals](#goals)
- [Non-goals](#non-goals)
- [Decision summary](#decision-summary)
- [Schema and execution are different](#schema-and-execution-are-different)
- [Declarative API](#declarative-api)
- [Idempotency](#idempotency)
- [Public schema](#public-schema)
- [Compatibility policy](#compatibility-policy)
- [Merged state model](#merged-state-model)
- [No-plugin design](#no-plugin-design)
- [Layering](#layering)
- [IPC contract](#ipc-contract)
- [Parsing flow](#parsing-flow)
- [Naming](#naming)
- [Persistence](#persistence)
- [Error handling](#error-handling)
- [Testing](#testing)
- [Migration plan](#migration-plan)
- [Open questions](#open-questions)

## Problem

The public YAML schema and the internal execution model were mixed before the
schema split.

- `zyri-ipc` defined a `NetworkState` type and parsed and serialized YAML.
- `zyri` defined a second type named `NetworkState` for internal use.
- `zyri-ipc` replies contained typed network-state documents.
- The public schema was a hand-written copy of an external schema.
- The public schema already differed from the external schema in fields and
  optionality.
- The previous internal `DesiredState` split interface configuration away from
  the public schema and duplicated validation and conversion logic.

This created three problems:

1. Users may see a project-specific YAML dialect instead of the schema they
   already know.
2. The IPC crate depends on schema details even though it should only
   transport documents.
3. Two different types use the same name in nearby layers.

## Goals

- Provide one stable public YAML schema for configuration and state output.
- Expose the YAML document as a declarative API.
- Make every apply operation idempotent.
- Preserve field names, semantics, and defaults from the established schema.
- Use one public `NetworkState` type across parsing, apply, verify, and save.
- Model apply-time differences explicitly with `for_apply`, `for_verify`,
  `for_save`, and generated diffs.
- Keep the IPC layer independent of the YAML schema.
- Keep the no-plugin runtime design.
- Reject unsupported features with clear typed errors.

## Non-goals

- Provide a dynamic plugin loading system.
- Support every possible interface type in the first implementation.
- Define a new YAML dialect.
- Maintain two parallel network-state models.

## Decision summary

- The public YAML document is a declarative API.
- Applying the same desired document twice must have the same managed
  end state as applying it once.
- The public schema type is `NetworkState`.
- The apply context is `MergedNetworkState`.
- `MergedNetworkState` contains resolved resources with the views needed for
  apply, verification, saving, diffing, and rollback.
- The no-plugin rule is implemented with built-in enum dispatch, not by
  changing the public state model.
- `zyri-ipc` transports opaque YAML and does not own the schema.

## Schema and execution are different

The public schema describes data. It is used for:

- user input;
- command output;
- durable configuration;
- compatibility with other tools.

The merged state describes work in progress. It is built from:

- desired input;
- pre-apply observed state;
- previously saved configuration.

The merged state is an apply-time structure. It is not a new user-facing YAML
schema and it is not persisted as public configuration.

Subsystem runtime state is separate again. Examples include DHCP sessions,
Wi-Fi association state, and queued kernel operations. Those types should be
named after the subsystem, not after the public network schema.

## Declarative API

The public YAML document is a declarative API. It describes the desired end
state, not a sequence of commands.

- A document says what should exist, not how to create it.
- The daemon calculates the difference between desired and current state.
- Users do not issue separate create, update, and delete calls for each
  resource.
- `state: up` requests a final state, not a one-time action.
- `state: absent` requests absence, not a delete command that must run once.
- Reapplying the same document must not duplicate resources or repeat
  unnecessary work.

The API boundary is the document as a whole. The apply operation must be safe
to retry after a timeout, disconnect, or uncertain failure.

The document is not a shell script and not a command log. The daemon owns
ordering, dependency resolution, retries, and rollback.

## Idempotency

The declarative API must be idempotent. For one desired document `D`:

```text
apply(D); apply(D) == apply(D)
```

This means:

- The managed resources declared by `D` converge to the same state.
- If `D` is already satisfied, the second apply plans no changes.
- Repeating `state: absent` is a no-op.
- Retries do not create duplicate links, addresses, routes, or rules.
- No-op applies do not restart DHCP, Wi-Fi, or other workers unnecessarily.
- Persisted output is stable for the same normalized document.

Idempotency applies to managed configuration, not to inherently dynamic
runtime data. Counters, DHCP lease lifetimes, Wi-Fi scan results, and similar
observations may change without violating the declarative contract.

Required implementation properties:

- When desired and current state match, `for_apply` must be empty and
  `gen_diff()` must produce an empty document.
- Defaults, ordering, address formatting, and identifier normalization must
  be deterministic.
- A timed-out or partially failed apply must converge or roll back when
  retried with the same document.
- A successful apply must not rewrite durable state with meaningless churn.
- Secret handling must not change the managed state across repeated applies.

Partial-apply semantics support idempotency: resources explicitly declared are
merged with their saved configuration, `state: absent` resources are removed,
and omitted resources keep their previous desired state.

## Public schema

The public document has the established top-level shape:

```yaml
version: 1
description: Optional human-readable description
wait-online:
  timeout-sec: 30
  conditions: [gateway]
interfaces: []
routes:
  config: []
route-rules:
  config: []
dns-resolver:
  config: {}
  cache: {}
```

Key design rules:

- `version` identifies the schema version.
- The document describes the desired end state, not operations.
- `interfaces` is the main list of desired network interfaces.
- `type` selects the interface implementation.
- Section and field names use kebab-case.
- Desired input uses `config` sections.
- Query-only `running` sections are emitted by state queries.
- Unknown keys are rejected.
- Unsupported but valid features fail with a typed error.

Interface dispatch uses the public `type` value:

```yaml
interfaces:
- name: eth1
  type: ethernet
  state: up
```

The implementation can dispatch with a normal enum and `match`:

```text
type: ethernet      -> built-in Ethernet implementation
type: vlan          -> built-in VLAN implementation
type: wireguard     -> built-in WireGuard implementation
type: unsupported   -> typed unsupported-feature error
```

The public schema should be defined once and shared by the CLI, daemon, and
persistence code. If the schema is maintained outside Zyri, Zyri should consume
it from a schema-only dependency instead of copying it. A local adaptation is
acceptable only as a temporary migration step.

## Compatibility policy

### Must match

- Top-level section names.
- Interface `type` values.
- Field names and kebab-case spelling.
- Field types and default values.
- `state` and `link-state` values.
- `state: absent` semantics.
- Route and route-rule key names.
- DNS resolver section names.
- Version 1 document handling.

### Query-only data

`running` sections are output for state queries. Desired input must use
`config` sections. Apply validation should reject or explicitly warn about
query-only input rather than silently treating it as desired configuration.

### Unsupported features

If the schema parses a valid feature that Zyri does not implement:

- fail before changing the kernel;
- return a typed unsupported-feature error;
- include the YAML path and feature name;
- do not silently drop the field.

### Extensions

Project-specific fields should be avoided. If an extension is unavoidable:

- keep it additive;
- document it as an extension;
- keep documents valid without it;
- do not change the meaning of an existing field.

### Unknown keys

Unknown keys should be rejected so that typos do not silently change desired
state. The error should identify the document path.

## Merged state model

The apply context is `MergedNetworkState`:

```text
MergedNetworkState
    desired: NetworkState
    current: NetworkState
    saved: Option<NetworkState>
    ifaces: MergedInterfaces
    routes: MergedRoutes
    route_rules: MergedRouteRules
    dns_resolver: MergedDnsResolver
```

Each merged interface keeps the views needed by the transaction:

- `desired`: raw user input for this resource.
- `current`: pre-apply observed state.
- `merged`: desired over current.
- `for_apply`: minimal changes sent to workers.
- `for_verify`: expected state after apply.
- `for_save`: durable desired state.

Interface types live in `src/lib/ifaces/` as concrete `XxxInterface` types
(`EthernetInterface`, `BondInterface`, `VlanInterface`, and so on) behind the
`Interface` enum. `BaseInterface` owns the common fields, while each concrete
type owns its schema section such as `bond`, `vlan`, `bridge`, or `wireguard`.

Generated full documents:

- `gen_state_for_apply()`
- `gen_state_for_verify()`
- `gen_diff()`
- `gen_state_for_save()`

A diff is generated, not stored as another long-lived field. The per-resource
views are the source of truth for generating the apply, verify, diff, and
save documents. Routes and route rules are additive; DNS configuration
merges field by field.

Important invariants:

- If the desired interface state is already satisfied, `for_apply` must be
  `None`.
- `for_apply` must not contain unchanged properties, except that full section
  context such as `ipv4` or `bond` is retained when another property changed.
- `for_verify` must not contain save-only properties such as `description`.
- `for_save` must include previously saved settings that remain desired.
- Deletions must be ordered before creations.
- Controllers must be ordered before their ports.
- Ignored resources must appear in `for_save` but not in `for_apply` or
  `for_verify`.

The apply context exposes field-level views for interfaces, routes, route
rules, and DNS. The observer produces a running `NetworkState` directly. The
daemon uses that state as the current input to the merged context and uses the
merged saved state as the apply and persistence target. Virtual-link, controller, and
WireGuard auxiliary phases receive only the changed interfaces and their
dependencies, so an unrelated partial apply cannot recreate or remove saved
links that it did not mention.

## No-plugin design

The no-plugin rule means that support is compiled into Zyri.

- Zyri decides support at build time.
- The daemon reports supported capabilities.
- Unsupported schema features are rejected explicitly.
- Unsupported features are never silently ignored.

No dynamic trait object, plugin socket, registration API, or external process
is required. A schema-level interface enum is not a plugin system.

## Layering

Target layering:

```text
user YAML
    |
    v
public NetworkState schema
    |
    v
MergedNetworkState
    |
    v
planner and workers
```

Crate responsibilities:

- `zyri-ipc`: transport contracts and opaque YAML documents.
- `zyri`: public schema model, `NetworkState::from_yaml`/`to_yaml` encoding,
  concrete interface types, merged state, validation, planning, and apply
  context.
- `zyri-netconf`: Linux and userspace network operations.
- `zyri-daemon`: authoritative parsing, validation, persistence, and apply.
- `zyri-cli`: command parsing, optional early validation, and output.

## IPC contract

The IPC layer should carry public YAML as opaque documents.

Proposed request and reply shapes:

```text
Apply {
    configuration_yaml: String,
    task_deadline_ms: u64,
    options: ApplyOptions,
}

ShowConfig -> {
    revision: u64,
    configuration_yaml: Option<String>,
}

ShowRunning -> {
    state_yaml: String,
}
```

Rules:

- `zyri-ipc` accepts and returns UTF-8 YAML strings without parsing them.
- YAML parse errors are reported by `NetworkState::from_yaml`, not by IPC
  framing.
- IPC still enforces frame-size, network-state version, deadline, and
  authorization limits.
- Redaction happens before the daemon creates the YAML string.
- The CLI may parse YAML for early validation or multi-file merge, using
  `NetworkState::from_yaml` and `merge_network_states`, not the IPC layer.
- The daemon always parses and validates the final apply document.

The IPC crate may use a small opaque wrapper type such as `YamlDocument`, but
it must not expose schema structs.

## Parsing flow

Apply flow:

1. The CLI reads one or more YAML files.
2. If multiple files are supplied, the CLI parses them with
   `NetworkState::from_yaml` and merges them with `merge_network_states`.
3. The CLI sends one YAML document to the daemon.
4. The daemon parses it as the public `NetworkState` schema.
5. The daemon validates schema-level constraints.
6. The daemon receives or builds the current and saved `NetworkState`
   documents.
7. The daemon builds `MergedNetworkState`.
8. The daemon checks compiled capabilities and privileges.
9. If the desired state is already satisfied, the daemon returns success
   without changing the kernel or restarting workers.
10. Otherwise the daemon plans and applies the transaction.
11. The daemon verifies with `for_verify`.
12. On success, the daemon saves `gen_state_for_save()`.
13. On failure, the daemon rolls back by executing the planned inverse
    operations in reverse order.

Show flow:

1. The daemon builds the public `NetworkState`.
2. The daemon applies secret redaction as required.
3. The daemon serializes the public schema to YAML.
4. IPC transports the YAML string.
5. The CLI filters or prints the document.

## Naming

Recommended names:

- Public schema: `NetworkState`.
- Apply context: `MergedNetworkState`.
- Per-resource views: `for_apply`, `for_verify`, and `for_save`.
- Generated diff: `gen_diff()`.
- Running kernel state: `NetworkState`.

Avoid these names:

- A second `NetworkState` for internal use.
- A parallel public state model with an invented name.
- `MergedNetworkState` when the type does not actually merge or provide
  per-stage views.

If a subsystem needs a normalized representation, name it after that
subsystem, such as `PlannedOperation`, `DhcpSession`, or `WifiLinkState`.

## Persistence

Saved configuration must be the public schema.

- `applied.yml` uses the public schema with secret fields replaced by
  `<_hidden_>`.
- `applied.secrets.yml` uses the same schema with the actual secret material.
- `/var/lib/zyri` stores DHCP lease snapshots only. Applied configuration,
  secrets, transaction journals, and resolver backups must not be written
  there.
- There is no last-known-good configuration fallback. Missing or corrupt
  applied state is reported without restoring another snapshot.
- Journals may use an internal format, but any public recovery file must use
  the public schema.
- Persistence code parses and serializes public state through
  `NetworkState::from_yaml` and `NetworkState::to_yaml`.
- Persistent state is produced with `gen_state_for_save()`.

## Error handling

Error classes should be distinct:

- YAML syntax error: invalid document.
- Schema error: unknown key, wrong type, invalid value.
- Unsupported feature: valid schema that Zyri cannot implement.
- Capability error: feature disabled in this build.
- Permission error: caller or daemon lacks required privilege.
- Apply error: kernel or userspace operation failed.

When possible, errors should include:

- the document section;
- the interface or resource name;
- the field path;
- the requested value;
- the supported values or alternatives.

## Testing

Required test groups:

- Parse representative public schema examples.
- Round-trip public schema YAML.
- Verify unsupported features fail clearly.
- Verify unknown keys fail.
- Verify query-only sections are not accepted as desired input.
- Verify IPC transports YAML unchanged.
- Verify secret redaction before IPC transport.
- Verify saved configuration is byte-stable for the same input.
- Verify a second apply of the same document produces an empty plan.
- Verify repeated `state: absent` is a no-op.
- Verify retries do not create duplicate resources.
- Verify no-op applies do not restart workers.
- Verify show, save, and apply cycles are stable.
- Verify multi-file merge uses public schema semantics.
- Verify `for_apply` excludes unchanged properties.
- Verify `for_verify` excludes save-only properties.
- Verify `for_save` preserves previously saved settings.
- Verify deletion and controller ordering.

Compatibility tests should use realistic external schema examples instead of
hand-written guesses.

## Migration plan

Completed:

- One public schema model is used for parsing, apply, verification,
  persistence, and output.
- `DesiredState` and `InterfaceProfile` were removed.
- Concrete `XxxInterface` types live in `src/lib/ifaces/`.
- `MergedNetworkState` provides per-resource merged views for interfaces,
  routes, route rules, and DNS.
- The daemon, persistence, CLI, and tests use `NetworkState`.

Remaining:

1. Expand compatibility tests against external nipart/nmstate documents.

## Open questions

- Should apply reject query-only `running` sections or ignore them?
- Should multi-file merge stay in the CLI or move to the daemon?
- Should `zyri show` always emit the full schema, including optional sections
  that are empty?
- Which interface types are in the first supported compatibility set?
- How should unsupported fields be represented in capability output?
- How should idempotency be proven for asynchronous DHCP and Wi-Fi workers?
- Should a no-op apply rewrite persisted files or leave them untouched?
