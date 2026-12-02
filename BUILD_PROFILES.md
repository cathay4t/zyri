# Build Profiles

Zyri keeps every optional capability behind a Cargo feature. The default
build enables all implemented capabilities. Reduced builds select a named
profile with `--no-default-features --features ...`; the installed binary
names remain `zyri` and `zyrid` in every profile.

## Published profiles

| Profile | Features | Intended use |
| --- | --- | --- |
| `embedded-minimal` | none | Control API and status only |
| `embedded-wifi` | `core-network,wifi` | Wi-Fi station without DNS ownership |
| `embedded-router` | `core-network,dns-cache` | Wired routing and DNS ownership |
| `laptop` | `core-network,wifi,dns-cache` | Laptop connectivity |
| `server` | `core-network,virtual-l2,virtual-l3,wifi,dns-cache` | General server networking |
| `full` | all implemented features | Development and release verification |

`zyri capabilities` reports the compiled feature list, configurable
interface types, available commands, and these profile definitions. A
configuration that requests a disabled feature fails with
`unsupported_capability` before a job is created or any kernel state is
changed.

## Verification

`make feature-matrix` builds the empty, per-feature, laptop, and full
combinations. It also inspects the production dependency graph to ensure a
disabled feature does not leak its implementation crates into a reduced
build. `make dependencies` reports production package counts and release
binary sizes against `dependency-budgets.json`.

The complete local gate is:

```console
rustup run stable make check
```
