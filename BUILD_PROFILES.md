# Build Configuration

Zyri currently compiles every implemented capability into both the `zyri` and
`zyrid` binaries. The workspace does not declare Cargo features and does not
publish reduced feature builds. Conditional compilation will be introduced
again later, after the capability boundaries are stable.

`zyri capabilities` reports the capability groups, configurable interface
types, and commands available in the running daemon.

## Verification

The complete local gate is:

```console
rustup run stable make check
```
