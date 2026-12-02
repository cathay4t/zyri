- change current crate layout to:
    - src/cli: For zyri command line binary
    - src/ipc: For zyri-ipc rust crate for IPC communication between daemon and
      client, client does not validate YAML, it just pass the content to daemon
      for deserialize.
    - src/daemon: for zyrid daemon binary, managing threads(e.g. shuli wifi
      thread, mozim dhcp thread)
    - src/lib: `zyri` rust crate, for desire state YAML deserialize, serialize,
      pre-apply merge, diff, revert, generate state for save, isolate secrets.
    - src/netconf: hold network state query and apply action, including kernel
      netlink communication, dhcp, wifi functions.
- Do not use DesiredState, use nipart `NetworkState` and `MergedNetworkState`
  naming scheme. Reuse nipart code on this, instead of coding from scratch.
- The CLI should use clap to parse command line argument. Mimic npt of nipart.
- The saved config should be stored as /etc/zyri/applied.yml and
  /etc/zyri/applied.secrets.yml mimicing what nipart
- After restore from laptop sleep, the WIFI is connected, but DHCP ip
  information gone.
- Add SPDX header to each code file.
- Move unit test code to each crate unit_tests folder instead of embedded into
  production code file.
