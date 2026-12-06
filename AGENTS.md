This project is new project based on the work nipart and nmstate.

Zyri should use nipart and nmstate YAML schema. But unlike nipart, zyri will not
provide plugin design.

- Remove finished tasks from `TODO.md` instead of marking them done.

- Do not maintain an internal cache of network state. Query the owning
  component only when needed.
- Minimize CPU and memory use once the network has reached a stable state.
