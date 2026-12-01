# Protecting the source

Inspect an unmounted copy. Exit 20 requires a different destination. An image alias, a file inside its loop mount and SQLite companions can all put the source at risk. Exit 22 identifies a read-write mount. LIVE_SOURCE records a human override. Concurrent changes can give inconsistent results.

Choose an output directory on a safe filesystem that also excludes source mount points from its subtree. Existing symlinks and parent steps are resolved before comparison. An unresolved link or a parent step through a missing directory is refused. Inspect, scan and dump see the mounts visible to their process. A read-only view of a writable filesystem still counts as live.

For block export, a dry run checks capacity and takes a temporary read-only exclusive claim. A write requires a second, writable exclusive claim, the exact device-path confirmation and a fresh check of the source, device stack and loop backing identities. Mounted targets, shared backing stores and ambiguous mappings are refused. Agents use the same rules.
