# Protecting the source

Inspect an unmounted copy. Exit 20 requires a different destination. An image alias, a file inside its loop mount and SQLite companions can all put the source at risk. Mounted sources are refused with exit 22. Even read-only Ext mounts may replay the journal and overwrite historical metadata.

Choose an output directory on a safe filesystem that also excludes source mount points from its subtree. Existing symlinks and parent steps are resolved before comparison. An unresolved link or a parent step through a missing directory is refused. Inspect, scan and dump see the mounts visible to their process. Both read-only and read-write mounts in that namespace count as live.

When a part of a disk is chosen, the in-use judgment follows that part on macOS and Windows: a mounted filesystem counts only if its partition shares bytes with the chosen region, so `C:` next to an Ext partition does not block recovery, and a region whose state cannot be established is refused. Output on another partition of the source disk is allowed there only when it provably shares no byte with the region, and a warning is printed. Linux stays stricter for now and judges the whole disk with everything stacked on it. A drive letter on Windows and `/dev/diskN` or `/dev/rdiskN` on macOS are resolved to the same disk before any judgment.

For block export, a dry run checks capacity and takes a temporary read-only exclusive claim. A write requires a second, writable exclusive claim, the exact device-path confirmation and a fresh check of the source, device stack and loop backing identities. Mounted targets, shared backing stores and ambiguous mappings are refused. Agents use the same rules.
