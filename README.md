# necrofs

On Linux, list USB disks and partitions with `necrofs devices --usb`, then pass the unmounted Ext partition’s `source` path to `inspect --source`. macOS and Windows block access is planned.

A Linux tool under development for recovering deleted Ext3/Ext4 files with their names from the JBD2 journal. [한국어](README.ko.md)

Run `cargo test` with Rust, SQLite development headers, pkg-config, Python 3.11+, zstd and e2fsprogs installed. Ordinary tests decompress copies of the committed images and read them without root. [Stage evidence](docs/PROGRESS.md) · [Specification](docs/SPEC.md) · [Testing](docs/TESTING.md) · [Original review in translation](docs/design/necrofs-v0.2-review.md)

Build with `cargo build --release`. Use `necrofs inspect --source copy.img --json` to inspect an unmounted image. For the privileged loop-only safety gate, run `cargo build && scripts/test_loop_safety.sh`. [Command guide](docs/agent/workflow.md)

Use `necrofs inspect --source before.img --live-tree --json` for the current paths, block maps and hashes. Use the journal commands below to recover files from an unmounted image. Choose a new catalog path and a new or empty output directory on the recovery destination.

```sh
necrofs timeline --source copy.img --csv
necrofs scan --source copy.img --catalog /recovery/case.sqlite --json
necrofs dump --source copy.img --catalog /recovery/case.sqlite --target /recovery/output
```

When the journal no longer identifies a file, scan also examines orphan maps and unclaimed free blocks. Look under `files_partial/recovered/` for these low-confidence candidates. The manifest records the evidence for suggested names and identifies copies extracted from loose Git objects. [Recovery engines](docs/agent/engines.md)

See `manifest.json` for each file’s status, damaged byte ranges and SHA-256. An independent original hash is the strongest check of recovered content.

## Recover to a new disk image or block device

```sh
necrofs dump --source copy.img --target restored.img --target-kind image --dry-run
necrofs dump --source copy.img --target restored.img --target-kind image
```

The new ext4 filesystem holds the selected recovered files, their metadata and the manifest. Its automatic size follows the recovered data, so a lightly used source can fit on a smaller destination. Use e2fsprogs with tar-enabled `mke2fs` and `debugfs` (tested with 1.47.2). Every file is read back and checked. For an unmounted block target, review the dry run and repeat the exact device path in the erase confirmation. [Block example and working space](docs/agent/workflow.md)

## Agent workflow

Run `necrofs agent-guide` for the embedded manual or `necrofs --agent plan --source copy.img --target restored` for a read-only plan with executable argument arrays. In agent mode, each stdout line is a JSON event. Read the final result and check each recovered file in the manifest. List candidates without creating output with `necrofs filter --source copy.img --filter status:partial`.
