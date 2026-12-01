# necrofs

A Linux tool under development for recovering deleted Ext3/Ext4 files with their names from the JBD2 journal. [한국어](README.ko.md)

Run `cargo test` with Rust, SQLite development headers, pkg-config, Python 3.11+, zstd and e2fsprogs installed. Ordinary tests decompress copies of the committed images and read them without root. [Stage evidence](docs/PROGRESS.md) · [Specification](docs/SPEC.md) · [Testing](docs/TESTING.md) · [Original review in translation](docs/design/necrofs-v0.2-review.md)

Build with `cargo build --release`. Use `necrofs inspect --source copy.img --json` to inspect an unmounted image. For the privileged loop-only safety gate, run `cargo build && scripts/test_loop_safety.sh`. [Command guide](docs/agent/workflow.md)

Use `necrofs inspect --source before.img --live-tree --json` for the current paths, block maps and hashes. Use the journal commands below to recover files from an unmounted image. Choose a new catalog path and a new or empty output directory on the recovery destination.

```sh
necrofs timeline --source copy.img --csv
necrofs scan --source copy.img --catalog /recovery/case.sqlite --json
necrofs dump --source copy.img --catalog /recovery/case.sqlite --target /recovery/output
```

See `manifest.json` for each file’s status, damaged byte ranges and SHA-256. An independent original hash is the strongest check of recovered content.
