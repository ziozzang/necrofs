# necrofs

A Linux tool under development for recovering deleted Ext3/Ext4 files with their names from the JBD2 journal. [한국어](README.ko.md)

Run `cargo test` with Rust, Python 3, zstd and e2fsprogs installed. Ordinary tests decompress copies of the committed images and read them without root. [Stage evidence](docs/PROGRESS.md) · [Specification](docs/SPEC.md) · [Testing](docs/TESTING.md) · [Original review in translation](docs/design/necrofs-v0.2-review.md)

Build with `cargo build --release`. Use `necrofs inspect --source copy.img --json` to inspect an unmounted image. For the privileged loop-only safety gate, run `cargo build && scripts/test_loop_safety.sh`. [Command guide](docs/agent/workflow.md)

Use `necrofs inspect --source before.img --live-tree --json` for the current paths, block maps and hashes. Deleted-file journal reconstruction starts in stage 3.
