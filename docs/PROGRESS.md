# Progress

## Stage 0 plan

Scope: fixture producer, oracle format and rootless harness. References: SPEC §§4–6, TESTING §§7.1–7.6 and ONDISK.
Gate: commit kernel-generated F1–F4 S1 images; the harness reports the missing implementation.
1. Test for the four before/after pairs and observe the missing fixture failure.
2. Generate 64 MiB images in a private workspace and capture each pre-deletion map and content hash.
3. Decompress read-only copies, validate hashes and compare inspect with dumpe2fs.
4. Record the expected inspect failure, privileged cleanup and compressed size.

### Stage 0 gate passed

Created nine files per variant, unmounted, captured their bytes and maps with debugfs, remounted and deleted using the kernel. All eight 0444 image hashes matched through the harness. The zstd frames total 58,501 bytes. F1/F2 have V3 journal checksums. F3/F4 have no checksum feature. Kernel 6.12.113+deb13-amd64, dumpe2fs 1.47.2. Every mount and loop attachment was released.

```text
cargo test (before fixture production): FileNotFoundError: .../F1/expected.json
scripts/make_fixtures.sh: 140K .../tests/fixtures/images
cargo fmt --check: exit 0 (no output)
cargo clippy --all-targets -- -D warnings: Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.15s
cargo test: F4/deleted: inspect is not implemented
test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.79s
```

The final red test is required by the stage 0 gate. It covers all four pairs and will turn green in stage 1.
