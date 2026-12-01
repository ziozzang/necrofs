# necrofs working rules


Recover Ext3/Ext4 files in real incidents. The worst defects are source damage and reporting success for incorrect content. Read SPEC (authoritative), ONDISK (verify flagged entries before relabeling), TESTING and PROGRESS (read before work and update afterwards).

1. Open evidence only via safety::reader::BlockReader, O_RDONLY.
2. Do not open real devices or run mount, losetup, mkfs or sudo in ordinary agent work. Use only fixture images for tests.
3. Never change tests, expected.json or fixtures to pass. If the oracle is wrong, stop and document evidence in DECISIONS.
4. No ignored tests, todo!, unimplemented! or empty stubs at stage completion.
5. No unwrap, expect, indexing panic or unchecked arithmetic in parsers. Bound all disk-derived lengths and offsets.
6. Restrict unsafe to documented libc wrappers with SAFETY comments.
7. Emit and record warnings for unsupported features.
8. Justify dependencies in DECISIONS. Read other tools only to understand behavior. Do not copy or transcribe GPL-3.0-only exhume_extfs code, comments or structure definitions. Base layouts on kernel documentation and fixture bytes.
9. Record unclear or conflicting requirements and proceed conservatively.

Finish every task with cargo fmt --check, cargo clippy --all-targets -- -D warnings and cargo test. Append actual output tails and per-gate status, including failures, to PROGRESS. Put disk offsets in fs_ext/layout.rs. Separate Ext little-endian and JBD2 big-endian readers. Document public functions' inputs and errors. Update help and docs/agent with option changes.
