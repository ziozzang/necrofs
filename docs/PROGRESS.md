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

## Stage 1 plan

Scope: errors, CLI, safety and inspect. SPEC §§4.1–4.2, 6.1; ONDISK ext geometry and layout.
Gate: §7.6 passes and inspect JSON agrees with dumpe2fs -h on F1–F4.
1. Retain the stage 0 red oracle and run new output-alias and mounted-loop refusal tests before implementing.
2. Resolve sources and output identities before parsing through a bounded read-only BlockReader.
3. Report geometry, feature flags, mount state, discard and unsupported modes.
4. Run L0/L1/L2, explicit L3, formatting and lint; record actual results.

### Stage 1 gate passed

Before implementation, the safety gate failed with FileNotFoundError and L3 reported expected 20, got 1 (missing binary). After implementation all eight before/deleted images passed geometry and feature comparisons, including SHA-256 immutability. Rootless alias and sidecar tests and the privileged loop gate passed. strace observed O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK on the image. No real device was used in testing.

| | Block bytes | Groups | Descriptor bytes |
|---|---:|---:|---:|
| F1 | 4096 | 1 | 64 |
| F2 | 1024 | 8 | 64 |
| F3 | 4096 | 1 | 32 |
| F4 | 4096 | 1 | 32 |

```text
cargo fmt --check (exit 0, no output)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.13s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.28s
L3 PASS: block node, backing image and mount path; output guards 20; live refusal 22; LIVE_SOURCE; detached.
```

## Stage 2 plan

Scope: superblock, BGDT, inode, dirent, allocation bitmaps and live tree. SPEC §§4.2, 5 and 6.2; ONDISK Ext and inode tables.
Gate: paths and extents for every file in before.img match debugfs stat; hashes read via those extents match.
1. Run a rootless oracle against an optional live-tree inspection and observe rejection before implementation.
2. Decode group tables and bitmaps, extent trees and ext3 indirect maps with range and cycle checks.
3. Walk live directories and stream mapped bytes and holes to SHA-256; report metadata and allocation.
4. Compare both current debugfs output and frozen evidence, repeat immutability and safety gates.

### Stage 2 gate passed

All 36 regular files across the four before images matched current debugfs paths, inode numbers, mappings, allocation marks, timestamps, size and captured content hashes. All read-only image hashes were unchanged. The optional disposable L3 images also passed sparse, unwritten, depth-1 and double-indirect readback. No oracle or committed image changed after stage 0. Decisions D01–D06 and layout evidence are recorded separately. Journal recovery starts at stage 3.

```text
cargo test --test live_tree (before implementation): unexpected argument '--live-tree' found
cargo fmt --check: exit 0 (no output)
cargo clippy --all-targets -- -D warnings:     Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.27s
cargo test: test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.49s
F1: 9 paths, maps, allocation, timestamps and SHA-256 match.
F2: 9 paths, maps, allocation, timestamps and SHA-256 match.
F3: 9 paths, maps, allocation, timestamps and SHA-256 match.
F4: 9 paths, maps, allocation, timestamps and SHA-256 match.
L3 PASS: block node, backing image and mount path; output guards 20; live refusal 22; LIVE_SOURCE; detached.
F1 (ETB0) sparse and large file hashes match
F4 (DIND) sparse and large file hashes match
```

## Stage 3 plan

Recover all pre-deletion maps, sizes and names from S1 F1–F4 (SPEC §§6.2–6.3).
Compare every checked copy and exercise tag formats, wrap, escape, missing commits and corrupt copies.
Run the CLI gates before implementation, index the full journal, then reconstruct inode and directory history.
Run formatting, Clippy and all rootless tests before publishing.

Stage 3 passed. All 36 paths, sizes and pre-deletion mappings matched the frozen oracle. Every one of the 40 V3 data checksums matched. All 15 synthetic rings passed. D07–D08 document format and trust decisions.

```text
cargo test --test journal (red): error: unrecognized subcommand 'journal'
cargo fmt --check: exit 0 (no output)
cargo clippy --all-targets -- -D warnings:
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 2.91s
cargo test:
F1: 9 historical files, 18 journal copies checked.
F2: 9 historical files, 22 journal copies checked.
F3: 9 historical files, 16 journal copies checked.
F4: 9 historical files, 16 journal copies checked.
Synthetic rings: five tag layouts, wrap, escape, missing commit and checksum mismatch.
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.98s
```

## Stage 4 plan

Gate on S1, S4, S6 and S8 with zero false successes (SPEC §§5, 6.2, 6.8–6.9).
Freeze crash, removed-directory and reused-inode images from isolated kernel runs.
Write an end-to-end catalog and dump oracle, verify failure, then implement active read-only replay.
Check allocation, file signatures, hashes, output safety, timestamps and source immutability.

Stage 4 passed. S1, S4 and S6 each recovered 9/9 files on every F1–F4 layout. F1/S8 recovered 9/9 historical files and excluded the reused inode's live generation. Across 13 images, all 117 recovered paths, SHA-256 values and mtimes matched, all source hashes were unchanged, and no incorrect file was reported ok. Seven blocks were replayed per crash image. Three damaged candidates were all separated with ok=false. The supplemental bitmap test restored both old bitmaps and their matching descriptor so debugfs could validate their checksums before comparing raw and replayed allocation.

The nine additional compressed images total 68,045 bytes (126,546 bytes including stage 0). An independent sudo run generated fresh F1–F4 S1 images and recovered another 36/36 files. A separate 2 KiB Ext4 image recovered a UTF-8 filename and 17,066 bytes. strace showed only O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC for the source. All workspace mounts and loop attachments were released. Decisions D09–D11 cover source binding, confidence and scenarios. Carving, fast-commit replay, full restart checkpoints, performance and fuzz campaigns remain outside this gate.

```text
cargo test --test recovery (red): error: unrecognized subcommand 'scan'
cargo fmt --check: exit 0 (no output)
cargo clippy --all-targets -- -D warnings:
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.44s
cargo test:
Damaged, zeroed and wrong-header files: zero ok; EOF damage range, filters, catalog mismatch and source alias checked.
Dirty home bitmap marks a deleted block in use; committed overlay verifies all nine files.
F1/S1: 9 names, hashes and mtimes match, zero false successes.
F1/S4: 9 names, hashes and mtimes match, zero false successes.
F1/S6: 9 names, hashes and mtimes match, zero false successes.
F2/S1: 9 names, hashes and mtimes match, zero false successes.
F2/S4: 9 names, hashes and mtimes match, zero false successes.
F2/S6: 9 names, hashes and mtimes match, zero false successes.
F3/S1: 9 names, hashes and mtimes match, zero false successes.
F3/S4: 9 names, hashes and mtimes match, zero false successes.
F3/S6: 9 names, hashes and mtimes match, zero false successes.
F4/S1: 9 names, hashes and mtimes match, zero false successes.
F4/S4: 9 names, hashes and mtimes match, zero false successes.
F4/S6: 9 names, hashes and mtimes match, zero false successes.
F1/S8: 9 names, hashes and mtimes match, zero false successes.
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.76s
```

## Safety review after stage 4

Before the fixes, seven policy and geometry tests failed. Deliberately incorrect reports escaped seven checks and all six invalid fixture setups reached the allocation boundary. The corrected guards and test gates passed. The mixed mount modes and stacked device relationships were checked with synthetic kernel records. A private loop exercised real mounts, a read-only bind with an inaccessible backing pathname, dump rejection before catalog creation and recovery to a safe sibling directory.

Formatting, Clippy and all 24 Rust test entries passed. The eight clean images agreed with dumpe2fs. All 117 recovered files across 13 images matched their pre-deletion records. The two live-map gates, 36 files in a newly produced S1 matrix and a 17,066-byte UTF-8 holdout also passed. The working directories had zero remaining mount points and loop attachments.

```text
cargo fmt --check (exit 0)
Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.28s
test result: ok. 15 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
F1/S8: 9 names, hashes and mtimes match, zero false successes.
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.91s
L3 PASS: block node, backing image and mount path; output guards 20; live refusal 22; LIVE_SOURCE; detached.
F4 (DIND) sparse and large file hashes match
Holdout: 2 KiB ext4, UTF-8 path and 17066 original bytes checked.
```

## Disk export gate

The initial image and loop tests failed on the old CLI before implementation. On the new CLI, a 64 MiB source with 2,129,330 recovered bytes produced a 24 MiB ext4 filesystem. Nine SHA-256 hashes, modes, owners, groups and timestamps matched the independent pre-deletion records. A filtered ext3 export also passed using an old-format catalog and a non-UTF-8 output name. A one-byte change in the readback test produced error code 1.

```text
cargo test --locked --test export (before implementation)
error: unexpected argument '--target-kind' found
scripts/test_export_loop.sh (before implementation)
expected 20, got 2
cargo fmt --check (exit 0)
cargo clippy --all-targets -- -D warnings (exit 0)
cargo test --locked --test export
67108864 -> 25165824 bytes; 9 independent hash and inode checks passed
scripts/test_export_loop.sh
PASS: 9 file hashes, missing/mismatched confirmation, insufficient capacity, source overlap, shared and nested loop backing, mounted refusal, detached.
scripts/test_loop_safety.sh
L3 PASS: block node, backing image and mount path; output guards 20; live refusal 22; LIVE_SOURCE; detached.
scripts/test_live_maps.sh
F4 (DIND) sparse and large file hashes match
```

The loop gate used an 8 MiB target for the space refusal and a 32 MiB target for the successful transfer. The initial implementation checked the Ext signature before the block overlap check. The loop gate caught the wrong exit code on a blank backing image, and destination checks now precede source parsing. During streaming conversion the generated manifest became root-owned with mode 0600. The independent mounted readback runs with fixture privileges. All fixture loops and mounts were released.

The full cargo test --locked run passed all 27 Rust test entries, with zero failed or ignored. The directory regression checked 117 files across 13 source images.

## Recovery confidence and source protection

The baseline marked three uncertain files VERIFIED in directory, filesystem-image and loop-device dumps. The repaired manifests put all three in files_partial/ with ok=false. A fourth case erased an inode record in a checksum-failing table copy. Its older readable version also lost verified status. All 117 files in the 13 unchanged reference images still matched the captured names, hashes and modification times.

Before the fixes a shared directory ancestry took 15 visits to search four states, the device inventory missed a whole-disk holder, and the parser accepted one-block groups and an invalid descriptor checksum. The fixture generator entered setup when asked to simulate root. Binary revoke decoding, corrupt revoke records and the same-transaction replay order already behaved as Linux specifies.

Final gate output excerpts follow. The Cargo suite passed 33 tests with zero failures or ignored tests. The loop gates released their mounts and devices.

```text
cargo fmt --check (exit 0)
cargo clippy --locked --all-targets -- -D warnings (exit 0)
cargo test --locked (exit 0)
checksum_lost_inode_identity: UNVERIFIED False
F1/S8: 9 names, hashes and mtimes match, zero false successes.
scripts/test_loop_safety.sh: output guards 20; live refusal 22; LIVE_SOURCE; detached.
scripts/test_export_loop.sh: latest_extent_unreadable: ('UNVERIFIED', False, 'files_partial/study/large.npy')
scripts/test_live_maps.sh: F4 (DIND) sparse and large file hashes match
```

## Third export review

Seven incorrect successes on copies of F3 moved to files_partial in directory, image and private loop output. Five successes on a checksummed image with an interrupted descriptor became zero in all three modes. The pre-fix partition guard accepted both a whole-disk holder and a loop using the whole disk. An exact-image-size staging budget was accepted, a small directory budget refused, and the block writer reopened its output without invalidating the block cache. The fake loop unit test issued statx on three host device paths.

The full Cargo suite passed 42 tests with zero failures or ignored tests. All 117 files on the 13 reference images matched their pre-deletion records. The trace of 26 Rust unit tests found zero host block-node lookups. All three private loop gates passed. A valid NPY value changed without any observable allocation or file-format change still passed the structural checks with a different pre-deletion hash. This is the D10/D20 confidence limit.

```text
cargo fmt --check (exit 0)
cargo clippy --locked --all-targets -- -D warnings (exit 0)
cargo test --locked (exit 0)
unreadable_later_bitmap UNVERIFIED False
invalid_compressed_checksum UNVERIFIED False files_partial/study/compressed.mat
F1/S8: 9 names, hashes and mtimes match, zero false successes.
scripts/test_unit_devices.sh (exit 0)
L3 PASS: block node, backing image and mount path; output guards 20; live refusal 22; LIVE_SOURCE; detached.
F4 (DIND) sparse and large file hashes match
```

## Fourth export review

A private F3 image reproduced a false success for changed MATLAB text after a linked truncate. Directory, image and loop exports now mark that file and the file missing its deletion record unverified. The ordinary linked truncate produced no historical row. The image gate also supplied a stale version 3 catalog. On a disposable read-only partition with major 259, strace recorded successful LOOP_GET_STATUS64 on its parent.

Before the fix the planner accepted a one-byte staging shortfall and a directory size of zero, the partition inventory accepted a pathname without kernel confirmation, and the trace matcher missed /dev/mapper/data. An initial Clippy run reported a collapsible conditional. The final formatting, Clippy, build and full Cargo gates passed (46 tests, zero failed or ignored). The trace gate passed 29 unit tests. All three private loop gates passed and the workspace had zero remaining loop attachments or mounts.

```text
orphan_or_truncate signal.m UNVERIFIED False
F1/S8: 9 names, hashes and mtimes match, zero false successes.
L3 PASS: block node, backing image and mount path; output guards 20; live refusal 22; LIVE_SOURCE; detached.
F4 (DIND) sparse and large file hashes match
```

## Stage 5 plan

1. Freeze image-based gates for partial overwrite, expired journal history and a fragmented depth-one extent tree.
2. Exercise each format correction in SPEC §4.4 before implementing the analyzers.
3. Scan free orphan maps and unclaimed bitmap ranges after journal recovery.
4. Keep inferred maps, file boundaries and names visible as lower-confidence evidence in every export.
5. Run the gates, formatting, Clippy and the full test suite, then record results and limits.

### Stage 5 evidence

The frozen images come from kernel writes on private fixture loops. All recovery commands read detached regular files. Before implementation, S2 already returned the correct damage interval. S3 returned zero candidates. The isolated S7 journal leaf and the ext3 indirect table both yielded zero files matching the original digest. Seven format tests initially failed to build because the analyzer entry point did not exist.

| Gate | Result |
|---|---|
| S2 partial overwrite | The replacement overlaps bytes [1892352, 2088960) of the deleted NumPy array. Its journal candidate was PARTIAL with exactly that interval and ok=false. Removing inode history produced the same interval in the carve and zeros throughout the excluded range. |
| S3 expired history | All four small code files matched their pre-deletion SHA-256, with offset names and no journal candidates or successes. The directory and image manifests agreed. Ordinary and compressed MAT both reported the variable `signal`. |
| S7 depth-one extent tree | The original 12 MiB file matched its hash across five runs. Removing the home leaf preserved named recovery. Isolating its final journal leaf, then its free on-disk leaf, reproduced the hash twice with MAPPED_ORPHAN and ok=false. |
| SPEC §4.4 | Individual tests cover both MAT byte orders, small tags, compressed names and disk lengths, MAT 7.3, HDF5 user blocks and all four superblock versions, opaque NumPy dtypes, UTF-8 boundaries and NUL padding. |
| Additional safety | The surviving ext3 indirect map recovered the original 513-block array. Uninitialized-group scanning excluded backup metadata. A constructed HDF5 user block spanning two 1 KiB Ext blocks exported all expected bytes. Snapshot version 4 and a cached carve mislabeled VERIFIED were both rescanned from the source. |

D26–D28 describe confidence, absolute HDF5 EOF and the S7 leaf selection. The format parsers bound NPY headers to 64 KiB, compressed-name inflation to 4 KiB and text runs to 64 MiB. Inferring adjacency can join unrelated data. The output digest identifies recovered bytes. Original identity requires independent evidence.

The release build scanned an empty 10 GiB sparse ext4 image in 60.79 seconds against a 300-second target, with identical SHA-256 before and after. The timed interval includes source hashing and catalog creation. This measures an empty filesystem on this host.

Final commands and output excerpts follow. The complete Cargo run passed 58 tests with zero failed or ignored. The 13 prior recovery scenarios still matched all 117 original names, digests and modification times. The unit-test syscall trace passed 39 tests without consulting host device nodes. The fixture generator released its private mounts and loops.

```text
cargo fmt --check (exit 0)
cargo clippy --locked --all-targets -- -D warnings (exit 0)
cargo test --locked --no-fail-fast (exit 0)
S2: exact damaged byte intervals [[1892352, 2088960]] ok=false
S3: 4/4 small code files match, binary formats match, zero journal rows or ok
S7: journal inode, isolated journal leaf and free leaf match 5 fragments
ext3: direct prefix and surviving indirect map match original hash
scripts/test_unit_devices.sh: test result: ok. 39 passed; 0 failed; 0 ignored
```

### Stage 5 cross-review fixes

On a detached 64 MiB S2 image, two sparse maps each claimed 40 MiB. The scan kept the journal file and later scripts, catalogued the skipped candidate warning and dumped three different files sharing their first block. A second fixture with 4,100 short scripts stopped at 4,096 inferred candidates. Both source digests stayed unchanged. MAT tests covered short reads, damaged checksums and a good variable preceding a damaged tag.

The two inference sweeps each inspect the first 16 GiB of block addresses. The scanner checks a 180-second deadline between blocks and candidates. Inferred output is limited to the smaller of the filesystem size and 1 GiB, with a separate 1 GiB format-read budget and a 65,536-group metadata limit. MAT v5 inference examines up to 64 MiB per file and expands up to 32 MiB of compressed data. Journal recovery and source hashing are outside these inference limits. Catalog revision 6 recomputes inference from the matching image for older catalogs.

Final gates used regular image files. The Cargo harness reported 64 passed, zero failed and zero ignored across all targets. An initial library-only test invocation found no library target. An intermediate unit build found overlapping mutable borrows (E0499), corrected before the final gates.

```text
cargo fmt --check (exit 0, no output)
cargo clippy --all-targets --locked -- -D warnings (exit 0)
Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.84s
cargo test --locked --no-fail-fast (exit 0)
test inference_limits_preserve_catalog_and_dump ... ok
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 46.45s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.37s

## Stage 6 plan

1. Freeze an overwrite on a private fixture and compare its prior bytes with the independent before-image oracle.
2. Measure exact basenames by original digest on the existing expired-journal corpus.
3. Test supporting objects and ranked naming evidence before implementation.
4. Preserve raw provenance, partial output and source hashes through catalog reopen and dump.
5. Run format, lint, full tests and record measurements and limits.

### Stage 6 evidence

| Gate | Observation |
|---|---|
| S3 name inference | All 9 output payloads matched the independent pre-deletion SHA-256 values. Exact original basename accuracy was 0/9 (0%). For the four small scripts it was 0/4. Two MAT files received the shared variable name `signal.mat`; both proposals were wrong. Seven files retained offset names. No file was reported as verified. |
| S5 overwrite | Shell redirection replaced the live `/study/analyze.py` with a one-line script on a private kernel-mounted fixture. After detaching the loop, scan and dump recovered the original path and all 7,040 prior bytes by their before-image digest. The manifest reports `PREV_VERSION`, `ok=false`. |
| Supporting traces | An independently generated image produced a Git payload identical to a carved script, with the expected object ID and duplicate group. A multi-block blob and an empty blob matched; invalid length and truncated zlib streams produced no objects. The Vim signature yielded a header fragment. Python cache, shell history, MATLAB autosave, internal declaration and script references supplied ranked names. SQLite retained read, write and invocation edges. |
| Source protection | Read-only image hashes matched across scans and dumps. A separate 2 KiB-block holdout recovered the original UTF-8 path and 18,699 matching bytes. The syscall trace showed the image opened with O_RDONLY. Both private fixture loops were released. |

Before implementation the S5 comparison already passed. The S3 gate failed on the missing name hypotheses, and the separate trace gate found only one copy of the script instead of two. The fixed stage 5 image, its expectations and all prior tests were retained.

D29 and D30 record Git decoding limits, the confidence rules and catalog compatibility. The small S3 corpus measures the ambiguity of these particular files. Its four scripts contain repeated commands without filenames. A variable declaration alone suggested the same incorrect basename for two different files.

Final checks used a canonical temporary directory under the work folder. An intermediate run with a literal `..` in TMPDIR failed the synthetic mount-parent test, which constructs its own mount path from TMPDIR. The canonical-path rerun passed the unchanged test and the full suite.

```text
cargo fmt --check (exit 0)
cargo clippy --locked --all-targets -- -D warnings (exit 0)
cargo test --locked --no-fail-fast (exit 0; 60 passed, 0 failed, 0 ignored)
S5: old bytes and name match; replacement is live
S3 exact basenames 0/9
S3 code basenames 0/4, 2 non-fallback proposals across recovered content
scripts/test_unit_devices.sh: test result: ok. 39 passed; 0 failed; 0 ignored
gitleaks protect --staged --redact: no leaks found
```

## Stages 5 and 6 integrated

The initial rebased image regressions both failed. The shared limit kept the scan alive but did not report a Git-specific warning, and level-3 zlib was missed. The final scan keeps four 14 MiB blobs, journal rows and a later script on a 64 MiB fixture. Git probe inflation has its own cumulative limit of the smaller of the filesystem size and 1 GiB. The shared inferred output limit still applies. The level-3 object ID matches the independent hash. Both source digests stayed unchanged. Version 6 catalogs from either branch are recomputed. All 73 Cargo tests passed with zero failures or ignored tests, including the two image cases in a single Cargo test.

```text
cargo fmt --check (exit 0, no output)
cargo clippy --locked --all-targets -- -D warnings (exit 0)
Finished `dev` profile [unoptimized + debuginfo] target(s) in 6.18s
cargo test --locked --no-fail-fast (exit 0)
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.77s
python3 tests/stage6_carve_overlap.py ./target/debug/necrofs -v (exit 0)
Ran 2 tests in 17.498s

OK
```

## Stage 5/6 cross-review

All 74 Cargo tests passed. The private loop test verified mixed journal, Git and Vim output without mounting. An initial collision test used three different physical runs. The final fixture models three paths for the same content to exercise the numbered suffix.

```text
cargo fmt --check (exit 0)
cargo clippy --locked --all-targets -- -D warnings (exit 0)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.49s
cargo test --locked (exit 0)
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.52s
tests/stage6_block.sh (exit 0)
11 candidates written to /dev/loop0
```

## Stage 7 plan

Exercise the timeline, add shared selection expressions and a read-only filter view.
Embed the workflow and expose a machine-readable plan, diagnostics, schemas and final events.
Compare every success against independent image oracles and time an uncached catalog scan on a 10 GiB sparse filesystem.

### Stage 7 acceptance

From main 93f9d15, exercised §§6.3, 6.10 and 7.7 on unmounted regular images. Timeline emits observed deletions in transaction order. Filter, scan and dump share selection predicates. Both editions of the manual are embedded. Plan, doctor, explain and schema support the same NDJSON success and failure contract as recovery commands.

| Gate | Measured result |
|---|---|
| False successes | 0 among 118 files marked ok across 17 images and 141 outputs. Each exported file was hashed independently. Every ok file matched its original path and pre-deletion digest. |
| S1 / S4 / S6, F1–F4 | 36/36 paths and hashes in each scenario. S4 used committed metadata overlays. |
| S2 | PARTIAL, one damage interval [1892352, 2088960) bytes, matching the allocation oracle. |
| S3 content and names | 4/4 small scripts matched by hash. Exact basenames 0/4 for scripts and 0/9 overall. The nine original basenames were absent as byte strings in the entire wrapped image. |
| S5 / S7 / S8 | Prior script version matched. The 12 MiB file matched across five runs. All nine old paths and hashes matched with the reused live generation excluded. |
| Source integrity | SHA-256 unchanged on 17/17 matrix inputs, both name-comparison images and the performance image. strace observed seven source opens across eight commands, all O_RDONLY. Doctor used metadata only. |
| Performance | 24.91 seconds for a fresh release scan of 10 GiB (73,678,848 allocated bytes), including two source hashes, free-space discovery and catalog publication. One known script matched, no warnings. OS caches were left in place. |
| S3 with additional evidence | Two independently named scripts on separate disposable test copies. Exact basenames rose from 0/2 without a list to 2/2 with matching GNU SHA-256 records. Both remained unverified. |
| Agent interface | All S1 plan argv executed directly, 9/9 paths and hashes matched. Checked 13 help snapshots, command examples in both manuals, and explanations for exit, status and event codes. All seven schemas passed independent Draft 2020-12 validation on reports and protocol samples. |

See TESTING for the repeatable matrix and timing commands. Directory export with a pre-deletion digest remains the reference for the measured false-success rate. Sources without independent content evidence retain the limits in agent/status.md.

Command output tails. The full run passed 78 tests with zero failures or ignored tests.

```text
cargo fmt --check: exit 0 (no output)
cargo clippy --locked --all-targets -- -D warnings
Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.14s
cargo test --locked
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.52s
```

## Stage 7 cross-review

The acceptance suite now runs from cargo test and checks all 141 outputs from 17 fixed images, including the complete but unverified previous script and all carved rows. A trial assertion that every previous version was UNVERIFIED failed on four wholly damaged versions. The final fixture assertions check the complete script separately and require PARTIAL with the exact whole-file damage interval for the other rows. The CRLF cache migration regression also failed against the pre-migration binary. Catalog version 10 rescans older source-bound records.

The 118 successful rows matched original paths and independent hashes. The 23 other rows had no success flag. Dedicated regular-file and private unmounted loop tests exercised source alias and capacity refusal, exact block confirmation, staged output readback, and digest mismatch before publication. All seven report schemas passed validation. Both 10 GiB layouts passed with a 512 MiB address-space limit. See RESULT.md for timings.

```text
cargo fmt --check  (exit 0)
cargo clippy --locked --all-targets -- -D warnings
Finished `dev` profile [unoptimized + debuginfo] target(s) in 1m 08s
cargo test --locked
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.44s
81 passed, 0 failed, 0 ignored (all test binaries combined)
```

## Stage 8 name recovery

Paired scans of the same unmounted images counted exact basenames after hashing each exported file. Bulk deletions improved from 0/48 to 32/48, a removed tree from 0/36 to 34/36, numbered siblings from 0/48 to 24/48, and a hidden journal entry from 8/9 to 9/9. Original S3 retained all four script bodies and zero basenames. A deliberately obsolete source header produced one wrong estimate and zero success claims. The 17-image matrix retained 118 correct successes in 141 outputs. Source hashes matched throughout.

The unmounted private-loop export and unit device trace passed. The sparse and dense 10 GiB scans finished in 28.4 s and 58.6 s with the 512 MiB address-space limit. The release test run passed 83 tests across all binaries.

83 passed, 0 failed, 0 ignored across all test binaries.

```text
cargo fmt --check  (exit 0)
cargo clippy --locked --all-targets -- -D warnings
Finished `dev` profile [unoptimized + debuginfo] target(s) in 3.52s
cargo test --locked
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 3.19s
```

## Stage 8 reuse and name conflicts

All nine kernel-unlinked F1 files had zero size and empty block maps in the home inode. All nine paths and content hashes matched the oracle. The controlled reuse case preserved both contradictory names as evidence and kept the fallback path. An early test setup overwrote the residual entry with its next insertion. Creating the control file before the deletion preserved both clues.

```text
cargo fmt --check (exit 0)
cargo clippy --locked --all-targets -- -D warnings
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.80s
cargo test --locked
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.44s
87 passed, 0 failed, 0 ignored (all test binaries combined)
```

## Stage 10 — NPY timestamps and durations

Three time arrays carved from a private image matched their original bytes. Four malformed descriptors yielded no NPY candidates. Reopening a version 13 catalog recovered the missing rows from the digest-matched image.

```text
cargo fmt --check (exit 0)
cargo clippy --locked --all-targets -- -D warnings
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 9.91s
cargo test --locked --test stage10
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 8.49s
cargo test --locked
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 5.56s
89 passed, 0 failed, 0 ignored (all test binaries combined)
```

## Stage 11 — read-only device selection and directory timestamps

Linux users can select a USB disk or partition by passing a path from `devices --usb` to `--source`. Discovery uses sysfs and device-node metadata. The Linux input implementation rechecks identity at open and exposes only positional reads. macOS and Windows compile a placeholder that returns an unsupported error. Neither platform has native device discovery or recovery yet.

For SPEC §6.9, directory recovery applies the inode's fractional modification time. The recovery gate compared 117 files in 13 images with independent pre-deletion debugfs timestamps and SHA-256 values, including short inodes without fractional seconds.

```text
cargo fmt --check (exit 0)
cargo clippy --locked --all-targets -- -D warnings
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 3.21s
cargo test --locked
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 3.10s
91 passed, 0 failed, 0 ignored across all test binaries
scripts/test_device_input.sh
PASS: listed read-only loop selected and inspected; detached; backing SHA-256 unchanged.
cargo check --locked --bin necrofs --target aarch64-apple-darwin --target x86_64-pc-windows-msvc
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 1.12s
```

## 마운트하지 않은 원본의 빠른 복구 추정

64 MiB 시험 이미지에서 빠른 스캔이 이름이 남은 파일 9개(2,129,330바이트)를 0.077초에 찾았다. 새 전수 카탈로그를 만드는 실행은 3.086초였다. 재생 전후의 할당 기록이 다른 이미지에서는 빠른 스캔에서 9개 모두 손상 의심으로 나왔고 전수 스캔에서 9개 모두 검증됐다. 저널 흔적이 사라진 별도 이미지에서는 빠른 스캔 0개, 전수 스캔 9개였다. 시험에 실제 장치를 사용하지 않았다.

| 검사 | 결과 |
|---|---|
| 수정 전 전체 시험 | 90개 통과, 1개 실패, 306.84초 |
| 수정 후 전체 시험 | 92개 통과, 1개 실패, 320.63초 |
| 마운트 기록, 저널 재생 전후 비교, 카탈로그 격리, 해시 두 번과 진행 출력 | 통과 |
| 형식 검사와 Clippy 경고 검사 | 통과 |

전후 모두 동일한 기존 시험에서 실행 환경이 시스템 호출 추적을 거부했다. 별도 시험에서는 잘못된 해시를 주자 되읽기 불일치가 검출되고 최종 출력 디렉터리가 생성되지 않았다.

```text
cargo fmt --check (exit 0)
cargo clippy --all-targets -- -D warnings
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 1.00s
cargo test --workspace --no-fail-fast (exit 101)
strace: test_ptrace_get_syscall_info: PTRACE_TRACEME: Operation not permitted
test dump_rejects_unsafe_targets_and_checks_written_bytes ... FAILED
error: 1 target failed:
    `--test stage7`
```

## Raw disks on Linux, macOS and Windows

necrofs now reads an unmounted disk byte by byte on all three systems. Regions are found in the disk's own partition table or by Ext superblocks, chosen with `--partition` or `--offset`, and everything that depends on the operating system sits behind one module. Decisions D36 to D47. What was run where is in docs/PLATFORMS.md.

Measured on the Linux development machine. Nothing was run on macOS or Windows, and no real device under /dev was opened.

| Check | Result |
|---|---|
| Existing suite after the change (`cargo test --locked --no-fail-fast`) | 145 passed, 0 failed, 0 ignored across 18 test binaries. The help snapshots were updated for the new options. The system-call tracing test also passed in this run |
| Unit tests (`cargo test --bin necrofs`) | 105 passed |
| `cargo test --test portable` | 8 passed: a GPT disk image (regions, inspect, quick and full scan, filter, timeline, journal, plan, doctor, folder dump), an MBR logical partition, a disk whose table was wiped, a filesystem that lost its first megabyte, same-disk judgment. 9 of 9 recovered files matched their recorded SHA-256 in every dump |
| No kernel Ext, no Ext tools | In a private mount namespace with no Ext in /proc/filesystems, no kernel modules and an empty /usr/sbin, the folder dump gave the same 9 hashes. Image output there ended with exit 20 and named mke2fs |
| Lints | `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings` clean for x86_64-unknown-linux-gnu, x86_64-pc-windows-gnu and aarch64-apple-darwin |
| Builds | Linux glibc, Linux static musl (one recovery was run with it), Windows x86_64 gnu (linked). macOS was type-checked only |
| Device list on this machine | one NVMe disk and one USB disk, listed as nvme and as usb, external, `removable` 0. Not opened |
| Release sizes with SQLite compiled in | Linux 5,619,664 bytes, static 5,687,504 bytes, Windows 7,320,689 bytes |

Found while testing: the journal of the 1 KiB-block fixture holds copies of the primary superblock, which made a second filesystem appear inside the first when no partition table exists. Such copies are now ignored, with a test.

Not done here: running anything on macOS or Windows, reading a real USB disk, measuring speed, the GitHub workflow and the attach and unplug scripts (never executed), continuing a scan after a reconnect, tar output.

```text
cargo fmt --check (exit 0)
cargo clippy --locked --all-targets -- -D warnings (exit 0, no output, three targets)
cargo test --locked --bin necrofs
test result: ok. 105 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
cargo test --locked --test portable
test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
cargo test --locked --no-fail-fast
test result: ok. 105 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
145 passed, 0 failed, 0 ignored (18 test binaries combined, including the 8 portable tests)
```
