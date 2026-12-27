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

## Reading raw disks, the read-only exception, quick and full scans, resuming

The engine follows the direction the user set anew: reading an unmounted disk directly is the default, and a target is disk + first byte + length. Nothing was checked with real devices, real mounts or real USB hardware. Tests use the fixed images, whole-disk images built by the tests, fabricated mountinfo and sysfs text, and a simulated reader.

| Item | What was checked |
|---|---|
| PR #4 defect 1 | On a crash image with stale home metadata the quick scan reported four of nine files, all damaged. Quick and full scans now both verify nine. Before the fix `tests/scan_modes.py` failed at its `metadata_view` assertion. |
| PR #4 defect 2 | An image without deletions showed "4 candidates, 100% damaged". Deleted files (0) and earlier versions (4) are now counted apart and the full scan is named. |
| Existing results | Full-scan catalogs of all 21 fixture images (candidate records, warnings, row counts per table) equal the PR #4 build. |
| Disk ranges | On MBR, GPT and broken-table disk images, scan, journal, timeline, inspect and filter of each of two partitions equal the partition image; so does the source hash. Nine files recovered through a range match the oracle hashes. All 588 disk reads seen by strace stayed inside the range. A catalog for another range is refused. |
| Read-only exception | A read-only filesystem is accepted with `READ_ONLY_MOUNT`. A writable one, a read-only view only (bind), a damaged record and a filesystem active only in another namespace end with exit 22 and where, why and what to do. Becoming writable or getting mounted during the run ends with 22 and no result; changed superblock bytes end with 1. |
| Other parts of the same disk | A writable sibling partition is accepted with a warning only when it cannot overlap the range. Touching ranges do not overlap. An unknown position is refused. |
| Resuming | Two images with eight block groups, interrupted in six ways (boundary 1, 5, 9, 13, three times in a row, twice in a row) and continued, give the catalog of a single run. Progress for other bytes, another range or a foreign file is left alone and the scan stops. |
| Backup metadata | Primary superblock erased: nine files verified from the backup in group 1. Descriptor table overwritten: nine files with correct contents from the backup table and no success mark. All copies erased: exit 1. One expectation of an existing test (`stage5_limits`, F2) changed because the backup is now used (D55). |
| Read errors and removal | Simulated device: three attempts per sector before recording, neighbours merged into one range, nothing recorded when the second attempt reads, a slow device gives the same result. A removed device ends with `SOURCE_DETACHED` and no bad-sector record. |
| Robustness (TESTING 7.5) | 100 non-empty blocks of four fixed images were inverted one at a time under the quick scan (20 of them also under the free-space search) with no panic. |
| Cross checks | `cargo check --target x86_64-pc-windows-gnu` and `aarch64-apple-darwin` pass. On those targets only the error type and the safety layer (decision types, read window, read pacing) are compiled. |

### Still open in the specification

| Item | State |
|---|---|
| 6.8 resuming by block group | done here |
| 7.5 one hundred flipped blocks | done here (fixed seed, no extra library) |
| `--partition <n>` and partition tables (`src/disk/`) | done since, see the merge below |
| macOS and Windows device reading, device list, in-use detection | done since, see the merge below |
| The screen (`ui`) | done since, see the two-panel screen below |
| 7.5 cargo-fuzz targets | open |
| Plugin runner | open (separate scope since D32) |
| fast_commit contents, bigalloc, meta_bg, inline_data, external journal, encryption | detected and warned only (deferred by the specification) |
| L3 tests with real loops and mounts (`scripts/test_loop_safety.sh` and others) | adapted to the new decision, not run because they need sudo |
| Separate read and parse threads for the free-space search; never reading a place twice | open. The two full hashes use a reading thread and the journal is read in large pieces. The orphan-map search and the free-block search still each read free space |
| Recognising the same disk by serial number or model; noticing a reconnect | open. Sameness is decided by full hash and range only |

```text
cargo fmt --check (exit 0, no output)
cargo clippy --all-targets -- -D warnings
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.05s
cargo test --locked --no-fail-fast (exit 0)
test result: ok. 76 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 181.52s
109 passed, 0 failed, 0 ignored (all test binaries combined)
cargo check --target x86_64-pc-windows-gnu
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.06s
cargo check --target aarch64-apple-darwin
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.08s
```

### Measurements on large images

The PR #4 build and the new build, both optimized, on regular image files on the same machine (a busy shared host; times vary by about 20%). Not measured on a real USB device.

| Image | Build | Scan | Seconds | Read (GiB) | Read calls | Peak memory (MiB) |
|---|---|---|---:|---:|---:|---:|
| 10 GiB sparse ext4 | PR #4 | full | 33.1 | 39.55 | 57,242 | 6 |
| 10 GiB sparse ext4 | new | full | 26.4 | 20.07 | 13,479 | 27 |
| 4 GiB filled (0xFF) ext4 | PR #4 | full | 11.9 | 15.77 | 32,738 | 6 |
| 4 GiB filled (0xFF) ext4 | new | full | 10.9 | 15.78 | 14,605 | 17 |
| 4 GiB filled ext4 | PR #4 | quick | 0.10 | 0.06 | 16,448 | 4 |
| 4 GiB filled ext4 | new | quick | 0.05 | 0.00 | 5 | 6 |

A full scan passes over the source four times (first hash, orphan-map search, free-block search, last hash). During the first hash the new build marks blocks the searches cannot act on (first 128 bytes zero, no HDF5 signature) and does not read stretches of only such blocks again. On an empty disk that halves the bytes read; free space filled with non-zero bytes is unchanged. Memory grew by the read-ahead buffers of the reading thread (at most 4 MiB times 6) and the one-bit-per-block map. The repository's 10 GiB performance test (`tests/stage7_performance.py`, 512 MiB address-space limit) passed in 16.3 s.

A full scan of the 4 GiB image was killed with SIGKILL at 45% and 60% of its run time and the same command was run again. Both runs continued (`resumed: true`), produced the catalog of a single run and removed the progress file.

```text
cargo fmt --check (exit 0, no output)
cargo clippy --all-targets -- -D warnings
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.07s
cargo test --locked --no-fail-fast (exit 0)
test result: ok. 77 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 143.12s
110 passed, 0 failed, 0 ignored (all test binaries combined)
```

## Merge: the portable layer and the scan engine in one program

The two branches that both started from `c92de3b` were merged: the portable layer (disk regions, Linux, macOS and Windows) is the base and the scan engine (quick and full scans, resuming, backup metadata, the read-only exception) sits on it. Decisions D60 to D71; the engine's D35 to D46 became D48 to D59. Everything below was run on the Linux development machine. Nothing was run on macOS or Windows, and no real device under /dev was opened.

| What | Result |
|---|---|
| One way to open a source | `disk::Selection::open`. The engine's `Window`, `Span`, `resolve_span`, `open_span` and `open_reader` are gone. `--offset` and `--length` keep their names and meaning; `--partition` works with every engine command. |
| One in-use rule on three systems | `safety::access`. The Linux, macOS and Windows guards each fill a `Vec<Use>`. The macOS and Windows steps from system facts to uses are tested here with made-up registry, mount and volume facts (`safety/platform/macos/rules.rs`, `windows/rules.rs`). |
| One "device gone" error | `Gone`, exit 23, SOURCE_GONE. Error code and "is it still there" are both checked on all three systems. |
| Resume with disk identity | A test cuts a scan, then changes the first megabyte, the size, and one byte beyond the sample: the first two stop as "a different disk", the third as "source bytes are different", and the unchanged disk continues to the same catalog. |
| A filesystem found without its primary superblock | `tests/portable.rs`: on a table-less disk image with the primary superblock erased, `devices --source` hands out `--offset` and `--length`, and inspect, quick scan and dump recover all nine files with matching SHA-256 through the backup in group 1. With the whole first megabyte gone the filesystem is found and inspected, and the scan ends with an error. |
| doctor | Exit 0 with `ready: false` and the reason for a source mounted read-write (unit test with a fabricated mount table). |
| Free-space limits | `--max-inferred-files`, `--max-inferred-bytes`. A unit test reaches a limit of 3, sees the announcement once, is refused a higher limit on the same catalog, gets all files with another catalog, and continues an interrupted scan only with its own limit. |
| Device names | New tests for `nvme0n1p1`, `mmcblk0p1`, `mmcblk0boot0`, alias links, `disk4`/`rdisk4`/`disk4s2`, `E:`, `\\.\E:`, `\\?\Volume{GUID}\`, volumes on several disks, offline disks and gaps in disk numbers. The table in docs/PLATFORMS.md says for each case that no real machine was used. |
| Found while merging | A superblock copy kept in a journal passed as a confirmed one-group filesystem at a wrong offset. It is now listed as unconfirmed (D70). |

```
cargo fmt --check                                              (exit 0)
cargo clippy --locked --all-targets -- -D warnings             x86_64-unknown-linux-gnu, x86_64-pc-windows-gnu, aarch64-apple-darwin: Finished, no warnings (exit 0 each)
cargo test --locked --no-fail-fast                             the last whole run (19 test programs) passed all but one check, which was then fixed; the programs touched by the fix were run again and pass: unit tests 143 passed, portable 8 passed, scan_modes 1 passed, export 2 passed. A whole run on the final tree is recorded below when it has finished.
```

Open after this merge: nothing has run on a Mac or on Windows; the GitHub workflow has not been run; speed was not measured again; a filesystem made with a non-default group size and found only by its backups cannot be read; the screens are another branch.

## Two-panel screen (SPEC §6.12)

`necrofs tui` goes from the choice of a disk or image to recovered files. The pseudo-terminal test assembles a 140 MiB GPT disk from two fixture filesystems, chooses the second partition, scans quickly and fully, marks, previews, follows the evidence and recovers two files whose SHA-256 match the deletion oracle. The disk image has the same hash before and after.

| Gate | Result |
|---|---|
| Whole-disk images: GPT, MBR with a logical partition, both with the tables destroyed | passed |
| Recovery run once in English and once in Korean gives identical folders, manifest included | passed |
| Stop during a scan, SIGTERM during a scan, forced crash: terminal restored, nothing left behind | passed |
| Disk removed during a scan, a different disk plugged in, the same contents under a new name (played by image files) | passed |
| Every screen and dialog at 80×24 in both languages without cut wording | passed |
| 100,000 candidates: fewer than 80 rows formatted per drawing | passed |
| Earlier commands compared with the previous binary on four images | same output except the new entry in the command list |
| Screen code type-checked for x86_64-pc-windows-gnu and aarch64-apple-darwin with stand-ins for modules that are still Linux-only | passed |
| Running on macOS or Windows, real disks, real USB unplugging | not done |

```text
cargo fmt --check (exit 0)
cargo clippy --all-targets -- -D warnings
    Finished `dev` profile [unoptimized + debuginfo] target(s)
cargo test --no-fail-fast
167 passed, 0 failed, 0 ignored (all test binaries combined)
```

## 0.3.0: the screen, the machines of GitHub and the downloads

The two-panel screen was merged onto the program above, together with the correction of the macOS unplug test that made the GitHub workflow pass on Linux, macOS and Windows (commit `92d903a`, before the merge). Decisions D80 to D94. Run on the Linux development machine:

| Check | Result |
|---|---|
| `cargo fmt --check` | exit 0 |
| `cargo clippy --locked --all-targets -- -D warnings` for x86_64-unknown-linux-gnu, x86_64-pc-windows-gnu, aarch64-apple-darwin | exit 0 each, no warnings |
| `cargo test --locked --no-fail-fast` | 239 tests in 20 programs, 0 ignored. 238 passed. One screen test waited for a file name that a long temporary path had broken over two lines. The test now reads the file instead, and all 7 screen tests pass. The final whole run is at the end of this section |
| The screen on whole-disk images, English and Korean | passed; the README pictures were taken from the program on such an image |

Corrected on the way: offsets listed for a Windows drive letter were counted from the wrong place (D92); doctor gave up when the working directory lay on the source's disk (D93).

New tests for GitHub's machines, written and not run yet: a disk without a partition table and primary superblock, a scan that goes on after the disk was taken away, the system disk judged to be in use, and the screen on macOS.

The final whole run:

```text
cargo fmt --check                                     exit 0
cargo clippy --locked --all-targets -- -D warnings    exit 0 for all three targets
cargo check --target aarch64-unknown-linux-musl       exit 0
cargo test --locked --no-fail-fast                    exit 0: 20 programs, 239 passed, 0 failed, 0 ignored
cargo test --release --target x86_64-unknown-linux-musl --test portable    8 passed (the build that is packed)
```

### First run on GitHub's machines, and corrections

Commit `a416cc9`. Windows passed everything, among it `C:` judged to be in use under each of its names, the disk without a partition table, and a scan that went on after its disk was taken away. Linux and macOS passed their device tests, macOS in one run of two. Four things failed and were corrected:

| Failure | Cause | Correction |
|---|---|---|
| Three of seven screen tests, macOS | the test named its language with `LANG`; the system's language comes first there | `LC_ALL`. All seven passed three times in a row on a physical Mac whose language is Korean |
| Reads traced by `tests/scan_modes.py`, Linux | strace pads the process number to five columns, and GitHub's numbers have four digits | the number and any spaces after it are dropped; checked with numbers of one to seven digits |
| Packing for ARM Linux | neither bwrap nor strace on that machine | installed as in the test job |
| Unplugging, macOS, one run of two: exit code 1, expected 23 | a disk on its way out answers EBUSY for about 3 ms (D95) | asked again until the answer settles. On a physical Mac with a virtual disk: 4 of 12 runs failed before, 0 of 40 after |

```text
cargo fmt --check                                     exit 0
cargo clippy --locked --all-targets -- -D warnings    exit 0 for all three targets, and on a physical Mac
cargo test --locked --no-fail-fast                    exit 0: 20 programs, 241 passed, 0 failed, 0 ignored
on a physical Mac: unit tests 153 passed (4 need Linux tools), portable 7 passed, screen 7 passed
```

## FAT and exFAT

exFAT, FAT32, FAT16 and FAT12 are read by the new `src/fs_fat` (SPEC 6.13, D97 to D106). Every image is built by the tests; no tool, mount or device was used. Deleted files are never VERIFIED. Checked on the Linux development machine:

```text
cargo fmt --check                                     exit 0
cargo clippy --all-targets -- -D warnings             exit 0
cargo test                                            exit 0: 21 programs, 263 passed, 0 failed, 0 ignored
  of them new: fs_fat:: 19 (490 randomly damaged images, a whole-volume FAT cycle), tui 1, tests/fat.rs 2
cargo check --locked --all-targets --target x86_64-pc-windows-gnu        exit 0
cargo check/clippy --all-targets --target x86_64-apple-darwin, aarch64-apple-darwin, x86_64-pc-windows-msvc
                                                      exit 0 (SQLite's bundled C file replaced by an empty object: no C headers for those systems here)
cargo check --target x86_64-unknown-linux-musl --bin necrofs --test fat  exit 0
cargo check --all-targets --target x86_64-unknown-linux-musl            fails in tests/tui.rs (ioctl argument type), unchanged by this work
```

Not done: a volume written by Windows, macOS, a camera, mkfs.fat or mkexfatfs; anything on macOS or Windows beyond compiling.

## HFS+, HFSX and APFS

macOS disks (HFS+, HFSX with journal recovery, and APFS containers/volumes with snapshots, checkpoints, leftover B-tree nodes, clones, `com.apple.decmpfs` zlib/LZVN/LZFSE decompression, non-macOS NFD→NFC normalization, and honest encrypted-volume refusal) are read by the new `src/fs_mac` (SPEC 6.14, D108 to D113). Apple's BSD-3-Clause LZFSE license notice is in `docs/licenses/lzfse.txt`; non-macOS NFD→NFC uses `unicode-normalization`. Every image is built in Rust test code; no disk tool, mount, or device was used.

Initial test run failures resolved before final gate:
- `tests/mac.rs` passed `--where` instead of `--filter` to `necrofs filter` (fixed).
- `src/fs_mac/hfs/volume.rs::build_plans` compared a live hard-link proxy's empty forks against the private inode target's forks, flagging an unchanged hard link as `PREV_VERSION`/`PARTIAL` (fixed by resolving the live hard link target first).
- Earlier unit-test issues (bounded sizes/extents after random corruption caused a 60s timeout; `decode_lzfse_v1` header length and FSE table construction; clippy lints under Rust 1.100) were also fixed prior to the final run.

Final gates on the Linux development machine:

```text
cargo fmt --check                                       exit 0
cargo clippy --locked --all-targets -- -D warnings      exit 0 (0 warnings)
cargo test --locked --no-fail-fast                      exit 0: 22 programs, 279 passed, 0 failed, 0 ignored
  new: fs_mac:: 5 (including 200 random-corruption rounds), tests/mac.rs 2
scripts/third_party_licenses.py (all 5 release targets) exit 0
  x86_64-unknown-linux-musl:  94 components, 88 license texts
  aarch64-unknown-linux-musl: 94 components, 88 license texts
  aarch64-apple-darwin:       96 components, 91 license texts
  x86_64-apple-darwin:        96 components, 91 license texts
  x86_64-pc-windows-msvc:     88 components, 80 license texts
cargo check --locked --all-targets --target x86_64-pc-windows-gnu              exit 0 (1 pre-existing unused-import warning in src/update.rs:948)
cargo check --locked --target x86_64-unknown-linux-musl --bin necrofs --test mac  exit 0
cargo check --locked --target aarch64-unknown-linux-musl --bin necrofs         fails in cc-rs (no aarch64-linux-musl-gcc installed)
cargo check --locked --target {aarch64,x86_64}-apple-darwin --bin necrofs      fails in ring/cc-rs (no Darwin C toolchain installed)
cargo check --locked --target x86_64-pc-windows-msvc --bin necrofs             fails in ring/cc-rs (no lib.exe / MSVC toolchain installed)
```

Not done: volumes written by macOS (`hdiutil`, `newfs_hfs`, `newfs_apfs`), real `libcompression`-encoded `decmpfs` files, a round-trip encoder test for LZFSE `bvx2` (only `bvx-`, `bvxn`, and `bvx1` have round-trip tests; `bvx2` is implemented from the spec), and running tests natively on macOS or Windows.

## NTFS

NTFS volumes are read by the new `src/fs_ntfs` (SPEC 6.15, D114 to D118) with zero new dependencies and zero GPL source code. Every image is built in Rust code (`tests/common/ntfs.rs`); no `mkntfs`, mount, loop device, sudo, or real device was used. No NTFS candidate is marked Ext-style `VERIFIED`. Checked on the Linux development machine:

```text
cargo fmt --check                                                   exit 0
cargo clippy --locked --all-targets -- -D warnings                  exit 0
cargo test --locked --no-fail-fast                                  exit 0: 22 programs, 281 passed, 0 failed, 0 ignored
  new: fs_ntfs:: 10 (incl. 300 randomly damaged images & sector wipes under 60s), tui::tests::an_ntfs 1, tests/ntfs.rs 3
python3 scripts/third_party_licenses.py (all 5 release targets)     exit 0
  linux-musl x86_64/aarch64: 94 components, 88 texts
  apple-darwin x86_64/aarch64: 96 components, 91 texts
  windows-msvc x86_64: 88 components, 80 texts
cargo check --locked --target x86_64-pc-windows-gnu                 exit 0 (12.54s)
cargo check --locked --target x86_64-unknown-linux-musl --bin necrofs --test ntfs  exit 0 (9.42s)
cargo check --locked --target aarch64-apple-darwin / x86_64-apple-darwin
                                                                    failed in ring C build (host cc lacks macOS -arch/-mmacosx-version-min SDK)
cargo check --locked --target x86_64-pc-windows-msvc                failed in cc-rs (lib.exe absent on Linux)
```

Not done: volumes formatted by Windows or `mkntfs`; macOS and Windows runtime execution (and macOS/MSVC C compilation on CI runners).

## Virtual disk containers and imaging (`feat/images`)

Read-only virtual disk container adapters (`src/disk/container/`: VHD fixed/dynamic, VHDX fixed/dynamic with CRC-32C, QCOW/QCOW2 v1–v3 with deflate, VMDK `KDMV` sparse/streamOptimized and safe single-extent flat descriptors, VDI fixed/dynamic, and Apple UDIF DMG with raw/zero/zlib/LZFSE via the existing `fs_mac` decoder) wired into `safety::reader::BlockReader::open`, plus `necrofs image create` (`whole_disk`/`partition`, bad-sector retries, resume map, streaming SHA-256, sidecar JSON) and `necrofs image write` (container unpacking on the fly, `SCOPE_MISMATCH`, default `--dry-run`, both write flags required, unconditional `--agent` refusal exit 22, read-back SHA-256 verification). Zero new external crates added.

Earlier failures caught and fixed:
- First `cargo check`: `BlockReader` / `Vmdk` recursion (`Option<Box<Container>>`), `Fat::new(32)` / `deleted_journal_data` test names, 2 dead-code items (`be16`, `SIG_FILE`), 8 clippy items (`as_chunks`, `is_multiple_of`, iterator loop).
- First `tests/imaging.rs`: `image create` without `--partition`/`--offset` called `Selection::open` instead of `Selection::open_all` (returned `REGION_REQUIRED` on whole disks). Fixed.
- First full `cargo test`: `agent::tests::every_manual_command_parses_in_both_languages` tripped on backticked `` `necrofs image create` `` / `` `necrofs image write` `` prose in `docs/agent/{outputs,safety}.{,ko.}md` (removed `necrofs ` prefix); `tests/scan_modes.rs` `strace` check caught `container::detect` reading sector 0 on raw `.img` files when both `--offset` and `--length` were specified (fixed in `Selection::open` via `has_container_extension` fallback to `BlockReader::open_raw`).
- First `x86_64-pc-windows-gnu` check: `tgt.metadata.len()` failed because Windows `Identity` is an enum (fixed to `target_meta.len()`).

Final gate results:
```text
cargo fmt --check                                                   exit 0
cargo clippy --locked --all-targets -- -D warnings                  exit 0
cargo test --locked --no-fail-fast (initial run)                    243/244 unit + 23/24 integration passed (2 failures above)
Re-run after fixes:
  unit (agent manual, disk::container, image)                       6 passed, 0 failed
  integration (scan_modes, containers, imaging, export, portable)   passed, 0 failed
  total across 25 test binaries                                     305 passed, 0 failed, 0 ignored
  new: disk::container:: 3 (incl. 300-round fuzz in 0.23s), image:: 2, tests/containers.rs 4, tests/imaging.rs 2
cargo check --locked --target x86_64-pc-windows-gnu --all-targets   exit 0 (4.75s)
python3 scripts/third_party_licenses.py (all 5 release targets)     exit 0
  linux-musl x86_64/aarch64: 96 components, 90 texts
  apple-darwin x86_64/aarch64: 98 components, 93 texts
  windows-msvc x86_64: 90 components, 82 texts
```

Not done: containers written by QEMU, Hyper-V, VMware, VirtualBox, or `hdiutil`; physical block-device imaging/restoration; macOS and Windows runtime execution.

## v0.7.0 integration (`release/0.7.0`)

Integrated all four v0.7.0 feature bundles (`19A check/fsck`, `19B fs put/mkdir/rm + TUI P`, `19C Pro Forensics + zstd`, `19D E01 & AFF4`), resolved overlapping files cleanly (unifying `image create --split <BYTES>` with `alias = "segment-size"` for both raw split imaging and multi-segment E01 while keeping `--compress none|zst|gzip` and `--compression stored|deflate|snappy|lz4` distinct), bumped version `0.6.0` -> `0.7.0`, refreshed all 7 TUI snapshots, and overhauled `README.md`, `README.ko.md`, `CHANGELOG.md`, `docs/SPEC.{md,ko.md}` (added `§6.20`–`§6.23`, aligned KO `6.10`/`6.11` order), `docs/ONDISK.{md,ko.md}`, `docs/DECISIONS.{md,ko.md}` (`D134`–`D140`), `docs/TESTING.{md,ko.md}`, `docs/PLATFORMS.{md,ko.md}`, and `docs/agent/`.

Verification results (pinned `zstd =0.14.3`, `zstd-sys =2.1.2` BSD-3-Clause):
```text
Conflict markers / markdown links / heading anchors / privacy scan   CLEAN
python3 scripts/third_party_licenses.py (all 5 release targets)      PASS
  x86_64-unknown-linux-musl:   99 components, 92 license texts
  aarch64-unknown-linux-musl:  99 components, 92 license texts
  aarch64-apple-darwin:       101 components, 95 license texts
  x86_64-apple-darwin:        101 components, 95 license texts
  x86_64-pc-windows-msvc:      93 components, 84 license texts
cargo fmt --check                                                    exit 0
cargo clippy --locked --all-targets -- -D warnings (Linux)           exit 0
cargo clippy --locked --target x86_64-pc-windows-gnu --all-targets   exit 0
cargo test --locked --no-fail-fast (run 1)                           33 binaries: 388 passed, 1 failed (0.6.0->0.7.0 TUI snapshots), 0 ignored
  new integration suites:
    tests/check_fsck.rs              11 passed, 0 failed
    tests/fs_write.rs                 5 passed, 0 failed
    tests/forensics_and_compress.rs   3 passed, 0 failed
    tests/forensic_containers.rs      4 passed, 0 failed
  after refreshing 7 src/tui/snapshots/*.snap (0.6.0 -> 0.7.0):
    tui::tests::main_screens_look_as_recorded                        1 passed, 0 failed
  effective total across all 33 test binaries                        389 passed, 0 failed, 0 ignored
```

Not done: physical USB/block devices, Windows/macOS runtime execution, and real-world images generated by EnCase, FTK Imager, `aff4imager`, QEMU, Hyper-V, VMware, VirtualBox, or `hdiutil`.

## v0.8.0 release integration & verification (XFS, Btrfs, F2FS, Rust library crate, S.M.A.R.T., smart clone)

Integrated bundles `20A` (XFS v4/v5 CRC32C), `20B` (Btrfs single-device), `20C` (F2FS), `20E` (S.M.A.R.T. health & hardware identity), and `20F` (smart used-blocks-only imaging & direct clone, preserving `EXT4_BG_BLOCK_UNINIT`), implemented Task `20D` (public Rust library crate `src/lib.rs` + `src/api.rs` + Cargo features `cli`, `tui`, `update`), bumped version `0.7.0` → `0.8.0`, refreshed all 7 `src/tui/snapshots/*.snap`, and updated `README.{md,ko.md}`, `CHANGELOG.md`, and `docs/{SPEC,ONDISK,DECISIONS,TESTING,PROGRESS}.{md,ko.md}` (`D141`–`D146`).

```text
scripts/third_party_licenses.py (all 5 targets):
  x86_64-unknown-linux-musl     99 components, 92 license texts
  aarch64-unknown-linux-musl    99 components, 92 license texts
  aarch64-apple-darwin         101 components, 95 license texts
  x86_64-apple-darwin          101 components, 95 license texts
  x86_64-pc-windows-msvc        93 components, 84 license texts
cargo fmt --check                                                    exit 0
cargo check --locked --no-default-features --lib                     exit 0
cargo clippy --locked --no-default-features --lib -- -D warnings     exit 0
cargo clippy --locked --all-targets -- -D warnings (Linux)           exit 0
cargo clippy --locked --target x86_64-pc-windows-gnu --all-targets   exit 0
cargo test --locked --doc                                            5 passed, 0 failed, 0 ignored
cargo test --locked --no-fail-fast                                   41 suites: 430 passed, 0 failed, 0 ignored
  new integration suites:
    tests/xfs.rs                     3 passed, 0 failed
    tests/btrfs.rs                   2 passed, 0 failed
    tests/f2fs.rs                    3 passed, 0 failed
    tests/lib_api.rs                 2 passed, 0 failed
    tests/smart.rs                   4 passed, 0 failed
    tests/smart_clone.rs             6 passed, 0 failed
    Doc-tests necrofs                5 passed, 0 failed
```

Not done: physical NVMe/SATA/USB drives, Windows/macOS runtime execution, and real-world images generated by `mkfs.xfs`, `mkfs.btrfs`, `mkfs.f2fs`, EnCase, FTK Imager, `aff4imager`, QEMU, Hyper-V, VMware, VirtualBox, or `hdiutil`.

## v0.9.0 release integration & verification (diff, unlock/volmgr, remote & artifacts, NTFS/HFS+ writes, TUI, FFI, fuzz hardening)

Integrated all 7 bundles (`21A`–`21G`) onto `origin/main` (`v0.8.0`), preserving the macOS `src/smart/nvme.rs` `dead_code` lint fix, reconciled `BlockReader` (`ReaderBacking::{Raw, Volume}` + `Backing::{Local, Remote}`), `image::create_inner` (`--out -` + TUI `Progress`), `check_report`, `fs_write` (`BITLOCKER_ENCRYPTED` + `READONLY_CONTAINER`), and `api::diff` (`CollectRequest`), bumped `necrofs`, `necrofs-ffi`, and `python/necrofs` to `0.9.0`, and updated `CHANGELOG.md`, `README.{md,ko.md}`, `docs/{SPEC,ONDISK,DECISIONS,TESTING,PROGRESS}.{md,ko.md}` (`D147`–`D153`), and all 7 `src/tui/snapshots/*.snap`.

```text
conflict markers / privacy grep / markdown links (39 files)          clean (0 broken links/anchors)
scripts/third_party_licenses.py (all 5 release targets)              PASS (zero new external crates)
  x86_64-unknown-linux-musl    99 components, 92 license texts
  aarch64-unknown-linux-musl   99 components, 92 license texts
  aarch64-apple-darwin         101 components, 95 license texts
  x86_64-apple-darwin          101 components, 95 license texts
  x86_64-pc-windows-msvc        93 components, 84 license texts
cargo fmt --all --check                                              exit 0
cargo check --locked --no-default-features --lib                     exit 0
cargo clippy --locked --no-default-features --lib -- -D warnings     exit 0
cargo clippy --locked --workspace --all-targets -- -D warnings       exit 0 (Linux)
cargo clippy --locked --target x86_64-pc-windows-gnu --workspace --all-targets -- -D warnings  exit 0 (Windows)
cargo test --locked --doc                                            5 passed, 0 failed, 0 ignored
cargo test --locked --workspace --no-fail-fast                       51 suites: 499 passed, 0 failed, 0 ignored (after fs_write BITLOCKER_ENCRYPTED guard fix + re-run of fs_write 5/5 and fs_write_ntfs_hfs 4/4)
  v0.9.0 new integration suites:
    tests/diff.rs                    4 passed, 0 failed
    tests/unlock_volmgr.rs          11 passed, 0 failed
    tests/remote_and_artifacts.rs    3 passed, 0 failed
    tests/fs_write_ntfs_hfs.rs       4 passed, 0 failed (includes /usr/bin/ntfsfix -n exit 0)
    tests/fuzz_all.rs               14 passed, 0 failed
    ffi/tests/abi.rs                 7 passed, 0 failed
    ffi/tests/c_smoke.rs             1 passed, 0 failed (C99 static link)
    ffi/tests/python.rs              1 passed, 0 failed (runs 12 Python tests)
cargo build --locked --release --bin necrofs                         exit 0 (necrofs 0.9.0)
```

Not done: physical drives, real OS-formatted XFS/Btrfs/F2FS/NTFS/HFS+/BitLocker/LUKS/mdadm/LVM2 images, Windows/macOS runtime execution, native `chkdsk`/`fsck_hfs` verification, and remote HTTP volume-manager unlocking.
