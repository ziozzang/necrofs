# necrofs v0.2 — Design review and astra implementation manual

December 1, 2026 · @Jioh

**necrofs, a disk necromancer for Linux.** Recover deleted files by name from the Ext3/Ext4 JBD2 journal. The repository, crate and binary are all called `necrofs`. Replace the old v0.1 name in derived names, including the default `necrofs_*` catalog.

## 1. Summary

v0.1 emphasized signature and heuristic carving. The experiment identified the journal as the main determinant of recovery rate. v0.2 therefore tries journal reconstruction first.

On kernel 6.18 with e2fsprogs 1.47.0, six files were created on a 512 MiB ext4 image and removed by the kernel.

| Observation | Result and consequence |
|---|---|
| Deleted inode extents | Zero entries, size zero, deletion time retained. The inode no longer locates data. |
| Directory entries | Names and inode numbers were zeroed. Tier 2 slack scanning cannot help on this kernel. |
| Journal status | Clean, `s_start=0`, no entries in debugfs logdump. Ordinary tools see an empty journal. |
| Raw journal | Three old transactions remained. Scan the entire journal regardless of its active head. |
| Journal inode tables | Pre-deletion extents and sizes survived, sufficient to locate blocks without names. |
| Journal directories | Names including analyze.py survived. These copies supply names and paths. |
| Assembly | SHA-256 matched for a 5.6 KB Python file and a 200 MB NumPy file. |
| Large NumPy layout | Block zero was at 33280, subsequent runs began at 2129 and 34816. Contiguous carving fails. |

Changes from v0.1 include a full-journal history of inode, directory, extent leaf and bitmap blocks, corrections to source and output guards, corrections to binary layouts and the final text block boundary, four test layers with privileged fixture production, staged astra instructions and gates, and an agent interface with NDJSON, agent-guide, plan, explain and detailed help (§6.10). Sections 4–6 give the journal priority requested by the user.

## 2. Before implementation

The journal is a finite circular log. New writes can displace the metadata needed for recovery before a better tool is ready.

1. Unmount the affected filesystem immediately. For the root filesystem, shut down and boot from different media.
2. If mounting is unavoidable, use `ro,noload`. An ordinary read-only mount can replay the journal onto the disk.
3. Use `blockdev --setro <device>` to block writes at the kernel level.
4. Use ddrescue to image the whole partition onto another physical disk and record SHA-256. Work on an image copy.
5. Check discard mount options, fstrim.timer and the disk's queue/discard_max_bytes. Trimmed SSD blocks contain zeros. Names, sizes and timestamps may survive in journal metadata.
6. Try extundelete --restore-all, ext4magic and photorec on the image while necrofs is being developed.
7. Look for other copies in VS Code or JetBrains local history, notebook checkpoints, git remotes, backups and other machines.

To investigate who deleted files, correlate commit time, inode dtime and uid with auth.log, shell history, auditd and wtmp. The timeline command supports this work.

## 3. What survives deletion

In the default data=ordered mode the journal stores whole metadata blocks. File bytes remain at their original addresses until reuse or TRIM. Recover a block map, check its current allocation, then read the bytes.

| Object | State after deletion | Recovery source |
|---|---|---|
| Data | Bytes survive until reuse or discard | Original blocks |
| Ext4 inode | Empty extent root, zero size, dtime set | Earlier inode table in the journal |
| Ext3 inode | i_block pointers zeroed | Journal inode and surviving indirect blocks (kernel 6.18 experiment) |
| Directory entry | Since 5.13 fields other than rec_len are cleared | Earlier journal directory block |
| Extent leaf at depth ≥1 | Entries cleared | Journal copy |
| Block bitmap | Blocks marked free | Current allocation check |

Kernel commit 6c0912739699 clears ext4_dir_entry2 on removal. Its description notes that journal copies may survive.

mkfs sets journal capacity. The 512 MiB experiment had a 16 MiB journal. Larger volumes have 128 MiB–1 GiB journals depending on e2fsprogs. The default commit interval is five seconds. Creation, resize and deletion record an entire inode-table block (16 inodes per 4 KiB in the experiment). Activity on neighboring inodes can preserve an otherwise untouched file's map. The deletion transaction contains the cleared inode, so select the latest preceding intact version. Subsequent writes overwrite the oldest transactions first.

Carve when there is no journal map. A first block can lie far from the rest of a large file. Carving is most credible for small analysis scripts occupying a few blocks. Large .npy and .mat files usually depend on journal evidence.

## 4. Corrections to v0.1

These corrections take precedence. Experimental observations, documented values and values recalled from memory have different evidence levels. Confirm recalled values against fixtures.

### 4.1 Safety

- A block node's st_dev identifies devtmpfs. Compare its st_rdev with the output's st_dev (recalled, requires L3).
- Treat a regular file with ext magic 0xEF53 at 0x438 as ImageFile. Scanning its host disk would select the wrong source.
- Apply the target guard to catalog, WAL, logs and plugin workspace. A violation exits 20. The default relative necrofs_catalog.sqlite could otherwise write to the source.
- Refuse rw-mounted sources with exit 22 by default. Only explicit --force-live permits a human to proceed. Label the output LIVE_SOURCE.
- On EIO, zero-fill the affected range, record it in bad_ranges and continue.

### 4.2 Ext structures

- s_desc_size is the u16 at 0xFE. Without 64BIT use 32 regardless of the field. The experiment found 64 at 0xFE and s_flags=1 at 0x160.
- Group count is ceil((total_blocks − first_data_block) / blocks_per_group).
- A deleted on-disk inode supplies its number, dtime and uid. Use historical maps for its contents.
- At depth ≥1 each 12-byte ext4_extent_idx has ei_block u32, ei_leaf_lo u32, ei_leaf_hi u16 and a spare u16. Child blocks begin with the same 12-byte header.
- Inode offsets are uid 0x02, atime 0x08, ctime 0x0C, mtime 0x10, dtime 0x14, links_count 0x1A and flags 0x20. EXTENTS is 0x80000 and INLINE_DATA 0x10000000.
- Keep slack scanning as supporting evidence for older kernels. Since 5.13 deletion clears the entry.
- Skip the 12-byte metadata_csum directory tail (ino 0, rec_len 12, type 0xDE) and dx_root/dx_node index structures. A type filter of 1 or 2 is insufficient.

Descriptor offsets and deletion behavior were observed. Confirm the group formula, index and inode layouts, and directory-tail rules with fixtures.

### 4.3 JBD2

Flags are ESCAPE 1, SAME_UUID 2, DELETED 4 and LAST_TAG 8 (kernel documentation). Select tag format from the journal incompat word at 0x28 (§6.2, documentation and experiment). Scan blocks 1 through the end regardless of s_start or s_sequence (experiment). There is no designated directory region. Validate directory structure (§6.2).

### 4.4 Format analyzers

- MAT v5 bytes 126..128 are IM for little endian and MI for big endian. Little-endian bytes at 124..128 are 00 01 49 4D (experiment).
- A nonzero upper half of the first u32 denotes a small element. Its lower half is the type, upper half is the byte count, and the next four bytes hold data (recalled).
- miCOMPRESSED (15) contains its variable name inside zlib. Add flate2, inflate only the first 4 KiB of output to inspect the inner miMATRIX name, and sum compressed nbytes for file length. The experiment gave 128+8+1358=1494.
- A MATLAB 7.3 MAT-file header plus an HDF5 signature at +512 identifies v7.3. Search offsets 0, 512, 1024 and 2048 for standalone HDF5 (documented, needs fixture).
- For eight-byte offsets, proposed HDF5 EOF locations are v0 0x28, v1 0x2C and v2/v3 0x1C. Proposed length is base address + EOF address (recalled, verify).
- Object dtype O and structured list descriptors in NumPy have size_known=false. Classify exact recovery only with journal extents.
- Include bytes before the first NUL in the last text block. End normally only when the remainder of that block is all zero.

### 4.5 CLI

Provide --no-preserve-tree and --no-verify-hash for default-on features. When dump lacks a catalog, scan first. Integration tests use unmounted image files as sources.

## 5. Five recovery engines and evidence fusion

Run engines in confidence order. Merge candidates pointing at the same physical blocks. Later engines do not claim blocks already accounted for.

| Order | Input and output | Confidence |
|---|---|---|
| A, journal inode history | Inode-table copies yield pre-deletion extents, size, times and uid | EXACT_EXTENT |
| B, journal directory history | Directory copies yield inode, name and parent | Tier 1 name |
| C, orphan maps | Free-space or journal extent leaves (0xF30A) and ext3 indirect blocks yield block maps without inodes | MAPPED_ORPHAN |
| D, bitmap-aware carving | Unclaimed free blocks yield NumPy, MAT, HDF5 signatures or text candidates | HIGH_STRUCTURAL or HEURISTIC |
| E, supporting traces | Git objects, Vim swaps, pyc and shell history supply copies or name clues | Depends on trace |

Resolve and guard the source, parse superblock and group descriptors, then index the whole journal by transaction and block. For needs_recovery, overlay the latest committed copies in memory only. Build the current bitmap, live tree and block-to-owner map. Run A and B and join names, then C–E. Check current allocation for every candidate block and first-block consistency with the extension. Combine name evidence and record the catalog.

VERIFIED requires all blocks free and matching content. PARTIAL means some blocks were reallocated. UNVERIFIED means evidence is insufficient. TRIMMED_SUSPECT means all blocks are zero. Dump partial candidates with damaged byte ranges in the manifest. Never report ok for potentially incorrect contents.

## 6. Module specifications

This chapter overrides v0.1 and chapter 4 in case of conflict.

### 6.1 Safety layer

Recognize BlockDevice, ImageFile and MountedPath, preferring an image, then an unmounted device, then a mounted path. BlockReader is the sole source I/O boundary. Open O_RDONLY | O_CLOEXEC. Route target, catalog, WAL, log and plugin workspace through guard::assert_not_on_source(). For an image, detect output on a loop mount of that image. Read sequentially in 1–4 MiB chunks where possible. Inspect reports rw mounts, needs_recovery, discard capability, fast_commit, inline_data, bigalloc, meta_bg, external journal and encryption.

### 6.2 Journal engine (fs_ext/jbd2.rs and journal/)

This is the main determinant of recovery rate. Locate it using inode 8's extent map, then the superblock s_jnl_blocks backup (17 u32 at 0x10C, confirm with fixture), then contiguous runs of block-leading 0xC03B3998 magic.

| Journal superblock, big endian | Meaning |
|---|---|
| 0x0C s_blocksize | Block size |
| 0x10 s_maxlen | Total blocks |
| 0x14 s_first | First log block |
| 0x18 s_sequence | Next expected transaction |
| 0x1C s_start | Start, zero if clean |
| 0x28 s_feature_incompat | REVOKE 1, 64BIT 2, ASYNC_COMMIT 4, CSUM_V2 8, CSUM_V3 0x10, FAST_COMMIT 0x20 |
| 0x30 s_uuid | 16-byte checksum seed input |

V3 tags use four big-endian u32 fields (block number, flags, high block number, checksum). Other 64BIT tags use u32 block number, u16 checksum, u16 flags and u32 high block number (12 bytes). Without either feature omit the high word (8 bytes). Unless SAME_UUID, skip a 16-byte UUID after the tag, usually only after the first tag. Stop at LAST_TAG. Exclude the four-byte descriptor checksum tail for V2/V3. Restore the magic at the start of escaped data blocks. Default ext4 in the experiment had incompat 0x13 and 16-byte tags, mkfs.ext3 had incompat 0x01 and 8-byte tags. Both layouts need fixtures.

Scan every journal block after its superblock. Decode magic, type and sequence. At a descriptor (type 1), associate its next N data blocks with tag home addresses, wrapping at the end to s_first. At a commit (type 2) record the u64 h_commit_sec at 0x30. Record revoke (type 5) count at 0x0C and block list. Apply revokes only to virtual replay, preserving historical versions. Classify unattached plausible inode tables and directories with unknown seq.

An old descriptor can point at data overwritten by a later transaction. For V2/V3, proposed CRC32C seed is crc32c(~0, uuid), followed by big-endian sequence and block content. Compare the full V3 checksum or the lower 16 bits for V2. Add crc32c and validate all fixture copies. Without checksums require a matching commit and no intervening header with a different sequence. Keep failed copies as csum_ok=0 with lower priority.

| Classification | Test and action |
|---|---|
| Inode table | Home block belongs to a group's inode table. Index every inode. Number = group × inodes_per_group + (block − table_start) × (block_size / inode_size) + slot + 1. |
| Bitmap | Match a block or inode bitmap in the BGDT and save allocation history. |
| Directory | A chain fills the block exactly. Each rec_len is divisible by 4 and ≥8+name_len. Check inode range. Save inode, name and type. An initial dot entry identifies the owner. |
| Extent | Magic 0xF30A, eh_max=(block_size−12)/12. Store entries for C. |
| Ext3 indirect | An array of u32 pointers. Nonzero values are in range and mostly increase. Store the list. |
| Other | Keep home address and bytes, which might be file data from data=journal. |

Sort inode versions by seq and journal position. Separate generations at inode offset 0x64. Use the most recent regular-file version with a nonempty map. Exclude a live same-generation inode with positive link count and identical extents. A changed map may yield a PREV_VERSION. Record dtime from the cleared version and commit time from its transaction.

At depth ≥1 seek leaves in journal copies, orphan leaves, then current disk. If unavailable, mark EXTENT_TREE_INCOMPLETE and recover known ranges. Unwritten extents (ee_len > 32768) and holes read as zeros. Trim output to i_size. For bigalloc, allocation units are clusters. Detect and warn, with parsing deferred.

Find directory entries within the inode's creation-to-deletion sequence interval. Determine directory ownership from the live and historical block-to-inode maps. Resolve parents through the live tree, then historical directories for deleted parents. Retain all hard-link and rename evidence, choosing the latest name.

FAST_COMMIT incompat 0x20 places a TLV log in the final s_num_fc_blocks (0x54) blocks. It is normally disabled by mkfs. Detect and warn in v0.2. Parsing is deferred.

### 6.3 Timeline output

journal --source S [--json] lists transactions, copies, classification and checksums for debugging and oracle comparisons. timeline --source S [--csv] lists commit time, seq, inode, name, path, uid, size and recovery status. Add --deleted-after, --deleted-before, --uid and --path-prefix to scan, dump and filter, plus expressions such as deleted>=2026-11-28, uid:1000, engine:journal and status:verified.

### 6.4 Engine C

Collect structurally valid 0xF30A leaves from unallocated blocks. Most current leaves are empty after deletion. Prefer populated journal versions. Ext3 indirect blocks survived on disk and in the journal on kernel 6.18. If the first pointer is P, the 12 direct blocks often immediately precede P. Mark such reconstruction MAPPED_ORPHAN. Older kernels may have cleared indirect blocks.

### 6.5 Engine D

Use overlay-adjusted unallocated blocks unclaimed by A–C. Treat BLOCK_UNINIT groups (bg_flags at 0x12, mask 2) as free. Try file starts at block boundaries. Join adjacent text blocks, allowing split UTF-8 characters. Use §4.4 for the end. For NumPy and MAT v5 use header length and check all blocks for allocation and overlap. Assign HIGH_STRUCTURAL when all pass, otherwise PARTIAL. Skip group metadata blocks. Always attach CONTIG_ASSUMED when assuming contiguity. The 200 MB example occupied three runs.

### 6.6 Engine E

Find block-leading zlib headers 78 01, 78 9C or 78 DA. Inflate Git objects with a blob <length> followed by NUL, and use length and SHA-1 to verify. Add the sha1 crate. Recognize b0VIM swap files. D can find several versions left by editor temp-file renames. Group by content hash. pyc, asv and history supply v0.1 Tier 3 clues.

### 6.7 Name evidence (replaces v0.1 §7.1)

| Tier | Evidence | Weight |
|---|---|---|
| 1 | Journal dirent with inode and generation lifetime match | 0.98 |
| 2 | Journal dirent with inode match | 0.85 |
| 3 | Current directory slack on older kernels | 0.80 |
| 4 | pyc, asv, history | 0.75–0.92 |
| 5 | Cross-file I/O graph | 0.65–0.88 |
| 6 | Internal function/variable names or comments | 0.50–0.85 |
| 7 | Offset-based fallback | 0.10 |

### 6.8 Catalog

Extend candidates with engine, status, ino, generation, uid, mtime, deleted_at, deleted_seq, size_exact (0/1), free_block_ratio, damaged_ranges_json and content_sha256. Add journal_tx(seq, first_jblk, commit_time, n_blocks, csum_ok), journal_inode_versions(ino, seq, jblk, generation, mode, uid, size, mtime, ctime, dtime, links, flags, extents_json, csum_ok), and journal_dirents(dir_fs_block, dir_ino, seq, ino, name, file_type). Store per-block-group checkpoints in scan_progress to resume large scans.

### 6.9 Dump

Read extents in logical order up to i_size. Zero-fill holes. Add engine, status, damaged_ranges, deleted_at and original mtime to each manifest entry and restore original file mtime. Send every status other than VERIFIED to files_partial/ instead of files/.

### 6.10 Agent mode

Embed docs/agent/*.md with include_str! in the binary. Agent mode must be deterministic and noninteractive, without colors, prompts, progress bars or TUI. Every result gives next actions and prohibitions. Reject --force-live and --allow-same-device in agent mode and require a human decision.

| Interface | Contract |
|---|---|
| --agent | Global, implies JSON and quiet. Only NDJSON events on stdout, logs on stderr, reject ui. |
| agent-guide [TOPIC] | Print Markdown. Without topic print contents and standard workflow. |
| agent-guide --all | Print the entire manual. |
| plan --source S [--target T] | Read-only inspection followed by a JSON sequence. No writes. |
| explain KEY | Explain one exit code, status, confidence, engine, filter key or manifest field, e.g. PARTIAL, 20, name_source. |
| schema NAME | JSON Schema for inspect, plan, event, manifest, candidate, plugin-request or plugin-response. |
| doctor | Check permissions, tools, target free space and source mount state. |

Guide topics cover workflow (stop writes through verification), safety (forbidden actions and refusals), engines (A–E and failure conditions), status (confidence and what to tell the user), filters (full grammar and 20 examples), outputs (dump layout, manifest, recovery.log), troubleshooting (zero candidates, all partial, empty journal, permissions, TRIM), limits, plugins (protocol and example), and exit-codes (meaning and next action).

Emit one JSON event per line, ending in result, including on failure. Example:

```ndjson
{"event":"start","command":"scan","version":"0.2.0","schema":1}
{"event":"warning","code":"NEEDS_RECOVERY","message":"...","explain":"necrofs explain NEEDS_RECOVERY"}
{"event":"progress","phase":"journal","done":4096,"total":4096}
{"event":"result","ok":true,"exit_code":0,"summary":{"candidates":6,"verified":6,"partial":0},"next_actions":[{"why":"Identify the range of deletion events","command":"necrofs timeline --catalog c.sqlite --agent"}],"do_not":["Write files to the source volume","Mount the source read-write"]}
```

Failure results carry ok:false, exit_code, error.code, error.message, error.remedy and needs_human. Increment schema only for breaking changes. Plan steps include id, command, purpose, reads, writes, expected_exit_codes and on_failure.

Use clap about/long_about and help/long_help for one-screen -h and full --help. Top-level after_long_help includes a six-step workflow, five safety rules, exit-code table and instruction for AI agents to start with agent-guide. Subcommand help gives purpose, reads/writes, prerequisites, defaults and units, ≥3 examples, exit codes and guide topics. Explain option ranges and pitfalls, e.g. --max-data-size in bytes, zero unlimited. No arguments prints a summary and guide hint and exits 2.

Snapshot every command's help with insta. Parse all manual examples. Check explain coverage for every exit code, status and event code. Run plan's commands to successful recovery on S1.

## 7. Test strategy

Separate privileged image creation from ordinary validation. Once kernel-deleted images are committed, ordinary tests read regular files without root. v0.1's per-run mount and losetup requirements prevented local/sandbox runs, and scanning a live mount prevented meaningful immutability checks.

### 7.1 Four layers

| Layer | Contents | Privilege and cadence |
|---|---|---|
| L0 | Byte-array parsers, synthetic journal, filters and names | Unprivileged, every commit |
| L1 | Compare kernel-deleted .img.zst with expected.json | Unprivileged, every commit |
| L2 | Compare parser against dumpe2fs/debugfs on regular files | Unprivileged, every commit |
| L3 | Create filesystem, mount, delete, recover | Root, CI/manual |

### 7.2 Create fixed images once

scripts/make_fixtures.sh performs the following sequence, tested in a privileged kernel 6.18 container in the review.

1. Create image with truncate and mkfs.
2. Loop-mount, create files, sync.
3. Unmount. Record each file's SHA-256, inode and debugfs stat extents before deletion.
4. Remount, delete according to scenario, sync and unmount.
5. Compress with zstd -19 and store with expected.json in tests/fixtures/images/.

Use compressible pattern data such as np.arange and repeated text. Avoid random bytes. Default to 64 MiB and target 1–2 MB compressed.

Local sudo is simplest. A privileged Docker/Podman container uses the host kernel. CI runners can generate downloadable artifacts. Unprivileged guestfish uses a QEMU appliance kernel but was unverified in the review. QEMU with a minimal guest allows pre-5.13 kernels. fuse2fs does not reproduce kernel journal deletion. debugfs -w rm leaves unrealistic extents. Neither is a fixture producer. Check guestfish availability in stage 0, since Ubuntu sometimes restricts /boot/vmlinuz-*.

```bash
guestfish --rw -a fx.img <<'EOF'
run
mount /dev/sda /
mkdir-p /foo/bar
upload analyze.py /foo/bar/analyze.py
sync
umount-all
mount /dev/sda /
rm /foo/bar/analyze.py
umount-all
EOF
```

### 7.3 Matrix

Generate S1 for each variant and use default ext4 for other scenarios.

| Variant | mkfs | Coverage |
|---|---|---|
| F1 | mkfs.ext4 | 4 KiB, 256-byte inodes, 64-bit descriptors and 16-byte journal tags |
| F2 | mkfs.ext4 -b 1024 -I 128 | 1 KiB, first_data_block=1 and BGDT location |
| F3 | mkfs.ext4 -O ^64bit,^metadata_csum | 32-byte descriptors and tags without checksums |
| F4 | mkfs.ext3 | Indirect maps and eight-byte tags |

e2fsprogs 1.47.0 produced 4 KiB blocks and 256-byte inodes even on a 128 MiB image in the experiment. Request 1 KiB explicitly for F2.

| Scenario | Procedure and expected result |
|---|---|
| S1 | Create, sync, delete, unmount. Every name and SHA-256 matches, VERIFIED. |
| S2 | Reallocate some deleted blocks. PARTIAL with exact damaged ranges and zero ok claims for those files. |
| S3 | Cycle journal via tens of thousands of touches. Zero journal hits, recover small scripts by carving with fallback names. |
| S4 | Copy mounted image just after deletion. Detect needs_recovery and obtain S1 results through overlay. |
| S5 | Overwrite with >. Recover prior content as PREV_VERSION. |
| S6 | rm -r foo. Reconstruct foo/bar/... paths. |
| S7 | Alternate writes to two files to make ≥5 fragments. Recover a depth-1 file using journal leaf copies. |
| S8 | Create another file after deletion in the same directory. Distinguish generations and avoid mistaking it for the old inode. |

Use Python, R, shell and MATLAB .m scripts, small and approximately 2 MB .npy, MAT v5 compressed and uncompressed, and v7.3 with a 512-byte h5py user block.

### 7.4 L2 oracles

Store before.img as a rootless reference. Compare inspect JSON block size, group count, descriptor size and feature flags with dumpe2fs -h. Compare live inode maps, size and times with debugfs stat <ino> on before.img. Use debugfs testb <blk> <n> for allocation. Compare journal location/features to stat <8> and dumpe2fs journal fields. Use expected.json pre-deletion stat for recovered maps. A clean journal returned no logdump entries, so logdump is not a journal recovery oracle.

### 7.5 L0 synthetic journals and robustness

Construct all three tag layouts, escaped blocks, wrapped transactions, missing commits and checksum mismatches. Corrupt rec_len=0, self-referential extent index, eh_entries > eh_max and out-of-bounds block pointers must produce errors without loops or panic. Run 100 random fixture block flips with proptest and require zero panics. Add cargo fuzz entry points for each parser, running each for 60 seconds in CI.

### 7.6 Safety

L1 images have mode 0444. Compare SHA-256 before and after each test. A target, catalog or log on the source volume must each return 20. For L3 use a block-device source and a target inside its mount and require 20. This exercises st_rdev from §4.1.

### 7.7 Acceptance

Zero false successes across all scenarios. One ok file with incorrect hash fails. For S1, S4 and S6 (F1–F4) every name and SHA-256 must match. For S2 match status and damage ranges. For S3 match content for ≥90% of scripts up to three blocks. All source hashes stay unchanged. Scan a sparse 10 GiB image within five minutes.

### 7.8 Rehearsal

Before using evidence, reproduce deletion on another machine with the same distro, kernel and comparable files. Check recovery to catch kernel differences outside the fixed fixtures.

## 8. Astra operating manual

Assign one stage, verify gate evidence and then proceed. Assigning everything at once invites relaxed tests and silent omissions.

### 8.1 Seed the repository

The human supplies AGENTS.md (working rules), docs/SPEC.md (v0.1 with chapters 4–6 merged), starts docs/ONDISK.md (all offsets and verification states), supplies docs/TESTING.md (chapter 7) and creates fixtures with expected.json under tests/fixtures/images/. Astra maintains the layout evidence, writes docs/agent/*.md (§6.10), docs/PROGRESS.md (stage gates) and docs/DECISIONS.md (ambiguities and questions). Keep the specification separate from AGENTS.md, whose merged default Codex limit is 32 KiB.

### 8.2 Draft AGENTS.md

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

### 8.3 Stages and gates

Build the oracle first, then the shortest journal-to-dump path. Stage 4 yields a usable recovery CLI. TUI comes last.

| Stage | Scope | Gate |
|---|---|---|
| 0 | make_fixtures.sh, expected.json format, decompression and immutability harness | Privileged kernel F1–F4 S1 fixtures committed. Harness fails on unimplemented functionality. |
| 1 | Errors, CLI, safety, inspect | §7.6 passes, inspect JSON matches dumpe2fs -h on F1–F4. |
| 2 | Superblock, BGDT, inode, dirent, bitmaps and live tree | Paths and maps of every pre-deletion file match debugfs stat. Reading through the map matches file hashes. |
| 3 | Journal engine and journal/timeline | Pre-deletion extents, size and names for every F1–F4 S1 file. All checksummed copies pass verification, §7.5 synthetic journal tests pass. |
| 4 | Minimal catalog, block survival, journal-only scan/dump | S1, S4, S6, S8 pass, zero false successes. |
| 5 | C, D and NumPy/MAT/code analyzers | S2, S3, S7 pass with unit tests for every §4.4 correction. |
| 6 | E, name fusion and I/O graph | Report measured S3 name accuracy. S5 passes. |
| 7 | Filters, plugins, full catalog and checkpoint resume | Filter grammar, plugin round trips and interrupt/resume tests. |
| 8 | Agent mode and detailed help | All four §6.10 checks. |
| 9 | TUI | State machine unit tests and ratatui TestBackend snapshots. |
| 10 | Fuzzing, bad sectors and performance | §7.5 corruption tests and §7.7 performance. |

### 8.4 Stage instruction template

Implement stage N, listing its modules. Other modules may receive minimal compilation fixes only. Give SPEC section and ONDISK table names, and quote the relevant gate. Read PROGRESS and references, write a plan of ≤10 lines to PROGRESS, add gate tests and observe failure, implement, then run AGENTS.md closeout. Report per-gate evidence, commands and actual output tails, new decisions and unimplemented or uncertain work.

### 8.5 Reviewing delivery

Independently inspect git diff --stat for test, expected.json and fixture changes and inquire why. Search src for todo!, unimplemented!, #[ignore], unwrap() and expect(. Run cargo test independently. Use a held-back external image after each stage from 4 to detect fixture-specific hardcoding. Use strace -f -e trace=openat,open on scan and check O_RDONLY at the source. Review new DECISIONS and incorporate answers into SPEC.

### 8.6 Recurring problems

Revert test changes made to fit the implementation. Only the human changes expected.json. Require fixture byte evidence in ONDISK for recalled offsets. Request per-variant results for F2–F4 to reveal silent skips. Revert out-of-scope stage work to keep review manageable. A scanner starting at s_start finds zero results on clean S1: revisit §6.2. Start a fresh session per stage if instructions drift, using PROGRESS to hand off state.

## 9. Limits and open questions

TRIM on SSD and overwritten blocks destroy the affected content. Mark overwritten ranges damaged. Fragmented files, especially large NumPy/MAT, may be unrecoverable after journal wrap. fscrypt leaves names and contents encrypted without a key. A LUKS volume can be supplied through its unlocked mapper.

| Unverified item | Proposed verification |
|---|---|
| HDF5 EOF offsets and base calculations | v7.3 h5py fixture |
| Block st_rdev comparison | §7.6 L3 |
| Journal backup at 0x10C | Compare F1 bytes to inode 8 |
| Tag checksums | Verify every fixture copy |
| Rootless guestfish workflow | Try in stage 0 |
| Pre-5.13 slack and ext3 indirect blocks | Old kernel under QEMU |
| Deep extent leaves in journal | S7 |

Decisions outstanding: incident drive type, filesystem and time in use after deletion determine stage-4 deployment. Whether to add .ipynb, .npz, .h5, .csv and .pkl affects D signatures only (A is extension-independent). Clarify whether astra is Codex CLI or a wrapper; this review assumes AGENTS.md is read. If legal use is possible, preserve hashes, work logs and tool versions from the beginning.

## 10. Evaluation of exhume_extfs

Independent implementation was chosen December 1, 2026. Version 0.3.0 lacks journal-based file recovery. The review examined 3,037 source lines at commit 18e04ae (October 26, 2026). External builds were blocked in the review environment.

| Observation | Consequence |
|---|---|
| --recover reads unallocated nonzero-size inodes | Modern ext4 clears size and extents, so these files are missed. |
| Names come from current directory entries | Cleared entries no longer supply names since 5.13. |
| Journal scan builds per-inode create/delete/chmod timeline | No extent, filename or directory-copy extraction for recovery. |
| has_64bit tests REVOKE 0x01 | Correct bit is 0x02. Default ext4 works by coincidence, ext3 eight-byte tags fail. |
| No checksum, wrap, escape or descriptor-tail handling | Most §6.2 requirements still need implementation. |
| No carving, survival checks or name prediction | Engines C–E and status logic are new. |
| 46 unwrap/expect sites, zero unit tests | Damaged input could panic. |
| exhume_body supports raw, EWF and VMDK | Consider this dependency if E01 is needed. |
| GPL-3.0-only | Copying or linking would impose GPL conditions. |

A, independent implementation with exhume as reference/oracle, preserves licensing choice and safety/test discipline, at the cost of roughly 1,500 lines for superblock, inode and directory parsers (stages 1–2). B, a fork, supplies parsers and CLI but fixes the license and inherits 46 panic sites and no tests while requiring a new journal layer. C, contributing upstream, pools maintenance but gives up schedule/design control during urgent recovery.

For A, compare --superblock --json and --inode N --json with §7.4 results. Compare F1 timeline delete sequences, commit times and inode numbers; F4 can differ because of the flag bug. Add --timeline to the incident triage tools to list deletion times, without expecting file contents. Use kernel layouts and forbid transcribing exhume sources in AGENTS.md. Consider reporting the has_64bit finding upstream.

## Sources

- [Linux ext4 journal documentation](https://docs.kernel.org/filesystems/ext4/journal.html), consulted for layouts, flags, tags and commits.
- [Directory entry wiping change](https://lore.kernel.org/all/YIHknqxngB1sUdie@mit.edu/T/), found via search.
- [Codex AGENTS.md instructions](https://developers.openai.com/codex/guides/agents-md), search result on discovery and size.
- [HDF5 format specification](https://support.hdfgroup.org/documentation/hdf5/latest/_f_m_t3.html), search result on superblocks and signatures.
- [Red Hat guestfish documentation](https://docs.redhat.com/en/documentation/Red_Hat_Enterprise_Linux/6/html/virtualization_administration_guide/sect-the_guestfish_shell), search result on rootless operation.
- Experiment performed December 1, 2026 with kernel 6.18.44, e2fsprogs 1.47.0, NumPy 2.5.3 and SciPy 1.18.1.
