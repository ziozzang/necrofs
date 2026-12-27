# necrofs — Specification

Historical baseline: sections 4–5 describe the v0.2 architecture (replacing the original v0.1 carving design); sections 6.11–6.23 specify all features through v0.7.0. [한국어](SPEC.ko.md)

- [4. Corrections to v0.1](#4-corrections-to-v01) · [5. Recovery engines](#5-five-recovery-engines-and-evidence-fusion)
- [6.1–6.10 Core recovery, catalog, dump & agent mode](#6-module-specifications)
- [6.11–6.12 Cross-OS source selection & TUI](#611-source-selection-scan-kinds-and-resuming-new)
- [6.13–6.15 FAT/exFAT, HFS+/HFSX/APFS, NTFS](#613-fat-and-exfat-new)
- [6.16–6.19 `wipe`, containers/`image`, live+`--only`, `part`/resize](#616-selective-zero-fill-wipe)
- [6.20 `check` & safe repair](#620-integrity-checker-and-selective-safe-offline-repair-necrofs-check) · [6.21 `fs` writes](#621-mount-free-filesystem-writes-necrofs-fs-and-tui-p) · [6.22 Pro forensics & zstd](#622-pro-forensics-anomaly-detection-bodyfile-and-streaming-compression) · [6.23 E01 & AFF4](#623-forensic-disk-containers-e01-and-aff4)

## 4. Corrections to v0.1

These corrections take precedence. Experimental observations, documented values and values recalled from memory have different evidence levels. Confirm recalled values against fixtures.

### 4.1 Safety

- A block node's st_dev identifies devtmpfs. Compare its st_rdev with the output's st_dev (recalled, requires L3).
- Treat a regular file with ext magic 0xEF53 at 0x438 as ImageFile. Scanning its host disk would select the wrong source.
- Apply the target guard to catalog, WAL, logs and plugin workspace. A violation exits 20. The default relative necrofs_catalog.sqlite could otherwise write to the source.
- Refuse evidence that is writable or whose state cannot be determined with exit 22. Reading an unmounted disk directly is the default; a filesystem mounted read-only in its super options is the only accepted exception (6.11).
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
- miCOMPRESSED (15) contains its variable name inside zlib. Stream through the zlib checksum, retaining the first 4 KiB of output to inspect the inner miMATRIX name. Sum compressed nbytes for file length. The experiment gave 128+8+1358=1494.
- A MATLAB 7.3 MAT-file header plus an HDF5 signature at +512 identifies v7.3. Search offsets 0, 512, 1024 and 2048 for standalone HDF5 (documented, needs fixture).
- For eight-byte offsets, the HDF5 EOF field starts at v0 0x28, v1 0x2C and v2/v3 0x1C. The stored value is the absolute end of HDF5 data and already includes any user block. See D27 and the stage 5 format tests.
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

The source is read as an unmounted disk, byte by byte, on Linux, macOS and Windows. Recovery must not rely on kernel filesystem code or on the filesystem type the kernel reports (D36). A target is a disk or whole-disk image plus a start byte and a length, chosen with `--partition` or `--offset` and `--length` from the regions that `devices --source` reads from the disk itself. Operating-system code is confined to `safety::platform` (docs/PLATFORMS.md). A device that disappears ends the command with exit code 23 and is never treated as a bad sector.

Recognize BlockDevice, ImageFile and, on Linux as an exception, MountedPath, preferring an image, then an unmounted device. BlockReader is the sole source I/O boundary. Open O_RDONLY | O_CLOEXEC. Route target, catalog, WAL, log and plugin workspace through guard::assert_not_on_source(). For an image, detect output on a loop mount of that image. Read sequentially in 1–4 MiB chunks where possible. Inspect reports rw mounts, needs_recovery, discard capability, fast_commit, inline_data, bigalloc, meta_bg, external journal and encryption.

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

V3 tags use four big-endian u32 fields (block number, flags, high block number, checksum). Other 64BIT tags use u32 block number, u16 checksum, u16 flags and u32 high block number (12 bytes). Without either feature omit the high word (8 bytes). Unless SAME_UUID, skip a 16-byte UUID after the tag, usually only after the first tag. Stop at LAST_TAG. Exclude the four-byte descriptor checksum tail for V2/V3. Restore the magic at the start of escaped data blocks. Default ext4 in the experiment had incompat 0x13 and 16-byte tags, ext3 had 8-byte tags.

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

Extend candidates with engine, status, ino, generation, uid, mtime, deleted_at, deleted_seq, size_exact (0/1), free_block_ratio, damaged_ranges_json and content_sha256. Add journal_tx(seq, first_jblk, commit_time, n_blocks, csum_ok), journal_inode_versions(ino, seq, jblk, generation, mode, uid, size, mtime, ctime, dtime, links, flags, extents_json, csum_ok), and journal_dirents(dir_fs_block, dir_ino, seq, ino, name, file_type). Store per-block-group checkpoints in scan_progress to resume large scans (6.11). Catalog version 15 records the byte range (region_start, region_len) in source and the scan kind, group counts, completeness, and whether the scan was continued in scan_progress, and the limits of the free-space search in scan_limits(max_inferred_files, max_inferred_bytes).

### 6.9 Dump

Read extents in logical order up to i_size. Zero-fill holes. Add engine, status, damaged_ranges, deleted_at and original mtime to each manifest entry and restore original file mtime. Send every status other than VERIFIED to files_partial/ instead of files/.


`dump --target PATH --target-kind directory|image|block` selects the destination explicitly. Directory is the default. Image requires a new filename and is published without replacing existing content. Block requires an unmounted, exclusively claimable device and the exact argument `--i-understand-this-erases PATH` for a write. A dry run needs no erase confirmation. `--agent dump` emits NDJSON on stdout ending in one result and refuses erase authorization and hash-verification overrides with exit 22.

`--dry-run [--json]` reports the absolute target, file count, estimated minimum and planned filesystem size in bytes. It reads an existing catalog or scans in memory. The estimate includes logical file sizes, 16 MiB of base overhead, 16 KiB per path component, a manifest allowance, and 25% headroom, rounded up to MiB. For images and blocks, `--size` overrides the compact default in bytes or KiB/MiB/GiB/TiB. It must meet the estimate and be a multiple of 4 KiB. Staging space and block capacity are checked before output.

Disk outputs support `--fs-type ext4|ext3` (default ext4) and repeatable `--mkfs-option` values `label=NAME` (up to 16 bytes), `block-size=1024|2048|4096`, and `reserved-percent=0..10`. The export streams regular files into a private filesystem, preserves original filename bytes, size, mode, numeric ownership, and recorded access, modification, inode-change and birth times including available subsecond fields. Parent directories are reconstructed from paths. The manifest, log and every recovered file are checked through a read-only reopen. Block output also flushes the device and repeats the check against the device itself. A mismatch exits 1. Space, overlap, mount and confirmation refusals exit 20. Hash verification is mandatory for both disk destinations.

### 6.10 Agent mode

Embed docs/agent/*.md with include_str! in the binary. Agent mode must be deterministic and noninteractive, without colors, prompts, progress bars or TUI. Every result gives next actions and prohibitions. Reject --force-live, --allow-same-device, --no-verify-hash and --i-understand-this-erases in agent mode and require a human decision.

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

### 6.11 Source selection, scan kinds and resuming (new)

**Reading an unmounted disk directly is the default.** A partition that needs recovery normally starts unmounted. The tool parses the bytes itself and relies neither on the kernel's filesystem code nor on the filesystem type the kernel reports. It never asks for or recommends a mount. A journal that was never replayed is the normal state with the most traces. Committed journal blocks are overlaid in memory only; nothing is written to the source.

- A target is "disk (or whole-disk image) + first byte + length": `--source <disk or image> --partition <number>`, or `--offset <bytes> [--length <bytes>]`. There is one way to open it, `disk::Selection::open`. The range opens without a partition device node and with a damaged partition table. `--offset` without `--length` ends at the end of the filesystem that starts there. A scan never reads bytes outside the range. Catalogs and progress files record the range and are refused for another one.
- Safety looks at every use of the whole disk (Linux: partitions, the parent disk, dm, md, loop; macOS: every mounted medium of the disk, including APFS volumes held by one of its partitions; Windows: every volume with a piece on the disk). Another part of the same disk that is in use is accepted only when device facts prove it cannot overlap the range, and reported as `SAME_DISK_IN_USE`. An unknown relation counts as an overlap. Output to another partition of the same disk follows the same test and is reported as `SAME_DISK_OUTPUT`.
- A mounted source is the exception path. It is accepted only when the filesystem itself is read-only (`ro` in the Linux mountinfo super options, the read-only mount flag on macOS, the read-only volume flag on Windows). A mount point that is merely a read-only view (read-only bind) is refused. If anything is writable, a record is unreadable, or the kernel has a filesystem active that this process cannot see mounted, the command exits with 22 and says where, why and what the user can do. The tool never unmounts or remounts. An accepted read-only mount carries the `READ_ONLY_MOUNT` warning: mounting may have replayed the journal and reduced the traces.
- Between read phases and at the end the source is looked at again (identity, size, mount state, raw bytes of the primary superblock). Any change stops the run without a result. A full scan also compares full hashes taken at its start and end.
- The decision uses types that no operating system owns (`safety::access`: `Use`, `Writable`, `Access`, `judge`, `recheck`, `warnings`). The Linux, macOS and Windows layers only list what uses the storage, and the same rule and wording apply on all three. Reports carry the list as `source_state.uses`.
- `doctor` diagnoses to the end. With a source that is in use it exits 0 and reports `ready: false` with the reasons in `not_ready`; every other command refuses such a source with exit 22.
- `scan --quick` reads only the journal. `scan --full` (the default) hashes the source, reads the journal and searches orphan maps and all free space. They exclude each other. Reports carry `scan_kind` and `not_examined`. An empty quick result is not "nothing to recover" and names the full scan command.
- A full scan records its search state at every block-group boundary in `scan_progress` of `<catalog>.progress`. The file also remembers the disk: model, serial number, size, sector size and a hash of the first megabyte of the range. Running the same command again stops at once when the disk is certainly another one, and otherwise continues only when the source bytes (full SHA-256), the range and the search limits are the same. It stops and names the file in every other case and never deletes it. An interrupted and a single-run scan must produce the same catalog. There is no wall-clock limit.
- The free-space search infers at most `--max-inferred-files` files (default 4096) and `--max-inferred-bytes` bytes (default 1 GiB). Reaching a limit is announced in the warnings (`FREE_SPACE_LIMIT_REACHED`), in `limits_reached` of the reports and the manifest, and on the terminal. The catalog records the limits (table `scan_limits`: `max_inferred_files`, `max_inferred_bytes`). A catalog whose search stopped at a limit is neither reused nor replaced when a higher limit is asked for; the command asks for another catalog.
- A damaged primary superblock is replaced by a backup superblock and damaged group descriptors by backup descriptors; the report says what was used. A filesystem that `devices --source` located only from its backups (`PRIMARY_SUPERBLOCK_MISSING`) is read the same way with the `--offset` and `--length` it lists. Backup descriptors can hold stale allocation flags, so no file is then reported as verified.
- A failed chunk is read again sector by sector, each sector a fixed number of times; what stays unreadable is recorded and the scan continues. No file is reported as verified once such a range exists. A device that went away is not recorded as bad sectors: the read stops with `SOURCE_GONE` and exit code 23. After every failed read the device is asked whether it is still there, on all three systems. A reconnected disk is recognised by its identity and content (full hash and range), not by name.

### 6.12 Terminal screen

`necrofs tui [--source SOURCE] [--lang auto|en|ko]`, or `necrofs` without arguments on a terminal, opens a two-panel screen. It is refused in agent mode and without a terminal.

1. **Target.** The left panel lists connected disks with model, size and USB, and opens image files or a typed path. The right panel lists the ranges read from the chosen disk itself, unlisted Ext filesystems and unused space. Nothing is mounted. A disk in use, or one that needs more rights, stays listed with the reason and the next step. New disks appear without moving the cursor.
2. **Scan.** Quick reads the journal, full also reads free space and hashes the source. The screen shows the phase, progress, elapsed time, speed, files found and unreadable ranges. A remaining time appears only for steady sequential phases. Escape stops the work after a question.
3. **Files.** Deleted files as folders or a flat list, beside the recovery folder. Mark, sort, find and filter by time, owner, state, method and name. States are words, not only colors.
4. **Trace.** Deletions in journal order, with older copies, name evidence, damaged ranges and disk location of the selected file. Selection and marks are shared with the file list.
5. **Preview.** Text or hexadecimal, with damaged and zero-filled ranges marked. Control characters never reach the terminal.
6. **Recovery.** Only after a full scan, only to a new or empty directory. The result counts verified, partial and unverified files separately and names the manifest.

If the disk is unplugged, work stops, unread data never enters a result, and the screen waits for the same disk (D85). The current target is visible on every screen. Function keys, a letter for each, and Escape followed by a digit do the same. The terminal is restored after errors, signals and crashes.

The screen language follows the system and falls back to English. It never changes reports or files (D88, D89).

### 6.13 FAT and exFAT (new)

FAT12, FAT16, FAT32 and exFAT are read by `src/fs_fat`, beside the Ext engines, through the same source selection, safety checks, catalog, dump and screen. Their layouts are in docs/ONDISK.md and the reasons in D97 to D106.

- **Recognition.** A range is FAT or exFAT when its boot sector, or the FAT32 backup boot sector at sector 6 or the exFAT backup boot region at sector 12, passes the checks of D103. `devices` lists it as `fat12`, `fat16`, `fat32` or `exfat`, readable. The type comes from the count of clusters, never from a type string.
- **Tables.** All mirrored FAT copies are read and merged (D98); exFAT allocation comes from its bitmap, checked against the live files. The exFAT boot checksum is verified and a failing main region yields to its backup. The up-case table is read and checked to verify name hashes.
- **Walk.** Every folder is read once from the root, deleted folders included when their first cluster is still free and still looks like a folder (D102). Chains stop at their end, at a free, bad or out-of-range entry, at a loop, or at the length allowed. Bounds are in D104. Unreadable or damaged folders become warnings.
- **Candidates.** Each deleted file with a size and a valid first cluster becomes one row: engine `directory`, kind `DELETED`, `confidence` RECORDED_RUN or HEURISTIC with the flags of D97, `name_status` verified only for a name confirmed by its checksum (D100), `mtime` from the entry (D101), no `ino`, `uid`, `deleted_at` or `deleted_seq`, `details` saying how it was found, `reused_by` naming the live files that now use its clusters (D99). Runs are counted in clusters: `physical` is the cluster number, `logical` the cluster index in the file, and the screen's block size is the cluster size.
- **Status.** Never VERIFIED. PARTIAL when a needed cluster is used again or lies past the volume (written as zeros), TRIMMED_SUSPECT when every byte is zero, UNVERIFIED otherwise, also after unreadable sectors.
- **Commands.** `scan --quick` reads the folders and checks each deleted file without hashing the source or writing a catalog. `scan --full` (default) hashes the source before and after and writes the same catalog (version 15) with empty journal tables; reports carry `filesystem` and `journal: false`. `filter`, `dump` and the screen read it as for Ext; `dump` re-reads the volume and refuses output whose bytes, status or damage differ from the catalog. `inspect` reports the geometry, which boot sector was used, how many FAT entries differ and, with `--live-tree`, every live file with its SHA-256 or the problem that stopped its chain. `journal` and `timeline` report `NO_JOURNAL` and nothing else. `plan` omits the timeline step.
- **Source changes.** The first 64 KiB of the range (boot sector, FSInfo, the start of the FAT, exFAT volume flags) are watched between read phases instead of the Ext superblock.

### 6.14 macOS filesystems: HFS+, HFSX and APFS (new)

HFS+, HFSX and APFS are read by `src/fs_mac` through the same source selection, safety checks, catalog, dump and screen. Layouts live in `docs/ONDISK.md` and decisions in D108 to D113.

- **HFS+ and HFSX.** Volume Headers (`H+` v4 / `HX` v5, HFS wrapper offset, alternate header at end − 1024), MSB-first allocation bitmap, Extents Overflow B-tree, Catalog B-tree (UTF-16BE, case-insensitive and case-sensitive), hard links via `HFS+ Private Data/iNode<N>`, and resource forks (`.rsrc`, `RESOURCE_FORK`). The journal scanner inspects the entire circular buffer and extracts pre-deletion catalog/extents records verified by TN1150 checksums (`EXACT_EXTENT` / `VERIFIED` when intact and unallocated; `PARTIAL` + `reused_by` when reused; `TRIMMED_SUSPECT` when zeroed; `JOURNAL_WRAPPED` / `JOURNAL_DAMAGED` / `NO_JOURNAL` honestly reported).
- **APFS.** Fletcher-64-verified `NXSB` container superblocks, checkpoint descriptor ring, `omap_phys_t` object maps, `APSB` volume superblocks, FS-trees, clones (`CLONED_EXTENT`), and transparent compression (`com.apple.decmpfs` zlib 3/4, LZVN 7/8, LZFSE 11/12). Three honest evidence tiers: `SNAPSHOT` (highest, `engine:snapshot`), `CHECKPOINT` (high, `engine:checkpoint`), and `MAPPED_ORPHAN` (medium, `engine:orphan`, never `VERIFIED`).
- **Unicode normalization.** On non-macOS hosts (Linux, Windows), decoded NFD names are composed to NFC (`D113`). On macOS the on-disk form is preserved.
- **Encryption.** Encrypted APFS volumes are refused honestly with `ENCRYPTED_APFS`. Password unlocking is not implemented. Apple Silicon internal SSDs use hardware-bound encryption that cannot be decrypted offline when removed.

### 6.15 NTFS (new)

NTFS volumes are read by `src/fs_ntfs`, beside Ext, FAT/exFAT, and HFS+/APFS, through the same source selection, safety checks, catalog (version 15), dump (`recover::stage` / `recover::publish`), and two-panel screen. On-disk layouts are in `docs/ONDISK.md` and decisions in D114–D118.

- **Recognition & encryption.** Validated from the `"NTFS    "` boot sector (or the backup boot sector in the volume's final sector when sector 0 is damaged). `devices` lists it as `ntfs`, readable. BitLocker (`-FVE-FS-`) stays `encrypted` / unreadable and is refused with `BITLOCKER_ENCRYPTED`. EFS-encrypted attributes (`$EFS`, `FILE_ATTRIBUTE_ENCRYPTED`, `ATTR_FLAG_ENCRYPTED`) are flagged honestly without emitting ciphertext as plaintext.
- **Metadata & streams.** Parses `$MFT` (including fragmented `$MFT`, falling back to `$MFTMirr` for records 0–3), USA fixups (512-byte stride, flagging `FIXUP_MISMATCH`), `$Bitmap`, `$STANDARD_INFORMATION`, `$ATTRIBUTE_LIST` extensions, `$FILE_NAME` (UTF-16LE, preferring Win32+DOS/Win32/POSIX over DOS 8.3), directory B+tree indexes (`$INDEX_ROOT` / `$INDEX_ALLOCATION`), resident & non-resident `$DATA` (sparse runs, pure-Rust LZNT1 decompression, named Alternate Data Streams `file:stream`), `$Extend\$UsnJrnl:$J` (V2/V3, skipping sparse zero prefix), and `$LogFile` (`RSTR`/`RCRD` headers, wrap-around check, delete-opcode sample).
- **Confidence & status.** Engine `mft` (`filter engine:mft`). Never falsely claims Ext-style `VERIFIED`. Confidence is `MFT_RESIDENT` (inline resident payload inside intact MFT record), `RECORDED_RUN` (non-resident runlist corroborated by `$UsnJrnl:$J` or `$LogFile`), or `HEURISTIC` (uncorroborated runlist, with `UNCORROBORATED_RUN` and `LOW_CONFIDENCE`). Reused clusters become `PARTIAL` with zero-filled `damaged_ranges` and `reused_by`; non-empty non-sparse all-zero streams become `TRIMMED_SUSPECT`.
- **Commands.** `inspect --live-tree` hashes live files and ADS streams without mounting (reporting `EFS_ENCRYPTED` on EFS files). `journal` reports `$LogFile` and `$UsnJrnl:$J` summaries. `timeline` outputs `$UsnJrnl`-corroborated deletions chronologically. `scan --quick` skips hashing/catalog; `scan --full` hashes before/after and writes catalog version 15. `plan` keeps the `timeline` step and names `filesystem: "ntfs"`.

### 6.16 Selective Zero-Fill (`wipe`)

- **Isolation and gates.** All existing commands remain strictly `O_RDONLY`. `necrofs wipe --source <PATH> [--partition|--offset/--length] [--match|--target-path|--path <GLOB>]... [--out-image <NEW_FILE>] [--clear-journal] [--dry-run] [--allow-write] [--i-understand-this-erases] [--json]` is the sole write-capable command for selective erasure. Default mode is `--dry-run` (writes 0 bytes). In-place writing requires both `--allow-write` and `--i-understand-this-erases`, refuses any mount including read-only (`LIVE_SOURCE`, exit 22), and is unconditionally refused in `--agent` mode (`HUMAN_REQUIRED`, exit 22). Decisions live in D119–D122.
- **Sanitized copy mode.** `--out-image <NEW_FILE>` keeps `--source` strictly `O_RDONLY` and writes a new image containing only the planned zero-fill and metadata/journal scrub patches, refusing existing paths or source aliases.
- **Caveats and refusals.** Every run emits `SSD_WEAR_LEVELING_CAVEAT`. APFS is refused honestly with `APFS_COW_UNSUPPORTED` without writing a byte.
- **Per-filesystem coverage.** Shared/reused blocks and clusters are always skipped and reported in `skipped`. Ext3/Ext4 zeroes unshared data/mapping blocks, matching inode slots, live directory active/slack entries (updating `metadata_csum` tails), and JBD2 inode/dir copies (recomputing `csum_v2`/`csum_v3` tag and descriptor CRC32C). FAT12/16/32 and exFAT zero unshared clusters and directory entries (LFN and Stream+FileName secondary entries; `0xE5` or `0x05`/`0x40`/`0x41` with recomputed `SetChecksum` mid-directory). NTFS zeroes unshared non-resident clusters, resident `$DATA`/`$FILE_NAME` and runlists (with USA fixup resealing), `$INDEX_ROOT`/`INDX` entries, `$UsnJrnl:$J` records (8-byte aligned), and `$LogFile` `RCRD` client payloads (`rec_type=0` with USA fixup resealing). HFS+/HFSX zeroes unshared data/resource-fork blocks, Catalog/Extents Overflow leaf records (keeping the offset table), and circular journal copies (recomputing `block_list_header` and `journal_header` checksums). `--clear-journal` zeroes the journal area explicitly.

### 6.17 Virtual disk containers and imaging (new)

Read-only container parsers in `src/disk/container/` expose VHD (Fixed/Dynamic), VHDX (Fixed/Dynamic), QCOW/QCOW2 (v1/v2/v3 with zlib deflate), VMDK (`KDMV` monolithicSparse, streamOptimized, and safe single-extent flat descriptors), VDI (Fixed/Dynamic), and DMG (Apple UDIF `koly`/`blkx`/`mish` with raw, zero, zlib, and LZFSE) as linear virtual block streams through `safety::reader::BlockReader`. Detection uses magic bytes only (never file extensions) and applies to regular files only. Unsupported encrypted, backing-file, pending-log-replay, or unsupported-codec containers fail honestly. On-disk layouts are recorded in `docs/ONDISK.md` and decisions in D123–D125.

- **`necrofs image create --source <S> [--partition N | --offset B [--length B]] --out <IMG> [--map <MAP>] [--resume] [--json]`.** Copies a whole disk (`scope: "whole_disk"`), single partition (`scope: "partition"`), or container image read-only into a raw `.img` file with bad-sector retry, zero-filling, merged `bad_ranges`, atomic checkpoint/resume, streaming SHA-256, and sidecar metadata (`<OUT>.json`). Refuses same-storage output (`UNSAFE_OUTPUT`, exit 20).
- **`necrofs image write --source <IMG_OR_CONTAINER> --target <DEST> [--target-scope whole_disk|partition] [--allow-scope-mismatch] [--dry-run] [--allow-write] [--i-understand-this-erases] [--no-verify] [--json]`.** Restores raw or container bytes to an unmounted, non-system, non-source target. Refuses `SCOPE_MISMATCH` and oversized images (exit 20). Defaults to `--dry-run`; actual writes require BOTH `--allow-write` and `--i-understand-this-erases`. Unconditionally refused with `--agent` (`HUMAN_REQUIRED`, exit 22). Reads back and verifies SHA-256 by default (`--no-verify` disables verification).

### 6.18 Unified live + deleted inventory and targeted fast scan (`--only`)

- **Unified lifecycle model (all 5 filesystem families: Ext2/3/4, FAT12/16/32 & exFAT, HFS+/HFSX, APFS, NTFS).**
  - `Event.kind` is `"LIVE"`, `"DELETED"`, or `"PREV_VERSION"`.
  - Live files use `engine: "live"` (`Engine::Live`), `free_block_ratio: 0.0`, `deleted_at: null`, `deleted_seq: null`, `name_status: "verified"`, `size_known: true`, and `size_exact: true`. Intact live files get `status: "LIVE"` (exported under `files/` with `ok: true`); damaged live files keep `kind: "LIVE"` and `engine: "live"` with `status: "PARTIAL"` (exported under `files_partial/`).
  - Allocated blocks/clusters of a `LIVE` file are valid/intact rather than reused or damaged.
  - Catalog schema version is `16` with `kind TEXT` and `PRIMARY KEY(kind, ino, generation)` (standard SQLite `rowid` table, not `WITHOUT ROWID`).
  - Filters support `kind:live`, `kind:deleted`, `kind:prev` (aliases `state:live`, `state:deleted`, `state:prev`), `engine:live`, and `status:LIVE`.
  - CLI text output reports split live/deleted counts and prefixes rows with `[LIVE]`, `[DELETED]`, or `[PREV_VERSION]`; JSON output includes `live_files`, `deleted_files`, `previous_versions`, `candidates`, and per-entry `kind`, `status`, and `engine`.
  - TUI file panels title `"Files:"` / `"파일:"`, show dedicated `Kind` / `구분` (4 cols: `LIVE`/`DEL`/`PREV` or `생존`/`삭제`/`이전`) before `State` / `상태` (6 cols: `ok`/`verif`/`part`/`unver`/`zeros` or `정상`/`검증됨`/`일부`/`미검증`/`0채움`), display `mtime` for `LIVE` and `deleted_at` for `DEL`/`PREV` in wide view, spell out lifecycle meaning in the footer, show split counts in the status bar and `F5` dialog, add `Kind`/`구분` and `ok`/`정상` toggles to `F4` Filter, and exclude `LIVE` entries from `F6` Timeline.
- **Targeted fast scan and extract (`--only <PATH_OR_GLOB>`).**
  - Repeatable `--only` on `scan`, `filter`, `dump`, and `plan`, plus TUI `F2` `"Find specific file (fast)"` / `"지정 파일 빠르게 찾기"`.
  - Matches exact paths (`/a/b.txt`, `a/b.txt`), basenames (`b.txt`), and globs (`*.docx`, `**/secret.*`) with Unicode NFC normalization across macOS NFD and composed NFC names.
  - `--catalog` is optional when `--only` is passed (runs in memory when omitted). `--full --only` is rejected because targeted mode skips full-disk sweeps.
  - Skips whole-disk `source_hash`, `orphan_map`, and `free_block_sweep`; reads and hashes only matching files.
  - Reports `scan_kind: "targeted"`, `only: [...]`, `not_examined: [...]`, and `source_sha256: null`. When nothing matches, emits warning `TARGETED_NO_MATCH` noting that unnamed carved data requires `--full`.

### 6.19 Safe GPT/MBR partition editor and offline resizer (`necrofs part` and TUI)

- **Subcommands**: `part list`, `init`, `add`, `delete`, `edit`, `grow`, `resize`, `repair`, `recover`, `backup`, and `restore-backup`.
- **Disk-only writes**: Writes go strictly to disk/image sectors only (plus `sync_all()`). The OS kernel is NEVER notified (no `BLKPG`, `BLKRRPART`, or `IOCTL_DISK_UPDATE_PROPERTIES`). Both CLI output and TUI post-write confirmation state explicitly that the kernel was not notified (`kernel_notified: false` in JSON).
- **Offline filesystem + partition resize (`part resize` and TUI `s`)**:
  - Supported engines (`src/part_resize/`): **FAT16/FAT32**, **exFAT** (converting relocated `NoFatChain` streams to FAT-chained when head free space is fragmented), **Ext2/Ext3/Ext4** (data, directory, htree, external xattr, classic indirect, extent trees including depth splitting, tail-group inodes and hard links, full `metadata_csum` CRC32C), **NTFS** (data, straddling runs, named ADS, `$Bitmap` relocation, USA fixup resealing, Backup Boot Sector at new last sector), and **HFS+/HFSX** (data and resource forks across Catalog and Extents Overflow B-trees, MSB-first Allocation File, Alternate Volume Header at `new_end - 1024`). **APFS** is honestly refused (`APFS_RESIZE_UNSUPPORTED`, advising `diskutil apfs resizeContainer`).
  - `--size` accepts `BYTES`, `KiB`/`MiB`/`GiB`/`TiB`, `min` (minimum occupied size aligned to sector), or `max` (contiguous trailing free space capped by filesystem table limits when applicable).
  - Strict ordering: **Grow** saves `.nfpart` backup → expands GPT/MBR end LBA → `sync_all()` → expands filesystem → `sync_all()`; **Shrink** saves `.nfpart` backup → relocates tail blocks/clusters/inodes and shrinks filesystem → `sync_all()` → shrinks GPT/MBR end LBA → `sync_all()`.
  - `--out-image <NEW_FILE>` keeps `--source` strictly `O_RDONLY`, copies to a sibling temp file, resizes the copy, `sync_all()`s, and publishes with `persist_noclobber`.
  - Honest zero-byte refusals (exit 20): `READONLY_CONTAINER`, `DIRTY_FILESYSTEM`, `INSUFFICIENT_SPACE`, `OVERLAPPING_PARTITION`, `APFS_RESIZE_UNSUPPORTED`, `ENCRYPTED_FILESYSTEM`, `UNSUPPORTED_RESIZE`, `UNSUPPORTED_FEATURE`, `FAT_TABLE_LIMIT`, `FAT_TYPE_BOUNDARY`, `EXT_GDT_LIMIT`, `EXT_JOURNAL_IN_TAIL`, `EXT_METADATA_IN_TAIL`, `NTFS_FIXED_METADATA_IN_TAIL`, and `HFS_METADATA_IN_TAIL`.
- **Safety gates**:
  - Read-only virtual disk containers (`.vhd`, `.vhdx`, `.qcow`, `.qcow2`, `.vmdk`, `.vdi`, `.dmg`) are refused honestly with `READONLY_CONTAINER` (exit 20).
  - Mutating subcommands default to `--dry-run` (0 bytes written). Actual in-place writes require BOTH `--allow-write` and `--i-understand-this-erases <EXACT_SOURCE>` (without `--dry-run`).
  - `--agent` unconditionally refuses every in-place write attempt (`HUMAN_REQUIRED`, exit 22) while permitting `part list` and `--dry-run`.
  - System/boot disks are refused (`SYSTEM_DISK`, exit 22). Whole-disk changes (`init`, `repair`, `recover`, `restore-backup`) refuse if any partition on the disk is mounted (`LIVE_SOURCE`, exit 22); per-partition changes (`delete`, `edit`, `grow`, `resize`) refuse if the target partition is mounted (`LIVE_SOURCE`, exit 22).
- **Pre-write backup & rollback**: Automatically saves LBA `0..34` and the last 34 sectors (plus any non-default GPT entry ranges) in a non-clobbering `.nfpart` file with SHA-256 verification before modifying the disk (unless `--no-backup`). `part restore-backup` verifies magic, header, payload SHA-256, and exact disk size before restoring.
- **Interactive TUI Partition Editor**: Opened with `p` (or `File -> Partition editor`) from the Pick/Regions screen. Operates in memory-staged preview mode with diff badges (including `↔ RESIZE`), `i`/`a`/`d`/`e`/`g`/`s`/`r`/`u`/`U`/`w`/`Esc`, mandatory typed filename confirmation, automatic backup, disk-only notice, and immediate `app.disk` reload.

### 6.20 Integrity checker and selective safe offline repair (`necrofs check`)

- Pure-Rust, OS-neutral checker (`src/check/`: `part`, `ext`, `fat`, `ntfs`, `hfs`, `apfs`) covering GPT/MBR partition tables and Ext2/3/4, FAT12/16/32, exFAT, NTFS, HFS+/HFSX, and unencrypted APFS.
- Default mode is strictly read-only (`O_RDONLY`, 0 bytes written), including across virtual disk and forensic containers (`.vhd`, `.vhdx`, `.qcow2`, `.vmdk`, `.vdi`, `.dmg`, `.E01`, `.aff4`).
- `--repair` defaults to `--dry-run` (0 bytes written). In-place repair requires BOTH `--allow-write` and `--i-understand-this-erases <EXACT_SOURCE>` (or `--out-image <NEW_FILE>` to keep `--source` strictly `O_RDONLY`), writes strictly to disk sectors only without notifying the OS kernel, refuses mounted/system disks and `--agent` writes (`HUMAN_REQUIRED`, exit 22), and refuses containers (`READONLY_CONTAINER`, exit 20).
- Selective safe fixes: backup header/superblock/boot/GPT restoration, FAT1→FAT2 sync, checksum/FSInfo recomputation, and clean orphan bitmap reclaim. Unsafe corruptions (cross-linked blocks, dirty journals/NTFS `$LogFile`, broken B-trees, and APFS with `APFS_REPAIR_UNSUPPORTED`) are honestly refused with guidance to run `dump` read-only first and then native OS `fsck`/`chkdsk`/`diskutil`.

### 6.21 Mount-free filesystem writes (`necrofs fs` and TUI `P`)

- Subcommands: `fs put`, `fs mkdir`, and `fs rm` (`src/fs_write/`: `fat`, `exfat`, `ext`), plus TUI `Place::Files` **`P`** host-file copy.
- Supported targets: **FAT16**, **FAT32**, **exFAT**, and **Ext2/Ext3/Ext4** raw disks and raw `.img` files.
- Honest refusals (exit 20, 0 bytes written): NTFS, HFS+/HFSX, APFS, and FAT12 (`FS_WRITE_UNSUPPORTED`), dirty/unrecovered filesystems (`DIRTY_FILESYSTEM`), insufficient space (`INSUFFICIENT_SPACE`), and virtual/forensic containers (`READONLY_CONTAINER`).
- Safety gates: defaults to `--dry-run`; in-place writes require BOTH `--allow-write` and `--i-understand-this-erases <EXACT_SOURCE>` (or `--out-image <NEW_FILE>` keeping `--source` strictly `O_RDONLY`); refuses mounted/system disks and `--agent` writes (`HUMAN_REQUIRED`, exit 22); writes strictly to disk sectors only (`sync_all()`, no kernel notifications).

### 6.22 Pro forensics, anomaly detection, bodyfile, and streaming compression

- Single-pass hashing and profiling (`src/forensics/`): computes `SHA-256`, `SHA-1`, `MD5`, Shannon entropy (`0.0–8.0`), and magic-byte MIME detection across `scan`, `filter`, and `dump` with zero extra reads.
- Selectors: `--hashset <FILE>` (flags `HASHSET_MATCH`), `--exclude-hashset <FILE>` (known-good whitelist), streaming `--grep <PATTERN>` (`--grep-ignore-case`), `mime:` globs, `flag:` matching, and MACB + `atime` filter predicates (`created>=`/`<`, `mtime>=`/`<`, `ctime>=`/`<`, `atime>=`/`<`).
- Anomaly flags: `TIMESTOMP_SUSPECT` (NTFS `$STANDARD_INFORMATION` predates `$FILE_NAME` by > 60 s), `HIGH_ENTROPY_MISMATCH` (>= 1024 B and entropy >= 7.8 on normally low-entropy extension), and `EXT_MIME_MISMATCH` (magic bytes disagree with file extension).
- Timelines: `timeline --format text|json|csv|bodyfile` (11-field Sleuth Kit `mactime` bodyfile with MD5 and MACB timestamps; CSV includes `atime`, `mtime`, `ctime`, `crtime`).
- Streaming archives and imaging: `dump --archive <FILE>` writes recovered files, `manifest.json`, `recovery.log`, and `SHA256SUMS` into `.tar.zst`, `.tar.gz`, or `.tar`. `image create --compress none|zst|gzip [--split BYTES]` records `raw_sha256`, `compressed_sha256`, and per-part hashes; `image write` refuses compressed/split sidecars. Bundled `zstd =0.14.3` / `zstd-sys =2.1.2` keep `BSD-3-Clause` across all 5 release targets.

### 6.23 Forensic disk containers: E01 and AFF4

- **E01 / EWF v1** (`src/disk/container/e01.rs`): read-only single- and multi-segment decoding (`.E01`, `.E02`–`.E99`, `.EAA`…) with symlink/traversal rejection, sequential geometry/GUID validation, and `EWF_SECTION_SKIPPED` warnings; EWF v2 (`.Ex01`) refused (`EWF_V2_UNSUPPORTED`). `image create --format e01` writes deflate-compressed EWF v1 with optional `--case-number`, `--evidence-number`, `--examiner`, `--description`, MD5 + SHA-1 + SHA-256 sidecars, and multi-segment splitting via `--split <BYTES>` (`alias = "segment-size"`).
- **AFF4 v1.0 ZIP64** (`src/disk/container/aff4.rs`, `forensic_codecs.rs`): strict `information.turtle` detection (plain ZIPs ignored), `aff4:ImageStream` bevy and `aff4:Map` sparse/zero streams, pure-Rust `stored`/`deflate`/`snappy`/`lz4` codecs, and honest `AFF4_ENCRYPTED` refusal. `image create --format aff4` accepts `--compression stored|deflate|snappy|lz4` (distinct from raw `--compress none|zst|gzip`); `--split`/`--segment-size` is refused for AFF4.
- Both expose `container_info` metadata across `devices --source` and `inspect` and are refused for mutating commands (`READONLY_CONTAINER`, exit 20).

### 6.24 Linux XFS (v4 and v5 CRC32C, read-only)

- Module: `src/fs_xfs/` (`superblock`, `ag`, `inode`, `dir`, `journal`, `volume`, `app`, `layout`) and `src/check/xfs.rs`.
- Supports XFS v4 and v5 (BE CRC32C verification reusing `fs_ext::kernel_crc32c`), allocation-group headers (`XAGF`/`XAGI`), short-form B+trees (`ABTB`/`ABTC`/`IABT`/`FIBT`), v2/v3 inodes, local/extent/BMAP forks, v2/v3 directories, xattrs, and circular log parsing (`0xFEEDBABA`).
- Integrated across `devices --source`, `inspect --live-tree`, `journal`, `timeline`, `scan`/`filter`/`dump` (including targeted `--only`), TUI, and read-only `necrofs check`. `--repair` is honestly refused (`XFS_REPAIR_UNSUPPORTED`).

### 6.25 Btrfs (single-device, read-only)

- Module: `src/fs_btrfs/` (`superblock`, `chunk`, `btree`, `volume`, `app`, `layout`) and `src/check/btrfs.rs`.
- Reads superblock mirrors (64 KiB, 64 MiB, 256 GiB), CoW B-trees, chunk/stripe mappings, subvolumes/snapshots, orphan leaf scanning, and inline/zlib/LZO/zstd extents.
- Honestly warns on backup superblocks (`BTRFS_BACKUP_SUPERBLOCK`), unverified checksum algorithms (`BTRFS_CSUM_UNSUPPORTED`), missing devices (`BTRFS_MISSING_DEVICE`), RAID5/6/10 (`BTRFS_RAID_UNSUPPORTED`), and orphan scan caps (`BTRFS_ORPHAN_SCAN_LIMIT`). `--repair` is honestly refused (`BTRFS_REPAIR_UNSUPPORTED`).

### 6.26 F2FS (read-only)

- Module: `src/fs_f2fs/` (`superblock`, `checkpoint`, `nat_sit`, `node`, `volume`, `app`, `layout`) and `src/check/f2fs.rs`.
- Decodes primary/backup superblocks, dual checkpoints (`CP_UMOUNT_FLAG`, `CP_ERROR_FLAG`, `CP_FSCK_FLAG`), NAT/SIT bitmaps, node/inline/direct/indirect layouts, and orphan node scanning with targeted `--only` and TUI support.
- Emits honest warnings for dirty checkpoints (`F2FS_VOLUME_DIRTY`), error/fsck flags (`F2FS_CP_ERROR_FLAG`, `F2FS_CP_FSCK_NEEDED`), `fscrypt` files (`F2FS_ENCRYPTED`), and scan bounds (`F2FS_ORPHAN_SCAN_LIMIT`, `F2FS_WALK_LIMIT`). `--repair` is honestly refused (`F2FS_REPAIR_UNSUPPORTED`).

### 6.27 Public Rust library crate and Cargo features (`src/lib.rs`, `src/api.rs`)

- Splits `necrofs` into a library crate (`src/lib.rs`) plus a thin binary entry point (`src/main.rs` calling `necrofs::run_cli()`).
- Cargo features: `default = ["cli", "tui", "update"]`, `cli = ["dep:clap"]`, `tui = ["cli", "dep:crossterm", "dep:unicode-width"]`, `update = ["dep:ureq"]`, and `[[bin]] name = "necrofs" required-features = ["cli"]`.
- Exposes `Error`, `Result<T>`, `BadRange`, `BlockReader`, and facade modules `disk`, `scan`, `extract`, `check`, `forensics`, `smart`, `part`, `part_resize`, and `image` without leaking `clap` or TUI internals.

### 6.28 Read-only S.M.A.R.T. health & hardware identity (`necrofs smart`, `devices --smart`)

- Module: `src/smart/` (`nvme`, `ata`, `health`, `platform`, `mod`). Zero external tools (`smartctl` is never invoked).
- Parses NVMe Identify Controller/Namespace and Log Page `0x02` plus ATA IDENTIFY DEVICE and SMART Data+Thresholds (SAT-4 pass-through on Linux, read-only OS storage queries on Windows, honest fallback on macOS).
- Strictly read-only (0 bytes written) and permitted in `--agent`. Flags failing drives as `CRITICAL_IMAGING_RECOMMENDED`, regular files as `NOT_A_PHYSICAL_DISK`, and warns on `PERMISSION_DENIED`, `SMART_UNSUPPORTED_BY_BRIDGE`, and `SMART_CHECKSUM_BAD`.

### 6.29 Smart used-blocks-only imaging & direct disk cloning (`image create --used-only`, `necrofs clone`)

- `image create --used-only` skips unallocated free blocks on clean Ext2/3/4, FAT12/16/32, exFAT, NTFS, and HFS+/HFSX volumes (falling back to full copy with `BITMAP_UNAVAILABLE_FULL_COPY` when no trustworthy bitmap is available).
- `necrofs clone` (`src/clone.rs`) clones disks, partitions, raw images, or supported containers directly onto an unmounted raw target with `--smart`, Backup GPT relocation, `--auto-expand`, safe staged `--auto-shrink` (never modifying `--source`), `--new-uuids`, and read-back verification (`--no-verify` skips).
- Defaults to `--dry-run`, requires BOTH `--allow-write` and `--i-understand-this-erases <EXACT_TARGET>`, refuses mounted/system/source-overlapping/undersized/container targets, and unconditionally refuses `--agent` (`HUMAN_REQUIRED`, exit 22). Writes go strictly to disk sectors only without notifying the OS kernel.

### 6.30 Two-image forensic diff & ransomware detection (`necrofs diff`, `necrofs::diff`)

- Compares two raw disks, partitions, or supported containers read-only across all 8 filesystem families (permitted in `--agent`).
- Reports `created`, `deleted`, `modified`, `renamed` (1-to-1 exact non-empty SHA-256 pairing), and `ransomware_suspect` entries (entropy jump `>= 1.5` reaching `>= 7.8`, or matching-prefix high-entropy replacement). `--blocks` (`--block-size`, default 4096) reports merged half-open `changed_ranges`.

### 6.31 Pure-Rust encrypted unlock & volume managers (`src/disk/volmgr/`)

- Adds read-only LUKS1/2 (PBKDF2, Argon2i/Argon2id, AF split, AES-XTS-plain64), BitLocker (48-digit recovery password, AES-128/256-XTS), LVM2 (linear/striped), and mdadm v1.2 (RAID0, RAID1 incl. degraded, RAID5 incl. 1-disk degraded XOR recovery) via `UnlockOptions` and `--member`.
- Secrets are never echoed. Missing/invalid keys, legacy AES-CBC/Elephant, and TPM-only volumes fail honestly with `UNLOCK_FAILED` (exit 20). In-place writes refuse unlocked/stacked volumes (`READONLY_CONTAINER`).

### 6.32 Remote HTTP-Range reading, streaming stdout imaging & OS artifacts

- `src/disk/remote.rs`: strictly read-only HTTP/HTTPS byte-range `BlockReader` (`HEAD` probe with 1-byte `Range` fallback, 64 KiB LRU cache capped at 16 MiB RAM, up to 1 MiB coalesced fetches) reusing optional `ureq` (`feature = "update"`). Mutating commands refuse remote URLs (`REMOTE_SOURCE_READONLY`, exit 22).
- `image create --out - [--compress none|zst|gzip] [--meta PATH] [--used-only]` streams image bytes directly to stdout without staging files (`--json`/`--agent` refused when stdout carries image bytes).
- `src/artifacts/` (`necrofs artifacts`, `necrofs::artifacts`): read-only extraction of SQLite deleted rows (`FREELIST`/`UNALLOCATED_CELL`/`WAL_FRAME`), Windows `.lnk`, Prefetch `.pf` (SCCA/MAM), `.evtx`, Registry `regf` hives, NTFS `Zone.Identifier` ADS, and macOS `com.apple.quarantine` xattrs.

### 6.33 Mount-free NTFS & HFS+/HFSX writes (`src/fs_write/{ntfs,hfs}.rs`)

- Extends `fs put`, `fs mkdir`, `fs rm`, and TUI `P` to NTFS (verified by `/usr/bin/ntfsfix -n` exit 0) and HFS+/HFSX raw disks/images under the same dry-run / `--out-image` / double-flag write gates.
- Refuses APFS and FAT12 (`FS_WRITE_UNSUPPORTED`), dirty volumes (`DIRTY_FILESYSTEM`), and BitLocker (`BITLOCKER_ENCRYPTED`).

### 6.34 Expanded TUI workflows (`src/tui/tools.rs`)

- Adds `h` (S.M.A.R.T. health view), `k`/`R` (check and safe repair dialog), `g` (imaging/clone wizard), `i` (forensic columns: entropy, MIME, flags, SHA-1/MD5), and `F4` anomaly-flag + MACB filters with 135 new Korean translations.

### 6.35 C ABI library & Python bindings (`ffi/`, `python/`)

- Workspace member `ffi/` (`necrofs-ffi`) exposes read-only JSON-in/JSON-out C functions (`cdylib`/`staticlib`/`rlib`) over `necrofs` (`default-features = false`) with `catch_unwind`, per-thread `necrofs_last_error()`, unknown-key rejection, and hand-written `ffi/include/necrofs.h`.
- `python/necrofs/` wraps the shared library via stdlib `ctypes` (`extract` defaults to `verify=True`).

### 6.36 Parser fuzz hardening (`src/fuzzing.rs`, `tests/fuzz_all.rs`)

- Deterministic zero-crate mutation-fuzz harness covering 43 targets (filesystems, partition tables, containers, decoders) and 7 regression tests fixing AFF4 Turtle UTF-8 escape panics, HFS+/FAT oversized pre-allocations, LZFSE `n_matches` hangs, and implausible file-size hangs/overflows (`IMPLAUSIBLE_FILE_SIZE`).
