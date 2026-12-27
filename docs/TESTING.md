# necrofs — Testing Strategy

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

## Running the fixed gates

Run `cargo test` with Python 3.11+, zstd, dumpe2fs and debugfs available. To produce a **new** fixture set in a checkout without tests/fixtures/images, run `FIXTURE_PYTHON=/path/to/python scripts/make_fixtures.sh` as an ordinary user with noninteractive sudo. That Python needs NumPy, SciPy and h5py. The generator creates its own 64 MiB regular files and double-checks the backing file and mount. It refuses to overwrite a set.

Each F1–F4 folder has before.img.zst, deleted.img.zst and expected.json. Schema 1 identifies variant, scenario and kernel, stores SHA-256 of both uncompressed images and retains dumpe2fs text. Each files entry includes absolute path, inode, size in bytes, content SHA-256, debugfs_stat and runs of logical/physical starting block plus length in filesystem blocks. Coordinates start at zero.

The live-tree gate compares each pre-deletion regular file with current debugfs stat and testb output and the captured content hash. For additional coverage run `cargo build && scripts/test_live_maps.sh` with noninteractive sudo. It uses disposable copies of F1 and F4 to check sparse holes, unwritten extents, an external extent leaf and double-indirect ext3 mapping against independently hashed files.

Stage 4 tests four S4 crash snapshots, four S6 removed trees and one F1/S8 reuse case in tests/fixtures/recovery, plus all S1 images. To regenerate in a checkout without that directory, run scripts/make_recovery_fixtures.sh. The rootless gate compares every output hash and mtime, SQLite evidence and half-open damage intervals. A stale-home-bitmap test requires replay to pass.

For disk exports, `cargo test --locked --test export` compares an automatically sized filesystem with the independent deletion oracle and checks help snapshots. The readback unit test changes a data byte after writing and requires exit code 1. Run `cargo build && scripts/test_export_loop.sh` as an ordinary user with noninteractive sudo to exercise the block writer. It uses only its own temporary images, checks refusal and source hashes, mounts the completed output read-only for an independent hash check, then detaches its loops.

For the third export review, run `scripts/test_unit_devices.sh` to trace the Rust unit tests and their children for host block-node lookups. The loop export gate also needs strace. It checks fsync, successful BLKFLSBUF on the same output descriptor and the subsequent read-only open. The recovery confidence tests compare manifests from directory, image and private loop exports.

## Stage 5 fixtures

Run `cargo test --test stage5` without privileges. The gates scan and export detached regular images, reusing a source-bound catalog and checking SHA-256 before and after each case. In S2 a new live file occupies part of the deleted NumPy array. The expected damaged ranges come from intersecting the two independently recorded physical maps. S3 commits 57,600 timestamp updates to cycle the journal. S7 alternates synchronous writes to two files, records the original map and digest offline, then deletes the target. Additional cases isolate an ext3 indirect block, a journal-only leaf, a free leaf and an uninitialized bitmap group.

The one-time producer `scripts/make_stage5_fixtures.sh` requires an ordinary user with sudo and an absent output directory. It uses owned temporary loop images only to produce the kernel state. The tests use the committed, compressed fixtures.

### Stage 6

Run `cargo test --locked --test stage6 -- --nocapture`. S3 compares output bytes with the original F1 digests before counting exact basenames. The denominator includes all nine original files. S5 compares the surviving replacement with its known text and the recovered previous version with the original F1 path and digest. The checked-in compressed overwrite image permits rootless replay. To create a fresh S5 fixture in a checkout without `tests/fixtures/stage6`, use `scripts/make_stage6_fixture.sh` with private loop access. The independent E test uses debugfs on a new regular file and Python's zlib and hashlib as the Git oracle.

## Stage 7

Run `cargo build --release --locked`, then `python3 tests/stage7_acceptance.py target/release/necrofs` for the 17-image S1–S8 matrix. The oracle hashes exported files independently and checks every file marked ok by original path. Run `python3 tests/stage7_performance.py target/release/necrofs` separately. It creates a 10 GiB sparse ext4 file, creates and deletes a probe script with debugfs, scans into a new catalog and verifies that the probe survived. The 300-second budget covers the scan command, including source hashing and catalog publication. Image preparation and independent before/after hashes are outside the timed interval. Both gates use unmounted regular files.

The Stage 7 cargo integration tests now run the 17-image matrix and use strace to observe the directory readback. They check the block-write confirmation with regular image paths before device access. Add `--dense` to the performance command to fill the image before formatting. Both performance scans enforce a 512 MiB address-space limit.

To exercise the block writer without mounting anything, run `scripts/test_export_loop.sh "$PWD/target/release/necrofs" --unmounted-only`. This includes missing, mismatched and agent confirmations, source/backing overlap, too-small loop capacity and a successful human-confirmed export followed by readback.

## Stage 8

Run `cargo test --locked --test stage8`. For a paired comparison, build main at `2c80c32` in a separate checkout and pass its binary as `--baseline` to `python3 tests/stage8_names.py target/release/necrofs`. Both executables receive the same read-only image, separate catalogs and empty destinations. The oracle hashes the exported bytes before comparing the basename. It also checks the input hash and every success claim. The unmodified kernel S3 is the no-name control. The bulk, numbered-neighbor and removed-tree cases use debugfs on private copies to preserve selected records. The F3 journal case merges one entry's length on a private copy without journal tag checksums. These controlled cases measure specific surviving clues.

The Stage 8 kernel case also reads the frozen F1 image made with Linux rm. It checks the deletion timestamp, zero size and empty block map before checking all nine exported paths and hashes. Separate regular-file tests exercise repeated inode allocation, conflicting hints, duplicate output basenames and damaged 64 KiB directory records.

## Stage 11

The unprivileged suite checks USB partition discovery against a private sysfs layout and compares directory modification times with the pre-deletion debugfs records. For the explicit Linux device gate, build the debug binary and run `scripts/test_device_input.sh` as an ordinary user with noninteractive sudo. It attaches one unmounted fixture with a read-only loop, selects its path from the CLI listing, inspects it, detaches it and compares the backing SHA-256.

## Whole disks and other operating systems

`cargo test --locked --test portable` runs unchanged on Linux, macOS and Windows and needs no Python, zstd or e2fsprogs. It unpacks the stored fixtures with a Rust decoder, builds whole-disk images in memory (GPT, MBR with a logical partition, a destroyed table, a filesystem that has lost its first megabyte and is then read through its backup superblock), runs the real binary with an empty PATH and compares every recovered file with the SHA-256 recorded before deletion. On Linux one test also runs the flow in a private mount namespace where /proc/filesystems lists no Ext, no kernel modules exist and /usr/sbin is empty, and checks that image output then names the missing tool. Where no namespace can be made it traces system calls instead. If neither is possible it fails, because nothing was verified.

`cargo test --locked --bin necrofs disk::` covers the table and superblock parsers with images made byte by byte, including 1,500 rounds of deterministic damage. Device naming and the in-use decision are tested per operating system with made-up facts: a sysfs tree and mount table for Linux, registry and mount records for macOS, driver and volume answers for Windows. The macOS and Windows rules need no system call (`safety/platform/macos/rules.rs`, `windows/rules.rs`), so their tests run in `cargo test --bin necrofs` on every system, the Linux development machine included. The calls that collect the real facts on macOS and Windows run only there.

`cargo test --locked --bin necrofs recover::` cuts a full scan at block-group boundaries and continues it, changes the disk under an unfinished scan, and flips a hundred blocks of fixed images. These tests unpack the fixtures with a Rust decoder and run on all three systems. The tests in `recover::tests::mounted` and the doctor test fabricate Linux mount tables and run on Linux only. `tests/scan_modes.py` (Linux, Python) compares regions of whole-disk images with partition images, traces that every read stays inside the selected bytes, and kills and continues a scan.

`.github/workflows/portable.yml` runs the build, the tests and the portable flow on ubuntu-latest, macos-latest and windows-latest, then attaches a virtual disk made on the spot (a VHD on Windows, a raw image with `hdiutil` on macOS, a read-only loop device on Linux) and recovers through the real device path, comparing hashes and the virtual disk before and after. The same is done with a disk that has no partition table and no primary superblock. Another step detaches the disk during a scan and expects exit code 23, attaches it again and scans again, then detaches it once more after the scan has begun to keep its progress and expects the next run to go on from there. On macOS and Windows `doctor` must judge the machine's own system disk to be in use; no byte of it is read. On macOS the screen is driven through a pseudo-terminal. The device scripts refuse to run unless `NECROFS_DEVICE_TEST=throwaway-machine` is set. On a Mac, `sh scripts/mac_check.sh` is the short manual check. What passed there is marked in docs/PLATFORMS.md. See docs/PLATFORMS.md for the table of what was run where.

## Terminal screen

`cargo test --bin necrofs tui` draws every screen and feeds keys and mouse events without a terminal, so it runs on Linux, macOS and Windows. It records the main screens as text in `src/tui/snapshots`, checks that no wording is cut at 80×24 in any language, and covers each case of the system language. `cargo test --test tui` starts the real program in a pseudo-terminal (Unix only) and goes from a whole-disk image to recovered files compared by hash. It assembles MBR and GPT disks byte by byte from the fixture images, destroys tables, stops scans, sends signals and forces a crash. No device is opened. Set `NECROFS_SHOTS` to a directory to keep each screen as text and with colors.

## FAT and exFAT

Every FAT and exFAT image is built in code, byte by byte from fatgen103 and the exFAT specification (`tests/common/fat.rs`): no mkfs, mount, loop device or sudo, and no real device. The same builder serves the unit tests and the program tests.

`cargo test --bin necrofs fs_fat::` (19 tests) checks recognition by cluster count, deleted files with long and short names on FAT12, FAT16 and FAT32, a fragmented live file read through its chain, a deleted file whose assumed cluster a live file now owns (PARTIAL, the live file named), a first FAT repaired from the second, cycles and out-of-range links, folders that point at each other, files of a deleted folder and a deleted folder whose cluster was reused, the FAT32 backup boot sector, exFAT NoFatChain files, a surviving exFAT chain, reused exFAT clusters, the exFAT backup boot region, a damaged entry set, and the checksum and time formulas against the specifications. `random_damage_never_panics_or_hangs` flips random bytes and whole sectors in FAT12, FAT16, FAT32 and exFAT images (490 damaged images) and reads each one fully; `hostile_tables_are_bounded` links every cluster of a FAT32 volume into one loop. Each runs on its own thread and fails after 60 seconds.

`cargo test --test fat` runs the real program with an empty PATH: an MBR disk with an exFAT partition is listed by `devices`, inspected with its live tree, scanned quick and full, filtered by `engine:directory`, dumped and compared byte for byte, answered by `journal` with NO_JOURNAL and planned without a timeline step; the image is unchanged. FAT32 and FAT16 images are scanned and dumped the same way. `cargo test --bin necrofs tui::tests::an_exfat` opens, scans, previews and explains an exFAT volume through the screen's door in English and Korean.

Not done: a volume written by Windows, macOS, a camera, mkfs.fat or mkexfatfs. Running those tools would need a root or a container and is left to a person (TESTING 7.2 describes the procedure for Ext).

## HFS+, HFSX and APFS

Every HFS+, HFSX and APFS image is built byte by byte in Rust (`tests/common/mac.rs`) strictly from Apple TN1150, Apple File System Reference and Apple's BSD-3-Clause LZFSE format specification. No `mkfs`, `hdiutil`, `newfs_*`, `mount`, `losetup`, `sudo` or real device is ever used.

- `cargo test --locked --bin necrofs fs_mac::` covers HFS+ journaled recovery (`EXACT_EXTENT` / `VERIFIED`), resource forks (`.rsrc`), hard links via `HFS+ Private Data/iNode<N>`, Extents Overflow B-trees (10 extents), reused blocks (`PARTIAL` + `reused_by`), zero-filled blocks (`TRIMMED_SUSPECT`), case-sensitive HFSX with Alternate Volume Header fallback and wrapped journal (`JOURNAL_WRAPPED`), APFS snapshots (`SNAPSHOT`), prior checkpoints (`CHECKPOINT`), orphan leftover B-tree nodes (`MAPPED_ORPHAN`), clones (`CLONED_EXTENT`), all six `com.apple.decmpfs` modes (zlib 3/4, LZVN 7/8, LZFSE 11/12), non-macOS NFD→NFC normalization, encrypted APFS refusal (`ENCRYPTED_APFS`), and 200 rounds of random corruption fuzzing bounded to 60 seconds.
- `cargo test --locked --test mac` runs the real `necrofs` binary with an empty `PATH` through `devices --source`, `inspect --live-tree`, `journal`, `timeline`, `scan --quick`, `scan --full`, `filter` (`engine:journal`, `engine:snapshot`, `engine:checkpoint`), and `dump`, comparing SHA-256 byte for byte and verifying the source images remain unchanged.

Not done: volumes written by macOS itself (or `libcompression`-encoded `decmpfs` files). Checking against real macOS-written images is left to a person on a Mac.

## NTFS

Every NTFS image is built in Rust code strictly from public format documentation (`tests/common/ntfs.rs`): no `mkntfs`, `mount`, `losetup`, `sudo`, or real block devices.

`cargo test --locked --bin necrofs fs_ntfs::` (10 tests) checks boot sector vs BitLocker vs garbage detection, backup boot sector fallback, `$MFTMirr` fallback, signed-delta and sparse data runs, LZNT1 round-trip compression/decompression (compressible, incompressible, overlapping RLE, bad headers/tokens/caps), FILETIME and USA fixup verification (`FIXUP_MISMATCH`), live tree with fragmented `$MFT`, Win32 vs DOS 8.3 alias, fragmented non-resident file, sparse file, LZNT1-compressed file, Alternate Data Stream (ADS), `$ATTRIBUTE_LIST` extension record, `INDX` B+tree child, EFS detection, deleted files (`MFT_RESIDENT`, `RECORDED_RUN` with USN V2/V3, `HEURISTIC` uncorroborated + `JOURNAL_WRAPPED`, `PARTIAL` with `reused_by`, `TRIMMED_SUSPECT`), and `random_corruption_fuzz_never_panics_or_hangs` (300 randomly corrupted images with whole-sector wipes under a 60-second timeout).

`cargo test --locked --test ntfs` (3 tests) runs the real binary with an empty `PATH` on MBR-wrapped NTFS (listing via `devices`, `inspect --live-tree` with SHA-256 and ADS/EFS, `journal`, `timeline`, `plan`, `scan --quick`/`--full`, `filter engine:mft`, and `dump` SHA-256 comparison with unchanged source image), backup boot sector fallback + BitLocker refusal, and GPT NTFS partition detection. `cargo test --locked --bin necrofs tui::tests::an_ntfs` checks the TUI open/scan/preview/trace path in English and Korean.

Not done: volumes formatted by Windows or `mkntfs`.

## Selective Zero-Fill (`wipe`)

- `cargo test --locked --bin necrofs wipe::` (3 tests) covers CLI mode resolution (`--dry-run` default, missing confirmation flag refusals, `--agent` override refusals, `--out-image` conflicts), refusal of even read-only mounts for in-place wipes (`LIVE_SOURCE`, exit 22), and exact `O(p * t)` glob matching including `**/`.
- `cargo test --locked --test wipe` (7 tests) runs the real `necrofs` binary with an empty `PATH` on synthetic images (`tests/common/{ext,fat,mac,ntfs}.rs`) and a disposable unpacked copy of the real kernel-created Ext4 fixture `F1/deleted.img.zst` (no `/dev`, `mount`, `losetup`, `mkfs`, or `sudo`):
  - Safety gates: default and explicit `--dry-run` (source SHA-256 unchanged, target & journal ranges + `SSD_WEAR_LEVELING_CAVEAT`), single-flag refusals, `--agent` NDJSON refusal (`HUMAN_REQUIRED`, exit 22) and `--agent --dry-run` allowance, and `--out-image` refusal of existing files or source aliases.
  - Ext4 (`csum_v3` and `csum_v2` plus real kernel `F1/deleted.img.zst` copy): `--out-image` and in-place wipes, shared block skip protecting `/live.txt`, JBD2 `csum_ok: true` preservation, other deleted file SHA-256 integrity, and `--clear-journal` (superblock reset with `s_start = 0`, ring blocks zeroed).
  - FAT32 (VFAT LFN, mid-directory contiguous deleted file) and exFAT (`NoFatChain` + FAT-chained, mid-directory `SetChecksum`): clusters zeroed, target gone from `scan`, surviving live and deleted files 100% SHA-256 intact.
  - NTFS: deleted resident file + ADS, deleted non-resident file, reused cluster skipped, `$UsnJrnl:$J` and `$LogFile` scrubbed with no `FIXUP_MISMATCH`, live and other deleted files 100% SHA-256 intact, and `--clear-journal`.
  - HFS+ (journaled): `deleted.txt` data and resource fork blocks zeroed, `reused.bin` skips live block 16 and zeroes block 31, journal checksums remain `checksum_ok: true`, surviving live and deleted files (`live.txt`, `frag.bin`, `보고서.txt`) 100% SHA-256 intact, and `--clear-journal`.
  - APFS: honest refusal containing `APFS_COW_UNSUPPORTED` with source SHA-256 unchanged.

Not done: physical SSD/NVMe/USB flash hardware erasure checks (impossible to guarantee due to FTL wear leveling; reported via `SSD_WEAR_LEVELING_CAVEAT`), real `/dev` block devices, and fragmented already-deleted FAT files (whose cleared FAT chains cannot locate non-contiguous trailing clusters).

## Virtual disk containers and imaging

Every container image and imaging test runs solely on synthetic bytes built in Rust (`tests/common/containers.rs`) and temporary regular files. No real `/dev` devices, `mount`, `losetup`, `sudo`, or external VM tools are used.

- `cargo test --locked --bin necrofs -- disk::container image::` covers byte-for-byte round-trips across VHD (fixed/dynamic), VHDX (fixed/dynamic), QCOW1, QCOW2 (v2/v3 with deflate + zero clusters), VMDK (monolithicSparse, streamOptimized, single-extent flat descriptor), VDI (fixed/dynamic), and DMG (raw/zero/zlib/LZFSE) without file extensions; honest refusals for differencing/backing/encrypted/unsupported-codec/path-traversal inputs; `QCOW2_DIRTY` warning; 300-round random-corruption fuzzing under a 60-second budget; and `image create` bad-sector retry, unplug (`SOURCE_GONE`), resume, and range-merging unit tests.
- `cargo test --locked --test containers` runs the real `necrofs` binary on Ext4 inside QCOW2 v3/VHD fixed, FAT32 inside VHD dynamic/VDI dynamic/VMDK sparse, NTFS MBR inside VHDX dynamic/VMDK streamOptimized, and HFS+/APFS inside DMG (zlib+LZFSE), checking `devices --source`, `inspect`, `scan`, and `dump` SHA-256 equality with unchanged containers.
- `cargo test --locked --test imaging` verifies `necrofs image create` (`whole_disk`, `partition`, container unpack, resume, exit 20 same-storage refusal) and `necrofs image write` (default dry-run, missing flag refusal exit 22, unconditional `--agent` refusal `HUMAN_REQUIRED` exit 22, `SCOPE_MISMATCH` exit 20, oversized refusal exit 20, and container-to-raw write with read-back SHA-256 verification).

Not done: containers written by QEMU, Hyper-V, VMware, VirtualBox, or macOS `hdiutil`.

## Unified live + deleted scan and targeted fast scan (`--only`)

- `cargo test --locked --test live_and_targeted` verifies across synthetic Ext4, FAT32/exFAT, HFS+, APFS (including `decmpfs`), and NTFS (including LZNT1 and ADS) images that:
  - `scan` returns `LIVE` and `DELETED` files together with explicit `live_files`/`deleted_files`/`previous_versions` JSON counts and `[LIVE]`/`[DELETED]` CLI labels.
  - `filter` handles `kind:live`, `kind:deleted`, `state:live`, `engine:live`, and `status:LIVE`.
  - `dump` extracts both intact `LIVE` files (`files/`, `ok: true`, `status: "LIVE"`) and `DELETED` files byte-for-byte while leaving the source image untouched.
  - `scan --only`, `dump --only`, and `plan --only` run without `--catalog`, report `scan_kind: "targeted"`, `source_sha256: null`, and `not_examined` containing `source_hash` and `free_block_sweep`, match Hangul NFC/NFD names on HFS+/APFS, and emit `TARGETED_NO_MATCH` when no file matches.

## Partition table editor (`necrofs part` and TUI)

All partition-editor tests run exclusively on synthetic raw `.img` files in temporary directories (no real `/dev`, `mount`, `losetup`, `mkfs`, or `sudo`).

- `cargo test --locked --test part_editor` (5 integration tests):
  - `part init --scheme gpt|mbr`: dry-run writes 0 bytes; single flag and wrong confirmation spelling fail exit 22; `--agent` refuses writes with `HUMAN_REQUIRED` (exit 22) while permitting `part list` and `--dry-run`; double-gated GPT init produces valid Protective MBR + Primary/Backup GPT CRC32s and `kernel_notified: false` with the disk-only notice; MBR re-init clears stale GPT headers at LBA 1 and last LBA.
  - GPT & MBR full lifecycle (`add`, overlap refusal, `edit`, shrink refusal, `grow` with `resize2fs` notice, `delete`, `necrofs devices --source` parsing), automatic pre-write `.nfpart` backup, exact byte-for-byte rollback with `part restore-backup`, and tampered backup checksum rejection.
  - `part repair` restoring a corrupted Primary GPT header from Backup GPT and a corrupted Backup GPT header from Primary GPT.
  - `part recover` rediscovering both Ext4 (`F1/deleted.img.zst`) and FAT32 on a disk with completely zeroed table sectors, rebuilding a valid GPT readable immediately by `devices --source` and `scan --quick --partition 1`.
  - Honest `READONLY_CONTAINER` refusal on `.qcow2` and `.vhd` files.
- `src/tui/tests.rs` (`partition_editor_stages_undos_discards_and_writes_with_confirmation`): opens with `p`, stages `init GPT`, tests `Esc` discard prompt (0 bytes written), stages `init GPT` + `add` + `delete` + `u` undo, renders EN and KO frames cleanly, rejects mismatched typed confirmation (0 bytes written), confirms exact filename write (valid GPT + `.nfpart` backup + disk-only notice), and verifies immediate `app.disk` reload.

## Offline partition + filesystem resizer (`necrofs part resize` and TUI `s`)

- `src/part_resize/tests_{fat,ext,ntfs_hfs}.rs` (24 unit tests):
  - **FAT16/FAT32 & exFAT** (10 tests): tail-occupied files, straddling fragmented files, tail subdirectories, tail FAT32 root directory with bad head clusters, exFAT `NoFatChain`-to-FAT conversion across fragmented head free space, tail Allocation Bitmap and Up-case Table relocation, bitmap cluster growth, FAT16 > 65,536 sector grow, no-op zero-write, honest zero-write refusals, and real **`/sbin/fsck.vfat -n`** and **`/sbin/fsck.exfat -n`** exit 0 on Linux.
  - **Ext2/Ext3/Ext4** (7 tests): tail-group data/directory/htree/xattr/extent/classic-indirect relocation, extent tree depth `0 -> 1` splitting, tail-group inode + nested subdirectory + hardlink relocation with full `metadata_csum` CRC32C updates, partial last-group grow and new block-group creation (including reserved GDT consumption), disposable copies of real kernel-created `F1` and `F2` fixtures, honest zero-write refusals, and real **`/sbin/e2fsck -fn`** exit 0 on Linux.
  - **NTFS & HFS+/HFSX & APFS** (7 tests): tail-occupied runs, boundary-straddling files, named ADS, `$Bitmap` relocation, USA fixup resealing, Backup Boot Sector at new last sector, HFS+/HFSX data and resource forks across Catalog and Extents Overflow B-trees, MSB Allocation File bitmap, Alternate Volume Header at `new_end - 1024`, byte/block grow, no-op zero-write, and honest zero-write refusals including `APFS_RESIZE_UNSUPPORTED`.
- `cargo test --locked --test part_resize` (5 end-to-end GPT CLI tests):
  - FAT32 GPT tail shrink (`--dry-run`, `--out-image` keeping `--source` SHA-256 unchanged, in-place shrink with `.nfpart` backup, `necrofs scan`/`dump` byte-for-byte SHA-256 match, `/sbin/fsck.vfat -n` exit 0) and `--size max` grow (`/sbin/fsck.vfat -n` exit 0).
  - exFAT GPT tail shrink (`NoFatChain` conversion, `/sbin/fsck.exfat -n` exit 0) and `--size max` grow (`/sbin/fsck.exfat -n` exit 0).
  - Ext4 GPT (`F2` fixture) shrink (64 MiB -> 32 MiB) and grow (32 MiB -> 48 MiB) with `inspect --live-tree` SHA-256 match and `/sbin/e2fsck -fn` exit 0.
  - NTFS & HFS+ GPT tail shrink and grow verifying Backup Boot Sector / Alternate Volume Header relocation and `inspect --live-tree` SHA-256 match.
  - Safety gates and honest refusals: single flag / mismatched confirmation / `--agent` write (exit 22, 0 bytes written), `--agent --dry-run` (exit 0), `OVERLAPPING_PARTITION`, `INSUFFICIENT_SPACE`/`FAT_TYPE_BOUNDARY`, `DIRTY_FILESYSTEM`, `APFS_RESIZE_UNSUPPORTED`, and `READONLY_CONTAINER` (exit 20, 0 bytes written).
- `src/tui/tests.rs` (`partition_editor_resizes_ext4_partition_with_confirmation`): opens a GPT `.img` containing Ext4 `F2`, navigates `p` -> `s`, stages a 64 MiB -> 32 MiB shrink (`↔ RESIZE`), confirms `w` with exact filename, verifies `.nfpart` backup, GPT partition length `32 MiB`, superblock size `32 MiB`, and 100% live-file SHA-256 match.

## Integrity checker & safe offline repair (`necrofs check`)

- `cargo test --locked --test check_fsck`: validates read-only `necrofs check` across GPT/MBR (corrupt primary/backup CRC32), Ext2/3/4 (bad superblock/group descriptor, orphan bitmap, dirty journal, cross-linked blocks), FAT12/16/32 & exFAT (FAT1/FAT2 mismatch, FSInfo drift, backup boot sector), NTFS (backup boot sector, `$Bitmap`, dirty `$LogFile`), HFS+/HFSX (alternate volume header, allocation bitmap), and APFS (read-only Fletcher-64 validation + honest `APFS_REPAIR_UNSUPPORTED` refusal), plus `--repair` safety gates (`--dry-run`, `--out-image`, confirmation flags, `--agent` exit 22, `READONLY_CONTAINER` exit 20), real `/sbin/e2fsck -fn` / `/sbin/fsck.vfat -n` / `/sbin/fsck.exfat -n` checks where available, and read-only container checks.

## Mount-free filesystem writes (`necrofs fs` and TUI `P`)

- `cargo test --locked --test fs_write`: exercises `fs put`, `fs mkdir`, and `fs rm` across FAT16, FAT32, exFAT, and Ext2/3/4 (`--dry-run`, `--out-image`, in-place double-flag confirmation, overwrite, non-empty directory refusal, dirty/container/unsupported refusal with `FS_WRITE_UNSUPPORTED`/`DIRTY_FILESYSTEM`/`READONLY_CONTAINER`, `--agent` exit 22), verifying SHA-256 read-back via `necrofs scan`/`dump` and real Linux `/sbin/fsck.vfat -n`, `/sbin/fsck.exfat -n`, and `/sbin/e2fsck -fn`.
- `src/tui/tests.rs`: verifies `Place::Files` `P` host-file copy dialog, confirmation gate, and refresh.

## Pro forensics, anomaly checks, bodyfile & streaming compression

- `cargo test --locked --test forensics_and_compress`: validates single-pass SHA-256/SHA-1/MD5, `--hashset` (`HASHSET_MATCH`) and `--exclude-hashset`, MACB + `atime` filters (`created`, `mtime`, `ctime`, `atime`), anomaly flags (`TIMESTOMP_SUSPECT`, `HIGH_ENTROPY_MISMATCH`, `EXT_MIME_MISMATCH`), `mime:` globs, streaming `--grep`/`--grep-ignore-case`, `timeline --format bodyfile` (11-field Sleuth Kit `mactime`) and CSV/text, `dump --archive` (`.tar.zst`, `.tar.gz`, `.tar` with `manifest.json`, `recovery.log`, `SHA256SUMS`), and `image create --compress zst|gzip [--split ...]` (dual SHA-256s, split reassembly, and `image write` refusal on compressed/split sidecars).

## Forensic disk containers: E01 & AFF4

- `cargo test --locked --test forensic_containers`: round-trips single- and multi-segment E01 / EWF v1 (`--segment-size` / `--split` alias, missing segment refusal, symlink refusal, `EWF_V2_UNSUPPORTED`) and AFF4 v1.0 ZIP64 (`stored`, `deflate`, `snappy`, `lz4`, `aff4:Map` sparse/zero streams, plain ZIP non-misidentification, `AFF4_ENCRYPTED`) across GPT Ext4 + FAT32 + NTFS images, verifying `devices --source` `container_info`, `inspect`, `scan`, `dump` SHA-256 matches, and `READONLY_CONTAINER` refusals for write commands.

## v0.8.0 additions (XFS, Btrfs, F2FS, library crate, S.M.A.R.T., smart clone)

- `cargo test --locked --test xfs`: synthetic XFS v4 and v5 CRC32C images (`devices`, `inspect --live-tree`, `journal`, `timeline`, `scan`/`dump`, targeted `--only`, read-only `check`, `XFS_REPAIR_UNSUPPORTED`).
- `cargo test --locked --test btrfs`: synthetic single-device Btrfs images (superblock mirrors, chunk mapping, snapshots, orphan leaves, inline/zlib/LZO/zstd extents, honest RAID/missing-device/checksum warnings, `BTRFS_REPAIR_UNSUPPORTED`).
- `cargo test --locked --test f2fs`: synthetic F2FS images (dual checkpoints, NAT/SIT, inline/direct/indirect layouts, orphan scan, `fscrypt` warning, targeted `--only`, `F2FS_REPAIR_UNSUPPORTED`).
- `cargo check --locked --no-default-features --lib`, `cargo clippy --locked --no-default-features --lib -- -D warnings`, `cargo test --locked --doc`, and `cargo test --locked --test lib_api`: verifies the standalone public Rust library crate API (`disk`, `scan`, `extract`, `check`, `forensics`, `smart`, `part`, `part_resize`, `image`, `BlockReader`).
- `cargo test --locked --test smart`: synthetic NVMe 2.0 and ATA/ACS-4 S.M.A.R.T. dumps via `--from-dump`, `CRITICAL_IMAGING_RECOMMENDED`, checksum warnings, and `NOT_A_PHYSICAL_DISK` for regular files (no `/dev` access).
- `cargo test --locked --test smart_clone`: `image create --used-only` and `necrofs clone` (`--smart`, Backup GPT relocation, `--auto-expand`, staged `--auto-shrink`, `--new-uuids`, read-back verification, `EXT4_BG_BLOCK_UNINIT`, and double-flag / `--agent` exit 22 safety gates).

## v0.9.0 additions (diff, unlock/volmgr, remote & artifacts, NTFS/HFS+ writes, TUI, FFI)

- `cargo test --locked --test diff` (4 tests): two-image read-only diff across filesystems/containers (`created`, `deleted`, `modified`, `renamed`, `ransomware_suspect`, and `--blocks` merged ranges).
- `cargo test --locked --test unlock_volmgr` (11 tests): FIPS/RFC crypto vectors (AES-128/256, AES-XTS, AES-CCM, HMAC/PBKDF2, BLAKE2b/Argon2id, AF split), LVM2 linear/striped, mdadm RAID0/1/5 (healthy & degraded), LUKS1/2, BitLocker 48-digit recovery password, and `UNLOCK_FAILED` secret redaction.
- `cargo test --locked --test remote_and_artifacts` (3 tests): loopback HTTP/HTTPS byte-range `BlockReader` (LRU cache, transparent containers, `REMOTE_SOURCE_READONLY`), `image create --out -` streaming stdout, and `artifacts` (SQLite deleted rows, `.lnk`, `.pf`, `.evtx`, `regf`, `Zone.Identifier`, `com.apple.quarantine`).
- `cargo test --locked --test fs_write_ntfs_hfs` (4 tests): mount-free `fs put/mkdir/rm` on NTFS (`/usr/bin/ntfsfix -n` exit 0) and HFS+/HFSX (including NFD split and `--out-image`), plus zero-byte refusals (`FS_WRITE_UNSUPPORTED`, `BITLOCKER_ENCRYPTED`).
- `cargo test --locked --lib tui::` & `cargo test --locked --test tui` (7 integration tests): S.M.A.R.T. `h`, check/repair `k`/`R`, image/clone wizard `g`, forensic columns `i`, `F4` flags/MACB filters, and EN/KO snapshot/translation parity (`0.9.0`).
- `cargo test --locked -p necrofs-ffi` (9 Rust harness tests: `abi.rs` 7, `c_smoke.rs` 1 linking C99 against `libnecrofs_ffi.a`, `python.rs` 1 running 12 Python tests in `python/tests/test_necrofs.py`).

## Robustness fuzzing (zero-crate mutation harness)

`tests/fuzz_all.rs` (backed by `#[doc(hidden)] pub mod fuzzing` in `src/fuzzing.rs`) runs deterministic mutation fuzzing with zero extra crates across 43 targets:

- **Filesystems (15 targets):** `ext4`, `ext3`, `ext2`, `fat12`, `fat16`, `fat32`, `exfat`, `ntfs`, `hfsplus`, `hfsx`, `apfs`, `xfs-v5`, `xfs-v4`, `btrfs`, `f2fs`.
- **Partition tables (2 targets):** `gpt`, `mbr-ebr`.
- **Virtual & forensic containers (12 targets):** `vhd-fixed`, `vhd-dynamic`, `vhdx`, `qcow1`, `qcow2`, `vmdk-sparse`, `vmdk-stream`, `vdi`, `dmg`, `e01`, `aff4`, `aff4-map`.
- **Direct decoders (14 targets):** `smart-nvme`, `smart-ata`, `lzfse`, `lzfse-v1`, `lzfse-v2`, `lzvn`, `lznt1`, `lzo1x`, `btrfs-lzo`, `snappy`, `lz4`, `f2fs-lz4-cluster`, `turtle`, `zip64-extra`.

Each case runs in-process under `catch_unwind` with a per-case wall-clock hang budget (`NECROFS_FUZZ_CASE_SECS`, default 60 s) and a thread-local `GlobalAlloc` cap (`SOFT_ALLOC_CAP = 256 MiB`, `HARD_ALLOC_CAP = 2 GiB`). Default `NECROFS_FUZZ_ITERS=4` keeps CI fast (5 cases per image target, 101 cases per decoder target, finishing in well under 60 s). Deep local sweeps ran 10,001 cases per decoder (140,014 total post-fix across 14 decoders) and 402–502 cases per volume/container/table target across two seeds (all 0 findings post-fix).

### Bugs found and fixed (`regressions_do_not_panic_hang_or_overallocate`)

1. **AFF4 Turtle UTF-8 escape panic (`src/disk/container/aff4.rs`):** escaping a multibyte UTF-8 character in `read_turtle_string` advanced the byte cursor by 1 instead of `ch.len_utf8()`, causing a slice panic on a non-character boundary.
2. **HFS+ B-tree fork over-allocation (`src/fs_mac/hfs/btree.rs`):** `ForkReader::read_at` pre-allocated `Vec::with_capacity(len)` from on-disk `logical_size` before verifying mapped extents covered the range or capping the initial reserve to `MAX_FILE_READ_CHUNK`.
3. **FAT/exFAT premature table allocation (`src/fs_fat/table.rs`, allocation audit):** `Table::read` allocated the full cluster table before checking that a FAT copy fit inside `media.len()` and before bounding the cluster count against source length.
4. **XFS implausible file-size hang (`src/fs_xfs/volume.rs`, `xfs-v5` case 1):** a corrupted big-endian `di_size` (4 GiB on a 1 MiB image) caused `live_sha256` and `stream_extents` to iterate and hash gigabytes of trailing sparse zeros (with per-block allocations and unchecked `startoff + blockcount`). Both paths now bound claimed sizes to `media.len() * 2` (floor 16 MiB), reuse zero buffers, skip sparse gaps without block-by-block loops, and mark truncated claims `PARTIAL` with `IMPLAUSIBLE_FILE_SIZE`.
5. **LZFSE `bvx1`/`bvx2` match-count hang (`src/fs_mac/apfs/decmpfs.rs`, `lzfse-v1` cases 7023/8740/9053):** huge `n_matches` paired with zero-bit/zero-length FSE tables spun `decode_lzfse_payload` without consuming input or producing output. Rejected when `n_matches > n_raw + 4`.
6. **NTFS implausible file-size and run-length hangs (`src/fs_ntfs/volume.rs`, `src/fs_ntfs/runs.rs`, `ntfs` case 199):** corrupted `$DATA` `data_size` (817 PiB on a small image) hung `live_sha256` and `stream_plan` while hashing zeros; `to_ext_runs` and `slice_by_unit` now also bound hostile run lengths (`MAX_PIECES_PER_RUN`, `max_vcn`).
7. **F2FS & Btrfs implausible file-size hangs (`src/fs_f2fs/volume.rs`, `src/fs_btrfs/volume.rs`, `f2fs` case 9):** corrupted `i_size` (281 TiB on a 26 MiB F2FS image) hung `stream_plan`. Both F2FS and Btrfs now apply the same `media.len() * 2` (floor 16 MiB) sparse cap and flag `IMPLAUSIBLE_FILE_SIZE` when exceeded.

Not exercised: real physical block devices (`/dev/*`), real OS system-disk rejection on live hardware, live mounted partition rejection on a mounted block device, images produced by `mkfs.xfs`/`mkfs.btrfs`/`mkfs.f2fs`/EnCase/FTK Imager/`aff4imager`/QEMU/Hyper-V/VMware/VirtualBox/`hdiutil`, or Windows/macOS native `chkdsk`/`fsck_hfs`.
