# Changes

## 1.2.0

Integrates all four `v1.2.0` feature bundles with **zero new external crates** (`zstd =0.14.3` & `zstd-sys =2.1.2` stay pinned): adds a **Norton Disk Doctor (NDD)-style visual 2D sector map & Hex+ASCII sector inspector** (`necrofs map`, TUI `M`), a **mount-free volume & partition metadata editor** (`necrofs meta show|set`, TUI `E`), **expanded TUI recovery & triage workflows** (`g` multi-pass rescue wizard, `F5` export to formatted `.img`, `O` fast targeted find / CLI `scan --stop-after`, `B` boot diagnostics), and **completed real OS tool interoperability** (ISO 9660 `xorriso`, SquashFS, UDF, macOS APFS `hdiutil`, and OpenZFS graceful skip).

### New

- **Visual 2D sector map & Hex+ASCII sector inspector (`src/sectormap.rs`, `necrofs map`, TUI `M`, `necrofs::api::sectormap`)**:
  - Strictly read-only (`O_RDONLY` / `BlockReader::read_shared`, permitted in `--agent` mode) downsampled 2D grid with strict visual priority (`Bad > Metadata > Journal > Deleted > Used > Free`), zoom windowing, rescue-mapfile bad-sector overlay, and optional deleted-file discovery pass.
  - Classic 16-byte Hex+ASCII sector viewer with header annotations (MBR, GPT, Ext, FAT/exFAT, NTFS VBR/FILE/INDX, HFS+/HFSX, XFS, Btrfs, F2FS, JBD2), ANSI colors on terminals, and ASCII fallback when piped or `NO_COLOR` is set.
  - TUI `M` (on Pick or Files, or `File -> Disk sector map`) with arrow navigation, `+/-` zoom, `0` reset, and `Enter`/`x` Hex+ASCII modal.
- **Mount-free volume & partition metadata editor (`src/meta/`, `necrofs meta show|set`, TUI `E`, `necrofs::api::meta`)**:
  - Inspects and edits labels, UUIDs/serials, GPT disk/partition GUIDs and names, MBR disk signatures, and dirty flags across Ext2/3/4, FAT16/32 (FAT12 inspect-only), exFAT, NTFS, HFS+/HFSX, XFS v4/v5, and GPT/MBR while maintaining checksums and backups (Ext4 `INCOMPAT_CSUM_SEED`, FAT32 backup sector 6 + root `ATTR_VOLUME_ID`, exFAT 11-sector boot checksums, NTFS `$Volume` + `$MFTMirr`, HFS+ TN1150 volume ID at `0x68`, XFS v5 `SB_FEAT_INCOMPAT_META_UUID` + AG backups, GPT primary/backup CRC32).
  - Safety: dry-run default, `--shadow-overlay` (permitted in `--agent` mode), `--out-image` copy mode, and in-place writes gated by `--allow-write` + `--i-understand-this-erases <EXACT_SOURCE>` with reversible `NFOVL001` backup; refuses `--agent`/mounted/system-disk/container/remote writes (`kernel_notified: false`).
  - TUI `E` (on Pick, or `File -> Edit volume metadata`) plus scrollable clamped `Dialog::Menu` rendering for compact terminals so menus never overwrite the `F1..F10` bar.
- **TUI rescue, disk-image export, fast targeted find & boot diagnostics (`src/export/disk_image.rs`, `src/rescue/`, `src/tui/`)**:
  - CLI `scan --stop-after <COUNT>` (and `ScanOptions::stop_after`) halts cleanly once enough matching files are found, emits `stopped_early: true`, and keeps catalogs valid with `complete=false`.
  - TUI `g` (`Export to disk image / Clone`) adds a multi-pass bad-sector rescue wizard with mapfile resume, priority paths, live byte progress, and completion totals.
  - TUI `F5` (`Recover`) can now export marked files directly into a newly formatted mount-free GPT `.img` (FAT32, exFAT, Ext4, or NTFS) with automatic headroom sizing, SHA-256 verification, and atomic noclobber writes, alongside folder and `.tar.zst` archive export.
  - TUI `O` opens a quick targeted filename/path find (metadata & journals first, offering `F2` full scan if empty), and `B` (`File -> Boot diagnostics`) runs a read-only boot-health check in a scrollable dialog.
- **Real OS tool interoperability & format fixes (`.github/workflows/portable.yml`, `tests/os_interop.rs`, `src/fs_iso/`, `src/fs_mac/`, `src/check/apfs.rs`)**:
  - Added `squashfs-tools`, `xorriso`, and `udftools` to Linux CI interop job plus `real_macos_apfs_hdiutil_interop` (`UDRW`/`UDZO`) and OpenZFS graceful-skip tests.
  - Fixed ISO 9660 images from `xorriso` where multiple empty files share a dummy extent location (Joliet and Rock Ridge).
  - Fixed APFS volume snapshot count offset (`0xD8`), honored `OMAP_VAL_DELETED` / zero-paddr tombstones in object-map resolution, and skipped high-bit virtual-flag values in `xp_desc_blocks`.

### Localization & Docs

- All new UI labels, dialogs, menus, and help lines (`M`, `E`, `O`, `B`, `g`) are translated across all 8 supported languages (`en`, `ko`, `zh`, `ja`, `fr`, `de`, `pt`, `es`) with 0 missing, 0 unused, and 0 width overflow at 80×24.
- Updated `docs/ONDISK.{md,ko.md}`, `docs/DECISIONS.{md,ko.md}` (`D166`–`D169`), `docs/agent/warnings.tsv`, `docs/agent/glossary.tsv`, and all 8 `README*.md` files.
- Version bumped to `1.2.0` across `necrofs`, `necrofs-ffi`, `python/necrofs`, `ffi/include/necrofs.h`, `Cargo.lock` (workspace members only), all 7 `src/tui/snapshots/*.snap`, and CLI help snapshots.

## 1.1.0

Integrates all six `v1.1.0` feature bundles with **zero new external crates** (`zstd =0.14.3` & `zstd-sys =2.1.2` stay pinned): adds a **Copy-on-Write shadow repair overlay** (`NFOVL001`), **filesystem-aware multi-pass bad-sector rescue imaging** (`necrofs image rescue`), **mount-free Windows/Linux boot diagnostics & safe offline repair** (`necrofs boot check|repair`), **automatic backup-header fallback, Btrfs/F2FS rollback & fragmented carving**, **NTFS large-directory B-tree index splits & rebalancing**, and a **non-blocking live streaming TUI scan browser** with sparkline throughput, block position/size telemetry, ETA, CLI `scan --stream` NDJSON, and SQLite WAL incremental commits.

### New

- **Copy-on-Write shadow repair overlay (`src/overlay/mod.rs`, `necrofs overlay`, `--shadow-overlay`, `--overlay`)**:
  - Format `NFOVL001`: records byte-range patches in a checksummed disposable overlay file while keeping `--source` strictly `O_RDONLY` across `check --repair`, `part` mutating subcommands, `fs put|mkdir|rm`, and `boot repair`.
  - Attaches read-through via `--overlay <PATH>` across all read commands (including `boot check`) through `BlockReader`.
  - `necrofs overlay inspect|apply|rollback`: `inspect` validates source size/fingerprint (`OVERLAY_SOURCE_MISMATCH`, exit 20); `apply` and `rollback` default to `--dry-run`, create a reversible `.nfovlbak` backup before writing, require `--allow-write` + `--i-understand-this-erases <EXACT_SOURCE>`, refuse `--agent` writes (`HUMAN_REQUIRED`, exit 22), and write strictly to disk (`kernel_notified: false`).
- **Filesystem-aware multi-pass bad-sector rescue imaging (`src/rescue/`, `necrofs image rescue`)**:
  - Uses a `ddrescue`-compatible mapfile with `--resume` and zero redundant re-reads of completed or already-bad spans.
  - Optional FS-aware priority pass reads filesystem metadata and live files first before remaining space.
  - 4-phase copier (fast copy, trim/scrape, split, retry) isolating unreadable sectors safely.
- **Mount-free boot diagnostics & safe offline repair (`src/boot/`, `necrofs boot check|repair`)**:
  - Strictly read-only `boot check` (allowed in `--agent`; accepts `--overlay <PATH>`) validates UEFI ESP PE binaries, Windows BCD `regf` hives, Linux `systemd-boot`/GRUB/`/etc/fstab` UUID/PARTUUID consistency, and MBR active/protective flags.
  - `boot repair` defaults to `--dry-run`, supports `--shadow-overlay <PATH>` (keeps `--source` `O_RDONLY`) and `--out-image <COPY>`, saves a `.nfpart` backup before in-place writes, requires `--allow-write` + `--i-understand-this-erases <EXACT_SOURCE>` for in-place writes, refuses `--agent` writes and live/system disks, and writes strictly to disk (`kernel_notified: false`).
- **Deep recovery & fragmented file carving (`src/disk/probe.rs`, `src/fs_*/`, `src/forensics/carve_uni.rs`)**:
  - Automatic backup boot-sector / volume-header / AG1 superblock fallback for FAT32, exFAT, NTFS, HFS+/HFSX, and XFS (`FALLBACK_BACKUP_BOOT_SECTOR`, `FALLBACK_ALTERNATE_VOLUME_HEADER`, `FALLBACK_BACKUP_SUPERBLOCK`).
  - Btrfs `super_roots[4]` generation rollback (`BTRFS_BACKUP_ROOT_ROLLBACK`) and F2FS dual-checkpoint fallback (`F2FS_CHECKPOINT_FALLBACK`).
  - `necrofs carve --fragmented`: non-contiguous carving for PNG, SQLite, and JPEG (`FRAGMENTED_CARVE`).
- **NTFS large-directory B-tree index splits & rebalancing (`src/fs_write/ntfs.rs`)**:
  - Promotes `$INDEX_ROOT` to `$INDEX_ALLOCATION`, performs height ≥ 2 B-tree node splits, and rebalances/collapses on `fs rm`, verified with an 85-file real `mkntfs` stress suite (`tests/ntfs_large_dir.rs`).
- **Live streaming scan, speed sparkline & WAL catalogs (`src/progress.rs`, `src/catalog.rs`, `src/tui/`)**:
  - Non-blocking TUI live streaming scan browser lets users browse, preview, and dump files mid-scan (auto-pausing during recovery) with a docked bottom progress bar featuring an `hftools`-style `▁▂▃▄▅▆▇█` sparkline speed graph, MiB/s throughput, block position & block size, elapsed/ETA, and `z` pause / `Z` stop across all 8 languages.
  - CLI `necrofs scan --stream` emits incremental NDJSON file, progress, summary, and agent result events (`SCAN_IN_PROGRESS` warning when reading an incomplete catalog); SQLite catalogs use WAL incremental commits.

### Changed

- Reconciled `BlockReader` (`src/safety/reader.rs`) so `overlay` (`23A`), live `read_counter` / `offset_counter` telemetry (`23F`), and `is_remote()` (`23D`) coexist cleanly through `narrow()` and `attach_overlay()`.
- Wired `--overlay` on `boot check` and `--shadow-overlay` on `boot repair` via `Selection` and `with_active_overlay`.
- Added plain-language `necrofs explain` / `docs/agent/warnings.tsv` entries for all new v1.1.0 warning/error codes and `glossary.tsv` entries for `overlay`, `boot`, and `rescue`.
- Version bumped to `1.1.0` across `necrofs`, `necrofs-ffi`, `python/necrofs`, `ffi/include/necrofs.h`, `Cargo.lock` (workspace members only), all 7 `src/tui/snapshots/*.snap`, and CLI help snapshots.

### Known limits

- Boot repair refuses unsafe or ambiguous edits (`BOOT_REPAIR_REFUSED`), and writes go strictly to disk without notifying the OS kernel (`kernel_notified: false`).
- Shadow overlays cannot be combined with `--out-image` or in-place write flags; `overlay apply` and `overlay rollback` refuse mismatched source images (`OVERLAY_SOURCE_MISMATCH`).
- Real physical failing drives and native Windows boot-cycle verification remain outside automated CI; rescue and boot repair suites exercise deterministic synthetic and real-tool (`mkntfs`, etc.) images.

## 1.0.0

Integrates all `v1.0.0` features with **zero new external crates** (`zstd =0.14.3` & `zstd-sys =2.1.2` stay pinned): expands read-only filesystem coverage from 8 to **12 filesystem families** (adding **OpenZFS**, **ISO 9660**, **UDF 2.60**, and **SquashFS v4.0**), adds a **pure-Rust partition formatter** (`necrofs part format` + TUI `f`), **offline HTML/Markdown forensic reports** (`necrofs report`), **universal unallocated file carving** (`necrofs carve`, 14+ formats), **zero-crate YARA-lite rule matching** (`--rules`), **read-only HTTP/1.1 evidence server** (`necrofs serve`) + custom remote HTTP auth headers, **TUI completion** (`U`/`D`/`A`/`L` + masked `Field::Secret`), **8-language TUI & README localization** (`en`, `ko`, `zh`, `ja`, `fr`, `de`, `pt`, `es` + root `--lang`), and a **real OS tool interoperability suite** (`tests/os_interop.rs` + CI `interop` job) with real-world VHDX and `mkntfs` compatibility fixes.

### New

- **Real OS tool interoperability suite & compatibility fixes (`tests/os_interop.rs`, `.github/workflows/portable.yml`)**:
  - Exercises real Linux userspace tools (`e2fsprogs`, `dosfstools`, `exfatprogs`, `ntfs-3g`, `xfsprogs`, `btrfs-progs`, `f2fs-tools`, `qemu-utils`) and macOS `hdiutil` (`UDRW`/`UDZO`/`ULFO` DMG + HFS+) on disposable temp images (no mounts, no `/dev`, no `sudo`).
  - Fixes VHDX `Page 83 Data` metadata recognition (`src/disk/container/vhdx.rs`) and real `mkntfs` `$MFT` growth handling (`src/fs_write/ntfs.rs`).
- **4 new read-only filesystem families (`src/fs_zfs/`, `src/fs_iso/`, `src/fs_squashfs/`)**:
  - **OpenZFS** (single-vdev / single-member mirror, read-only): vdev labels L0–L3, XDR `nvlist`, uberblock ring, MOS/DSL datasets, snapshots & checkpoints, MicroZAP/FatZAP, SA & legacy znode MACB timestamps, Fletcher-4/SHA-256 verification, and LZ4/gzip/zstd decompression. Refuses repair with `ZFS_REPAIR_UNSUPPORTED`; warns honestly on `ZFS_ENCRYPTED`, `ZFS_MISSING_VDEV`, and `ZFS_BLK_CHECKSUM_BAD`.
  - **ISO 9660** (ECMA-119, Joliet UTF-16BE, Rock Ridge SUSP/RRIP) and **UDF 2.60** (ECMA-167, AVDP/VDS/FSD, FE/EFE, OSTA CS0).
  - **SquashFS v4.0** (gzip/zlib, LZ4, zstd; metadata blocks, fragment table, basic/extended inodes). Optical & SquashFS repair refused with `READONLY_FS_REPAIR_UNSUPPORTED`.
  - Adds remote probe optimizations (`only_partition`, `is_ext_primary`, partitioned-disk ZFS skip).
- **Pure-Rust partition formatter (`src/part_format/`, `necrofs part format`, TUI `f`)**:
  - Formats active MBR/GPT partitions to `fat16`, `fat32`, `exfat`, `ext4`, or `ntfs` under existing dry-run / `--allow-write` / `--i-understand-this-erases <EXACT_SOURCE>` gates (refused in `--agent` mode), verified with real OS `fsck.vfat`, `fsck.exfat`, `e2fsck`, and `ntfsfix`.
- **Offline forensic reporting, universal carving & YARA-lite (`src/report.rs`, `src/forensics/carve_uni.rs`, `src/forensics/yara.rs`)**:
  - `necrofs report`: single-file offline HTML (inline CSS only, zero CDN/JS/fonts, strict HTML escaping) or Markdown case reports combining summary, S.M.A.R.T., integrity check, `--before` diff & ransomware suspects, `--rules` YARA-lite matches, and OS artifacts.
  - `necrofs carve`: universal unallocated-space carving (14+ formats: PDF, PNG, JPEG, GIF, BMP, MP4/MOV, ZIP/OOXML, 7z, GZIP, ZSTD, SQLite, ELF, PE, OLE2/HWP), skipping live allocated ranges via clean bitmaps (`--include-allocated` overrides), reporting `CARVED` / `UNVERIFIED` with exact offset, validated size, SHA-256/SHA-1/MD5, and Shannon entropy.
  - YARA-lite (`--rules` on `scan`/`filter`/`dump`/`report`): ASCII/wide/nocase strings, hex wildcards, boolean/quantifier conditions; streams across **all 12 filesystem families** (`YARA_MATCH` flag and `yara_matches`).
- **Read-only evidence server & remote HTTP auth (`src/serve.rs`, `src/disk/remote.rs`)**:
  - `necrofs serve`: strictly read-only HTTP/1.1 `HEAD`/`GET` byte-range server (`200`/`206`/`416`; rejects mutating methods with `405`). Optional constant-time Bearer auth (`--token`, `--token-file`, `NECROFS_SERVE_TOKEN`); refuses unauthenticated non-loopback binds unless `--allow-unauthenticated`.
  - Remote reads gain `--http-header`, `--http-token-file`, and `NECROFS_HTTP_TOKEN` (redacted in `Debug`, omitted from `Selection::args()`, zeroized on drop).
- **TUI completion & 8-language localization (`src/tui/`, `README.*.md`)**:
  - Adds masked `Field::Secret` (`zeroize` on drop) and TUI actions `U` (LUKS1/2 & BitLocker read-only unlock), `D` (image diff report), `A` (OS artifacts viewer), `f` (staged partition format), and `L` (cycles all 8 languages and prints the active language name).
  - Adds Simplified Chinese (`zh`), Japanese (`ja`), French (`fr`), German (`de`), Portuguese (`pt`), and Spanish (`es`) TUI tables (full 8-language parity with 0 missing/unused/overflowing strings) plus `README.{zh,ja,fr,de,pt,es}.md` and top-level `--lang` CLI flag (`auto, en, ko, zh, ja, fr, de, pt, es`).

### Changed

- Version bumped to `1.0.0` across `necrofs`, `necrofs-ffi`, `python/necrofs`, `ffi/include/necrofs.h`, `Cargo.lock` (workspace members only), and all 7 TUI snapshots.
- CI (`portable.yml`) adds the `interop` matrix job (`ubuntu-latest` and `macos-latest`).
- `necrofs diff` and `api::scan_for_report` cover all 12 supported filesystem families.

### Known limits

- ZFS, ISO 9660, UDF, and SquashFS v4 are read-only and currently verified against spec-built synthetic images (not yet against images produced by `zpool`, `genisoimage`, `mkudffs`, or `mksquashfs`).
- Real physical devices, native Windows `chkdsk`, and encrypted/multi-vdev ZFS RAID-Z pools remain out of scope or unsupported (reported honestly via warning codes).

## 0.9.0

Adds read-only two-image forensic diff and ransomware-suspect detection (`necrofs diff`), pure-Rust user-key encrypted volume unlocking & volume managers (**LUKS1/2**, **BitLocker** 48-digit recovery password, **LVM2** linear/striped, **mdadm RAID0/1/5**), remote HTTP/HTTPS byte-range disk reading + streaming stdout imaging (`image create --out -`), OS forensic artifact extraction (`necrofs artifacts`), mount-free writes (`fs put/mkdir/rm` and TUI `P`) for **NTFS** and **HFS+/HFSX**, integrated TUI workflows (`h` S.M.A.R.T., `k`/`R` check/repair, `g` image/clone wizard, `i` forensic columns + `F4` flags/MACB filters, 135 Korean translations), read-only **C ABI & Python bindings** (`ffi/` `necrofs-ffi` + `python/necrofs/`), and a zero-crate parser fuzz harness with 7 crash/hang/OOM fixes. Zero new external crates added.

### New

- **Two-image forensic diff & ransomware detection (`necrofs diff`, `necrofs::diff`)**:
  - Compares two raw disks, partitions, or supported containers strictly read-only across all 8 filesystem families (permitted in `--agent` mode).
  - Classifies `created`, `deleted`, `modified`, `renamed` (1-to-1 exact non-empty SHA-256 pairing), and `ransomware_suspect` entries (entropy jump `>= 1.5` reaching `>= 7.8`, or matching-prefix high-entropy replacement such as `report.txt` → `report.txt.locked`).
  - Optional `--blocks` (with `--block-size BYTES`, default 4096) reports merged half-open `changed_ranges`.
- **Pure-Rust encrypted unlock & volume managers (`src/disk/volmgr/`, `UnlockOptions`)**:
  - Read-only **LUKS1/LUKS2** (PBKDF2, Argon2i/Argon2id, AF split, AES-XTS-plain64), **BitLocker** (48-digit recovery password, AES-128/256-XTS with relocated volume header), **LVM2** (linear and striped text metadata), and **mdadm** (v1.2 RAID0, RAID1 including degraded, and RAID5 including 1-disk degraded XOR reconstruction).
  - Secrets are never echoed; missing/wrong keys, legacy AES-CBC/Elephant BitLocker, and TPM-only volumes without recovery protectors fail honestly with `UNLOCK_FAILED` (exit 20). In-place writes refuse stacked/encrypted volumes (`READONLY_CONTAINER`).
- **Remote HTTP/HTTPS byte-range reading & streaming stdout imaging (`src/disk/remote.rs`, `image create --out -`)**:
  - Reads HTTP/HTTPS disk images and transparent containers strictly read-only via `HEAD` probe (1-byte `Range` fallback) and a bounded 64 KiB LRU page cache (max 16 MiB RAM, up to 1 MiB coalesced fetches) reusing optional `ureq` (`feature = "update"`).
  - Mutating commands refuse remote URLs with `REMOTE_SOURCE_READONLY` (exit 22).
  - `image create --out - [--compress none|zst|gzip] [--meta PATH] [--used-only]` streams raw (optionally compressed) disk bytes directly to stdout without local staging space (`--json`/`--agent` refused when stdout carries image bytes).
- **OS forensic artifact extraction (`necrofs artifacts`, `necrofs::artifacts`)**:
  - Strictly read-only (permitted in `--agent`) across all 8 filesystem families, containers, and remote HTTP-Range sources.
  - Parses SQLite databases and sibling `-wal` files (recovering deleted rows with `FREELIST`, `UNALLOCATED_CELL`, and `WAL_FRAME` provenance), Windows `.lnk` shortcuts, Prefetch `.pf` (SCCA v17/23/26/30 & MAM header), Event Log `.evtx`, Registry hives (`regf`, Run/RunOnce, ComputerName, UserAssist), NTFS `Zone.Identifier` ADS, and macOS `com.apple.quarantine` xattrs.
- **Mount-free NTFS & HFS+/HFSX writes (`necrofs fs`, TUI `P`)**:
  - Adds `fs put`, `fs mkdir`, `fs rm`, and TUI `P` file copy for **NTFS** (verified with `/usr/bin/ntfsfix -n` exit 0) and **HFS+/HFSX** raw disks/images under the existing dry-run / `--out-image` / double-flag write gates.
  - APFS and FAT12 remain refused with `FS_WRITE_UNSUPPORTED`; BitLocker volumes are refused with `BITLOCKER_ENCRYPTED`.
- **Expanded TUI workflows (`src/tui/`)**:
  - Adds `h` (S.M.A.R.T. health view), `k`/`R` (check and safe repair dialog), `g` (imaging/direct clone wizard), `i` (forensic columns: entropy, MIME, flags, SHA-1/MD5), and `F4` anomaly-flag + MACB date filters, with 135 new Korean translations.
- **C ABI library (`ffi/`, `necrofs-ffi`) & Python bindings (`python/necrofs`)**:
  - Workspace member `ffi/` builds `libnecrofs_ffi.so` / `.dylib` / `necrofs_ffi.dll` (`cdylib`) and `libnecrofs_ffi.a` / `necrofs_ffi.lib` (`staticlib`), exporting `necrofs_version`, `necrofs_abi_version`, `necrofs_probe`, `necrofs_scan`, `necrofs_extract`, `necrofs_check`, `necrofs_smart_decode`, `necrofs_hash_file`, `necrofs_last_error`, and `necrofs_string_free`.
  - Every entry point wraps execution in `catch_unwind` (`PANIC` error code), keeps per-thread JSON errors, and rejects unknown option keys. Hand-written header `ffi/include/necrofs.h`; stdlib-`ctypes` wrapper in `python/necrofs/` with `extract` defaulting to `verify=True`.
  - Library options: `scan::ScanOptions` gains `catalog` and `filters`; `extract::ExtractOptions` gains `filters` and `verify`; `extract::ExtractReport` gains `files` and `verify_failures`; `Selection` gains `unlock`.
- **Parser fuzz hardening (`src/fuzzing.rs`, `tests/fuzz_all.rs`)**:
  - Adds a zero-crate deterministic mutation-fuzz harness with 43 targets (filesystems, partition tables, containers, decoders) and 7 regression tests.
  - Fixes AFF4 Turtle UTF-8 escape char-boundary panic, HFS+ B-tree `ForkReader::read_at` oversized pre-allocation, FAT/exFAT `Table::read` allocating before media bounds check, LZFSE `bvx1`/`bvx2` `n_matches` hang, and implausible file-size hangs/overflows in XFS, NTFS (`to_ext_runs`/`slice_by_unit`), F2FS, Btrfs, and APFS `fs_tree` (`IMPLAUSIBLE_FILE_SIZE`).

### Changed

- Library calls (`scan_image`, `scan_targeted`, `extract_files`) no longer print progress lines to stderr.
- CI (`portable.yml`) lints the whole workspace and runs `cargo test -p necrofs-ffi` (Rust ABI tests, C99 smoke linked with system `cc`, and Python tests) on Linux.
- Root `Cargo.toml` becomes a workspace (`members = [".", "ffi"]`), keeping `necrofs` as the default member at version `0.9.0` alongside `necrofs-ffi` `0.9.0`.

### Known limits

- Remote HTTP/HTTPS sources are strictly read-only (`REMOTE_SOURCE_READONLY`, exit 22) and do not yet invoke volume-manager unlocking over remote URLs.
- Encrypted volume unlock supports user-provided keys/recovery passwords only; legacy BitLocker AES-CBC/Elephant, TPM-only volumes without recovery protectors, LVM2 thin pools, and RAID6/10 are refused honestly.
- Real physical devices, real OS-formatted XFS/Btrfs/F2FS/NTFS/HFS+/BitLocker/LUKS/mdadm/LVM2 disks, and native Windows/macOS `chkdsk`/`fsck_hfs` verification remain untested outside synthetic images and Linux tools (`ntfsfix -n`, `e2fsck`, `fsck.vfat`, `fsck.exfat`).

## 0.8.0

Expands read-only filesystem coverage to **8 filesystem families** (adding **XFS v4/v5 CRC32C**, **Btrfs**, and **F2FS**), refactors `necrofs` into an embeddable **public Rust library crate** (`src/lib.rs` + `src/api.rs` with Cargo feature flags `cli`, `tui`, `update`), adds strictly read-only **S.M.A.R.T. health & hardware identity inspection** (`necrofs smart` / `devices --smart`), and introduces Norton Ghost-style **smart used-blocks-only imaging and direct disk cloning** (`image create --used-only` and `necrofs clone`). Zero new external crates added.

### New

- **Linux XFS (v4 and v5 CRC32C, read-only)**:
  - Parses superblocks, allocation-group headers (`XAGF`/`XAGI`), short-form B+trees (`ABTB`/`ABTC`/`IABT`/`FIBT`), v2/v3 inodes, local/extent/BMAP forks, v2/v3 directories, xattrs, and circular logs (`0xFEEDBABA`) with BE CRC32C validation.
  - Supports `devices --source`, `inspect --live-tree`, `journal`, `timeline`, `scan`/`filter`/`dump` (including targeted `--only`), TUI browsing, and read-only `necrofs check` (`--repair` honestly refused with `XFS_REPAIR_UNSUPPORTED`).
- **Btrfs (single-device, read-only)**:
  - Reads superblock mirrors (64 KiB, 64 MiB, 256 GiB), CoW B-trees, chunk/stripe mappings, subvolumes/snapshots, orphan leaf scanning, and inline/zlib/LZO/zstd extents across CLI, TUI, and read-only `necrofs check` (`--repair` refused with `BTRFS_REPAIR_UNSUPPORTED`).
  - Honestly warns on backup superblocks (`BTRFS_BACKUP_SUPERBLOCK`), unsupported checksums (`BTRFS_CSUM_UNSUPPORTED`), missing devices (`BTRFS_MISSING_DEVICE`), RAID5/6/10 (`BTRFS_RAID_UNSUPPORTED`), and orphan scan caps (`BTRFS_ORPHAN_SCAN_LIMIT`).
- **F2FS (read-only)**:
  - Decodes primary/backup superblocks, dual checkpoints (`CP_UMOUNT_FLAG`, `CP_ERROR_FLAG`, `CP_FSCK_FLAG`), NAT/SIT bitmaps, node/inline/direct/indirect layouts, and orphan node scanning across CLI, TUI, targeted `--only`, and read-only `necrofs check` (`--repair` refused with `F2FS_REPAIR_UNSUPPORTED`).
  - Emits honest warnings for dirty checkpoints (`F2FS_VOLUME_DIRTY`), error/fsck flags (`F2FS_CP_ERROR_FLAG`, `F2FS_CP_FSCK_NEEDED`), `fscrypt` files (`F2FS_ENCRYPTED`), and scan caps (`F2FS_ORPHAN_SCAN_LIMIT`, `F2FS_WALK_LIMIT`).
- **Public Rust library crate & Cargo feature flags (`src/lib.rs`, `src/api.rs`)**:
  - Splits `necrofs` into a clean library + thin `src/main.rs` binary crate with `default = ["cli", "tui", "update"]`, optional `clap` (`cli`), optional `crossterm` + `unicode-width` (`tui`), optional `ureq` (`update`), and `[[bin]] name = "necrofs" required-features = ["cli"]`.
  - Exposes SemVer-friendly public APIs: `Error`, `Result`, `BlockReader`, `disk`, `scan`, `extract`, `check`, `forensics`, `smart`, `part`, `part_resize`, and `image` — without leaking `clap` or TUI internals.
  - Verified with `--no-default-features --lib` (check + clippy `-D warnings`), rustdoc examples (`cargo test --locked --doc`), and external-style integration test `tests/lib_api.rs`.
- **Read-only S.M.A.R.T. health & hardware identity (`necrofs smart`, `devices --smart`)**:
  - Pure-Rust NVMe Identify/Log Page `0x02` and ATA IDENTIFY/SMART Data+Thresholds decoding (SAT-4 pass-through on Linux, read-only OS storage queries on Windows, honest fallback on macOS) without calling `smartctl`.
  - Flags failing drives as `CRITICAL_IMAGING_RECOMMENDED` advising immediate imaging before scanning; reports `NOT_A_PHYSICAL_DISK` for regular image files and warns on `PERMISSION_DENIED`, `SMART_UNSUPPORTED_BY_BRIDGE`, and `SMART_CHECKSUM_BAD`.
- **Smart used-blocks-only imaging & direct disk cloning (`image create --used-only`, `necrofs clone`)**:
  - Norton Ghost-style sparse imaging skips unallocated free blocks on clean Ext2/3/4, FAT12/16/32, exFAT, NTFS, and HFS+/HFSX volumes (honestly falling back to full copy with `BITMAP_UNAVAILABLE_FULL_COPY` otherwise).
  - `necrofs clone` clones disks, partitions, raw images, or supported containers directly onto an unmounted raw target with `--smart`, Backup GPT relocation, `--auto-expand`, safe staged `--auto-shrink` (never modifying `--source`), `--new-uuids`, and read-back verification (`--no-verify` skips).
  - Defaults to `--dry-run`; requires BOTH `--allow-write` and `--i-understand-this-erases <EXACT_TARGET>`; refuses mounted/system/source-overlapping/undersized/container targets and unconditionally refuses `--agent` (`HUMAN_REQUIRED`, exit 22). Writes strictly to disk without notifying the OS kernel. Also preserves the `EXT4_BG_BLOCK_UNINIT` partial-final-group fix in `src/part_resize/ext.rs`.

### Known limits

- XFS, Btrfs, F2FS, S.M.A.R.T., `image create --used-only`, and `clone` have been tested on synthetic images/dumps and disposable copies of committed Ext4 fixtures — not yet on physical NVMe/SATA/USB drives or images formatted by `mkfs.xfs`, `mkfs.btrfs`, `mkfs.f2fs`, Windows, or macOS.
- XFS, Btrfs, and F2FS are strictly read-only (`XFS_REPAIR_UNSUPPORTED`, `BTRFS_REPAIR_UNSUPPORTED`, `F2FS_REPAIR_UNSUPPORTED`). Single-device Btrfs cannot reconstruct missing devices or RAID5/6/10; F2FS cannot decrypt `fscrypt` files.

## 0.7.0

Adds a built-in cross-platform integrity checker and safe offline repair (`necrofs check`), mount-free file copy/mkdir/rm (`necrofs fs` and TUI `P`), pro forensics (single-pass multi-hash, hashsets, MACB + `atime` filters, timestomp/entropy/MIME anomaly checks, streaming `--grep`, Sleuth Kit bodyfiles, `.tar.zst`/`.tar.gz`/`.tar` archive export, streaming `zst`/`gzip` + split imaging), pure-Rust **E01 / EWF v1** and **AFF4 v1.0 ZIP64** forensic container reading and creation, and a full structural overhaul of `README.md`, `README.ko.md`, and `docs/`.

### New

- **Built-in cross-platform integrity checker and selective safe repair (`necrofs check`)**:
  - Checks GPT/MBR partition tables and all six filesystem families (Ext2/3/4, FAT12/16/32, exFAT, NTFS, HFS+/HFSX, and unencrypted APFS) strictly read-only by default (0 bytes written), including inside virtual disk and forensic containers.
  - `--repair` defaults to `--dry-run` and applies selective safe offline repairs (backup superblock/boot/GPT restoration, FAT1→FAT2 sync, checksum/FSInfo recomputation, clean orphan bitmap reclaim) while honestly refusing unsafe repairs (cross-linked blocks, dirty journals/NTFS `$LogFile`, broken B-trees, and APFS with `APFS_REPAIR_UNSUPPORTED`) with guidance to `dump` read-only first and then run native OS `fsck`/`chkdsk`/`diskutil`.
  - In-place repair requires BOTH `--allow-write` and `--i-understand-this-erases <EXACT_SOURCE>` (or `--out-image NEW_FILE` to keep `--source` strictly `O_RDONLY`), writes strictly to disk sectors without notifying the OS kernel, refuses mounted/system disks and `--agent` writes (`HUMAN_REQUIRED`, exit 22), and refuses containers (`READONLY_CONTAINER`, exit 20).
- **Mount-free file copy, folder creation, and deletion (`necrofs fs` and TUI `P`)**:
  - Adds `fs put`, `fs mkdir`, and `fs rm` plus TUI `Place::Files` **`P`** copy for **FAT16**, **FAT32**, **exFAT**, and **Ext2/Ext3/Ext4** raw disks and raw `.img` files without mounting.
  - Honestly refuses NTFS, HFS+/HFSX, APFS, and FAT12 (`FS_WRITE_UNSUPPORTED`), dirty filesystems (`DIRTY_FILESYSTEM`), and virtual disk containers (`READONLY_CONTAINER`) with exit 20 and 0 bytes written.
  - Defaults to `--dry-run`; in-place writes require BOTH `--allow-write` and `--i-understand-this-erases <EXACT_SOURCE>` (or `--out-image NEW_FILE`), refuse mounted/system disks and `--agent` writes (exit 22), and write strictly to disk sectors without notifying the OS kernel.
- **Pro forensics, multi-hash, anomalies, grep, bodyfile & streaming compression**:
  - Single-pass `SHA-256`, `SHA-1`, `MD5`, Shannon entropy, and magic-byte MIME detection across `scan`, `filter`, and `dump`, with `--hashset` (`HASHSET_MATCH`) and `--exclude-hashset`.
  - MACB + `atime` filter predicates (`created>=`/`<`, `mtime>=`/`<`, `ctime>=`/`<`, `atime>=`/`<`), `mime:` glob matching, streaming `--grep` (`--grep-ignore-case`), and anomaly flags (`TIMESTOMP_SUSPECT`, `HIGH_ENTROPY_MISMATCH`, `EXT_MIME_MISMATCH`).
  - `timeline --format text|json|csv|bodyfile` (11-field Sleuth Kit mactime bodyfile with MD5 and MACB timestamps; CSV adds `atime`/`mtime`/`ctime`/`crtime`).
  - `dump --archive <FILE>` streams recovered files, `manifest.json`, `recovery.log`, and `SHA256SUMS` into `.tar.zst`, `.tar.gz`, or `.tar` with zero loose host files.
  - `image create --compress none|zst|gzip [--split BYTES]` records both `raw_sha256` and `compressed_sha256` plus per-part hashes; `image write` refuses compressed/split sidecars cleanly.
  - Pins `zstd =0.14.3` and `zstd-sys =2.1.2` to keep the bundled libzstd SPDX license `BSD-3-Clause` across all 5 release targets.
- **Pure-Rust forensic disk containers: E01 (EWF v1) & AFF4 v1.0 (ZIP64)**:
  - Transparent read-only decoding of single/multi-segment **E01 / EWF v1** (`.E01`, `.E02`–`.E99`, `.EAA`…) and **AFF4 v1.0 ZIP64** (`ImageStream` + `aff4:Map`, strict `information.turtle` detection so plain ZIPs are never misidentified), exposing `container_info` (case/evidence/examiner/description, hashes, segment count, compression) in `devices`, `inspect`, and reports.
  - `image create --format e01` (deflate, optional `--split`/`--segment-size`, MD5 + SHA-1 + SHA-256) and `image create --format aff4` (`--compression stored|deflate|snappy|lz4`, MD5 + SHA-256, URN).
  - Unifies `--split <BYTES>` (with `alias = "segment-size"`) across raw split imaging and multi-segment E01 creation while keeping `--compress` (raw streaming) and `--compression` (AFF4 codec) distinct.
  - Honestly refuses EWF v2 (`EWF_V2_UNSUPPORTED`) and encrypted AFF4 (`AFF4_ENCRYPTED`).

### Documentation

- Complete structural overhaul of `README.md` and `README.ko.md` (1:1 EN/KO parity) with Filesystem and Container capability matrices, 4 clean mode sections, a unified Safety Gates table, and a full Documentation Map.
- Updated `docs/SPEC.{md,ko.md}` (added `§6.20`–`§6.23`, fixed KO `6.10`/`6.11` order), `docs/ONDISK.{md,ko.md}`, `docs/DECISIONS.{md,ko.md}` (`D134`–`D140`), `docs/TESTING.{md,ko.md}`, `docs/PLATFORMS.{md,ko.md}`, `docs/PROGRESS.{md,ko.md}`, and `docs/agent/`.

### Known limits

- E01/AFF4, `check`, `fs`, and forensic/zstd flows have been validated on synthetic images and disposable copies of real Linux-created Ext4 fixtures (plus real `/sbin/e2fsck`, `/sbin/fsck.vfat`, `/sbin/fsck.exfat` where applicable), not yet on physical USB drives or images created by EnCase, FTK Imager, `aff4imager`, Windows, or macOS.
- EWF v2 (`.Ex01`), encrypted AFF4, APFS repair/write/resize/wipe, and mount-free writes to NTFS/HFS+/HFSX/FAT12 are honestly refused.

## 0.6.0

Adds unified live + deleted file listing and extraction across all five filesystem families, targeted fast single-file scan and direct extraction (`--only`), selective zero-fill (`necrofs wipe`), transparent read-only virtual disk container support (VHD, VHDX, QCOW/QCOW2, VMDK, VDI, DMG), and safe disk/partition imaging (`necrofs image create` and `necrofs image write`), with zero new external crates.

### New

- **Unified live + deleted scan, extraction, and display** (Ext2/3/4, FAT12/16/32 & exFAT, HFS+/HFSX, APFS, NTFS):
  - `scan`, `filter`, `dump`, `plan`, and the two-panel TUI now list currently existing (`LIVE`, `engine: "live"`, `status: "LIVE"` or `"PARTIAL"`) files alongside `DELETED` and `PREV_VERSION` files.
  - Intact `LIVE` files export under `files/` with `ok: true` and byte-for-byte integrity (including Ext allocated blocks, FAT/exFAT cluster chains, HFS+ resource forks, APFS clones and `decmpfs`, and NTFS resident/sparse/LZNT1/ADS).
  - Catalog schema bumped from 15 to 16 (`kind TEXT`, `PRIMARY KEY(kind, ino, generation)` with standard `rowid`) so live and deleted/previous versions of the same inode never collide.
  - Added `--filter kind:live|deleted|prev` (`state:*` alias), `engine:live`, and `status:LIVE`.
  - TUI file panel renamed to `"Files:"` / `"파일:"` with a dedicated `Kind` / `구분` column (`LIVE`/`DEL`/`PREV`, `생존`/`삭제`/`이전`), unmistakable footer lifecycle labels, split live/deleted counts in the status bar and `F5` dialog, and `F4` Kind/`ok` filter toggles. `F6` Timeline keeps focusing on deleted/previous-version entries.
- **Targeted fast single-file / pattern scan and direct extract (`--only <PATH_OR_GLOB>`)**:
  - Repeatable `--only` on `scan`, `filter`, `dump`, and `plan`, plus `"Find specific file (fast)"` / `"지정 파일 빠르게 찾기"` in the TUI `F2` scan flow.
  - Skips full-disk SHA-256 hashing (`source_hash`) and free-space/orphan sweeps (`orphan_map`, `free_block_sweep`), makes `--catalog` optional (runs in memory when omitted), matches exact paths, basenames, globs (`*`, `**`, `?`), and NFC/NFD Hangul names consistently via shared `src/match_path.rs`, reports `scan_kind: "targeted"` and `not_examined`, and emits `TARGETED_NO_MATCH` when nothing matches.

- **Selective zero-fill (`necrofs wipe`)**: erases only matched file data blocks/clusters, metadata slots, and matching journal records while keeping all existing commands strictly `O_RDONLY`.
  - Default `--dry-run` prints planned byte ranges, journal blocks, skipped shared ranges, and warnings while writing zero bytes.
  - In-place modification requires both `--allow-write` and `--i-understand-this-erases`, refuses mounted volumes including read-only mounts (`LIVE_SOURCE`, exit 22), and is unconditionally refused in `--agent` mode (`HUMAN_REQUIRED`, exit 22).
  - `--out-image <NEW_FILE>` keeps `--source` strictly `O_RDONLY` and writes a sanitized copy without clobbering existing files.
  - Supports Ext3/Ext4 (preserving `rec_len`, updating `metadata_csum` tails, recomputing JBD2 `csum_v2`/`csum_v3` tag and descriptor CRC32C), FAT12/16/32 & exFAT (including LFN/Stream+FileName slots and exFAT `SetChecksum`), NTFS (USA fixup resealing for MFT/`$INDEX_ROOT`/`INDX`/`$LogFile` and 8-byte-aligned `$UsnJrnl:$J` zeroing), and HFS+/HFSX (catalog leaf zeroing and circular journal checksum updates). Optional `--clear-journal` zeroes the entire journal area.
  - Shared/reused blocks are skipped and reported rather than corrupting surviving live or unmatched deleted files.
  - Emits `SSD_WEAR_LEVELING_CAVEAT` on every run and refuses APFS honestly with `APFS_COW_UNSUPPORTED`.
- **Read-only virtual disk containers** (`src/disk/container/`): auto-detected strictly from magic bytes inside `BlockReader::open` for regular files (never block devices), so `devices --source`, `inspect`, `journal`, `timeline`, `scan`, `filter`, `dump`, `plan`, and `tui` transparently read GPT/MBR partitions and Ext/FAT/exFAT/HFS+/APFS/NTFS volumes inside **VHD** (fixed/dynamic), **VHDX** (fixed/dynamic with CRC-32C validation), **QCOW/QCOW2** (v1/v2/v3 with raw-deflate compression), **VMDK** (`KDMV` monolithicSparse, streamOptimized, and safe single-extent flat descriptors), **VDI** (fixed/dynamic), and **DMG** (Apple UDIF `koly`/`blkx`/`mish` with raw, zero, zlib, and LZFSE via the existing `fs_mac` decoder). Zero new external crates added. Unsupported backing-file, differencing, pending-log-replay, encrypted, path-traversal, and unsupported-codec containers are refused honestly.
- **`necrofs image create`**: read-only `whole_disk` and `partition` imaging to raw `.img` (including container-to-raw unpacking) with bad-sector retries, zero-filling, merged `bad_ranges`, atomic checkpoint/resume (`--map`, `--resume`), streaming SHA-256, and `<OUT>.json` sidecar metadata. Refuses outputs on the same storage as the source (`UNSAFE_OUTPUT`, exit 20).
- **`necrofs image write`**: restores raw `.img` or supported container images (unpacked on the fly) to an unmounted, non-system target. Refuses `SCOPE_MISMATCH` (unless `--allow-scope-mismatch`) and oversized images (exit 20), defaults to `--dry-run`, requires BOTH `--allow-write` and `--i-understand-this-erases` to write, unconditionally refuses `--agent` mode (`HUMAN_REQUIRED`, exit 22), and verifies written bytes by reading back SHA-256 by default (`--no-verify` skips it).
- **Safe GPT/MBR partition editor (`necrofs part` and TUI)**: adds `part list`, `init`, `add`, `delete`, `edit`, `grow`, `resize`, `repair`, `recover`, `backup`, and `restore-backup` plus an interactive staging-first TUI Partition Editor (`p` or `File -> Partition editor` on the target screen, with `s` to resize). Supports GPT (UEFI §5.3, reusing `crate::disk::crc32`) and MBR (clearing stale GPT headers at LBA 1 and last LBA on MBR init), Backup GPT repair, TestDisk-style filesystem-scan partition recovery (Ext2/3/4, FAT12/16/32/exFAT, NTFS, HFS+/HFSX, APFS), and automatic SHA-256-verified `.nfpart` pre-write backups for exact byte-for-byte rollback. Writes strictly to disk sectors only (plus `sync_all()`) and never notifies the OS kernel (`kernel_notified: false`; no `BLKPG`, `BLKRRPART`, or `IOCTL_DISK_UPDATE_PROPERTIES`). Defaults to `--dry-run`, requires BOTH `--allow-write` and `--i-understand-this-erases <EXACT_SOURCE>` (or typing the exact target filename in TUI), refuses read-only containers (`READONLY_CONTAINER`), refuses system disks (`SYSTEM_DISK`, exit 22), refuses mounted targets (`LIVE_SOURCE`, exit 22), and refuses all in-place writes in `--agent` mode (`HUMAN_REQUIRED`, exit 22). Zero new external crates.
- **Offline partition + filesystem resizer (`necrofs part resize` and TUI `p` -> `s`)**: pure-Rust grow and tail-relocating shrink engines (`src/part_resize/`) for **FAT16/FAT32**, **exFAT** (including `NoFatChain`-to-FAT conversion when head space is fragmented), **Ext2/Ext3/Ext4** (data, directory, htree, xattr, extent tree splitting, tail-group inodes and hard links, full `metadata_csum` CRC32C), **NTFS** (data runs, straddling files, named ADS, `$Bitmap` relocation, USA fixup resealing, Backup Boot Sector at new last sector), and **HFS+/HFSX** (Catalog and Extents Overflow B-tree data/resource forks, MSB Allocation File, Alternate Volume Header at `new_end - 1024`). **APFS** is honestly refused (`APFS_RESIZE_UNSUPPORTED`, advising `diskutil apfs resizeContainer`). Enforces safe shrink (`relocate+sync FS` -> `shrink table+sync`) and grow (`expand table+sync` -> `grow FS+sync`) ordering, supports `--size min|max` and `--out-image <NEW_FILE>` (keeping `--source` strictly `O_RDONLY`), and maps all refusal codes to exit 20 with zero bytes written. Verified with real Linux `/sbin/fsck.vfat -n`, `/sbin/fsck.exfat -n`, and `/sbin/e2fsck -fn` (exit 0) plus SHA-256 checks across synthetic and real kernel-created `F1`/`F2` images. Also fixes `src/wipe/ext.rs`'s `dirblock_csum` to exclude the full 12-byte `ext4_dir_entry_tail`.

### Known limits

- Logical zero-filling on SSD, NVMe, or USB flash media cannot guarantee physical cell erasure because of FTL wear leveling (`SSD_WEAR_LEVELING_CAVEAT`); APFS partial zero-fill is refused (`APFS_COW_UNSUPPORTED`).
- Container formats, `image create`/`write`, and `wipe` (beyond a disposable unpacked copy of the committed Ext4 fixture `F1/deleted.img.zst`) have been validated only against synthetic images and temporary files built in Rust tests, not against containers generated by QEMU, Hyper-V, VMware, VirtualBox, or `hdiutil`, nor against physical block devices.

## 0.5.0

Adds read-only support (without mounting) for macOS disks (HFS+, HFSX with journal recovery, and unencrypted APFS with snapshots, checkpoints, orphan nodes, clones, and `decmpfs` decompression) and Windows NTFS volumes (MFT, backup boot sector, data runs, sparse, LZNT1, ADS, `$UsnJrnl`/`$LogFile`, and honest encryption refusal), alongside Ext and FAT/exFAT.

### New

- **HFS+ and HFSX** (Apple TN1150): primary and alternate Volume Headers (`-1024` bytes), HFS wrapper offset, MSB-first Allocation File bitmap, Extents Overflow B-tree, Catalog B-tree (UTF-16BE, case-insensitive and case-sensitive), hard links via `HFS+ Private Data/iNode<N>`, and resource forks (`.rsrc`, `RESOURCE_FORK`).
- **HFS+ journal recovery**: scans the full circular journal ring, checks TN1150 checksums, and recovers pre-deletion catalog/extents records (`EXACT_EXTENT` / `VERIFIED` when intact and unallocated; `PARTIAL` with `reused_by` when reused; `TRIMMED_SUSPECT` when all zeros; honest `JOURNAL_WRAPPED` / `JOURNAL_DAMAGED` / `NO_JOURNAL` reporting).
- **APFS** (Apple File System Reference): Fletcher-64-verified `NXSB` container superblocks, checkpoint descriptor ring, `omap_phys_t` object maps, `APSB` volume superblocks, FS-trees, clones (`CLONED_EXTENT`), and transparent compression (`com.apple.decmpfs` zlib 3/4, LZVN 7/8, LZFSE 11/12 via pure-Rust decoders; BSD-3-Clause LZFSE notice in `docs/licenses/lzfse.txt`).
- **Three honest APFS evidence tiers**: `SNAPSHOT` (`engine:snapshot`, highest confidence), `CHECKPOINT` (`engine:checkpoint`, high confidence), and `MAPPED_ORPHAN` (`engine:orphan`, medium confidence, never `VERIFIED`).
- **Non-macOS Unicode composition (NFD→NFC)**: on Linux and Windows, decomposed NFD names (notably Korean Hangul jamo and combining marks) decoded from HFS+, HFSX, and APFS volumes are composed to NFC via `unicode-normalization` so paths display, filter, and extract cleanly; macOS keeps the on-disk form.
- **Encrypted APFS refusal**: encrypted APFS volumes are detected and refused honestly with `ENCRYPTED_APFS`.
- **NTFS**: volumes are recognized from their primary boot sector or the backup copy at the end of the volume (MBR, GPT, and raw images) and work across `devices`, `inspect --live-tree`, `journal`, `timeline`, `scan`, `filter`, `dump`, `plan`, `--agent`, and the two-panel screen (English and Korean).
- **NTFS metadata & streams**: parses `$MFT` (including fragmented `$MFT` and `$MFTMirr` fallback), Update Sequence Array fixups (`FIXUP_MISMATCH`), `$Bitmap`, `$STANDARD_INFORMATION`, `$ATTRIBUTE_LIST` extension records, `$FILE_NAME` (UTF-16LE, preferring Win32/POSIX over DOS 8.3), `$INDEX_ROOT`/`$INDEX_ALLOCATION` B+trees, sparse runs, pure-Rust LZNT1 decompression, and named Alternate Data Streams (`file:stream`).
- **NTFS change logs & honest evidence**: reads `$Extend\$UsnJrnl:$J` (`USN_RECORD_V2`/`V3`, skipping sparse leading zeros) for deletion timestamps and corroboration, and inspects `$LogFile` (`RSTR`/`RCRD` headers, wrap-around detection, delete-opcode sample) without claiming undocumented replay. Adds engine `mft` (`--filter engine:mft`) and confidence `MFT_RESIDENT` for inline deleted MFT payloads (`RECORDED_RUN` when corroborated, `HEURISTIC` when uncorroborated, `PARTIAL` with `reused_by` on reuse, `TRIMMED_SUSPECT` on non-sparse all-zero streams).
- **NTFS encryption refusal**: BitLocker (`-FVE-FS-`) and EFS-encrypted streams (`$EFS` / `FILE_ATTRIBUTE_ENCRYPTED`) are reported honestly instead of guessing plaintext.

### Known limits

- Password unlocking for encrypted APFS volumes is not implemented; Apple Silicon internal SSDs use hardware-bound encryption that cannot be decrypted offline when removed.
- HFS+ does not record per-file deletion timestamps.
- Full NTFS `$LogFile` redo/undo replay is not publicly documented by Microsoft and is not attempted; no NTFS candidate is marked Ext-style `VERIFIED`.
- HFS+, HFSX, APFS, and NTFS support has been tested only on synthetic images built in tests, not on physical drives formatted by macOS, Windows, or `mkntfs` (nor cross-tested against Apple's `libcompression` encoder).

## 0.4.0

Reads USB sticks, memory cards and camera cards (exFAT, FAT32, FAT16, FAT12) as well as Ext.

### New

- exFAT, FAT32, FAT16 and FAT12 are read, the formats of USB sticks, memory cards and cameras. They are found by their boot sector in a partition, on a whole stick, or from the backup copy when the first sector is damaged, and `devices`, `inspect`, `scan`, `filter`, `dump`, `plan` and the screen work on them as on Ext.
- Deleted files are found from the directory entries that survive deletion, with long names (VFAT long names checked by their checksum; exFAT names by the entry set checksum and the name hash). Files listed in a deleted folder are found when its first cluster still looks like a folder.
- Fragmented live files and folders are followed through the FAT. exFAT files stored in one piece are read from the run their entry records.
- Damaged tables are compared copy against copy: the two FATs, the FAT32 backup boot sector, the exFAT backup boot region and its checksum. Loops, cuts and out-of-range links in cluster chains are stopped and reported.
- A new confidence level, `RECORDED_RUN`, and a new engine, `directory` (`--filter engine:directory`). Files whose space a live file now uses are partial, and `reused_by` names that file.
- `necrofs update` (`self-update`): checks GitHub Releases for a newer build, verifies its SHA-256 against `SHA256SUMS`, unpacks the archive, and replaces the running executable. Interactive CLI commands also run a non-blocking daily background check and print a one-line notice when a newer release exists (disabled in `--agent` mode, pipes, TUI, or when `NECROFS_NO_UPDATE_CHECK` is set).

### Known limits

- No FAT or exFAT file is ever verified: these formats keep no journal and no deletion time. Where the clusters of a larger deleted FAT file were is assumed (`CONTIG_ASSUMED`), so a fragmented file can come back with wrong parts.
- A FAT or exFAT volume whose partition table is gone is not searched for; only Ext superblocks are. Volumes of more than 67,108,864 clusters are refused.
- Only images built by the tests have been read, not a volume written by Windows, macOS or a camera.

## 0.3.0

The first version with downloads for Linux, macOS and Windows.

### New

- A two-panel screen: choose an unmounted disk or an image, scan, look at deleted files and the evidence for them, and recover the marked ones. Run `necrofs` in a terminal. It follows the system language (English, or Korean on a Korean system).
- Disks are read directly on Linux, macOS and Windows. The operating system needs no Ext support and no partition device. Choose a part of a disk with `--partition`, or with `--offset` and `--length`.
- `necrofs devices` lists disks, and `necrofs devices --source DISK` the partitions and filesystems on one disk, read from its own bytes. Filesystems are also found when the partition table is gone.
- `scan --quick` reads only the journal and answers in seconds. `scan --full` (the default) also searches free space.
- A full scan that was interrupted goes on where it stopped when the same command runs again. A disk that is certainly another one is refused at once, and one that looks the same is continued only after its full hash matches.
- A damaged primary superblock or group descriptor is replaced by its backup copy, and the report says so.
- `--max-inferred-files` and `--max-inferred-bytes` raise the limits of the free-space search. Reaching a limit is announced as LIMIT REACHED.
- `--portable-names` writes names that Windows and exFAT can hold.

### Changed

- Whether a source is in use is decided by one rule on all three systems. A filesystem mounted read-only is accepted with a warning. Anything writable, or whose state cannot be determined, is refused with exit code 22.
- `doctor` finishes its diagnosis and exits 0 when the source is in use. Read `ready` and `not_ready` in its report.
- A disk that is unplugged during a read stops the command with exit code 23 and is never recorded as bad sectors.
- Catalogs are version 15. Older catalogs are scanned again.
- SQLite is compiled in. No system library is needed.

### Fixed

- A quick scan of a disk that was not unmounted cleanly missed files that a full scan verified.
- On macOS a scan of a disk that was being unplugged could end with a general error instead of exit code 23.
- On Windows the regions listed for a drive letter were counted from the start of the disk instead of the volume.
- A superblock copy kept in a journal could be listed as a confirmed filesystem at a wrong place.

### Known limits

- LVM volumes, software RAID members and encrypted volumes are recognized but not read.
- Writing recovered files to a new Ext image or a block device works on Linux only.
- The programs are not signed. macOS and Windows show a warning the first time.
- Nothing has been tried on a physical USB disk. See docs/PLATFORMS.md for what was tried where.

## 0.2.0

Development version for Linux: journal recovery, orphan maps, free-space search, name evidence, catalogs, agent mode, and output to folders, images and block devices. Not released as a download.
