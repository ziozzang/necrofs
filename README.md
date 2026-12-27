# necrofs

**English** · [한국어](README.ko.md) · [简体中文](README.zh.md) · [日本語](README.ja.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [Português](README.pt.md) · [Español](README.es.md)

Cross-platform, mount-free disk recovery, forensic analysis, S.M.A.R.T. health inspection, smart & bad-sector rescue imaging/cloning, Copy-on-Write shadow repair overlays, Windows/Linux boot repair, deep backup-header recovery & fragmented carving, two-image diff, OS artifact extraction, YARA-lite rule matching, offline HTML/Markdown reporting, encrypted-volume unlocking (with user-supplied keys), integrity checking, pure-Rust partition formatting, and read-only HTTP evidence serving — as a single static binary, an embeddable Rust library crate, **and** C/Python bindings. necrofs reads physical drives, raw `.img` files, virtual disk containers (`.vhd`, `.vhdx`, `.qcow2`, `.vmdk`, `.vdi`, `.dmg`), forensic images (`.E01`, `.aff4`), and remote HTTP/HTTPS byte-range URLs directly and **read-only by default** — with zero kernel mounts required on Linux, macOS, and Windows.

![Deleted files on the left, the recovery folder on the right](docs/images/files.png)

> **First: stop using the disk.** Every write can overwrite deleted data for good. Unmount the drive and save recovered files on a different disk.

## Hit by ransomware or a disk disaster?

Pull the plug, do **not** boot or mount the affected drive, and inspect it strictly read-only from another machine.

- **Recover deleted originals before they vanish**: many ransomware families write encrypted copies to new files and unlink the originals, or leave pre-incident snapshots and journal history intact. Reading raw bytes without mounting lets necrofs recover deleted originals from **Ext3/Ext4 JBD2 journals**, **APFS snapshots & checkpoints**, **HFS+ circular journals**, **NTFS `$MFT` / `$UsnJrnl`**, and **FAT/exFAT directory entries** — before booting or mounting replays the journal.
- **Mount-free cross-OS rescue**: extract live and deleted files from unbootable drives, foreign USB sticks, VM disks, and forensic containers across Linux Ext, macOS HFS+/APFS (with automatic Hangul NFD→NFC composition on Linux and Windows), Windows NTFS, and FAT/exFAT from any OS.
- **One static binary & Rust library for the full incident workflow**: check drive S.M.A.R.T. health first (`necrofs smart` / `devices --smart`); image failing drives into raw (optional `--used-only`, `.zst`/`.gz`, split), E01, or AFF4; run smart direct cloning (`necrofs clone`); triage with multi-hash/IOC, MACB timelines, and Sleuth Kit bodyfiles; check integrity; resize or recover partitions; and perform strictly gated mount-free writes or selective zero-fills when explicitly authorized.

## Capability matrix

### Filesystems (12 families)

| Filesystem | Read-only scan & recover | Live file copy | Targeted `--only` | `check` (read-only) | `check --repair` | `part resize` | `part format` | `fs put/mkdir/rm` | `wipe` |
|---|---|---|---|---|---|---|---|---|---|
| **Ext2 / Ext3 / Ext4** | Yes (`VERIFIED` via JBD2) | Yes | Yes | Yes | Selective safe | Yes (grow & shrink) | Ext4 | Yes | Yes (incl. JBD2) |
| **XFS (v4 / v5 CRC32C)** | Yes (`RECORDED_RUN` / `HEURISTIC` via AGI/log) | Yes | Yes | Yes | Refused (`XFS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **Btrfs (single-device)** | Yes (snapshots, orphans, zlib/LZO/zstd) | Yes | Yes | Yes | Refused (`BTRFS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **F2FS** | Yes (dual checkpoints, NAT/SIT, orphans) | Yes | Yes | Yes | Refused (`F2FS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **OpenZFS** (single-vdev / mirror) | Yes (snapshots, checkpoints, LZ4/gzip/zstd) | Yes | Yes | Yes | Refused (`ZFS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **ISO 9660** (Joliet / Rock Ridge) | Yes (live files) | Yes | Yes | Yes | Refused (`READONLY_FS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **UDF 2.60** | Yes (live files) | Yes | Yes | Yes | Refused (`READONLY_FS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **SquashFS v4.0** (gzip/LZ4/zstd) | Yes (live files) | Yes | Yes | Yes | Refused (`READONLY_FS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **FAT12 / FAT16 / FAT32** | Yes (`RECORDED_RUN` / `HEURISTIC`) | Yes | Yes | Yes | Selective safe | FAT16/32 (grow & shrink) | FAT16/32 | FAT16/32 | Yes |
| **exFAT** | Yes (`RECORDED_RUN` / `HEURISTIC`) | Yes | Yes | Yes | Selective safe | Yes (grow & shrink) | Yes | Yes | Yes |
| **NTFS** | Yes (`MFT_RESIDENT` / `RECORDED_RUN` / `HEURISTIC`) | Yes | Yes | Yes | Selective safe | Yes (grow & shrink) | Yes | Yes | Yes (incl. `$UsnJrnl`) |
| **HFS+ / HFSX** | Yes (`VERIFIED` via journal) | Yes | Yes | Yes | Selective safe | Yes (grow & shrink) | — | Yes | Yes (incl. journal) |
| **APFS (unencrypted)** | Yes (`SNAPSHOT` / `CHECKPOINT` / `MAPPED_ORPHAN`) | Yes | Yes | Yes | Refused (`APFS_REPAIR_UNSUPPORTED`) | Refused (`APFS_RESIZE_UNSUPPORTED`) | — | Refused (`FS_WRITE_UNSUPPORTED`) | Refused (`APFS_COW_UNSUPPORTED`) |

### Disk & forensic image containers

Auto-detected strictly from magic bytes (never file extensions alone). No GPL source and zero extra runtime libraries.

| Container | Read-only transparent input | `image create` output | Notes |
|---|---|---|---|
| **Raw** (`.img`, `.dd`) | Yes | Yes (`--compress none\|zst\|gzip`, `--split`) | Bad-sector retries, checkpoint/resume (uncompressed unsplit) |
| **E01 / EWF v1** (`.E01`, `.E02`…) | Yes (single & multi-segment) | Yes (deflate, optional `--split`/`--segment-size`) | Case/evidence/examiner metadata, MD5 + SHA-1 + SHA-256; EWF v2 refused (`EWF_V2_UNSUPPORTED`) |
| **AFF4 v1.0** (`.aff4`, ZIP64) | Yes (ImageStream & `aff4:Map`) | Yes (`--compression stored\|deflate\|snappy\|lz4`) | Strict `information.turtle` detection; encrypted refused (`AFF4_ENCRYPTED`) |
| **VHD** (fixed / dynamic) | Yes | — | Differencing refused |
| **VHDX** (fixed / dynamic) | Yes (CRC-32C validated) | — | Differencing / pending log replay refused |
| **QCOW / QCOW2** (v1–v3) | Yes (deflate) | — | Backing-file, encrypted, zstd refused |
| **VMDK** (`KDMV` sparse / streamOptimized / flat) | Yes | — | Multi-extent / parent / traversal refused |
| **VDI** (fixed / dynamic) | Yes | — | Pure-Rust block map |
| **DMG** (Apple UDIF) | Yes (raw, zero, zlib, LZFSE) | — | Encrypted, ADC, bzip2, LZMA refused |

## Install & quick start

Download the archive for your platform from the [releases page](https://github.com/ziozzang/necrofs/releases), verify `SHA256SUMS`, and unpack the single static binary.

| System | Archive |
|---|---|
| Linux, Intel or AMD | `necrofs-VERSION-x86_64-unknown-linux-musl.tar.gz` |
| Linux, ARM | `necrofs-VERSION-aarch64-unknown-linux-musl.tar.gz` |
| macOS, Apple silicon | `necrofs-VERSION-aarch64-apple-darwin.tar.gz` |
| macOS, Intel | `necrofs-VERSION-x86_64-apple-darwin.tar.gz` |
| Windows, Intel or AMD | `necrofs-VERSION-x86_64-pc-windows-msvc.zip` |

Binaries are unsigned: on macOS run `xattr -d com.apple.quarantine necrofs`; on Windows choose "More info" → "Run anyway". To build from source (Rust 1.100+ and a C compiler): `cargo build --release`.

Keep up to date via GitHub Releases (verified against `SHA256SUMS` before replacing):

```sh
necrofs update --check   # check only
necrofs update           # download, verify SHA-256, and replace binary
```

Interactive CLI runs perform a silent daily background update check (disabled offline, in pipes, `--agent`, TUI, or with `NECROFS_NO_UPDATE_CHECK=1`).

### Two-panel TUI quick start

Reading physical disks requires administrator rights (`sudo` on Linux/macOS, "Run as administrator" on Windows). Image files need none.

```sh
sudo ./necrofs                       # open the two-panel screen and pick a disk
./necrofs tui --source disk.img      # open a disk image or forensic container directly
```

1. **Choose a target** (left: disks/images, right: partitions & filesystem regions). Press **`p`** to open the Partition Editor (**`s`** to resize, **`f`** to format), **`h`** for S.M.A.R.T. health, **`k`**/`R` for integrity check/repair, **`g`** for the imaging & clone wizard, **`U`** to unlock LUKS/BitLocker (masked key input), **`D`** to diff against an earlier image, or **`A`** to view OS forensic artifacts.
2. **Scan** (`F2`): Quick (journal only), Full (journal + orphan maps + free space), or Find specific file (fast `--only`). Live streaming scans run non-blockingly so you can browse, preview, and dump while scanning (auto-pausing during recovery); the docked bottom progress bar shows a `▁▂▃▄▅▆▇█` sparkline speed graph, MiB/s, block position & block size, elapsed/ETA, and **`z`** pause / **`Z`** stop across all 8 languages. CLI `necrofs scan --stream` emits incremental NDJSON events backed by SQLite WAL commits.
3. **Inspect & copy**: `F3` previews text/hex; **`i`** toggles forensic columns (entropy, MIME, flags, SHA-1/MD5); `F4` filters by Kind (`LIVE`/`DEL`/`PREV`), State, anomaly flags, and MACB dates; `F6` shows deletion timeline & evidence; Space marks files; **`P`** copies a host file onto FAT16/32, exFAT, Ext2/3/4, NTFS, or HFS+/HFSX (write-gated).
4. **Recover** (`F5`): writes marked files to a separate disk (`files/`, `files_partial/`, `manifest.json`).

Press `F1` for all keys (every F-key has a letter equivalent and `Esc`+digit fallback). UI follows the system language across 8 languages (`--lang en|ko|zh|ja|fr|de|pt|es` overrides, **`L`** cycles and displays the active language name); reports and extracted files are identical in every language.

| Choose a target | Timeline and evidence |
|---|---|
| ![Disks and the ranges on one of them](docs/images/target.png) | ![Deletions in order and the history of one file](docs/images/timeline.png) |

## Mode 1 — Read-only recovery & mount-free file copy

All commands in this mode open `--source` strictly **`O_RDONLY`**. Works identically on physical disks (`/dev/sdb`, `/dev/rdisk4`, `\\.\PhysicalDrive1`), raw `.img`, VM containers, `.E01`, and `.aff4`.

```sh
# Discover disks and internal partitions / filesystem signatures (even when the table is gone)
necrofs devices                                                   # add --usb for USB only
necrofs devices --source /dev/sdb                                 # lists partitions, fs, and container_info
necrofs inspect --source /dev/sdb --partition 2 --live-tree --json

# Fast targeted rescue (live + deleted, skips full-disk hashing & free-space carving; --catalog optional)
necrofs scan --only '*.docx' --source disk.img --partition 1
necrofs dump --only /work/report.pdf --source disk.img --partition 1 --target /other-disk/selected

# Journal-only quick scan (seconds) vs full scan (resumable if interrupted or unplugged, exit 23)
necrofs scan --quick --source disk.img --partition 1
necrofs scan --source disk.img --partition 1 --catalog /other-disk/case.sqlite
necrofs filter --source disk.img --catalog /other-disk/case.sqlite --filter kind:deleted
necrofs dump --source disk.img --catalog /other-disk/case.sqlite --target /other-disk/recovered

# Direct archive export (streams files, manifest.json, recovery.log, and SHA256SUMS — zero loose host files)
necrofs dump --source disk.img --archive /other-disk/quarantine.tar.zst   # also .tar.gz, .tar

# Read-only readiness check, agent plan, and Linux Ext4 image/block export
necrofs doctor --source disk.img --target /other-disk/recovered
necrofs --agent plan --source disk.img --target /other-disk/recovered
necrofs dump --source disk.img --target restored.img --target-kind image --dry-run
```

- **Unified lifecycle vocabulary**: `LIVE` (`engine:live`, `status:LIVE`), `DELETED`, and `PREV_VERSION` are listed side-by-side. Intact files go to `files/`, partial or unverified ones to `files_partial/`, and every file's status, byte ranges, and SHA-256 live in `manifest.json`.
- **Per-filesystem honesty**:
  - **Ext2/3/4**: JBD2 journal replays in memory (`VERIFIED` when blocks, size, and allocation agree); orphan maps and free-space carving fill in gaps (capped at 4,096 inferred files / 1 GiB unless raised with `--max-inferred-files` / `--max-inferred-bytes`).
  - **XFS (v4 / v5 CRC32C)**: allocation-group B+trees (`IABT`/`FIBT`), v2/v3 inodes, local/extent/BMAP forks, v2/v3 directories, xattrs, and circular log parsing (`0xFEEDBABA`); read-only `check` refuses repair (`XFS_REPAIR_UNSUPPORTED`).
  - **Btrfs (single-device)**: superblock mirrors (64 KiB / 64 MiB / 256 GiB), CoW B-trees, chunk/stripe mapping, snapshots/subvolumes, orphan leaves, and inline/zlib/LZO/zstd extents; missing devices, RAID5/6/10, and unverified checksum algorithms are warned honestly; read-only `check` refuses repair (`BTRFS_REPAIR_UNSUPPORTED`).
  - **F2FS**: dual checkpoints (`CP_UMOUNT_FLAG`, `CP_ERROR_FLAG`, `CP_FSCK_FLAG`), NAT/SIT bitmaps, node/inline/direct/indirect layouts, orphan scan, and honest `fscrypt` warning (`F2FS_ENCRYPTED`); read-only `check` refuses repair (`F2FS_REPAIR_UNSUPPORTED`).
  - **OpenZFS**: single-vdev / single-member mirror vdev labels (L0–L3), XDR `nvlist`, uberblock ring, snapshots & checkpoints, MicroZAP/FatZAP, SA & legacy znode MACB timestamps, Fletcher-4/SHA-256 verification, and LZ4/gzip/zstd; read-only `check` refuses repair (`ZFS_REPAIR_UNSUPPORTED`).
  - **ISO 9660 (Joliet / Rock Ridge), UDF 2.60 & SquashFS v4.0**: read-only optical and compressed volumes (live files only; SquashFS gzip/LZ4/zstd); repair refused (`READONLY_FS_REPAIR_UNSUPPORTED`).
  - **FAT12/16/32 & exFAT**: no journal and no deletion time, so deleted files are never `VERIFIED` (`RECORDED_RUN` or `HEURISTIC` with `reused_by` on cluster reuse). Compares FAT1/FAT2 and exFAT backup boot regions automatically.
  - **HFS+ / HFSX**: Allocation File, Catalog/Extents Overflow B-trees, UTF-16BE names (NFD→NFC on Linux/Windows), resource forks, hard links, and full circular journal (`VERIFIED` when intact and unallocated).
  - **APFS (unencrypted)**: Fletcher-64-verified `NXSB`/`APSB`, clones (`CLONED_EXTENT`), `decmpfs` (zlib/LZVN/LZFSE), and three honest tiers: `SNAPSHOT` (`engine:snapshot`), `CHECKPOINT` (`engine:checkpoint`), and `MAPPED_ORPHAN` (`engine:orphan`). Encrypted APFS is reported with `ENCRYPTED_APFS`.
  - **NTFS**: `$MFT` (including fragmented `$MFT` and `$MFTMirr`), USA fixups, `$ATTRIBUTE_LIST`, UTF-16LE names, sparse runs, pure-Rust LZNT1, named ADS (`file:stream`), `$UsnJrnl:$J` (V2/V3) deletion times, and `$LogFile` headers. Tiers: `MFT_RESIDENT`, `RECORDED_RUN`, `HEURISTIC`, `PARTIAL`, `TRIMMED_SUSPECT`. BitLocker/EFS reported honestly without guessing.

## Mode 2 — Pro forensics & integrity checking

### Pre-recovery S.M.A.R.T. health & hardware identity (`necrofs smart`)

Check NVMe/ATA drive health directly without calling `smartctl` (strictly read-only, 0 bytes written, allowed in `--agent`):

```sh
necrofs devices --smart                                  # attach S.M.A.R.T. summary to physical disks
necrofs smart --source /dev/nvme0n1 --json               # NVMe Identify + Log Page 0x02 / ATA via SAT-4
necrofs smart --source disk.img --json                   # honest NOT_A_PHYSICAL_DISK
```

Flags failing drives as `CRITICAL_IMAGING_RECOMMENDED` and advises imaging immediately before scanning.

### Built-in cross-platform checker (`necrofs check`)

Inspect GPT/MBR partition tables and all 12 filesystem families strictly read-only by default (including inside virtual/forensic containers):

```sh
necrofs check --source disk.E01 --json                                 # read-only (0 bytes written)
necrofs check --source disk.img --partition 1 --repair --dry-run       # preview safe repairs
necrofs check --source disk.img --repair --out-image repaired.img      # keep --source O_RDONLY
```

Selective `--repair` handles safe fixes (backup superblock/boot/GPT restoration, FAT1→FAT2 sync, checksum/FSInfo recomputation, clean orphan bitmap reclaim). Cross-linked blocks, dirty journals/NTFS `$LogFile`, broken B-trees, and APFS (`APFS_REPAIR_UNSUPPORTED`) are refused honestly with guidance to run `dump` read-only first and then native OS `fsck`/`chkdsk`/`diskutil`.

### Multi-hash, MACB filters, anomaly detection, grep & bodyfile

Every `scan`, `filter`, and `dump` computes single-pass **SHA-256, SHA-1, MD5**, **Shannon entropy**, and magic-byte **MIME type** with zero extra reads:

```sh
# Hashset IOC matching and known-good whitelist exclusion
necrofs scan --source case.E01 --hashset iocs.txt --exclude-hashset nsrl.txt --json

# Streaming content search (case-insensitive optional)
necrofs scan --source disk.img --grep "password" --grep-ignore-case --json

# MACB + atime filters and forensic anomaly flags (TIMESTOMP_SUSPECT, HIGH_ENTROPY_MISMATCH, EXT_MIME_MISMATCH)
necrofs filter --source disk.img --filter "created>=1700000000" --filter "atime>=1700000000"
necrofs filter --source disk.img --filter "flag:TIMESTOMP_SUSPECT"
necrofs filter --source disk.img --filter "flag:EXT_MIME_MISMATCH" --filter "mime:image/*"

# Sleuth Kit 11-field mactime bodyfile and MACB CSV timelines
necrofs timeline --source case.E01 --format bodyfile > bodyfile.txt
necrofs timeline --source case.E01 --format csv > timeline.csv
```

### Forensic acquisition & imaging (`necrofs image`)

```sh
# Raw backup with bad-sector mapping and checkpoint/resume
necrofs image create --source /dev/sdb --out /other-disk/backup.img --map /other-disk/backup.map.json --resume

# Real-time streaming zstd or gzip compression + splitting (records both raw_sha256 and compressed_sha256)
necrofs image create --source /dev/sdb --out /other-disk/backup.img.zst --compress zst --split 4GiB

# Norton Ghost-style smart imaging (skips unallocated free blocks on clean supported filesystems)
necrofs image create --source /dev/sdb --out /other-disk/used.img --used-only

# E01 (EWF v1) multi-segment forensic image with case metadata
necrofs image create --source /dev/sdb --format e01 --split 2GiB --out /other-disk/case01.E01 \
  --case-number 2026-01 --evidence-number EV-01 --examiner "Alice" --description "USB drive"

# AFF4 v1.0 ZIP64 forensic image (stored, deflate, snappy, or lz4)
necrofs image create --source /dev/sdb --format aff4 --compression lz4 --out /other-disk/case01.aff4

# Restore raw or container image to an unmounted, non-system target (read-back SHA-256 verified by default)
necrofs image write --source /other-disk/case01.E01 --target /dev/sdc --dry-run

# Direct smart disk/partition clone (auto-expand, safe staged auto-shrink, GPT GUID regen)
necrofs clone --source old.img --target new.img --smart --auto-expand --new-uuids --dry-run
necrofs clone --source big.img --target small.img --smart --auto-shrink --dry-run

# Stream raw/compressed disk image directly to stdout (no local staging space; --meta saves JSON)
necrofs image create --source /dev/sdb --out - --compress zst --meta /other-disk/backup.json > backup.img.zst
```

### Two-image diff, OS artifacts, carving, YARA-lite, reports, unlock & HTTP serving

All operations below are strictly read-only (0 bytes written; permitted in `--agent` mode):

```sh
# Compare two images across all 12 filesystem families (flags ransomware suspects & optional --blocks)
necrofs diff --before before.img --after after.img --blocks --block-size 4096 --json

# Extract OS artifacts (SQLite deleted rows, .lnk, .pf, .evtx, Registry hives, Zone.Identifier, quarantine)
necrofs artifacts --source disk.img --partition 1 --kind all --json

# Universal unallocated-space file carving (14+ formats; skips live allocated ranges when bitmap is clean)
necrofs carve --source disk.img --partition 1 --types pdf,png,jpg,zip,sqlite --out /other-disk/carved

# Zero-crate YARA-lite rule matching across all 12 filesystem families
necrofs scan --source disk.img --rules ioc.yar --filter flag:YARA_MATCH --json

# Single-file offline HTML or Markdown forensic case report (inline CSS only, zero CDN/JS/fonts)
necrofs report --source after.img --before before.img --out case.html --rules ioc.yar --include-artifacts --include-check --include-smart

# Read encrypted/stacked volumes using user-supplied keys only (LUKS1/2, BitLocker, LVM2, mdadm RAID0/1/5)
necrofs scan --source luks.img --passphrase-file key.txt
necrofs scan --source bitlocker.img --recovery-key-file recovery48.txt
necrofs scan --source raid0.img --member raid1.img

# Serve any disk/image/container strictly read-only over HTTP/1.1 byte ranges (rejects writes with 405)
necrofs serve --source disk.img --bind 127.0.0.1:8787 --token-file serve.token

# Inspect or recover directly from a remote HTTP/HTTPS byte-range image with optional auth headers
necrofs devices --source http://127.0.0.1:8787/disk.img --http-token-file serve.token
necrofs artifacts --source http://127.0.0.1:8787/disk.img --partition 1 --kind sqlite --http-header "X-Case-Id: 42" --json
```

### v1.2.0 visual sector map, metadata editor, TUI rescue workflows & expanded interop

```sh
# Norton Disk Doctor (NDD)-style read-only 2D sector map & Hex+ASCII sector inspector (also TUI: M)
necrofs map --source disk.img --width 64 --height 12
necrofs map --source disk.img --sector 0 --bytes 512 --json

# Mount-free volume & partition metadata editor (dry-run by default; also TUI: E)
necrofs meta show --source disk.img --json
necrofs meta set --source disk.img --label DATA --uuid auto --shadow-overlay meta.ovl

# Early bounded scan for fast triage on very large disks
necrofs scan --source disk.img --catalog case.sqlite --stop-after 50 --json
```

- **TUI workflows (all 8 languages)**: `M` opens the interactive NDD sector map & Hex+ASCII inspector; `E` edits volume/partition metadata safely; `g` (`Export to disk image / Clone`) runs multi-pass bad-sector rescue with mapfile resume; `F5` exports marked files directly into a newly formatted mount-free GPT `.img` (FAT32, exFAT, Ext4, or NTFS) in addition to folders and `.tar.zst`; `O` runs a fast targeted filename/path find; `B` runs read-only boot diagnostics. Scrollable clamped menus fit compact terminals cleanly.
- **Expanded real OS tool interop**: verified ISO 9660 (`xorriso` Joliet & Rock Ridge, including shared-LBA empty files), added SquashFS v4, UDF, macOS APFS (`hdiutil` UDRW/UDZO, fixing `APSB_NUM_SNAPSHOTS` `0xD8`, `OMAP_VAL_DELETED`, and `xp_desc_blocks` virtual flags), and graceful-skip OpenZFS suites in CI.

### v1.1.0 deep recovery, rescue, boot repair & shadow repair overlay

```sh
# Copy-on-Write NFOVL001 shadow repair overlay: record repairs without touching --source, preview, then commit or roll back
necrofs check --source disk.img --repair --shadow-overlay fix.ovl
necrofs scan --source disk.img --overlay fix.ovl
necrofs overlay inspect --source disk.img --overlay fix.ovl --json
necrofs overlay apply --source disk.img --overlay fix.ovl --dry-run
necrofs overlay apply --source disk.img --overlay fix.ovl --allow-write --i-understand-this-erases disk.img
necrofs overlay rollback --source disk.img --backup fix.nfovlbak --allow-write --i-understand-this-erases disk.img

# Filesystem-aware multi-pass bad-sector rescue (ddrescue-compatible mapfile, --resume = 0 re-reads)
necrofs image rescue --source /dev/sdb --out /other-disk/rescue.img --map /other-disk/rescue.map --resume

# Mount-free Windows/Linux boot diagnostics and safe offline repair (ESP PE, BCD regf, GRUB/systemd-boot/fstab, MBR)
necrofs boot check --source disk.img --json
necrofs boot repair --source disk.img --shadow-overlay bootfix.ovl
necrofs boot check --source disk.img --overlay bootfix.ovl --json

# Fragmented file carving (PNG, SQLite, JPEG) & live streaming NDJSON scan
necrofs carve --source disk.img --fragmented --out /other-disk/carved
necrofs scan --source disk.img --stream --catalog /other-disk/case.sqlite
```

- **Automatic backup-header fallback & rollback**: FAT32/exFAT/NTFS backup VBRs, HFS+/HFSX alternate volume headers, XFS AG1 backup superblocks, Btrfs `super_roots[4]` generation rollback, and F2FS dual-checkpoint fallback activate automatically with explicit `FALLBACK_*` / `BTRFS_BACKUP_ROOT_ROLLBACK` / `F2FS_CHECKPOINT_FALLBACK` warnings.
- **NTFS large-directory writes**: `$INDEX_ALLOCATION` B-tree promotion, height ≥ 2 splits, and rebalance/collapse on `fs rm` (verified with an 85-file real `mkntfs` stress suite).

## Use as a Rust library crate

Disable default features (`cli`, `tui`, `update`) to embed the lightweight core engine without `clap`, `crossterm`, `unicode-width`, or `ureq`:

```toml
[dependencies]
necrofs = { version = "1.2.0", default-features = false }
```

```rust
use necrofs::{
    disk::probe_disk,
    forensics::{compute_hashes, detect_mime},
    scan::{ScanOptions, scan_image},
    smart::decode_nvme_smart,
};

let summary = probe_disk("disk.img")?;
let report = scan_image("disk.img", &ScanOptions { partition: Some(1), ..Default::default() })?;
let digest = compute_hashes(b"%PDF-1.7 sample");
assert_eq!(detect_mime(b"%PDF-1.7"), Some("application/pdf"));
// Offline S.M.A.R.T. decoding: decode_nvme_smart(&log_page_512, Some(&identify_4096))?;
```

Available feature flags: `cli` (`dep:clap`), `tui` (`cli`, `dep:crossterm`, `dep:unicode-width`), `update` (`dep:ureq`); `default = ["cli", "tui", "update"]`. Public facade modules: `disk`, `scan` (`catalog`, `filters`), `extract` (`filters`, `verify`), `check`, `forensics`, `smart`, `part`, `part_resize`, `image`, `diff`, `artifacts`, plus `BlockReader`, `Error`, and `Result`.

## Use from C or Python (`ffi/`, `python/`)

The workspace member `ffi/` (`necrofs-ffi`) wraps the read-only library in a small C ABI: every function takes a source path plus an optional JSON options object and returns a JSON document. `cargo build --release -p necrofs-ffi` produces `libnecrofs_ffi.so` / `.dylib` / `necrofs_ffi.dll` and the static `libnecrofs_ffi.a` / `necrofs_ffi.lib` in `target/release/`. The hand-written header [`ffi/include/necrofs.h`](ffi/include/necrofs.h) documents ownership: results are freed with `necrofs_string_free`, `necrofs_last_error()` describes the last failure on the calling thread as `{"code", "message"}`, and no Rust panic ever crosses the boundary. Only read-only operations are exported (`probe`, `scan`, `extract` to separate storage, `check`, `smart_decode`, `hash_file`).

```c
#include "necrofs.h"
char *json = necrofs_scan("disk.img", "{\"partition\":1,\"filters\":[\"kind:deleted\"]}");
if (json) { puts(json); necrofs_string_free(json); } else { puts(necrofs_last_error()); }
```

The Python package [`python/necrofs`](python/README.md) loads the shared library with `ctypes` (from `$NECROFS_LIB` or the package folder) and returns plain dictionaries, raising `necrofs.NecrofsError` on failure:

```python
import necrofs  # PYTHONPATH=python NECROFS_LIB=target/release/libnecrofs_ffi.so
report = necrofs.scan("disk.img", partition=1, only=["*.pdf"])
result = necrofs.extract("disk.img", "/mnt/other/recovered", partition=1, only=["*.pdf"])
assert result["verify_failures"] == 0  # every file read back and SHA-256 checked
```

`cargo test -p necrofs-ffi` (or `cargo test --workspace`) runs the Rust C-ABI tests, links a C smoke program against the static library with the system `cc`, and runs `python/tests` with pytest or unittest on synthetic FAT32 and Ext4 images.

## Mode 3 — Partition tool (`necrofs part` & TUI `p`)

Manage GPT/MBR partition tables and perform offline partition + filesystem resizing on raw disks or raw `.img` files from the CLI (`necrofs part ...`) or TUI (**`p`** on target screen, **`s`** to resize).

```sh
# Read-only inspection, signature recovery, and dry-run previews (0 bytes written)
necrofs part list --source copy.img
necrofs part init --source copy.img --scheme gpt --dry-run
necrofs part recover --source copy.img --dry-run
necrofs part repair --source copy.img --dry-run

# Offline partition + filesystem resize (safe shrink/grow ordering; --out-image keeps --source O_RDONLY)
necrofs part resize --source copy.img --partition 1 --size 32MiB --dry-run
necrofs part resize --source copy.img --partition 1 --size min --out-image resized.img
necrofs part resize --source copy.img --partition 1 --size max --dry-run

# Pure-Rust partition formatting (FAT16/32, exFAT, Ext4, NTFS; dry-run by default)
necrofs part format --source copy.img --partition 1 --fs ext4 --label DATA --dry-run

# Backup and exact byte-for-byte rollback (.nfpart with SHA-256 verification)
necrofs part backup --source copy.img --out table.nfpart
necrofs part restore-backup --source copy.img --backup table.nfpart --dry-run
```

- Subcommands: `list`, `init`, `add`, `delete`, `edit`, `grow`, `resize`, `format`, `repair`, `recover`, `backup`, `restore-backup`.
- **Safe ordering & disk-only writes**: shrink relocates tail data and syncs the filesystem **before** shrinking the partition boundary; grow expands the boundary and syncs **before** growing the filesystem. Writes go strictly to disk/image sectors only (`sync_all()`, `kernel_notified: false` — no `BLKPG`, `BLKRRPART`, or `IOCTL_DISK_UPDATE_PROPERTIES`). Re-plug or run `partprobe` if you want the OS to pick up the new layout.
- Automatic `.nfpart` backup before writes (unless `--no-backup`). Refuses containers (`READONLY_CONTAINER`), dirty filesystems (`DIRTY_FILESYSTEM`), insufficient space (`INSUFFICIENT_SPACE`), overlaps (`OVERLAPPING_PARTITION`), encrypted volumes (`ENCRYPTED_FILESYSTEM`), and APFS (`APFS_RESIZE_UNSUPPORTED`).

## Mode 4 — Explicitly write-gated operations

Every normal inspection/recovery command stays strictly `O_RDONLY`. All commands capable of modifying disk bytes require explicit confirmation gates:

```sh
# Mount-free file copy, folder creation, and removal (FAT16/32, exFAT, Ext2/3/4, NTFS, HFS+/HFSX)
necrofs fs put --source disk.img --file report.txt --dest /report.txt --dry-run
necrofs fs mkdir --source disk.img --path /notes --out-image updated.img
necrofs fs rm --source disk.img --path /old.txt --dry-run

# Selective zero-fill of matched file data, metadata slots, and journal records
necrofs wipe --source copy.img --match "secret.txt" --dry-run
necrofs wipe --source copy.img --match "secret.txt" --out-image sanitized.img
necrofs wipe --source copy.img --match "secret.txt" --clear-journal --allow-write --i-understand-this-erases
```

### Unified safety gates

| Command | Default mode | Copy mode (keeps `--source` `O_RDONLY`) | In-place write confirmation | `--agent` in-place write | Mounted / system disk | Containers |
|---|---|---|---|---|---|---|
| `smart` / `devices --smart` | Read-only (0 B) | — | — | Allowed (read-only) | Read-only query | Reports `NOT_A_PHYSICAL_DISK` |
| `diff` / `artifacts` / `carve` / `report` | Read-only (0 B) | — | — | Allowed (read-only) | RO mount safe | Allowed (read-only, incl. remote HTTP) |
| `serve` | Read-only HTTP/1.1 (`405` on writes) | — | — | Allowed (read-only) | RO mount safe | Served read-only; non-loopback requires auth or `--allow-unauthenticated` |
| `check` (no `--repair`) | Read-only (0 B) | — | — | Allowed (read-only) | RO mount warns | Allowed (read-only, incl. remote HTTP) |
| `boot check` | Read-only (0 B) | — | — | Allowed (read-only) | RO mount warns | Allowed (read-only; accepts `--overlay`) |
| `boot repair` | `--dry-run` (0 B) | `--out-image` / `--shadow-overlay` | `--allow-write` + `--i-understand-this-erases <EXACT_SOURCE>` | Refused (exit 22, `HUMAN_REQUIRED`) | Refused (exit 22) | Refused (`READONLY_CONTAINER`; `--shadow-overlay` allowed) |
| `overlay inspect` | Read-only (0 B) | — | — | Allowed (read-only) | RO mount safe | Verifies source fingerprint (`OVERLAY_SOURCE_MISMATCH`) |
| `overlay apply/rollback` | `--dry-run` (0 B) | — | `--allow-write` + `--i-understand-this-erases <EXACT_SOURCE>` | Refused (exit 22, `HUMAN_REQUIRED`) | Refused (exit 22) | Refused (`READONLY_CONTAINER`) |
| `image rescue` | Read-only source (0 B) | Writes new image + mapfile | — | Allowed (read-only source) | RO mount warns | Raw/device rescue source |
| `check --repair` | `--dry-run` (0 B) | `--out-image` / `--shadow-overlay` | `--allow-write` + `--i-understand-this-erases <EXACT_SOURCE>` | Refused (exit 22, `HUMAN_REQUIRED`) | Refused (exit 22) | Refused (`READONLY_CONTAINER` / `REMOTE_SOURCE_READONLY`) |
| `fs put/mkdir/rm` | `--dry-run` (0 B) | `--out-image NEW_FILE` | `--allow-write` + `--i-understand-this-erases <EXACT_SOURCE>` | Refused (exit 22, `HUMAN_REQUIRED`) | Refused (exit 22) | Refused (`READONLY_CONTAINER` / `REMOTE_SOURCE_READONLY`) |
| `part` (mutating) / `resize` | `--dry-run` (0 B) | `--out-image NEW_FILE` (`resize`) | `--allow-write` + `--i-understand-this-erases <EXACT_SOURCE>` | Refused (exit 22, `HUMAN_REQUIRED`) | Refused (exit 22) | Refused (`READONLY_CONTAINER` / `REMOTE_SOURCE_READONLY`) |
| `wipe` | `--dry-run` (0 B) | `--out-image NEW_FILE` | `--allow-write` + `--i-understand-this-erases` | Refused (exit 22, `HUMAN_REQUIRED`) | Refused (exit 22) | Refused (raw only; remote exit 22) |
| `image write` | `--dry-run` (0 B) | — | `--allow-write` + `--i-understand-this-erases` | Refused (exit 22, `HUMAN_REQUIRED`) | Target refused (exit 22) | Unpacked read-only as source |
| `clone` | `--dry-run` (0 B) | — | `--allow-write` + `--i-understand-this-erases <EXACT_TARGET>` | Refused (exit 22, `HUMAN_REQUIRED`) | Target refused (exit 22) | Unpacked read-only as source; target refused (`READONLY_CONTAINER` / `REMOTE_SOURCE_READONLY`) |

## Honest limits

- Cannot recover data overwritten in place or erased by SSD TRIM. Logical zero-fill (`wipe`) on SSD/NVMe/USB flash cannot guarantee physical cell erasure because of FTL wear leveling (`SSD_WEAR_LEVELING_CAVEAT`).
- Cannot unlock encrypted volumes without a user-supplied passphrase, master key, or 48-digit BitLocker recovery password (`UNLOCK_FAILED`, exit 20). Legacy BitLocker AES-CBC/Elephant, TPM-only volumes without recovery protectors, EFS, FileVault, and hardware-bound Apple Silicon encrypted APFS are not supported.
- Cannot read LVM2 thin pools, RAID6/10, encrypted or multi-vdev ZFS RAID-Z pools (`ZFS_ENCRYPTED`, `ZFS_MISSING_VDEV`), or filesystems outside the 12 supported families (Ext2/3/4, XFS, Btrfs, F2FS, OpenZFS, ISO 9660, UDF 2.60, SquashFS v4.0, FAT12/16/32, exFAT, NTFS, HFS+/HFSX, and unencrypted APFS). Remote HTTP/HTTPS sources are strictly read-only (`REMOTE_SOURCE_READONLY`, exit 22) and do not yet apply volume-manager unlocking over remote URLs.
- Cannot read EWF v2 (`.Ex01`, `EWF_V2_UNSUPPORTED`), encrypted AFF4 (`AFF4_ENCRYPTED`), differencing/backing-file/encrypted VM containers, or zstd QCOW2.
- Cannot perform in-place repair, resize, mount-free writes, or selective wipe on APFS; XFS, Btrfs, F2FS, OpenZFS, ISO 9660, UDF, and SquashFS v4 are strictly read-only (`XFS_REPAIR_UNSUPPORTED`, `BTRFS_REPAIR_UNSUPPORTED`, `F2FS_REPAIR_UNSUPPORTED`, `ZFS_REPAIR_UNSUPPORTED`, `READONLY_FS_REPAIR_UNSUPPORTED`); mount-free `fs` writes cover FAT16/32, exFAT, Ext2/3/4, NTFS, and HFS+/HFSX (APFS and FAT12 return `FS_WRITE_UNSUPPORTED`; BitLocker returns `BITLOCKER_ENCRYPTED`).
- Single-device Btrfs cannot reconstruct RAID5/6/10 or missing devices (`BTRFS_RAID_UNSUPPORTED`, `BTRFS_MISSING_DEVICE`); F2FS cannot decrypt `fscrypt` files (`F2FS_ENCRYPTED`); USB S.M.A.R.T. bridges that block pass-through return `SMART_UNSUPPORTED_BY_BRIDGE`.
- Full NTFS `$LogFile` redo/undo replay is not publicly documented and is not attempted; FAT/exFAT files are never marked `VERIFIED` and lack deletion timestamps.
- Exporting recovered files to a new Ext image or block device (`dump --target-kind image|block`) requires Linux `mke2fs`/`debugfs` (folder and `--archive` exports work on all OSes).
- **Testing scope**:
  - **Real OS tool interop verified** (`tests/os_interop.rs`, CI `interop` job on Ubuntu & macOS, zero mounts / `/dev` / `sudo`): Ext2/3/4 (`e2fsprogs`), FAT16/32 (`dosfstools`), exFAT (`exfatprogs`), NTFS (`ntfs-3g`), XFS (`xfsprogs`), Btrfs (`btrfs-progs`), F2FS (`f2fs-tools`), VHD/VHDX/QCOW2/VMDK (`qemu-utils`), macOS HFS+ & `UDRW`/`UDZO`/`ULFO` DMG (`hdiutil`), and `part format` outputs verified with `fsck.vfat`, `fsck.exfat`, `e2fsck`, and `ntfsfix`.
  - **Spec-synthetic images only (not yet real OS tools)**: OpenZFS, ISO 9660, UDF 2.60, SquashFS v4.0 (not yet tested against `zpool`, `genisoimage`, `mkudffs`, or `mksquashfs`), S.M.A.R.T. hardware queries, encrypted/stacked volumes (`lvm2`/`mdadm`/`cryptsetup`/BitLocker), physical USB/NVMe/SATA drives, and native Windows `chkdsk`. Always work on an image copy when possible.

## Documentation map

| Document | Purpose |
|---|---|
| [SPEC.md](docs/SPEC.md) · [한국어](docs/SPEC.ko.md) | Complete feature, schema, container, and safety specification |
| [ONDISK.md](docs/ONDISK.md) · [한국어](docs/ONDISK.ko.md) | On-disk layout register (Ext, XFS, Btrfs, F2FS, FAT/exFAT, HFS+/HFSX, APFS, NTFS, VM & E01/AFF4 containers, GPT/MBR/`.nfpart`) |
| [DECISIONS.md](docs/DECISIONS.md) · [한국어](docs/DECISIONS.ko.md) | Sequential architectural decisions (`D1`–`D165`) |
| [TESTING.md](docs/TESTING.md) · [한국어](docs/TESTING.ko.md) | Test strategy, fixtures, and verification suites |
| [PLATFORMS.md](docs/PLATFORMS.md) · [한국어](docs/PLATFORMS.ko.md) | Linux, macOS, and Windows internals and device-check matrix |
| [PROGRESS.md](docs/PROGRESS.md) · [한국어](docs/PROGRESS.ko.md) | Stage-by-stage verification evidence and test logs |
| [CHANGELOG.md](CHANGELOG.md) | Release history (`0.2.0`–`1.2.0`) |
| [docs/agent/](docs/agent/workflow.md) · [한국어](docs/agent/workflow.ko.md) | Embedded manual (`necrofs agent-guide`): workflow, safety, exit codes, filters, engines, outputs, limits, troubleshooting |
| [docs/design/necrofs-v0.2-review.md](docs/design/necrofs-v0.2-review.md) · [한국어](docs/design/necrofs-v0.2-review.ko.md) | Historical v0.2 design review (kept for provenance) |
| [AGENTS.md](AGENTS.md) · [한국어](AGENTS.ko.md) | Repository contributor guide |

SQLite is compiled in (`rusqlite` bundled), so building needs only Rust and a C compiler. Run `cargo test --test portable` for the portable flow on any OS; the full Linux suite (`cargo test`) also uses Python 3.11+, zstd, and e2fsprogs.
