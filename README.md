# necrofs

Recover deleted files, with their names, from Ext3 and Ext4 disks, from the exFAT, FAT32 and FAT16 of USB sticks and memory cards, from macOS HFS+, HFSX and unencrypted APFS volumes, and from Windows NTFS volumes — whether on a physical drive, a raw `.img`, or a virtual disk container (`.vhd`, `.vhdx`, `.qcow2`, `.vmdk`, `.vdi`, `.dmg`). necrofs reads the disk or image directly and read-only. It does not mount anything, and the operating system does not need to know the filesystem, so it works on Linux, macOS and Windows. [한국어](README.ko.md)

![Deleted files on the left, the recovery folder on the right](docs/images/files.png)

**First: stop using the disk.** Every write can destroy a deleted file for good. Unmount it, and save recovered files on another disk.

## Hit by ransomware or a disk disaster?

Pull the plug, do **not** boot or mount the affected drive, and inspect it strictly read-only from another machine.

- **Recover deleted originals before they vanish**: many ransomware families write encrypted copies to new files and unlink the originals, or leave pre-incident snapshots and journal history intact. Because necrofs reads raw disks and images strictly read-only without mounting, it can pull back deleted originals from **Ext3/Ext4 JBD2 journals**, **APFS snapshots & checkpoints**, **HFS+ circular journals**, **NTFS `$MFT` / `$UsnJrnl`**, and **FAT/exFAT directory entries** — before booting or mounting replays the journal and overwrites what survived.
- **Mount-free cross-OS rescue**: pull live and deleted files off unbootable drives, foreign USB sticks, or VM/disk container images (`.img`, `.vhd`, `.vhdx`, `.qcow2`, `.vmdk`, `.vdi`, `.dmg`) across Linux Ext, macOS HFS+/APFS (with automatic Hangul NFD→NFC composition on Linux and Windows), Windows NTFS, and FAT/exFAT from any OS.
- **Full incident workflow in one static binary**: clone a failing drive safely with bad-sector mapping and resume (`necrofs image create`), inspect and extract files (`necrofs scan` / `dump` / `tui`), restore images with scope and SHA-256 verification (`necrofs image write`), or selectively zero-fill specific sensitive files and journal traces (`necrofs wipe`, write-gated).
- **Honest limits**: necrofs cannot reverse in-place byte overwrites, SSD TRIM or flash wear-leveling, or locked BitLocker and encrypted APFS volumes.

## Install

Download the archive for your system from the [releases page](https://github.com/ziozzang/necrofs/releases), compare it with `SHA256SUMS`, and unpack it. The program is a single file and needs nothing else.

| System | Archive |
|---|---|
| Linux, Intel or AMD | `necrofs-VERSION-x86_64-unknown-linux-musl.tar.gz` |
| Linux, ARM | `necrofs-VERSION-aarch64-unknown-linux-musl.tar.gz` |
| macOS, Apple silicon | `necrofs-VERSION-aarch64-apple-darwin.tar.gz` |
| macOS, Intel | `necrofs-VERSION-x86_64-apple-darwin.tar.gz` |
| Windows, Intel or AMD | `necrofs-VERSION-x86_64-pc-windows-msvc.zip` |

The programs are not signed. If macOS refuses to open it, run `xattr -d com.apple.quarantine necrofs` in the unpacked folder. If Windows shows a SmartScreen warning, choose "More info", then "Run anyway".

To build it yourself you need Rust (tested with 1.100) and a C compiler: `cargo build --release`.

To update an installed binary from GitHub Releases (verifying `SHA256SUMS` before replacing):

```sh
necrofs update --check   # check whether a newer release exists
necrofs update           # download, verify SHA-256, and replace this binary
```

Interactive CLI runs check for a newer release once per day in the background (silently skipped offline, in pipes, in `--agent` mode, in the TUI, or when `NECROFS_NO_UPDATE_CHECK=1` is set).

## Quick start

Reading a disk needs administrator rights: use `sudo` on Linux and macOS, and a terminal opened with "Run as administrator" on Windows. An image file needs none.

```sh
sudo ./necrofs                       # the screen: choose a disk, scan, mark files, recover
./necrofs tui --source disk.img      # the same for an image
```

Or with commands:

```sh
necrofs devices                                   # which disks are there
necrofs devices --source /dev/sdb                 # what is on this one
necrofs scan --only '*.docx' --source /dev/sdb --partition 2   # fast: find live + deleted matches without full-disk hashing
necrofs dump --only /work/report.pdf --source /dev/sdb --partition 2 --target /other-disk/selected
necrofs scan --quick --source /dev/sdb --partition 2     # seconds: live files + what the journal remembers
necrofs scan --source /dev/sdb --partition 2 --catalog /other-disk/case.sqlite    # everything
necrofs dump --source /dev/sdb --partition 2 --catalog /other-disk/case.sqlite --target /other-disk/recovered
```

A disk is `/dev/sdb` or `/dev/nvme0n1` on Linux, `/dev/disk4` on macOS and `\\.\PhysicalDrive1` on Windows. If the scan is interrupted or the disk unplugged, run the same scan again: it goes on where it stopped.

Verified files go to `files/`, damaged or uncertain ones to `files_partial/`, and `manifest.json` describes each. A file is called verified only when its blocks, sizes and allocation agree with the evidence. Still open the files that matter to you.

## What it cannot do

- Bring back data that was overwritten, or erased by TRIM, which SSDs do soon after a deletion.
- Name every file. What is found only in free space often has no name, or a guessed one marked as such.
- Read LVM volumes, software RAID members and encrypted volumes. It recognizes them and says so.
- Read anything but Ext2, Ext3, Ext4, exFAT, FAT32, FAT16, FAT12, HFS+, HFSX, unencrypted APFS and NTFS.
- Read encrypted APFS volumes (FileVault or hardware-bound). Password unlocking is not implemented, and Apple Silicon internal SSDs use hardware-bound encryption that cannot be decrypted offline when removed.
- Promise that a file from exFAT or FAT is intact. These formats keep no record of deletions, so such files are at best "unverified": the name, size and first cluster survive, and where the rest of a larger file was is often assumed. Files whose space is used again are marked damaged and the file now using it is named. See [FAT and exFAT](#fat-and-exfat).
- Write recovered files to a new Ext image or a block device outside Linux.

It is new software. Work on an image of the disk when you can. [docs/PLATFORMS.md](docs/PLATFORMS.md) says what was tried on a real machine and what was not; no physical USB disk has been tried yet.

## FAT and exFAT

USB sticks, SD cards and cameras mostly use exFAT or FAT32. necrofs finds them by their boot sector, on a whole stick, in a partition, or from the backup copy when the first sector is damaged, and reads them with the same commands and the same screen.

- Deleted files are found from the directory entries that survive deletion, with their long names. A deleted folder is entered when its first cluster still looks like a folder.
- Nothing is ever "verified": there is no journal. `confidence` says `RECORDED_RUN` when the entry records every cluster (one-cluster files, and exFAT files stored in one piece) and `HEURISTIC` when the rest was assumed to follow the first cluster. Read `flags` and `details` for each file.
- Damaged tables are compared copy against copy (the two FATs, exFAT's backup boot region) and the report says which was used. Loops and out-of-range links in cluster chains are stopped and reported.
- `journal` and `timeline` have nothing to show and say so. No deletion time is recorded.

```sh
necrofs devices --source /dev/sdc                                  # shows exfat or fat32 and a --partition
necrofs scan --source /dev/sdc --partition 1 --catalog /other-disk/stick.sqlite
necrofs filter --source /dev/sdc --partition 1 --catalog /other-disk/stick.sqlite --filter engine:directory
necrofs dump --source /dev/sdc --partition 1 --catalog /other-disk/stick.sqlite --target /other-disk/recovered
```

Only images built by the tests have been read so far, not a stick written by Windows, a Mac or a camera.

## macOS disks (HFS+, HFSX and APFS)

necrofs reads HFS+, HFSX (case-sensitive) and unencrypted APFS volumes directly and read-only from the same commands and two-panel screen:

- **HFS+ and HFSX**: reads Allocation File bitmaps, Catalog and Extents Overflow B-trees (including UTF-16BE names, hard links and resource forks), Alternate Volume Headers, and the circular journal buffer. Pre-deletion catalog records surviving in a checksum-verified journal batch earn `EXACT_EXTENT` / `VERIFIED` when their blocks remain unallocated and nonzero; reused blocks report `PARTIAL` with `reused_by`, and overwritten rings report `JOURNAL_WRAPPED`.
- **APFS**: verifies Fletcher-64 checksums on container superblocks (`NXSB`), volume superblocks (`APSB`), object maps and B-tree nodes. Uses three honest evidence tiers: `SNAPSHOT` (`engine:snapshot`, highest confidence), `CHECKPOINT` (`engine:checkpoint`, high confidence), and `MAPPED_ORPHAN` (`engine:orphan`, medium confidence, never `VERIFIED`). Supports clones (`CLONED_EXTENT`) and `com.apple.decmpfs` transparent compression (zlib 3/4, LZVN 7/8, LZFSE 11/12).
- **Encrypted APFS**: encrypted volumes are reported honestly with `ENCRYPTED_APFS` and skipped/stopped without guessing. Password unlocking is not implemented. Apple Silicon internal SSDs are hardware-encrypted and cannot be read offline when removed.

```sh
necrofs devices --source mac-disk.img
necrofs inspect --source mac-disk.img --live-tree --json
necrofs scan --source mac-disk.img --catalog /other-disk/mac.sqlite
necrofs filter --source mac-disk.img --catalog /other-disk/mac.sqlite --filter engine:snapshot
necrofs dump --source mac-disk.img --catalog /other-disk/mac.sqlite --target /other-disk/recovered
```

Only synthetic images built by the tests have been read so far, not real disks formatted by macOS.

## Windows NTFS

necrofs reads NTFS volumes directly and read-only (primary or backup boot sector, MBR, GPT or raw images) from the same commands and two-panel screen:

- Parses `$MFT` (including fragmented `$MFT` and `$MFTMirr` fallback), USA fixups, `$Bitmap`, `$ATTRIBUTE_LIST`, UTF-16LE `$FILE_NAME`, directory B+trees, sparse runs, pure-Rust LZNT1 decompression, named Alternate Data Streams (`file:stream`), `$Extend\$UsnJrnl:$J` (V2/V3) deletion timestamps, and `$LogFile` headers.
- Uses engine `mft` (`--filter engine:mft`) with honest tiers: `MFT_RESIDENT` for inline deleted payloads, `RECORDED_RUN` for corroborated non-resident runs, `HEURISTIC` for uncorroborated runs, `PARTIAL` with `reused_by` on cluster reuse, and `TRIMMED_SUSPECT` on non-sparse all-zero streams. Full `$LogFile` redo/undo replay is not publicly documented by Microsoft and is not attempted; no NTFS file is marked Ext-style `VERIFIED`.
- BitLocker (`-FVE-FS-`) and EFS-encrypted streams are reported honestly rather than guessed. Only synthetic images built by the tests have been read so far, not volumes formatted by Windows or `mkntfs`.

## Virtual disk containers and imaging

necrofs transparently opens read-only virtual disk containers detected from magic bytes (not file extensions): **VHD** (fixed/dynamic), **VHDX** (fixed/dynamic with CRC-32C validation), **QCOW / QCOW2** (v1/v2/v3 with zlib deflate), **VMDK** (`KDMV` monolithicSparse, streamOptimized, and safe single-extent flat descriptors), **VDI** (fixed/dynamic), and **DMG** (Apple UDIF with raw, zero, zlib, and LZFSE). All existing commands (`devices --source`, `inspect`, `journal`, `timeline`, `scan`, `filter`, `dump`, `plan`, `tui`) read partitions and Ext/FAT/exFAT/HFS+/APFS/NTFS volumes inside them directly. Differencing/backing-file, encrypted, pending-log-replay, and unsupported-codec containers are refused honestly.

```sh
necrofs image create --source /dev/sdb --out /other-disk/backup.img
necrofs image create --source disk.qcow2 --partition 1 --out /other-disk/part1.img --map /other-disk/part1.map.json --resume
necrofs image write --source /other-disk/backup.img --target /dev/sdc --dry-run
```

- `necrofs image create` copies a `whole_disk` or `partition` read-only into raw `.img` with bad-sector retry, zero-filling, merged `bad_ranges`, atomic checkpoint/resume, streaming SHA-256, and sidecar `<OUT>.json` metadata.
- `necrofs image write` restores raw `.img` or supported containers (unpacked on the fly) to an unmounted, non-system target, refuses `SCOPE_MISMATCH` and oversized images, defaults to `--dry-run`, requires BOTH `--allow-write` and `--i-understand-this-erases`, is unconditionally refused in `--agent` mode (exit 22), and verifies written bytes by reading back SHA-256 by default. Only synthetic images have been tested so far.

## The screen

Run `necrofs` in a terminal, or `necrofs tui --source disk.img` to open a disk or image directly.

1. **Choose a target.** Open a disk or an image file on the left, then one of its Ext ranges on the right. Leave the disk unmounted. It is read directly and read-only, and a disk that lost its partition table can be searched.
2. **Scan.** Quick reads only the journal. Full also searches free space and is needed before recovery.
3. **Look around.** F3 shows a file as text or hexadecimal. F6 shows what was deleted when, with the evidence for each file. Mark files with the space bar.
4. **Recover.** F5 writes marked files to a new folder. Keep it on another disk. Verified files go to `files/`, damaged or uncertain ones to `files_partial/`, and `manifest.json` describes each.

F1 lists all keys. Every function key also has a letter, and Escape followed by a digit works too. If a disk needs more rights, the screen shows the exact command to run. If a USB disk is unplugged during a scan, plug it in again and the screen checks that it is the same disk before going on.

The screen follows the system language: Korean on a Korean system, English everywhere else. `--lang en` or `--lang ko` chooses one. Reports and recovered files are the same in every language.

The pictures show the program on a disk image made of two of its test filesystems.

| Choose a target | Timeline and evidence |
|---|---|
| ![Disks and the ranges on one of them](docs/images/target.png) | ![Deletions in order and the history of one file](docs/images/timeline.png) |

## Commands

The same work is available as commands for scripts and agents.

List disks with `necrofs devices` (add `--usb` for USB only). List the regions inside one disk or whole-disk image with `necrofs devices --source disk.img`, then pass the `--partition` or `--offset` it shows to `inspect`, `scan` and `dump`.

`necrofs scan --quick` reads only the journal and answers in seconds; `necrofs scan --full` (the default) also searches all free space and builds the catalog. A full scan that is interrupted, or whose disk is unplugged (exit code 23), continues when the same command runs again on the same disk. A source is refused when anything that overlaps the chosen bytes is mounted writable, with the same rule on all three systems; a filesystem mounted read-only is read with a warning. `necrofs doctor` says in `ready` whether a recovery can start. The free-space search stops at 4096 inferred files and 1 GiB unless `--max-inferred-files` and `--max-inferred-bytes` raise the limits, and says LIMIT REACHED when it does.

SQLite is compiled in, so building needs only Rust and a C compiler. `cargo test --test portable` runs the whole flow on any system with nothing else installed. The full Linux suite, `cargo test`, also needs Python 3.11+, zstd and e2fsprogs. Ordinary tests decompress copies of the committed images and read them without root. [Stage evidence](docs/PROGRESS.md) · [Specification](docs/SPEC.md) · [Testing](docs/TESTING.md) · [Original review in translation](docs/design/necrofs-v0.2-review.md)

Use `necrofs inspect --source copy.img --json` to inspect an unmounted image. For the privileged loop-only safety gate, run `cargo build && scripts/test_loop_safety.sh`. [Command guide](docs/agent/workflow.md)

Use `necrofs inspect --source before.img --live-tree --json` for the current paths, block maps and hashes. Use the journal commands below to recover files from an unmounted image. Choose a new catalog path and a new or empty output directory on the recovery destination.

```sh
necrofs timeline --source copy.img --csv
necrofs scan --source copy.img --catalog /recovery/case.sqlite --json
necrofs dump --source copy.img --catalog /recovery/case.sqlite --target /recovery/output
```

When the journal no longer identifies a file, scan also examines orphan maps and unclaimed free blocks. Look under `files_partial/recovered/` for these low-confidence candidates. The manifest records the evidence for suggested names and identifies copies extracted from loose Git objects. [Recovery engines](docs/agent/engines.md)

See `manifest.json` for each file’s status, damaged byte ranges and SHA-256. An independent original hash is the strongest check of recovered content.

## Recover to a new disk image or block device

```sh
necrofs dump --source copy.img --target restored.img --target-kind image --dry-run
necrofs dump --source copy.img --target restored.img --target-kind image
```

The new ext4 filesystem holds the selected recovered files, their metadata and the manifest. Its automatic size follows the recovered data, so a lightly used source can fit on a smaller destination. Use e2fsprogs with tar-enabled `mke2fs` and `debugfs` (tested with 1.47.2). Every file is read back and checked. For an unmounted block target, review the dry run and repeat the exact device path in the erase confirmation. [Block example and working space](docs/agent/workflow.md)

## Agent workflow

Run `necrofs agent-guide` for the embedded manual or `necrofs --agent plan --source copy.img --target restored` for a read-only plan with executable argument arrays. In agent mode, each stdout line is a JSON event. Read the final result and check each recovered file in the manifest. List candidates without creating output with `necrofs filter --source copy.img --filter status:partial`.

## Selective zero-fill (`wipe`)

All normal commands stay strictly read-only (`O_RDONLY`). When you intentionally need to erase specific file traces (data blocks, metadata slots, and matching journal records) without disturbing other live or deleted files, use `necrofs wipe`:

```sh
# Dry run (default): reports exact byte ranges and warnings, writes 0 bytes
necrofs wipe --source copy.img --match "secret.txt" --json

# Sanitized copy mode: keeps --source strictly O_RDONLY
necrofs wipe --source copy.img --match "secret.txt" --out-image sanitized.img

# In-place wipe (unmounted source only; requires BOTH flags; refused in --agent mode)
necrofs wipe --source copy.img --match "secret.txt" --allow-write --i-understand-this-erases
```

- Supported formats: Ext3/Ext4 (including JBD2 `csum_v2`/`csum_v3` checksum updates), FAT12/16/32 & exFAT, NTFS (with USA fixup resealing and `$UsnJrnl:$J`/`$LogFile` masking), and HFS+/HFSX (including circular journal checksum updates). Add `--clear-journal` to zero the whole journal area.
- **APFS** is honestly refused (`APFS_COW_UNSUPPORTED`) because copy-on-write snapshots and chained Fletcher-64 checksums cannot be partially zeroed in place safely.
- **Physical limit (`SSD_WEAR_LEVELING_CAVEAT`)**: zero-filling logical blocks on SSD, NVMe, or USB flash storage cannot guarantee physical flash cell erasure because of FTL wear leveling.

## Partition table editor and offline resizer (`part` and TUI)

Inspect, initialize (GPT/MBR), add, edit, grow, **resize offline (partition + filesystem together)**, delete, repair damaged GPT copies, recover lost partitions by filesystem signatures (Ext2/3/4, FAT12/16/32/exFAT, NTFS, HFS+/HFSX, APFS), and back up/restore `.nfpart` partition tables on raw disks or raw `.img` files — from the CLI (`necrofs part ...`) or by pressing **`p`** in the TUI target screen (`File -> Partition editor`, then **`s`** to resize).

```sh
# Read-only inspection and dry-run preview (default; writes 0 bytes)
necrofs part list --source copy.img
necrofs part init --source copy.img --scheme gpt --dry-run
necrofs part resize --source copy.img --partition 1 --size 32MiB --dry-run
necrofs part resize --source copy.img --partition 1 --size min --out-image resized.img
necrofs part recover --source copy.img --dry-run

# Authorized write to disk only (both flags required; auto .nfpart backup; refused in --agent)
necrofs part resize --source copy.img --partition 1 --size 32MiB --allow-write --i-understand-this-erases copy.img
```

- **Offline resizer engines**: pure-Rust grow and tail-relocating shrink for **FAT16/FAT32**, **exFAT** (converting relocated `NoFatChain` streams when head free space is fragmented), **Ext2/Ext3/Ext4** (data, directory, extent splitting, tail-group inodes, hard links, `metadata_csum` CRC32C), **NTFS** (data runs, ADS, `$Bitmap`, USA fixups, Backup Boot Sector), and **HFS+/HFSX** (data/resource forks, Alternate Volume Header). **APFS** is honestly refused (`APFS_RESIZE_UNSUPPORTED`, advising `diskutil apfs resizeContainer`).
- **Safe ordering & disk-only writes**: shrinking relocates tail data and syncs the filesystem **before** shrinking the partition boundary; growing expands the boundary and syncs **before** growing the filesystem. `necrofs` writes strictly to disk/image sectors only (plus `sync_all()`) and never notifies the OS kernel (`BLKPG`, `BLKRRPART`, and `IOCTL_DISK_UPDATE_PROPERTIES` are never called). Re-plug the disk or run your OS reload tool (e.g. `partprobe`) if you want the OS to see the new layout.
- **Safety**: refuses virtual disk containers (`READONLY_CONTAINER`), dirty filesystems (`DIRTY_FILESYSTEM`), insufficient space (`INSUFFICIENT_SPACE`), overlapping grows (`OVERLAPPING_PARTITION`), system/boot disks (`SYSTEM_DISK`, exit 22), mounted disks/partitions (`LIVE_SOURCE`, exit 22), and `--agent` in-place writes (`HUMAN_REQUIRED`, exit 22). Automatically saves a verified `.nfpart` backup before writing (restore byte-for-byte with `necrofs part restore-backup`).
