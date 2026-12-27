# Working with an image

People can do the same work on a two-panel screen with `necrofs tui`. It needs a terminal and is refused in agent mode. Its language never changes reports or files.

The disk to recover is normally not mounted, and necrofs does not need it to be. It reads the bytes of the disk itself and does not rely on the operating system knowing Ext or even the partition. This works the same on Linux, macOS and Windows.

1. List disks with `necrofs devices` (or `necrofs devices --usb`). The list comes from operating system metadata and opens nothing. Each row has the `source` path, `bus` (usb, sata, nvme and so on), `class`, `external`, model, serial and size. These come from the system, never from the shape of the name: on Linux an `sdX` can be USB, SATA or SAS. `necrofs devices --watch` prints a line when a disk is plugged in or pulled out.
2. Look inside one disk or whole-disk image with `necrofs devices --source disk.img`. necrofs opens it read-only and reads the partition table (MBR or GPT) and filesystem signatures from its own bytes. Each region has `fs` (ext2, ext3, ext4, lvm, raid, encrypted, another name, or unknown), `start`, `length` and `select`, the exact arguments that choose it. When the table is missing or damaged, Ext filesystems are located by their superblocks. Add `--deep-search` to search the whole disk.
3. Pass the choice to every command: `necrofs inspect --source disk.img --partition 2 --json`, or `necrofs scan --quick --source disk.img --offset 2097152`. An image of a single filesystem needs no choice. A whole disk without a choice ends with REGION_REQUIRED and lists the choices.

Device paths: Linux `/dev/sdb` or any `/dev/disk/by-id/...` link; macOS `/dev/disk4` or `/dev/rdisk4` (the same disk, read through the raw device, needs sudo); Windows `\\.\PhysicalDrive1` from an administrator terminal, or a drive letter such as `E:`, which is translated to its disk and offset. Device names and numbers change when a disk is plugged in again, so list again. To check that a reconnected disk is the one seen before, save the report and compare: `necrofs devices --source disk.img --same-as report.json` answers same, different or unsure. Reading devices directly on macOS and Windows is new: until it has been checked on your kind of machine, prefer working on an image.

If the disk is pulled out during a read, the command stops with exit 23 and reports nothing from the missing part as recovered. Reconnect and run it again. All source reads use a read-only handle.

Stop writes and leave the disk unmounted. Read it directly or from an image, and record the SHA-256 of an image. For one filesystem inside a whole disk pass its byte range, for example `necrofs scan --quick --source disk.img --offset 1048576 --length 67108864`. A full scan that is interrupted continues from `<catalog>.progress` when the same command runs again on the same bytes. A disk of another size, sector size or content stops that command at once, and a disk that looks the same is continued only after its full hash matches. The progress file is never deleted for you. If the disk was unplugged the command ends with exit 23 (SOURCE_GONE) and records no bad sectors. Use separate recovery storage. Check access and free space with doctor and go on only when its report says `ready: true`; a source in use gives `ready: false` with the reasons in `not_ready`, and doctor still exits 0. inspect the filesystem, then review the commands returned by plan. Run scan, timeline, filter and dump. Compare recovered files with independent pre-deletion hashes and recheck the source hash.

For a first look run `necrofs scan --quick --source copy.img --json`. A quick scan reads only the journal, the metadata it refers to and the contents of its candidates. A journal that was never replayed is the normal state of an unmounted source: committed blocks are overlaid in memory and nothing is written. It never accesses the catalog. The report says `scan_kind` `quick` and lists `not_examined`: the source hash, orphan maps and the free-space search. `necrofs scan --full --source copy.img --catalog case.sqlite` (the default) covers those. Never read a quick result with no deleted files as proof that nothing is recoverable: run the full scan it names in `next_actions`.

The full scan infers at most 4096 files and 1 GiB of them from free space. A report that says LIMIT REACHED, lists `limits_reached` or warns FREE_SPACE_LIMIT_REACHED did not list everything: scan again with a higher `--max-inferred-files` or `--max-inferred-bytes` and another `--catalog`, for example `necrofs scan --source copy.img --catalog case2.sqlite --max-inferred-files 100000 --max-inferred-bytes 64GiB`. Files backed by the journal are never limited.

The report counts `deleted_files` and `previous_versions` (earlier block maps of files that still exist) separately, each with named count, total bytes, statuses and suspected damage. It also gives the latest deletion time in Unix seconds and the five largest candidates. The suspected damage ratio covers candidates with allocation conflicts or all-zero evidence. With no candidates the ratio and deletion time are `null`. Progress goes to stderr in ordinary mode and to stdout events in `--agent` mode.

In agent mode read one JSON event per stdout line and check the final result, including its exit_code. File-level ok is recorded independently in the manifest. Plan creates no files. Review steps and pass each argv directly to a process without a shell. Safety overrides --force-live, --allow-same-device, --no-verify-hash and --i-understand-this-erases return exit 22 and needs_human.

```sh
necrofs doctor --source copy.img --target restored
necrofs --agent plan --source copy.img --target restored
necrofs filter --source copy.img --catalog case.sqlite --filter status:partial
```

Run `necrofs inspect --source copy.img --json` to read geometry and risk signals. Inspect writes only to stdout/stderr. Pass --target, --catalog, --log or --plugin-work-dir to check a proposed output. SQLite sidecars are checked as well. Exit 20 requires another destination. A source that is writable or whose state cannot be determined ends with exit code 22 and a message naming each mount, the reason and what the user can do. A filesystem already mounted read-only is read with the READ_ONLY_MOUNT warning. An image file has unknown discard capability because it does not preserve the hardware queue.

To compare an intact tree with an external inventory, run `necrofs inspect --source before.img --live-tree --json`. This reads reachable files and hashes their bytes up to inode size. Holes and unwritten extents contribute zeros. Paths use reversible %HH escapes for non-ASCII, control and percent bytes. Times are Unix seconds. An absent hash can indicate read errors. For a large image, omit --live-tree when only geometry is needed.

Use `necrofs journal --source deleted.img --json` to inspect the full ring, including checksum failures and uncommitted records. Use `necrofs timeline --source deleted.img --csv` for deletion events, or `--json` for the block map, generation and name evidence. A timeline alone cannot certify that data survived.

Run `necrofs scan --source copy.img --catalog /recovery/case.sqlite --json`, then `necrofs dump --source copy.img --catalog /recovery/case.sqlite --target /recovery/output`. Dump scans automatically if needed. The default catalog is necrofs_catalog.sqlite in the working directory. Use a separate catalog for each image. The parent directory must exist. The output directory may be new or empty. Use --no-preserve-tree for a flat output and --no-verify-hash to skip rereading output bytes. The latter leaves ok false. Scan or dump with --help lists time, uid and path filters.

In stage 4, timeline also reads candidate blocks to report their current survival status. The resulting SHA-256 can be compared with any separately retained pre-deletion hash. Dump restores the original filename bytes even when timeline shows an escaped path.

### Dump to a filesystem

```sh
necrofs --agent dump --source copy.img --catalog /recovery/case.sqlite --target recovered.img --target-kind image --dry-run
necrofs dump --source copy.img --catalog /recovery/case.sqlite --target recovered.img --target-kind image --mkfs-option label=RECOVERED
```

For a block device, substitute its actual path for `/dev/loopN` below. Review the first command's target, size and file count before the write.

```sh
necrofs dump --source copy.img --catalog /recovery/case.sqlite --target /dev/loopN --target-kind block --dry-run
necrofs dump --source copy.img --catalog /recovery/case.sqlite --target /dev/loopN --target-kind block --i-understand-this-erases /dev/loopN
```

Both outputs contain a single Ext filesystem starting at byte zero. The block write replaces the leading filesystem-sized region. Bytes beyond that region remain on a larger device. Use `--size` to choose a larger filesystem. Reserve space for the planned image, the full recovery tree and any new catalog on the same filesystem on the image parent filesystem, or on the catalog parent filesystem for a block export. Block export prepares and checks a compact image there before opening the destination for writing. An interrupted device write can leave an incomplete target. Only exit 0 confirms readback. The manifest still distinguishes partial recoveries. [Options and capacity calculation](../SPEC.md#69-dump)

### Virtual disk containers and imaging

Any supported container image (VHD, VHDX, QCOW/QCOW2, VMDK, VDI, DMG) is detected by magic bytes and read transparently by `devices --source`, `inspect`, `journal`, `timeline`, `scan`, `filter`, `dump`, `plan`, and `tui`. To back up a disk or partition read-only or restore an image with safety checks:

```sh
necrofs image create --source disk.img --out backup.img
necrofs image create --source disk.qcow2 --partition 1 --out part1.img --map part1.map.json --resume
necrofs image write --source backup.img --target dest.img --dry-run
```

`image write` requires BOTH `--allow-write` and `--i-understand-this-erases` for actual writes, checks `whole_disk` vs `partition` scope (`SCOPE_MISMATCH`), verifies written bytes by reading back SHA-256 by default, and is unconditionally refused with `--agent`.

### Unified live + deleted files and targeted fast scan (`--only`)

`scan`, `filter`, `dump`, and the two-panel screen list currently existing (`LIVE`) files alongside deleted (`DELETED`) and earlier-version (`PREV_VERSION`) files across Ext2/3/4, FAT12/16/32, exFAT, HFS+/HFSX, APFS, and NTFS. Use `--filter kind:live`, `--filter kind:deleted`, or `--filter kind:prev` to select one lifecycle class.

When you already know a filename, path, or glob, use `--only` to skip whole-disk SHA-256 hashing and free-space/orphan sweeps (`--catalog` is optional):

```sh
necrofs scan --source copy.img --only /work/report.pdf --json
necrofs dump --source copy.img --only '*.docx' --target /recovery/selected
necrofs plan --source copy.img --only report.pdf --target /recovery/selected
```

If nothing matches, `necrofs` emits `TARGETED_NO_MATCH`: unnamed carved data requires a full scan (`--full`).

## Partition table editing and offline resizing (read-only planning and disk-only writes)

Use the `part` subcommand to inspect, plan, format (FAT16, FAT32, exFAT, Ext4, NTFS), resize, repair, recover, or back up GPT/MBR partition tables and supported filesystems (FAT16/FAT32, exFAT, Ext2/Ext3/Ext4, NTFS, HFS+/HFSX; APFS is honestly refused) on raw disks or raw `.img` files:

```sh
necrofs part list --source copy.img --json
necrofs part init --source copy.img --scheme gpt --dry-run
necrofs part format --source copy.img --partition 1 --fs ext4 --label DATA --dry-run
necrofs part format --source copy.img --partition 1 --fs exfat --out-image formatted.img
necrofs part resize --source copy.img --partition 1 --size 32MiB --dry-run
necrofs part resize --source copy.img --partition 1 --size min --out-image resized.img
necrofs part recover --source copy.img --dry-run
necrofs part backup --source copy.img --out table.nfpart
```

Agents can run `part list`, `part backup`, `--dry-run` previews, and `--out-image` copy operations (`part format --out-image` / `part resize --out-image`, keeping `--source` strictly `O_RDONLY`), but any in-place write flags (`--allow-write`, `--i-understand-this-erases`) are unconditionally refused with `HUMAN_REQUIRED` (exit 22). Human writes update disk sectors only without notifying the OS kernel (`kernel_notified: false`).

## Integrity checking, pro forensics, forensic containers, and mount-free writes

- **Integrity check & safe repair**: `check` reads GPT/MBR and all six filesystem families strictly read-only (including containers). Add `--repair --dry-run` to preview deterministic safe fixes, or `--repair --out-image NEW_FILE` to write a repaired copy while keeping `--source` `O_RDONLY`. In-place repair flags are refused in `--agent` mode (exit 22).
- **Forensic imaging (E01 / AFF4 / streaming compression)**: `image create` supports `--compress none|zst|gzip` and `--split BYTES` (alias `--segment-size`) for raw output, `--format e01` for deflate EWF v1 (optional `--split`/`--segment-size`, case/evidence/examiner metadata, MD5 + SHA-1 + SHA-256), and `--format aff4` for AFF4 v1.0 ZIP64 (`--compression stored|deflate|snappy|lz4`). Both E01 and AFF4 are read transparently by every read-only command.
- **Forensic triage**: `scan`, `filter`, and `dump` compute single-pass SHA-256/SHA-1/MD5, Shannon entropy, and magic-byte MIME metadata; support `--hashset`, `--exclude-hashset`, `--grep`, MACB + `atime` filters, and anomaly flags (`TIMESTOMP_SUSPECT`, `HIGH_ENTROPY_MISMATCH`, `EXT_MIME_MISMATCH`). `timeline --format bodyfile` prints 11-field Sleuth Kit `mactime` lines. `dump --archive FILE` streams `.tar.zst`, `.tar.gz`, or `.tar` directly.
- **Mount-free writes (`fs put`, `fs mkdir`, `fs rm`)**: supported on FAT16/32, exFAT, Ext2/3/4, NTFS, and HFS+/HFSX raw disks/images (APFS and FAT12 refused with `FS_WRITE_UNSUPPORTED`; default `--dry-run`, `--out-image` copy mode allowed in `--agent`, in-place write flags refused in `--agent` with exit 22).
- **Two-image forensic diff (`diff`)**: `necrofs diff --before before.img --after after.img --blocks --json` compares live file trees (created, deleted, modified, renamed, and ransomware-suspect entropy jumps or prefix-matched high-entropy replacements) across all 8 filesystem families and any container format, plus optional block-level byte ranges. Strictly read-only and permitted in `--agent` mode.
