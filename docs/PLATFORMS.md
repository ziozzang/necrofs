# Platforms: Linux, macOS, Windows

necrofs recovers live and deleted files, checks integrity, runs forensic analysis, and manages partitions by reading the bytes of a disk itself across Ext2/3/4, FAT12/16/32, exFAT, NTFS, HFS+/HFSX, and unencrypted APFS (raw disks, `.img`, VM containers, E01, and AFF4). The operating system does not have to know the filesystem, the partition, or even have a partition device. This page says how that is built, what works where, and what has actually been checked. [한국어](PLATFORMS.ko.md)

## How it is built

**The disk is not mounted.** A disk that needs recovery normally is not, and necrofs never asks for it. The filesystem type is decided from the superblock, not from what the kernel reports. A target is "disk or whole-disk image, plus start byte, plus length".

**One core, one door to the system.** Parsing, scanning, the catalog, recovery and reports are the same code everywhere. Everything that depends on the operating system sits in `src/safety/platform/<system>/` and is reached only through the names of `safety::platform`:

| Name | Meaning |
|---|---|
| `devices(usb_only)` | List disks from system metadata without opening them: path, bus, class, external, removable, model, serial, size, sector size, and a per-disk problem instead of a failed list. |
| `disk::Selection::open(path)` | The one way to open a source: resolves it, opens it for reading only, finds the chosen region (`--partition`, `--offset`, `--length`) and narrows both the reader and the safety checks to it. |
| `Input::open`, `read_exact_at`, `sector_size`, `fault`, `present` | A source opened for reading only. Open rejects a different object at the same path. `fault` sorts a read error into bad sector, device gone or other; `present` asks the device itself whether it is still there, after every failed read. |
| `guard::Source::resolve`, `select`, `uses`, `access`, `recheck`, `warnings`, `state`, `mounted`, `assert_not_on_source`, `guard_staging_parent`, `guard_catalog` | What uses the source's storage, and does an output path lie on it. `uses` lists every mounted filesystem or volume on the disk as `safety::access::Use`; `access` hands the list to the one shared rule (`safety::access::judge`). `select(start, len)` narrows both judgments to the chosen region. `recheck` looks again between read phases. |
| `output::{private_dir, Anchor, available_bytes, can_read, can_write_dir, same_filesystem, sqlite_uri, publish_dir, NAME_RULES, NOT_PRESERVED}` | Safe output files and what an output filesystem can hold. |
| `image_export` | Writing a new Ext image or block device. Linux only, because it needs mke2fs and debugfs. Elsewhere it refuses by name. |
| `watch::DiskWatch` | Disks that appear or disappear, found by listing again every second. |
| `identity::{DiskIdentity, same_disk}` | Is the disk present now the disk seen before: same, different or unsure. |

The system is chosen at compile time, so the read path has no dynamic dispatch.

**Regions come from the disk's own bytes** (`src/disk/`). MBR with extended partitions, GPT with its backup copy, 512 and 4096-byte sectors, and a disk that is one filesystem. When the table is missing or damaged, Ext superblocks are searched for. A backup superblock carries its block group number, so the start of its filesystem is computed from it and confirmed against another copy with the same UUID; a backup is never taken for a start. LVM, software RAID and encrypted volumes are named and marked not readable yet. Hostile tables (overlaps, entries past the end, looping chains) end with a note, not a crash.

**One rule decides whether a source is in use, on all three systems.** Each system lists what uses the disk: Linux from mountinfo and sysfs, macOS from the mount table and the I/O Registry, Windows from the volume list and each volume's disk extents. The shared rule (`safety::access`) then accepts a source when nothing that can overlap the chosen region is mounted, or when every such filesystem is read-only (with the warning READ_ONLY_MOUNT), and refuses anything writable or undeterminable with exit code 22, naming the place, the reason and what the user can do. Another partition of the same disk is often mounted (`C:` or an EFI partition next to Ext): it counts only when it can share bytes with the region, and a place that cannot be established counts as overlapping. Output on another partition of the source disk is allowed only when it provably shares no byte with the region, with the warning SAME_DISK_OUTPUT.

**What each system cannot see.** Linux: mounts in another mount namespace are refused when the kernel lists the filesystem as active, and are invisible otherwise. macOS: a filesystem mounted through a user-space driver that does not name its disk device; a disk image attached with hdiutil is not traced to its file. Windows: mounts inside a WSL 2 virtual machine that the disk was attached to with `wsl --mount` (the disk is then offline for Windows); mounted folders inside the output directory are not examined.

**Unplugging is not a bad sector.** A bad sector is read again a fixed number of times, then zero-filled and recorded. A device that is gone stops the command with exit code 23 (SOURCE_GONE), and nothing from the missing part is reported as recovered or recorded as unreadable. After every failed read the device is asked whether it is still there: Linux looks for its sysfs entry and its size, macOS reads its first sector (nothing else tells there, D95), Windows asks for its geometry.

**An interrupted full scan continues, on every system.** Progress is kept in `<catalog>.progress` with the identity of the disk (model, serial number, size, sector size, a sample of its contents). A disk that is certainly another one stops the command at once; a disk that looks the same is continued only after its full hash matches. Reading and hashing run in separate threads from the standard library, and stretches that hold nothing for the free-space search are not read twice. None of this code is specific to an operating system.

**Reading.** Linux asks for sequential read-ahead. macOS reads the raw device `/dev/rdiskN` and Windows opens `\\.\PhysicalDriveN` with `GENERIC_READ` only, without the cache manager (`FILE_FLAG_NO_BUFFERING`, `FILE_FLAG_SEQUENTIAL_SCAN`), falling back to an ordinary handle if the device refuses that. Both accept only whole-sector reads, so every request is widened to whole sectors in aligned memory, at most 1 MiB at a time.

## Support table

"Checked here" means run on the Linux development machine. "GitHub" means the workflow in `.github/workflows/portable.yml` ran it on GitHub's Linux, macOS and Windows machines and it passed (0.3.0 before its last corrections, commit `a416cc9`). "Mac" means it was run by hand on a physical Mac (Apple silicon, macOS 27) with the present version. The disks attached on those machines are virtual ones made for the test. Nothing was run on a physical USB disk.

| Feature | Linux | macOS | Windows |
|---|---|---|---|
| Build | checked here (gnu, static musl); GitHub | GitHub (aarch64, x86_64); Mac | GitHub (msvc) |
| Image file: inspect, scan (quick, full), filter, timeline, journal, plan, explain, schema, agent-guide, doctor | checked here; GitHub | GitHub; Mac | GitHub |
| Image file: dump to a folder, every file compared with its SHA-256 | checked here; GitHub | GitHub; Mac | GitHub |
| Whole-disk image: list regions, `--partition`, `--offset/--length` | checked here; GitHub | GitHub; Mac | GitHub |
| Regions when the table is destroyed (superblock search, backup tracing) | checked here; GitHub | GitHub; Mac | GitHub |
| No kernel Ext support, no Ext tools, empty PATH | checked here in a private namespace | not applicable (no kernel Ext) | not applicable (no kernel Ext) |
| Device list with bus, model, serial | the real list was read on one machine (one NVMe, one USB disk); the rest with made-up sysfs trees | Mac: the internal disk, its APFS disks and an attached image were each named as what they are | GitHub: the attached disk was in the list. Its labels were not compared |
| Read a disk device directly | GitHub: a loop device; recovered files matched, the disk unchanged | GitHub: an attached disk image through `/dev/rdiskN`, the same. Mac: also `/dev/diskN` and `/dev/diskNsM` | GitHub: a VHD through `\\.\PhysicalDriveN`, the same |
| In-use judgment (one shared rule) | checked here with made-up mountinfo and sysfs; GitHub: a free loop device was judged free | GitHub: a free disk was judged free, and the system disk in use, by its APFS disk and by the disk that holds it | GitHub: a free disk was judged free, and `C:` in use under each of its names |
| Read-only mounted source accepted with a warning | checked here (made-up mountinfo) | rule checked here; not run on a Mac | rule checked here; not run on Windows |
| Unplug during a read stops with exit 23 | unit-tested with a simulated device | GitHub: exit code 23. One early run ended with 1 (D95); corrected, and on the Mac 40 of 40 then ended with 23, 8 of 12 before | GitHub: exit code 23, no catalog left behind |
| Interrupted full scan continues; another disk is refused | checked here (a scan cut at block-group boundaries; another disk in its place) | GitHub in one run, and Mac: the disk was taken away, attached again, and the scan went on | GitHub: the same |
| Backup superblock and backup group descriptors; a filesystem found without its primary superblock is read | checked here; GitHub | GitHub: also from an attached disk without a partition table | GitHub: the same |
| Names the output cannot hold are rewritten and recorded | checked here; GitHub | GitHub; Mac | GitHub |
| Owner, permission bits | not applied to folder output (as before) | not applied; listed in the manifest | not applied; listed in the manifest |
| Dump to a new Ext image or block device | checked (needs mke2fs, debugfs) | refused with the reason | refused with the reason |
| LVM, software RAID, encrypted volumes | recognized, not readable | recognized, not readable | recognized, not readable |
| exFAT, FAT32, FAT16, FAT12 images built in the tests: regions, inspect, scan, filter, dump, plan, the screen | checked here (unit tests and the real binary) | compiled only: `cargo check` and `cargo clippy` for x86_64 and aarch64 macOS on the Linux machine, with SQLite's C file left out; not run | compiled only: the same for x86_64 msvc, and `cargo check` for x86_64 gnu; not run |
| exFAT or FAT written by Windows, macOS or a camera, on a real stick | not tried | not tried | not tried |
| HFS+, HFSX (with journal) and unencrypted APFS (snapshots, checkpoints, orphan nodes, clones, `decmpfs` zlib/LZVN/LZFSE) built in tests | checked here (unit tests and the real binary) | compiled only (`cargo check` on Linux host if cross headers present; see progress notes) | compiled only (`cargo check` on Linux host; see progress notes) |
| HFS+, HFSX or APFS written by macOS on a real disk | not tried | not tried | not tried |
| NTFS images built in the tests (MBR, GPT, backup boot sector, fragmented `$MFT`, sparse, LZNT1, ADS, `$ATTRIBUTE_LIST`, deleted MFT, `$UsnJrnl`, `$LogFile`, BitLocker, EFS): regions, inspect, journal, timeline, scan, filter, dump, plan, the screen | checked here (unit tests, fuzzing and the real binary) | not built here (`ring`/SQLite need macOS C headers); not run | `x86_64-pc-windows-gnu` checked here (`exit 0`); `msvc` needs `lib.exe`; not run |
| NTFS written by Windows or `mkntfs` | not tried | not tried | not tried |
| The screen | checked here through a pseudo-terminal; GitHub | GitHub; Mac: through a pseudo-terminal | GitHub: drawing, keys and mouse without a console. No test drives a real Windows console |
| `check` (read-only & selective `--repair`), `fs put/mkdir/rm`, `part` & `part resize`, `wipe` | checked here on synthetic images & disposable Ext4 copies (with real `/sbin/e2fsck`, `/sbin/fsck.vfat`, `/sbin/fsck.exfat` where applicable) | not yet run on macOS | `x86_64-pc-windows-gnu` clippy checked here; not run |
| Pro forensics (SHA-256/SHA-1/MD5, MACB, anomalies, `--grep`, bodyfile, `--archive .tar.zst`, `image create --compress`) | checked here (bundled `zstd =0.14.3` / `zstd-sys =2.1.2`, BSD-3-Clause) | 5-target license audit verified; not run | `x86_64-pc-windows-gnu` clippy checked here; 5-target license audit verified; not run |
| E01 (EWF v1) & AFF4 v1.0 ZIP64 containers (read & create) | checked here on synthetic round-trips (no EnCase/FTK/`aff4imager` fixtures yet) | 5-target license audit verified; not run | `x86_64-pc-windows-gnu` clippy checked here; not run |

Speed was not measured on a real USB disk on any system. See "Reading speed" below for what was measured.

## Device names by operating system

A name never decides what a device is. The table says where the answer comes from instead. The last column says how each case was checked: on a **real machine** (GitHub's, with a virtual disk made there, or the development machine), with **made-up data only** (the decision is a function of plain values and a test feeds it values as such a machine would report them), or **not checked**.

### Linux

| Case | Name seen | Decided from | Test | Checked on a real machine |
|---|---|---|---|---|
| USB disk (BOT or UAS), also NVMe or SATA in a USB enclosure | `sdX` | a parent device in sysfs with subsystem `usb` | `usb_disks_of_every_kind_are_usb_whatever_they_are_called` | **real machine**: listing only. One USB disk was listed as usb, external, with `removable` 0. It was not opened |
| SATA disk | `sdX` | parent chain has an `ataN` port and subsystem `scsi` | `the_bus_comes_from_the_kernel_not_from_the_name` | made-up data only |
| SAS disk | `sdX` | parent chain has an `end_device-…` node | same | made-up data only |
| More than 26 disks | `sdaa` | same as above; the name is not parsed | same | made-up data only |
| NVMe | `nvme0n1` | subsystem `nvme` in the parent chain | same | **real machine**: listing only. One NVMe disk was listed as nvme. It was not opened |
| Partitions with a `p` in the name | `nvme0n1p1`, `mmcblk0p1`, `loop0p1`, `nbd0p1` (and `sdb1` without one) | the `partition` file sysfs gives each partition; the name is not parsed | `a_partition_is_told_by_the_kernel_not_by_the_shape_of_its_name` | made-up data only |
| NVMe in a Thunderbolt or USB4 enclosure | `nvme0n1` | subsystem `thunderbolt` in the chain: external, bus stays nvme, not USB | same | made-up data only |
| Hidden NVMe multipath device | `nvme0c0n1` | sysfs attribute `hidden` is 1: not listed | `hidden_and_empty_devices_are_handled_one_by_one` | made-up data only |
| SD card in a built-in reader | `mmcblk0`, `mmcblk0p1` | driver name `mmc` for the major number in /proc/devices | `the_bus_comes_from_the_kernel_not_from_the_name` | made-up data only |
| SD card in a USB reader | `sdX` | subsystem `usb` | same | made-up data only |
| Card reader without a card | `sdX`, size 0 | listed with `problem: no media` | `hidden_and_empty_devices_are_handled_one_by_one` | made-up data only |
| eMMC boot areas | `mmcblk0boot0` | listed as mmc disks although the name ends in a digit; `rpmb` is a character device and is not a block device | `a_partition_is_told_by_the_kernel_not_by_the_shape_of_its_name` (`rpmb` not tested) | made-up data only |
| Virtual machine disks | `vdX`, `xvdX` | driver `virtblk` or `xvd`, or subsystem `virtio` or `xen` | `the_bus_comes_from_the_kernel_not_from_the_name` | made-up data only |
| Loop, network block, RAM | `loop0p1`, `nbd0p1`, `zram0` | driver name for the major; class image, network, memory; skipped when empty | same | **real machine**: a loop device was listed, read and recovered from on a GitHub machine. The others with made-up data only |
| Software RAID, device mapper | `md0`, `md127`, `md_d0`, `dm-N`, `/dev/mapper/…` | driver `md`/`mdp`/`device-mapper`, or the `md`/`dm` sysfs folder; class stacked | same | made-up data only |
| Optical | `sr0` | driver `sr`; class optical | same | made-up data only |
| Alias links | `/dev/disk/by-id/…`, `by-uuid`, `by-path`, `/dev/mapper/…` | resolved to the real device before any judgment | `an_alias_link_names_the_same_source_as_the_path_it_points_to` (links to an image file stand in for device links); real device links only in `scripts/test_device_input.sh`, which needs sudo and was not run | made-up data only. Links to an image file stood in for device links |
| `removable` is 0 on an external disk | any | reported as-is and never used to decide USB or external | same as the USB row | **real machine**: listing only. The USB disk above reported 0 and was still listed as external |
| One device cannot be described | any | that row gets `problem`; the list continues | `one_broken_device_does_not_fail_the_list` | made-up data only |
| sysfs missing (container) | — | clear error telling to pass `--source` directly | `a_missing_sysfs_is_explained` | made-up data only |

### macOS

| Case | Name seen | Decided from | Test | Checked on a real machine |
|---|---|---|---|---|
| Same disk, two names | `/dev/disk4`, `/dev/rdisk4` | device numbers matched against the I/O Registry; listed once, read through `rdisk` | `disk4_rdisk4_and_disk4s2_name_media_by_the_registry_not_by_their_shape`, `the_list_shows_each_disk_once_and_marks_a_reader_without_media` (rule tested with made-up facts); CI device job | **real machine**: on a GitHub machine an attached disk image was listed once and read under both names |
| Partition | `disk4s2`, `rdisk4s2` | registry `Whole` flag, `BSD Unit` and `Base` | same first test; `only_mounts_that_share_bytes_with_the_region_make_the_source_live` | **real machine**: on a Mac a partition of an attached disk image was read through its own device, under both names |
| USB, SATA, NVMe, SD: all `diskN` | `diskN` | registry `Physical Interconnect` and `Physical Interconnect Location` | `the_bus_comes_from_the_registry_not_from_the_name` (made-up facts) | **real machine** for the internal disk of a Mac (Apple Fabric). USB, SATA, NVMe and SD: made-up data only |
| APFS synthesized disk and its volumes | `diskN`, `diskNsM` | a parent of class `AppleAPFSContainerScheme` or `AppleAPFSContainer`: bus apfs, class stacked. A mounted volume counts against the partition that physically holds the container | `the_bus_comes_from_the_registry_not_from_the_name`, `an_apfs_volume_counts_against_the_disk_that_physically_holds_it` (made-up facts). The registry walk that finds the physical partition has never run | **real machine**: on a Mac each APFS disk and volume was listed as apfs. On a GitHub machine the system volume was counted against the physical disk that holds it |
| Disk image (`hdiutil`) | `diskN` | interconnect `Virtual Interface` or location `File`: class image | same; CI device job | **real machine**: listed as an image, and read, on a Mac |
| Card reader without a card | `diskN`, size 0 | listed with `problem` | `the_list_shows_each_disk_once_and_marks_a_reader_without_media` (made-up facts) | made-up data only |
| A mounted partition next to the Ext one | `disk4s1` | mount table (`getfsstat`) joined with the registry extents | `only_mounts_that_share_bytes_with_the_region_make_the_source_live`, `a_read_only_mount_is_accepted_with_a_warning_as_on_every_system` (made-up facts) | made-up data only for a neighbour of an Ext partition. **real machine** for a whole system disk that is mounted (GitHub) |
| Numbers change after replugging | `diskN` | the unit is read from the registry each time; identity is size, sector size, serial and content sample | `disk4_rdisk4_and_disk4s2_name_media_by_the_registry_not_by_their_shape`, `only_matching_contents_with_a_believable_serial_count_as_the_same_disk` | **real machine**: taken away during a scan, attached again, recognized and the scan continued (GitHub, Mac). It got the same number again each time; another number: made-up data only |

### Windows

| Case | Name seen | Decided from | Test | Checked on a real machine |
|---|---|---|---|---|
| Every disk | `\\.\PhysicalDriveN` | enumerated as disk device interfaces, so gaps in the numbers do not hide disks; sorted by number | `disks_are_listed_by_number_with_gaps_and_a_reader_without_media_stays_listed` (made-up facts); CI device job | **real machine**: on a GitHub machine an attached virtual disk (VHD) was listed under its number and read. Taking it away during a scan gave exit code 23 |
| Bus | same | `IOCTL_STORAGE_QUERY_PROPERTY` bus type. The numbers are checked against the system headers when built for Windows | `the_bus_comes_from_the_driver_and_the_device_parents` (made-up facts) | made-up data only |
| UAS enclosure reported as SCSI | same | a parent device whose instance ID starts with `USB` | same (made-up facts) | made-up data only |
| RAID, Storage Spaces, VHD | same | bus types RAID, Spaces, FileBackedVirtual: class stacked or image | same (made-up facts) | made-up data only. A VHD was read on a GitHub machine, but the label it was given was not compared |
| Drive letter or volume name | `E:`, `E:\`, `\\.\E:`, `\\?\Volume{GUID}\` | opened as a volume, then `IOCTL_STORAGE_GET_DEVICE_NUMBER` and `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`: translated to the physical drive and its byte range there | `every_spelling_of_a_source_opens_the_right_device`, `a_drive_letter_becomes_its_disk_and_byte_range` (made-up answers) | **real machine**: on a GitHub machine `C:`, `\\.\C:`, its `\\?\Volume{GUID}\` and its physical drive all led to the same disk |
| Volume spanning several disks, or in several pieces | same | refused as a source, with the reason and the advice to name the physical drive. As a neighbour it counts on each disk by its piece there | `a_volume_on_several_disks_or_in_pieces_is_refused`, `a_volume_spanning_disks_counts_on_each_disk_by_its_piece_there` (made-up answers) | made-up data only |
| Card reader without a card | `\\.\PhysicalDriveN` | listed with `problem`; its volume is skipped when judging other disks | `disks_are_listed_by_number_with_gaps_and_a_reader_without_media_stays_listed`, `a_volume_that_cannot_be_placed_is_skipped_only_when_it_cannot_be_on_a_disk` (made-up facts) | made-up data only |
| Offline disk | same | `IOCTL_DISK_GET_DISK_ATTRIBUTES`. It exposes no volumes, so it is read as unmounted and the report says `disk_offline`. A disk attached to WSL 2 looks the same and its mounts there cannot be seen | `an_offline_disk_has_no_volumes_and_is_read_as_unmounted` (made-up answers) | made-up data only |
| `C:` next to an Ext partition | `C:` and no name | every volume with a piece on the disk, its filesystem and its read-only flag | `only_mounted_or_unknown_volumes_that_overlap_the_region_count_as_in_use` (made-up facts) | **real machine**: on a GitHub machine `C:` was found on its disk and the disk refused. An Ext partition beside it: made-up data only |
| Ext partition without a drive letter | none | read as a region of the physical drive | CI device job | **real machine**: read, scanned and recovered from on a GitHub machine, from a virtual disk attached without a drive letter |

## Reading speed

A slow disk is read front to back in large pieces. The size of a read starts at 1 MiB and moves between 256 KiB and 4 MiB, following the speed that is seen; a bad sector drops it to the smallest. One thread reads ahead, at most four pieces, while another hashes. Measured on the Linux development machine with image files on an internal NVMe disk, before the merge:

| Image | Scan | Version | Seconds | Read, GiB | Read calls | Peak memory, MiB |
|---|---|---|---:|---:|---:|---:|
| 10 GiB, empty (sparse) Ext4 | full | before | 33.1 | 39.55 | 57,242 | 6 |
| 10 GiB, empty (sparse) Ext4 | full | after | 26.4 | 20.07 | 13,479 | 27 |
| 4 GiB, full Ext4 | full | before | 11.9 | 15.77 | 32,738 | 6 |
| 4 GiB, full Ext4 | full | after | 10.9 | 15.78 | 14,605 | 17 |
| 4 GiB, full Ext4 | quick | before | 0.10 | 0.06 | 16,448 | 4 |
| 4 GiB, full Ext4 | quick | after | 0.05 | 0.00 | 5 | 6 |

The machine was shared, so the seconds vary by about 20%. The amounts read and the numbers of calls do not. A full scan of a full disk still reads it about four times: two hashes and two searches. On a disk that delivers 100 MB/s that is about 11 hours for 1 TB. This is arithmetic, not a measurement: **no physical USB disk was measured.**

## Running the checks on a real machine

- Any system: `cargo test --test portable` runs the whole flow from disk images, with an empty PATH. `cargo test --bin necrofs` runs the rules of all three systems with made-up facts, whichever system it runs on.
- A Mac: `sh scripts/mac_check.sh` (add a disk such as `/dev/disk4` to list its regions).
- Attached virtual disk, throwaway machines only: `NECROFS_DEVICE_TEST=throwaway-machine sh scripts/device_test_unix.sh` (macOS, Linux) or `scripts/device_test_windows.ps1` (Windows, administrator). Both refuse without that variable.
- Cross-checking from Linux: `cargo check --target x86_64-pc-windows-gnu` needs mingw; `cargo check --target aarch64-apple-darwin` needs a C compiler with macOS headers for the bundled SQLite (for example `zig cc`), passed as `CC_aarch64_apple_darwin`.

## SQLite

SQLite is compiled into the binary on every system (`rusqlite` feature `bundled`, SQLite public domain, bindings MIT). No system library is needed. Measured release sizes with SQLite compiled in: Linux glibc 5,619,664 bytes, Linux static (musl) 5,687,504 bytes, Windows (x86_64 gnu) 7,320,689 bytes. The size without SQLite and the macOS size were not measured.
