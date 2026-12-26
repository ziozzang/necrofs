# Platforms: Linux, macOS, Windows

necrofs recovers deleted Ext2/3/4 files by reading the bytes of a disk itself. The operating system does not have to know Ext, the partition, or even have a partition device. This page says how that is built, what works where, and what has actually been checked. [한국어](PLATFORMS.ko.md)

## How it is built

**The disk is not mounted.** A disk that needs recovery normally is not, and necrofs never asks for it. The filesystem type is decided from the superblock, not from what the kernel reports. A target is "disk or whole-disk image, plus start byte, plus length".

**One core, one door to the system.** Parsing, scanning, the catalog, recovery and reports are the same code everywhere. Everything that depends on the operating system sits in `src/safety/platform/<system>/` and is reached only through the names of `safety::platform`:

| Name | Meaning |
|---|---|
| `devices(usb_only)` | List disks from system metadata without opening them: path, bus, class, external, removable, model, serial, size, sector size, and a per-disk problem instead of a failed list. |
| `Input::open`, `read_exact_at`, `sector_size`, `fault` | A source opened for reading only. Open rejects a different object at the same path. `fault` tells a bad sector from an unplugged device. |
| `guard::Source::resolve`, `select`, `require_unmounted`, `mounted`, `assert_not_on_source`, `guard_staging_parent`, `guard_catalog` | Is the source in use, and does an output path lie on it. `select(start, len)` narrows both judgments to the chosen region. |
| `output::{private_dir, Anchor, available_bytes, can_read, can_write_dir, same_filesystem, sqlite_uri, publish_dir, NAME_RULES, NOT_PRESERVED}` | Safe output files and what an output filesystem can hold. |
| `image_export` | Writing a new Ext image or block device. Linux only, because it needs mke2fs and debugfs. Elsewhere it refuses by name. |
| `watch::DiskWatch` | Disks that appear or disappear, found by listing again every second. |
| `identity::{DiskIdentity, same_disk}` | Is the disk present now the disk seen before: same, different or unsure. |

The system is chosen at compile time, so the read path has no dynamic dispatch.

**Regions come from the disk's own bytes** (`src/disk/`). MBR with extended partitions, GPT with its backup copy, 512 and 4096-byte sectors, and a disk that is one filesystem. When the table is missing or damaged, Ext superblocks are searched for. A backup superblock carries its block group number, so the start of its filesystem is computed from it and confirmed against another copy with the same UUID; a backup is never taken for a start. LVM, software RAID and encrypted volumes are named and marked not readable yet. Hostile tables (overlaps, entries past the end, looping chains) end with a note, not a crash.

**Safety is judged per region where it matters.** On macOS and Windows another partition of the same disk is often mounted (`C:` next to an Ext partition). A mounted filesystem counts only when its partition shares bytes with the chosen region; if that cannot be established, the source is refused. Output on another partition of the source disk is allowed only when it provably shares no byte with the region, with a warning. Linux currently stays stricter and judges the whole disk.

**Unplugging is not a bad sector.** A bad sector is zero-filled and recorded. A device that is gone stops the command with exit code 23, and nothing from the missing part is reported as recovered.

**Reading.** Linux asks for sequential read-ahead. macOS reads the raw device `/dev/rdiskN` and Windows opens `\\.\PhysicalDriveN` with `GENERIC_READ` only, without the cache manager (`FILE_FLAG_NO_BUFFERING`, `FILE_FLAG_SEQUENTIAL_SCAN`), falling back to an ordinary handle if the device refuses that. Both accept only whole-sector reads, so every request is widened to whole sectors in aligned memory, at most 1 MiB at a time.

## Support table

"Checked here" means run on the Linux development machine. "CI" means the workflow in `.github/workflows/portable.yml` runs it on a real macOS or Windows machine; until that workflow has run, the cell says so. Nothing in this table was run on a physical Mac, a physical Windows PC or a physical USB disk.

| Feature | Linux | macOS | Windows |
|---|---|---|---|
| Build | checked here (gnu, and static musl, which also ran a recovery) | type-checked here (`cargo check`, aarch64); built in CI | built and linked here (x86_64 gnu, mingw); msvc in CI |
| Image file: inspect, scan (quick, full), filter, timeline, journal, plan, explain, schema, agent-guide, doctor | checked here | same code; `tests/portable.rs` in CI, not run yet | same code; `tests/portable.rs` in CI, not run yet |
| Image file: dump to a folder, every file compared with its SHA-256 | checked here | CI, not run yet | CI, not run yet |
| Whole-disk image: list regions, `--partition`, `--offset/--length` | checked here | CI, not run yet | CI, not run yet |
| Regions when the table is destroyed (superblock search, backup tracing) | checked here | CI, not run yet | CI, not run yet |
| No kernel Ext support, no Ext tools, empty PATH | checked here in a private namespace | not applicable (no kernel Ext) | not applicable (no kernel Ext) |
| Device list with bus, model, serial | unit-tested with fixed sysfs trees; the real list was read on one machine (one NVMe, one USB disk) | written; not run | written; not run |
| Read a disk device directly | existing behaviour; block devices not opened during development | `/dev/rdiskN`, written; CI attaches a disk image; not run yet | `\\.\PhysicalDriveN`, written; CI attaches a VHD; not run yet |
| In-use judgment | whole disk (existing) | per region, unit-tested with fixed data; not run on a Mac | per region, unit-tested with fixed data; not run on Windows |
| Unplug during a read stops with exit 23 | classification unit-tested | CI (forced detach), not run yet | CI (forced detach), not run yet |
| Names the output cannot hold are rewritten and recorded | unit-tested; `--portable-names` checked end to end | CI, not run yet | CI, not run yet |
| Owner, permission bits | not applied to folder output (as before) | not applied; listed in the manifest | not applied; listed in the manifest |
| Dump to a new Ext image or block device | checked (needs mke2fs, debugfs) | refused with the reason | refused with the reason |
| LVM, software RAID, encrypted volumes | recognized, not readable | recognized, not readable | recognized, not readable |

Speed was not measured on a real USB disk on any system.

## Device names by operating system

A name never decides what a device is. The table says where the answer comes from instead.

### Linux

| Case | Name seen | Decided from | Test | Checked on a real machine |
|---|---|---|---|---|
| USB disk (BOT or UAS), also NVMe or SATA in a USB enclosure | `sdX` | a parent device in sysfs with subsystem `usb` | `usb_disks_of_every_kind_are_usb_whatever_they_are_called` | listing only: one USB disk was listed as usb, external, with `removable` 0. It was not opened |
| SATA disk | `sdX` | parent chain has an `ataN` port and subsystem `scsi` | `the_bus_comes_from_the_kernel_not_from_the_name` | no |
| SAS disk | `sdX` | parent chain has an `end_device-…` node | same | no |
| More than 26 disks | `sdaa` | same as above; the name is not parsed | same | no |
| NVMe | `nvme0n1`, `nvme0n1p1` | subsystem `nvme` in the parent chain | same | listing only: one NVMe disk was listed as nvme. It was not opened |
| NVMe in a Thunderbolt or USB4 enclosure | `nvme0n1` | subsystem `thunderbolt` in the chain: external, bus stays nvme, not USB | same | no |
| Hidden NVMe multipath device | `nvme0c0n1` | sysfs attribute `hidden` is 1: not listed | `hidden_and_empty_devices_are_handled_one_by_one` | no |
| SD card in a built-in reader | `mmcblk0`, `mmcblk0p1` | driver name `mmc` for the major number in /proc/devices | `the_bus_comes_from_the_kernel_not_from_the_name` | no |
| SD card in a USB reader | `sdX` | subsystem `usb` | same | no |
| Card reader without a card | `sdX`, size 0 | listed with `problem: no media` | `hidden_and_empty_devices_are_handled_one_by_one` | no |
| eMMC boot areas | `mmcblk0boot0` | listed as mmc disks; `rpmb` is a character device and is not a block device | not tested | no |
| Virtual machine disks | `vdX`, `xvdX` | driver `virtblk` or `xvd`, or subsystem `virtio` or `xen` | `the_bus_comes_from_the_kernel_not_from_the_name` | no |
| Loop, network block, RAM | `loop0p1`, `nbd0p1`, `zram0` | driver name for the major; class image, network, memory; skipped when empty | same | no |
| Software RAID, device mapper | `md0`, `md127`, `md_d0`, `dm-N`, `/dev/mapper/…` | driver `md`/`mdp`/`device-mapper`, or the `md`/`dm` sysfs folder; class stacked | same | no |
| Optical | `sr0` | driver `sr`; class optical | same | no |
| Alias links | `/dev/disk/by-id/…`, `by-uuid`, `by-path`, `/dev/mapper/…` | resolved to the real device before any judgment | `scripts/test_device_input.sh` (needs sudo) | no |
| `removable` is 0 on an external disk | any | reported as-is and never used to decide USB or external | same as the USB row | no |
| One device cannot be described | any | that row gets `problem`; the list continues | `one_broken_device_does_not_fail_the_list` | no |
| sysfs missing (container) | — | clear error telling to pass `--source` directly | `a_missing_sysfs_is_explained` | no |

### macOS

| Case | Name seen | Decided from | Test | Checked on a real machine |
|---|---|---|---|---|
| Same disk, two names | `/dev/diskN`, `/dev/rdiskN` | device numbers matched against the I/O Registry; listed once, read through `rdisk` | CI device job | no |
| Partition | `diskNsM` | registry `Whole` flag, `BSD Unit` and `Base` | `only_mounts_that_share_bytes_with_the_region_make_the_source_live` (fixed data) | no |
| USB, SATA, NVMe, SD: all `diskN` | `diskN` | registry `Physical Interconnect` and `Physical Interconnect Location` | `the_bus_comes_from_the_registry_not_from_the_name` (fixed data) | no |
| APFS synthesized disk | `diskN` | a parent of class `AppleAPFSContainer`: bus apfs, class stacked | same (fixed data) | no |
| Disk image (`hdiutil`) | `diskN` | interconnect `Virtual Interface` or location `File`: class image | same; CI device job | no |
| Numbers change after replugging | `diskN` | identity is size, sector size, serial and content sample | `only_matching_contents_with_a_believable_serial_count_as_the_same_disk` | no |

### Windows

| Case | Name seen | Decided from | Test | Checked on a real machine |
|---|---|---|---|---|
| Every disk | `\\.\PhysicalDriveN` | enumerated as disk device interfaces, so gaps in the numbers do not hide disks | CI device job | no |
| Bus | same | `IOCTL_STORAGE_QUERY_PROPERTY` bus type | `the_bus_comes_from_the_driver_and_the_device_parents` (fixed data) | no |
| UAS enclosure reported as SCSI | same | a parent device whose instance ID starts with `USB` | same (fixed data) | no |
| RAID, Storage Spaces, VHD | same | bus types RAID, Spaces, FileBackedVirtual: class stacked or image | same (fixed data) | no |
| Drive letter or volume name | `E:`, `\\.\E:`, `\\?\Volume{GUID}\` | `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`: translated to the disk and its start byte | not tested | no |
| Volume spanning several disks | same | refused with the reason | not tested | no |
| Card reader without a card | `\\.\PhysicalDriveN` | listed with `problem` | not tested | no |
| Offline disk | same | not handled specially: the open error is reported | not tested | no |
| Ext partition without a drive letter | none | read as a region of the physical drive | CI device job | no |

## Running the checks on a real machine

- Any system: `cargo test --test portable` runs the whole flow from disk images, with an empty PATH.
- A Mac: `sh scripts/mac_check.sh` (add a disk such as `/dev/disk4` to list its regions).
- Attached virtual disk, throwaway machines only: `NECROFS_DEVICE_TEST=throwaway-machine sh scripts/device_test_unix.sh` (macOS, Linux) or `scripts/device_test_windows.ps1` (Windows, administrator). Both refuse without that variable.
- Cross-checking from Linux: `cargo check --target x86_64-pc-windows-gnu` needs mingw; `cargo check --target aarch64-apple-darwin` needs a C compiler with macOS headers for the bundled SQLite (for example `zig cc`), passed as `CC_aarch64_apple_darwin`.

## SQLite

SQLite is compiled into the binary on every system (`rusqlite` feature `bundled`, SQLite public domain, bindings MIT). No system library is needed. Measured release sizes with SQLite compiled in: Linux glibc 5,619,664 bytes, Linux static (musl) 5,687,504 bytes, Windows (x86_64 gnu) 7,320,689 bytes. The size without SQLite and the macOS size were not measured.
