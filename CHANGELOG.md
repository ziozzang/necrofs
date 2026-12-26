# Changes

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
