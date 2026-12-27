//! Find the byte regions of a whole disk, or of a whole-disk image, that may hold a filesystem.
//!
//! Everything here is decided from bytes read through the caller's read-only handle.
//! The operating system is never asked which partitions exist or what they contain, so
//! the same answers come out on a kernel without Ext support and on macOS or Windows.
//!
//! A region is `start` and `len` in bytes from the beginning of the disk. Regions come
//! from a partition table (MBR with extended partitions, GPT with its backup copy), from
//! the disk as a whole, or, when the table is missing or damaged, from a search for Ext
//! superblocks. Hostile tables cannot cause a panic, an unbounded loop or a read past
//! the end: every count is capped and every sum is checked.

pub(crate) mod container;
pub(crate) mod probe;
pub(crate) mod remote;
pub(crate) mod report;
mod search;
mod select;
mod table;
#[cfg(test)]
mod tests;
pub(crate) mod volmgr;

pub use crate::api::disk::{
    DiskSummary, FilesystemKind, PartitionTableKind, RegionInfo, probe_disk, probe_reader,
};
use crate::{
    error::{Error, Result},
    safety::reader::BlockReader,
};
pub(crate) use select::Selection;

/// Bounded positional reads from an already opened, read-only source.
pub(crate) trait ReadAt {
    /// Total readable bytes.
    fn size(&self) -> u64;
    /// Fill `out` from `offset`, or fail without partial results.
    fn read_at(&self, offset: u64, out: &mut [u8]) -> Result<()>;
    /// True when reads cross a high-latency remote transport (e.g. HTTP Range).
    fn is_remote(&self) -> bool {
        false
    }
}

impl ReadAt for BlockReader {
    fn size(&self) -> u64 {
        self.length
    }
    fn read_at(&self, offset: u64, out: &mut [u8]) -> Result<()> {
        self.read_shared(offset, out)
    }
    fn is_remote(&self) -> bool {
        BlockReader::is_remote(self)
    }
}

/// What the first bytes of a region say it contains. Never taken from the operating system.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FsKind {
    Ext2,
    Ext3,
    Ext4,
    /// LVM2 physical volume. The filesystems are inside logical volumes. Not readable yet.
    Lvm,
    /// Linux software RAID member. Not assembled yet.
    Raid,
    /// LUKS or BitLocker. Not readable without the key.
    Encrypted,
    /// FAT12, FAT16, FAT32 or exFAT with a usable boot sector (read by crate::fs_fat).
    Fat(crate::fs_fat::Kind),
    /// HFS+, HFSX or APFS volume/container (read by crate::fs_mac).
    Mac(crate::fs_mac::MacKind),
    /// NTFS with a usable primary or backup boot sector (read by crate::fs_ntfs).
    Ntfs,
    /// Linux XFS v4 or v5 filesystem (read by crate::fs_xfs).
    Xfs,
    /// Btrfs with a valid superblock (read by crate::fs_btrfs).
    Btrfs,
    /// F2FS with a valid superblock (read by crate::fs_f2fs).
    F2fs,
    /// OpenZFS pool with valid vdev label / uberblock ring (read by crate::fs_zfs).
    Zfs,
    /// ISO 9660 (+ Joliet / Rock Ridge) optical volume (read by crate::fs_iso).
    Iso9660,
    /// ECMA-167 / OSTA UDF volume (read by crate::fs_iso).
    Udf,
    /// SquashFS v4.0 compressed filesystem (read by crate::fs_squashfs).
    Squashfs,
    /// Recognized, but not readable here (for example "swap" or "ext-journal").
    Other(&'static str),
    Unknown,
}

impl FsKind {
    /// Short lowercase name for reports.
    pub fn name(self) -> &'static str {
        match self {
            Self::Ext2 => "ext2",
            Self::Ext3 => "ext3",
            Self::Ext4 => "ext4",
            Self::Lvm => "lvm",
            Self::Raid => "raid",
            Self::Encrypted => "encrypted",
            Self::Fat(kind) => kind.name(),
            Self::Mac(kind) => kind.name(),
            Self::Ntfs => "ntfs",
            Self::Xfs => "xfs",
            Self::Btrfs => "btrfs",
            Self::F2fs => "f2fs",
            Self::Zfs => "zfs",
            Self::Iso9660 => "iso9660",
            Self::Udf => "udf",
            Self::Squashfs => "squashfs",
            Self::Other(name) => name,
            Self::Unknown => "unknown",
        }
    }

    /// True when the recovery engines can read this content today.
    pub fn readable(self) -> bool {
        matches!(
            self,
            Self::Ext2
                | Self::Ext3
                | Self::Ext4
                | Self::Fat(_)
                | Self::Mac(_)
                | Self::Ntfs
                | Self::Xfs
                | Self::Btrfs
                | Self::F2fs
                | Self::Zfs
                | Self::Iso9660
                | Self::Udf
                | Self::Squashfs
        )
    }
}

/// Where a region was learned from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Origin {
    /// The disk from its first to its last byte.
    Whole,
    /// MBR partition number: 1 to 4 are primary, 5 and up are logical.
    Mbr(u32),
    /// GPT partition number, counted from 1 in table order.
    Gpt(u32),
    /// No usable table entry. Located by an Ext superblock.
    Found,
}

/// A byte range of the disk that can be opened as a recovery source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Region {
    pub start: u64,
    pub len: u64,
    pub origin: Origin,
    pub label: Option<String>,
    pub fs: FsKind,
}

/// The partition table that produced the numbered regions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TableKind {
    None,
    Mbr,
    Gpt,
}

impl TableKind {
    /// Short lowercase name for reports.
    pub fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Mbr => "mbr",
            Self::Gpt => "gpt",
        }
    }
}

/// Regions plus what was learned while finding them.
#[derive(Debug)]
pub(crate) struct Layout {
    /// Sector size used to read the table. 512 when there is no table.
    pub sector_size: u32,
    pub table: TableKind,
    pub regions: Vec<Region>,
    /// One line each. The first word is a code listed in `docs/agent/warnings.tsv`.
    pub notes: Vec<String>,
    /// Starts of regions found by a superblock whose promised backup copy is missing or
    /// disagrees (see SUPERBLOCK_UNCONFIRMED). They are listed, and are no reason to
    /// ask the user for a choice.
    pub unconfirmed: Vec<u64>,
}

impl Layout {
    /// The region a partition number names, if the table has it.
    pub fn partition(&self, number: u32) -> Option<&Region> {
        self.regions
            .iter()
            .find(|r| matches!(r.origin, Origin::Mbr(n) | Origin::Gpt(n) if n == number))
    }
}

/// Default number of bytes a superblock search may read before it stops and says so.
pub(crate) const QUICK_SEARCH_BYTES: u64 = 64 << 20;

/// Knobs for [`layout`].
#[derive(Clone, Copy, Debug)]
pub(crate) struct Options {
    /// Sector size reported by the device, when the caller has one. Images have none.
    pub sector_size: Option<u32>,
    /// Bytes a superblock search may read. `u64::MAX` searches the whole disk.
    pub search_bytes: u64,
    /// Search even when the partition table is intact, to find filesystems it does not list.
    pub always_search: bool,
    /// When set, skip probing unrelated partition slots (used by `--partition N`).
    pub only_partition: Option<u32>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            sector_size: None,
            search_bytes: QUICK_SEARCH_BYTES,
            always_search: false,
            only_partition: None,
        }
    }
}

/// Shared reading state: the source, its size and the notes collected so far.
pub(crate) struct Ctx<'a, R: ?Sized> {
    r: &'a R,
    size: u64,
    notes: Vec<String>,
    unconfirmed: Vec<u64>,
}

impl<R: ReadAt + ?Sized> Ctx<'_, R> {
    /// Read `len` bytes, or `None` when out of range or unreadable.
    fn read(&self, offset: u64, len: usize) -> Option<Vec<u8>> {
        let end = offset.checked_add(len as u64)?;
        if end > self.size {
            return None;
        }
        let mut out = vec![0; len];
        self.r.read_at(offset, &mut out).ok()?;
        Some(out)
    }

    fn is_remote(&self) -> bool {
        self.r.is_remote()
    }

    fn note(&mut self, text: String) {
        if !self.notes.contains(&text) {
            self.notes.push(text);
        }
    }

    /// Keep a table entry only if it lies on the disk. Clip one that runs past the end.
    fn admit(&mut self, what: &str, start: u64, len: u64) -> Option<(u64, u64)> {
        if len == 0 || start >= self.size {
            self.note(format!(
                "PARTITION_OUT_OF_RANGE {what} starts at byte {start}, beyond the {}-byte disk. Skipped.",
                self.size
            ));
            return None;
        }
        let room = self.size - start;
        if len > room {
            self.note(format!(
                "PARTITION_TRUNCATED {what} needs {len} bytes from byte {start}, but only {room} exist. The disk or image is shorter than its table says."
            ));
            return Some((start, room));
        }
        Some((start, len))
    }
}

/// List the regions of an opened disk or image with the default, bounded search.
///
/// Reads the table sectors, a few kilobytes at the start and end of each region, and,
/// only when no intact table exists, up to [`QUICK_SEARCH_BYTES`] looking for
/// superblocks. Fails only when the source is empty.
// The agreed entry point for the screens, which are built in a parallel branch.
#[allow(dead_code)]
pub(crate) fn regions(reader: &BlockReader) -> Result<Vec<Region>> {
    Ok(layout(reader, &Options::default(), &mut |_, _| Ok(()))?.regions)
}

/// Read the partition tables and classify each region by its own bytes.
///
/// `progress` receives (bytes passed, total bytes) during a superblock search and may
/// stop it by returning an error. Fails when the source is empty or `progress` fails.
pub(crate) fn layout<R: ReadAt + ?Sized>(
    r: &R,
    options: &Options,
    progress: &mut impl FnMut(u64, u64) -> Result<()>,
) -> Result<Layout> {
    let size = r.size();
    if size == 0 {
        return Err(Error::Invalid("the source is empty".into()));
    }
    let mut ctx = Ctx {
        r,
        size,
        notes: Vec::new(),
        unconfirmed: Vec::new(),
    };
    let sizes: Vec<u32> = match options.sector_size {
        Some(4096) => vec![4096, 512],
        _ => vec![512, 4096],
    };
    let found = table::read(&mut ctx, &sizes, options.sector_size);
    let mut regions = Vec::new();
    for slot in &found.slots {
        let origin = match found.kind {
            TableKind::Gpt => Origin::Gpt(slot.number),
            _ => Origin::Mbr(slot.number),
        };
        let what = format!("{} partition {}", found.kind.name(), slot.number);
        if let Some((start, len)) = ctx.admit(&what, slot.start, slot.len) {
            let seen = if options.only_partition.is_some_and(|n| n != slot.number) {
                probe::Seen {
                    fs: FsKind::Unknown,
                    label: None,
                }
            } else {
                probe::region(&mut ctx, start, len, &what)
            };
            regions.push(Region {
                start,
                len,
                origin,
                label: slot.name.clone().or(seen.label),
                fs: seen.fs,
            });
        }
    }
    for (i, a) in regions.iter().enumerate() {
        for b in regions.iter().skip(i + 1) {
            if a.start < b.start.saturating_add(b.len) && b.start < a.start.saturating_add(a.len) {
                let text = format!(
                    "PARTITION_OVERLAP {} and {} share bytes. The table is inconsistent. Check each before trusting either.",
                    describe(a.origin),
                    describe(b.origin)
                );
                if !ctx.notes.contains(&text) {
                    ctx.notes.push(text);
                }
            }
        }
    }

    // The disk as a whole: the only region when there is no table, and worth showing
    // beside a table when an Ext superblock still sits at its usual place.
    // Skip expensive whole-disk signature probing when a caller asked for table entries only
    // (such as `--partition N` over remote HTTP Range).
    let tabled = found.kind != TableKind::None;
    let whole = if tabled && options.search_bytes == 0 && !options.always_search {
        probe::Seen {
            fs: FsKind::Unknown,
            label: None,
        }
    } else {
        probe::region_opts(&mut ctx, 0, size, "the whole disk", !tabled)
    };
    if tabled && matches!(whole.fs, FsKind::Fat(_)) {
        ctx.note(
            "WHOLE_DISK_SIGNATURE a FAT or exFAT boot sector, or its backup copy, sits at the start of the disk although a partition table exists. The disk may once have been formatted without partitions. Both readings are listed.".into(),
        );
    } else if tabled && whole.fs == FsKind::Ntfs {
        ctx.note(
            "WHOLE_DISK_SIGNATURE an NTFS boot sector, or its backup copy, sits on the disk although a partition table exists. The disk may once have been formatted without partitions. Both readings are listed.".into(),
        );
    } else if tabled && whole.fs == FsKind::Btrfs {
        ctx.note(
            "WHOLE_DISK_SIGNATURE a Btrfs superblock sits at 64 KiB on the disk although a partition table exists. The disk may once have been formatted without partitions. Both readings are listed.".into(),
        );
    } else if tabled && whole.fs == FsKind::F2fs {
        ctx.note(
            "WHOLE_DISK_SIGNATURE an F2FS superblock sits at byte 1024 or 5120 of the disk although a partition table exists. The disk may once have been formatted without partitions. Both readings are listed.".into(),
        );
    } else if tabled && whole.fs == FsKind::Zfs {
        ctx.note(
            "WHOLE_DISK_SIGNATURE a ZFS vdev label sits on the disk although a partition table exists. Both readings are listed.".into(),
        );
    } else if tabled && matches!(whole.fs, FsKind::Iso9660 | FsKind::Udf) {
        ctx.note(
            "WHOLE_DISK_SIGNATURE an ISO 9660 or UDF volume descriptor sits at byte 32768 of the disk although a partition table exists (hybrid optical image). Both readings are listed.".into(),
        );
    } else if tabled && whole.fs == FsKind::Squashfs {
        ctx.note(
            "WHOLE_DISK_SIGNATURE a SquashFS v4 superblock sits at byte 0 of the disk although a partition table exists. Both readings are listed.".into(),
        );
    } else if tabled && matches!(whole.fs, FsKind::Mac(_)) {
        ctx.note(
            "WHOLE_DISK_SIGNATURE an HFS+ or APFS header sits on the disk although a partition table exists. The disk may once have been formatted without partitions. Both readings are listed.".into(),
        );
    } else if tabled && whole.fs == FsKind::Xfs {
        ctx.note(
            "WHOLE_DISK_SIGNATURE an XFS superblock sits at byte 0 of the disk although a partition table exists. The disk may once have been formatted without partitions. Both readings are listed.".into(),
        );
    } else if tabled && whole.fs.readable() {
        ctx.note(
            "WHOLE_DISK_SIGNATURE an Ext superblock sits at byte 1024 of the disk although a partition table exists. The disk may once have been formatted without partitions. Both readings are listed."
                .into(),
        );
    }
    if !tabled || whole.fs.readable() {
        regions.insert(
            0,
            Region {
                start: 0,
                len: size,
                origin: Origin::Whole,
                label: whole.label,
                fs: whole.fs,
            },
        );
    }

    let unexplained = !tabled && whole.fs == FsKind::Unknown;
    if unexplained || found.damaged || options.always_search {
        for (start, len) in &found.hints {
            search::hint(&mut ctx, &mut regions, *start, *len);
        }
        search::superblocks(&mut ctx, &mut regions, options.search_bytes, progress)?;
    }
    Ok(Layout {
        sector_size: found.sector_size,
        table: found.kind,
        regions,
        notes: ctx.notes,
        unconfirmed: ctx.unconfirmed,
    })
}

fn describe(origin: Origin) -> String {
    match origin {
        Origin::Whole => "the whole disk".into(),
        Origin::Mbr(n) => format!("mbr partition {n}"),
        Origin::Gpt(n) => format!("gpt partition {n}"),
        Origin::Found => "a found filesystem".into(),
    }
}

/// IEEE 802.3 CRC-32, as the GPT header and entry array use it.
pub(crate) fn crc32(bytes: &[u8]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut table = [0u32; 256];
        let mut i = 0;
        while i < 256 {
            let mut c = i as u32;
            let mut k = 0;
            while k < 8 {
                c = if c & 1 != 0 {
                    0xedb8_8320 ^ (c >> 1)
                } else {
                    c >> 1
                };
                k += 1;
            }
            table[i] = c;
            i += 1;
        }
        table
    };
    let mut crc = !0u32;
    for &b in bytes {
        // The index is masked to eight bits, so it is always inside the table.
        crc = TABLE[((crc ^ u32::from(b)) & 0xff) as usize] ^ (crc >> 8);
    }
    !crc
}
