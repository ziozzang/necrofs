//! Allocation-bitmap smart block mapping (`allocated_ranges`) and Norton Ghost-style direct
//! disk/partition cloning (`necrofs clone`).
//!
//! Safety guarantees:
//! - `allocated_ranges` is strictly read-only and never modifies source media. For clean Ext2/3/4,
//!   FAT12/16/32, exFAT, NTFS, and HFS+/HFSX volumes it emits exact allocated + metadata byte ranges.
//!   For unknown, APFS, encrypted, dirty, damaged, or unsupported layouts it honestly falls back to
//!   the full partition range with warning `BITMAP_UNAVAILABLE_FULL_COPY`.
//! - `necrofs clone` unconditionally refuses `--agent` (`HUMAN_REQUIRED`, exit 22), defaults to
//!   `--dry-run` (0 bytes written), requires BOTH `--allow-write` AND
//!   `--i-understand-this-erases <EXACT_TARGET>` to write, refuses mounted targets (`LIVE_SOURCE`,
//!   exit 22), system disks (`SYSTEM_DISK`, exit 22), same-storage source==target (`UNSAFE_OUTPUT`,
//!   exit 20), read-only virtual/forensic container targets (`READONLY_CONTAINER`, exit 20), and
//!   undersized targets (`INSUFFICIENT_SPACE`, exit 20, 0 bytes written).
//! - All writes go strictly to disk/image sectors only (plus `sync_all()`). The OS kernel is NEVER
//!   notified. `--auto-shrink` stages the tail partition in a temporary file and never modifies
//!   `--source`.

use crate::{
    agent::Output,
    disk::{self, Origin, TableKind},
    error::{Error, Result},
    fs_ext::{kernel_crc16, kernel_crc32c, layout as ext_l, superblock::Superblock},
    fs_fat::{
        Kind as FatKind, Media as FatMedia, boot as fat_boot, content as fat_content,
        table as fat_table,
    },
    fs_mac::{
        MacKind, Media as MacMedia,
        hfs::{AllocationBitmap as HfsBitmap, catalog as hfs_catalog, open_volume_header},
        layout::hfs as hfs_l,
    },
    fs_ntfs::{
        Media as NtfsMedia, layout as ntfs_l,
        mft::{Bitmap as NtfsBitmap, DataStream, RecordParse, parse_record},
        runs::DataRun,
    },
    image as img_mod,
    part::{self, DISK_ONLY_NOTICE_EN, PartTable, Scheme, gpt},
    part_resize::{self, ResizePlan},
    safety::{access::Access, guard::Source, platform::output, reader::BlockReader},
};
#[cfg(feature = "cli")]
use clap::Args;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

const COPY_CHUNK: usize = 1024 * 1024;
const EXT4_VALID_FS: u16 = 0x0001;
const EXT4_ERROR_FS: u16 = 0x0002;
const EXT4_ORPHAN_FS: u16 = 0x0004;
const EXT4_BG_INODE_UNINIT: u16 = 0x0001;
const EXT4_BG_BLOCK_UNINIT: u16 = 0x0002;
const EXT4_RO_COMPAT_GDT_CSUM: u32 = 0x0010;
const EXT4_RO_COMPAT_METADATA_CSUM: u32 = 0x0400;
const EXT4_BG_BLOCK_BITMAP_CSUM_LO: usize = 0x18;
const EXT4_BG_BLOCK_BITMAP_CSUM_HI: usize = 0x38;
const EXT4_SB_STATE: usize = 0x3a;
const EXT4_SB_RESERVED_GDT: usize = 0xce;
const EXFAT_DIRTY_FLAG: u16 = 0x0002;
const EXFAT_VOLUME_FLAGS: usize = 106;
const EXFAT_CHECKSUMMED_SECTORS: usize = 11;
const EXFAT_BACKUP_REGION: u64 = 12;

/// Contiguous byte range `[offset, offset + length)` inside an image or disk.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ByteRange {
    pub offset: u64,
    pub length: u64,
}

/// Per-partition summary emitted by smart imaging and smart cloning.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PartitionMapInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partition: Option<u32>,
    pub filesystem: String,
    pub offset: u64,
    pub length: u64,
    pub allocated_bytes: u64,
    pub skipped_free_bytes: u64,
    pub exact_bitmap: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Allocation map for a single filesystem slice `[offset, offset + length)`.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct AllocatedMap {
    pub filesystem: String,
    pub offset: u64,
    pub length: u64,
    pub exact_bitmap: bool,
    pub ranges: Vec<ByteRange>,
    pub allocated_bytes: u64,
    pub skipped_free_bytes: u64,
    pub warnings: Vec<String>,
}

/// Whole-disk or single-partition smart range plan used by `image create --used-only` and `clone --smart`.
#[derive(Clone, Debug)]
pub(crate) struct DiskSmartMap {
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub skipped_free_bytes: u64,
    pub savings_ratio: f64,
    pub ranges: Vec<ByteRange>,
    pub partitions: Vec<PartitionMapInfo>,
    pub warnings: Vec<String>,
}

/// CLI arguments for `necrofs clone`.
#[cfg_attr(feature = "cli", derive(Args))]
pub(crate) struct CloneArgs {
    /// Source disk, partition, raw image, or supported container image. Opened read-only.
    #[cfg_attr(feature = "cli", arg(long))]
    pub source: PathBuf,
    /// Unmounted destination block device or pre-sized regular file.
    #[cfg_attr(feature = "cli", arg(long))]
    pub target: PathBuf,
    /// Skip unallocated free blocks/clusters on clean supported filesystems (Ext2/3/4, FAT12/16/32, exFAT, NTFS, HFS+/HFSX).
    #[cfg_attr(feature = "cli", arg(long))]
    pub smart: bool,
    /// When --target is larger than --source, grow the last resizable partition to fill the extra space.
    #[cfg_attr(feature = "cli", arg(long))]
    pub auto_expand: bool,
    /// When --target is smaller than --source, shrink the last resizable partition via a staging copy if used data fits.
    #[cfg_attr(feature = "cli", arg(long))]
    pub auto_shrink: bool,
    /// Regenerate GPT Disk GUID and all Partition unique GUIDs on the clone to prevent collisions.
    #[cfg_attr(feature = "cli", arg(long))]
    pub new_uuids: bool,
    /// Skip post-write read-back verification.
    #[cfg_attr(feature = "cli", arg(long))]
    pub no_verify: bool,
    /// Compute the partition layout, used/free byte plan, and resize plan without writing any bytes (default without write flags).
    #[cfg_attr(feature = "cli", arg(long))]
    pub dry_run: bool,
    /// Human mode only: authorize writing to --target (must be combined with --i-understand-this-erases <EXACT_TARGET>).
    #[cfg_attr(feature = "cli", arg(long))]
    pub allow_write: bool,
    /// Human mode only: confirm erasure of --target by repeating its exact path spelling.
    #[cfg_attr(feature = "cli", arg(long, value_name = "EXACT_TARGET"))]
    pub i_understand_this_erases: Option<PathBuf>,
    /// Emit machine-readable JSON.
    #[cfg_attr(feature = "cli", arg(long))]
    pub json: bool,
}

/// Sort, clamp to `[min_off, max_end)`, and merge overlapping/adjacent byte ranges.
pub(crate) fn merge_and_clamp(
    ranges: impl IntoIterator<Item = ByteRange>,
    min_off: u64,
    max_end: u64,
) -> Vec<ByteRange> {
    let mut clipped: Vec<ByteRange> = ranges
        .into_iter()
        .filter_map(|r| {
            if r.length == 0 {
                return None;
            }
            let r_end = r.offset.saturating_add(r.length);
            let lo = r.offset.max(min_off);
            let hi = r_end.min(max_end);
            (lo < hi).then_some(ByteRange {
                offset: lo,
                length: hi - lo,
            })
        })
        .collect();
    clipped.sort_by_key(|r| (r.offset, r.length));
    let mut out: Vec<ByteRange> = Vec::with_capacity(clipped.len());
    for r in clipped {
        if let Some(last) = out.last_mut() {
            let last_end = last.offset.saturating_add(last.length);
            let r_end = r.offset.saturating_add(r.length);
            if r.offset <= last_end {
                last.length = last_end.max(r_end).saturating_sub(last.offset);
                continue;
            }
        }
        out.push(r);
    }
    out
}

fn sum_ranges(ranges: &[ByteRange]) -> u64 {
    ranges
        .iter()
        .fold(0u64, |acc, r| acc.saturating_add(r.length))
}

fn push_block_run(
    out: &mut Vec<ByteRange>,
    base_offset: u64,
    run_start: &mut Option<u64>,
    run_len: &mut u64,
    unit_bytes: u64,
    block: u64,
) {
    match run_start {
        Some(start) if start.saturating_add(*run_len) == block => {
            *run_len = run_len.saturating_add(1);
        }
        Some(start) => {
            out.push(ByteRange {
                offset: base_offset.saturating_add((*start).saturating_mul(unit_bytes)),
                length: (*run_len).saturating_mul(unit_bytes),
            });
            *run_start = Some(block);
            *run_len = 1;
        }
        None => {
            *run_start = Some(block);
            *run_len = 1;
        }
    }
}

fn flush_block_run(
    out: &mut Vec<ByteRange>,
    base_offset: u64,
    run_start: &mut Option<u64>,
    run_len: &mut u64,
    unit_bytes: u64,
) {
    if let Some(start) = run_start.take()
        && *run_len > 0
    {
        out.push(ByteRange {
            offset: base_offset.saturating_add(start.saturating_mul(unit_bytes)),
            length: (*run_len).saturating_mul(unit_bytes),
        });
    }
    *run_len = 0;
}

fn fallback_map(
    filesystem: &str,
    offset: u64,
    len: u64,
    reason: impl Into<String>,
) -> AllocatedMap {
    let ranges = if len == 0 {
        Vec::new()
    } else {
        vec![ByteRange {
            offset,
            length: len,
        }]
    };
    AllocatedMap {
        filesystem: filesystem.to_owned(),
        offset,
        length: len,
        exact_bitmap: false,
        ranges,
        allocated_bytes: len,
        skipped_free_bytes: 0,
        warnings: vec![format!("BITMAP_UNAVAILABLE_FULL_COPY: {}", reason.into())],
    }
}

fn finish_exact_map(
    filesystem: &str,
    offset: u64,
    len: u64,
    raw_ranges: Vec<ByteRange>,
) -> AllocatedMap {
    let max_end = offset.saturating_add(len);
    let ranges = merge_and_clamp(raw_ranges, offset, max_end);
    let allocated_bytes = sum_ranges(&ranges).min(len);
    let skipped_free_bytes = len.saturating_sub(allocated_bytes);
    AllocatedMap {
        filesystem: filesystem.to_owned(),
        offset,
        length: len,
        exact_bitmap: true,
        ranges,
        allocated_bytes,
        skipped_free_bytes,
        warnings: Vec::new(),
    }
}

/// Read-only slice adapter over `BlockReader` implementing `FatMedia`, `MacMedia`, and `NtfsMedia`.
struct SliceMedia<'a> {
    reader: &'a BlockReader,
    base: u64,
    len: u64,
}

impl<'a> SliceMedia<'a> {
    fn new(reader: &'a BlockReader, base: u64, len: u64) -> Self {
        Self { reader, base, len }
    }

    fn read_exact(&self, rel: u64, out: &mut [u8]) -> Result<()> {
        let end = rel
            .checked_add(out.len() as u64)
            .ok_or_else(|| Error::Invalid("slice read overflow".into()))?;
        if end > self.len {
            return Err(Error::Invalid("slice read past partition boundary".into()));
        }
        let abs = self
            .base
            .checked_add(rel)
            .ok_or_else(|| Error::Invalid("slice absolute offset overflow".into()))?;
        self.reader.read_shared(abs, out)
    }

    fn read_vec(&self, rel: u64, len: usize) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; len];
        self.read_exact(rel, &mut buf)?;
        Ok(buf)
    }
}

impl FatMedia for SliceMedia<'_> {
    fn len(&self) -> u64 {
        self.len
    }
    fn read(&mut self, at: u64, out: &mut [u8]) -> Result<()> {
        self.read_exact(at, out)
    }
    fn impaired(&self) -> bool {
        self.reader.impaired()
    }
}

impl MacMedia for SliceMedia<'_> {
    fn len(&self) -> u64 {
        self.len
    }
    fn read(&mut self, at: u64, out: &mut [u8]) -> Result<()> {
        self.read_exact(at, out)
    }
    fn impaired(&self) -> bool {
        self.reader.impaired()
    }
}

impl NtfsMedia for SliceMedia<'_> {
    fn len(&self) -> u64 {
        self.len
    }
    fn read(&mut self, at: u64, out: &mut [u8]) -> Result<()> {
        self.read_exact(at, out)
    }
    fn impaired(&self) -> bool {
        self.reader.impaired()
    }
}

fn le16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(*b.get(at..)?.first_chunk()?))
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*b.get(at..)?.first_chunk()?))
}

/// Inspect the filesystem at `[offset, offset + len)` strictly read-only and return the exact
/// allocated + metadata byte ranges, or an honest full-partition fallback with warning
/// `BITMAP_UNAVAILABLE_FULL_COPY`.
pub(crate) fn allocated_ranges(reader: &BlockReader, offset: u64, len: u64) -> AllocatedMap {
    let end = match offset.checked_add(len) {
        Some(e) if e <= reader.length => e,
        _ => {
            return fallback_map(
                "unknown",
                offset,
                len.min(reader.length.saturating_sub(offset)),
                "partition slice exceeds source length",
            );
        }
    };
    let _ = end;
    if len < 512 {
        return fallback_map("unknown", offset, len, "region smaller than 512 bytes");
    }
    let head_len = len.min(8192) as usize;
    let media = SliceMedia::new(reader, offset, len);
    let Ok(head) = media.read_vec(0, head_len) else {
        return fallback_map("unknown", offset, len, "failed to read partition header");
    };
    let fs_opt = part_resize::detect_fs_head(&head);
    match fs_opt.as_deref() {
        Some("ext2" | "ext3" | "ext4") => ext_allocated_ranges(&media, offset, len),
        Some("fat12" | "fat16" | "fat32") => fat_allocated_ranges(
            &media,
            offset,
            len,
            &head,
            fs_opt.as_deref().unwrap_or("fat"),
        ),
        Some("exfat") => exfat_allocated_ranges(&media, offset, len, &head),
        Some("ntfs") => ntfs_allocated_ranges(&media, offset, len, &head),
        Some("hfs+" | "hfsx") => {
            hfs_allocated_ranges(&media, offset, len, fs_opt.as_deref().unwrap_or("hfs+"))
        }
        Some("apfs") => fallback_map(
            "apfs",
            offset,
            len,
            "APFS space manager bitmap parsing is not supported for smart block skipping; copying full partition",
        ),
        Some(other) => fallback_map(
            other,
            offset,
            len,
            format!("no allocation-bitmap reader available for '{other}'; copying full partition"),
        ),
        None => fallback_map(
            "unknown",
            offset,
            len,
            "unrecognized or encrypted partition; copying full partition",
        ),
    }
}

fn ext_allocated_ranges(media: &SliceMedia<'_>, base: u64, len: u64) -> AllocatedMap {
    let sb_bytes = match media.read_vec(ext_l::SUPER_OFFSET, ext_l::SUPER_SIZE) {
        Ok(b) => b,
        Err(e) => return fallback_map("ext", base, len, format!("cannot read superblock: {e}")),
    };
    let fs = match Superblock::parse(&sb_bytes, len) {
        Ok(s) => s,
        Err(e) => return fallback_map("ext", base, len, format!("invalid Ext superblock: {e}")),
    };
    let fs_label = if fs.incompat & 0xc0 != 0 {
        "ext4"
    } else if fs.compat & 0x04 != 0 {
        "ext3"
    } else {
        "ext2"
    };
    if fs.needs_recovery {
        return fallback_map(fs_label, base, len, "Ext journal needs recovery (dirty)");
    }
    let state = le16(&sb_bytes, EXT4_SB_STATE).unwrap_or(0);
    if state & EXT4_VALID_FS == 0 || state & (EXT4_ERROR_FS | EXT4_ORPHAN_FS) != 0 {
        return fallback_map(
            fs_label,
            base,
            len,
            format!("Ext superblock state 0x{state:04x} is not clean"),
        );
    }
    if fs.encrypt || fs.bigalloc || fs.meta_bg || fs.external_journal {
        return fallback_map(
            fs_label,
            base,
            len,
            "Ext filesystem uses encrypt/bigalloc/meta_bg/external_journal; copying full partition",
        );
    }
    let bs = u64::from(fs.block_size);
    let bpg = u64::from(fs.blocks_per_group);
    if bpg == 0 || bpg > bs * 8 || fs.groups == 0 {
        return fallback_map(fs_label, base, len, "unsupported Ext group geometry");
    }
    let fs_bytes = match fs.block_count.checked_mul(bs) {
        Some(v) if v <= len => v,
        _ => {
            return fallback_map(
                fs_label,
                base,
                len,
                "Ext block_count exceeds partition length",
            );
        }
    };
    let _ = fs_bytes;

    let mut ranges = Vec::new();
    // Always preserve boot block (0..1024), superblock (1024..2048), and primary header block(s).
    let header_blocks = u64::from(fs.first_data_block).saturating_add(1);
    ranges.push(ByteRange {
        offset: base,
        length: header_blocks.saturating_mul(bs),
    });

    let gdt_table_blk = u64::from(fs.first_data_block).saturating_add(1);
    let gdt_bytes = match fs.groups.checked_mul(u64::from(fs.descriptor_size)) {
        Some(v) => v,
        None => return fallback_map(fs_label, base, len, "Ext GDT size overflow"),
    };
    let gdt_blocks = gdt_bytes.div_ceil(bs);
    let reserved_gdt = u64::from(le16(&sb_bytes, EXT4_SB_RESERVED_GDT).unwrap_or(0));
    let itable_blocks = (u64::from(fs.inodes_per_group) * u64::from(fs.inode_size)).div_ceil(bs);
    let has_meta_csum = fs.ro_compat & EXT4_RO_COMPAT_METADATA_CSUM != 0;
    let has_gdt_csum = fs.ro_compat & EXT4_RO_COMPAT_GDT_CSUM != 0;
    let wide = fs.incompat & 0x80 != 0;
    let desc_size = usize::from(fs.descriptor_size);
    let seed = fs
        .checksum_seed
        .unwrap_or_else(|| kernel_crc32c(u32::MAX, &fs.uuid));

    let gdt_raw = match media.read_vec(gdt_table_blk.saturating_mul(bs), gdt_bytes as usize) {
        Ok(b) => b,
        Err(e) => return fallback_map(fs_label, base, len, format!("cannot read Ext GDT: {e}")),
    };
    ranges.push(ByteRange {
        offset: base.saturating_add(gdt_table_blk.saturating_mul(bs)),
        length: gdt_blocks.saturating_mul(bs),
    });

    for g in 0..fs.groups {
        let gd_start = (g as usize) * desc_size;
        let gd = &gdt_raw[gd_start..gd_start + desc_size];
        let stored_gd_csum = le16(gd, ext_l::BG_CHECKSUM).unwrap_or(0);
        let group_u32 = (g as u32).to_le_bytes();
        if has_meta_csum {
            let mut sum = kernel_crc32c(seed, &group_u32);
            sum = kernel_crc32c(sum, &gd[..ext_l::BG_CHECKSUM]);
            sum = kernel_crc32c(sum, &[0, 0]);
            if gd.len() > ext_l::BG_CHECKSUM + 2 {
                sum = kernel_crc32c(sum, &gd[ext_l::BG_CHECKSUM + 2..]);
            }
            if (sum & 0xffff) as u16 != stored_gd_csum {
                return fallback_map(
                    fs_label,
                    base,
                    len,
                    format!("Ext group {g} descriptor checksum mismatch"),
                );
            }
        } else if has_gdt_csum {
            let mut sum = kernel_crc16(u16::MAX, &fs.uuid);
            sum = kernel_crc16(sum, &group_u32);
            sum = kernel_crc16(sum, &gd[..ext_l::BG_CHECKSUM]);
            if wide && gd.len() > ext_l::BG_CHECKSUM + 2 {
                sum = kernel_crc16(sum, &gd[ext_l::BG_CHECKSUM + 2..]);
            }
            if sum != stored_gd_csum {
                return fallback_map(
                    fs_label,
                    base,
                    len,
                    format!("Ext group {g} descriptor CRC16 mismatch"),
                );
            }
        }

        let decode_addr = |field: usize| -> u64 {
            let lo = u64::from(le32(gd, field).unwrap_or(0));
            let hi = if gd.len() >= 64 {
                u64::from(le32(gd, field + ext_l::BG_HIGH_DELTA).unwrap_or(0))
            } else {
                0
            };
            (hi << 32) | lo
        };
        let block_bitmap = decode_addr(ext_l::BG_BLOCK_BITMAP);
        let inode_bitmap = decode_addr(ext_l::BG_INODE_BITMAP);
        let inode_table = decode_addr(ext_l::BG_INODE_TABLE);
        let flags = le16(gd, ext_l::BG_FLAGS).unwrap_or(0);

        let group_first = u64::from(fs.first_data_block).saturating_add(g.saturating_mul(bpg));
        let group_end = group_first.saturating_add(bpg).min(fs.block_count);
        let blocks_in_group = group_end.saturating_sub(group_first);

        if block_bitmap == 0
            || block_bitmap >= fs.block_count
            || inode_bitmap == 0
            || inode_bitmap >= fs.block_count
            || inode_table == 0
            || inode_table.saturating_add(itable_blocks) > fs.block_count
        {
            return fallback_map(
                fs_label,
                base,
                len,
                format!("Ext group {g} metadata block pointer out of bounds"),
            );
        }

        // Preserve backup superblock, backup BGDT, and reserved GDT blocks if present.
        if g == 0 || fs.has_backup(g) {
            let meta_len =
                (1u64.saturating_add(gdt_blocks).saturating_add(reserved_gdt)).min(blocks_in_group);
            ranges.push(ByteRange {
                offset: base.saturating_add(group_first.saturating_mul(bs)),
                length: meta_len.saturating_mul(bs),
            });
        }
        // Always preserve bitmap blocks and initialized inode table.
        ranges.push(ByteRange {
            offset: base.saturating_add(block_bitmap.saturating_mul(bs)),
            length: bs,
        });
        ranges.push(ByteRange {
            offset: base.saturating_add(inode_bitmap.saturating_mul(bs)),
            length: bs,
        });
        if flags & EXT4_BG_INODE_UNINIT == 0 {
            ranges.push(ByteRange {
                offset: base.saturating_add(inode_table.saturating_mul(bs)),
                length: itable_blocks.saturating_mul(bs),
            });
        }

        if flags & EXT4_BG_BLOCK_UNINIT != 0 {
            continue;
        }
        let bm = match media.read_vec(block_bitmap.saturating_mul(bs), fs.block_size as usize) {
            Ok(b) => b,
            Err(e) => {
                return fallback_map(
                    fs_label,
                    base,
                    len,
                    format!("cannot read Ext group {g} block bitmap: {e}"),
                );
            }
        };
        if has_meta_csum {
            let csum_bytes = (fs.blocks_per_group as usize).div_ceil(8);
            if csum_bytes > bm.len() {
                return fallback_map(
                    fs_label,
                    base,
                    len,
                    "Ext block bitmap shorter than expected",
                );
            }
            let calc = kernel_crc32c(seed, &bm[..csum_bytes]);
            let lo = u32::from(le16(gd, EXT4_BG_BLOCK_BITMAP_CSUM_LO).unwrap_or(0));
            let (stored, mask) = if wide && desc_size >= 64 {
                let hi = u32::from(le16(gd, EXT4_BG_BLOCK_BITMAP_CSUM_HI).unwrap_or(0));
                ((hi << 16) | lo, u32::MAX)
            } else {
                (lo, 0xffff)
            };
            if (calc & mask) != (stored & mask) {
                return fallback_map(
                    fs_label,
                    base,
                    len,
                    format!("Ext group {g} block bitmap checksum mismatch"),
                );
            }
        }

        let mut run_start = None;
        let mut run_len = 0u64;
        for rel_blk in 0..blocks_in_group {
            let byte_idx = (rel_blk / 8) as usize;
            let bit = (rel_blk % 8) as u8;
            let used = bm.get(byte_idx).is_none_or(|b| (b >> bit) & 1 != 0);
            if used {
                push_block_run(
                    &mut ranges,
                    base,
                    &mut run_start,
                    &mut run_len,
                    bs,
                    group_first + rel_blk,
                );
            } else {
                flush_block_run(&mut ranges, base, &mut run_start, &mut run_len, bs);
            }
        }
        flush_block_run(&mut ranges, base, &mut run_start, &mut run_len, bs);
    }

    finish_exact_map(fs_label, base, len, ranges)
}

fn fat_allocated_ranges(
    media: &SliceMedia<'_>,
    base: u64,
    len: u64,
    head: &[u8],
    label: &str,
) -> AllocatedMap {
    let Some(boot) = fat_boot::recognize(head) else {
        return fallback_map(label, base, len, "invalid FAT boot sector");
    };
    let g = boot.geometry;
    if g.dirty {
        return fallback_map(g.kind.name(), base, len, "FAT volume dirty flag is set");
    }
    let mut reader = SliceMedia::new(media.reader, base, len);
    let table = match fat_table::Table::read(&mut reader, &g) {
        Ok(t) => t,
        Err(e) => {
            return fallback_map(
                g.kind.name(),
                base,
                len,
                format!("cannot read FAT table: {e}"),
            );
        }
    };
    if table.dirty {
        return fallback_map(
            g.kind.name(),
            base,
            len,
            "FAT[1] clean-shutdown bit indicates dirty volume",
        );
    }
    if table.unreadable_copies > 0 {
        return fallback_map(
            g.kind.name(),
            base,
            len,
            "one or more FAT copies are unreadable",
        );
    }

    let mut ranges = Vec::new();
    // Preserve reserved area (boot sector, FSInfo, backup boot), all FAT copies, and FAT12/16 fixed root.
    ranges.push(ByteRange {
        offset: base,
        length: g.heap_offset,
    });
    let cb = u64::from(g.cluster_bytes);
    let mut run_start = None;
    let mut run_len = 0u64;
    for c in 2..g.clusters.saturating_add(2) {
        if table.used(c) {
            let rel_idx = u64::from(c - 2);
            push_block_run(
                &mut ranges,
                base.saturating_add(g.heap_offset),
                &mut run_start,
                &mut run_len,
                cb,
                rel_idx,
            );
        } else {
            flush_block_run(
                &mut ranges,
                base.saturating_add(g.heap_offset),
                &mut run_start,
                &mut run_len,
                cb,
            );
        }
    }
    flush_block_run(
        &mut ranges,
        base.saturating_add(g.heap_offset),
        &mut run_start,
        &mut run_len,
        cb,
    );
    finish_exact_map(g.kind.name(), base, len, ranges)
}

fn exfat_boot_checksum_ok(region: &[u8], sector: usize) -> bool {
    let mut sum = 0u32;
    let end = sector.saturating_mul(EXFAT_CHECKSUMMED_SECTORS);
    let Some(body) = region.get(..end) else {
        return false;
    };
    for (i, &b) in body.iter().enumerate() {
        if i == EXFAT_VOLUME_FLAGS || i == EXFAT_VOLUME_FLAGS + 1 || i == 112 {
            continue;
        }
        sum = sum.rotate_right(1).wrapping_add(u32::from(b));
    }
    let start = sector.saturating_mul(EXFAT_CHECKSUMMED_SECTORS);
    region
        .get(start..start.saturating_add(sector))
        .is_some_and(|s| {
            !s.is_empty()
                && s.len() % 4 == 0
                && s.as_chunks::<4>()
                    .0
                    .iter()
                    .all(|c| u32::from_le_bytes(*c) == sum)
        })
}

fn exfat_allocated_ranges(
    media: &SliceMedia<'_>,
    base: u64,
    len: u64,
    head: &[u8],
) -> AllocatedMap {
    let Some(boot) = fat_boot::recognize(head) else {
        return fallback_map("exfat", base, len, "invalid exFAT boot sector");
    };
    let g = boot.geometry;
    if g.kind != FatKind::Exfat {
        return fallback_map("exfat", base, len, "boot sector is not exFAT");
    }
    let sector = g.bytes_per_sector as usize;
    let region_bytes = (EXFAT_BACKUP_REGION as usize).saturating_mul(sector);
    let Ok(main_region) = media.read_vec(0, region_bytes) else {
        return fallback_map("exfat", base, len, "cannot read exFAT main boot region");
    };
    if !exfat_boot_checksum_ok(&main_region, sector) {
        return fallback_map(
            "exfat",
            base,
            len,
            "exFAT main boot region checksum invalid",
        );
    }
    let flags = le16(&main_region, EXFAT_VOLUME_FLAGS).unwrap_or(0);
    if flags & EXFAT_DIRTY_FLAG != 0 || g.dirty {
        return fallback_map("exfat", base, len, "exFAT VolumeDirty flag is set");
    }

    let mut reader = SliceMedia::new(media.reader, base, len);
    let table = match fat_table::Table::read(&mut reader, &g) {
        Ok(t) => t,
        Err(e) => return fallback_map("exfat", base, len, format!("cannot read exFAT FAT: {e}")),
    };
    let mut warnings = Vec::new();
    let bitmap = match fat_content::exfat_tables(&mut reader, &g, &table, &mut warnings) {
        Ok((_, Some(bm))) => bm,
        Ok((_, None)) => {
            return fallback_map(
                "exfat",
                base,
                len,
                "exFAT allocation bitmap missing or unreadable",
            );
        }
        Err(e) => {
            return fallback_map(
                "exfat",
                base,
                len,
                format!("cannot read exFAT allocation bitmap: {e}"),
            );
        }
    };

    let mut ranges = Vec::new();
    // Preserve main + backup boot regions, FAT region, and everything before cluster 2.
    ranges.push(ByteRange {
        offset: base,
        length: g.heap_offset,
    });
    let cb = u64::from(g.cluster_bytes);
    let mut run_start = None;
    let mut run_len = 0u64;
    for c in 2..g.clusters.saturating_add(2) {
        if bitmap.used(c) {
            push_block_run(
                &mut ranges,
                base.saturating_add(g.heap_offset),
                &mut run_start,
                &mut run_len,
                cb,
                u64::from(c - 2),
            );
        } else {
            flush_block_run(
                &mut ranges,
                base.saturating_add(g.heap_offset),
                &mut run_start,
                &mut run_len,
                cb,
            );
        }
    }
    flush_block_run(
        &mut ranges,
        base.saturating_add(g.heap_offset),
        &mut run_start,
        &mut run_len,
        cb,
    );
    finish_exact_map("exfat", base, len, ranges)
}

fn read_ntfs_from_runs(
    media: &SliceMedia<'_>,
    geom: &ntfs_l::BootGeometry,
    runs: &[DataRun],
    byte_off: u64,
    out_len: u64,
) -> Option<Vec<u8>> {
    if out_len > ntfs_l::MAX_BITMAP_BYTES {
        return None;
    }
    let byte_end = byte_off.checked_add(out_len)?;
    let cb = u64::from(geom.cluster_bytes);
    let mut out = vec![0u8; usize::try_from(out_len).ok()?];
    let mut filled = 0u64;
    for r in runs {
        let r_start = r.vcn.checked_mul(cb)?;
        let r_end = r_start.checked_add(r.length.checked_mul(cb)?)?;
        let lo = byte_off.max(r_start);
        let hi = byte_end.min(r_end);
        if lo >= hi {
            continue;
        }
        let dst_off = usize::try_from(lo - byte_off).ok()?;
        let take = usize::try_from(hi - lo).ok()?;
        if let Some(lcn) = r.lcn {
            let src_off = geom.cluster_offset(lcn)?.checked_add(lo - r_start)?;
            media
                .read_exact(src_off, out.get_mut(dst_off..dst_off + take)?)
                .ok()?;
        }
        filled = filled.saturating_add(hi - lo);
    }
    (filled == out_len).then_some(out)
}

fn ntfs_unnamed_data(rec: &crate::fs_ntfs::mft::MftRecord) -> Option<DataStream> {
    rec.data_streams().into_iter().find(|d| d.name.is_empty())
}

fn ntfs_allocated_ranges(media: &SliceMedia<'_>, base: u64, len: u64, head: &[u8]) -> AllocatedMap {
    let boot = head.get(..512).unwrap_or(head);
    if ntfs_l::is_bitlocker(boot) {
        return fallback_map("ntfs", base, len, "volume uses BitLocker encryption");
    }
    let Some(geom) = ntfs_l::parse_boot_sector(boot) else {
        return fallback_map("ntfs", base, len, "primary NTFS boot sector invalid");
    };
    let bps = u64::from(geom.bytes_per_sector);
    let cb = u64::from(geom.cluster_bytes);
    let Some(vol_bytes) = geom.total_sectors.checked_mul(bps) else {
        return fallback_map("ntfs", base, len, "NTFS volume size overflow");
    };
    if vol_bytes > len {
        return fallback_map(
            "ntfs",
            base,
            len,
            "NTFS total_sectors exceeds partition length",
        );
    }

    let rec_size = geom.mft_record_size as usize;
    let Some(mft0_off) = geom.cluster_offset(geom.mft_lcn) else {
        return fallback_map("ntfs", base, len, "NTFS $MFT start LCN out of range");
    };
    let Ok(mft0_raw) = media.read_vec(mft0_off, rec_size) else {
        return fallback_map("ntfs", base, len, "cannot read NTFS $MFT record 0");
    };
    let mft0 = match parse_record(&mft0_raw, ntfs_l::MFT_REC_MFT) {
        RecordParse::Ok(r) => r,
        _ => {
            return fallback_map(
                "ntfs",
                base,
                len,
                "NTFS $MFT record 0 invalid or fixup mismatch",
            );
        }
    };
    if mft0.attr_list_raw.is_some() || mft0.attr_list_resident.is_some() {
        return fallback_map(
            "ntfs",
            base,
            len,
            "NTFS $MFT uses $ATTRIBUTE_LIST; copying full partition",
        );
    }
    let Some(mft_data) = ntfs_unnamed_data(&mft0) else {
        return fallback_map("ntfs", base, len, "NTFS $MFT has no unnamed $DATA stream");
    };
    if !mft_data.non_resident || mft_data.incomplete {
        return fallback_map("ntfs", base, len, "NTFS $MFT $DATA runs incomplete");
    }

    // Check $Volume (record 3) for dirty flag.
    let rec_len = u64::from(geom.mft_record_size);
    let Some(vol_raw) = read_ntfs_from_runs(
        media,
        &geom,
        &mft_data.runs,
        ntfs_l::MFT_REC_VOLUME * rec_len,
        rec_len,
    ) else {
        return fallback_map("ntfs", base, len, "cannot read NTFS $Volume record 3");
    };
    let vol_rec = match parse_record(&vol_raw, ntfs_l::MFT_REC_VOLUME) {
        RecordParse::Ok(r) => r,
        _ => {
            return fallback_map(
                "ntfs",
                base,
                len,
                "NTFS $Volume record 3 invalid or fixup mismatch",
            );
        }
    };
    if let Some(vi) = vol_rec.volume_info
        && vi.flags & ntfs_l::VOL_FLAG_DIRTY != 0
    {
        return fallback_map("ntfs", base, len, "NTFS $Volume dirty flag is set");
    }

    // Read $Bitmap (record 6).
    let Some(bm_raw_rec) = read_ntfs_from_runs(
        media,
        &geom,
        &mft_data.runs,
        ntfs_l::MFT_REC_BITMAP * rec_len,
        rec_len,
    ) else {
        return fallback_map("ntfs", base, len, "cannot read NTFS $Bitmap record 6");
    };
    let bm_rec = match parse_record(&bm_raw_rec, ntfs_l::MFT_REC_BITMAP) {
        RecordParse::Ok(r) => r,
        _ => {
            return fallback_map(
                "ntfs",
                base,
                len,
                "NTFS $Bitmap record 6 invalid or fixup mismatch",
            );
        }
    };
    if bm_rec.attr_list_raw.is_some() || bm_rec.attr_list_resident.is_some() {
        return fallback_map(
            "ntfs",
            base,
            len,
            "NTFS $Bitmap uses $ATTRIBUTE_LIST; copying full partition",
        );
    }
    let Some(bm_stream) = ntfs_unnamed_data(&bm_rec) else {
        return fallback_map(
            "ntfs",
            base,
            len,
            "NTFS $Bitmap has no unnamed $DATA stream",
        );
    };
    let need_bytes = geom.total_clusters.div_ceil(8);
    if bm_stream.data_size < need_bytes || bm_stream.incomplete {
        return fallback_map(
            "ntfs",
            base,
            len,
            "NTFS $Bitmap shorter than volume cluster count",
        );
    }
    let bm_bytes = if !bm_stream.non_resident {
        match bm_stream.resident_bytes.clone() {
            Some(b) => b,
            None => return fallback_map("ntfs", base, len, "NTFS resident $Bitmap empty"),
        }
    } else {
        match read_ntfs_from_runs(media, &geom, &bm_stream.runs, 0, need_bytes) {
            Some(b) => b,
            None => return fallback_map("ntfs", base, len, "cannot read NTFS $Bitmap data runs"),
        }
    };
    let bitmap = NtfsBitmap::new(bm_bytes, geom.total_clusters);

    let mut ranges = Vec::new();
    // Preserve primary boot sector and backup boot sector (at sector `total_sectors` and end of slice).
    ranges.push(ByteRange {
        offset: base,
        length: bps,
    });
    if vol_bytes.saturating_add(bps) <= len {
        ranges.push(ByteRange {
            offset: base.saturating_add(vol_bytes),
            length: bps,
        });
    }
    if len >= bps {
        ranges.push(ByteRange {
            offset: base.saturating_add(len - bps),
            length: bps,
        });
    }
    // Always preserve $MFT, $MFTMirr, and $Bitmap physical runs.
    for r in mft_data.runs.iter().chain(bm_stream.runs.iter()) {
        if let Some(lcn) = r.lcn
            && let Some(off) = geom.cluster_offset(lcn)
        {
            ranges.push(ByteRange {
                offset: base.saturating_add(off),
                length: r.length.saturating_mul(cb),
            });
        }
    }
    if let Some(mirr_off) = geom.cluster_offset(geom.mft_mirr_lcn) {
        let mirr_bytes = (4u64.saturating_mul(rec_len)).max(cb);
        ranges.push(ByteRange {
            offset: base.saturating_add(mirr_off),
            length: mirr_bytes,
        });
    }

    let mut run_start = None;
    let mut run_len = 0u64;
    for lcn in 0..geom.total_clusters {
        if bitmap.is_allocated(lcn) {
            push_block_run(&mut ranges, base, &mut run_start, &mut run_len, cb, lcn);
        } else {
            flush_block_run(&mut ranges, base, &mut run_start, &mut run_len, cb);
        }
    }
    flush_block_run(&mut ranges, base, &mut run_start, &mut run_len, cb);

    finish_exact_map("ntfs", base, len, ranges)
}

fn hfs_allocated_ranges(media: &SliceMedia<'_>, base: u64, len: u64, label: &str) -> AllocatedMap {
    let mut reader = SliceMedia::new(media.reader, base, len);
    let mut warnings = Vec::new();
    let vh = match open_volume_header(&mut reader, &mut warnings) {
        Ok(h) => h,
        Err(e) => {
            return fallback_map(
                label,
                base,
                len,
                format!("cannot read HFS+ volume header: {e}"),
            );
        }
    };
    let kind_name = match vh.kind {
        MacKind::HfsPlus => "hfs+",
        MacKind::HfsX => "hfsx",
        MacKind::Apfs => "apfs",
    };
    if !vh.unmounted_cleanly {
        return fallback_map(
            kind_name,
            base,
            len,
            "HFS+ volume was not unmounted cleanly",
        );
    }
    let inline_extents: Vec<(u32, u32)> = vh
        .allocation_file
        .extents
        .iter()
        .copied()
        .filter(|&(_, c)| c > 0)
        .collect();
    let inline_sum: u64 = inline_extents.iter().map(|&(_, c)| u64::from(c)).sum();
    let alloc_extents = if inline_sum >= u64::from(vh.allocation_file.total_blocks) {
        inline_extents
    } else {
        match hfs_catalog::read_extents_tree(&mut reader, &vh, &mut warnings) {
            Ok(ext_map) => {
                let (resolved, ok) = ext_map.resolve(
                    hfs_l::CNID_ALLOCATION_FILE,
                    hfs_l::FORK_TYPE_DATA,
                    &vh.allocation_file,
                );
                if !ok {
                    return fallback_map(
                        kind_name,
                        base,
                        len,
                        "HFS+ allocation file extents incomplete",
                    );
                }
                resolved
            }
            Err(e) => {
                return fallback_map(
                    kind_name,
                    base,
                    len,
                    format!("cannot read HFS+ extents overflow tree: {e}"),
                );
            }
        }
    };
    let bitmap = match HfsBitmap::read(&mut reader, &vh, &alloc_extents) {
        Ok(b) => b,
        Err(e) => {
            return fallback_map(
                kind_name,
                base,
                len,
                format!("cannot read HFS+ allocation bitmap: {e}"),
            );
        }
    };

    let mut ranges = Vec::new();
    // Preserve optional legacy HFS wrapper prefix, primary volume header, and alternate volume header.
    if vh.volume_offset > 0 {
        ranges.push(ByteRange {
            offset: base,
            length: vh.volume_offset,
        });
    }
    let vol_abs = base.saturating_add(vh.volume_offset);
    ranges.push(ByteRange {
        offset: vol_abs,
        length: 2048u64.min(vh.volume_len),
    });
    if vh.volume_len >= 1024 {
        ranges.push(ByteRange {
            offset: vol_abs.saturating_add(vh.volume_len - 1024),
            length: 1024,
        });
    }
    let bs = u64::from(vh.block_size);
    let mut run_start = None;
    let mut run_len = 0u64;
    for blk in 0..vh.total_blocks {
        if bitmap.is_allocated(blk) {
            push_block_run(
                &mut ranges,
                vol_abs,
                &mut run_start,
                &mut run_len,
                bs,
                u64::from(blk),
            );
        } else {
            flush_block_run(&mut ranges, vol_abs, &mut run_start, &mut run_len, bs);
        }
    }
    flush_block_run(&mut ranges, vol_abs, &mut run_start, &mut run_len, bs);
    finish_exact_map(kind_name, base, len, ranges)
}

/// Build a disk-wide (or single-partition) smart byte-range map for `image create --used-only`
/// and `necrofs clone --smart`.
///
/// Outside non-overlapping partitions (MBR/GPT headers, boot gaps, unpartitioned metadata regions,
/// backup GPT), every byte is preserved verbatim.
pub(crate) fn allocated_ranges_for_disk(reader: &BlockReader, whole_disk: bool) -> DiskSmartMap {
    let total = reader.length;
    if !whole_disk {
        let map = allocated_ranges(reader, 0, total);
        let savings_ratio = if total > 0 {
            map.skipped_free_bytes as f64 / total as f64
        } else {
            0.0
        };
        let pinfo = PartitionMapInfo {
            partition: None,
            filesystem: map.filesystem.clone(),
            offset: 0,
            length: total,
            allocated_bytes: map.allocated_bytes,
            skipped_free_bytes: map.skipped_free_bytes,
            exact_bitmap: map.exact_bitmap,
            warnings: map.warnings.clone(),
        };
        return DiskSmartMap {
            logical_bytes: total,
            allocated_bytes: map.allocated_bytes,
            skipped_free_bytes: map.skipped_free_bytes,
            savings_ratio,
            ranges: map.ranges,
            partitions: vec![pinfo],
            warnings: map.warnings,
        };
    }

    let opts = disk::Options {
        search_bytes: 0,
        ..disk::Options::default()
    };
    let Ok(layout) = disk::layout(reader, &opts, &mut |_, _| Ok(())) else {
        let map = allocated_ranges(reader, 0, total);
        let ratio = if total > 0 {
            map.skipped_free_bytes as f64 / total as f64
        } else {
            0.0
        };
        return DiskSmartMap {
            logical_bytes: total,
            allocated_bytes: map.allocated_bytes,
            skipped_free_bytes: map.skipped_free_bytes,
            savings_ratio: ratio,
            ranges: map.ranges,
            partitions: Vec::new(),
            warnings: map.warnings,
        };
    };

    if layout.table == TableKind::None {
        let map = allocated_ranges(reader, 0, total);
        let ratio = if total > 0 {
            map.skipped_free_bytes as f64 / total as f64
        } else {
            0.0
        };
        let pinfo = PartitionMapInfo {
            partition: None,
            filesystem: map.filesystem.clone(),
            offset: 0,
            length: total,
            allocated_bytes: map.allocated_bytes,
            skipped_free_bytes: map.skipped_free_bytes,
            exact_bitmap: map.exact_bitmap,
            warnings: map.warnings.clone(),
        };
        return DiskSmartMap {
            logical_bytes: total,
            allocated_bytes: map.allocated_bytes,
            skipped_free_bytes: map.skipped_free_bytes,
            savings_ratio: ratio,
            ranges: map.ranges,
            partitions: vec![pinfo],
            warnings: map.warnings,
        };
    }

    let mut parts: Vec<(u32, u64, u64)> = layout
        .regions
        .iter()
        .filter_map(|r| {
            let num = match r.origin {
                Origin::Gpt(n) | Origin::Mbr(n) => n,
                _ => return None,
            };
            let lo = r.start.min(total);
            let hi = r.start.saturating_add(r.len).min(total);
            (lo < hi).then_some((num, lo, hi))
        })
        .collect();
    parts.sort_by_key(|p| (p.1, p.2, p.0));

    let mut all_ranges = Vec::new();
    let mut part_infos = Vec::new();
    let mut warnings = Vec::new();

    // Detect overlapping partition entries and mark them conservatively for full copy.
    let mut overlaps = vec![false; parts.len()];
    for i in 0..parts.len() {
        for j in (i + 1)..parts.len() {
            if parts[j].1 < parts[i].2 {
                overlaps[i] = true;
                overlaps[j] = true;
            }
        }
    }

    // Preserve every byte outside partition spans verbatim (MBR, GPT headers/tables, boot gaps,
    // unpartitioned metadata regions, and backup GPT).
    let mut cursor = 0u64;
    for &(num, lo, hi) in &parts {
        if lo > cursor {
            all_ranges.push(ByteRange {
                offset: cursor,
                length: lo - cursor,
            });
        }
        cursor = cursor.max(hi);
        let _ = num;
    }
    if cursor < total {
        all_ranges.push(ByteRange {
            offset: cursor,
            length: total - cursor,
        });
    }

    for (idx, &(num, lo, hi)) in parts.iter().enumerate() {
        let len = hi - lo;
        let map = if overlaps[idx] {
            fallback_map(
                "unknown",
                lo,
                len,
                format!("partition {num} overlaps another entry; copying verbatim"),
            )
        } else {
            allocated_ranges(reader, lo, len)
        };
        for w in &map.warnings {
            warnings.push(format!("{w} (partition {num})"));
        }
        all_ranges.extend(map.ranges.iter().cloned());
        part_infos.push(PartitionMapInfo {
            partition: Some(num),
            filesystem: map.filesystem,
            offset: lo,
            length: len,
            allocated_bytes: map.allocated_bytes,
            skipped_free_bytes: map.skipped_free_bytes,
            exact_bitmap: map.exact_bitmap,
            warnings: map.warnings,
        });
    }

    let merged = merge_and_clamp(all_ranges, 0, total);
    let allocated_bytes = sum_ranges(&merged).min(total);
    let skipped_free_bytes = total.saturating_sub(allocated_bytes);
    let savings_ratio = if total > 0 {
        skipped_free_bytes as f64 / total as f64
    } else {
        0.0
    };
    DiskSmartMap {
        logical_bytes: total,
        allocated_bytes,
        skipped_free_bytes,
        savings_ratio,
        ranges: merged,
        partitions: part_infos,
        warnings,
    }
}

/// Fill `buf` representing `[pos, pos + buf.len())` by reading ONLY bytes intersecting `ranges`
/// (which must be sorted and non-overlapping) and zero-filling all unallocated gaps without
/// issuing disk reads for them.
pub(crate) fn read_smart_chunk(
    reader: &mut BlockReader,
    ranges: &[ByteRange],
    pos: u64,
    buf: &mut [u8],
) -> Result<()> {
    buf.fill(0);
    if buf.is_empty() || ranges.is_empty() {
        return Ok(());
    }
    let end = pos.saturating_add(buf.len() as u64);
    let start_idx = ranges.partition_point(|r| r.offset.saturating_add(r.length) <= pos);
    for r in &ranges[start_idx..] {
        if r.offset >= end {
            break;
        }
        let r_end = r.offset.saturating_add(r.length);
        let lo = pos.max(r.offset);
        let hi = end.min(r_end);
        if lo < hi {
            let dst_off = (lo - pos) as usize;
            let take = (hi - lo) as usize;
            reader.read(lo, &mut buf[dst_off..dst_off + take])?;
        }
    }
    Ok(())
}

/// Read smart-filtered bytes over `[base, base + len)` shifted to 0-based `rel_pos` inside `buf`.
fn read_smart_slice(
    reader: &mut BlockReader,
    ranges: &[ByteRange],
    base: u64,
    rel_pos: u64,
    buf: &mut [u8],
) -> Result<()> {
    read_smart_chunk(reader, ranges, base.saturating_add(rel_pos), buf)
}

/// Clip a disk-wide range list to a `[lo, hi)` window and shift offsets down by `base`.
fn full_ranges(total: u64) -> Vec<ByteRange> {
    if total == 0 {
        Vec::new()
    } else {
        vec![ByteRange {
            offset: 0,
            length: total,
        }]
    }
}

fn read_source_table(reader: &BlockReader) -> Result<PartTable> {
    let disk_size = reader.length;
    let reported_sector = reader.sector_size();
    let sizes: Vec<u32> = match reported_sector {
        4096 => vec![4096, 512],
        _ => vec![512, 4096],
    };
    let read_at = |offset: u64, buf: &mut [u8]| reader.read_shared(offset, buf);
    part::read_table(&read_at, disk_size, &sizes, reported_sector)
}

fn regenerate_gpt_guids(g: &mut gpt::GptState) {
    let old_disk = g.disk_guid;
    let mut next_disk = gpt::random_v4_guid();
    while next_disk == old_disk {
        next_disk = gpt::random_v4_guid();
    }
    g.disk_guid = next_disk;
    for entry in &mut g.entries {
        let old_u = entry.unique_guid;
        let mut next_u = gpt::random_v4_guid();
        while next_u == old_u {
            next_u = gpt::random_v4_guid();
        }
        entry.unique_guid = next_u;
    }
}

fn stage_partition_to_temp(
    reader: &mut BlockReader,
    ranges: &[ByteRange],
    start: u64,
    len: u64,
    dir: &Path,
) -> Result<tempfile::NamedTempFile> {
    let mut temp = tempfile::NamedTempFile::new_in(dir)?;
    temp.as_file().set_len(len)?;
    let mut buf = vec![0u8; COPY_CHUNK];
    let mut pos = 0u64;
    while pos < len {
        let take = (len - pos).min(buf.len() as u64) as usize;
        read_smart_slice(reader, ranges, start, pos, &mut buf[..take])?;
        if buf[..take].iter().any(|&b| b != 0) {
            temp.seek(SeekFrom::Start(pos))?;
            temp.write_all(&buf[..take])?;
        }
        pos += take as u64;
    }
    temp.as_file().sync_all()?;
    Ok(temp)
}

fn hash_target_span(reader: &BlockReader, start: u64, len: u64) -> Result<String> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; COPY_CHUNK];
    let mut pos = 0u64;
    while pos < len {
        let take = (len - pos).min(buf.len() as u64) as usize;
        reader.read_shared(start + pos, &mut buf[..take])?;
        hasher.update(&buf[..take]);
        pos += take as u64;
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn hash_smart_span(
    reader: &mut BlockReader,
    ranges: &[ByteRange],
    start: u64,
    len: u64,
) -> Result<String> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; COPY_CHUNK];
    let mut pos = 0u64;
    while pos < len {
        let take = (len - pos).min(buf.len() as u64) as usize;
        read_smart_slice(reader, ranges, start, pos, &mut buf[..take])?;
        hasher.update(&buf[..take]);
        pos += take as u64;
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn write_window_to_dst(
    dst: &mut File,
    reader: &mut BlockReader,
    ranges: &[ByteRange],
    start: u64,
    len: u64,
    is_block: bool,
    smart: bool,
) -> Result<u64> {
    let mut buf = vec![0u8; COPY_CHUNK];
    let mut pos = 0u64;
    let mut written_bytes = 0u64;
    while pos < len {
        let take = (len - pos).min(buf.len() as u64) as usize;
        let slice = &mut buf[..take];
        read_smart_slice(reader, ranges, start, pos, slice)?;
        let write_it = is_block || !smart || slice.iter().any(|&b| b != 0);
        if write_it {
            dst.seek(SeekFrom::Start(start + pos))?;
            dst.write_all(slice)?;
            written_bytes = written_bytes.saturating_add(take as u64);
        }
        pos += take as u64;
    }
    Ok(written_bytes)
}

fn copy_file_to_dst(
    dst: &mut File,
    src_file: &mut File,
    src_len: u64,
    dst_start: u64,
    is_block: bool,
    skip_zero_chunks: bool,
) -> Result<u64> {
    src_file.seek(SeekFrom::Start(0))?;
    let mut buf = vec![0u8; COPY_CHUNK];
    let mut pos = 0u64;
    let mut written_bytes = 0u64;
    while pos < src_len {
        let take = (src_len - pos).min(buf.len() as u64) as usize;
        src_file.read_exact(&mut buf[..take])?;
        let write_it = is_block || !skip_zero_chunks || buf[..take].iter().any(|&b| b != 0);
        if write_it {
            dst.seek(SeekFrom::Start(dst_start + pos))?;
            dst.write_all(&buf[..take])?;
            written_bytes = written_bytes.saturating_add(take as u64);
        }
        pos += take as u64;
    }
    Ok(written_bytes)
}

fn zero_range(dst: &mut File, start: u64, len: u64) -> Result<()> {
    if len == 0 {
        return Ok(());
    }
    let zeros = vec![0u8; COPY_CHUNK.min(len as usize)];
    dst.seek(SeekFrom::Start(start))?;
    let mut rem = len;
    while rem > 0 {
        let take = rem.min(zeros.len() as u64) as usize;
        dst.write_all(&zeros[..take])?;
        rem -= take as u64;
    }
    Ok(())
}

fn align_len_for_fs(fs_name: Option<&str>, max_len: u64, sector_size: u64) -> u64 {
    if matches!(fs_name, Some("hfs+" | "hfsx")) {
        max_len - (max_len % 4096)
    } else {
        max_len - (max_len % sector_size)
    }
}

fn table_summary_json(table: &PartTable) -> serde_json::Value {
    let sec = table.sector_size();
    let (first_u, last_u) = table.usable_lba_range();
    let disk_guid = match table {
        PartTable::Gpt(g) => Some(gpt::format_guid(&g.disk_guid)),
        _ => None,
    };
    let parts: Vec<serde_json::Value> = table
        .entries()
        .iter()
        .map(|e| {
            serde_json::json!({
                "number": e.number,
                "start_lba": e.start_lba,
                "end_lba": e.end_lba,
                "offset_bytes": e.start_byte(sec),
                "size_bytes": e.len_bytes(sec),
                "type": e.type_display(table.scheme()),
                "unique_guid": (table.scheme() == Some(Scheme::Gpt)).then(|| gpt::format_guid(&e.unique_guid)),
                "name": e.name,
            })
        })
        .collect();
    serde_json::json!({
        "scheme": table.scheme_name(),
        "sector_size": sec,
        "disk_size": table.disk_size(),
        "disk_guid": disk_guid,
        "first_usable_lba": first_u,
        "last_usable_lba": last_u,
        "partitions": parts,
    })
}

fn target_usable_range(table: &PartTable, target_size: u64) -> Result<(u64, u64)> {
    let sec = u64::from(table.sector_size().max(512));
    let total_sectors = target_size / sec;
    match table {
        PartTable::Empty { .. } => {
            if total_sectors == 0 {
                return Err(Error::Output(
                    "INSUFFICIENT_SPACE: target is smaller than one sector".into(),
                ));
            }
            Ok((0, total_sectors - 1))
        }
        PartTable::Gpt(g) => {
            let t_secs = gpt::table_sectors(g.entry_count, g.entry_size, g.sector_size)?;
            let min_sectors = 2 + t_secs * 2 + 2;
            if total_sectors < min_sectors {
                return Err(Error::Output(format!(
                    "INSUFFICIENT_SPACE: target ({target_size} bytes) is too small for GPT headers (need at least {} bytes)",
                    min_sectors * sec
                )));
            }
            Ok((2 + t_secs, total_sectors - 2 - t_secs))
        }
        PartTable::Mbr(_) => {
            if total_sectors < 2 {
                return Err(Error::Output(
                    "INSUFFICIENT_SPACE: target is too small for MBR".into(),
                ));
            }
            let last = part::mbr::last_usable_lba(target_size, table.sector_size());
            Ok((1, last))
        }
    }
}

#[derive(Clone)]
enum ResizeAction {
    None,
    GrowLast {
        part_num: u32,
        start_byte: u64,
        old_len: u64,
        new_len: u64,
        plan: ResizePlan,
    },
    ShrinkLast {
        part_num: u32,
        start_byte: u64,
        old_len: u64,
        new_len: u64,
        plan: ResizePlan,
    },
    GrowWhole {
        old_len: u64,
        new_len: u64,
        plan: ResizePlan,
    },
    ShrinkWhole {
        old_len: u64,
        new_len: u64,
        plan: ResizePlan,
    },
}

/// Dispatch `necrofs clone`.
pub(crate) fn run(opts: CloneArgs, output: Output) -> Result<()> {
    // Unconditionally refuse clone in --agent mode (exit 22, HUMAN_REQUIRED).
    if output.agent {
        return Err(Error::AgentOverride);
    }
    let json = opts.json;
    clone_report(opts)?.emit(json, output)
}

/// Plan or carry out a clone and return what `necrofs clone` reports, without printing anything.
/// The caller refuses agents. Writing still needs both write options, exactly as on the command line.
pub(crate) fn clone_report(opts: CloneArgs) -> Result<img_mod::Created> {
    let write_requested =
        !opts.dry_run && (opts.allow_write || opts.i_understand_this_erases.is_some());
    if write_requested {
        if !opts.allow_write {
            return Err(Error::Live(
                "cloning requires BOTH --allow-write and --i-understand-this-erases <EXACT_TARGET>. Omit them for a --dry-run."
                    .into(),
            ));
        }
        match opts.i_understand_this_erases.as_deref() {
            Some(exact) if exact == opts.target.as_path() => {}
            _ => {
                return Err(Error::Live(format!(
                    "cloning requires --i-understand-this-erases {} matching --target verbatim.",
                    opts.target.display()
                )));
            }
        }
    }
    let do_write = !opts.dry_run
        && opts.allow_write
        && opts.i_understand_this_erases.as_deref() == Some(opts.target.as_path());

    // Open and guard source strictly read-only.
    let (src, mut reader) = crate::disk::Selection::open_all(&opts.source)?;
    src.access()?;
    let source_size = reader.length;
    if source_size == 0 {
        return Err(Error::Invalid("source disk or image is empty".into()));
    }
    let container_source = reader.container_format().map(str::to_owned);
    let mut warnings: Vec<String> = reader.container_warnings().to_vec();
    warnings.extend(src.warnings());

    // Validate and resolve destination target.
    if crate::disk::remote::is_remote_url(&opts.target) {
        return Err(Error::RemoteReadOnly(format!(
            "REMOTE_SOURCE_READONLY: clone --target {} is a remote HTTP/HTTPS URL; remote sources are strictly read-only",
            opts.target.display()
        )));
    }
    let target_meta = fs::symlink_metadata(&opts.target)
        .map_err(|e| Error::Output(format!("target {} unavailable: {e}", opts.target.display())))?;
    if target_meta.file_type().is_symlink() {
        return Err(Error::Output(format!(
            "target {} must not be a symlink",
            opts.target.display()
        )));
    }
    let is_block = img_mod::is_block_device(&target_meta);
    if !is_block && !target_meta.is_file() {
        return Err(Error::Output(format!(
            "target {} must be an existing block device or pre-sized regular file",
            opts.target.display()
        )));
    }
    if !is_block {
        part::refuse_readonly_container(&opts.target)?;
    }

    let (target_src, target_size) = if is_block {
        let tgt = src.guard_block(&opts.target)?;
        img_mod::refuse_system_disk(&tgt.path)?;
        let cap = img_mod::block_capacity(&tgt)?;
        (tgt, cap)
    } else {
        let tgt = Source::resolve(&opts.target)?;
        if src.same_storage(&tgt) {
            return Err(Error::Output(
                "target cannot be the same file or device as --source".into(),
            ));
        }
        src.assert_not_on_source(&opts.target)?;
        if tgt.mounted() || tgt.access()? != Access::Unmounted {
            return Err(Error::Live(format!(
                "target {} is currently mounted or loop-attached and cannot be overwritten",
                opts.target.display()
            )));
        }
        (tgt, target_meta.len())
    };
    if target_size == 0 {
        return Err(Error::Output(
            "INSUFFICIENT_SPACE: target capacity is 0 bytes".into(),
        ));
    }

    let before_table = read_source_table(&reader)?;
    let sec = u64::from(before_table.sector_size().max(512));
    let whole_disk = before_table.scheme().is_some();

    let smart_map = if opts.smart {
        let m = allocated_ranges_for_disk(&reader, whole_disk);
        warnings.extend(m.warnings.iter().cloned());
        Some(m)
    } else {
        None
    };
    let copy_ranges: Vec<ByteRange> = smart_map
        .as_ref()
        .map_or_else(|| full_ranges(source_size), |m| m.ranges.clone());
    let allocated_bytes = smart_map
        .as_ref()
        .map_or(source_size, |m| m.allocated_bytes);
    let skipped_free_bytes = smart_map.as_ref().map_or(0, |m| m.skipped_free_bytes);
    let savings_ratio = smart_map.as_ref().map_or(0.0, |m| m.savings_ratio);

    let (target_first_usable, target_last_usable) =
        target_usable_range(&before_table, target_size)?;
    let mut after_table = before_table.clone();
    match &mut after_table {
        PartTable::Gpt(g) => {
            g.disk_size = target_size;
            g.first_usable_lba = target_first_usable;
            g.last_usable_lba = target_last_usable;
            g.primary_ok = true;
            g.backup_ok = true;
            g.protective_mbr_ok = true;
            g.copies_differ = false;
            g.backup_lba_stale = false;
            if opts.new_uuids {
                regenerate_gpt_guids(g);
            }
        }
        PartTable::Mbr(m) => {
            m.disk_size = target_size;
        }
        PartTable::Empty { disk_size, .. } => {
            *disk_size = target_size;
        }
    }

    let parent = target_src
        .path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let staging_dir = if !is_block && parent.is_dir() {
        parent.to_path_buf()
    } else {
        std::env::temp_dir()
    };

    // Helper: run read-only `part_resize::plan_resize` even when source is a virtual container.
    let plan_on_source =
        |reader: &mut BlockReader, offset: u64, cur_len: u64, new_len: u64| -> Result<ResizePlan> {
            if container_source.is_none() {
                part_resize::plan_resize_internal(&src.path, offset, cur_len, new_len)
            } else {
                let tmp = stage_partition_to_temp(
                    reader,
                    &full_ranges(source_size),
                    offset,
                    cur_len,
                    &staging_dir,
                )?;
                part_resize::plan_resize_internal(tmp.path(), 0, cur_len, new_len)
            }
        };

    let mut resize_action = ResizeAction::None;
    let mut old_backup_clear: Option<(u64, u64)> = None;
    if let PartTable::Gpt(g) = &before_table
        && target_size != source_size
    {
        let t_secs = gpt::table_sectors(g.entry_count, g.entry_size, g.sector_size)?;
        let old_last_lba = (source_size / sec).saturating_sub(1);
        let old_bkp_start_lba = old_last_lba.saturating_sub(t_secs);
        if target_size > source_size && old_bkp_start_lba < old_last_lba {
            old_backup_clear = Some((old_bkp_start_lba * sec, (t_secs + 1) * sec));
        }
    }

    if target_size < source_size {
        if !opts.auto_shrink {
            return Err(Error::Output(format!(
                "INSUFFICIENT_SPACE: target ({target_size} bytes) is smaller than source ({source_size} bytes). Pass --auto-shrink to shrink the last partition if used data fits."
            )));
        }
        match before_table.scheme() {
            None => {
                let fs_name = part_resize::detect_fs_head(&{
                    let mut h = vec![0u8; source_size.min(8192) as usize];
                    reader.read_shared(0, &mut h)?;
                    h
                });
                let new_len = align_len_for_fs(fs_name.as_deref(), target_size, sec);
                let plan = plan_on_source(&mut reader, 0, source_size, new_len)?;
                resize_action = ResizeAction::ShrinkWhole {
                    old_len: source_size,
                    new_len,
                    plan,
                };
            }
            Some(_) => {
                let last_entry = before_table
                    .entries()
                    .iter()
                    .max_by_key(|e| e.end_lba)
                    .cloned();
                if let Some(last) = last_entry {
                    for e in before_table.entries() {
                        if e.number != last.number
                            && (e.start_lba < target_first_usable || e.end_lba > target_last_usable)
                        {
                            return Err(Error::Output(format!(
                                "INSUFFICIENT_SPACE: partition {} (LBA {}..={}) cannot fit inside target usable range [{}..={}]",
                                e.number,
                                e.start_lba,
                                e.end_lba,
                                target_first_usable,
                                target_last_usable
                            )));
                        }
                    }
                    if last.start_lba > target_last_usable {
                        return Err(Error::Output(format!(
                            "INSUFFICIENT_SPACE: partition {} starts at LBA {}, past target usable end LBA {target_last_usable}",
                            last.number, last.start_lba
                        )));
                    }
                    if last.end_lba > target_last_usable {
                        let start_byte = last.start_byte(before_table.sector_size());
                        let old_len = last.len_bytes(before_table.sector_size());
                        let max_new_len = (target_last_usable - last.start_lba + 1) * sec;
                        let fs_name = {
                            let mut h = vec![0u8; old_len.min(8192) as usize];
                            reader.read_shared(start_byte, &mut h)?;
                            part_resize::detect_fs_head(&h)
                        };
                        let new_len = align_len_for_fs(fs_name.as_deref(), max_new_len, sec);
                        if new_len < sec {
                            return Err(Error::Output(
                                "INSUFFICIENT_SPACE: remaining space for last partition is too small"
                                    .into(),
                            ));
                        }
                        let plan = plan_on_source(&mut reader, start_byte, old_len, new_len)?;
                        let new_end_lba = last.start_lba + (new_len / sec) - 1;
                        if let Some(entries) = after_table.entries_mut()
                            && let Some(slot) = entries.iter_mut().find(|e| e.number == last.number)
                        {
                            slot.end_lba = new_end_lba;
                        }
                        resize_action = ResizeAction::ShrinkLast {
                            part_num: last.number,
                            start_byte,
                            old_len,
                            new_len,
                            plan,
                        };
                    }
                }
            }
        }
    } else if target_size > source_size && opts.auto_expand {
        match before_table.scheme() {
            None => {
                let fs_name = {
                    let mut h = vec![0u8; source_size.min(8192) as usize];
                    reader.read_shared(0, &mut h)?;
                    part_resize::detect_fs_head(&h)
                };
                let new_len = align_len_for_fs(fs_name.as_deref(), target_size, sec);
                if new_len > source_size {
                    match plan_on_source(&mut reader, 0, source_size, new_len) {
                        Ok(plan) => {
                            resize_action = ResizeAction::GrowWhole {
                                old_len: source_size,
                                new_len,
                                plan,
                            };
                        }
                        Err(e) => warnings.push(format!("AUTO_EXPAND_SKIPPED: {e}")),
                    }
                }
            }
            Some(_) => {
                if let Some(last) = before_table
                    .entries()
                    .iter()
                    .max_by_key(|e| e.end_lba)
                    .cloned()
                    && target_last_usable > last.end_lba
                {
                    let start_byte = last.start_byte(before_table.sector_size());
                    let old_len = last.len_bytes(before_table.sector_size());
                    let max_new_len = (target_last_usable - last.start_lba + 1) * sec;
                    let fs_name = {
                        let mut h = vec![0u8; old_len.min(8192) as usize];
                        reader.read_shared(start_byte, &mut h)?;
                        part_resize::detect_fs_head(&h)
                    };
                    let new_len = align_len_for_fs(fs_name.as_deref(), max_new_len, sec);
                    if new_len > old_len {
                        match plan_on_source(&mut reader, start_byte, old_len, new_len) {
                            Ok(plan) => {
                                let new_end_lba = last.start_lba + (new_len / sec) - 1;
                                if let Some(entries) = after_table.entries_mut()
                                    && let Some(slot) =
                                        entries.iter_mut().find(|e| e.number == last.number)
                                {
                                    slot.end_lba = new_end_lba;
                                }
                                resize_action = ResizeAction::GrowLast {
                                    part_num: last.number,
                                    start_byte,
                                    old_len,
                                    new_len,
                                    plan,
                                };
                            }
                            Err(e) => warnings.push(format!("AUTO_EXPAND_SKIPPED: {e}")),
                        }
                    }
                }
            }
        }
    }

    let resize_plan_json = match &resize_action {
        ResizeAction::None => None,
        ResizeAction::GrowLast { plan, .. }
        | ResizeAction::ShrinkLast { plan, .. }
        | ResizeAction::GrowWhole { plan, .. }
        | ResizeAction::ShrinkWhole { plan, .. } => Some(serde_json::to_value(plan)?),
    };
    let table_writes = if after_table.scheme().is_some() {
        after_table.encode_writes()?
    } else {
        Vec::new()
    };
    let backup_gpt_relocated =
        matches!(before_table, PartTable::Gpt(_)) && target_size != source_size;
    let verify = !opts.no_verify;

    if !do_write {
        let report = serde_json::json!({
            "mode": "dry_run",
            "written": false,
            "bytes_written": 0u64,
            "source": src.path.to_string_lossy(),
            "target": target_src.path.to_string_lossy(),
            "target_kind": target_src.kind,
            "container_source": container_source,
            "source_size_bytes": source_size,
            "target_size_bytes": target_size,
            "smart": opts.smart,
            "logical_bytes": source_size,
            "allocated_bytes": allocated_bytes,
            "skipped_free_bytes": skipped_free_bytes,
            "savings_ratio": savings_ratio,
            "auto_expand": opts.auto_expand,
            "auto_shrink": opts.auto_shrink,
            "new_uuids": opts.new_uuids,
            "backup_gpt_relocated": backup_gpt_relocated,
            "verify": verify,
            "kernel_notified": false,
            "source_modified": false,
            "before": table_summary_json(&before_table),
            "after": table_summary_json(&after_table),
            "resize_plan": resize_plan_json,
            "partitions": smart_map.as_ref().map(|m| &m.partitions),
            "warnings": warnings,
            "notice": DISK_ONLY_NOTICE_EN,
        });
        let mut lines = vec![format!(
            "Dry run: would clone {} ({source_size} bytes) -> {} ({target_size} bytes, smart={}, allocated={allocated_bytes}, skipped_free={skipped_free_bytes})",
            src.path.display(),
            target_src.path.display(),
            opts.smart,
        )];
        if let Some(rp) = &resize_plan_json {
            lines.push(format!(
                "Planned resize: {} {} ({} -> {} bytes)",
                rp["filesystem"].as_str().unwrap_or("?"),
                rp["direction"].as_str().unwrap_or("?"),
                rp["current_bytes"].as_u64().unwrap_or(0),
                rp["target_bytes"].as_u64().unwrap_or(0),
            ));
        }
        lines.push(format!(
            "No bytes were written. Pass --allow-write --i-understand-this-erases {} to clone.",
            opts.target.display()
        ));
        return Ok(img_mod::Created { report, lines });
    }

    // Re-check source and target identity right before opening target read-write.
    src.recheck()?;
    src.access()?;
    if is_block {
        let fresh_tgt = src.guard_block(&opts.target)?;
        if !fresh_tgt.same_storage(&target_src) || fresh_tgt.path != target_src.path {
            return Err(Error::Output(
                "target block device changed before clone".into(),
            ));
        }
        img_mod::refuse_system_disk(&fresh_tgt.path)?;
    } else if target_src.mounted() || target_src.access()? != Access::Unmounted {
        return Err(Error::Live(
            "target became mounted before clone write".into(),
        ));
    }

    // Compute pre-write hashes of any unmodified partitions so post-write read-back verifies them.
    let resized_part_num = match &resize_action {
        ResizeAction::GrowLast { part_num, .. } | ResizeAction::ShrinkLast { part_num, .. } => {
            Some(*part_num)
        }
        _ => None,
    };
    let mut part_hashes: Vec<(u32, u64, u64, String)> = Vec::new();
    let unmodified_whole = matches!(resize_action, ResizeAction::None)
        && target_size == source_size
        && !(opts.new_uuids && matches!(before_table, PartTable::Gpt(_)));
    let expected_whole_sha256 = if verify && unmodified_whole {
        Some(hash_smart_span(&mut reader, &copy_ranges, 0, source_size)?)
    } else {
        None
    };
    if verify && !unmodified_whole && before_table.scheme().is_some() {
        for e in before_table.entries() {
            if Some(e.number) == resized_part_num {
                continue;
            }
            let p_start = e.start_byte(before_table.sector_size());
            let p_len = e.len_bytes(before_table.sector_size());
            let h = hash_smart_span(&mut reader, &copy_ranges, p_start, p_len)?;
            part_hashes.push((e.number, p_start, p_len, h));
        }
    }

    // If shrinking, stage and shrink inside a temporary file FIRST (never touching --source or --target on error!).
    let staged_shrunk = match &resize_action {
        ResizeAction::ShrinkLast {
            start_byte,
            old_len,
            new_len,
            ..
        } => {
            if !is_block && output::available_bytes(&staging_dir)? < *old_len {
                return Err(Error::Output(format!(
                    "INSUFFICIENT_SPACE: need {old_len} bytes of staging space in {}",
                    staging_dir.display()
                )));
            }
            let tmp = stage_partition_to_temp(
                &mut reader,
                &copy_ranges,
                *start_byte,
                *old_len,
                &staging_dir,
            )?;
            part_resize::apply_resize(tmp.path(), 0, *old_len, *new_len)?;
            Some((tmp, *start_byte, *new_len))
        }
        ResizeAction::ShrinkWhole {
            old_len, new_len, ..
        } => {
            if !is_block && output::available_bytes(&staging_dir)? < *old_len {
                return Err(Error::Output(format!(
                    "INSUFFICIENT_SPACE: need {old_len} bytes of staging space in {}",
                    staging_dir.display()
                )));
            }
            let tmp =
                stage_partition_to_temp(&mut reader, &copy_ranges, 0, *old_len, &staging_dir)?;
            part_resize::apply_resize(tmp.path(), 0, *old_len, *new_len)?;
            Some((tmp, 0, *new_len))
        }
        _ => None,
    };

    let mut dst_file = img_mod::open_target_write(&target_src.path, is_block)?;
    let opened_meta = dst_file.metadata()?;
    img_mod::verify_target_identity(&target_src, &opened_meta, is_block)?;
    let opened_size = if is_block {
        dst_file.seek(SeekFrom::End(0))?
    } else {
        opened_meta.len()
    };
    if opened_size != target_size {
        return Err(Error::Output(
            "target capacity changed before cloning".into(),
        ));
    }

    // For regular files, reset to an all-zero sparse file of exact target_size so skipped
    // unallocated free clusters are guaranteed zero even if the target file previously held garbage.
    if !is_block {
        dst_file.set_len(0)?;
        dst_file.set_len(target_size)?;
    }

    let mut bytes_written = 0u64;
    if let Some((mut tmp, part_start, shrunk_len)) = staged_shrunk {
        // Copy everything before the shrunk partition (MBR/GPT gap + earlier partitions).
        if part_start > 0 {
            bytes_written = bytes_written.saturating_add(write_window_to_dst(
                &mut dst_file,
                &mut reader,
                &copy_ranges,
                0,
                part_start,
                is_block,
                opts.smart,
            )?);
        }
        // Copy the cleanly shrunk partition from staging onto target.
        bytes_written = bytes_written.saturating_add(copy_file_to_dst(
            &mut dst_file,
            tmp.as_file_mut(),
            shrunk_len,
            part_start,
            is_block,
            opts.smart,
        )?);
        // Zero any trailing gap between shrunk partition end and target end (for block devices).
        let after_end = part_start.saturating_add(shrunk_len);
        if is_block && after_end < target_size {
            zero_range(&mut dst_file, after_end, target_size - after_end)?;
        }
        drop(tmp);
    } else {
        let copy_len = source_size.min(target_size);
        bytes_written = bytes_written.saturating_add(write_window_to_dst(
            &mut dst_file,
            &mut reader,
            &copy_ranges,
            0,
            copy_len,
            is_block,
            opts.smart,
        )?);
        if is_block && copy_len < target_size {
            zero_range(&mut dst_file, copy_len, target_size - copy_len)?;
        }
    }

    // Clear stale old backup GPT sectors when target grew larger than source.
    if let Some((clear_off, clear_len)) = old_backup_clear {
        // Never overwrite any partition data range.
        let safe_end = after_table
            .entries()
            .iter()
            .filter(|e| {
                e.start_byte(after_table.sector_size()) < clear_off + clear_len
                    && e.start_byte(after_table.sector_size())
                        + e.len_bytes(after_table.sector_size())
                        > clear_off
            })
            .map(|e| e.start_byte(after_table.sector_size()))
            .min();
        if safe_end.is_none() {
            zero_range(&mut dst_file, clear_off, clear_len)?;
        }
    }

    // Strict ordering for grow: write updated partition table (expanded end LBA + Backup GPT +
    // optional new GUIDs) and sync_all() BEFORE growing filesystem!
    for w in &table_writes {
        dst_file.seek(SeekFrom::Start(w.offset))?;
        dst_file.write_all(&w.bytes)?;
        bytes_written = bytes_written.saturating_add(w.bytes.len() as u64);
    }
    dst_file.sync_all()?;
    img_mod::flush_block_cache(&dst_file, is_block)?;
    drop(dst_file);

    // Apply grow resize after the expanded partition table is synced to disk.
    match &resize_action {
        ResizeAction::GrowLast {
            start_byte,
            old_len,
            new_len,
            ..
        } => {
            part_resize::apply_resize(&target_src.path, *start_byte, *old_len, *new_len)?;
        }
        ResizeAction::GrowWhole {
            old_len, new_len, ..
        } => {
            part_resize::apply_resize(&target_src.path, 0, *old_len, *new_len)?;
        }
        _ => {}
    }

    src.recheck()?;

    // Read-back verification (unless --no-verify).
    let verified_sha256 = if verify {
        let check_meta = fs::metadata(&target_src.path)?;
        let check_reader = BlockReader::open_raw(&target_src.path, &check_meta)?;
        if let Some(expected) = &expected_whole_sha256 {
            let actual = hash_target_span(&check_reader, 0, source_size)?;
            if &actual != expected {
                return Err(Error::Invalid(format!(
                    "post-clone SHA-256 verification failed: expected {expected}, read back {actual}"
                )));
            }
            Some(actual)
        } else {
            for (pnum, p_start, p_len, expected) in &part_hashes {
                let actual = hash_target_span(&check_reader, *p_start, *p_len)?;
                if &actual != expected {
                    return Err(Error::Invalid(format!(
                        "post-clone verification failed for partition {pnum}: expected {expected}, read back {actual}"
                    )));
                }
            }
            if before_table.scheme().is_some() {
                let reread = read_source_table(&check_reader)?;
                match (&before_table, &reread) {
                    (PartTable::Gpt(old_g), PartTable::Gpt(new_g)) => {
                        if !new_g.primary_ok
                            || !new_g.backup_ok
                            || !new_g.protective_mbr_ok
                            || new_g.copies_differ
                            || new_g.backup_lba_stale
                        {
                            return Err(Error::Invalid(
                                "post-clone GPT read-back validation failed".into(),
                            ));
                        }
                        if opts.new_uuids && new_g.disk_guid == old_g.disk_guid {
                            return Err(Error::Invalid(
                                "post-clone --new-uuids check failed: disk GUID unchanged".into(),
                            ));
                        }
                    }
                    (PartTable::Mbr(_), PartTable::Mbr(_)) => {}
                    _ => {
                        return Err(Error::Invalid(
                            "post-clone partition table scheme mismatch".into(),
                        ));
                    }
                }
            }
            Some(hash_target_span(&check_reader, 0, target_size)?)
        }
    } else {
        None
    };

    let report = serde_json::json!({
        "mode": "cloned",
        "written": true,
        "bytes_written": bytes_written,
        "source": src.path.to_string_lossy(),
        "target": target_src.path.to_string_lossy(),
        "target_kind": target_src.kind,
        "container_source": container_source,
        "source_size_bytes": source_size,
        "target_size_bytes": target_size,
        "smart": opts.smart,
        "logical_bytes": source_size,
        "allocated_bytes": allocated_bytes,
        "skipped_free_bytes": skipped_free_bytes,
        "savings_ratio": savings_ratio,
        "auto_expand": opts.auto_expand,
        "auto_shrink": opts.auto_shrink,
        "new_uuids": opts.new_uuids,
        "backup_gpt_relocated": backup_gpt_relocated,
        "verified": verify,
        "verified_sha256": verified_sha256,
        "kernel_notified": false,
        "source_modified": false,
        "before": table_summary_json(&before_table),
        "after": table_summary_json(&after_table),
        "resize_plan": resize_plan_json,
        "partitions": smart_map.as_ref().map(|m| &m.partitions),
        "warnings": warnings,
        "notice": DISK_ONLY_NOTICE_EN,
    });
    let mut lines = vec![format!(
        "Cloned {} ({source_size} bytes) -> {} ({target_size} bytes, smart={}, skipped_free={skipped_free_bytes}, verified={})",
        src.path.display(),
        target_src.path.display(),
        opts.smart,
        if verify { "yes" } else { "skipped" },
    )];
    if let Some(sha) = verified_sha256 {
        lines.push(format!("Verified SHA-256: {sha}"));
    }
    lines.push(DISK_ONLY_NOTICE_EN.to_owned());
    Ok(img_mod::Created { report, lines })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safety::guard::Source;

    #[test]
    fn merge_and_clamp_handles_overlap_and_bounds() {
        let out = merge_and_clamp(
            vec![
                ByteRange {
                    offset: 10,
                    length: 10,
                },
                ByteRange {
                    offset: 18,
                    length: 12,
                },
                ByteRange {
                    offset: 0,
                    length: 6,
                },
                ByteRange {
                    offset: 30,
                    length: 5,
                },
                ByteRange {
                    offset: 50,
                    length: 100,
                },
            ],
            4,
            60,
        );
        assert_eq!(
            out,
            vec![
                ByteRange {
                    offset: 4,
                    length: 2,
                },
                ByteRange {
                    offset: 10,
                    length: 25,
                },
                ByteRange {
                    offset: 50,
                    length: 10,
                },
            ]
        );
    }

    #[test]
    fn unknown_and_zero_len_honestly_fall_back() {
        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("rand.bin");
        fs::write(&img, vec![0xa5u8; 64 * 1024]).unwrap();
        let src = Source::resolve(&img).unwrap();
        let reader = BlockReader::open_raw(&src.path, src.local_metadata().unwrap()).unwrap();
        let m = allocated_ranges(&reader, 0, reader.length);
        assert!(!m.exact_bitmap);
        assert_eq!(m.allocated_bytes, reader.length);
        assert_eq!(m.skipped_free_bytes, 0);
        assert!(
            m.warnings
                .iter()
                .any(|w| w.starts_with("BITMAP_UNAVAILABLE_FULL_COPY")),
            "{:?}",
            m.warnings
        );
    }

    #[test]
    fn read_smart_chunk_zeroes_gaps_without_reading_them() {
        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("disk.bin");
        let mut data = vec![0xeeu8; 16384];
        data[4096..8192].fill(0x42);
        fs::write(&img, &data).unwrap();
        let src = Source::resolve(&img).unwrap();
        let mut reader = BlockReader::open_raw(&src.path, src.local_metadata().unwrap()).unwrap();
        let ranges = vec![ByteRange {
            offset: 4096,
            length: 4096,
        }];
        let mut out = vec![0xffu8; 16384];
        read_smart_chunk(&mut reader, &ranges, 0, &mut out).unwrap();
        assert!(out[..4096].iter().all(|&b| b == 0));
        assert!(out[4096..8192].iter().all(|&b| b == 0x42));
        assert!(out[8192..].iter().all(|&b| b == 0));
    }
}
