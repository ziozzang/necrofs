//! Public OpenZFS on-disk layout constants, structure parsers, and block decompression.
//!
//! Reference: public OpenZFS On-Disk Format specification (`openzfs.github.io`).

use super::invalid;
use crate::{disk::container::forensic_codecs, error::Result};
use flate2::read::ZlibDecoder;
use std::io::Read;

pub(crate) const VDEV_LABEL_SIZE: u64 = 256 * 1024;
pub(crate) const VDEV_LABEL_ALIGN: u64 = 256 * 1024;
pub(crate) const VDEV_LABEL_NV_OFF: u64 = 0x4000;
pub(crate) const VDEV_LABEL_NV_SIZE: usize = 112 * 1024;
pub(crate) const VDEV_LABEL_UB_OFF: u64 = 0x20000;
pub(crate) const VDEV_LABEL_UB_SIZE: usize = 128 * 1024;
/// Start of allocated data space (after L0 + L1 + 3.5 MiB bootblock area).
pub(crate) const VDEV_BOOT_END_OFF: u64 = 4 * 1024 * 1024;

pub(crate) const UBERBLOCK_MAGIC: u64 = 0x00BA_B10C;
pub(crate) const ZIO_ECK_MAGIC: u64 = 0x0210_DA7A_B10C_7A11;

pub(crate) const ZIO_CHECKSUM_OFF: u8 = 2;
pub(crate) const ZIO_CHECKSUM_FLETCHER_4: u8 = 7;
pub(crate) const ZIO_CHECKSUM_SHA256: u8 = 8;

pub(crate) const ZIO_COMPRESS_OFF: u8 = 2;
pub(crate) const ZIO_COMPRESS_EMPTY: u8 = 4;
pub(crate) const ZIO_COMPRESS_GZIP_1: u8 = 5;
pub(crate) const ZIO_COMPRESS_GZIP_9: u8 = 13;
pub(crate) const ZIO_COMPRESS_LZ4: u8 = 15;
pub(crate) const ZIO_COMPRESS_ZSTD: u8 = 16;

pub(crate) const DMU_OST_META: u64 = 1;
pub(crate) const DMU_OST_ZFS: u64 = 2;

pub(crate) const DMU_OT_DSL_DIR: u8 = 12;
pub(crate) const DMU_OT_DSL_DATASET: u8 = 16;
pub(crate) const DMU_OT_ZNODE: u8 = 17;
pub(crate) const DMU_OT_PLAIN_FILE_CONTENTS: u8 = 19;
pub(crate) const DMU_OT_DIRECTORY_CONTENTS: u8 = 20;
pub(crate) const DMU_OT_SA: u8 = 44;

pub(crate) const DNODE_SIZE: usize = 512;
pub(crate) const BLKPTR_SIZE: usize = 128;
pub(crate) const OBJSET_PHYS_SIZE: usize = 2048;

pub(crate) const ZBT_HEADER: u64 = (1u64 << 63) | 1;
pub(crate) const ZBT_MICRO: u64 = (1u64 << 63) | 3;
pub(crate) const ZBT_LEAF: u64 = 1u64 << 63;

pub(crate) const ZAP_HEADER_MAGIC: u64 = 0x0002_F52A_B2AB;
pub(crate) const ZAP_LEAF_MAGIC: u32 = 0x02AB_1EAF;
pub(crate) const SA_MAGIC: u32 = 0x002F_505A;

pub(crate) const DT_DIR: u8 = 4;
pub(crate) const DT_REG: u8 = 8;
pub(crate) const DT_LNK: u8 = 10;

pub(crate) const MAX_BLOCK_BYTES: usize = 16 * 1024 * 1024;

/// Return offsets of vdev labels L0, L1, L2, L3 inside a device/image of size `media_len`.
pub(crate) fn label_offsets(media_len: u64) -> Vec<u64> {
    let mut out = Vec::new();
    if media_len >= VDEV_LABEL_SIZE {
        out.push(0);
    }
    if media_len >= 2 * VDEV_LABEL_SIZE {
        out.push(VDEV_LABEL_SIZE);
    }
    let aligned = media_len & !(VDEV_LABEL_ALIGN - 1);
    if aligned >= 4 * VDEV_LABEL_SIZE {
        out.push(aligned - 2 * VDEV_LABEL_SIZE);
        out.push(aligned - VDEV_LABEL_SIZE);
    }
    out
}

pub(crate) fn u16_end(b: &[u8], at: usize, le: bool) -> Option<u16> {
    let s = b.get(at..at + 2)?;
    let arr = [s[0], s[1]];
    Some(if le {
        u16::from_le_bytes(arr)
    } else {
        u16::from_be_bytes(arr)
    })
}

pub(crate) fn u32_end(b: &[u8], at: usize, le: bool) -> Option<u32> {
    let s = b.get(at..at + 4)?;
    let arr = [s[0], s[1], s[2], s[3]];
    Some(if le {
        u32::from_le_bytes(arr)
    } else {
        u32::from_be_bytes(arr)
    })
}

pub(crate) fn u64_end(b: &[u8], at: usize, le: bool) -> Option<u64> {
    let s = b.get(at..at + 8)?;
    let arr = [s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]];
    Some(if le {
        u64::from_le_bytes(arr)
    } else {
        u64::from_be_bytes(arr)
    })
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Dva {
    pub vdev: u32,
    pub grid: u8,
    pub asize: u64,
    pub offset: u64,
    pub gang: bool,
}

impl Dva {
    pub(crate) fn parse(b: &[u8], le: bool) -> Option<Self> {
        let w0 = u64_end(b, 0, le)?;
        let w1 = u64_end(b, 8, le)?;
        Some(Self {
            vdev: (w0 >> 32) as u32,
            grid: ((w0 >> 24) & 0xFF) as u8,
            asize: (w0 & 0x00FF_FFFF) * 512,
            offset: (w1 & 0x7FFF_FFFF_FFFF_FFFF) * 512,
            gang: (w1 >> 63) != 0,
        })
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.asize == 0 && self.offset == 0 && self.vdev == 0
    }

    /// Physical byte offset from the start of the vdev image.
    pub(crate) fn physical_offset(&self) -> Option<u64> {
        VDEV_BOOT_END_OFF.checked_add(self.offset)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Blkptr {
    pub dvas: [Dva; 3],
    pub lsize: u64,
    pub psize: u64,
    pub comp: u8,
    pub encrypted: bool,
    pub cksum_algo: u8,
    pub obj_type: u8,
    pub level: u8,
    pub dedup: bool,
    pub embedded: bool,
    pub little_endian: bool,
    pub birth_txg: u64,
    pub fill: u64,
    pub cksum: [u64; 4],
}

impl Blkptr {
    pub(crate) fn parse(b: &[u8], parent_le: bool) -> Option<Self> {
        if b.len() < BLKPTR_SIZE {
            return None;
        }
        let prop = u64_end(b, 0x30, parent_le)?;
        let le = ((prop >> 63) != 0) || (prop == 0 && parent_le);
        let dvas = [
            Dva::parse(&b[0..16], parent_le)?,
            Dva::parse(&b[16..32], parent_le)?,
            Dva::parse(&b[32..48], parent_le)?,
        ];
        let lsize = ((prop & 0xFFFF) + 1) * 512;
        let psize = (((prop >> 16) & 0xFFFF) + 1) * 512;
        let comp = ((prop >> 32) & 0x7F) as u8;
        let encrypted = ((prop >> 39) & 1) != 0;
        let cksum_algo = ((prop >> 40) & 0xFF) as u8;
        let obj_type = ((prop >> 48) & 0xFF) as u8;
        let level = ((prop >> 56) & 0x1F) as u8;
        let dedup = ((prop >> 61) & 1) != 0;
        let embedded = ((prop >> 62) & 1) != 0;
        let birth_txg = u64_end(b, 0x50, parent_le)?;
        let fill = u64_end(b, 0x58, parent_le)?;
        let cksum = [
            u64_end(b, 0x60, parent_le)?,
            u64_end(b, 0x68, parent_le)?,
            u64_end(b, 0x70, parent_le)?,
            u64_end(b, 0x78, parent_le)?,
        ];
        Some(Self {
            dvas,
            lsize,
            psize,
            comp,
            encrypted,
            cksum_algo,
            obj_type,
            level,
            dedup,
            embedded,
            little_endian: le,
            birth_txg,
            fill,
            cksum,
        })
    }

    pub(crate) fn is_hole(&self) -> bool {
        !self.embedded && self.dvas.iter().all(Dva::is_empty)
    }

    pub(crate) fn codec_name(&self) -> Option<&'static str> {
        match self.comp {
            ZIO_COMPRESS_GZIP_1..=ZIO_COMPRESS_GZIP_9 => Some("gzip"),
            ZIO_COMPRESS_LZ4 => Some("lz4"),
            ZIO_COMPRESS_ZSTD => Some("zstd"),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Uberblock {
    pub label_index: usize,
    pub vdev_offset: u64,
    pub little_endian: bool,
    pub version: u64,
    pub txg: u64,
    pub timestamp: u64,
    pub rootbp: Blkptr,
    pub checksum_ok: bool,
}

impl Uberblock {
    pub(crate) fn parse(slot: &[u8], label_index: usize, vdev_offset: u64) -> Option<Self> {
        if slot.len() < 1024 {
            return None;
        }
        let m_le = u64::from_le_bytes(slot[0..8].try_into().ok()?);
        let m_be = u64::from_be_bytes(slot[0..8].try_into().ok()?);
        let le = if m_le == UBERBLOCK_MAGIC {
            true
        } else if m_be == UBERBLOCK_MAGIC {
            false
        } else {
            return None;
        };
        let version = u64_end(slot, 0x08, le)?;
        let txg = u64_end(slot, 0x10, le)?;
        let timestamp = u64_end(slot, 0x20, le)?;
        let rootbp = Blkptr::parse(&slot[0x28..0xA8], le)?;
        let checksum_ok = super::checksum::verify_eck(slot, vdev_offset, le)
            == super::checksum::ChecksumStatus::Ok;
        Some(Self {
            label_index,
            vdev_offset,
            little_endian: le,
            version,
            txg,
            timestamp,
            rootbp,
            checksum_ok,
        })
    }
}

#[derive(Clone, Debug)]
pub(crate) struct DnodePhys {
    pub obj_type: u8,
    pub indblkshift: u8,
    pub nlevels: u8,
    pub bonus_type: u8,
    pub datablksz: u64,
    pub maxblkid: u64,
    pub blkptrs: Vec<Blkptr>,
    pub bonus: Vec<u8>,
}

impl DnodePhys {
    pub(crate) fn parse(b: &[u8], le: bool) -> Option<Self> {
        if b.len() < DNODE_SIZE {
            return None;
        }
        let obj_type = b[0x00];
        if obj_type == 0 {
            return None;
        }
        let indblkshift = b[0x01];
        let nlevels = b[0x02];
        let nblkptr = b[0x03].min(3);
        let bonus_type = b[0x04];
        let datablksz = u64::from(u16_end(b, 0x08, le)?) * 512;
        let bonus_len = u16_end(b, 0x0A, le)?;
        let maxblkid = u64_end(b, 0x10, le)?;
        let mut blkptrs = Vec::with_capacity(nblkptr as usize);
        for i in 0..nblkptr as usize {
            let off = 0x40 + i * BLKPTR_SIZE;
            if off + BLKPTR_SIZE > b.len() {
                break;
            }
            blkptrs.push(Blkptr::parse(&b[off..off + BLKPTR_SIZE], le)?);
        }
        let bonus_off = 0x40 + (nblkptr as usize) * BLKPTR_SIZE;
        let bonus_end = bonus_off.saturating_add(bonus_len as usize).min(b.len());
        let bonus = if bonus_off < bonus_end {
            b[bonus_off..bonus_end].to_vec()
        } else {
            Vec::new()
        };
        Some(Self {
            obj_type,
            indblkshift,
            nlevels,
            bonus_type,
            datablksz,
            maxblkid,
            blkptrs,
            bonus,
        })
    }
}

#[derive(Clone, Debug)]
pub(crate) struct DslDirPhys {
    pub head_dataset_obj: u64,
    pub child_dir_zapobj: u64,
    pub props_zapobj: u64,
}

impl DslDirPhys {
    pub(crate) fn parse(bonus: &[u8], le: bool) -> Option<Self> {
        if bonus.len() < 0x58 {
            return None;
        }
        Some(Self {
            head_dataset_obj: u64_end(bonus, 0x08, le)?,
            child_dir_zapobj: u64_end(bonus, 0x20, le)?,
            props_zapobj: u64_end(bonus, 0x50, le)?,
        })
    }
}

#[derive(Clone, Debug)]
pub(crate) struct DslDatasetPhys {
    pub prev_snap_obj: u64,
    pub snapnames_zapobj: u64,
    pub creation_time: u64,
    pub creation_txg: u64,
    pub flags: u64,
    pub bp: Blkptr,
}

impl DslDatasetPhys {
    pub(crate) fn parse(bonus: &[u8], le: bool) -> Option<Self> {
        if bonus.len() < 0x100 {
            return None;
        }
        Some(Self {
            prev_snap_obj: u64_end(bonus, 0x08, le)?,
            snapnames_zapobj: u64_end(bonus, 0x20, le)?,
            creation_time: u64_end(bonus, 0x30, le)?,
            creation_txg: u64_end(bonus, 0x38, le)?,
            flags: u64_end(bonus, 0x70, le)?,
            bp: Blkptr::parse(&bonus[0x80..0x100], le)?,
        })
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct ZnodeMeta {
    pub atime: i64,
    pub mtime: i64,
    pub ctime: i64,
    pub crtime: i64,
    pub generation: u64,
    pub mode: u64,
    pub size: u64,
    pub uid: u32,
    pub gid: u32,
}

impl ZnodeMeta {
    /// Parse legacy `znode_phys_t` (`DMU_OT_ZNODE = 17`) bonus buffer.
    pub(crate) fn parse_znode(bonus: &[u8], le: bool) -> Option<Self> {
        if bonus.len() < 0x90 {
            return None;
        }
        Some(Self {
            atime: u64_end(bonus, 0x00, le)? as i64,
            mtime: u64_end(bonus, 0x10, le)? as i64,
            ctime: u64_end(bonus, 0x20, le)? as i64,
            crtime: u64_end(bonus, 0x30, le)? as i64,
            generation: u64_end(bonus, 0x40, le)?,
            mode: u64_end(bonus, 0x48, le)?,
            size: u64_end(bonus, 0x50, le)?,
            uid: u64_end(bonus, 0x80, le)? as u32,
            gid: u64_end(bonus, 0x88, le)? as u32,
        })
    }

    /// Parse OpenZFS System Attributes (`DMU_OT_SA = 44`) bonus buffer using optional layout maps.
    pub(crate) fn parse_sa(
        bonus: &[u8],
        le: bool,
        layouts: &std::collections::BTreeMap<u16, Vec<u16>>,
        attr_lens: &std::collections::BTreeMap<u16, usize>,
    ) -> Option<Self> {
        if bonus.len() < 8 {
            return None;
        }
        let magic = u32_end(bonus, 0, le)?;
        if magic != SA_MAGIC {
            return None;
        }
        let layout_info = u16_end(bonus, 4, le)?;
        let layout_id = layout_info & 0x03FF;
        let hdr_size = usize::from((layout_info >> 10) & 0x003F) * 8;
        let start = if hdr_size >= 8 { hdr_size } else { 8 };
        if start > bonus.len() {
            return None;
        }
        let default_layout: &[u16] = &[5, 6, 7, 8, 9, 11, 12, 13, 0, 1, 2, 3, 4];
        let attr_order: &[u16] = layouts
            .get(&layout_id)
            .map(Vec::as_slice)
            .unwrap_or(default_layout);
        let mut meta = Self::default();
        let mut pos = start;
        let mut var_idx = 0usize;
        for &attr_id in attr_order {
            let fixed_len = attr_lens.get(&attr_id).copied().unwrap_or(match attr_id {
                0..=3 => 16,
                4..=14 => 8,
                _ => 0,
            });
            let len = if fixed_len > 0 {
                fixed_len
            } else {
                let len_off = 8 + var_idx * 2;
                var_idx += 1;
                match u16_end(bonus, len_off, le) {
                    Some(n) => usize::from(n),
                    None => break,
                }
            };
            let Some(end) = pos.checked_add(len).filter(|&e| e <= bonus.len()) else {
                break;
            };
            let field = &bonus[pos..end];
            pos = end;
            match attr_id {
                0 if field.len() >= 8 => meta.atime = u64_end(field, 0, le)? as i64,
                1 if field.len() >= 8 => meta.mtime = u64_end(field, 0, le)? as i64,
                2 if field.len() >= 8 => meta.ctime = u64_end(field, 0, le)? as i64,
                3 if field.len() >= 8 => meta.crtime = u64_end(field, 0, le)? as i64,
                4 if field.len() >= 8 => meta.generation = u64_end(field, 0, le)?,
                5 if field.len() >= 8 => meta.mode = u64_end(field, 0, le)?,
                6 if field.len() >= 8 => meta.size = u64_end(field, 0, le)?,
                12 if field.len() >= 8 => meta.uid = u64_end(field, 0, le)? as u32,
                13 if field.len() >= 8 => meta.gid = u64_end(field, 0, le)? as u32,
                _ => {}
            }
        }
        Some(meta)
    }
}

/// Decompress one OpenZFS physical block according to `comp` into `lsize` bytes.
pub(crate) fn decompress_block(comp: u8, raw: &[u8], lsize: usize) -> Result<Vec<u8>> {
    if lsize > MAX_BLOCK_BYTES {
        return Err(invalid(format!(
            "ZFS block lsize {lsize} exceeds safety bound {MAX_BLOCK_BYTES}"
        )));
    }
    match comp {
        0 | 1 | ZIO_COMPRESS_OFF => {
            if raw.len() < lsize {
                let mut out = raw.to_vec();
                out.resize(lsize, 0);
                Ok(out)
            } else {
                Ok(raw[..lsize].to_vec())
            }
        }
        ZIO_COMPRESS_EMPTY => Ok(vec![0u8; lsize]),
        ZIO_COMPRESS_GZIP_1..=ZIO_COMPRESS_GZIP_9 => {
            let mut dec = ZlibDecoder::new(raw).take(lsize as u64 + 1);
            let mut out = Vec::with_capacity(lsize.min(1024 * 1024));
            dec.read_to_end(&mut out)
                .map_err(|e| invalid(format!("ZFS gzip/zlib decode failed: {e}")))?;
            if out.len() > lsize {
                return Err(invalid("ZFS gzip/zlib output exceeds lsize"));
            }
            out.resize(lsize, 0);
            Ok(out)
        }
        ZIO_COMPRESS_LZ4 => {
            if raw.len() < 4 {
                return Err(invalid("ZFS LZ4 block missing 4-byte length prefix"));
            }
            let csize = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
            let end = 4usize
                .checked_add(csize)
                .filter(|&e| e <= raw.len())
                .ok_or_else(|| invalid("ZFS LZ4 compressed length exceeds psize"))?;
            let out = forensic_codecs::lz4_decompress_bounded(&raw[4..end], lsize)
                .map_err(|e| invalid(format!("ZFS LZ4 decode failed: {e}")))?;
            let mut res = out;
            if res.len() < lsize {
                res.resize(lsize, 0);
            }
            Ok(res)
        }
        ZIO_COMPRESS_ZSTD => {
            if raw.len() < 8 {
                return Err(invalid("ZFS zstd block missing 8-byte header"));
            }
            let csize = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
            let end = 8usize
                .checked_add(csize)
                .filter(|&e| e <= raw.len())
                .ok_or_else(|| invalid("ZFS zstd compressed length exceeds psize"))?;
            let mut dec = zstd::stream::read::Decoder::new(&raw[8..end])
                .map_err(|e| invalid(format!("ZFS zstd init failed: {e}")))?
                .take(lsize as u64 + 1);
            let mut out = Vec::with_capacity(lsize.min(1024 * 1024));
            dec.read_to_end(&mut out)
                .map_err(|e| invalid(format!("ZFS zstd decode failed: {e}")))?;
            if out.len() > lsize {
                return Err(invalid("ZFS zstd output exceeds lsize"));
            }
            out.resize(lsize, 0);
            Ok(out)
        }
        other => Err(invalid(format!(
            "unsupported ZFS compression algorithm {other}"
        ))),
    }
}
