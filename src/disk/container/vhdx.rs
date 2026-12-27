//! Microsoft VHDX (`[MS-VHDX]`) read-only adapter (Fixed and Dynamic).
//!
//! Layout reference: Microsoft Open Specifications `[MS-VHDX]` Virtual Hard Disk v2.
//! All integer fields are little-endian. Headers and region tables are validated with
//! CRC-32C (Castagnoli). Differencing images and images with pending log replay are
//! refused honestly.

use super::{
    MAX_BLOCK_BYTES, MAX_TABLE_BYTES, MAX_VIRTUAL_BYTES, err_invalid, invalid_data, le16, le32,
    le64, read_bounded, valid_pow2,
};
use crate::{error::Result, safety::reader::Backing as Input};
use std::io;

const SIG_HEAD: &[u8] = b"head";
const SIG_REGI: &[u8] = b"regi";
const SIG_META: &[u8] = b"metadata";

const HEADER1_OFF: u64 = 0x1_0000;
const HEADER2_OFF: u64 = 0x2_0000;
const HEADER_LEN: usize = 4096;

const REGION1_OFF: u64 = 0x3_0000;
const REGION2_OFF: u64 = 0x4_0000;
const REGION_LEN: usize = 65536;

const MIB: u64 = 1 << 20;
const MAX_META_BYTES: u64 = 1 << 20;
const MAX_REGION_ENTRIES: u32 = 2047;
const MAX_META_ENTRIES: u16 = 2047;

// Mixed-endian Microsoft GUID encodings.
const GUID_BAT: [u8; 16] = [
    0x66, 0x77, 0xc2, 0x2d, 0x23, 0xf6, 0x00, 0x42, 0x9d, 0x64, 0x11, 0x5e, 0x9b, 0xfd, 0x4a, 0x08,
];
const GUID_METADATA: [u8; 16] = [
    0x06, 0xa2, 0x7c, 0x8b, 0x90, 0x47, 0x9a, 0x4b, 0xb8, 0xfe, 0x57, 0x5f, 0x05, 0x0f, 0x88, 0x6e,
];
const GUID_FILE_PARAMS: [u8; 16] = [
    0x37, 0x67, 0xa1, 0xca, 0x36, 0xfa, 0x43, 0x4d, 0xb3, 0xb6, 0x33, 0xf0, 0xaa, 0x44, 0xe7, 0x6b,
];
const GUID_VIRTUAL_SIZE: [u8; 16] = [
    0x24, 0x42, 0xa5, 0x2f, 0x1b, 0xcd, 0x76, 0x48, 0xb2, 0x11, 0x5d, 0xbe, 0xd8, 0x3b, 0xf4, 0xb8,
];
const GUID_LOGICAL_SECTOR: [u8; 16] = [
    0x1d, 0xbf, 0x41, 0x81, 0x6f, 0xa9, 0x09, 0x47, 0xba, 0x47, 0xf2, 0x33, 0xa8, 0xfa, 0xab, 0x5f,
];
// [MS-VHDX] 2.6.2.4 Page 83 Data: BECA12AB-B2E6-4523-93EF-C309E000C746 (16-byte unique ID).
const GUID_PAGE83_DATA: [u8; 16] = [
    0xab, 0x12, 0xca, 0xbe, 0xe6, 0xb2, 0x23, 0x45, 0x93, 0xef, 0xc3, 0x09, 0xe0, 0x00, 0xc7, 0x46,
];

const PARAM_FIXED: u32 = 0x01;
const PARAM_HAS_PARENT: u32 = 0x02;

const BAT_NOT_PRESENT: u64 = 0;
const BAT_UNDEFINED: u64 = 1;
const BAT_ZERO: u64 = 2;
const BAT_UNMAPPED: u64 = 3;
const BAT_FULLY_PRESENT: u64 = 6;
const BAT_PARTIALLY_PRESENT: u64 = 7;

pub(crate) struct Vhdx {
    raw_len: u64,
    virtual_size: u64,
    block_size: u64,
    chunk_ratio: u64,
    fixed: bool,
    bat_offset: u64,
    bat_entries: u64,
    warnings: Vec<String>,
}

impl Vhdx {
    pub(crate) fn format(&self) -> &'static str {
        if self.fixed {
            "vhdx-fixed"
        } else {
            "vhdx-dynamic"
        }
    }

    pub(crate) fn virtual_size(&self) -> u64 {
        self.virtual_size
    }

    pub(crate) fn warnings(&self) -> &[String] {
        &self.warnings
    }

    pub(crate) fn read_at(&self, file: &Input, offset: u64, out: &mut [u8]) -> io::Result<()> {
        let mut pos = offset;
        let mut rest = out;
        while !rest.is_empty() {
            let block_idx = pos / self.block_size;
            let in_block = pos % self.block_size;
            let take = (self.block_size - in_block).min(rest.len() as u64) as usize;
            let (dst, next) = rest.split_at_mut(take);

            let bat_idx = block_idx
                .checked_add(block_idx / self.chunk_ratio)
                .ok_or_else(|| invalid_data("VHDX BAT index overflow"))?;
            if bat_idx >= self.bat_entries {
                return Err(invalid_data("VHDX BAT index out of bounds"));
            }
            let entry_off = self
                .bat_offset
                .checked_add(
                    bat_idx
                        .checked_mul(8)
                        .ok_or_else(|| invalid_data("VHDX BAT entry offset overflow"))?,
                )
                .ok_or_else(|| invalid_data("VHDX BAT entry offset overflow"))?;
            let raw_entry = read_bounded(file, self.raw_len, entry_off, 8)?;
            let entry = le64(&raw_entry, 0).ok_or_else(|| invalid_data("short VHDX BAT entry"))?;
            let state = entry & 0x07;
            match state {
                BAT_NOT_PRESENT | BAT_UNDEFINED | BAT_ZERO | BAT_UNMAPPED => dst.fill(0),
                BAT_FULLY_PRESENT => {
                    let file_block = entry & !0xF_FFFFu64;
                    let end = file_block
                        .checked_add(self.block_size)
                        .ok_or_else(|| invalid_data("VHDX payload block overflow"))?;
                    if file_block < MIB || end > self.raw_len {
                        return Err(invalid_data("VHDX payload block lies outside file"));
                    }
                    let src_off = file_block
                        .checked_add(in_block)
                        .ok_or_else(|| invalid_data("VHDX read offset overflow"))?;
                    file.read_exact_at(dst, src_off)?;
                }
                BAT_PARTIALLY_PRESENT => {
                    return Err(invalid_data(
                        "VHDX partially-present block requires a parent backing file",
                    ));
                }
                other => {
                    return Err(invalid_data(format!("invalid VHDX BAT state {other}")));
                }
            }
            pos += take as u64;
            rest = next;
        }
        Ok(())
    }
}

fn crc32c_zeroed(buf: &[u8], skip_offset: usize) -> u32 {
    let mut crc = crc32c::crc32c(&buf[..skip_offset]);
    crc = crc32c::crc32c_append(crc, &[0u8; 4]);
    crc32c::crc32c_append(crc, &buf[skip_offset + 4..])
}

struct ActiveHeader {
    seq: u64,
    log_guid: [u8; 16],
}

fn parse_header(buf: &[u8]) -> Option<ActiveHeader> {
    if buf.len() != HEADER_LEN || !buf.starts_with(SIG_HEAD) {
        return None;
    }
    let stored = le32(buf, 0x04)?;
    if crc32c_zeroed(buf, 0x04) != stored {
        return None;
    }
    let log_version = le16(buf, 0x40)?;
    let version = le16(buf, 0x42)?;
    if log_version != 0 || version != 1 {
        return None;
    }
    let seq = le64(buf, 0x08)?;
    let log_guid: [u8; 16] = *buf.get(0x30..)?.first_chunk()?;
    Some(ActiveHeader { seq, log_guid })
}

struct Regions {
    bat: (u64, u64),
    metadata: (u64, u64),
}

fn parse_region_table(buf: &[u8], raw_len: u64) -> Result<Regions> {
    if buf.len() != REGION_LEN || !buf.starts_with(SIG_REGI) {
        return Err(err_invalid("invalid VHDX region table signature"));
    }
    let stored = le32(buf, 0x04).ok_or_else(|| err_invalid("short VHDX region checksum"))?;
    if crc32c_zeroed(buf, 0x04) != stored {
        return Err(err_invalid("VHDX region table CRC-32C mismatch"));
    }
    let count = le32(buf, 0x08).ok_or_else(|| err_invalid("short VHDX region count"))?;
    if count > MAX_REGION_ENTRIES {
        return Err(err_invalid("VHDX region entry count exceeds spec limit"));
    }
    let mut bat = None;
    let mut metadata = None;
    for i in 0..count as usize {
        let base = 0x10 + i * 32;
        let guid: [u8; 16] = *buf
            .get(base..)
            .and_then(|s| s.first_chunk())
            .ok_or_else(|| err_invalid("truncated VHDX region entry"))?;
        let offset = le64(buf, base + 0x10).ok_or_else(|| err_invalid("short region offset"))?;
        let length =
            u64::from(le32(buf, base + 0x18).ok_or_else(|| err_invalid("short region length"))?);
        let required = le32(buf, base + 0x1C).ok_or_else(|| err_invalid("short region flags"))?;
        let end = offset
            .checked_add(length)
            .ok_or_else(|| err_invalid("VHDX region end overflow"))?;
        if offset < MIB || !offset.is_multiple_of(MIB) || end > raw_len || length == 0 {
            return Err(err_invalid("VHDX region lies outside file bounds"));
        }
        if guid == GUID_BAT {
            bat = Some((offset, length));
        } else if guid == GUID_METADATA {
            metadata = Some((offset, length));
        } else if required & 1 != 0 {
            return Err(err_invalid("VHDX requires an unsupported region type"));
        }
    }
    Ok(Regions {
        bat: bat.ok_or_else(|| err_invalid("VHDX missing BAT region"))?,
        metadata: metadata.ok_or_else(|| err_invalid("VHDX missing metadata region"))?,
    })
}

/// Parse a VHDX file starting with `"vhdxfile"`.
pub(crate) fn open(file: &Input, raw_len: u64) -> Result<Vhdx> {
    if raw_len < REGION2_OFF + REGION_LEN as u64 {
        return Err(err_invalid("VHDX file truncated before region tables"));
    }
    let h1 = parse_header(&read_bounded(file, raw_len, HEADER1_OFF, HEADER_LEN)?);
    let h2 = parse_header(&read_bounded(file, raw_len, HEADER2_OFF, HEADER_LEN)?);
    let active = match (h1, h2) {
        (Some(a), Some(b)) => {
            if b.seq > a.seq {
                b
            } else {
                a
            }
        }
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => return Err(err_invalid("no valid VHDX header passed CRC-32C check")),
    };
    if active.log_guid != [0u8; 16] {
        return Err(err_invalid(
            "VHDX has a non-zero LogGuid indicating pending log replay, which is not supported",
        ));
    }

    let r1 = read_bounded(file, raw_len, REGION1_OFF, REGION_LEN)?;
    let r2 = read_bounded(file, raw_len, REGION2_OFF, REGION_LEN)?;
    let regions = parse_region_table(&r1, raw_len).or_else(|_| parse_region_table(&r2, raw_len))?;

    let meta_len = regions.metadata.1.min(MAX_META_BYTES) as usize;
    let meta = read_bounded(file, raw_len, regions.metadata.0, meta_len)?;
    if !meta.starts_with(SIG_META) {
        return Err(err_invalid("invalid VHDX metadata signature"));
    }
    let entry_count = le16(&meta, 0x0A).ok_or_else(|| err_invalid("short VHDX metadata count"))?;
    if entry_count > MAX_META_ENTRIES {
        return Err(err_invalid("VHDX metadata entry count exceeds limit"));
    }
    let table_end = 0x20usize
        .checked_add(usize::from(entry_count) * 32)
        .ok_or_else(|| err_invalid("VHDX metadata table overflow"))?;
    if table_end > meta.len() {
        return Err(err_invalid("VHDX metadata table truncated"));
    }

    let mut block_size = None;
    let mut param_flags = 0u32;
    let mut virtual_size = None;
    let mut logical_sector = None;

    for i in 0..usize::from(entry_count) {
        let base = 0x20 + i * 32;
        let guid: [u8; 16] = *meta
            .get(base..)
            .and_then(|s| s.first_chunk())
            .ok_or_else(|| err_invalid("truncated VHDX metadata entry"))?;
        let off =
            le32(&meta, base + 0x10).ok_or_else(|| err_invalid("short meta offset"))? as usize;
        let len =
            le32(&meta, base + 0x14).ok_or_else(|| err_invalid("short meta length"))? as usize;
        let flags = le32(&meta, base + 0x18).ok_or_else(|| err_invalid("short meta flags"))?;
        let end = off
            .checked_add(len)
            .ok_or_else(|| err_invalid("VHDX metadata item overflow"))?;
        let item = meta
            .get(off..end)
            .ok_or_else(|| err_invalid("VHDX metadata item extends past region"))?;
        if guid == GUID_FILE_PARAMS {
            block_size = Some(u64::from(
                le32(item, 0).ok_or_else(|| err_invalid("short VHDX block size"))?,
            ));
            param_flags = le32(item, 4).ok_or_else(|| err_invalid("short VHDX param flags"))?;
        } else if guid == GUID_VIRTUAL_SIZE {
            virtual_size =
                Some(le64(item, 0).ok_or_else(|| err_invalid("short VHDX virtual size"))?);
        } else if guid == GUID_LOGICAL_SECTOR {
            logical_sector = Some(u64::from(
                le32(item, 0).ok_or_else(|| err_invalid("short VHDX sector size"))?,
            ));
        } else if guid == GUID_PAGE83_DATA {
            if len != 16 {
                return Err(err_invalid("invalid VHDX Page 83 Data metadata length"));
            }
        } else if flags & 0x04 != 0 {
            // IsRequired flag on an unknown metadata item other than PhysicalSectorSize.
            const GUID_PHYSICAL_SECTOR: [u8; 16] = [
                0xc7, 0x48, 0xa3, 0xcd, 0x5d, 0x44, 0x71, 0x44, 0x9c, 0xc9, 0xe9, 0x88, 0x52, 0x51,
                0xc5, 0x56,
            ];
            if guid != GUID_PHYSICAL_SECTOR {
                return Err(err_invalid("VHDX requires an unsupported metadata item"));
            }
        }
    }

    if param_flags & PARAM_HAS_PARENT != 0 {
        return Err(err_invalid(
            "VHDX differencing image requires a parent backing file, which is not supported",
        ));
    }
    let block_size =
        block_size.ok_or_else(|| err_invalid("VHDX missing file parameters metadata"))?;
    let virtual_size =
        virtual_size.ok_or_else(|| err_invalid("VHDX missing virtual disk size metadata"))?;
    let logical_sector =
        logical_sector.ok_or_else(|| err_invalid("VHDX missing logical sector size metadata"))?;
    if !valid_pow2(block_size, MIB, MAX_BLOCK_BYTES) {
        return Err(err_invalid(format!("invalid VHDX block size {block_size}")));
    }
    if !matches!(logical_sector, 512 | 4096) {
        return Err(err_invalid(format!(
            "unsupported VHDX logical sector size {logical_sector}"
        )));
    }
    if virtual_size == 0 || virtual_size > MAX_VIRTUAL_BYTES {
        return Err(err_invalid(format!(
            "invalid VHDX virtual disk size {virtual_size}"
        )));
    }
    let chunk_ratio = ((1u64 << 23) * logical_sector) / block_size;
    if chunk_ratio == 0 {
        return Err(err_invalid("invalid VHDX chunk ratio"));
    }
    let payload_blocks = virtual_size.div_ceil(block_size);
    let bat_needed = payload_blocks
        .checked_add((payload_blocks - 1) / chunk_ratio)
        .ok_or_else(|| err_invalid("VHDX BAT count overflow"))?;
    let bat_bytes_needed = bat_needed
        .checked_mul(8)
        .ok_or_else(|| err_invalid("VHDX BAT byte size overflow"))?;
    if bat_bytes_needed > MAX_TABLE_BYTES || bat_bytes_needed > regions.bat.1 {
        return Err(err_invalid("VHDX BAT region smaller than required entries"));
    }

    Ok(Vhdx {
        raw_len,
        virtual_size,
        block_size,
        chunk_ratio,
        fixed: param_flags & PARAM_FIXED != 0,
        bat_offset: regions.bat.0,
        bat_entries: regions.bat.1 / 8,
        warnings: Vec::new(),
    })
}
