//! Microsoft Virtual Hard Disk (VHD) v1 read-only adapter (Fixed and Dynamic).
//!
//! Layout reference: Microsoft *Virtual Hard Disk Image Format Specification* v1.0.
//! All integer fields are big-endian. Differencing VHDs (type 4) are refused honestly.

use super::{
    MAX_BLOCK_BYTES, MAX_TABLE_BYTES, MAX_VIRTUAL_BYTES, SECTOR, be32, be64, err_invalid,
    invalid_data, read_bounded, valid_pow2, vhd_checksum,
};
use crate::{
    error::Result,
    safety::platform::{Input, ReadOnlyInput},
};
use std::{io, sync::Mutex};

const COOKIE_FOOTER: &[u8] = b"conectix";
const COOKIE_DYNAMIC: &[u8] = b"cxsparse";
const FOOTER_SIZE: u64 = 512;
const DYNAMIC_HEADER_SIZE: usize = 1024;
const UNALLOCATED: u32 = 0xFFFF_FFFF;

const DISK_TYPE_FIXED: u32 = 2;
const DISK_TYPE_DYNAMIC: u32 = 3;
const DISK_TYPE_DIFFERENCING: u32 = 4;

enum Kind {
    Fixed,
    Dynamic {
        block_size: u64,
        bitmap_bytes: u64,
        bat: Vec<u32>,
        /// Single-entry cache for the most recently read block sector bitmap.
        bitmap_cache: Mutex<Option<(u32, Vec<u8>)>>,
    },
}

pub(crate) struct Vhd {
    raw_len: u64,
    data_limit: u64,
    virtual_size: u64,
    kind: Kind,
}

impl Vhd {
    pub(crate) fn format(&self) -> &'static str {
        match self.kind {
            Kind::Fixed => "vhd-fixed",
            Kind::Dynamic { .. } => "vhd-dynamic",
        }
    }

    pub(crate) fn virtual_size(&self) -> u64 {
        self.virtual_size
    }

    pub(crate) fn read_at(&self, file: &Input, offset: u64, out: &mut [u8]) -> io::Result<()> {
        match &self.kind {
            Kind::Fixed => {
                let end = offset
                    .checked_add(out.len() as u64)
                    .ok_or_else(|| invalid_data("VHD read offset overflow"))?;
                if end > self.data_limit {
                    return Err(invalid_data("VHD fixed read extends into footer"));
                }
                file.read_exact_at(out, offset)
            }
            Kind::Dynamic {
                block_size,
                bitmap_bytes,
                bat,
                bitmap_cache,
            } => {
                let mut pos = offset;
                let mut rest = out;
                while !rest.is_empty() {
                    let block_idx = (pos / block_size) as usize;
                    let in_block = pos % block_size;
                    let take = (block_size - in_block).min(rest.len() as u64) as usize;
                    let (dst, next) = rest.split_at_mut(take);
                    let entry = *bat.get(block_idx).unwrap_or(&UNALLOCATED);
                    if entry == UNALLOCATED {
                        dst.fill(0);
                    } else {
                        let block_file_off = u64::from(entry)
                            .checked_mul(SECTOR)
                            .ok_or_else(|| invalid_data("VHD BAT entry offset overflow"))?;
                        let data_off = block_file_off
                            .checked_add(*bitmap_bytes)
                            .ok_or_else(|| invalid_data("VHD block data offset overflow"))?;
                        let block_end = data_off
                            .checked_add(*block_size)
                            .ok_or_else(|| invalid_data("VHD block end overflow"))?;
                        if block_end > self.data_limit {
                            return Err(invalid_data("VHD block extends past data area"));
                        }
                        read_with_bitmap(
                            file,
                            self.raw_len,
                            entry,
                            block_file_off,
                            data_off,
                            *bitmap_bytes as usize,
                            in_block,
                            dst,
                            bitmap_cache,
                        )?;
                    }
                    pos += take as u64;
                    rest = next;
                }
                Ok(())
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn read_with_bitmap(
    file: &Input,
    raw_len: u64,
    bat_sector: u32,
    bitmap_off: u64,
    data_off: u64,
    bitmap_bytes: usize,
    in_block: u64,
    dst: &mut [u8],
    cache: &Mutex<Option<(u32, Vec<u8>)>>,
) -> io::Result<()> {
    let mut guard = cache
        .lock()
        .map_err(|_| invalid_data("VHD bitmap cache lock poisoned"))?;
    let bitmap = match guard.as_ref() {
        Some((cached, bytes)) if *cached == bat_sector => bytes,
        _ => {
            let bytes = read_bounded(file, raw_len, bitmap_off, bitmap_bytes)?;
            *guard = Some((bat_sector, bytes));
            match guard.as_ref() {
                Some((_, bytes)) => bytes,
                None => return Err(invalid_data("VHD bitmap cache missing")),
            }
        }
    };

    let mut pos = in_block;
    let mut rest = dst;
    while !rest.is_empty() {
        let sector = (pos / SECTOR) as usize;
        let in_sector = (pos % SECTOR) as usize;
        let present = bitmap
            .get(sector / 8)
            .is_some_and(|byte| (byte & (0x80u8 >> (sector % 8))) != 0);
        let mut run = (SECTOR as usize - in_sector).min(rest.len());
        // Merge contiguous sectors with the same presence bit to minimize read calls.
        let mut scan_sector = sector + 1;
        while run < rest.len() {
            let next_present = bitmap
                .get(scan_sector / 8)
                .is_some_and(|byte| (byte & (0x80u8 >> (scan_sector % 8))) != 0);
            if next_present != present {
                break;
            }
            run = run.saturating_add(SECTOR as usize).min(rest.len());
            scan_sector += 1;
        }
        let (piece, next) = rest.split_at_mut(run);
        if present {
            let file_off = data_off
                .checked_add(pos)
                .ok_or_else(|| invalid_data("VHD sector offset overflow"))?;
            file.read_exact_at(piece, file_off)?;
        } else {
            piece.fill(0);
        }
        pos += run as u64;
        rest = next;
    }
    Ok(())
}

/// Parse a VHD file using its 512-byte EOF footer.
pub(crate) fn open(file: &Input, raw_len: u64, footer: &[u8]) -> Result<Vhd> {
    if footer.len() != FOOTER_SIZE as usize || !footer.starts_with(COOKIE_FOOTER) {
        return Err(err_invalid("invalid VHD footer signature"));
    }
    let stored_sum = be32(footer, 0x40).ok_or_else(|| err_invalid("short VHD footer checksum"))?;
    if vhd_checksum(footer, 0x40) != stored_sum {
        return Err(err_invalid("VHD footer checksum mismatch"));
    }
    let version = be32(footer, 0x0C).ok_or_else(|| err_invalid("short VHD format version"))?;
    if (version >> 16) != 1 {
        return Err(err_invalid(format!(
            "unsupported VHD format version 0x{version:08x}"
        )));
    }
    let data_offset = be64(footer, 0x10).ok_or_else(|| err_invalid("short VHD data offset"))?;
    let virtual_size = be64(footer, 0x30).ok_or_else(|| err_invalid("short VHD current size"))?;
    let disk_type = be32(footer, 0x3C).ok_or_else(|| err_invalid("short VHD disk type"))?;
    if virtual_size == 0 || virtual_size > MAX_VIRTUAL_BYTES {
        return Err(err_invalid(format!(
            "invalid VHD virtual disk size {virtual_size}"
        )));
    }
    let data_limit = raw_len
        .checked_sub(FOOTER_SIZE)
        .ok_or_else(|| err_invalid("VHD file shorter than footer"))?;

    match disk_type {
        DISK_TYPE_FIXED => {
            if data_offset != u64::MAX {
                return Err(err_invalid("fixed VHD footer has non-sentinel data offset"));
            }
            if virtual_size > data_limit {
                return Err(err_invalid("fixed VHD virtual size exceeds file payload"));
            }
            Ok(Vhd {
                raw_len,
                data_limit,
                virtual_size,
                kind: Kind::Fixed,
            })
        }
        DISK_TYPE_DIFFERENCING => Err(err_invalid(
            "VHD differencing image requires a parent backing file, which is not supported",
        )),
        DISK_TYPE_DYNAMIC => {
            let dyn_end = data_offset
                .checked_add(DYNAMIC_HEADER_SIZE as u64)
                .ok_or_else(|| err_invalid("VHD dynamic header offset overflow"))?;
            if data_offset < FOOTER_SIZE || dyn_end > data_limit {
                return Err(err_invalid("VHD dynamic header lies outside file bounds"));
            }
            let hdr = read_bounded(file, raw_len, data_offset, DYNAMIC_HEADER_SIZE)?;
            if !hdr.starts_with(COOKIE_DYNAMIC) {
                return Err(err_invalid("invalid VHD dynamic header cookie"));
            }
            let hdr_sum =
                be32(&hdr, 0x24).ok_or_else(|| err_invalid("short VHD dynamic checksum"))?;
            if vhd_checksum(&hdr, 0x24) != hdr_sum {
                return Err(err_invalid("VHD dynamic header checksum mismatch"));
            }
            let hdr_ver =
                be32(&hdr, 0x18).ok_or_else(|| err_invalid("short VHD header version"))?;
            if (hdr_ver >> 16) != 1 {
                return Err(err_invalid(format!(
                    "unsupported VHD dynamic header version 0x{hdr_ver:08x}"
                )));
            }
            let table_offset =
                be64(&hdr, 0x10).ok_or_else(|| err_invalid("short VHD BAT offset"))?;
            let max_entries =
                be32(&hdr, 0x1C).ok_or_else(|| err_invalid("short VHD BAT entry count"))?;
            let block_size =
                u64::from(be32(&hdr, 0x20).ok_or_else(|| err_invalid("short VHD block size"))?);
            if !valid_pow2(block_size, SECTOR, MAX_BLOCK_BYTES) {
                return Err(err_invalid(format!("invalid VHD block size {block_size}")));
            }
            let bat_bytes = u64::from(max_entries)
                .checked_mul(4)
                .ok_or_else(|| err_invalid("VHD BAT size overflow"))?;
            if bat_bytes > MAX_TABLE_BYTES {
                return Err(err_invalid("VHD BAT exceeds safety bound"));
            }
            let bat_end = table_offset
                .checked_add(bat_bytes)
                .ok_or_else(|| err_invalid("VHD BAT offset overflow"))?;
            if table_offset < FOOTER_SIZE || bat_end > data_limit {
                return Err(err_invalid("VHD BAT extends past data area"));
            }
            let needed_blocks = virtual_size.div_ceil(block_size);
            if u64::from(max_entries) < needed_blocks {
                return Err(err_invalid(
                    "VHD BAT has fewer entries than virtual disk size requires",
                ));
            }
            let raw_bat = read_bounded(file, raw_len, table_offset, bat_bytes as usize)?;
            let mut bat = Vec::with_capacity(max_entries as usize);
            for chunk in raw_bat.as_chunks::<4>().0 {
                bat.push(u32::from_be_bytes(*chunk));
            }
            let sectors_per_block = block_size / SECTOR;
            let bitmap_raw = sectors_per_block.div_ceil(8);
            let bitmap_bytes = bitmap_raw.next_multiple_of(SECTOR);
            Ok(Vhd {
                raw_len,
                data_limit,
                virtual_size,
                kind: Kind::Dynamic {
                    block_size,
                    bitmap_bytes,
                    bat,
                    bitmap_cache: Mutex::new(None),
                },
            })
        }
        other => Err(err_invalid(format!("unsupported VHD disk type {other}"))),
    }
}
