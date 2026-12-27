//! VirtualBox VDI (Virtual Disk Image) read-only adapter (Fixed and Dynamic).
//!
//! Layout reference: VirtualBox public VDI header layout (`0xbeda107f` signature at `0x40`).
//! All integer fields are little-endian. Block map entries `0xFFFFFFFF` (unallocated) and
//! `0xFFFFFFFE` (zero/discarded) read as zeros.

use super::{
    MAX_BLOCK_BYTES, MAX_TABLE_BYTES, MAX_VIRTUAL_BYTES, SECTOR, err_invalid, invalid_data, le32,
    le64, read_bounded, valid_pow2,
};
use crate::{
    error::Result,
    safety::platform::{Input, ReadOnlyInput},
};
use std::io;

const SIGNATURE: u32 = 0xbeda_107f;
const TYPE_DYNAMIC: u32 = 1;
const TYPE_FIXED: u32 = 2;
const MAP_UNALLOCATED: u32 = 0xFFFF_FFFF;
const MAP_ZERO: u32 = 0xFFFF_FFFE;

pub(crate) struct Vdi {
    raw_len: u64,
    virtual_size: u64,
    block_size: u64,
    block_extra: u64,
    data_offset: u64,
    fixed: bool,
    map: Vec<u32>,
}

impl Vdi {
    pub(crate) fn format(&self) -> &'static str {
        if self.fixed {
            "vdi-fixed"
        } else {
            "vdi-dynamic"
        }
    }

    pub(crate) fn virtual_size(&self) -> u64 {
        self.virtual_size
    }

    pub(crate) fn read_at(&self, file: &Input, offset: u64, out: &mut [u8]) -> io::Result<()> {
        if self.fixed {
            let src = self
                .data_offset
                .checked_add(offset)
                .ok_or_else(|| invalid_data("VDI fixed offset overflow"))?;
            let end = src
                .checked_add(out.len() as u64)
                .ok_or_else(|| invalid_data("VDI fixed read end overflow"))?;
            if end > self.raw_len {
                return Err(invalid_data("VDI fixed read extends past end of file"));
            }
            return file.read_exact_at(out, src);
        }

        let stride = self
            .block_size
            .checked_add(self.block_extra)
            .ok_or_else(|| invalid_data("VDI block stride overflow"))?;
        let mut pos = offset;
        let mut rest = out;
        while !rest.is_empty() {
            let block_idx = (pos / self.block_size) as usize;
            let in_block = pos % self.block_size;
            let take = (self.block_size - in_block).min(rest.len() as u64) as usize;
            let (dst, next) = rest.split_at_mut(take);

            let mapped = *self.map.get(block_idx).unwrap_or(&MAP_UNALLOCATED);
            if mapped == MAP_UNALLOCATED || mapped == MAP_ZERO {
                dst.fill(0);
            } else {
                let block_off = u64::from(mapped)
                    .checked_mul(stride)
                    .and_then(|rel| rel.checked_add(self.data_offset))
                    .ok_or_else(|| invalid_data("VDI block offset overflow"))?;
                let block_end = block_off
                    .checked_add(self.block_size)
                    .ok_or_else(|| invalid_data("VDI block end overflow"))?;
                if block_end > self.raw_len {
                    return Err(invalid_data("VDI allocated block extends past end of file"));
                }
                let src = block_off
                    .checked_add(self.block_extra)
                    .and_then(|o| o.checked_add(in_block))
                    .ok_or_else(|| invalid_data("VDI data offset overflow"))?;
                file.read_exact_at(dst, src)?;
            }
            pos += take as u64;
            rest = next;
        }
        Ok(())
    }
}

/// Parse a VirtualBox VDI v1.1 image.
pub(crate) fn open(file: &Input, raw_len: u64) -> Result<Vdi> {
    if raw_len < 0x190 {
        return Err(err_invalid("VDI header truncated"));
    }
    let hdr = read_bounded(file, raw_len, 0, raw_len.min(512) as usize)?;
    if le32(&hdr, 0x40) != Some(SIGNATURE) {
        return Err(err_invalid("invalid VDI signature"));
    }
    let version = le32(&hdr, 0x44).ok_or_else(|| err_invalid("short VDI version"))?;
    if (version >> 16) != 1 {
        return Err(err_invalid(format!(
            "unsupported VDI version 0x{version:08x}"
        )));
    }
    let image_type = le32(&hdr, 0x4C).ok_or_else(|| err_invalid("short VDI image type"))?;
    let map_offset =
        u64::from(le32(&hdr, 0x154).ok_or_else(|| err_invalid("short VDI offBlocks"))?);
    let data_offset = u64::from(le32(&hdr, 0x158).ok_or_else(|| err_invalid("short VDI offData"))?);
    let virtual_size = le64(&hdr, 0x170).ok_or_else(|| err_invalid("short VDI cbDisk"))?;
    let block_size = u64::from(le32(&hdr, 0x178).ok_or_else(|| err_invalid("short VDI cbBlock"))?);
    let block_extra =
        u64::from(le32(&hdr, 0x17C).ok_or_else(|| err_invalid("short VDI cbBlockExtra"))?);
    let total_blocks =
        u64::from(le32(&hdr, 0x180).ok_or_else(|| err_invalid("short VDI cBlocks"))?);

    if virtual_size == 0 || virtual_size > MAX_VIRTUAL_BYTES {
        return Err(err_invalid("invalid VDI virtual disk size"));
    }
    if !valid_pow2(block_size, SECTOR, MAX_BLOCK_BYTES) {
        return Err(err_invalid(format!("invalid VDI block size {block_size}")));
    }
    if block_extra > MAX_BLOCK_BYTES {
        return Err(err_invalid("VDI block extra size exceeds safety bound"));
    }
    if data_offset < 0x188 || data_offset > raw_len {
        return Err(err_invalid("VDI data offset lies outside file bounds"));
    }

    match image_type {
        TYPE_FIXED => {
            let end = data_offset
                .checked_add(virtual_size)
                .ok_or_else(|| err_invalid("VDI fixed payload overflow"))?;
            if end > raw_len {
                return Err(err_invalid("fixed VDI file shorter than virtual disk size"));
            }
            Ok(Vdi {
                raw_len,
                virtual_size,
                block_size,
                block_extra,
                data_offset,
                fixed: true,
                map: Vec::new(),
            })
        }
        TYPE_DYNAMIC => {
            let needed = virtual_size.div_ceil(block_size);
            if total_blocks < needed {
                return Err(err_invalid(
                    "VDI block map has fewer blocks than virtual disk size requires",
                ));
            }
            let map_bytes = total_blocks
                .checked_mul(4)
                .ok_or_else(|| err_invalid("VDI block map size overflow"))?;
            if map_bytes > MAX_TABLE_BYTES {
                return Err(err_invalid("VDI block map exceeds safety bound"));
            }
            let raw_map = read_bounded(file, raw_len, map_offset, map_bytes as usize)?;
            let mut map = Vec::with_capacity(total_blocks as usize);
            for chunk in raw_map.as_chunks::<4>().0 {
                map.push(u32::from_le_bytes(*chunk));
            }
            Ok(Vdi {
                raw_len,
                virtual_size,
                block_size,
                block_extra,
                data_offset,
                fixed: false,
                map,
            })
        }
        other => Err(err_invalid(format!(
            "unsupported VDI image type {other} (only fixed=2 and dynamic=1)"
        ))),
    }
}
