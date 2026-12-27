//! QEMU QCOW / QCOW2 (v1, v2, v3) read-only adapter.
//!
//! Layout reference: QEMU `docs/interop/qcow2.txt` and public QCOW v1 format layout.
//! All integer fields are big-endian. Supports standard clusters, unallocated/zero clusters,
//! and raw-deflate compressed clusters via `flate2`. Backing files, encryption, external
//! data files, extended L2 entries, and zstd compression are refused honestly.

use super::{
    MAX_BLOCK_BYTES, MAX_TABLE_BYTES, MAX_VIRTUAL_BYTES, SECTOR, be32, be64, err_invalid,
    invalid_data, read_bounded, valid_pow2,
};
use crate::{
    error::Result,
    safety::platform::{Input, ReadOnlyInput},
};
use flate2::read::DeflateDecoder;
use std::{
    io::{self, Read},
    sync::Mutex,
};

const MAGIC: &[u8] = b"QFI\xfb";
const L1_OFFSET_MASK: u64 = 0x00FF_FFFF_FFFF_FE00;
const L2_OFFSET_MASK: u64 = 0x00FF_FFFF_FFFF_FE00;
const L2_COMPRESSED_V2: u64 = 1u64 << 62;
const L2_COMPRESSED_V1: u64 = 1u64 << 63;
const L2_ZERO_FLAG: u64 = 1;

// QCOW2 v3 incompatible feature bits.
const INCOMPAT_DIRTY: u64 = 1 << 0;
const INCOMPAT_CORRUPT: u64 = 1 << 1;
const INCOMPAT_EXTERNAL_DATA: u64 = 1 << 2;
const INCOMPAT_COMPRESSION_TYPE: u64 = 1 << 3;
const INCOMPAT_EXTENDED_L2: u64 = 1 << 4;
const KNOWN_INCOMPAT: u64 = INCOMPAT_DIRTY
    | INCOMPAT_CORRUPT
    | INCOMPAT_EXTERNAL_DATA
    | INCOMPAT_COMPRESSION_TYPE
    | INCOMPAT_EXTENDED_L2;

pub(crate) struct Qcow {
    raw_len: u64,
    version: u32,
    virtual_size: u64,
    cluster_bits: u32,
    cluster_size: u64,
    l2_bits: u32,
    l2_entries: u64,
    l1: Vec<u64>,
    l2_cache: Mutex<Option<(u64, Vec<u64>)>>,
    /// Single-entry cache for the last decompressed cluster.
    compressed_cache: Mutex<Option<(u64, Vec<u8>)>>,
    warnings: Vec<String>,
}

impl Qcow {
    pub(crate) fn format(&self) -> &'static str {
        match self.version {
            1 => "qcow",
            2 => "qcow2",
            _ => "qcow2-v3",
        }
    }

    pub(crate) fn virtual_size(&self) -> u64 {
        self.virtual_size
    }

    pub(crate) fn warnings(&self) -> &[String] {
        &self.warnings
    }

    fn l2_entry(&self, file: &Input, l2_offset: u64, l2_idx: usize) -> io::Result<u64> {
        let mut guard = self
            .l2_cache
            .lock()
            .map_err(|_| invalid_data("QCOW L2 cache lock poisoned"))?;
        let table = match guard.as_ref() {
            Some((cached, entries)) if *cached == l2_offset => entries,
            _ => {
                let bytes = self
                    .l2_entries
                    .checked_mul(8)
                    .ok_or_else(|| invalid_data("QCOW L2 byte size overflow"))?;
                if bytes > MAX_TABLE_BYTES {
                    return Err(invalid_data("QCOW L2 table exceeds safety bound"));
                }
                let raw = read_bounded(file, self.raw_len, l2_offset, bytes as usize)?;
                let mut entries = Vec::with_capacity(self.l2_entries as usize);
                for chunk in raw.as_chunks::<8>().0 {
                    entries.push(u64::from_be_bytes(*chunk));
                }
                *guard = Some((l2_offset, entries));
                match guard.as_ref() {
                    Some((_, entries)) => entries,
                    None => return Err(invalid_data("QCOW L2 cache missing")),
                }
            }
        };
        Ok(*table.get(l2_idx).unwrap_or(&0))
    }

    fn read_compressed(
        &self,
        file: &Input,
        cache_key: u64,
        coffset: u64,
        csize: u64,
        in_cluster: usize,
        dst: &mut [u8],
    ) -> io::Result<()> {
        let mut guard = self
            .compressed_cache
            .lock()
            .map_err(|_| invalid_data("QCOW compressed cache lock poisoned"))?;
        let data = match guard.as_ref() {
            Some((cached, bytes)) if *cached == cache_key => bytes,
            _ => {
                if coffset >= self.raw_len {
                    return Err(invalid_data(
                        "QCOW compressed cluster offset past end of file",
                    ));
                }
                let avail = self.raw_len - coffset;
                let read_len = csize.min(avail);
                if read_len > MAX_BLOCK_BYTES {
                    return Err(invalid_data("QCOW compressed cluster exceeds safety bound"));
                }
                let raw = read_bounded(file, self.raw_len, coffset, read_len as usize)?;
                let limit = self.cluster_size;
                let mut dec = DeflateDecoder::new(raw.as_slice()).take(limit.saturating_add(1));
                let mut out = Vec::with_capacity(limit.min(MAX_BLOCK_BYTES) as usize);
                dec.read_to_end(&mut out)
                    .map_err(|e| invalid_data(format!("QCOW deflate decompression failed: {e}")))?;
                if out.len() as u64 > limit {
                    return Err(invalid_data(
                        "QCOW decompressed cluster exceeded cluster size",
                    ));
                }
                out.resize(limit as usize, 0);
                *guard = Some((cache_key, out));
                match guard.as_ref() {
                    Some((_, bytes)) => bytes,
                    None => return Err(invalid_data("QCOW compressed cache missing")),
                }
            }
        };
        let end = in_cluster
            .checked_add(dst.len())
            .ok_or_else(|| invalid_data("QCOW cluster slice overflow"))?;
        let slice = data
            .get(in_cluster..end)
            .ok_or_else(|| invalid_data("QCOW cluster slice out of bounds"))?;
        dst.copy_from_slice(slice);
        Ok(())
    }

    pub(crate) fn read_at(&self, file: &Input, offset: u64, out: &mut [u8]) -> io::Result<()> {
        let mut pos = offset;
        let mut rest = out;
        while !rest.is_empty() {
            let cluster_idx = pos >> self.cluster_bits;
            let in_cluster = (pos & (self.cluster_size - 1)) as usize;
            let take = (self.cluster_size - in_cluster as u64).min(rest.len() as u64) as usize;
            let (dst, next) = rest.split_at_mut(take);

            let l1_idx = (cluster_idx >> self.l2_bits) as usize;
            let l2_idx = (cluster_idx & (self.l2_entries - 1)) as usize;
            let l1_entry = *self.l1.get(l1_idx).unwrap_or(&0);
            let l2_offset = if self.version == 1 {
                l1_entry
            } else {
                l1_entry & L1_OFFSET_MASK
            };
            if l2_offset == 0 {
                dst.fill(0);
            } else {
                let l2 = self.l2_entry(file, l2_offset, l2_idx)?;
                if self.version == 1 {
                    if l2 & L2_COMPRESSED_V1 != 0 {
                        let shift = 63 - self.cluster_bits;
                        let coffset = l2 & ((1u64 << shift) - 1);
                        let csize = (l2 & 0x7FFF_FFFF_FFFF_FFFF) >> shift;
                        self.read_compressed(file, cluster_idx, coffset, csize, in_cluster, dst)?;
                    } else if l2 == 0 {
                        dst.fill(0);
                    } else {
                        let end = l2
                            .checked_add(self.cluster_size)
                            .ok_or_else(|| invalid_data("QCOW1 cluster offset overflow"))?;
                        if end > self.raw_len {
                            return Err(invalid_data("QCOW1 cluster extends past end of file"));
                        }
                        file.read_exact_at(dst, l2 + in_cluster as u64)?;
                    }
                } else if l2 & L2_COMPRESSED_V2 != 0 {
                    let x = 62u32
                        .checked_sub(self.cluster_bits.saturating_sub(8))
                        .ok_or_else(|| invalid_data("invalid QCOW2 compressed shift"))?;
                    let coffset = l2 & ((1u64 << x) - 1);
                    let mask = (1u64 << self.cluster_bits.saturating_sub(8)) - 1;
                    let nb_csectors = ((l2 >> x) & mask).saturating_add(1);
                    let csize = nb_csectors
                        .checked_mul(SECTOR)
                        .ok_or_else(|| invalid_data("QCOW2 compressed size overflow"))?;
                    self.read_compressed(file, cluster_idx, coffset, csize, in_cluster, dst)?;
                } else if l2 & L2_ZERO_FLAG != 0 {
                    dst.fill(0);
                } else {
                    let cluster_off = l2 & L2_OFFSET_MASK;
                    if cluster_off == 0 {
                        dst.fill(0);
                    } else {
                        let end = cluster_off
                            .checked_add(self.cluster_size)
                            .ok_or_else(|| invalid_data("QCOW2 cluster offset overflow"))?;
                        if end > self.raw_len {
                            return Err(invalid_data("QCOW2 cluster extends past end of file"));
                        }
                        file.read_exact_at(dst, cluster_off + in_cluster as u64)?;
                    }
                }
            }
            pos += take as u64;
            rest = next;
        }
        Ok(())
    }
}

/// Parse a QCOW v1 or QCOW2 (v2/v3) file starting with `"QFI\xfb"`.
pub(crate) fn open(file: &Input, raw_len: u64) -> Result<Qcow> {
    if raw_len < 48 {
        return Err(err_invalid("QCOW header truncated"));
    }
    let hdr_len = raw_len.min(112) as usize;
    let hdr = read_bounded(file, raw_len, 0, hdr_len)?;
    if !hdr.starts_with(MAGIC) {
        return Err(err_invalid("invalid QCOW magic"));
    }
    let version = be32(&hdr, 0x04).ok_or_else(|| err_invalid("short QCOW version"))?;
    let backing_off = be64(&hdr, 0x08).ok_or_else(|| err_invalid("short QCOW backing offset"))?;
    let backing_size = be32(&hdr, 0x10).ok_or_else(|| err_invalid("short QCOW backing size"))?;
    if backing_off != 0 || backing_size != 0 {
        return Err(err_invalid(
            "QCOW/QCOW2 image requires a backing file, which is not supported",
        ));
    }
    let mut warnings = Vec::new();

    match version {
        1 => {
            let virtual_size = be64(&hdr, 0x18).ok_or_else(|| err_invalid("short QCOW1 size"))?;
            let cluster_bits = u32::from(
                *hdr.get(0x20)
                    .ok_or_else(|| err_invalid("short QCOW1 cluster_bits"))?,
            );
            let l2_bits = u32::from(
                *hdr.get(0x21)
                    .ok_or_else(|| err_invalid("short QCOW1 l2_bits"))?,
            );
            let crypt = be32(&hdr, 0x24).ok_or_else(|| err_invalid("short QCOW1 crypt"))?;
            let l1_offset =
                be64(&hdr, 0x28).ok_or_else(|| err_invalid("short QCOW1 l1_table_offset"))?;
            if crypt != 0 {
                return Err(err_invalid(
                    "QCOW1 image is encrypted, which is not supported",
                ));
            }
            if !(9..=21).contains(&cluster_bits) || !(1..=20).contains(&l2_bits) {
                return Err(err_invalid("invalid QCOW1 cluster_bits or l2_bits"));
            }
            let cluster_size = 1u64 << cluster_bits;
            let l2_entries = 1u64 << l2_bits;
            if virtual_size == 0 || virtual_size > MAX_VIRTUAL_BYTES {
                return Err(err_invalid("invalid QCOW1 virtual disk size"));
            }
            let l1_span = 1u64
                .checked_shl(cluster_bits + l2_bits)
                .ok_or_else(|| err_invalid("QCOW1 L1 coverage overflow"))?;
            let l1_size = virtual_size.div_ceil(l1_span);
            let l1 = read_l1(file, raw_len, l1_offset, l1_size)?;
            Ok(Qcow {
                raw_len,
                version: 1,
                virtual_size,
                cluster_bits,
                cluster_size,
                l2_bits,
                l2_entries,
                l1,
                l2_cache: Mutex::new(None),
                compressed_cache: Mutex::new(None),
                warnings,
            })
        }
        2 | 3 => {
            if hdr.len() < 72 {
                return Err(err_invalid("QCOW2 header truncated"));
            }
            let cluster_bits =
                be32(&hdr, 0x14).ok_or_else(|| err_invalid("short QCOW2 cluster_bits"))?;
            let virtual_size = be64(&hdr, 0x18).ok_or_else(|| err_invalid("short QCOW2 size"))?;
            let crypt = be32(&hdr, 0x20).ok_or_else(|| err_invalid("short QCOW2 crypt"))?;
            let l1_size =
                u64::from(be32(&hdr, 0x24).ok_or_else(|| err_invalid("short QCOW2 l1_size"))?);
            let l1_offset =
                be64(&hdr, 0x28).ok_or_else(|| err_invalid("short QCOW2 l1_table_offset"))?;
            if crypt != 0 {
                return Err(err_invalid(
                    "QCOW2 image is encrypted, which is not supported",
                ));
            }
            if !(9..=21).contains(&cluster_bits) {
                return Err(err_invalid(format!(
                    "invalid QCOW2 cluster_bits {cluster_bits}"
                )));
            }
            let cluster_size = 1u64 << cluster_bits;
            if !valid_pow2(cluster_size, SECTOR, MAX_BLOCK_BYTES) {
                return Err(err_invalid("invalid QCOW2 cluster size"));
            }
            if virtual_size == 0 || virtual_size > MAX_VIRTUAL_BYTES {
                return Err(err_invalid("invalid QCOW2 virtual disk size"));
            }
            if version == 3 {
                if hdr.len() < 104 {
                    return Err(err_invalid("QCOW2 v3 header truncated"));
                }
                let incompat = be64(&hdr, 0x48)
                    .ok_or_else(|| err_invalid("short QCOW2 v3 incompatible features"))?;
                let header_length =
                    u64::from(be32(&hdr, 0x64).ok_or_else(|| err_invalid("short header_length"))?);
                if header_length < 104 || header_length > cluster_size {
                    return Err(err_invalid("invalid QCOW2 v3 header_length"));
                }
                if incompat & !KNOWN_INCOMPAT != 0 {
                    return Err(err_invalid(format!(
                        "QCOW2 v3 uses unsupported incompatible features (0x{incompat:x})"
                    )));
                }
                if incompat & INCOMPAT_CORRUPT != 0 {
                    return Err(err_invalid("QCOW2 v3 image is flagged corrupt"));
                }
                if incompat & INCOMPAT_EXTERNAL_DATA != 0 {
                    return Err(err_invalid("QCOW2 v3 external data file is not supported"));
                }
                if incompat & INCOMPAT_EXTENDED_L2 != 0 {
                    return Err(err_invalid(
                        "QCOW2 v3 extended L2 entries are not supported",
                    ));
                }
                if incompat & INCOMPAT_DIRTY != 0 {
                    warnings.push(
                        "CONTAINER_DIRTY QCOW2 v3 image is flagged dirty; refcounts may be stale, reading data as stored".into(),
                    );
                }
                if incompat & INCOMPAT_COMPRESSION_TYPE != 0 {
                    let comp = if header_length >= 105 && hdr.len() >= 105 {
                        hdr[0x68]
                    } else {
                        return Err(err_invalid(
                            "QCOW2 v3 header truncated before compression_type",
                        ));
                    };
                    if comp != 0 {
                        return Err(err_invalid(format!(
                            "QCOW2 v3 compression type {comp} is not supported (only zlib=0)"
                        )));
                    }
                }
            }
            let l2_bits = cluster_bits - 3;
            let l2_entries = 1u64 << l2_bits;
            let l1 = read_l1(file, raw_len, l1_offset, l1_size)?;
            Ok(Qcow {
                raw_len,
                version,
                virtual_size,
                cluster_bits,
                cluster_size,
                l2_bits,
                l2_entries,
                l1,
                l2_cache: Mutex::new(None),
                compressed_cache: Mutex::new(None),
                warnings,
            })
        }
        other => Err(err_invalid(format!("unsupported QCOW version {other}"))),
    }
}

fn read_l1(file: &Input, raw_len: u64, l1_offset: u64, l1_size: u64) -> Result<Vec<u64>> {
    let bytes = l1_size
        .checked_mul(8)
        .ok_or_else(|| err_invalid("QCOW L1 table size overflow"))?;
    if bytes > MAX_TABLE_BYTES {
        return Err(err_invalid("QCOW L1 table exceeds safety bound"));
    }
    let raw = read_bounded(file, raw_len, l1_offset, bytes as usize)?;
    let mut l1 = Vec::with_capacity(l1_size as usize);
    for chunk in raw.as_chunks::<8>().0 {
        l1.push(u64::from_be_bytes(*chunk));
    }
    Ok(l1)
}
