//! VMware VMDK read-only adapter (`monolithicSparse`, `streamOptimized`, and flat descriptors).
//!
//! Layout reference: VMware *Virtual Disk Format 5.0* specification. Sparse headers and
//! grain tables are little-endian. Single-extent flat descriptors open their sibling raw
//! file strictly within the same directory (no path traversal, no symlinks, no recursion).

use super::{
    MAX_BLOCK_BYTES, MAX_TABLE_BYTES, MAX_VIRTUAL_BYTES, SECTOR, err_invalid, invalid_data, le16,
    le32, le64, read_bounded, valid_pow2,
};
use crate::{
    error::Result,
    safety::reader::{Backing as Input, BlockReader},
};
use flate2::read::ZlibDecoder;
use std::{
    io::{self, Read},
    path::{Component, Path},
    sync::Mutex,
};

pub(crate) const MAX_DESCRIPTOR_BYTES: u64 = 64 * 1024;
const MAGIC_KDMV: &[u8] = b"KDMV";
const GD_AT_END: u64 = u64::MAX;
const FLAG_COMPRESSED: u32 = 1 << 16;
const FLAG_HAS_MARKERS: u32 = 1 << 17;
const COMPRESS_NONE: u16 = 0;
const COMPRESS_DEFLATE: u16 = 1;

const GTE_UNALLOCATED: u32 = 0;
const GTE_ZEROED: u32 = 1;
const MARKER_FOOTER: u32 = 3;

enum Kind {
    Sparse {
        raw_len: u64,
        grain_bytes: u64,
        num_gtes_per_gt: u64,
        overhead: u64,
        compressed: bool,
        gd: Vec<u32>,
        gt_cache: Mutex<Option<(u32, Vec<u32>)>>,
        grain_cache: Mutex<Option<(u64, Vec<u8>)>>,
    },
    Flat {
        extent: BlockReader,
        base_offset: u64,
    },
}

pub(crate) struct Vmdk {
    virtual_size: u64,
    compressed: bool,
    flat: bool,
    kind: Kind,
    warnings: Vec<String>,
}

impl Vmdk {
    pub(crate) fn format(&self) -> &'static str {
        if self.flat {
            "vmdk-flat"
        } else if self.compressed {
            "vmdk-stream-optimized"
        } else {
            "vmdk-sparse"
        }
    }

    pub(crate) fn virtual_size(&self) -> u64 {
        self.virtual_size
    }

    pub(crate) fn warnings(&self) -> &[String] {
        &self.warnings
    }

    pub(crate) fn read_at(&self, file: &Input, offset: u64, out: &mut [u8]) -> io::Result<()> {
        match &self.kind {
            Kind::Flat {
                extent,
                base_offset,
            } => {
                let target = base_offset
                    .checked_add(offset)
                    .ok_or_else(|| invalid_data("VMDK flat offset overflow"))?;
                extent
                    .read_shared(target, out)
                    .map_err(|e| invalid_data(format!("VMDK flat extent read failed: {e}")))
            }
            Kind::Sparse {
                raw_len,
                grain_bytes,
                num_gtes_per_gt,
                overhead,
                compressed,
                gd,
                gt_cache,
                grain_cache,
            } => {
                let mut pos = offset;
                let mut rest = out;
                while !rest.is_empty() {
                    let grain_idx = pos / grain_bytes;
                    let in_grain = (pos % grain_bytes) as usize;
                    let take = (grain_bytes - in_grain as u64).min(rest.len() as u64) as usize;
                    let (dst, next) = rest.split_at_mut(take);

                    let gd_idx = (grain_idx / num_gtes_per_gt) as usize;
                    let gt_idx = (grain_idx % num_gtes_per_gt) as usize;
                    let gt_sector = *gd.get(gd_idx).unwrap_or(&0);
                    if gt_sector == 0 {
                        dst.fill(0);
                    } else {
                        let gte = read_gte(
                            file,
                            *raw_len,
                            gt_sector,
                            *num_gtes_per_gt,
                            gt_idx,
                            gt_cache,
                        )?;
                        if gte == GTE_UNALLOCATED || gte == GTE_ZEROED {
                            dst.fill(0);
                        } else if u64::from(gte) < *overhead {
                            return Err(invalid_data(
                                "VMDK grain entry points inside metadata overhead",
                            ));
                        } else if *compressed {
                            read_compressed_grain(
                                file,
                                *raw_len,
                                grain_idx,
                                u64::from(gte),
                                *grain_bytes,
                                in_grain,
                                dst,
                                grain_cache,
                            )?;
                        } else {
                            let file_off = u64::from(gte)
                                .checked_mul(SECTOR)
                                .ok_or_else(|| invalid_data("VMDK grain offset overflow"))?;
                            let end = file_off
                                .checked_add(*grain_bytes)
                                .ok_or_else(|| invalid_data("VMDK grain end overflow"))?;
                            if end > *raw_len {
                                return Err(invalid_data("VMDK grain extends past end of file"));
                            }
                            file.read_exact_at(dst, file_off + in_grain as u64)?;
                        }
                    }
                    pos += take as u64;
                    rest = next;
                }
                Ok(())
            }
        }
    }
}

fn read_gte(
    file: &Input,
    raw_len: u64,
    gt_sector: u32,
    num_gtes: u64,
    gt_idx: usize,
    cache: &Mutex<Option<(u32, Vec<u32>)>>,
) -> io::Result<u32> {
    let mut guard = cache
        .lock()
        .map_err(|_| invalid_data("VMDK grain table cache lock poisoned"))?;
    let table = match guard.as_ref() {
        Some((cached, entries)) if *cached == gt_sector => entries,
        _ => {
            let gt_off = u64::from(gt_sector)
                .checked_mul(SECTOR)
                .ok_or_else(|| invalid_data("VMDK grain table offset overflow"))?;
            let gt_bytes = num_gtes
                .checked_mul(4)
                .ok_or_else(|| invalid_data("VMDK grain table size overflow"))?;
            if gt_bytes > MAX_TABLE_BYTES {
                return Err(invalid_data("VMDK grain table exceeds safety bound"));
            }
            let raw = read_bounded(file, raw_len, gt_off, gt_bytes as usize)?;
            let mut entries = Vec::with_capacity(num_gtes as usize);
            for chunk in raw.as_chunks::<4>().0 {
                entries.push(u32::from_le_bytes(*chunk));
            }
            *guard = Some((gt_sector, entries));
            match guard.as_ref() {
                Some((_, entries)) => entries,
                None => return Err(invalid_data("VMDK grain table cache missing")),
            }
        }
    };
    Ok(*table.get(gt_idx).unwrap_or(&0))
}

#[allow(clippy::too_many_arguments)]
fn read_compressed_grain(
    file: &Input,
    raw_len: u64,
    grain_idx: u64,
    marker_sector: u64,
    grain_bytes: u64,
    in_grain: usize,
    dst: &mut [u8],
    cache: &Mutex<Option<(u64, Vec<u8>)>>,
) -> io::Result<()> {
    let mut guard = cache
        .lock()
        .map_err(|_| invalid_data("VMDK compressed grain cache lock poisoned"))?;
    let data = match guard.as_ref() {
        Some((cached, bytes)) if *cached == grain_idx => bytes,
        _ => {
            let marker_off = marker_sector
                .checked_mul(SECTOR)
                .ok_or_else(|| invalid_data("VMDK grain marker offset overflow"))?;
            let marker = read_bounded(file, raw_len, marker_off, 12)?;
            let csize = u64::from(
                le32(&marker, 8).ok_or_else(|| invalid_data("short VMDK grain marker size"))?,
            );
            if csize == 0 || csize > MAX_BLOCK_BYTES {
                return Err(invalid_data(format!(
                    "invalid VMDK compressed grain size {csize}"
                )));
            }
            let payload_off = marker_off
                .checked_add(12)
                .ok_or_else(|| invalid_data("VMDK grain payload offset overflow"))?;
            let payload = read_bounded(file, raw_len, payload_off, csize as usize)?;
            let mut dec = ZlibDecoder::new(payload.as_slice()).take(grain_bytes.saturating_add(1));
            let mut out = Vec::with_capacity(grain_bytes.min(MAX_BLOCK_BYTES) as usize);
            dec.read_to_end(&mut out)
                .map_err(|e| invalid_data(format!("VMDK deflate decode failed: {e}")))?;
            if out.len() as u64 > grain_bytes {
                return Err(invalid_data("VMDK decompressed grain exceeded grain size"));
            }
            out.resize(grain_bytes as usize, 0);
            *guard = Some((grain_idx, out));
            match guard.as_ref() {
                Some((_, bytes)) => bytes,
                None => return Err(invalid_data("VMDK compressed grain cache missing")),
            }
        }
    };
    let end = in_grain
        .checked_add(dst.len())
        .ok_or_else(|| invalid_data("VMDK grain slice overflow"))?;
    let slice = data
        .get(in_grain..end)
        .ok_or_else(|| invalid_data("VMDK grain slice out of bounds"))?;
    dst.copy_from_slice(slice);
    Ok(())
}

/// Check whether the opening bytes look like a VMware text descriptor file.
pub(crate) fn looks_like_descriptor(head: &[u8]) -> bool {
    let text = match std::str::from_utf8(head) {
        Ok(s) => s,
        Err(_) => return false,
    };
    text.lines()
        .take(4)
        .any(|line| line.trim() == "# Disk DescriptorFile")
}

/// Parse a `KDMV` sparse or streamOptimized VMDK extent.
pub(crate) fn open_sparse(file: &Input, raw_len: u64) -> Result<Vmdk> {
    if raw_len < SECTOR {
        return Err(err_invalid("VMDK sparse header truncated"));
    }
    let mut hdr = read_bounded(file, raw_len, 0, SECTOR as usize)?;
    if !hdr.starts_with(MAGIC_KDMV) {
        return Err(err_invalid("invalid VMDK magic"));
    }
    let mut gd_sector = le64(&hdr, 0x38).ok_or_else(|| err_invalid("short VMDK gdOffset"))?;
    // For streamOptimized extents, primary header sets gdOffset to u64::MAX and a footer
    // header precedes the trailing EOS marker sector.
    if gd_sector == GD_AT_END {
        if raw_len < 3 * SECTOR {
            return Err(err_invalid("streamOptimized VMDK truncated before footer"));
        }
        let footer_off = raw_len - 2 * SECTOR;
        let marker_off = raw_len - 3 * SECTOR;
        let marker = read_bounded(file, raw_len, marker_off, SECTOR as usize)?;
        if le32(&marker, 12) != Some(MARKER_FOOTER) {
            return Err(err_invalid("streamOptimized VMDK missing footer marker"));
        }
        hdr = read_bounded(file, raw_len, footer_off, SECTOR as usize)?;
        if !hdr.starts_with(MAGIC_KDMV) {
            return Err(err_invalid("invalid VMDK footer magic"));
        }
        gd_sector = le64(&hdr, 0x38).ok_or_else(|| err_invalid("short VMDK footer gdOffset"))?;
        if gd_sector == GD_AT_END {
            return Err(err_invalid("VMDK footer also has sentinel gdOffset"));
        }
    }

    let version = le32(&hdr, 0x04).ok_or_else(|| err_invalid("short VMDK version"))?;
    if !matches!(version, 1..=3) {
        return Err(err_invalid(format!("unsupported VMDK version {version}")));
    }
    let flags = le32(&hdr, 0x08).ok_or_else(|| err_invalid("short VMDK flags"))?;
    let capacity = le64(&hdr, 0x0C).ok_or_else(|| err_invalid("short VMDK capacity"))?;
    let grain_size = le64(&hdr, 0x14).ok_or_else(|| err_invalid("short VMDK grainSize"))?;
    let num_gtes =
        u64::from(le32(&hdr, 0x2C).ok_or_else(|| err_invalid("short VMDK numGTEsPerGT"))?);
    let overhead = le64(&hdr, 0x40).ok_or_else(|| err_invalid("short VMDK overHead"))?;
    let comp_alg = le16(&hdr, 0x4D).ok_or_else(|| err_invalid("short VMDK compressAlgorithm"))?;

    let compressed = (flags & FLAG_COMPRESSED) != 0 || comp_alg == COMPRESS_DEFLATE;
    if !matches!(comp_alg, COMPRESS_NONE | COMPRESS_DEFLATE) {
        return Err(err_invalid(format!(
            "unsupported VMDK compression algorithm {comp_alg}"
        )));
    }
    if compressed && (flags & FLAG_HAS_MARKERS == 0 && comp_alg != COMPRESS_DEFLATE) {
        return Err(err_invalid("compressed VMDK missing grain marker flag"));
    }
    let virtual_size = capacity
        .checked_mul(SECTOR)
        .ok_or_else(|| err_invalid("VMDK capacity overflow"))?;
    if virtual_size == 0 || virtual_size > MAX_VIRTUAL_BYTES {
        return Err(err_invalid("invalid VMDK virtual capacity"));
    }
    let grain_bytes = grain_size
        .checked_mul(SECTOR)
        .ok_or_else(|| err_invalid("VMDK grain size overflow"))?;
    if !valid_pow2(grain_bytes, SECTOR, MAX_BLOCK_BYTES) {
        return Err(err_invalid(format!(
            "invalid VMDK grain size {grain_bytes} bytes"
        )));
    }
    if !valid_pow2(num_gtes, 1, 65536) {
        return Err(err_invalid(format!("invalid VMDK numGTEsPerGT {num_gtes}")));
    }
    let gt_coverage = num_gtes
        .checked_mul(grain_size)
        .ok_or_else(|| err_invalid("VMDK GT coverage overflow"))?;
    let gd_entries = capacity.div_ceil(gt_coverage);
    let gd_bytes = gd_entries
        .checked_mul(4)
        .ok_or_else(|| err_invalid("VMDK grain directory size overflow"))?;
    if gd_bytes > MAX_TABLE_BYTES {
        return Err(err_invalid("VMDK grain directory exceeds safety bound"));
    }
    let gd_off = gd_sector
        .checked_mul(SECTOR)
        .ok_or_else(|| err_invalid("VMDK grain directory offset overflow"))?;
    let raw_gd = read_bounded(file, raw_len, gd_off, gd_bytes as usize)?;
    let mut gd = Vec::with_capacity(gd_entries as usize);
    for chunk in raw_gd.as_chunks::<4>().0 {
        gd.push(u32::from_le_bytes(*chunk));
    }

    Ok(Vmdk {
        virtual_size,
        compressed,
        flat: false,
        kind: Kind::Sparse {
            raw_len,
            grain_bytes,
            num_gtes_per_gt: num_gtes,
            overhead,
            compressed,
            gd,
            gt_cache: Mutex::new(None),
            grain_cache: Mutex::new(None),
        },
        warnings: Vec::new(),
    })
}

/// Parse a small VMware text descriptor pointing to one safe sibling flat extent file.
pub(crate) fn open_descriptor(path: &Path, file: &Input, raw_len: u64) -> Result<Vmdk> {
    if file.is_remote() {
        return Err(err_invalid(
            "remote HTTP/HTTPS VMDK text descriptors with external flat extents are not supported (use monolithicSparse/streamOptimized VMDK)",
        ));
    }
    if raw_len > MAX_DESCRIPTOR_BYTES {
        return Err(err_invalid("VMDK descriptor exceeds safety bound"));
    }
    let raw = read_bounded(file, raw_len, 0, raw_len as usize)?;
    let text =
        std::str::from_utf8(&raw).map_err(|_| err_invalid("VMDK descriptor is not valid UTF-8"))?;
    let mut extents = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with("parentFileNameHint=") {
            return Err(err_invalid(
                "VMDK descriptor references a parent backing file, which is not supported",
            ));
        }
        if trimmed.starts_with("RW ") || trimmed.starts_with("RDONLY ") {
            extents.push(trimmed);
        }
    }
    if extents.len() != 1 {
        return Err(err_invalid(format!(
            "VMDK descriptor must describe exactly one flat extent (found {})",
            extents.len()
        )));
    }
    let (sectors, kind, filename, offset_sectors) = parse_extent_line(extents[0])?;
    if kind != "FLAT" {
        return Err(err_invalid(format!(
            "VMDK descriptor extent kind {kind} is not supported (only FLAT)"
        )));
    }
    // Reject any path separator, parent reference, or absolute filename.
    if filename.is_empty()
        || filename.contains('/')
        || filename.contains('\\')
        || filename.contains('\0')
    {
        return Err(err_invalid(
            "VMDK flat extent filename escapes descriptor directory",
        ));
    }
    let rel = Path::new(&filename);
    let mut comps = rel.components();
    if !matches!(comps.next(), Some(Component::Normal(_))) || comps.next().is_some() {
        return Err(err_invalid(
            "VMDK flat extent filename must be a single sibling name",
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| err_invalid("VMDK descriptor has no parent directory"))?;
    let extent_path = parent.join(rel);
    let sym_meta = std::fs::symlink_metadata(&extent_path)
        .map_err(|e| err_invalid(format!("VMDK flat extent {filename} unavailable: {e}")))?;
    if sym_meta.file_type().is_symlink() || !sym_meta.is_file() {
        return Err(err_invalid(
            "VMDK flat extent must be a regular file, not a symlink",
        ));
    }
    let extent = BlockReader::open_raw(&extent_path, &sym_meta)?;
    let base_offset = offset_sectors
        .checked_mul(SECTOR)
        .ok_or_else(|| err_invalid("VMDK flat extent offset overflow"))?;
    let virtual_size = sectors
        .checked_mul(SECTOR)
        .ok_or_else(|| err_invalid("VMDK flat extent size overflow"))?;
    if virtual_size == 0 || virtual_size > MAX_VIRTUAL_BYTES {
        return Err(err_invalid("invalid VMDK flat extent size"));
    }
    let end = base_offset
        .checked_add(virtual_size)
        .ok_or_else(|| err_invalid("VMDK flat extent end overflow"))?;
    if end > extent.length {
        return Err(err_invalid(
            "VMDK flat extent file is shorter than descriptor specifies",
        ));
    }
    Ok(Vmdk {
        virtual_size,
        compressed: false,
        flat: true,
        kind: Kind::Flat {
            extent,
            base_offset,
        },
        warnings: Vec::new(),
    })
}

fn parse_extent_line(line: &str) -> Result<(u64, &str, String, u64)> {
    // Format: (RW|RDONLY) <sectors> <type> "<filename>" [<offset>]
    let mut parts = line.splitn(4, ' ');
    let _access = parts
        .next()
        .ok_or_else(|| err_invalid("short extent line"))?;
    let sectors: u64 = parts
        .next()
        .ok_or_else(|| err_invalid("missing VMDK extent sectors"))?
        .parse()
        .map_err(|_| err_invalid("invalid VMDK extent sector count"))?;
    let kind = parts
        .next()
        .ok_or_else(|| err_invalid("missing VMDK extent type"))?;
    let tail = parts
        .next()
        .ok_or_else(|| err_invalid("missing VMDK extent filename"))?
        .trim_start();
    let after_open = tail
        .strip_prefix('"')
        .ok_or_else(|| err_invalid("VMDK extent filename must be quoted"))?;
    let close = after_open
        .find('"')
        .ok_or_else(|| err_invalid("unterminated VMDK extent filename"))?;
    let filename = after_open[..close].to_owned();
    let rest = after_open[close + 1..].trim();
    let offset = if rest.is_empty() {
        0
    } else {
        rest.parse()
            .map_err(|_| err_invalid("invalid VMDK extent offset"))?
    };
    Ok((sectors, kind, filename, offset))
}
