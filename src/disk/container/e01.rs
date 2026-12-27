//! Expert Witness Format (EWF v1 / `.E01`–`.E99`, `.EAA`…) read-only adapter and writer.
//!
//! Layout reference: public EWF v1 binary specification (EnCase `.E01` file format, zero GPL
//! source). Supports single- and multi-segment reading, Adler-32 validation on every section
//! descriptor, `volume`/`data` table, `table`/`table2`, `hash`, `digest`, and uncompressed
//! chunk, zlib-compressed chunks (`flate2`), `header`/`header2` case metadata, and honest
//! refusal of EWF v2 (`EVF2\r\n\x81\0` -> `EWF_V2_UNSUPPORTED`).

use super::{
    ContainerInfo, ForensicWriteMeta, MAX_BLOCK_BYTES, MAX_TABLE_BYTES, MAX_VIRTUAL_BYTES,
    err_invalid,
    forensic_codecs::{Md5, adler32, hex_lower},
    invalid_data, le16, le32, le64, read_bounded,
};
use crate::{
    error::{Error, Result},
    safety::{
        platform::{Identify, Input as LocalInput, ReadOnlyInput},
        reader::{Backing as Input, BlockReader},
    },
};
use flate2::{Compression, read::ZlibDecoder, write::ZlibEncoder};
use sha1::{Digest as _, Sha1};
use sha2::Sha256;
use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::Mutex,
};

pub(crate) const EWF1_MAGIC: &[u8; 8] = b"EVF\t\r\n\xff\0";
pub(crate) const EWF2_MAGIC: &[u8; 8] = b"EVF2\r\n\x81\0";

const FILE_HEADER_LEN: usize = 13;
const SECTION_DESC_LEN: usize = 76;
const VOLUME_DATA_LEN: usize = 1052;
const VOLUME_LEGACY_LEN: usize = 94;
const TABLE_HEADER_LEN: usize = 24;
const HASH_DATA_LEN: usize = 36;
const DIGEST_DATA_LEN: usize = 80;
const MAX_SECTIONS_PER_SEG: usize = 100_000;
const MAX_SEGMENTS: usize = 1_024;
const MAX_HEADER_TEXT_BYTES: u64 = 16 * 1024 * 1024;
const DEFAULT_SECTORS_PER_CHUNK: u32 = 64;
const DEFAULT_BYTES_PER_SECTOR: u32 = 512;
pub(crate) const MIN_SEGMENT_BYTES: u64 = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct VolumeGeom {
    chunk_count: u32,
    sectors_per_chunk: u32,
    bytes_per_sector: u32,
    sector_count: u64,
    set_id: [u8; 16],
}

#[derive(Clone, Copy)]
struct ChunkLoc {
    seg_idx: usize,
    offset: u64,
    raw_len: usize,
    compressed: bool,
}

#[derive(Clone, Copy)]
struct SectorsSpan {
    data_start: u64,
    data_end: u64,
}

struct SegmentHandle {
    /// `None` for segment 0, which uses the caller's `&Input` passed to `read_at`.
    extra_file: Option<Input>,
}

pub(crate) struct E01 {
    virtual_size: u64,
    chunk_size: usize,
    segments: Vec<SegmentHandle>,
    chunks: Vec<ChunkLoc>,
    info: ContainerInfo,
    warnings: Vec<String>,
    cache: Mutex<Option<(usize, Vec<u8>)>>,
}

impl E01 {
    pub(crate) fn format(&self) -> &'static str {
        if self.segments.len() > 1 {
            "e01-multi"
        } else {
            "e01"
        }
    }

    pub(crate) fn virtual_size(&self) -> u64 {
        self.virtual_size
    }

    pub(crate) fn info(&self) -> &ContainerInfo {
        &self.info
    }

    pub(crate) fn warnings(&self) -> &[String] {
        &self.warnings
    }

    pub(crate) fn read_at(
        &self,
        first_file: &Input,
        offset: u64,
        out: &mut [u8],
    ) -> io::Result<()> {
        let mut pos = offset;
        let mut rest = out;
        let chunk_sz = self.chunk_size as u64;
        while !rest.is_empty() {
            let chunk_idx = usize::try_from(pos / chunk_sz)
                .map_err(|_| invalid_data("E01 chunk index overflow"))?;
            let in_chunk = (pos % chunk_sz) as usize;
            let take = ((chunk_sz - in_chunk as u64).min(rest.len() as u64)) as usize;
            let (dst, next) = rest.split_at_mut(take);

            if let Ok(guard) = self.cache.lock()
                && let Some((cached_idx, ref data)) = *guard
                && cached_idx == chunk_idx
            {
                let end = in_chunk
                    .checked_add(take)
                    .filter(|&e| e <= data.len())
                    .ok_or_else(|| invalid_data("E01 cached chunk shorter than read"))?;
                dst.copy_from_slice(&data[in_chunk..end]);
                pos += take as u64;
                rest = next;
                continue;
            }

            let decoded = self.load_chunk(first_file, chunk_idx)?;
            let end = in_chunk
                .checked_add(take)
                .filter(|&e| e <= decoded.len())
                .ok_or_else(|| invalid_data("E01 decoded chunk shorter than read"))?;
            dst.copy_from_slice(&decoded[in_chunk..end]);
            if let Ok(mut guard) = self.cache.lock() {
                *guard = Some((chunk_idx, decoded));
            }
            pos += take as u64;
            rest = next;
        }
        Ok(())
    }

    fn load_chunk(&self, first_file: &Input, chunk_idx: usize) -> io::Result<Vec<u8>> {
        let loc = *self
            .chunks
            .get(chunk_idx)
            .ok_or_else(|| invalid_data(format!("E01 chunk {chunk_idx} missing from table")))?;
        let file = match self.segments.get(loc.seg_idx) {
            Some(seg) => seg.extra_file.as_ref().unwrap_or(first_file),
            None => return Err(invalid_data("E01 segment handle index out of bounds")),
        };
        let chunk_start_byte = (chunk_idx as u64)
            .checked_mul(self.chunk_size as u64)
            .ok_or_else(|| invalid_data("E01 chunk byte offset overflow"))?;
        let expected_logical = self
            .virtual_size
            .saturating_sub(chunk_start_byte)
            .min(self.chunk_size as u64) as usize;

        let mut raw = vec![0u8; loc.raw_len];
        file.read_exact_at(&mut raw, loc.offset)?;

        if loc.compressed {
            let mut dec = ZlibDecoder::new(raw.as_slice());
            let mut out = Vec::with_capacity(self.chunk_size);
            dec.by_ref()
                .take((self.chunk_size as u64) + 1)
                .read_to_end(&mut out)
                .map_err(|e| invalid_data(format!("E01 zlib chunk {chunk_idx} failed: {e}")))?;
            if out.len() > self.chunk_size {
                return Err(invalid_data(format!(
                    "E01 chunk {chunk_idx} decompresses beyond chunk size {}",
                    self.chunk_size
                )));
            }
            if out.len() < expected_logical {
                return Err(invalid_data(format!(
                    "E01 chunk {chunk_idx} truncated ({} < {expected_logical})",
                    out.len()
                )));
            }
            Ok(out)
        } else {
            // Uncompressed EWF v1 chunk: raw bytes followed by 4-byte little-endian Adler-32.
            if raw.len() < 4 {
                return Err(invalid_data(format!(
                    "E01 uncompressed chunk {chunk_idx} shorter than Adler-32 trailer"
                )));
            }
            let payload_len = if raw.len() == self.chunk_size + 4 {
                self.chunk_size
            } else if raw.len() == expected_logical + 4 {
                expected_logical
            } else {
                return Err(invalid_data(format!(
                    "E01 uncompressed chunk {chunk_idx} unexpected size {} (expected {} or {})",
                    raw.len(),
                    self.chunk_size + 4,
                    expected_logical + 4
                )));
            };
            let stored = le32(&raw, payload_len)
                .ok_or_else(|| invalid_data("E01 chunk checksum missing"))?;
            let actual = adler32(&raw[..payload_len]);
            if stored != actual {
                return Err(invalid_data(format!(
                    "E01 uncompressed chunk {chunk_idx} Adler-32 mismatch (stored {stored:#010x}, got {actual:#010x})"
                )));
            }
            raw.truncate(payload_len);
            Ok(raw)
        }
    }
}

/// Open an EWF v1 container (`.E01` plus any sequential sibling segments `.E02`, …).
pub(crate) fn open(path: &Path, first_file: &Input, first_len: u64) -> Result<E01> {
    let mut segments = Vec::new();
    let mut chunks = Vec::new();
    let mut volume: Option<VolumeGeom> = None;
    let mut info = ContainerInfo::default();
    let mut header_seen = false;
    let mut header2_seen = false;
    let mut warnings = Vec::new();
    let mut seg_num: u16 = 1;

    let mut cur_path = path.to_path_buf();
    let mut cur_len = first_len;
    let mut extra_holder: Option<Input> = None;

    loop {
        if segments.len() >= MAX_SEGMENTS {
            return Err(err_invalid("E01 segment count exceeds safety limit"));
        }
        let seg_idx = segments.len();
        let file = extra_holder.as_ref().unwrap_or(first_file);

        let parsed = parse_segment(
            file,
            cur_len,
            seg_num,
            seg_idx,
            &mut volume,
            &mut info,
            &mut header_seen,
            &mut header2_seen,
            &mut chunks,
            &mut warnings,
        )?;
        segments.push(SegmentHandle {
            extra_file: extra_holder.take(),
        });

        match parsed {
            SegEnd::Done => break,
            SegEnd::Next => {
                if first_file.is_remote() {
                    return Err(err_invalid(
                        "multi-segment remote HTTP/HTTPS E01 images are not supported yet (use a single-segment .E01)",
                    ));
                }
                seg_num = seg_num
                    .checked_add(1)
                    .ok_or_else(|| err_invalid("E01 segment number overflow"))?;
                let next_path = sibling_segment_path(path, seg_num as usize)?;
                let sym_meta = fs::symlink_metadata(&next_path).map_err(|e| {
                    err_invalid(format!(
                        "missing EWF segment {} ({e})",
                        next_path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("next segment")
                    ))
                })?;
                if sym_meta.file_type().is_symlink() || !sym_meta.is_file() {
                    return Err(err_invalid(format!(
                        "EWF segment {} must be a regular file, not a symlink",
                        next_path.display()
                    )));
                }
                let expected_id = sym_meta.identify(&next_path)?;
                let (next_input, next_len) = LocalInput::open(&next_path, expected_id.as_ref())?;
                cur_path = next_path;
                cur_len = next_len;
                extra_holder = Some(Input::Local(next_input));
            }
        }
    }
    let _ = cur_path;

    let vol = volume.ok_or_else(|| err_invalid("E01 image contains no volume/disk section"))?;
    let chunk_size_u64 = u64::from(vol.sectors_per_chunk)
        .checked_mul(u64::from(vol.bytes_per_sector))
        .ok_or_else(|| err_invalid("E01 chunk size overflow"))?;
    if chunk_size_u64 == 0 || chunk_size_u64 > MAX_BLOCK_BYTES {
        return Err(err_invalid(format!(
            "E01 chunk size {chunk_size_u64} out of safe bounds"
        )));
    }
    let virtual_size = vol
        .sector_count
        .checked_mul(u64::from(vol.bytes_per_sector))
        .ok_or_else(|| err_invalid("E01 virtual size overflow"))?;
    if virtual_size == 0 || virtual_size > MAX_VIRTUAL_BYTES {
        return Err(err_invalid(format!(
            "E01 virtual disk size {virtual_size} out of safe bounds"
        )));
    }
    if chunks.len() != vol.chunk_count as usize {
        return Err(err_invalid(format!(
            "E01 chunk table count {} disagrees with volume chunk_count {}",
            chunks.len(),
            vol.chunk_count
        )));
    }
    let min_chunks = virtual_size.div_ceil(chunk_size_u64);
    if (vol.chunk_count as u64) < min_chunks {
        return Err(err_invalid(format!(
            "E01 volume chunk_count {} is too small for {virtual_size} bytes",
            vol.chunk_count
        )));
    }
    info.segment_count = Some(segments.len());

    Ok(E01 {
        virtual_size,
        chunk_size: chunk_size_u64 as usize,
        segments,
        chunks,
        info,
        warnings,
        cache: Mutex::new(None),
    })
}

enum SegEnd {
    Done,
    Next,
}

#[allow(clippy::too_many_arguments)]
fn parse_segment(
    file: &Input,
    seg_len: u64,
    expected_seg_num: u16,
    seg_idx: usize,
    volume: &mut Option<VolumeGeom>,
    info: &mut ContainerInfo,
    header_seen: &mut bool,
    header2_seen: &mut bool,
    chunks: &mut Vec<ChunkLoc>,
    warnings: &mut Vec<String>,
) -> Result<SegEnd> {
    if seg_len < (FILE_HEADER_LEN + SECTION_DESC_LEN) as u64 {
        return Err(err_invalid("E01 segment is truncated before first section"));
    }
    let hdr = read_bounded(file, seg_len, 0, FILE_HEADER_LEN)?;
    if hdr.starts_with(EWF2_MAGIC) {
        return Err(err_invalid(
            "EWF_V2_UNSUPPORTED: EWF v2 (.Ex01) format is not supported",
        ));
    }
    if !hdr.starts_with(EWF1_MAGIC) {
        return Err(err_invalid("E01 segment does not start with EWF v1 magic"));
    }
    let seg_no = le16(&hdr, 9).ok_or_else(|| err_invalid("E01 segment number missing"))?;
    if seg_no != expected_seg_num {
        return Err(err_invalid(format!(
            "E01 segment number mismatch: expected {expected_seg_num}, got {seg_no}"
        )));
    }

    let mut offset = FILE_HEADER_LEN as u64;
    let mut visited = HashSet::new();
    let mut sectors_spans: Vec<SectorsSpan> = Vec::new();
    let mut last_table_sig: Option<(u64, u32)> = None;
    let mut end_kind: Option<SegEnd> = None;

    for _ in 0..MAX_SECTIONS_PER_SEG {
        if !visited.insert(offset) {
            return Err(err_invalid("E01 section chain contains a cycle"));
        }
        let desc = read_bounded(file, seg_len, offset, SECTION_DESC_LEN)?;
        let stored_sum = le32(&desc, 72).ok_or_else(|| err_invalid("E01 descriptor truncated"))?;
        let calc_sum = adler32(&desc[..72]);
        if stored_sum != calc_sum {
            return Err(err_invalid(format!(
                "E01 section descriptor Adler-32 mismatch at offset {offset} (stored {stored_sum:#010x}, got {calc_sum:#010x})"
            )));
        }
        let name_end = desc[..16].iter().position(|&b| b == 0).unwrap_or(16);
        let name = std::str::from_utf8(&desc[..name_end])
            .map_err(|_| err_invalid("E01 section name is not valid UTF-8"))?;
        let next_offset = le64(&desc, 16).ok_or_else(|| err_invalid("E01 next offset missing"))?;
        let section_size =
            le64(&desc, 24).ok_or_else(|| err_invalid("E01 section size missing"))?;
        let data_start = offset
            .checked_add(SECTION_DESC_LEN as u64)
            .ok_or_else(|| err_invalid("E01 section offset overflow"))?;
        let data_len = if section_size == 0 {
            0
        } else if section_size >= SECTION_DESC_LEN as u64 {
            section_size - SECTION_DESC_LEN as u64
        } else {
            return Err(err_invalid(format!(
                "E01 section '{name}' has invalid size {section_size}"
            )));
        };
        let data_end = data_start
            .checked_add(data_len)
            .filter(|&e| e <= seg_len)
            .ok_or_else(|| err_invalid(format!("E01 section '{name}' extends past EOF")))?;

        match name {
            "header" => {
                if !*header2_seen && !*header_seen {
                    let raw = read_section_data(
                        file,
                        seg_len,
                        data_start,
                        data_len,
                        MAX_HEADER_TEXT_BYTES,
                    )?;
                    let text = decompress_header(&raw, false)?;
                    parse_encase_header(&text, info);
                    *header_seen = true;
                }
            }
            "header2" => {
                let raw =
                    read_section_data(file, seg_len, data_start, data_len, MAX_HEADER_TEXT_BYTES)?;
                let text = decompress_header(&raw, true)?;
                parse_encase_header(&text, info);
                *header2_seen = true;
            }
            "volume" | "disk" | "data" => {
                let raw = read_section_data(file, seg_len, data_start, data_len, 65_536)?;
                let geom = parse_volume(&raw, name)?;
                match volume {
                    None => *volume = Some(geom),
                    Some(prev) => {
                        if prev.chunk_count != geom.chunk_count
                            || prev.sectors_per_chunk != geom.sectors_per_chunk
                            || prev.bytes_per_sector != geom.bytes_per_sector
                            || prev.sector_count != geom.sector_count
                        {
                            return Err(err_invalid(format!(
                                "E01 segment {expected_seg_num} volume geometry disagrees with segment 1"
                            )));
                        }
                        if prev.set_id != [0u8; 16]
                            && geom.set_id != [0u8; 16]
                            && prev.set_id != geom.set_id
                        {
                            return Err(err_invalid(format!(
                                "E01 segment {expected_seg_num} set identifier GUID disagrees with segment 1"
                            )));
                        }
                    }
                }
            }
            "sectors" => {
                sectors_spans.push(SectorsSpan {
                    data_start,
                    data_end,
                });
            }
            "table" | "table2" => {
                let raw = read_section_data(file, seg_len, data_start, data_len, MAX_TABLE_BYTES)?;
                let (base_offset, entries) = parse_table(&raw, name)?;
                let sig = (base_offset, entries.len() as u32);
                if name == "table2" && last_table_sig == Some(sig) {
                    // Validated redundant mirror of the immediately preceding `table`.
                } else {
                    if name == "table" {
                        last_table_sig = Some(sig);
                    }
                    append_table_chunks(
                        seg_idx,
                        seg_len,
                        base_offset,
                        &entries,
                        &sectors_spans,
                        chunks,
                    )?;
                }
            }
            "hash" => {
                let raw = read_section_data(file, seg_len, data_start, data_len, 1024)?;
                if raw.len() != HASH_DATA_LEN {
                    return Err(err_invalid("E01 hash section has unexpected length"));
                }
                let stored =
                    le32(&raw, 32).ok_or_else(|| err_invalid("E01 hash checksum missing"))?;
                let actual = adler32(&raw[..32]);
                if stored != actual {
                    return Err(err_invalid("E01 hash section Adler-32 mismatch"));
                }
                info.md5 = Some(hex_lower(&raw[..16]));
            }
            "digest" => {
                let raw = read_section_data(file, seg_len, data_start, data_len, 1024)?;
                if raw.len() != DIGEST_DATA_LEN {
                    return Err(err_invalid("E01 digest section has unexpected length"));
                }
                let stored =
                    le32(&raw, 76).ok_or_else(|| err_invalid("E01 digest checksum missing"))?;
                let actual = adler32(&raw[..76]);
                if stored != actual {
                    return Err(err_invalid("E01 digest section Adler-32 mismatch"));
                }
                info.md5 = Some(hex_lower(&raw[..16]));
                info.sha1 = Some(hex_lower(&raw[16..36]));
            }
            "next" => {
                end_kind = Some(SegEnd::Next);
                break;
            }
            "done" => {
                end_kind = Some(SegEnd::Done);
                break;
            }
            "error2" | "session" | "ltree" => {
                warnings.push(format!("EWF_SECTION_SKIPPED section '{name}' ignored"));
            }
            _ => {}
        }

        if next_offset == offset {
            return Err(err_invalid(format!(
                "E01 section '{name}' terminates chain without done/next"
            )));
        }
        if next_offset >= seg_len {
            return Err(err_invalid(format!(
                "E01 section '{name}' next offset {next_offset} exceeds segment length {seg_len}"
            )));
        }
        offset = next_offset;
    }

    end_kind.ok_or_else(|| err_invalid("E01 section chain exceeded limit or lacked done/next"))
}

fn read_section_data(
    file: &Input,
    seg_len: u64,
    data_start: u64,
    data_len: u64,
    cap: u64,
) -> Result<Vec<u8>> {
    if data_len > cap {
        return Err(err_invalid(format!(
            "E01 section size {data_len} exceeds safety limit {cap}"
        )));
    }
    Ok(read_bounded(file, seg_len, data_start, data_len as usize)?)
}

fn parse_volume(raw: &[u8], name: &str) -> Result<VolumeGeom> {
    if raw.len() == VOLUME_DATA_LEN {
        let stored = le32(raw, VOLUME_DATA_LEN - 4)
            .ok_or_else(|| err_invalid("E01 volume checksum missing"))?;
        let actual = adler32(&raw[..VOLUME_DATA_LEN - 4]);
        if stored != actual {
            return Err(err_invalid(format!(
                "E01 {name} section Adler-32 mismatch (stored {stored:#010x}, got {actual:#010x})"
            )));
        }
    } else if raw.len() == VOLUME_LEGACY_LEN {
        let stored = le32(raw, VOLUME_LEGACY_LEN - 4)
            .ok_or_else(|| err_invalid("E01 legacy volume checksum missing"))?;
        let actual = adler32(&raw[..VOLUME_LEGACY_LEN - 4]);
        if stored != actual {
            return Err(err_invalid(format!(
                "E01 legacy {name} section Adler-32 mismatch (stored {stored:#010x}, got {actual:#010x})"
            )));
        }
    } else if raw.len() < 24 {
        return Err(err_invalid(format!(
            "E01 {name} section too short ({} bytes)",
            raw.len()
        )));
    }

    let chunk_count = le32(raw, 4).ok_or_else(|| err_invalid("E01 chunk_count missing"))?;
    let sectors_per_chunk =
        le32(raw, 8).ok_or_else(|| err_invalid("E01 sectors_per_chunk missing"))?;
    let bytes_per_sector =
        le32(raw, 12).ok_or_else(|| err_invalid("E01 bytes_per_sector missing"))?;
    let sector_count = if raw.len() >= VOLUME_DATA_LEN {
        le64(raw, 16).ok_or_else(|| err_invalid("E01 sector_count missing"))?
    } else {
        u64::from(le32(raw, 16).ok_or_else(|| err_invalid("E01 sector_count missing"))?)
    };
    let mut set_id = [0u8; 16];
    if raw.len() >= 0x50 {
        set_id.copy_from_slice(&raw[0x40..0x50]);
    }
    if chunk_count == 0 || sectors_per_chunk == 0 || bytes_per_sector == 0 || sector_count == 0 {
        return Err(err_invalid("E01 volume geometry contains zero field"));
    }
    Ok(VolumeGeom {
        chunk_count,
        sectors_per_chunk,
        bytes_per_sector,
        sector_count,
        set_id,
    })
}

fn parse_table(raw: &[u8], name: &str) -> Result<(u64, Vec<u32>)> {
    if raw.len() < TABLE_HEADER_LEN + 4 {
        return Err(err_invalid(format!("E01 {name} section too short")));
    }
    let stored_hdr =
        le32(raw, 20).ok_or_else(|| err_invalid("E01 table header checksum missing"))?;
    let calc_hdr = adler32(&raw[..20]);
    if stored_hdr != calc_hdr {
        return Err(err_invalid(format!(
            "E01 {name} header Adler-32 mismatch (stored {stored_hdr:#010x}, got {calc_hdr:#010x})"
        )));
    }
    let count = le32(raw, 0).ok_or_else(|| err_invalid("E01 table entry count missing"))? as usize;
    let base_offset = le64(raw, 8).ok_or_else(|| err_invalid("E01 table base offset missing"))?;
    let entries_bytes = count
        .checked_mul(4)
        .ok_or_else(|| err_invalid("E01 table byte size overflow"))?;
    let needed = TABLE_HEADER_LEN
        .checked_add(entries_bytes)
        .and_then(|v| v.checked_add(4))
        .ok_or_else(|| err_invalid("E01 table size overflow"))?;
    if raw.len() < needed {
        return Err(err_invalid(format!(
            "E01 {name} truncated ({} < {needed})",
            raw.len()
        )));
    }
    let table_slice = &raw[TABLE_HEADER_LEN..TABLE_HEADER_LEN + entries_bytes];
    let stored_sum = le32(raw, TABLE_HEADER_LEN + entries_bytes)
        .ok_or_else(|| err_invalid("E01 table entries checksum missing"))?;
    let calc_sum = adler32(table_slice);
    if stored_sum != calc_sum {
        return Err(err_invalid(format!(
            "E01 {name} entries Adler-32 mismatch (stored {stored_sum:#010x}, got {calc_sum:#010x})"
        )));
    }
    let mut entries = Vec::with_capacity(count);
    for chunk in table_slice.as_chunks::<4>().0 {
        entries.push(u32::from_le_bytes(*chunk));
    }
    Ok((base_offset, entries))
}

fn append_table_chunks(
    seg_idx: usize,
    seg_len: u64,
    base_offset: u64,
    entries: &[u32],
    sectors_spans: &[SectorsSpan],
    chunks: &mut Vec<ChunkLoc>,
) -> Result<()> {
    for (i, &entry) in entries.iter().enumerate() {
        let compressed = (entry & 0x8000_0000) != 0;
        let rel = u64::from(entry & 0x7FFF_FFFF);
        let abs = base_offset
            .checked_add(rel)
            .filter(|&v| v < seg_len)
            .ok_or_else(|| err_invalid("E01 chunk offset outside segment bounds"))?;

        let span = sectors_spans
            .iter()
            .rev()
            .find(|s| abs >= s.data_start && abs < s.data_end)
            .copied()
            .ok_or_else(|| {
                err_invalid("E01 chunk offset does not fall inside a sectors section")
            })?;

        let end = if i + 1 < entries.len() {
            let next_rel = u64::from(entries[i + 1] & 0x7FFF_FFFF);
            let next_abs = base_offset
                .checked_add(next_rel)
                .ok_or_else(|| err_invalid("E01 next chunk offset overflow"))?;
            if next_abs > abs && next_abs <= span.data_end {
                next_abs
            } else {
                span.data_end
            }
        } else {
            span.data_end
        };

        let raw_len_u64 = end
            .checked_sub(abs)
            .filter(|&v| v > 0 && v <= MAX_BLOCK_BYTES + 65_536)
            .ok_or_else(|| err_invalid("E01 chunk stored length invalid"))?;
        chunks.push(ChunkLoc {
            seg_idx,
            offset: abs,
            raw_len: raw_len_u64 as usize,
            compressed,
        });
    }
    Ok(())
}

fn decompress_header(raw: &[u8], utf16: bool) -> Result<String> {
    let mut dec = ZlibDecoder::new(raw);
    let mut out = Vec::new();
    dec.by_ref()
        .take(MAX_HEADER_TEXT_BYTES + 1)
        .read_to_end(&mut out)
        .map_err(|e| err_invalid(format!("E01 header zlib decompression failed: {e}")))?;
    if out.len() as u64 > MAX_HEADER_TEXT_BYTES {
        return Err(err_invalid("E01 header text exceeds safety bound"));
    }
    if utf16 {
        let bytes = out.strip_prefix(&[0xFF, 0xFE]).unwrap_or(&out);
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .take_while(|&u| u != 0)
            .collect();
        Ok(String::from_utf16_lossy(&units))
    } else {
        let end = out.iter().position(|&b| b == 0).unwrap_or(out.len());
        Ok(String::from_utf8_lossy(&out[..end]).into_owned())
    }
}

fn parse_encase_header(text: &str, info: &mut ContainerInfo) {
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() < 4 {
        return;
    }
    let keys: Vec<&str> = lines[2].split('\t').collect();
    let vals: Vec<&str> = lines[3].split('\t').collect();
    for (k, v) in keys.iter().zip(vals.iter()) {
        let val = v.trim();
        if val.is_empty() {
            continue;
        }
        match *k {
            "c" => info.case_number = Some(val.to_owned()),
            "n" => info.evidence_number = Some(val.to_owned()),
            "a" => info.description = Some(val.to_owned()),
            "e" => info.examiner = Some(val.to_owned()),
            "t" => info.notes = Some(val.to_owned()),
            "m" => info.acquisition_date = Some(val.to_owned()),
            _ => {}
        }
    }
}

/// Compute the safe same-directory path for 1-based EWF segment `seg_num` (`.E01`..`.E99`, `.EAA`..).
pub(crate) fn sibling_segment_path(base_path: &Path, seg_num: usize) -> Result<PathBuf> {
    if seg_num == 0 || seg_num > MAX_SEGMENTS {
        return Err(err_invalid(format!("invalid EWF segment number {seg_num}")));
    }
    let lowercase = base_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.starts_with('e'));
    let ext = segment_extension(seg_num, lowercase)?;
    let stem = base_path
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or_else(|| err_invalid("E01 path has no valid file stem"))?;
    let parent = base_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    Ok(parent.join(format!("{stem}.{ext}")))
}

fn segment_extension(seg_num: usize, lowercase: bool) -> Result<String> {
    let raw = if seg_num <= 99 {
        format!("E{seg_num:02}")
    } else {
        let idx = seg_num - 100;
        let first = idx / (26 * 26);
        let rem = idx % (26 * 26);
        let second = rem / 26;
        let third = rem % 26;
        if first >= 26 {
            return Err(err_invalid("EWF segment count exceeds EZZ..ZZZ bound"));
        }
        format!(
            "{}{}{}",
            (b'E' + first as u8) as char,
            (b'A' + second as u8) as char,
            (b'A' + third as u8) as char
        )
    };
    Ok(if lowercase {
        raw.to_ascii_lowercase()
    } else {
        raw
    })
}

/// Output summary produced by [`write_e01`].
pub(crate) struct E01WriteResult {
    pub segments: Vec<PathBuf>,
    pub sha256: String,
    pub md5: String,
    pub sha1: String,
}

/// Write a spec-valid EWF v1 `.E01` image (and `.E02`… when `segment_size` is given) from a custom chunk reader.
///
/// The caller must validate output safety against the source before calling.
pub(crate) fn write_e01_from(
    total: u64,
    out_path: &Path,
    meta: &ForensicWriteMeta,
    segment_size: Option<u64>,
    assert_safe_path: impl Fn(&Path) -> Result<()>,
    mut read_chunk: impl FnMut(u64, &mut [u8]) -> Result<()>,
) -> Result<E01WriteResult> {
    if total == 0 {
        return Err(Error::Invalid("source image is empty".into()));
    }
    if let Some(limit) = segment_size
        && limit < MIN_SEGMENT_BYTES
    {
        return Err(Error::Usage(format!(
            "--segment-size must be at least {MIN_SEGMENT_BYTES} bytes"
        )));
    }
    if out_path.exists() {
        return Err(Error::Output(format!(
            "output image {} already exists",
            out_path.display()
        )));
    }

    let bytes_per_sector = DEFAULT_BYTES_PER_SECTOR;
    let sectors_per_chunk = DEFAULT_SECTORS_PER_CHUNK;
    let chunk_size = (bytes_per_sector * sectors_per_chunk) as usize;
    let sector_count = total.div_ceil(u64::from(bytes_per_sector));
    let chunk_count_u64 = sector_count.div_ceil(u64::from(sectors_per_chunk));
    let chunk_count = u32::try_from(chunk_count_u64)
        .map_err(|_| Error::Invalid("source too large for EWF v1 u32 chunk_count".into()))?;
    let set_id = derive_set_id(total, meta);
    let volume_data = build_volume_data(
        chunk_count,
        sectors_per_chunk,
        bytes_per_sector,
        sector_count,
        set_id,
    );
    let now_str = chrono::Utc::now().format("%Y %m %d %H %M %S").to_string();
    let header_raw = build_encase_header_bytes(meta, &now_str, false)?;
    let header2_raw = build_encase_header_bytes(meta, &now_str, true)?;

    let mut md5_h = Md5::new();
    let mut sha1_h = Sha1::new();
    let mut sha256_h = Sha256::new();

    let mut seg_paths = Vec::new();
    let mut chunk_idx = 0u32;
    let mut seg_num = 1usize;
    let mut raw_buf = vec![0u8; chunk_size];

    while chunk_idx < chunk_count {
        let seg_path = if seg_num == 1 {
            out_path.to_path_buf()
        } else {
            sibling_segment_path(out_path, seg_num)?
        };
        assert_safe_path(&seg_path)?;
        if seg_path.exists() {
            return Err(Error::Output(format!(
                "output EWF segment {} already exists",
                seg_path.display()
            )));
        }
        let mut f = open_new_nofollow(&seg_path)?;
        seg_paths.push(seg_path);

        // 13-byte EWF v1 file header.
        let mut fhdr = [0u8; FILE_HEADER_LEN];
        fhdr[..8].copy_from_slice(EWF1_MAGIC);
        fhdr[8] = 0x01;
        fhdr[9..11].copy_from_slice(&(seg_num as u16).to_le_bytes());
        f.write_all(&fhdr)?;

        if seg_num == 1 {
            write_section(&mut f, "header", &header_raw)?;
            write_section(&mut f, "header2", &header2_raw)?;
            write_section(&mut f, "volume", &volume_data)?;
        } else {
            write_section(&mut f, "data", &volume_data)?;
        }

        // Write `sectors` section descriptor placeholder and stream chunks.
        let sectors_desc_off = f.stream_position()?;
        let sectors_data_start = sectors_desc_off + SECTION_DESC_LEN as u64;
        f.write_all(&[0u8; SECTION_DESC_LEN])?;

        let mut table_entries: Vec<u32> = Vec::new();
        let mut rel_off = 0u64;
        // Reserve generous room for table + table2 + hash + digest + done/next.
        let trailer_budget = 4096u64;

        while chunk_idx < chunk_count {
            let byte_off = u64::from(chunk_idx) * chunk_size as u64;
            let valid_len = total.saturating_sub(byte_off).min(chunk_size as u64) as usize;
            raw_buf.fill(0);
            if valid_len > 0 {
                read_chunk(byte_off, &mut raw_buf[..valid_len])?;
                md5_h.update(&raw_buf[..valid_len]);
                sha1_h.update(&raw_buf[..valid_len]);
                sha256_h.update(&raw_buf[..valid_len]);
            }

            let mut enc = ZlibEncoder::new(Vec::with_capacity(chunk_size / 2), Compression::fast());
            enc.write_all(&raw_buf)?;
            let compressed = enc.finish()?;

            let (chunk_bytes, flag): (Vec<u8>, u32) = if compressed.len() < chunk_size + 4 {
                (compressed, 0x8000_0000)
            } else {
                let mut v = Vec::with_capacity(chunk_size + 4);
                v.extend_from_slice(&raw_buf);
                v.extend_from_slice(&adler32(&raw_buf).to_le_bytes());
                (v, 0)
            };

            if let Some(limit) = segment_size {
                let projected = sectors_data_start
                    .saturating_add(rel_off)
                    .saturating_add(chunk_bytes.len() as u64)
                    .saturating_add(trailer_budget)
                    .saturating_add((table_entries.len() as u64 + 1) * 8);
                if !table_entries.is_empty() && projected > limit {
                    // Roll back? Wait: we already hashed `raw_buf`! Write it in THIS segment?
                    // To avoid double-hashing, emit this chunk into the current segment and break right after.
                    let entry = (u32::try_from(rel_off)
                        .map_err(|_| Error::Invalid("EWF segment offset exceeded 2 GiB".into()))?)
                        | flag;
                    f.write_all(&chunk_bytes)?;
                    table_entries.push(entry);
                    chunk_idx += 1;
                    break;
                }
            }
            if rel_off > 0x7FFF_FFFF {
                return Err(Error::Invalid(
                    "EWF segment sectors exceeded 2 GiB offset limit; pass --segment-size".into(),
                ));
            }
            let entry = (rel_off as u32) | flag;
            f.write_all(&chunk_bytes)?;
            rel_off += chunk_bytes.len() as u64;
            table_entries.push(entry);
            chunk_idx += 1;

            if let Some(limit) = segment_size {
                let projected = sectors_data_start
                    .saturating_add(rel_off)
                    .saturating_add(trailer_budget)
                    .saturating_add(table_entries.len() as u64 * 8);
                if projected >= limit && chunk_idx < chunk_count {
                    break;
                }
            }
        }

        let sectors_end = f.stream_position()?;
        let sectors_size = sectors_end - sectors_desc_off;
        let sectors_desc = build_descriptor("sectors", sectors_end, sectors_size);
        f.seek(SeekFrom::Start(sectors_desc_off))?;
        f.write_all(&sectors_desc)?;
        f.seek(SeekFrom::Start(sectors_end))?;

        let table_data = build_table_data(sectors_data_start, &table_entries);
        write_section(&mut f, "table", &table_data)?;
        write_section(&mut f, "table2", &table_data)?;

        if chunk_idx >= chunk_count {
            let md5_bytes = md5_h.clone().finalize();
            let sha1_bytes: [u8; 20] = sha1_h.clone().finalize().into();

            let mut hash_data = [0u8; HASH_DATA_LEN];
            hash_data[..16].copy_from_slice(&md5_bytes);
            let hash_sum = adler32(&hash_data[..32]);
            hash_data[32..36].copy_from_slice(&hash_sum.to_le_bytes());
            write_section(&mut f, "hash", &hash_data)?;

            let mut digest_data = [0u8; DIGEST_DATA_LEN];
            digest_data[..16].copy_from_slice(&md5_bytes);
            digest_data[16..36].copy_from_slice(&sha1_bytes);
            let digest_sum = adler32(&digest_data[..76]);
            digest_data[76..80].copy_from_slice(&digest_sum.to_le_bytes());
            write_section(&mut f, "digest", &digest_data)?;

            let done_off = f.stream_position()?;
            f.write_all(&build_descriptor("done", done_off, SECTION_DESC_LEN as u64))?;
        } else {
            let next_off = f.stream_position()?;
            f.write_all(&build_descriptor("next", next_off, SECTION_DESC_LEN as u64))?;
        }
        f.sync_all()?;
        seg_num += 1;
    }

    let md5_hex = hex_lower(&md5_h.finalize());
    let sha1_hex = hex_lower(&sha1_h.finalize());
    let sha256_hex = hex_lower(&sha256_h.finalize());

    Ok(E01WriteResult {
        segments: seg_paths,
        sha256: sha256_hex,
        md5: md5_hex,
        sha1: sha1_hex,
    })
}

/// Write a spec-valid EWF v1 `.E01` image (and `.E02`… when `segment_size` is given).
///
/// The caller must validate output safety against the source before calling.
#[allow(dead_code)]
pub(crate) fn write_e01(
    reader: &mut BlockReader,
    out_path: &Path,
    meta: &ForensicWriteMeta,
    segment_size: Option<u64>,
    assert_safe_path: impl Fn(&Path) -> Result<()>,
) -> Result<E01WriteResult> {
    let total = reader.length;
    write_e01_from(
        total,
        out_path,
        meta,
        segment_size,
        assert_safe_path,
        |off, buf| reader.read(off, buf),
    )
}

fn build_descriptor(kind: &str, next_offset: u64, section_size: u64) -> [u8; SECTION_DESC_LEN] {
    let mut desc = [0u8; SECTION_DESC_LEN];
    let bytes = kind.as_bytes();
    let n = bytes.len().min(16);
    desc[..n].copy_from_slice(&bytes[..n]);
    desc[16..24].copy_from_slice(&next_offset.to_le_bytes());
    desc[24..32].copy_from_slice(&section_size.to_le_bytes());
    let sum = adler32(&desc[..72]);
    desc[72..76].copy_from_slice(&sum.to_le_bytes());
    desc
}

fn write_section(f: &mut File, kind: &str, data: &[u8]) -> Result<()> {
    let off = f.stream_position()?;
    let size = (SECTION_DESC_LEN + data.len()) as u64;
    let desc = build_descriptor(kind, off + size, size);
    f.write_all(&desc)?;
    f.write_all(data)?;
    Ok(())
}

fn build_volume_data(
    chunk_count: u32,
    sectors_per_chunk: u32,
    bytes_per_sector: u32,
    sector_count: u64,
    set_id: [u8; 16],
) -> [u8; VOLUME_DATA_LEN] {
    let mut d = [0u8; VOLUME_DATA_LEN];
    d[0] = 0x01; // fixed disk
    d[4..8].copy_from_slice(&chunk_count.to_le_bytes());
    d[8..12].copy_from_slice(&sectors_per_chunk.to_le_bytes());
    d[12..16].copy_from_slice(&bytes_per_sector.to_le_bytes());
    d[16..24].copy_from_slice(&sector_count.to_le_bytes());
    d[0x24] = 0x01; // image media flag
    d[0x34] = 0x01; // fast compression level
    d[0x38..0x3C].copy_from_slice(&sectors_per_chunk.to_le_bytes()); // error granularity
    d[0x40..0x50].copy_from_slice(&set_id);
    let sum = adler32(&d[..VOLUME_DATA_LEN - 4]);
    d[VOLUME_DATA_LEN - 4..].copy_from_slice(&sum.to_le_bytes());
    d
}

fn build_table_data(base_offset: u64, entries: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(TABLE_HEADER_LEN + entries.len() * 4 + 4);
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&base_offset.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    let hdr_sum = adler32(&out[..20]);
    out.extend_from_slice(&hdr_sum.to_le_bytes());
    let start = out.len();
    for &e in entries {
        out.extend_from_slice(&e.to_le_bytes());
    }
    let body_sum = adler32(&out[start..]);
    out.extend_from_slice(&body_sum.to_le_bytes());
    out
}

fn sanitize_header_field(v: Option<&str>) -> String {
    v.unwrap_or("")
        .chars()
        .map(|c| {
            if matches!(c, '\t' | '\r' | '\n' | '\0') {
                ' '
            } else {
                c
            }
        })
        .collect()
}

fn build_encase_header_bytes(
    meta: &ForensicWriteMeta,
    now_str: &str,
    utf16: bool,
) -> Result<Vec<u8>> {
    let ver = env!("CARGO_PKG_VERSION");
    let text = format!(
        "1\nmain\nc\tn\ta\te\tt\tav\tov\tm\tu\tp\n{}\t{}\t{}\t{}\t\tnecrofs-{ver}\t{}\t{now_str}\t{now_str}\t0\n\n",
        sanitize_header_field(meta.case_number.as_deref()),
        sanitize_header_field(meta.evidence_number.as_deref()),
        sanitize_header_field(meta.description.as_deref()),
        sanitize_header_field(meta.examiner.as_deref()),
        std::env::consts::OS,
    );
    let raw = if utf16 {
        let mut b = Vec::with_capacity(2 + text.len() * 2);
        b.extend_from_slice(&[0xFF, 0xFE]);
        for u in text.encode_utf16() {
            b.extend_from_slice(&u.to_le_bytes());
        }
        b
    } else {
        text.into_bytes()
    };
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&raw)?;
    Ok(enc.finish()?)
}

fn derive_set_id(total: u64, meta: &ForensicWriteMeta) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(b"necrofs-ewf-v1");
    h.update(total.to_le_bytes());
    h.update(
        chrono::Utc::now()
            .timestamp_nanos_opt()
            .unwrap_or(0)
            .to_le_bytes(),
    );
    h.update(std::process::id().to_le_bytes());
    if let Some(c) = &meta.case_number {
        h.update(c.as_bytes());
    }
    let digest = h.finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    id[6] = (id[6] & 0x0F) | 0x40;
    id[8] = (id[8] & 0x3F) | 0x80;
    id
}

fn open_new_nofollow(path: &Path) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    }
    Ok(opts.open(path)?)
}
