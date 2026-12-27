//! Advanced Forensic Format 4 (AFF4 v1.0) read-only adapter and ZIP64 writer.
//!
//! Layout reference: public AFF4 v1.0 specification (aff4.org: ZIP/ZIP64 container,
//! `container.description`, `information.turtle` RDF metadata, Bevy chunk streams with
//! 12-byte `(offset: u64, length: u32)` `.index` files, and `aff4:Map` sparse/virtual
//! streams with `map` + `idx` files). Zero GPL source, zero new external crates.

use super::{
    ContainerInfo, ForensicWriteMeta, MAX_BLOCK_BYTES, MAX_TABLE_BYTES, MAX_VIRTUAL_BYTES,
    err_invalid,
    forensic_codecs::{
        Md5, hex_lower, lz4_compress, lz4_decompress, snappy_compress, snappy_decompress,
    },
    invalid_data, le16, le32, le64, read_bounded,
};
use crate::{
    disk::crc32,
    error::{Error, Result},
    safety::reader::{Backing as Input, BlockReader},
};
use flate2::{
    Compression,
    read::{DeflateDecoder, ZlibDecoder},
    write::ZlibEncoder,
};
use sha2::{Digest as _, Sha256};
use std::{
    collections::HashMap,
    fs::{File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::Path,
    sync::Mutex,
};

const ZIP_LOCAL_SIG: u32 = 0x0403_4b50;
const ZIP_CD_SIG: u32 = 0x0201_4b50;
const ZIP_EOCD_SIG: u32 = 0x0605_4b50;
const ZIP64_EOCD_SIG: u32 = 0x0606_4b50;
const ZIP64_LOCATOR_SIG: u32 = 0x0706_4b50;
const ZIP64_EXTRA_ID: u16 = 0x0001;

const MAX_ZIP_ENTRIES: usize = 200_000;
const MAX_TURTLE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_TURTLE_TRIPLES: usize = 200_000;
const MAX_MAP_RANGES: usize = 2_000_000;
const DEFAULT_CHUNK_SIZE: usize = 32 * 1024;
const DEFAULT_CHUNKS_PER_SEGMENT: usize = 1024;

const AFF4_NS: &str = "http://aff4.org/Schema#";
const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";

/// Compression codec used inside AFF4 Bevy chunks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Aff4Codec {
    Stored,
    #[default]
    Deflate,
    Snappy,
    Lz4,
}

impl Aff4Codec {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Stored => "stored",
            Self::Deflate => "deflate",
            Self::Snappy => "snappy",
            Self::Lz4 => "lz4",
        }
    }

    fn uri(self) -> &'static str {
        match self {
            Self::Stored => "http://aff4.org/Schema#stored",
            Self::Deflate => "https://www.ietf.org/rfc/rfc1950.txt",
            Self::Snappy => "http://code.google.com/p/snappy/",
            Self::Lz4 => "https://code.google.com/p/lz4/",
        }
    }

    fn from_uri(uri: &str) -> Result<Self> {
        let lower = uri.to_ascii_lowercase();
        if lower.is_empty()
            || lower.ends_with("#stored")
            || lower == "stored"
            || lower.contains("nullcompressor")
        {
            Ok(Self::Stored)
        } else if lower.contains("rfc1950")
            || lower.contains("rfc1951")
            || lower.contains("deflate")
            || lower.contains("zlib")
        {
            Ok(Self::Deflate)
        } else if lower.contains("snappy") {
            Ok(Self::Snappy)
        } else if lower.contains("lz4") {
            Ok(Self::Lz4)
        } else {
            Err(err_invalid(format!(
                "unsupported AFF4 compression method: {uri}"
            )))
        }
    }
}

#[derive(Clone, Debug)]
struct ZipEntry {
    method: u16,
    comp_size: u64,
    uncomp_size: u64,
    local_header_offset: u64,
    encrypted: bool,
}

struct ZipArchive {
    raw_len: u64,
    entries: HashMap<String, ZipEntry>,
}

impl ZipArchive {
    fn open(file: &Input, raw_len: u64) -> Result<Option<Self>> {
        if raw_len < 22 {
            return Ok(None);
        }
        let search_len = raw_len.min(65_535 + 22) as usize;
        let search_off = raw_len - search_len as u64;
        let tail = read_bounded(file, raw_len, search_off, search_len)?;
        let Some(rel_eocd) = find_eocd(&tail) else {
            return Ok(None);
        };
        let eocd_off = search_off + rel_eocd as u64;
        let eocd = &tail[rel_eocd..];
        let mut total_entries = u64::from(le16(eocd, 10).unwrap_or(0));
        let mut cd_size = u64::from(le32(eocd, 12).unwrap_or(0));
        let mut cd_offset = u64::from(le32(eocd, 16).unwrap_or(0));

        if total_entries == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF {
            if eocd_off < 20 {
                return Err(err_invalid("AFF4 ZIP64 locator truncated"));
            }
            let loc = read_bounded(file, raw_len, eocd_off - 20, 20)?;
            if le32(&loc, 0) != Some(ZIP64_LOCATOR_SIG) {
                return Err(err_invalid("AFF4 ZIP64 EOCD locator signature invalid"));
            }
            let z64_off = le64(&loc, 8).ok_or_else(|| err_invalid("ZIP64 EOCD offset missing"))?;
            let z64 = read_bounded(file, raw_len, z64_off, 56)?;
            if le32(&z64, 0) != Some(ZIP64_EOCD_SIG) {
                return Err(err_invalid("AFF4 ZIP64 EOCD signature invalid"));
            }
            total_entries = le64(&z64, 32).ok_or_else(|| err_invalid("ZIP64 entries missing"))?;
            cd_size = le64(&z64, 40).ok_or_else(|| err_invalid("ZIP64 cd_size missing"))?;
            cd_offset = le64(&z64, 48).ok_or_else(|| err_invalid("ZIP64 cd_offset missing"))?;
        }

        if total_entries as usize > MAX_ZIP_ENTRIES {
            return Ok(None);
        }
        if cd_size > MAX_TABLE_BYTES {
            return Ok(None);
        }
        let cd_end = cd_offset
            .checked_add(cd_size)
            .filter(|&e| e <= raw_len)
            .ok_or_else(|| err_invalid("ZIP central directory extends past EOF"))?;
        let _ = cd_end;

        let cd = read_bounded(file, raw_len, cd_offset, cd_size as usize)?;
        let mut entries = HashMap::with_capacity((total_entries as usize).min(1024));
        let mut pos = 0usize;
        for _ in 0..total_entries {
            if pos + 46 > cd.len() || le32(&cd, pos) != Some(ZIP_CD_SIG) {
                return Err(err_invalid("ZIP central directory entry corrupt"));
            }
            let gp_flag = le16(&cd, pos + 8).unwrap_or(0);
            let method = le16(&cd, pos + 10).unwrap_or(0);
            let mut comp_size = u64::from(le32(&cd, pos + 20).unwrap_or(0));
            let mut uncomp_size = u64::from(le32(&cd, pos + 24).unwrap_or(0));
            let name_len = usize::from(le16(&cd, pos + 28).unwrap_or(0));
            let extra_len = usize::from(le16(&cd, pos + 30).unwrap_or(0));
            let comment_len = usize::from(le16(&cd, pos + 32).unwrap_or(0));
            let mut local_header_offset = u64::from(le32(&cd, pos + 42).unwrap_or(0));

            let name_start = pos + 46;
            let extra_start = name_start
                .checked_add(name_len)
                .filter(|&e| e <= cd.len())
                .ok_or_else(|| err_invalid("ZIP entry name truncated"))?;
            let extra_end = extra_start
                .checked_add(extra_len)
                .filter(|&e| e <= cd.len())
                .ok_or_else(|| err_invalid("ZIP entry extra field truncated"))?;
            let next_pos = extra_end
                .checked_add(comment_len)
                .filter(|&e| e <= cd.len())
                .ok_or_else(|| err_invalid("ZIP entry comment truncated"))?;

            let name = String::from_utf8_lossy(&cd[name_start..extra_start]).into_owned();
            parse_zip64_extra(
                &cd[extra_start..extra_end],
                &mut uncomp_size,
                &mut comp_size,
                &mut local_header_offset,
            );
            entries.insert(
                name,
                ZipEntry {
                    method,
                    comp_size,
                    uncomp_size,
                    local_header_offset,
                    encrypted: (gp_flag & 0x0001) != 0,
                },
            );
            pos = next_pos;
        }

        if !entries.contains_key("information.turtle") {
            return Ok(None);
        }
        Ok(Some(Self { raw_len, entries }))
    }

    fn data_offset(&self, file: &Input, entry: &ZipEntry) -> io::Result<u64> {
        let lfh = read_bounded(file, self.raw_len, entry.local_header_offset, 30)?;
        if le32(&lfh, 0) != Some(ZIP_LOCAL_SIG) {
            return Err(invalid_data("AFF4 ZIP local file header signature invalid"));
        }
        let name_len = u64::from(le16(&lfh, 26).unwrap_or(0));
        let extra_len = u64::from(le16(&lfh, 28).unwrap_or(0));
        let data_off = entry
            .local_header_offset
            .checked_add(30)
            .and_then(|v| v.checked_add(name_len))
            .and_then(|v| v.checked_add(extra_len))
            .ok_or_else(|| invalid_data("AFF4 ZIP data offset overflow"))?;
        let data_end = data_off
            .checked_add(entry.comp_size)
            .ok_or_else(|| invalid_data("AFF4 ZIP data end overflow"))?;
        if data_end > self.raw_len {
            return Err(invalid_data("AFF4 ZIP entry data extends past EOF"));
        }
        Ok(data_off)
    }

    fn read_entry(&self, file: &Input, name: &str, max_bytes: u64) -> Result<Vec<u8>> {
        let entry = self
            .entries
            .get(name)
            .ok_or_else(|| err_invalid(format!("AFF4 missing ZIP entry '{name}'")))?;
        if entry.encrypted {
            return Err(err_invalid(format!(
                "AFF4_ENCRYPTED: entry '{name}' is encrypted and not supported"
            )));
        }
        if entry.uncomp_size > max_bytes
            || entry.comp_size > max_bytes.saturating_mul(2).max(1024 * 1024)
        {
            return Err(err_invalid(format!(
                "AFF4 ZIP entry '{name}' exceeds safety bound"
            )));
        }
        let data_off = self.data_offset(file, entry)?;
        let raw = read_bounded(file, self.raw_len, data_off, entry.comp_size as usize)?;
        match entry.method {
            0 => {
                if entry.comp_size != entry.uncomp_size {
                    return Err(err_invalid(format!(
                        "AFF4 stored entry '{name}' comp_size != uncomp_size"
                    )));
                }
                Ok(raw)
            }
            8 => {
                let mut dec = DeflateDecoder::new(raw.as_slice());
                let mut out = Vec::with_capacity((entry.uncomp_size as usize).min(1024 * 1024));
                dec.by_ref()
                    .take(max_bytes + 1)
                    .read_to_end(&mut out)
                    .map_err(|e| {
                        err_invalid(format!("AFF4 ZIP deflate failed for '{name}': {e}"))
                    })?;
                if out.len() as u64 != entry.uncomp_size {
                    return Err(err_invalid(format!(
                        "AFF4 ZIP entry '{name}' decompressed size mismatch"
                    )));
                }
                Ok(out)
            }
            other => Err(err_invalid(format!(
                "AFF4 ZIP entry '{name}' uses unsupported method {other}"
            ))),
        }
    }
}

fn find_eocd(tail: &[u8]) -> Option<usize> {
    if tail.len() < 22 {
        return None;
    }
    for i in (0..=tail.len() - 22).rev() {
        if le32(tail, i) == Some(ZIP_EOCD_SIG) {
            let comment_len = usize::from(le16(tail, i + 20).unwrap_or(0));
            if i + 22 + comment_len == tail.len() {
                return Some(i);
            }
        }
    }
    None
}

fn parse_zip64_extra(
    extra: &[u8],
    uncomp_size: &mut u64,
    comp_size: &mut u64,
    local_off: &mut u64,
) {
    let mut pos = 0usize;
    while pos + 4 <= extra.len() {
        let id = le16(extra, pos).unwrap_or(0);
        let size = usize::from(le16(extra, pos + 2).unwrap_or(0));
        let Some(data) = extra.get(pos + 4..pos + 4 + size) else {
            break;
        };
        if id == ZIP64_EXTRA_ID {
            let mut ep = 0usize;
            if *uncomp_size == u32::MAX as u64
                && let Some(v) = le64(data, ep)
            {
                *uncomp_size = v;
                ep += 8;
            }
            if *comp_size == u32::MAX as u64
                && let Some(v) = le64(data, ep)
            {
                *comp_size = v;
                ep += 8;
            }
            if *local_off == u32::MAX as u64
                && let Some(v) = le64(data, ep)
            {
                *local_off = v;
            }
            break;
        }
        pos += 4 + size;
    }
}

/// Robustness-harness entry: [`parse_zip64_extra`] with every field set to the ZIP64 sentinel.
pub(crate) fn fuzz_parse_zip64_extra(extra: &[u8]) -> (u64, u64, u64) {
    let (mut uncomp, mut comp, mut local) = (
        u64::from(u32::MAX),
        u64::from(u32::MAX),
        u64::from(u32::MAX),
    );
    parse_zip64_extra(extra, &mut uncomp, &mut comp, &mut local);
    (uncomp, comp, local)
}

/// Robustness-harness entry: [`parse_turtle`], returning the number of triples.
pub(crate) fn fuzz_parse_turtle(input: &str) -> Result<usize> {
    parse_turtle(input).map(|t| t.len())
}

#[derive(Clone, Copy, Debug)]
struct BevyIndexEntry {
    offset: u64,
    length: u32,
}

struct ImageStream {
    size: u64,
    chunk_size: usize,
    chunks_per_segment: usize,
    codec: Aff4Codec,
    segments: Vec<(u64, Vec<BevyIndexEntry>, Option<Vec<u8>>)>,
}

#[derive(Clone, Copy, Debug)]
struct MapRange {
    map_offset: u64,
    length: u64,
    target_offset: u64,
    target_id: u32,
}

enum MapTarget {
    Zero,
    Stream(usize),
}

enum Backing {
    Stream(usize),
    Map {
        ranges: Vec<MapRange>,
        targets: Vec<MapTarget>,
    },
}

pub(crate) struct Aff4 {
    virtual_size: u64,
    archive: ZipArchive,
    streams: Vec<ImageStream>,
    backing: Backing,
    info: ContainerInfo,
    cache: Mutex<Option<(usize, u64, Vec<u8>)>>,
}

impl Aff4 {
    pub(crate) fn format(&self) -> &'static str {
        match self.backing {
            Backing::Map { .. } => "aff4-map",
            Backing::Stream(_) => "aff4",
        }
    }

    pub(crate) fn virtual_size(&self) -> u64 {
        self.virtual_size
    }

    pub(crate) fn info(&self) -> &ContainerInfo {
        &self.info
    }

    pub(crate) fn read_at(&self, file: &Input, offset: u64, out: &mut [u8]) -> io::Result<()> {
        match &self.backing {
            Backing::Stream(stream_idx) => self.read_stream(file, *stream_idx, offset, out),
            Backing::Map { ranges, targets } => {
                let mut pos = offset;
                let mut rest = out;
                while !rest.is_empty() {
                    let idx =
                        ranges.partition_point(|r| r.map_offset.saturating_add(r.length) <= pos);
                    let Some(r) = ranges.get(idx) else {
                        rest.fill(0);
                        break;
                    };
                    if pos < r.map_offset {
                        let gap = (r.map_offset - pos).min(rest.len() as u64) as usize;
                        let (zeros, next) = rest.split_at_mut(gap);
                        zeros.fill(0);
                        pos += gap as u64;
                        rest = next;
                        continue;
                    }
                    let delta = pos - r.map_offset;
                    let take = (r.length - delta).min(rest.len() as u64) as usize;
                    let (dst, next) = rest.split_at_mut(take);
                    match targets.get(r.target_id as usize) {
                        Some(MapTarget::Zero) => dst.fill(0),
                        Some(MapTarget::Stream(si)) => {
                            let tgt_off = r
                                .target_offset
                                .checked_add(delta)
                                .ok_or_else(|| invalid_data("AFF4 map target offset overflow"))?;
                            self.read_stream(file, *si, tgt_off, dst)?;
                        }
                        None => {
                            return Err(invalid_data(format!(
                                "AFF4 map target id {} out of range",
                                r.target_id
                            )));
                        }
                    }
                    pos += take as u64;
                    rest = next;
                }
                Ok(())
            }
        }
    }

    fn read_stream(
        &self,
        file: &Input,
        stream_idx: usize,
        offset: u64,
        out: &mut [u8],
    ) -> io::Result<()> {
        let stream = self
            .streams
            .get(stream_idx)
            .ok_or_else(|| invalid_data("AFF4 stream index out of range"))?;
        let end = offset
            .checked_add(out.len() as u64)
            .ok_or_else(|| invalid_data("AFF4 stream read overflow"))?;
        if end > stream.size {
            return Err(invalid_data("AFF4 read beyond target stream size"));
        }
        let mut pos = offset;
        let mut rest = out;
        let chunk_sz = stream.chunk_size as u64;
        while !rest.is_empty() {
            let chunk_idx = pos / chunk_sz;
            let in_chunk = (pos % chunk_sz) as usize;
            let take = (chunk_sz - in_chunk as u64).min(rest.len() as u64) as usize;
            let (dst, next) = rest.split_at_mut(take);

            if let Ok(guard) = self.cache.lock()
                && let Some((c_stream, c_chunk, ref data)) = *guard
                && c_stream == stream_idx
                && c_chunk == chunk_idx
            {
                dst.copy_from_slice(&data[in_chunk..in_chunk + take]);
                pos += take as u64;
                rest = next;
                continue;
            }

            let decoded = self.load_chunk(file, stream, chunk_idx)?;
            if in_chunk + take > decoded.len() {
                return Err(invalid_data("AFF4 decoded chunk shorter than read"));
            }
            dst.copy_from_slice(&decoded[in_chunk..in_chunk + take]);
            if let Ok(mut guard) = self.cache.lock() {
                *guard = Some((stream_idx, chunk_idx, decoded));
            }
            pos += take as u64;
            rest = next;
        }
        Ok(())
    }

    fn load_chunk(
        &self,
        file: &Input,
        stream: &ImageStream,
        chunk_idx: u64,
    ) -> io::Result<Vec<u8>> {
        let seg_idx = usize::try_from(chunk_idx / stream.chunks_per_segment as u64)
            .map_err(|_| invalid_data("AFF4 segment index overflow"))?;
        let local_idx = usize::try_from(chunk_idx % stream.chunks_per_segment as u64)
            .map_err(|_| invalid_data("AFF4 local chunk index overflow"))?;
        let (bevy_data_off, ref index, ref deflated_bevy) = *stream
            .segments
            .get(seg_idx)
            .ok_or_else(|| invalid_data(format!("AFF4 missing Bevy segment {seg_idx:08x}")))?;
        let idx_entry = *index.get(local_idx).ok_or_else(|| {
            invalid_data(format!(
                "AFF4 chunk {chunk_idx} missing from Bevy index {seg_idx:08x}"
            ))
        })?;

        let chunk_start = chunk_idx
            .checked_mul(stream.chunk_size as u64)
            .ok_or_else(|| invalid_data("AFF4 chunk start overflow"))?;
        let expected_len = stream
            .size
            .saturating_sub(chunk_start)
            .min(stream.chunk_size as u64) as usize;

        if idx_entry.length == 0 {
            return Ok(vec![0u8; expected_len]);
        }
        let len = idx_entry.length as usize;
        if len as u64 > MAX_BLOCK_BYTES + 65_536 {
            return Err(invalid_data("AFF4 compressed chunk exceeds safety bound"));
        }

        let raw = if let Some(buf) = deflated_bevy {
            let start = usize::try_from(idx_entry.offset)
                .map_err(|_| invalid_data("AFF4 Bevy offset overflow"))?;
            let end = start
                .checked_add(len)
                .filter(|&e| e <= buf.len())
                .ok_or_else(|| invalid_data("AFF4 Bevy chunk out of bounds"))?;
            buf[start..end].to_vec()
        } else {
            let abs = bevy_data_off
                .checked_add(idx_entry.offset)
                .ok_or_else(|| invalid_data("AFF4 Bevy file offset overflow"))?;
            read_bounded(file, self.archive.raw_len, abs, len)?
        };

        if stream.codec == Aff4Codec::Stored || len == expected_len {
            if len != expected_len {
                return Err(invalid_data(format!(
                    "AFF4 stored chunk {chunk_idx} length {len} != expected {expected_len}"
                )));
            }
            return Ok(raw);
        }

        match stream.codec {
            Aff4Codec::Stored => unreachable!(),
            Aff4Codec::Deflate => decode_zlib_or_deflate(&raw, expected_len),
            Aff4Codec::Snappy => {
                let out = snappy_decompress(&raw, MAX_BLOCK_BYTES as usize)?;
                if out.len() != expected_len {
                    return Err(invalid_data(format!(
                        "AFF4 Snappy chunk {chunk_idx} size {} != expected {expected_len}",
                        out.len()
                    )));
                }
                Ok(out)
            }
            Aff4Codec::Lz4 => lz4_decompress(&raw, expected_len, MAX_BLOCK_BYTES as usize),
        }
    }
}

fn decode_zlib_or_deflate(raw: &[u8], expected_len: usize) -> io::Result<Vec<u8>> {
    let looks_zlib = raw.len() >= 2
        && (raw[0] & 0x0F) == 8
        && ((u16::from(raw[0]) << 8) | u16::from(raw[1])).is_multiple_of(31);
    if looks_zlib {
        let mut out = Vec::with_capacity(expected_len.min(1024 * 1024));
        if ZlibDecoder::new(raw)
            .take(expected_len as u64 + 1)
            .read_to_end(&mut out)
            .is_ok()
            && out.len() == expected_len
        {
            return Ok(out);
        }
    }
    let mut out = Vec::with_capacity(expected_len.min(1024 * 1024));
    DeflateDecoder::new(raw)
        .take(expected_len as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|e| invalid_data(format!("AFF4 deflate chunk failed: {e}")))?;
    if out.len() != expected_len {
        return Err(invalid_data(format!(
            "AFF4 deflate chunk size {} != expected {expected_len}",
            out.len()
        )));
    }
    Ok(out)
}

/// Detect and open an AFF4 v1.0 ZIP/ZIP64 container. Returns `Ok(None)` for ordinary ZIP files.
pub(crate) fn try_open(file: &Input, raw_len: u64) -> Result<Option<Aff4>> {
    let Some(archive) = ZipArchive::open(file, raw_len)? else {
        return Ok(None);
    };
    if archive.entries.values().any(|e| e.encrypted) {
        return Err(err_invalid(
            "AFF4_ENCRYPTED: container contains encrypted ZIP entries, which are not supported",
        ));
    }

    let turtle_bytes = archive.read_entry(file, "information.turtle", MAX_TURTLE_BYTES)?;
    let turtle_text = std::str::from_utf8(&turtle_bytes)
        .map_err(|_| err_invalid("AFF4 information.turtle is not valid UTF-8"))?;
    let triples = parse_turtle(turtle_text)?;

    let container_urn = archive
        .entries
        .contains_key("container.description")
        .then(|| archive.read_entry(file, "container.description", 65_536))
        .transpose()?
        .and_then(|b| String::from_utf8(b).ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let subjects = build_subjects(&triples, container_urn.as_deref())?;
    let primary_urn = select_primary_urn(&subjects)?;
    let primary = subjects
        .get(&primary_urn)
        .ok_or_else(|| err_invalid("AFF4 primary object missing from RDF graph"))?;

    let mut info = ContainerInfo {
        urn: Some(primary_urn.clone()),
        case_number: primary.case_number.clone(),
        evidence_number: primary.evidence_number.clone(),
        examiner: primary.examiner.clone(),
        description: primary.description.clone(),
        md5: primary.md5.clone(),
        sha1: primary.sha1.clone(),
        sha256: primary.sha256.clone(),
        sha512: primary.sha512.clone(),
        ..ContainerInfo::default()
    };

    // Follow `aff4:dataStream` from a DiskImage/Volume if present.
    let target_urn = primary
        .data_stream
        .as_deref()
        .filter(|ds| subjects.contains_key(*ds))
        .unwrap_or(&primary_urn);
    let target = subjects
        .get(target_urn)
        .ok_or_else(|| err_invalid("AFF4 data stream missing from RDF graph"))?;

    if info.md5.is_none() {
        info.md5 = target.md5.clone();
    }
    if info.sha1.is_none() {
        info.sha1 = target.sha1.clone();
    }
    if info.sha256.is_none() {
        info.sha256 = target.sha256.clone();
    }
    if info.sha512.is_none() {
        info.sha512 = target.sha512.clone();
    }

    let container_ref = primary
        .stored
        .as_deref()
        .or(target.stored.as_deref())
        .or(container_urn.as_deref());

    let mut streams = Vec::new();
    let (backing, virtual_size) = if target.is_map() {
        let map_base = resolve_member_prefix(&archive, container_ref, target_urn, "map")?;
        let map_bytes = archive.read_entry(file, &format!("{map_base}/map"), MAX_TABLE_BYTES)?;
        let idx_bytes = archive.read_entry(file, &format!("{map_base}/idx"), MAX_TABLE_BYTES)?;
        let idx_text = std::str::from_utf8(&idx_bytes)
            .map_err(|_| err_invalid("AFF4 map idx is not valid UTF-8"))?;
        let target_urns: Vec<&str> = idx_text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();

        let mut map_targets = Vec::with_capacity(target_urns.len());
        let mut codecs = Vec::new();
        for t_urn in target_urns {
            if is_zero_urn(t_urn) {
                map_targets.push(MapTarget::Zero);
                continue;
            }
            let t_meta = subjects.get(t_urn).ok_or_else(|| {
                err_invalid(format!("AFF4 map references unknown stream '{t_urn}'"))
            })?;
            if t_meta.is_map() {
                return Err(err_invalid(
                    "AFF4 nested aff4:Map references are not supported",
                ));
            }
            let st_ref = t_meta.stored.as_deref().or(container_ref);
            let st = load_stream(file, &archive, st_ref, t_urn, t_meta)?;
            codecs.push(st.codec.as_str());
            let idx = streams.len();
            streams.push(st);
            map_targets.push(MapTarget::Stream(idx));
        }

        if map_bytes.len() % 28 != 0 {
            return Err(err_invalid(
                "AFF4 map file size is not a multiple of 28 bytes",
            ));
        }
        let count = map_bytes.len() / 28;
        if count > MAX_MAP_RANGES {
            return Err(err_invalid("AFF4 map range count exceeds safety limit"));
        }
        let mut ranges = Vec::with_capacity(count);
        let mut max_end = 0u64;
        for row in map_bytes.as_chunks::<28>().0 {
            let map_offset = le64(row, 0).expect("8 bytes");
            let length = le64(row, 8).expect("8 bytes");
            let target_offset = le64(row, 16).expect("8 bytes");
            let target_id = le32(row, 24).expect("4 bytes");
            if (target_id as usize) >= map_targets.len() {
                return Err(err_invalid("AFF4 map entry target_id out of bounds"));
            }
            let end = map_offset
                .checked_add(length)
                .ok_or_else(|| err_invalid("AFF4 map range overflow"))?;
            if let MapTarget::Stream(si) = map_targets[target_id as usize] {
                let t_end = target_offset
                    .checked_add(length)
                    .ok_or_else(|| err_invalid("AFF4 map target end overflow"))?;
                if t_end > streams[si].size {
                    return Err(err_invalid("AFF4 map entry reads past target stream size"));
                }
            }
            max_end = max_end.max(end);
            ranges.push(MapRange {
                map_offset,
                length,
                target_offset,
                target_id,
            });
        }
        ranges.sort_by_key(|r| r.map_offset);
        for w in ranges.windows(2) {
            if w[0].map_offset.saturating_add(w[0].length) > w[1].map_offset {
                return Err(err_invalid("AFF4 map ranges overlap"));
            }
        }
        let vsize = primary.size.or(target.size).unwrap_or(max_end);
        if vsize == 0 || vsize > MAX_VIRTUAL_BYTES {
            return Err(err_invalid("AFF4 map virtual size out of safe bounds"));
        }
        if !codecs.is_empty() {
            info.compression = Some(codecs[0].to_owned());
        }
        (
            Backing::Map {
                ranges,
                targets: map_targets,
            },
            vsize,
        )
    } else {
        let st = load_stream(file, &archive, container_ref, target_urn, target)?;
        let vsize = primary.size.unwrap_or(st.size);
        if vsize == 0 || vsize > st.size || vsize > MAX_VIRTUAL_BYTES {
            return Err(err_invalid("AFF4 disk image size out of safe bounds"));
        }
        info.compression = Some(st.codec.as_str().to_owned());
        streams.push(st);
        (Backing::Stream(0), vsize)
    };

    Ok(Some(Aff4 {
        virtual_size,
        archive,
        streams,
        backing,
        info,
        cache: Mutex::new(None),
    }))
}

fn load_stream(
    file: &Input,
    archive: &ZipArchive,
    container_urn: Option<&str>,
    stream_urn: &str,
    meta: &RdfObject,
) -> Result<ImageStream> {
    let size = meta
        .size
        .ok_or_else(|| err_invalid(format!("AFF4 stream '{stream_urn}' missing aff4:size")))?;
    if size == 0 || size > MAX_VIRTUAL_BYTES {
        return Err(err_invalid(format!(
            "AFF4 stream '{stream_urn}' size {size} out of bounds"
        )));
    }
    let chunk_size = meta.chunk_size.unwrap_or(DEFAULT_CHUNK_SIZE as u64);
    if chunk_size == 0 || chunk_size > MAX_BLOCK_BYTES {
        return Err(err_invalid(format!(
            "AFF4 stream '{stream_urn}' chunkSize {chunk_size} out of bounds"
        )));
    }
    let chunks_per_segment = meta
        .chunks_per_segment
        .unwrap_or(DEFAULT_CHUNKS_PER_SEGMENT as u64);
    if chunks_per_segment == 0 || chunks_per_segment > 1_000_000 {
        return Err(err_invalid(format!(
            "AFF4 stream '{stream_urn}' chunksPerSegment {chunks_per_segment} out of bounds"
        )));
    }
    let codec = Aff4Codec::from_uri(meta.compression.as_deref().unwrap_or(""))?;
    let base_prefix = resolve_member_prefix(archive, container_urn, stream_urn, "00000000")?;

    let total_chunks = size.div_ceil(chunk_size);
    let num_segments = total_chunks.div_ceil(chunks_per_segment);
    if num_segments > 65_536 {
        return Err(err_invalid("AFF4 Bevy segment count exceeds safety limit"));
    }

    let mut segments = Vec::with_capacity(num_segments as usize);
    for seg in 0..num_segments {
        let data_name = format!("{base_prefix}/{seg:08x}");
        let idx_name = format!("{base_prefix}/{seg:08x}.index");
        let data_entry = archive
            .entries
            .get(&data_name)
            .ok_or_else(|| err_invalid(format!("AFF4 missing Bevy data '{data_name}'")))?;
        let idx_raw = archive.read_entry(file, &idx_name, MAX_TABLE_BYTES)?;
        if idx_raw.len() % 12 != 0 {
            return Err(err_invalid(format!(
                "AFF4 Bevy index '{idx_name}' size is not a multiple of 12 bytes"
            )));
        }
        let expected_chunks = total_chunks
            .saturating_sub(seg * chunks_per_segment)
            .min(chunks_per_segment) as usize;
        let count = idx_raw.len() / 12;
        if count != expected_chunks {
            return Err(err_invalid(format!(
                "AFF4 Bevy index '{idx_name}' has {count} entries, expected {expected_chunks}"
            )));
        }
        let mut entries = Vec::with_capacity(count);
        for row in idx_raw.as_chunks::<12>().0 {
            let off = le64(row, 0).expect("8 bytes");
            let len = le32(row, 8).expect("4 bytes");
            let end = off
                .checked_add(u64::from(len))
                .ok_or_else(|| err_invalid("AFF4 Bevy entry offset overflow"))?;
            if end > data_entry.uncomp_size {
                return Err(err_invalid(format!(
                    "AFF4 Bevy chunk in '{data_name}' extends past segment size"
                )));
            }
            entries.push(BevyIndexEntry {
                offset: off,
                length: len,
            });
        }
        let (data_off, deflated) = if data_entry.method == 0 {
            (archive.data_offset(file, data_entry)?, None)
        } else {
            let buf = archive.read_entry(file, &data_name, MAX_BLOCK_BYTES.saturating_mul(4))?;
            (0, Some(buf))
        };
        segments.push((data_off, entries, deflated));
    }

    Ok(ImageStream {
        size,
        chunk_size: chunk_size as usize,
        chunks_per_segment: chunks_per_segment as usize,
        codec,
        segments,
    })
}

fn is_zero_urn(urn: &str) -> bool {
    matches!(
        urn,
        "aff4://Zero" | "http://aff4.org/Schema#Zero" | "aff4:Zero"
    )
}

fn resolve_member_prefix(
    archive: &ZipArchive,
    container_urn: Option<&str>,
    member_urn: &str,
    probe_file: &str,
) -> Result<String> {
    let mut candidates = Vec::new();
    if let Some(c_urn) = container_urn {
        let prefix = format!("{}/", c_urn.trim_end_matches('/'));
        if let Some(rel) = member_urn.strip_prefix(&prefix) {
            candidates.push(rel.trim_matches('/').to_owned());
        }
    }
    if let Some(rest) = member_urn.strip_prefix("aff4://") {
        candidates.push(rest.trim_matches('/').to_owned());
        if let Some((_, tail)) = rest.split_once('/') {
            candidates.push(tail.trim_matches('/').to_owned());
        }
    }
    candidates.push(urn_to_filename(member_urn));
    candidates.push(member_urn.trim_matches('/').to_owned());

    for cand in candidates {
        if cand.is_empty() || cand.contains("..") || cand.starts_with('/') {
            continue;
        }
        let probe = format!("{cand}/{probe_file}");
        if archive.entries.contains_key(&probe) {
            return Ok(cand);
        }
    }
    Err(err_invalid(format!(
        "AFF4 member '{member_urn}' data ('{probe_file}') not found in ZIP"
    )))
}

fn urn_to_filename(urn: &str) -> String {
    let mut out = String::with_capacity(urn.len() * 2);
    for b in urn.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push_str(&hex_lower(&[b]).to_ascii_uppercase());
        }
    }
    out
}

#[derive(Default)]
struct RdfObject {
    types: Vec<String>,
    size: Option<u64>,
    chunk_size: Option<u64>,
    chunks_per_segment: Option<u64>,
    compression: Option<String>,
    data_stream: Option<String>,
    stored: Option<String>,
    case_number: Option<String>,
    evidence_number: Option<String>,
    examiner: Option<String>,
    description: Option<String>,
    md5: Option<String>,
    sha1: Option<String>,
    sha256: Option<String>,
    sha512: Option<String>,
}

impl RdfObject {
    fn has_type(&self, short: &str) -> bool {
        self.types.iter().any(|t| {
            t == short
                || t.ends_with(&format!("#{short}"))
                || t.ends_with(&format!("/{short}"))
                || t.ends_with(&format!(":{short}"))
        })
    }

    fn is_map(&self) -> bool {
        self.has_type("Map")
    }
}

struct Triple {
    subject: String,
    predicate: String,
    object: String,
    datatype: Option<String>,
}

fn build_subjects(
    triples: &[Triple],
    _container_urn: Option<&str>,
) -> Result<HashMap<String, RdfObject>> {
    let mut map: HashMap<String, RdfObject> = HashMap::new();
    for t in triples {
        let obj = map.entry(t.subject.clone()).or_default();
        let pred = local_name(&t.predicate);
        match (t.predicate.as_str(), pred) {
            (RDF_TYPE, _) | (_, "type") => {
                if local_name(&t.object).eq_ignore_ascii_case("EncryptedImage")
                    || local_name(&t.object).eq_ignore_ascii_case("Encrypted")
                {
                    return Err(err_invalid(
                        "AFF4_ENCRYPTED: encrypted AFF4 volumes are not supported",
                    ));
                }
                obj.types.push(t.object.clone());
            }
            (_, "passwordHash" | "keyStore" | "cryptoMethod" | "encrypted") => {
                return Err(err_invalid(
                    "AFF4_ENCRYPTED: encrypted AFF4 metadata detected, not supported",
                ));
            }
            (_, "size") => obj.size = t.object.parse::<u64>().ok(),
            (_, "chunkSize") => obj.chunk_size = t.object.parse::<u64>().ok(),
            (_, "chunksPerSegment") => obj.chunks_per_segment = t.object.parse::<u64>().ok(),
            (_, "compressionMethod") => obj.compression = Some(t.object.clone()),
            (_, "dataStream") => obj.data_stream = Some(t.object.clone()),
            (_, "stored") => obj.stored = Some(t.object.clone()),
            (_, "caseNumber" | "caseName") => obj.case_number = Some(t.object.clone()),
            (_, "evidenceNumber") => obj.evidence_number = Some(t.object.clone()),
            (_, "examiner") => obj.examiner = Some(t.object.clone()),
            (_, "description") => obj.description = Some(t.object.clone()),
            (_, "hash") => {
                let dt = t
                    .datatype
                    .as_deref()
                    .map(local_name)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let val = t.object.trim().to_ascii_lowercase();
                match dt.as_str() {
                    "md5" => obj.md5 = Some(val),
                    "sha1" => obj.sha1 = Some(val),
                    "sha256" => obj.sha256 = Some(val),
                    "sha512" => obj.sha512 = Some(val),
                    _ => match val.len() {
                        32 => obj.md5 = Some(val),
                        40 => obj.sha1 = Some(val),
                        64 => obj.sha256 = Some(val),
                        128 => obj.sha512 = Some(val),
                        _ => {}
                    },
                }
            }
            _ => {}
        }
    }
    Ok(map)
}

fn select_primary_urn(subjects: &HashMap<String, RdfObject>) -> Result<String> {
    let mut keys: Vec<&String> = subjects.keys().collect();
    keys.sort();
    for preferred in [
        "DiskImage",
        "ContiguousImage",
        "Image",
        "Map",
        "ImageStream",
    ] {
        if let Some(k) = keys.iter().find(|k| subjects[**k].has_type(preferred)) {
            return Ok((*k).clone());
        }
    }
    Err(err_invalid(
        "AFF4 information.turtle defines no DiskImage, Map, or ImageStream",
    ))
}

fn local_name(uri: &str) -> &str {
    uri.rsplit_once('#')
        .or_else(|| uri.rsplit_once('/'))
        .or_else(|| uri.rsplit_once(':'))
        .map_or(uri, |(_, tail)| tail)
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok {
    Iri(String),
    Prefixed(String, String),
    Ident(String),
    Literal {
        value: String,
        datatype: Option<String>,
    },
    Semi,
    Comma,
    Dot,
    CaretCaret,
    AtPrefix,
    AtBase,
}

/// Bounded, non-recursive Turtle RDF parser sufficient for AFF4 v1.0 `information.turtle`.
fn parse_turtle(input: &str) -> Result<Vec<Triple>> {
    let mut prefixes: HashMap<String, String> = HashMap::new();
    prefixes.insert("aff4".into(), AFF4_NS.into());
    prefixes.insert(
        "rdf".into(),
        "http://www.w3.org/1999/02/22-rdf-syntax-ns#".into(),
    );
    prefixes.insert("xsd".into(), "http://www.w3.org/2001/XMLSchema#".into());

    let tokens = tokenize_turtle(input)?;
    let mut triples = Vec::new();
    let mut i = 0usize;

    let expand =
        |tok: &Tok, prefixes: &HashMap<String, String>| -> Option<(String, Option<String>)> {
            match tok {
                Tok::Iri(s) => Some((s.clone(), None)),
                Tok::Prefixed(p, local) => {
                    let ns = prefixes.get(p).map(String::as_str).unwrap_or("");
                    Some((format!("{ns}{local}"), None))
                }
                Tok::Ident(s) if s == "a" => Some((RDF_TYPE.to_owned(), None)),
                Tok::Ident(s) => Some((s.clone(), None)),
                Tok::Literal { value, datatype } => Some((value.clone(), datatype.clone())),
                _ => None,
            }
        };

    while i < tokens.len() {
        match &tokens[i] {
            Tok::AtPrefix => {
                i += 1;
                if let (Some(Tok::Prefixed(p, _)), Some(Tok::Iri(ns))) =
                    (tokens.get(i), tokens.get(i + 1))
                {
                    prefixes.insert(p.clone(), ns.clone());
                    i += 2;
                    if matches!(tokens.get(i), Some(Tok::Dot)) {
                        i += 1;
                    }
                    continue;
                }
                return Err(err_invalid(
                    "malformed @prefix directive in information.turtle",
                ));
            }
            Tok::AtBase => {
                i += 1;
                if matches!(tokens.get(i), Some(Tok::Iri(_))) {
                    i += 1;
                }
                if matches!(tokens.get(i), Some(Tok::Dot)) {
                    i += 1;
                }
                continue;
            }
            Tok::Ident(kw) if kw.eq_ignore_ascii_case("PREFIX") => {
                i += 1;
                if let (Some(Tok::Prefixed(p, _)), Some(Tok::Iri(ns))) =
                    (tokens.get(i), tokens.get(i + 1))
                {
                    prefixes.insert(p.clone(), ns.clone());
                    i += 2;
                    continue;
                }
                return Err(err_invalid(
                    "malformed PREFIX directive in information.turtle",
                ));
            }
            Tok::Ident(kw) if kw.eq_ignore_ascii_case("BASE") => {
                i += 2;
                continue;
            }
            Tok::Dot => {
                i += 1;
                continue;
            }
            _ => {}
        }

        let Some((subject, _)) = expand(&tokens[i], &prefixes) else {
            return Err(err_invalid("unexpected token for Turtle subject"));
        };
        i += 1;

        while i < tokens.len() {
            if matches!(tokens[i], Tok::Dot) {
                i += 1;
                break;
            }
            if matches!(tokens[i], Tok::Semi) {
                i += 1;
                continue;
            }
            let Some((predicate, _)) = expand(&tokens[i], &prefixes) else {
                return Err(err_invalid("unexpected token for Turtle predicate"));
            };
            i += 1;
            while i < tokens.len() {
                if let Some((object, mut dt)) = expand(&tokens[i], &prefixes) {
                    i += 1;
                    if matches!(tokens.get(i), Some(Tok::CaretCaret)) {
                        i += 1;
                        if let Some((dt_iri, _)) = tokens.get(i).and_then(|t| expand(t, &prefixes))
                        {
                            dt = Some(dt_iri);
                            i += 1;
                        }
                    }
                    if triples.len() >= MAX_TURTLE_TRIPLES {
                        return Err(err_invalid("AFF4 information.turtle exceeds triple limit"));
                    }
                    triples.push(Triple {
                        subject: subject.clone(),
                        predicate: predicate.clone(),
                        object,
                        datatype: dt,
                    });
                } else {
                    return Err(err_invalid("unexpected token for Turtle object"));
                }
                match tokens.get(i) {
                    Some(Tok::Comma) => i += 1,
                    Some(Tok::Semi) => {
                        i += 1;
                        break;
                    }
                    Some(Tok::Dot) => {
                        i += 1;
                        break;
                    }
                    None => break,
                    _ => break,
                }
            }
            if matches!(tokens.get(i.saturating_sub(1)), Some(Tok::Dot)) {
                break;
            }
        }
    }
    Ok(triples)
}

fn tokenize_turtle(input: &str) -> Result<Vec<Tok>> {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        match b {
            b';' => {
                out.push(Tok::Semi);
                i += 1;
            }
            b',' => {
                out.push(Tok::Comma);
                i += 1;
            }
            b'.' => {
                out.push(Tok::Dot);
                i += 1;
            }
            b'^' if bytes.get(i + 1) == Some(&b'^') => {
                out.push(Tok::CaretCaret);
                i += 2;
            }
            b'<' => {
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != b'>' {
                    i += 1;
                }
                if i >= bytes.len() {
                    return Err(err_invalid("unterminated IRI in information.turtle"));
                }
                out.push(Tok::Iri(input[start..i].to_owned()));
                i += 1;
            }
            b'"' => {
                let (val, next) = read_turtle_string(input, i)?;
                i = next;
                // Skip optional language tag like `@en`.
                if bytes.get(i) == Some(&b'@') {
                    i += 1;
                    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-')
                    {
                        i += 1;
                    }
                }
                out.push(Tok::Literal {
                    value: val,
                    datatype: None,
                });
            }
            b'@' => {
                let start = i;
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                    i += 1;
                }
                match &input[start..i] {
                    "@prefix" => out.push(Tok::AtPrefix),
                    "@base" => out.push(Tok::AtBase),
                    _ => {}
                }
            }
            _ => {
                let start = i;
                while i < bytes.len()
                    && !bytes[i].is_ascii_whitespace()
                    && !matches!(bytes[i], b';' | b',' | b'<' | b'>' | b'"' | b'^')
                {
                    // Treat '.' as separator unless inside a number or prefixed name tail.
                    if bytes[i] == b'.' && !bytes[start].is_ascii_digit() {
                        break;
                    }
                    i += 1;
                }
                let word = &input[start..i];
                if word.is_empty() {
                    return Err(err_invalid("unexpected character in information.turtle"));
                }
                if let Some((prefix, local)) = word.split_once(':') {
                    out.push(Tok::Prefixed(prefix.to_owned(), local.to_owned()));
                } else {
                    out.push(Tok::Ident(word.to_owned()));
                }
            }
        }
        if out.len() > MAX_TURTLE_TRIPLES * 4 {
            return Err(err_invalid("AFF4 information.turtle exceeds token limit"));
        }
    }
    Ok(out)
}

fn read_turtle_string(input: &str, start: usize) -> Result<(String, usize)> {
    let bytes = input.as_bytes();
    let triple = bytes.get(start..start + 3) == Some(b"\"\"\"");
    let mut i = if triple { start + 3 } else { start + 1 };
    let mut val = String::new();
    while i < bytes.len() {
        if triple && bytes.get(i..i + 3) == Some(b"\"\"\"") {
            return Ok((val, i + 3));
        }
        if !triple && bytes[i] == b'"' {
            return Ok((val, i + 1));
        }
        if bytes[i] == b'\\' {
            i += 1;
            let Some(&esc) = bytes.get(i) else {
                return Err(err_invalid("truncated escape in Turtle string"));
            };
            match esc {
                b'"' => val.push('"'),
                b'\\' => val.push('\\'),
                b'n' => val.push('\n'),
                b'r' => val.push('\r'),
                b't' => val.push('\t'),
                _ => {
                    // Any other escaped character stands for itself. It may be several
                    // bytes long, so take the whole character, never a partial one.
                    let ch = input
                        .get(i..)
                        .and_then(|rest| rest.chars().next())
                        .ok_or_else(|| err_invalid("invalid escape in Turtle string"))?;
                    val.push(ch);
                    i += ch.len_utf8();
                    continue;
                }
            }
            i += 1;
            continue;
        }
        let ch = input
            .get(i..)
            .and_then(|rest| rest.chars().next())
            .ok_or_else(|| err_invalid("invalid UTF-8 in Turtle string"))?;
        val.push(ch);
        i += ch.len_utf8();
    }
    Err(err_invalid("unterminated string in information.turtle"))
}

/// Output summary produced by [`write_aff4`].
pub(crate) struct Aff4WriteResult {
    pub urn: String,
    pub sha256: String,
    pub md5: String,
    pub compression: &'static str,
}

/// Write a spec-valid AFF4 v1.0 ZIP64 forensic container from a custom chunk reader.
pub(crate) fn write_aff4_from(
    total: u64,
    out_path: &Path,
    meta: &ForensicWriteMeta,
    codec: Aff4Codec,
    mut read_chunk: impl FnMut(u64, &mut [u8]) -> Result<()>,
) -> Result<Aff4WriteResult> {
    if total == 0 {
        return Err(Error::Invalid("source image is empty".into()));
    }
    if out_path.exists() {
        return Err(Error::Output(format!(
            "output image {} already exists",
            out_path.display()
        )));
    }

    let container_urn = format!("aff4://{}", make_uuid_v4(total, meta));
    let image_urn = format!("{container_urn}/disk");
    let chunk_size = DEFAULT_CHUNK_SIZE;
    let chunks_per_segment = DEFAULT_CHUNKS_PER_SEGMENT;
    let total_chunks = total.div_ceil(chunk_size as u64);
    let num_segments = total_chunks.div_ceil(chunks_per_segment as u64);

    let mut f = open_new_nofollow(out_path)?;
    let mut cd_entries: Vec<ZipCdRecord> = Vec::new();

    // 1. container.description
    let desc_bytes = format!("{container_urn}\n").into_bytes();
    write_zip64_stored_entry(
        &mut f,
        "container.description",
        &desc_bytes,
        &mut cd_entries,
    )?;

    // 2. Bevy data segments + .index files
    let mut md5_h = Md5::new();
    let mut sha256_h = Sha256::new();
    let mut raw_buf = vec![0u8; chunk_size];

    for seg in 0..num_segments {
        let data_name = format!("disk/{seg:08x}");
        let idx_name = format!("disk/{seg:08x}.index");
        let seg_start_chunk = seg * chunks_per_segment as u64;
        let seg_chunks = total_chunks
            .saturating_sub(seg_start_chunk)
            .min(chunks_per_segment as u64);

        let local_off = f.stream_position()?;
        write_zip64_local_header_placeholder(&mut f, &data_name)?;
        let data_start = f.stream_position()?;

        let mut bevy_off = 0u64;
        let mut bevy_crc_buf_hasher = Crc32Stream::new();
        let mut idx_bytes = Vec::with_capacity(seg_chunks as usize * 12);

        for local_c in 0..seg_chunks {
            let byte_off = (seg_start_chunk + local_c) * chunk_size as u64;
            let take = total.saturating_sub(byte_off).min(chunk_size as u64) as usize;
            let slice = &mut raw_buf[..take];
            read_chunk(byte_off, slice)?;
            md5_h.update(&*slice);
            sha256_h.update(&*slice);

            let chunk_bytes = compress_aff4_chunk(slice, codec)?;
            f.write_all(&chunk_bytes)?;
            bevy_crc_buf_hasher.update(&chunk_bytes);
            idx_bytes.extend_from_slice(&bevy_off.to_le_bytes());
            idx_bytes.extend_from_slice(&(chunk_bytes.len() as u32).to_le_bytes());
            bevy_off += chunk_bytes.len() as u64;
        }

        let data_end = f.stream_position()?;
        let data_size = data_end - data_start;
        let data_crc = bevy_crc_buf_hasher.finish();
        patch_zip64_local_header(&mut f, local_off, &data_name, data_crc, data_size)?;
        f.seek(SeekFrom::Start(data_end))?;
        cd_entries.push(ZipCdRecord {
            name: data_name,
            crc32: data_crc,
            size: data_size,
            local_off,
        });

        write_zip64_stored_entry(&mut f, &idx_name, &idx_bytes, &mut cd_entries)?;
    }

    let md5_hex = hex_lower(&md5_h.finalize());
    let sha256_hex = hex_lower(&sha256_h.finalize());

    // 3. information.turtle
    let turtle = build_information_turtle(
        &container_urn,
        &image_urn,
        total,
        chunk_size,
        chunks_per_segment,
        codec,
        &sha256_hex,
        &md5_hex,
        meta,
    );
    write_zip64_stored_entry(
        &mut f,
        "information.turtle",
        turtle.as_bytes(),
        &mut cd_entries,
    )?;

    // 4. Central directory + ZIP64 EOCD + Locator + EOCD
    finalize_zip64(&mut f, &cd_entries)?;
    f.sync_all()?;

    Ok(Aff4WriteResult {
        urn: image_urn,
        sha256: sha256_hex,
        md5: md5_hex,
        compression: codec.as_str(),
    })
}

/// Write a spec-valid AFF4 v1.0 ZIP64 forensic container.
#[allow(dead_code)]
pub(crate) fn write_aff4(
    reader: &mut BlockReader,
    out_path: &Path,
    meta: &ForensicWriteMeta,
    codec: Aff4Codec,
) -> Result<Aff4WriteResult> {
    let total = reader.length;
    write_aff4_from(total, out_path, meta, codec, |off, buf| {
        reader.read(off, buf)
    })
}

fn compress_aff4_chunk(raw: &[u8], codec: Aff4Codec) -> Result<Vec<u8>> {
    if codec == Aff4Codec::Stored {
        return Ok(raw.to_vec());
    }
    let comp = match codec {
        Aff4Codec::Stored => unreachable!(),
        Aff4Codec::Deflate => {
            let mut enc = ZlibEncoder::new(Vec::with_capacity(raw.len() / 2), Compression::fast());
            enc.write_all(raw)?;
            enc.finish()?
        }
        Aff4Codec::Snappy => snappy_compress(raw),
        Aff4Codec::Lz4 => lz4_compress(raw),
    };
    if comp.len() < raw.len() {
        Ok(comp)
    } else {
        Ok(raw.to_vec())
    }
}

#[allow(clippy::too_many_arguments)]
fn build_information_turtle(
    container_urn: &str,
    image_urn: &str,
    size: u64,
    chunk_size: usize,
    chunks_per_segment: usize,
    codec: Aff4Codec,
    sha256: &str,
    md5: &str,
    meta: &ForensicWriteMeta,
) -> String {
    let mut s = String::new();
    s.push_str("@prefix aff4: <http://aff4.org/Schema#> .\n");
    s.push_str("@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .\n\n");
    s.push_str(&format!("<{container_urn}> a aff4:ZipVolume .\n\n"));
    s.push_str(&format!("<{image_urn}>\n"));
    s.push_str("    a aff4:DiskImage, aff4:ImageStream ;\n");
    s.push_str(&format!("    aff4:stored <{container_urn}> ;\n"));
    s.push_str(&format!("    aff4:size {size} ;\n"));
    s.push_str(&format!("    aff4:chunkSize {chunk_size} ;\n"));
    s.push_str(&format!(
        "    aff4:chunksPerSegment {chunks_per_segment} ;\n"
    ));
    s.push_str(&format!("    aff4:compressionMethod <{}> ;\n", codec.uri()));
    if let Some(c) = &meta.case_number {
        s.push_str(&format!("    aff4:caseNumber \"{}\" ;\n", escape_turtle(c)));
    }
    if let Some(n) = &meta.evidence_number {
        s.push_str(&format!(
            "    aff4:evidenceNumber \"{}\" ;\n",
            escape_turtle(n)
        ));
    }
    if let Some(e) = &meta.examiner {
        s.push_str(&format!("    aff4:examiner \"{}\" ;\n", escape_turtle(e)));
    }
    if let Some(d) = &meta.description {
        s.push_str(&format!(
            "    aff4:description \"{}\" ;\n",
            escape_turtle(d)
        ));
    }
    s.push_str(&format!("    aff4:hash \"{sha256}\"^^aff4:SHA256 ;\n"));
    s.push_str(&format!("    aff4:hash \"{md5}\"^^aff4:MD5 .\n"));
    s
}

fn escape_turtle(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for c in v.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out
}

fn make_uuid_v4(total: u64, meta: &ForensicWriteMeta) -> String {
    let mut h = Sha256::new();
    h.update(b"necrofs-aff4-v1");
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
    let d = h.finalize();
    let mut b = [0u8; 16];
    b.copy_from_slice(&d[..16]);
    b[6] = (b[6] & 0x0F) | 0x40;
    b[8] = (b[8] & 0x3F) | 0x80;
    format!(
        "{}-{}-{}-{}-{}",
        hex_lower(&b[0..4]),
        hex_lower(&b[4..6]),
        hex_lower(&b[6..8]),
        hex_lower(&b[8..10]),
        hex_lower(&b[10..16]),
    )
}

struct ZipCdRecord {
    name: String,
    crc32: u32,
    size: u64,
    local_off: u64,
}

fn write_zip64_local_header_placeholder(f: &mut File, name: &str) -> Result<()> {
    let mut hdr = Vec::with_capacity(30 + name.len() + 20);
    hdr.extend_from_slice(&ZIP_LOCAL_SIG.to_le_bytes());
    hdr.extend_from_slice(&45u16.to_le_bytes()); // version needed: 4.5 (ZIP64)
    hdr.extend_from_slice(&0u16.to_le_bytes()); // flags
    hdr.extend_from_slice(&0u16.to_le_bytes()); // method: stored
    hdr.extend_from_slice(&0u16.to_le_bytes()); // mtime
    hdr.extend_from_slice(&0u16.to_le_bytes()); // mdate
    hdr.extend_from_slice(&0u32.to_le_bytes()); // crc32
    hdr.extend_from_slice(&u32::MAX.to_le_bytes()); // comp_size (ZIP64)
    hdr.extend_from_slice(&u32::MAX.to_le_bytes()); // uncomp_size (ZIP64)
    hdr.extend_from_slice(&(name.len() as u16).to_le_bytes());
    hdr.extend_from_slice(&20u16.to_le_bytes()); // ZIP64 extra field length
    hdr.extend_from_slice(name.as_bytes());
    hdr.extend_from_slice(&ZIP64_EXTRA_ID.to_le_bytes());
    hdr.extend_from_slice(&16u16.to_le_bytes());
    hdr.extend_from_slice(&0u64.to_le_bytes()); // uncomp_size
    hdr.extend_from_slice(&0u64.to_le_bytes()); // comp_size
    f.write_all(&hdr)?;
    Ok(())
}

fn patch_zip64_local_header(
    f: &mut File,
    local_off: u64,
    name: &str,
    crc: u32,
    size: u64,
) -> Result<()> {
    let mut hdr = Vec::with_capacity(30 + name.len() + 20);
    hdr.extend_from_slice(&ZIP_LOCAL_SIG.to_le_bytes());
    hdr.extend_from_slice(&45u16.to_le_bytes());
    hdr.extend_from_slice(&0u16.to_le_bytes());
    hdr.extend_from_slice(&0u16.to_le_bytes());
    hdr.extend_from_slice(&0u16.to_le_bytes());
    hdr.extend_from_slice(&0u16.to_le_bytes());
    hdr.extend_from_slice(&crc.to_le_bytes());
    hdr.extend_from_slice(&u32::MAX.to_le_bytes());
    hdr.extend_from_slice(&u32::MAX.to_le_bytes());
    hdr.extend_from_slice(&(name.len() as u16).to_le_bytes());
    hdr.extend_from_slice(&20u16.to_le_bytes());
    hdr.extend_from_slice(name.as_bytes());
    hdr.extend_from_slice(&ZIP64_EXTRA_ID.to_le_bytes());
    hdr.extend_from_slice(&16u16.to_le_bytes());
    hdr.extend_from_slice(&size.to_le_bytes());
    hdr.extend_from_slice(&size.to_le_bytes());
    f.seek(SeekFrom::Start(local_off))?;
    f.write_all(&hdr)?;
    Ok(())
}

fn write_zip64_stored_entry(
    f: &mut File,
    name: &str,
    data: &[u8],
    cd_entries: &mut Vec<ZipCdRecord>,
) -> Result<()> {
    let local_off = f.stream_position()?;
    let crc = crc32(data);
    let size = data.len() as u64;
    write_zip64_local_header_placeholder(f, name)?;
    f.write_all(data)?;
    let end = f.stream_position()?;
    patch_zip64_local_header(f, local_off, name, crc, size)?;
    f.seek(SeekFrom::Start(end))?;
    cd_entries.push(ZipCdRecord {
        name: name.to_owned(),
        crc32: crc,
        size,
        local_off,
    });
    Ok(())
}

fn finalize_zip64(f: &mut File, cd_entries: &[ZipCdRecord]) -> Result<()> {
    let cd_offset = f.stream_position()?;
    for rec in cd_entries {
        let extra_payload = 24u16; // uncomp + comp + local_off
        let mut cd = Vec::with_capacity(46 + rec.name.len() + 28);
        cd.extend_from_slice(&ZIP_CD_SIG.to_le_bytes());
        cd.extend_from_slice(&45u16.to_le_bytes()); // version made by
        cd.extend_from_slice(&45u16.to_le_bytes()); // version needed
        cd.extend_from_slice(&0u16.to_le_bytes()); // flags
        cd.extend_from_slice(&0u16.to_le_bytes()); // method: stored
        cd.extend_from_slice(&0u16.to_le_bytes()); // mtime
        cd.extend_from_slice(&0u16.to_le_bytes()); // mdate
        cd.extend_from_slice(&rec.crc32.to_le_bytes());
        cd.extend_from_slice(&u32::MAX.to_le_bytes()); // comp_size in ZIP64 extra
        cd.extend_from_slice(&u32::MAX.to_le_bytes()); // uncomp_size in ZIP64 extra
        cd.extend_from_slice(&(rec.name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&(extra_payload + 4).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes()); // comment len
        cd.extend_from_slice(&0u16.to_le_bytes()); // disk number start
        cd.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        cd.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        cd.extend_from_slice(&u32::MAX.to_le_bytes()); // local_header_offset in ZIP64 extra
        cd.extend_from_slice(rec.name.as_bytes());
        cd.extend_from_slice(&ZIP64_EXTRA_ID.to_le_bytes());
        cd.extend_from_slice(&extra_payload.to_le_bytes());
        cd.extend_from_slice(&rec.size.to_le_bytes());
        cd.extend_from_slice(&rec.size.to_le_bytes());
        cd.extend_from_slice(&rec.local_off.to_le_bytes());
        f.write_all(&cd)?;
    }
    let cd_end = f.stream_position()?;
    let cd_size = cd_end - cd_offset;
    let count = cd_entries.len() as u64;

    // ZIP64 End of Central Directory Record (56 bytes).
    let mut z64 = [0u8; 56];
    z64[0..4].copy_from_slice(&ZIP64_EOCD_SIG.to_le_bytes());
    z64[4..12].copy_from_slice(&44u64.to_le_bytes()); // size of remaining fields
    z64[12..14].copy_from_slice(&45u16.to_le_bytes()); // version made by
    z64[14..16].copy_from_slice(&45u16.to_le_bytes()); // version needed
    z64[24..32].copy_from_slice(&count.to_le_bytes());
    z64[32..40].copy_from_slice(&count.to_le_bytes());
    z64[40..48].copy_from_slice(&cd_size.to_le_bytes());
    z64[48..56].copy_from_slice(&cd_offset.to_le_bytes());
    f.write_all(&z64)?;

    // ZIP64 End of Central Directory Locator (20 bytes).
    let mut loc = [0u8; 20];
    loc[0..4].copy_from_slice(&ZIP64_LOCATOR_SIG.to_le_bytes());
    loc[8..16].copy_from_slice(&cd_end.to_le_bytes());
    loc[16..20].copy_from_slice(&1u32.to_le_bytes());
    f.write_all(&loc)?;

    // Standard EOCD (22 bytes) pointing to ZIP64 structures.
    let mut eocd = [0u8; 22];
    eocd[0..4].copy_from_slice(&ZIP_EOCD_SIG.to_le_bytes());
    eocd[8..10].copy_from_slice(&u16::MAX.to_le_bytes());
    eocd[10..12].copy_from_slice(&u16::MAX.to_le_bytes());
    eocd[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
    eocd[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
    f.write_all(&eocd)?;
    Ok(())
}

/// Incremental IEEE 802.3 CRC-32 matching `crate::disk::crc32`.
struct Crc32Stream {
    crc: u32,
}

impl Crc32Stream {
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

    fn new() -> Self {
        Self { crc: !0u32 }
    }

    fn update(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.crc = Self::TABLE[((self.crc ^ u32::from(b)) & 0xff) as usize] ^ (self.crc >> 8);
        }
    }

    fn finish(self) -> u32 {
        !self.crc
    }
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
