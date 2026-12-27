//! Apple UDIF (`.dmg`) read-only adapter.
//!
//! Layout reference: public UDIF `koly` trailer, XML plist `blkx` array, and `mish` chunk
//! table format (all integers big-endian). Supports raw (`0x00000001`), zero/ignore
//! (`0x00000000`/`0x00000002`), zlib (`0x80000005` via `flate2`), and LZFSE (`0x80000007`
//! via existing `fs_mac::apfs::decmpfs::decode_lzfse`). Unsupported codecs (ADC, bzip2,
//! LZMA/XZ) and encrypted DMGs are refused honestly.

use super::{
    MAX_BLOCK_BYTES, MAX_VIRTUAL_BYTES, SECTOR, be32, be64, err_invalid, invalid_data, read_bounded,
};
use crate::{
    error::Result,
    fs_mac::apfs::decmpfs,
    safety::platform::{Input, ReadOnlyInput},
};
use flate2::read::ZlibDecoder;
use std::{
    io::{self, Read},
    sync::Mutex,
};

const MAGIC_KOLY: &[u8] = b"koly";
const MAGIC_MISH: &[u8] = b"mish";
const MISH_HEADER_SIZE: usize = 204;
const CHUNK_ENTRY_SIZE: usize = 40;
const MAX_XML_BYTES: u64 = 32 * 1024 * 1024;
const MAX_CHUNKS: usize = 2_000_000;
const MAX_PLIST_DEPTH: usize = 16;

const CHUNK_ZERO: u32 = 0x0000_0000;
const CHUNK_RAW: u32 = 0x0000_0001;
const CHUNK_IGNORE: u32 = 0x0000_0002;
const CHUNK_COMMENT: u32 = 0x7FFF_FFFE;
const CHUNK_ADC: u32 = 0x8000_0004;
const CHUNK_ZLIB: u32 = 0x8000_0005;
const CHUNK_BZIP2: u32 = 0x8000_0006;
const CHUNK_LZFSE: u32 = 0x8000_0007;
const CHUNK_LZMA: u32 = 0x8000_0008;
const CHUNK_END: u32 = 0xFFFF_FFFF;

#[derive(Clone, Copy)]
struct Chunk {
    kind: u32,
    start_byte: u64,
    byte_len: u64,
    data_offset: u64,
    data_len: u64,
}

pub(crate) struct Dmg {
    raw_len: u64,
    virtual_size: u64,
    chunks: Vec<Chunk>,
    /// Single-entry cache for the most recently decompressed chunk.
    cache: Mutex<Option<(usize, Vec<u8>)>>,
}

impl Dmg {
    pub(crate) fn virtual_size(&self) -> u64 {
        self.virtual_size
    }

    pub(crate) fn read_at(&self, file: &Input, offset: u64, out: &mut [u8]) -> io::Result<()> {
        let mut pos = offset;
        let mut rest = out;
        while !rest.is_empty() {
            // Find the first chunk whose end exceeds `pos`.
            let idx = self
                .chunks
                .partition_point(|c| c.start_byte.saturating_add(c.byte_len) <= pos);
            let Some(chunk) = self.chunks.get(idx) else {
                rest.fill(0);
                break;
            };
            if pos < chunk.start_byte {
                let gap = (chunk.start_byte - pos).min(rest.len() as u64) as usize;
                let (zeros, next) = rest.split_at_mut(gap);
                zeros.fill(0);
                pos += gap as u64;
                rest = next;
                continue;
            }
            let in_chunk = pos - chunk.start_byte;
            let take = (chunk.byte_len - in_chunk).min(rest.len() as u64) as usize;
            let (dst, next) = rest.split_at_mut(take);
            match chunk.kind {
                CHUNK_ZERO | CHUNK_IGNORE => dst.fill(0),
                CHUNK_RAW => {
                    let src = chunk
                        .data_offset
                        .checked_add(in_chunk)
                        .ok_or_else(|| invalid_data("DMG raw chunk offset overflow"))?;
                    file.read_exact_at(dst, src)?;
                }
                CHUNK_ZLIB | CHUNK_LZFSE => {
                    self.read_compressed(file, idx, chunk, in_chunk as usize, dst)?;
                }
                other => {
                    return Err(invalid_data(format!(
                        "unsupported DMG chunk type 0x{other:08x}"
                    )));
                }
            }
            pos += take as u64;
            rest = next;
        }
        Ok(())
    }

    fn read_compressed(
        &self,
        file: &Input,
        idx: usize,
        chunk: &Chunk,
        in_chunk: usize,
        dst: &mut [u8],
    ) -> io::Result<()> {
        let mut guard = self
            .cache
            .lock()
            .map_err(|_| invalid_data("DMG chunk cache lock poisoned"))?;
        let data = match guard.as_ref() {
            Some((cached, bytes)) if *cached == idx => bytes,
            _ => {
                if chunk.byte_len > MAX_BLOCK_BYTES || chunk.data_len > MAX_BLOCK_BYTES {
                    return Err(invalid_data("DMG compressed chunk exceeds safety bound"));
                }
                let raw = read_bounded(
                    file,
                    self.raw_len,
                    chunk.data_offset,
                    chunk.data_len as usize,
                )?;
                let expected = chunk.byte_len as usize;
                let decoded = match chunk.kind {
                    CHUNK_ZLIB => {
                        let mut dec =
                            ZlibDecoder::new(raw.as_slice()).take(chunk.byte_len.saturating_add(1));
                        let mut out = Vec::with_capacity(expected);
                        dec.read_to_end(&mut out).map_err(|e| {
                            invalid_data(format!("DMG zlib decompression failed: {e}"))
                        })?;
                        out
                    }
                    CHUNK_LZFSE => decmpfs::decode_lzfse(&raw, expected).map_err(|e| {
                        invalid_data(format!("DMG LZFSE decompression failed: {e}"))
                    })?,
                    other => {
                        return Err(invalid_data(format!(
                            "unsupported DMG compression 0x{other:08x}"
                        )));
                    }
                };
                if decoded.len() != expected {
                    return Err(invalid_data(format!(
                        "DMG chunk expanded to {} bytes, expected {expected}",
                        decoded.len()
                    )));
                }
                *guard = Some((idx, decoded));
                match guard.as_ref() {
                    Some((_, bytes)) => bytes,
                    None => return Err(invalid_data("DMG chunk cache missing")),
                }
            }
        };
        let end = in_chunk
            .checked_add(dst.len())
            .ok_or_else(|| invalid_data("DMG chunk slice overflow"))?;
        let slice = data
            .get(in_chunk..end)
            .ok_or_else(|| invalid_data("DMG chunk slice out of bounds"))?;
        dst.copy_from_slice(slice);
        Ok(())
    }
}

/// Parse an Apple UDIF DMG file using its 512-byte `koly` trailer.
pub(crate) fn open(file: &Input, raw_len: u64, koly: &[u8]) -> Result<Dmg> {
    if koly.len() != SECTOR as usize || !koly.starts_with(MAGIC_KOLY) {
        return Err(err_invalid("invalid DMG koly trailer"));
    }
    let data_fork_offset =
        be64(koly, 0x18).ok_or_else(|| err_invalid("short DMG DataForkOffset"))?;
    let data_fork_len = be64(koly, 0x20).ok_or_else(|| err_invalid("short DMG DataForkLength"))?;
    let xml_offset = be64(koly, 0xD8).ok_or_else(|| err_invalid("short DMG XMLOffset"))?;
    let xml_len = be64(koly, 0xE0).ok_or_else(|| err_invalid("short DMG XMLLength"))?;
    let sector_count = be64(koly, 0x1EC).ok_or_else(|| err_invalid("short DMG SectorCount"))?;

    if xml_len == 0 || xml_len > MAX_XML_BYTES {
        return Err(err_invalid("DMG XML plist size missing or exceeds bound"));
    }
    let data_end = data_fork_offset
        .checked_add(data_fork_len)
        .ok_or_else(|| err_invalid("DMG data fork overflow"))?;
    if data_end > raw_len {
        return Err(err_invalid("DMG data fork extends past end of file"));
    }
    let virtual_size = sector_count
        .checked_mul(SECTOR)
        .ok_or_else(|| err_invalid("DMG virtual size overflow"))?;
    if virtual_size == 0 || virtual_size > MAX_VIRTUAL_BYTES {
        return Err(err_invalid("invalid DMG virtual disk size"));
    }
    let xml_bytes = read_bounded(file, raw_len, xml_offset, xml_len as usize)?;
    let xml =
        std::str::from_utf8(&xml_bytes).map_err(|_| err_invalid("DMG plist is not valid UTF-8"))?;
    let blkx_blobs = extract_blkx_data(xml)?;
    if blkx_blobs.is_empty() {
        return Err(err_invalid("DMG XML plist contains no blkx chunk tables"));
    }

    let mut chunks = Vec::new();
    for blob in blkx_blobs {
        parse_mish(&blob, data_fork_offset, raw_len, sector_count, &mut chunks)?;
    }
    chunks.sort_by_key(|c| c.start_byte);
    for pair in chunks.windows(2) {
        let end = pair[0]
            .start_byte
            .checked_add(pair[0].byte_len)
            .ok_or_else(|| err_invalid("DMG chunk end overflow"))?;
        if end > pair[1].start_byte {
            return Err(err_invalid("DMG chunk table contains overlapping ranges"));
        }
    }

    Ok(Dmg {
        raw_len,
        virtual_size,
        chunks,
        cache: Mutex::new(None),
    })
}

fn parse_mish(
    blob: &[u8],
    koly_data_off: u64,
    raw_len: u64,
    total_sectors: u64,
    out: &mut Vec<Chunk>,
) -> Result<()> {
    if blob.len() < MISH_HEADER_SIZE || !blob.starts_with(MAGIC_MISH) {
        return Err(err_invalid("invalid DMG mish header"));
    }
    let first_sector = be64(blob, 0x08).ok_or_else(|| err_invalid("short mish first sector"))?;
    let mish_data_off =
        be64(blob, 0x18).ok_or_else(|| err_invalid("short mish data fork offset"))?;
    let base_data_off = koly_data_off
        .checked_add(mish_data_off)
        .ok_or_else(|| err_invalid("DMG data offset overflow"))?;
    let count = be32(blob, 0xC8).ok_or_else(|| err_invalid("short mish chunk count"))? as usize;
    let table_end = MISH_HEADER_SIZE
        .checked_add(
            count
                .checked_mul(CHUNK_ENTRY_SIZE)
                .ok_or_else(|| err_invalid("DMG mish table size overflow"))?,
        )
        .ok_or_else(|| err_invalid("DMG mish table end overflow"))?;
    if table_end > blob.len() {
        return Err(err_invalid("DMG mish chunk table truncated"));
    }

    for i in 0..count {
        let base = MISH_HEADER_SIZE + i * CHUNK_ENTRY_SIZE;
        let kind = be32(blob, base).ok_or_else(|| err_invalid("short DMG chunk kind"))?;
        let sector_num =
            be64(blob, base + 0x08).ok_or_else(|| err_invalid("short DMG chunk sector"))?;
        let sector_len =
            be64(blob, base + 0x10).ok_or_else(|| err_invalid("short DMG chunk sector count"))?;
        let comp_off =
            be64(blob, base + 0x18).ok_or_else(|| err_invalid("short DMG chunk data offset"))?;
        let comp_len =
            be64(blob, base + 0x20).ok_or_else(|| err_invalid("short DMG chunk data length"))?;

        match kind {
            CHUNK_END => break,
            CHUNK_COMMENT => continue,
            CHUNK_ZERO | CHUNK_IGNORE | CHUNK_RAW | CHUNK_ZLIB | CHUNK_LZFSE => {}
            CHUNK_ADC => {
                return Err(err_invalid(
                    "DMG uses unsupported ADC compression (0x80000004)",
                ));
            }
            CHUNK_BZIP2 => {
                return Err(err_invalid(
                    "DMG uses unsupported bzip2 compression (0x80000006)",
                ));
            }
            CHUNK_LZMA => {
                return Err(err_invalid(
                    "DMG uses unsupported LZMA/XZ compression (0x80000008)",
                ));
            }
            other => {
                return Err(err_invalid(format!(
                    "DMG uses unsupported chunk type 0x{other:08x}"
                )));
            }
        }
        if sector_len == 0 {
            continue;
        }
        let global_sector = first_sector
            .checked_add(sector_num)
            .ok_or_else(|| err_invalid("DMG chunk sector overflow"))?;
        let global_end = global_sector
            .checked_add(sector_len)
            .ok_or_else(|| err_invalid("DMG chunk end sector overflow"))?;
        if global_end > total_sectors {
            return Err(err_invalid("DMG chunk extends past virtual disk size"));
        }
        let start_byte = global_sector
            .checked_mul(SECTOR)
            .ok_or_else(|| err_invalid("DMG chunk start byte overflow"))?;
        let byte_len = sector_len
            .checked_mul(SECTOR)
            .ok_or_else(|| err_invalid("DMG chunk byte length overflow"))?;
        let data_offset = base_data_off
            .checked_add(comp_off)
            .ok_or_else(|| err_invalid("DMG chunk file offset overflow"))?;
        if matches!(kind, CHUNK_RAW | CHUNK_ZLIB | CHUNK_LZFSE) {
            let file_end = data_offset
                .checked_add(comp_len)
                .ok_or_else(|| err_invalid("DMG chunk file end overflow"))?;
            if file_end > raw_len {
                return Err(err_invalid("DMG chunk payload extends past end of file"));
            }
            if kind == CHUNK_RAW && comp_len != byte_len {
                return Err(err_invalid(
                    "DMG raw chunk length does not match sector count",
                ));
            }
        }
        if out.len() >= MAX_CHUNKS {
            return Err(err_invalid("DMG chunk count exceeds safety bound"));
        }
        out.push(Chunk {
            kind,
            start_byte,
            byte_len,
            data_offset,
            data_len: comp_len,
        });
    }
    Ok(())
}

/// Minimal bounded non-recursive XML plist extractor for `resource-fork -> blkx -> [] -> Data`.
fn extract_blkx_data(xml: &str) -> Result<Vec<Vec<u8>>> {
    let mut pos = 0usize;
    let mut stack: Vec<String> = Vec::new();
    let mut current_key: Option<String> = None;
    let mut blkx_array_depth: Option<usize> = None;
    let mut blobs = Vec::new();

    while let Some(rel_lt) = xml.get(pos..).and_then(|s| s.find('<')) {
        let lt = pos + rel_lt;
        let rest = xml
            .get(lt + 1..)
            .ok_or_else(|| err_invalid("truncated DMG XML tag"))?;
        if rest.starts_with("!--") {
            let end = rest
                .find("-->")
                .ok_or_else(|| err_invalid("unterminated DMG XML comment"))?;
            pos = lt + 1 + end + 3;
            continue;
        }
        if rest.starts_with('?') || rest.starts_with('!') {
            let end = rest
                .find('>')
                .ok_or_else(|| err_invalid("unterminated DMG XML declaration"))?;
            pos = lt + 1 + end + 1;
            continue;
        }
        let gt = rest
            .find('>')
            .ok_or_else(|| err_invalid("unterminated DMG XML tag"))?;
        let tag = rest[..gt].trim();
        let after_tag = lt + 1 + gt + 1;
        pos = after_tag;

        if let Some(closing) = tag.strip_prefix('/') {
            let name = closing.trim();
            if blkx_array_depth == Some(stack.len()) && name == "array" {
                blkx_array_depth = None;
            }
            if stack.last().map(String::as_str) == Some(name) {
                stack.pop();
            }
            continue;
        }
        if tag.ends_with('/') {
            continue;
        }
        if stack.len() >= MAX_PLIST_DEPTH {
            return Err(err_invalid("DMG XML plist nesting exceeds safety bound"));
        }
        let tag_name = tag.split_whitespace().next().unwrap_or(tag);
        match tag_name {
            "key" => {
                let end = xml
                    .get(pos..)
                    .and_then(|s| s.find("</key>"))
                    .ok_or_else(|| err_invalid("unterminated <key> in DMG plist"))?;
                current_key = Some(xml[pos..pos + end].trim().to_owned());
                pos += end + "</key>".len();
            }
            "array" => {
                stack.push("array".to_owned());
                if current_key.as_deref() == Some("blkx") && blkx_array_depth.is_none() {
                    blkx_array_depth = Some(stack.len());
                }
                current_key = None;
            }
            "dict" => {
                stack.push("dict".to_owned());
                current_key = None;
            }
            "data" => {
                let end = xml
                    .get(pos..)
                    .and_then(|s| s.find("</data>"))
                    .ok_or_else(|| err_invalid("unterminated <data> in DMG plist"))?;
                let inside_blkx_dict = blkx_array_depth.is_some_and(|d| stack.len() == d + 1);
                if inside_blkx_dict && current_key.as_deref() == Some("Data") {
                    blobs.push(decode_base64(&xml[pos..pos + end])?);
                }
                pos += end + "</data>".len();
                current_key = None;
            }
            other => {
                stack.push(other.to_owned());
                current_key = None;
            }
        }
    }
    Ok(blobs)
}

fn decode_base64(input: &str) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity((input.len() / 4).saturating_mul(3));
    let mut quad = [0u8; 4];
    let mut qlen = 0usize;
    let mut seen_pad = false;

    for &b in input.as_bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            seen_pad = true;
            quad[qlen] = 64;
            qlen += 1;
        } else {
            if seen_pad {
                return Err(err_invalid("invalid base64 padding in DMG plist"));
            }
            let val = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => {
                    return Err(err_invalid("invalid base64 character in DMG blkx entry"));
                }
            };
            quad[qlen] = val;
            qlen += 1;
        }
        if qlen == 4 {
            if quad[0] >= 64 || quad[1] >= 64 {
                return Err(err_invalid("malformed base64 quantum in DMG plist"));
            }
            out.push((quad[0] << 2) | (quad[1] >> 4));
            if quad[2] < 64 {
                out.push((quad[1] << 4) | (quad[2] >> 2));
                if quad[3] < 64 {
                    out.push((quad[2] << 6) | quad[3]);
                }
            } else if quad[3] < 64 {
                return Err(err_invalid("malformed base64 padding in DMG plist"));
            }
            qlen = 0;
        }
    }
    if qlen != 0 {
        return Err(err_invalid("truncated base64 data in DMG plist"));
    }
    Ok(out)
}
