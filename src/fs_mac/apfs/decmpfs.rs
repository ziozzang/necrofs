//! Pure-Rust decoder for macOS transparent file compression (`com.apple.decmpfs`).
//!
//! Supported types (zero external crates beyond the existing `flate2`):
//! - Type 3: inline zlib
//! - Type 4: resource-fork chunked zlib
//! - Type 7: inline LZVN
//! - Type 8: resource-fork chunked LZVN
//! - Type 11: inline LZFSE (`bvx-`, `bvxn`, `bvx1`, `bvx2`, `bvx$`)
//! - Type 12: resource-fork chunked LZFSE
//!
//! LZVN and LZFSE bitstream decoding follows Apple's open-source BSD-3-Clause LZFSE reference
//! format (license notice preserved in `docs/licenses/lzfse.txt`). Every input offset, length,
//! match distance and output buffer size is strictly bounded.
use crate::error::Result;
use crate::fs_mac::{be32, invalid, layout::decmpfs as L, le32, le64};
use flate2::read::ZlibDecoder;
use std::io::Read;

/// Parsed 16-byte `com.apple.decmpfs` header.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Header {
    pub compression_type: u32,
    pub uncompressed_size: u64,
}

impl Header {
    pub(crate) fn parse(xattr: &[u8]) -> Option<Self> {
        if xattr.len() < L::HDR_SIZE || le32(xattr, L::HDR_MAGIC)? != L::MAGIC {
            return None;
        }
        Some(Self {
            compression_type: le32(xattr, L::HDR_TYPE)?,
            uncompressed_size: le64(xattr, L::HDR_UNCOMPRESSED_SIZE)?,
        })
    }

    pub(crate) fn uses_resource_fork(self) -> bool {
        matches!(
            self.compression_type,
            L::TYPE_ZLIB_RSRC | L::TYPE_LZVN_RSRC | L::TYPE_LZFSE_RSRC
        )
    }

    pub(crate) fn codec_name(self) -> &'static str {
        match self.compression_type {
            L::TYPE_ZLIB_ATTR | L::TYPE_ZLIB_RSRC => "zlib",
            L::TYPE_LZVN_ATTR | L::TYPE_LZVN_RSRC => "lzvn",
            L::TYPE_LZFSE_ATTR | L::TYPE_LZFSE_RSRC => "lzfse",
            _ => "unsupported",
        }
    }
}

/// Decompress a `com.apple.decmpfs` file using its `com.apple.decmpfs` xattr and optional
/// `com.apple.ResourceFork` payload.
pub(crate) fn decompress(xattr: &[u8], rsrc: Option<&[u8]>) -> Result<Vec<u8>> {
    let hdr = Header::parse(xattr).ok_or_else(|| invalid("invalid decmpfs header"))?;
    if hdr.uncompressed_size > L::MAX_OUTPUT_BYTES as u64 {
        return Err(invalid(format!(
            "decmpfs output size {} exceeds bound",
            hdr.uncompressed_size
        )));
    }
    let expected = hdr.uncompressed_size as usize;
    let payload = xattr
        .get(L::HDR_SIZE..)
        .ok_or_else(|| invalid("truncated decmpfs payload"))?;

    let mut out = match hdr.compression_type {
        L::TYPE_ZLIB_ATTR => decode_zlib_chunk(payload, expected)?,
        L::TYPE_ZLIB_RSRC => {
            let r = rsrc.ok_or_else(|| invalid("decmpfs type 4 missing ResourceFork"))?;
            decode_zlib_rsrc(r, expected)?
        }
        L::TYPE_LZVN_ATTR => decode_lzvn_chunk(payload, expected)?,
        L::TYPE_LZVN_RSRC => {
            let r = rsrc.ok_or_else(|| invalid("decmpfs type 8 missing ResourceFork"))?;
            decode_table_rsrc(r, expected, decode_lzvn_chunk)?
        }
        L::TYPE_LZFSE_ATTR => decode_lzfse_chunk(payload, expected)?,
        L::TYPE_LZFSE_RSRC => {
            let r = rsrc.ok_or_else(|| invalid("decmpfs type 12 missing ResourceFork"))?;
            decode_table_rsrc(r, expected, decode_lzfse_chunk)?
        }
        other => {
            return Err(invalid(format!(
                "unsupported decmpfs compression type {other}"
            )));
        }
    };
    if out.len() < expected {
        return Err(invalid(format!(
            "decmpfs output shorter than header ({} < {expected})",
            out.len()
        )));
    }
    out.truncate(expected);
    Ok(out)
}

fn decode_zlib_chunk(data: &[u8], limit: usize) -> Result<Vec<u8>> {
    if data.is_empty() {
        return if limit == 0 {
            Ok(Vec::new())
        } else {
            Err(invalid("empty zlib decmpfs chunk"))
        };
    }
    if data[0] & 0x0F == 0x0F {
        let raw = &data[1..];
        if raw.len() > limit {
            return Err(invalid("uncompressed decmpfs chunk exceeds expected size"));
        }
        return Ok(raw.to_vec());
    }
    let mut decoder = ZlibDecoder::new(data).take((limit as u64).saturating_add(1));
    let mut out = Vec::with_capacity(limit.min(L::CHUNK_SIZE));
    decoder
        .read_to_end(&mut out)
        .map_err(|e| invalid(format!("zlib decmpfs decode failed: {e}")))?;
    if out.len() > limit {
        return Err(invalid("zlib decmpfs chunk expanded past expected size"));
    }
    Ok(out)
}

/// Type 4 resource fork: big-endian classic ResourceFork header (`data_off` at 0, `data_len` at 8),
/// followed at `data_off` by BE `data_size` (u32), then LE `block_count` (u32), then `block_count`
/// `(offset: u32 LE, length: u32 LE)` pairs relative to `data_off + 4`.
fn decode_zlib_rsrc(rsrc: &[u8], expected: usize) -> Result<Vec<u8>> {
    if rsrc.len() < 16 {
        return Err(invalid("truncated decmpfs type 4 resource fork header"));
    }
    let data_off = be32(rsrc, 0).ok_or_else(|| invalid("short rsrc data_off"))? as usize;
    let data_len = be32(rsrc, 8).ok_or_else(|| invalid("short rsrc data_len"))? as usize;
    let data_end = data_off
        .checked_add(data_len)
        .ok_or_else(|| invalid("rsrc data span overflow"))?;
    let data = rsrc
        .get(data_off..data_end)
        .ok_or_else(|| invalid("rsrc data span out of bounds"))?;
    if data.len() < 8 {
        return Err(invalid("truncated decmpfs type 4 chunk table"));
    }
    let table = &data[4..]; // skip BE chunk_data_size u32
    let block_count = le32(table, 0).ok_or_else(|| invalid("short block_count"))? as usize;
    let entries_end = 4usize
        .checked_add(
            block_count
                .checked_mul(8)
                .ok_or_else(|| invalid("chunk table overflow"))?,
        )
        .ok_or_else(|| invalid("chunk table overflow"))?;
    if entries_end > table.len() {
        return Err(invalid("decmpfs type 4 chunk table extends past data"));
    }
    let mut out = Vec::with_capacity(expected.min(L::MAX_OUTPUT_BYTES));
    for i in 0..block_count {
        let e = 4 + i * 8;
        let off = le32(table, e).ok_or_else(|| invalid("short chunk offset"))? as usize;
        let len = le32(table, e + 4).ok_or_else(|| invalid("short chunk length"))? as usize;
        let end = off
            .checked_add(len)
            .ok_or_else(|| invalid("chunk range overflow"))?;
        let chunk = table
            .get(off..end)
            .ok_or_else(|| invalid("decmpfs type 4 chunk out of bounds"))?;
        let remaining = expected
            .checked_sub(out.len())
            .ok_or_else(|| invalid("decmpfs output exceeded header size"))?;
        let part = decode_zlib_chunk(chunk, remaining.min(L::CHUNK_SIZE))?;
        out.extend_from_slice(&part);
    }
    Ok(out)
}

/// Type 8 (LZVN) and Type 12 (LZFSE) resource fork: LE `u32` chunk offset table at offset 0.
/// `num_chunks + 1 = first_offset / 4`.
fn decode_table_rsrc(
    rsrc: &[u8],
    expected: usize,
    decode_chunk: fn(&[u8], usize) -> Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    if rsrc.len() < 8 {
        return Err(invalid("truncated decmpfs chunk offset table"));
    }
    let first_off = le32(rsrc, 0).ok_or_else(|| invalid("short chunk table entry 0"))? as usize;
    if first_off < 8 || !first_off.is_multiple_of(4) || first_off > rsrc.len() {
        return Err(invalid("invalid decmpfs chunk offset table"));
    }
    let count = (first_off / 4) - 1;
    let mut out = Vec::with_capacity(expected.min(L::MAX_OUTPUT_BYTES));
    for i in 0..count {
        let start = le32(rsrc, i * 4).ok_or_else(|| invalid("short chunk start"))? as usize;
        let end = le32(rsrc, (i + 1) * 4).ok_or_else(|| invalid("short chunk end"))? as usize;
        if end < start || end > rsrc.len() {
            return Err(invalid("decmpfs chunk offset out of range"));
        }
        let remaining = expected
            .checked_sub(out.len())
            .ok_or_else(|| invalid("decmpfs output exceeded header size"))?;
        let chunk = &rsrc[start..end];
        let part = decode_chunk(chunk, remaining.min(L::CHUNK_SIZE))?;
        out.extend_from_slice(&part);
    }
    Ok(out)
}

fn decode_lzvn_chunk(data: &[u8], limit: usize) -> Result<Vec<u8>> {
    if data.is_empty() {
        return if limit == 0 {
            Ok(Vec::new())
        } else {
            Err(invalid("empty LZVN chunk"))
        };
    }
    if data[0] == 0x06 {
        let raw = &data[1..];
        if raw.len() > limit {
            return Err(invalid("uncompressed LZVN chunk exceeds limit"));
        }
        return Ok(raw.to_vec());
    }
    decode_lzvn(data, limit)
}

/// Pure-Rust LZVN decoder following Apple's BSD-3-Clause `lzvn_decode_base.c` opcode specification.
pub(crate) fn decode_lzvn(src: &[u8], max_out: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(max_out.min(L::CHUNK_SIZE));
    decode_lzvn_into(src, &mut out, max_out)?;
    Ok(out)
}

fn decode_lzvn_into(src: &[u8], out: &mut Vec<u8>, max_total_out: usize) -> Result<()> {
    let mut pos = 0usize;
    let mut prev_dist = 0usize;
    // Bound total loop iterations against hostile streams of NOP bytes.
    let block_budget = max_total_out.saturating_sub(out.len());
    let max_ops = src.len().saturating_add(block_budget).saturating_add(16);
    let mut ops = 0usize;

    while pos < src.len() {
        ops += 1;
        if ops > max_ops {
            return Err(invalid("LZVN opcode loop bound exceeded"));
        }
        let opc = src[pos];
        if opc == 0x06 {
            // EOS
            break;
        }
        if opc == 0x0E || opc == 0x16 {
            // NOP
            pos += 1;
            continue;
        }
        // Undefined ranges per Apple LZVN specification.
        if (0x70..=0x7F).contains(&opc)
            || (0xD0..=0xDF).contains(&opc)
            || matches!(opc, 0x1E | 0x26 | 0x2E | 0x36 | 0x3E)
        {
            return Err(invalid(format!("undefined LZVN opcode 0x{opc:02x}")));
        }

        if opc == 0xE0 {
            // lrg_l: literal length = src[pos+1] + 16
            let len =
                usize::from(*src.get(pos + 1).ok_or_else(|| invalid("truncated lrg_l"))?) + 16;
            pos += 2;
            copy_literals(src, &mut pos, out, len, max_total_out)?;
            continue;
        }
        if (0xE1..=0xEF).contains(&opc) {
            // sml_l: literal length = opc & 0x0F
            let len = usize::from(opc & 0x0F);
            pos += 1;
            copy_literals(src, &mut pos, out, len, max_total_out)?;
            continue;
        }
        if opc == 0xF0 {
            // lrg_m: match length = src[pos+1] + 16, distance = prev_dist
            let mlen =
                usize::from(*src.get(pos + 1).ok_or_else(|| invalid("truncated lrg_m"))?) + 16;
            pos += 2;
            copy_match(out, prev_dist, mlen, max_total_out)?;
            continue;
        }
        if (0xF1..=0xFF).contains(&opc) {
            // sml_m: match length = opc & 0x0F, distance = prev_dist
            let mlen = usize::from(opc & 0x0F);
            pos += 1;
            copy_match(out, prev_dist, mlen, max_total_out)?;
            continue;
        }

        let (lit_len, match_len, dist) = if (0xA0..=0xBF).contains(&opc) {
            // med_d: 101LLMMM
            let b1 = *src.get(pos + 1).ok_or_else(|| invalid("truncated med_d"))?;
            let b2 = *src.get(pos + 2).ok_or_else(|| invalid("truncated med_d"))?;
            pos += 3;
            let l = usize::from((opc >> 3) & 0x03);
            let m = usize::from(((opc & 0x07) << 2) | (b1 & 0x03)) + 3;
            let d = usize::from(b1 >> 2) | (usize::from(b2) << 6);
            prev_dist = d;
            (l, m, d)
        } else if opc & 0x07 == 7 {
            // lrg_d: LLMMM111
            let b1 = *src.get(pos + 1).ok_or_else(|| invalid("truncated lrg_d"))?;
            let b2 = *src.get(pos + 2).ok_or_else(|| invalid("truncated lrg_d"))?;
            pos += 3;
            let l = usize::from((opc >> 6) & 0x03);
            let m = usize::from((opc >> 3) & 0x07) + 3;
            let d = usize::from(u16::from_le_bytes([b1, b2]));
            prev_dist = d;
            (l, m, d)
        } else if opc & 0x07 == 6 {
            // pre_d: LLMMM110
            pos += 1;
            let l = usize::from((opc >> 6) & 0x03);
            let m = usize::from((opc >> 3) & 0x07) + 3;
            (l, m, prev_dist)
        } else {
            // sml_d: LLMMMDDD (DDD in 0..=5)
            let b1 = *src.get(pos + 1).ok_or_else(|| invalid("truncated sml_d"))?;
            pos += 2;
            let l = usize::from((opc >> 6) & 0x03);
            let m = usize::from((opc >> 3) & 0x07) + 3;
            let d = (usize::from(opc & 0x07) << 8) | usize::from(b1);
            prev_dist = d;
            (l, m, d)
        };

        copy_literals(src, &mut pos, out, lit_len, max_total_out)?;
        copy_match(out, dist, match_len, max_total_out)?;
    }

    Ok(())
}

fn copy_literals(
    src: &[u8],
    pos: &mut usize,
    out: &mut Vec<u8>,
    len: usize,
    max_out: usize,
) -> Result<()> {
    let end = pos
        .checked_add(len)
        .ok_or_else(|| invalid("LZVN literal offset overflow"))?;
    let slice = src
        .get(*pos..end)
        .ok_or_else(|| invalid("LZVN literal extends past input"))?;
    if out.len().saturating_add(len) > max_out {
        return Err(invalid("LZVN literal exceeds output bound"));
    }
    out.extend_from_slice(slice);
    *pos = end;
    Ok(())
}

fn copy_match(out: &mut Vec<u8>, dist: usize, len: usize, max_out: usize) -> Result<()> {
    if dist == 0 || dist > out.len() {
        return Err(invalid(format!(
            "LZVN invalid match distance {dist} (output len {})",
            out.len()
        )));
    }
    if out.len().saturating_add(len) > max_out {
        return Err(invalid("LZVN match exceeds output bound"));
    }
    for _ in 0..len {
        let idx = out.len() - dist;
        let b = out[idx];
        out.push(b);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Apple LZFSE decoder (BSD-3-Clause specification: bvx-, bvxn, bvx1, bvx2, bvx$)
// ---------------------------------------------------------------------------
const LZFSE_MAGIC_EOS: u32 = 0x2478_7662; // "bvx$"
const LZFSE_MAGIC_RAW: u32 = 0x2D78_7662; // "bvx-"
const LZFSE_MAGIC_V1: u32 = 0x3178_7662; // "bvx1"
const LZFSE_MAGIC_V2: u32 = 0x3278_7662; // "bvx2"
const LZFSE_MAGIC_LZVN: u32 = 0x6E78_7662; // "bvxn"

const L_STATES: usize = 64;
const M_STATES: usize = 64;
const D_STATES: usize = 256;
const LIT_STATES: usize = 1024;
const L_SYMBOLS: usize = 20;
const M_SYMBOLS: usize = 20;
const D_SYMBOLS: usize = 64;
const LIT_SYMBOLS: usize = 256;

const L_EXTRA_BITS: [u8; L_SYMBOLS] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 5, 8];
const L_BASE_VALUE: [u32; L_SYMBOLS] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 20, 28, 60,
];
const M_EXTRA_BITS: [u8; M_SYMBOLS] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 5, 8, 11];
const M_BASE_VALUE: [u32; M_SYMBOLS] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 24, 56, 312,
];
const D_EXTRA_BITS: [u8; D_SYMBOLS] = [
    0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 6, 6, 7, 7, 7, 7,
    8, 8, 8, 8, 9, 9, 9, 9, 10, 10, 10, 10, 11, 11, 11, 11, 12, 12, 12, 12, 13, 13, 13, 13, 14, 14,
    14, 14, 15, 15, 15, 15,
];
const D_BASE_VALUE: [u32; D_SYMBOLS] = [
    0, 1, 2, 3, 4, 6, 8, 10, 12, 16, 20, 24, 28, 36, 44, 52, 60, 76, 92, 108, 124, 156, 188, 220,
    252, 316, 380, 444, 508, 636, 764, 892, 1020, 1276, 1532, 1788, 2044, 2556, 3068, 3580, 4092,
    5116, 6140, 7164, 8188, 10236, 12284, 14332, 16380, 20476, 24572, 28668, 32764, 40956, 49148,
    57340, 65532, 81916, 98300, 114684, 131068, 163836, 196604, 229372,
];

fn decode_lzfse_chunk(data: &[u8], limit: usize) -> Result<Vec<u8>> {
    if data.is_empty() {
        return if limit == 0 {
            Ok(Vec::new())
        } else {
            Err(invalid("empty LZFSE chunk"))
        };
    }
    if data[0] == 0xFF {
        let raw = &data[1..];
        if raw.len() > limit {
            return Err(invalid("uncompressed LZFSE chunk exceeds limit"));
        }
        return Ok(raw.to_vec());
    }
    decode_lzfse(data, limit)
}

/// Pure-Rust LZFSE multi-block stream decoder supporting `bvx-`, `bvxn`, `bvx1`, `bvx2`, `bvx$`.
pub(crate) fn decode_lzfse(src: &[u8], max_out: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(max_out.min(L::CHUNK_SIZE));
    let mut pos = 0usize;
    let max_blocks = (src.len() / 4).saturating_add(16);
    let mut blocks = 0usize;

    while pos + 4 <= src.len() {
        blocks += 1;
        if blocks > max_blocks {
            return Err(invalid("LZFSE block count bound exceeded"));
        }
        let magic = le32(src, pos).ok_or_else(|| invalid("short LZFSE block magic"))?;
        match magic {
            LZFSE_MAGIC_EOS => break,
            LZFSE_MAGIC_RAW => {
                let n_raw =
                    le32(src, pos + 4).ok_or_else(|| invalid("short bvx- header"))? as usize;
                let start = pos + 8;
                let end = start
                    .checked_add(n_raw)
                    .ok_or_else(|| invalid("bvx- length overflow"))?;
                let raw = src
                    .get(start..end)
                    .ok_or_else(|| invalid("bvx- payload truncated"))?;
                if out.len().saturating_add(n_raw) > max_out {
                    return Err(invalid("bvx- block exceeds output bound"));
                }
                out.extend_from_slice(raw);
                pos = end;
            }
            LZFSE_MAGIC_LZVN => {
                let n_raw = le32(src, pos + 4).ok_or_else(|| invalid("short bvxn n_raw"))? as usize;
                let n_payload =
                    le32(src, pos + 8).ok_or_else(|| invalid("short bvxn n_payload"))? as usize;
                let start = pos + 12;
                let end = start
                    .checked_add(n_payload)
                    .ok_or_else(|| invalid("bvxn length overflow"))?;
                let payload = src
                    .get(start..end)
                    .ok_or_else(|| invalid("bvxn payload truncated"))?;
                let target_end = out
                    .len()
                    .checked_add(n_raw)
                    .ok_or_else(|| invalid("bvxn output overflow"))?;
                if target_end > max_out {
                    return Err(invalid("bvxn block exceeds output bound"));
                }
                decode_lzvn_into(payload, &mut out, target_end)?;
                if out.len() != target_end {
                    return Err(invalid("bvxn decoded size mismatch"));
                }
                pos = end;
            }
            LZFSE_MAGIC_V1 => {
                let next = decode_lzfse_v1_into(&src[pos..], &mut out, max_out)?;
                pos = pos
                    .checked_add(next)
                    .ok_or_else(|| invalid("bvx1 offset overflow"))?;
            }
            LZFSE_MAGIC_V2 => {
                let next = decode_lzfse_v2_into(&src[pos..], &mut out, max_out)?;
                pos = pos
                    .checked_add(next)
                    .ok_or_else(|| invalid("bvx2 offset overflow"))?;
            }
            other => {
                return Err(invalid(format!("unknown LZFSE block magic 0x{other:08x}")));
            }
        }
    }
    Ok(out)
}

#[derive(Clone, Copy, Default)]
struct FseEntry {
    k: u8,
    symbol: u8,
    delta: i16,
}

#[derive(Clone, Copy, Default)]
struct FseValueEntry {
    total_bits: u8,
    value_bits: u8,
    delta: i16,
    vbase: u32,
}

struct FseBitReader<'a> {
    buf: &'a [u8],
    pos: usize,
    accum: u64,
    accum_nbits: i32,
}

impl<'a> FseBitReader<'a> {
    fn new(buf: &'a [u8], nbits: i32) -> Result<Self> {
        if !(-63..=0).contains(&nbits) {
            return Err(invalid("invalid LZFSE FSE initial bit offset"));
        }
        let mut r = Self {
            buf,
            pos: buf.len(),
            accum: 0,
            accum_nbits: 0,
        };
        r.pull();
        if nbits < 0 {
            let skip = -nbits;
            if skip > r.accum_nbits {
                return Err(invalid("short LZFSE FSE stream"));
            }
            r.accum_nbits -= skip;
            r.accum &= (1u64 << r.accum_nbits) - 1;
        }
        Ok(r)
    }

    fn pull(&mut self) {
        while self.accum_nbits <= 56 && self.pos > 0 {
            self.pos -= 1;
            self.accum = (self.accum << 8) | u64::from(self.buf[self.pos]);
            self.accum_nbits += 8;
        }
    }

    fn get_bits(&mut self, n: u8) -> Result<u32> {
        self.pull();
        let ni = i32::from(n);
        if ni == 0 {
            return Ok(0);
        }
        if ni > self.accum_nbits {
            return Err(invalid("LZFSE FSE bitstream underflow"));
        }
        let shift = self.accum_nbits - ni;
        let val = (self.accum >> shift) & ((1u64 << ni) - 1);
        self.accum_nbits -= ni;
        self.accum &= if self.accum_nbits == 0 {
            0
        } else {
            (1u64 << self.accum_nbits) - 1
        };
        Ok(val as u32)
    }
}

fn build_lit_table(freq: &[u16; LIT_SYMBOLS]) -> Result<Vec<FseEntry>> {
    let sum: u32 = freq.iter().map(|&f| u32::from(f)).sum();
    if sum != LIT_STATES as u32 {
        return Err(invalid("LZFSE literal frequency sum mismatch"));
    }
    let log2_n = LIT_STATES.trailing_zeros();
    let mut filled = vec![FseEntry::default(); LIT_STATES];
    let mut pos = 0usize;
    for (s, &f_u16) in freq.iter().enumerate() {
        let f = u32::from(f_u16);
        if f == 0 {
            continue;
        }
        let k = log2_n.saturating_sub(31 - f.leading_zeros());
        let hi_lim = 1u32 << (log2_n + 1 - k);
        let n_hi = hi_lim.saturating_sub(f).min(f);
        let mut cursor = f;
        for _ in 0..n_hi {
            if pos >= LIT_STATES {
                return Err(invalid("LZFSE literal table overflow"));
            }
            let delta = (cursor << k) as i32 - LIT_STATES as i32;
            filled[pos] = FseEntry {
                k: k as u8,
                symbol: s as u8,
                delta: delta as i16,
            };
            pos += 1;
            cursor += 1;
        }
        let lo_k = k.saturating_sub(1);
        for _ in n_hi..f {
            if pos >= LIT_STATES {
                return Err(invalid("LZFSE literal table overflow"));
            }
            let delta = (cursor << lo_k) as i32 - LIT_STATES as i32;
            filled[pos] = FseEntry {
                k: lo_k as u8,
                symbol: s as u8,
                delta: delta as i16,
            };
            pos += 1;
            cursor += 1;
        }
    }
    if pos != LIT_STATES {
        return Err(invalid("LZFSE literal FSE table incomplete"));
    }
    Ok(filled)
}

fn build_val_table(
    n_states: usize,
    freq: &[u16],
    extra_bits: &[u8],
    base_values: &[u32],
) -> Result<Vec<FseValueEntry>> {
    let sum: u32 = freq.iter().map(|&f| u32::from(f)).sum();
    if sum != n_states as u32 {
        return Err(invalid("LZFSE value frequency sum mismatch"));
    }
    let log2_n = n_states.trailing_zeros();
    let mut filled = vec![FseValueEntry::default(); n_states];
    let mut pos = 0usize;
    for (s, &f_u16) in freq.iter().enumerate() {
        let f = u32::from(f_u16);
        if f == 0 {
            continue;
        }
        let vb = extra_bits[s];
        let vbase = base_values[s];
        let k = log2_n.saturating_sub(31 - f.leading_zeros());
        let hi_lim = 1u32 << (log2_n + 1 - k);
        let n_hi = hi_lim.saturating_sub(f).min(f);
        let mut cursor = f;
        for _ in 0..n_hi {
            if pos >= n_states {
                return Err(invalid("LZFSE value table overflow"));
            }
            let delta = (cursor << k) as i32 - n_states as i32;
            filled[pos] = FseValueEntry {
                total_bits: (k as u8).saturating_add(vb),
                value_bits: vb,
                delta: delta as i16,
                vbase,
            };
            pos += 1;
            cursor += 1;
        }
        let lo_k = k.saturating_sub(1);
        for _ in n_hi..f {
            if pos >= n_states {
                return Err(invalid("LZFSE value table overflow"));
            }
            let delta = (cursor << lo_k) as i32 - n_states as i32;
            filled[pos] = FseValueEntry {
                total_bits: (lo_k as u8).saturating_add(vb),
                value_bits: vb,
                delta: delta as i16,
                vbase,
            };
            pos += 1;
            cursor += 1;
        }
    }
    if pos != n_states {
        return Err(invalid("LZFSE value FSE table incomplete"));
    }
    Ok(filled)
}

#[allow(clippy::too_many_arguments)]
fn decode_lzfse_payload_into(
    out: &mut Vec<u8>,
    n_raw: usize,
    n_literals: usize,
    n_matches: usize,
    lit_payload: &[u8],
    lit_bits: i32,
    mut lit_states: [u16; 4],
    lmd_payload: &[u8],
    lmd_bits: i32,
    mut l_state: u16,
    mut m_state: u16,
    mut d_state: u16,
    l_freq: &[u16; L_SYMBOLS],
    m_freq: &[u16; M_SYMBOLS],
    d_freq: &[u16; D_SYMBOLS],
    lit_freq: &[u16; LIT_SYMBOLS],
) -> Result<()> {
    if n_literals > n_raw.saturating_add(64) {
        return Err(invalid("LZFSE literal count exceeds output"));
    }
    if n_matches > n_raw.saturating_add(4) {
        return Err(invalid("LZFSE match count exceeds output"));
    }
    let start_len = out.len();
    let target_end = start_len
        .checked_add(n_raw)
        .ok_or_else(|| invalid("LZFSE output size overflow"))?;

    // Decode all literals from 4 interleaved FSE streams when present.
    let mut literals = Vec::with_capacity(n_literals);
    if n_literals > 0 {
        let lit_table = build_lit_table(lit_freq)?;
        let mut lit_reader = FseBitReader::new(lit_payload, lit_bits)?;
        let mut i = 0usize;
        while i < n_literals {
            for slot in &mut lit_states {
                let st = usize::from(*slot);
                let e = lit_table
                    .get(st)
                    .ok_or_else(|| invalid("LZFSE literal state out of range"))?;
                let bits = lit_reader.get_bits(e.k)? as i32;
                let next = i32::from(e.delta) + bits;
                if next < 0 || next >= LIT_STATES as i32 {
                    return Err(invalid("LZFSE literal next state invalid"));
                }
                *slot = next as u16;
                if i < n_literals {
                    literals.push(e.symbol);
                    i += 1;
                }
            }
        }
    }

    // Decode L/M/D sequences and materialize output into the shared sliding window `out`.
    let mut lit_pos = 0usize;
    let mut prev_dist = 0usize;

    if n_matches > 0 {
        let l_table = build_val_table(L_STATES, l_freq, &L_EXTRA_BITS, &L_BASE_VALUE)?;
        let m_table = build_val_table(M_STATES, m_freq, &M_EXTRA_BITS, &M_BASE_VALUE)?;
        let d_table = build_val_table(D_STATES, d_freq, &D_EXTRA_BITS, &D_BASE_VALUE)?;
        let mut lmd_reader = FseBitReader::new(lmd_payload, lmd_bits)?;

        for _ in 0..n_matches {
            let l_e = *l_table
                .get(usize::from(l_state))
                .ok_or_else(|| invalid("LZFSE L state out of range"))?;
            let l_bits = lmd_reader.get_bits(l_e.total_bits)?;
            let l_k = l_e.total_bits - l_e.value_bits;
            l_state = (i32::from(l_e.delta) + (l_bits >> l_e.value_bits) as i32)
                .try_into()
                .map_err(|_| invalid("LZFSE L next state invalid"))?;
            let lit_len = (l_e.vbase + (l_bits & ((1u32 << l_e.value_bits) - 1))) as usize;
            let _ = l_k;

            let m_e = *m_table
                .get(usize::from(m_state))
                .ok_or_else(|| invalid("LZFSE M state out of range"))?;
            let m_bits = lmd_reader.get_bits(m_e.total_bits)?;
            m_state = (i32::from(m_e.delta) + (m_bits >> m_e.value_bits) as i32)
                .try_into()
                .map_err(|_| invalid("LZFSE M next state invalid"))?;
            let match_len = (m_e.vbase + (m_bits & ((1u32 << m_e.value_bits) - 1))) as usize;

            let d_e = *d_table
                .get(usize::from(d_state))
                .ok_or_else(|| invalid("LZFSE D state out of range"))?;
            let d_bits = lmd_reader.get_bits(d_e.total_bits)?;
            d_state = (i32::from(d_e.delta) + (d_bits >> d_e.value_bits) as i32)
                .try_into()
                .map_err(|_| invalid("LZFSE D next state invalid"))?;
            let d_raw = (d_e.vbase + (d_bits & ((1u32 << d_e.value_bits) - 1))) as usize;
            let dist = if d_raw == 0 { prev_dist } else { d_raw };
            prev_dist = dist;

            let lit_end = lit_pos
                .checked_add(lit_len)
                .ok_or_else(|| invalid("LZFSE literal cursor overflow"))?;
            let slice = literals
                .get(lit_pos..lit_end)
                .ok_or_else(|| invalid("LZFSE literal stream exhausted"))?;
            if out.len().saturating_add(lit_len) > target_end {
                return Err(invalid("LZFSE literal exceeds n_raw"));
            }
            out.extend_from_slice(slice);
            lit_pos = lit_end;

            if match_len > 0 {
                copy_match(out, dist, match_len, target_end)?;
            }
        }
    }

    // Apple's encoder pads `n_literals` up to a multiple of 4 (0..3 unused bytes remain when
    // `n_matches` already produced `n_raw` bytes). Only copy remaining literals when needed.
    if out.len() < target_end && lit_pos < literals.len() {
        let need = target_end - out.len();
        let avail = literals.len() - lit_pos;
        let take = need.min(avail);
        out.extend_from_slice(&literals[lit_pos..lit_pos + take]);
    }
    if out.len() != target_end {
        return Err(invalid(format!(
            "LZFSE decoded length mismatch ({} != {n_raw})",
            out.len().saturating_sub(start_len)
        )));
    }
    Ok(())
}

fn decode_lzfse_v1_into(buf: &[u8], out: &mut Vec<u8>, max_out: usize) -> Result<usize> {
    // Apple lzfse_compressed_block_header_v1 layout:
    // magic(4), n_raw(4), n_payload(4), n_literals(4), n_matches(4),
    // n_literal_payload(4), n_lmd_payload(4), literal_bits(4), literal_state[4](8),
    // lmd_bits(4), l_state(2), m_state(2), d_state(2),
    // l_freq[20](40), m_freq[20](40), d_freq[64](128), literal_freq[256](512) = 770 bytes.
    const HDR_LEN: usize = 50 + 2 * (L_SYMBOLS + M_SYMBOLS + D_SYMBOLS + LIT_SYMBOLS);
    if buf.len() < HDR_LEN {
        return Err(invalid("truncated LZFSE bvx1 header"));
    }
    let n_raw = le32(buf, 4).ok_or_else(|| invalid("short bvx1 n_raw"))? as usize;
    if out.len().saturating_add(n_raw) > max_out {
        return Err(invalid("LZFSE bvx1 block exceeds output bound"));
    }
    let n_payload = le32(buf, 8).ok_or_else(|| invalid("short bvx1 n_payload"))? as usize;
    let n_literals = le32(buf, 12).ok_or_else(|| invalid("short bvx1 n_literals"))? as usize;
    let n_matches = le32(buf, 16).ok_or_else(|| invalid("short bvx1 n_matches"))? as usize;
    let n_lit_payload =
        le32(buf, 20).ok_or_else(|| invalid("short bvx1 n_literal_payload_bytes"))? as usize;
    let n_lmd_payload =
        le32(buf, 24).ok_or_else(|| invalid("short bvx1 n_lmd_payload_bytes"))? as usize;
    let literal_bits = le32(buf, 28).ok_or_else(|| invalid("short bvx1 literal_bits"))? as i32;
    let lit_states = [
        le16_local(buf, 32)?,
        le16_local(buf, 34)?,
        le16_local(buf, 36)?,
        le16_local(buf, 38)?,
    ];
    let lmd_bits = le32(buf, 40).ok_or_else(|| invalid("short bvx1 lmd_bits"))? as i32;
    let l_state = le16_local(buf, 44)?;
    let m_state = le16_local(buf, 46)?;
    let d_state = le16_local(buf, 48)?;

    let mut off = 50usize;
    let mut l_freq = [0u16; L_SYMBOLS];
    read_u16_slice(buf, &mut off, &mut l_freq)?;
    let mut m_freq = [0u16; M_SYMBOLS];
    read_u16_slice(buf, &mut off, &mut m_freq)?;
    let mut d_freq = [0u16; D_SYMBOLS];
    read_u16_slice(buf, &mut off, &mut d_freq)?;
    let mut lit_freq = [0u16; LIT_SYMBOLS];
    read_u16_slice(buf, &mut off, &mut lit_freq)?;

    let payload_hdr = off;
    if n_lit_payload.checked_add(n_lmd_payload) != Some(n_payload) {
        return Err(invalid("bvx1 payload lengths inconsistent"));
    }
    let lit_end = payload_hdr
        .checked_add(n_lit_payload)
        .ok_or_else(|| invalid("bvx1 literal payload overflow"))?;
    let payload_end = lit_end
        .checked_add(n_lmd_payload)
        .ok_or_else(|| invalid("bvx1 LMD payload overflow"))?;
    if payload_end > buf.len() {
        return Err(invalid("bvx1 payload truncated"));
    }

    decode_lzfse_payload_into(
        out,
        n_raw,
        n_literals,
        n_matches,
        &buf[payload_hdr..lit_end],
        literal_bits,
        lit_states,
        &buf[lit_end..payload_end],
        lmd_bits,
        l_state,
        m_state,
        d_state,
        &l_freq,
        &m_freq,
        &d_freq,
        &lit_freq,
    )?;
    Ok(payload_end)
}

fn decode_lzfse_v2_into(buf: &[u8], out: &mut Vec<u8>, max_out: usize) -> Result<usize> {
    if buf.len() < 32 {
        return Err(invalid("truncated LZFSE bvx2 header"));
    }
    let n_raw = le32(buf, 4).ok_or_else(|| invalid("short bvx2 n_raw"))? as usize;
    if out.len().saturating_add(n_raw) > max_out {
        return Err(invalid("LZFSE bvx2 block exceeds output bound"));
    }
    let pf0 = le64(buf, 8).ok_or_else(|| invalid("short bvx2 pf0"))?;
    let pf1 = le64(buf, 16).ok_or_else(|| invalid("short bvx2 pf1"))?;
    let pf2 = le64(buf, 24).ok_or_else(|| invalid("short bvx2 pf2"))?;

    let n_literals = (pf0 & 0xFFFFF) as usize;
    let n_lit_payload = ((pf0 >> 20) & 0xFFFFF) as usize;
    let n_matches = ((pf0 >> 40) & 0xFFFFF) as usize;
    let literal_bits = ((pf0 >> 60) & 0x07) as i32 - 7;

    let lit_states = [
        (pf1 & 0x3FF) as u16,
        ((pf1 >> 10) & 0x3FF) as u16,
        ((pf1 >> 20) & 0x3FF) as u16,
        ((pf1 >> 30) & 0x3FF) as u16,
    ];
    let n_lmd_payload = ((pf1 >> 40) & 0xFFFFF) as usize;
    let lmd_bits = ((pf1 >> 60) & 0x07) as i32 - 7;

    let header_size = (pf2 & 0xFFFF_FFFF) as usize;
    let l_state = ((pf2 >> 32) & 0x3FF) as u16;
    let m_state = ((pf2 >> 42) & 0x3FF) as u16;
    let d_state = ((pf2 >> 52) & 0x3FF) as u16;

    if header_size < 32 || header_size > buf.len() {
        return Err(invalid("invalid LZFSE bvx2 header_size"));
    }
    let total_freqs = L_SYMBOLS + M_SYMBOLS + D_SYMBOLS + LIT_SYMBOLS;
    let mut freqs = vec![0u16; total_freqs];
    if header_size > 32 {
        decode_v2_freqs(&buf[32..header_size], &mut freqs)?;
    }

    let mut l_freq = [0u16; L_SYMBOLS];
    let mut m_freq = [0u16; M_SYMBOLS];
    let mut d_freq = [0u16; D_SYMBOLS];
    let mut lit_freq = [0u16; LIT_SYMBOLS];
    l_freq.copy_from_slice(&freqs[..L_SYMBOLS]);
    m_freq.copy_from_slice(&freqs[L_SYMBOLS..L_SYMBOLS + M_SYMBOLS]);
    d_freq.copy_from_slice(&freqs[L_SYMBOLS + M_SYMBOLS..L_SYMBOLS + M_SYMBOLS + D_SYMBOLS]);
    lit_freq.copy_from_slice(&freqs[L_SYMBOLS + M_SYMBOLS + D_SYMBOLS..]);

    let lit_end = header_size
        .checked_add(n_lit_payload)
        .ok_or_else(|| invalid("bvx2 literal payload overflow"))?;
    let total_end = lit_end
        .checked_add(n_lmd_payload)
        .ok_or_else(|| invalid("bvx2 LMD payload overflow"))?;
    if total_end > buf.len() {
        return Err(invalid("bvx2 payload truncated"));
    }
    decode_lzfse_payload_into(
        out,
        n_raw,
        n_literals,
        n_matches,
        &buf[header_size..lit_end],
        literal_bits,
        lit_states,
        &buf[lit_end..total_end],
        lmd_bits,
        l_state,
        m_state,
        d_state,
        &l_freq,
        &m_freq,
        &d_freq,
        &lit_freq,
    )?;
    Ok(total_end)
}

/// Decode Apple LZFSE v2 prefix-coded symbol frequency tables.
fn decode_v2_freqs(src: &[u8], out: &mut [u16]) -> Result<()> {
    let mut pos = 0usize;
    let mut accum: u32 = 0;
    let mut nbits: u32 = 0;
    for slot in out.iter_mut() {
        while nbits < 14 && pos < src.len() {
            accum |= u32::from(src[pos]) << nbits;
            nbits += 8;
            pos += 1;
        }
        let low5 = accum & 0x1F;
        let (consumed, val) = match low5 & 0x03 {
            0 => (2, 0u16),
            2 => (2, 1u16),
            _ => match low5 & 0x07 {
                1 => (3, 2u16),
                5 => (3, 3u16),
                3 => (5, 4 + ((low5 >> 3) as u16)),
                _ => match low5 & 0x0F {
                    7 => (8, 8 + (((accum >> 4) & 0x0F) as u16)),
                    15 => (14, 24 + (((accum >> 4) & 0x3FF) as u16)),
                    _ => return Err(invalid("invalid LZFSE v2 frequency code")),
                },
            },
        };
        if nbits < consumed {
            return Err(invalid("truncated LZFSE v2 frequency table"));
        }
        accum >>= consumed;
        nbits -= consumed;
        *slot = val;
    }
    Ok(())
}

fn le16_local(b: &[u8], at: usize) -> Result<u16> {
    crate::fs_mac::le16(b, at).ok_or_else(|| invalid("short u16 in LZFSE header"))
}

fn read_u16_slice(b: &[u8], off: &mut usize, dst: &mut [u16]) -> Result<()> {
    for slot in dst.iter_mut() {
        *slot = le16_local(b, *off)?;
        *off += 2;
    }
    Ok(())
}
