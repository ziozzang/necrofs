//! Pure-Rust checksums, hashes, and block compression codecs for forensic disk containers.
//!
//! Implementations follow public specifications only (zero GPL source, zero new crates):
//! - Adler-32: RFC 1950 §9
//! - MD5: RFC 1321
//! - Snappy block format: public Google Snappy format description
//! - LZ4 block format: public LZ4 block format description
//!
//! SHA-1 and SHA-256 reuse the repository's existing `sha1` and `sha2` dependencies;
//! zlib/deflate reuses the existing `flate2` dependency.

use std::io;

const ADLER_MOD: u32 = 65_521;
/// Largest slice processed before reducing modulo 65521 without overflowing `u32`.
const ADLER_NMAX: usize = 5_552;

/// Incremental RFC 1950 Adler-32 checksum.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Adler32 {
    s1: u32,
    s2: u32,
}

impl Adler32 {
    pub(crate) const fn new() -> Self {
        Self { s1: 1, s2: 0 }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        for chunk in data.chunks(ADLER_NMAX) {
            for &b in chunk {
                self.s1 += u32::from(b);
                self.s2 += self.s1;
            }
            self.s1 %= ADLER_MOD;
            self.s2 %= ADLER_MOD;
        }
    }

    pub(crate) const fn finish(self) -> u32 {
        (self.s2 << 16) | self.s1
    }
}

/// Compute RFC 1950 Adler-32 over `data`.
pub(crate) fn adler32(data: &[u8]) -> u32 {
    let mut h = Adler32::new();
    h.update(data);
    h.finish()
}

/// Lowercase hexadecimal formatting for raw digest bytes.
pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Incremental RFC 1321 MD5 message digest.
///
/// Used solely for forensic format interoperability (EWF v1 `hash`/`digest` and AFF4
/// `aff4:hash` metadata), never for security authentication.
#[derive(Clone)]
pub(crate) struct Md5 {
    state: [u32; 4],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Md5 {
    pub(crate) const fn new() -> Self {
        Self {
            state: [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    pub(crate) fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = data.len().min(64 - self.buf_len);
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let (head, tail) = data.split_at(64);
            let block: [u8; 64] = head.try_into().expect("64-byte chunk");
            self.compress(&block);
            data = tail;
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub(crate) fn finalize(mut self) -> [u8; 16] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_le_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = [0u8; 16];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        const S: [u32; 64] = [
            7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20,
            5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
            6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
        ];
        const K: [u32; 64] = [
            0xd76a_a478,
            0xe8c7_b756,
            0x2420_70db,
            0xc1bd_ceee,
            0xf57c_0faf,
            0x4787_c62a,
            0xa830_4613,
            0xfd46_9501,
            0x6980_98d8,
            0x8b44_f7af,
            0xffff_5bb1,
            0x895c_d7be,
            0x6b90_1122,
            0xfd98_7193,
            0xa679_438e,
            0x49b4_0821,
            0xf61e_2562,
            0xc040_b340,
            0x265e_5a51,
            0xe9b6_c7aa,
            0xd62f_105d,
            0x0244_1453,
            0xd8a1_e681,
            0xe7d3_fbc8,
            0x21e1_cde6,
            0xc337_07d6,
            0xf4d5_0d87,
            0x455a_14ed,
            0xa9e3_e905,
            0xfcef_a3f8,
            0x676f_02d9,
            0x8d2a_4c8a,
            0xfffa_3942,
            0x8771_f681,
            0x6d9d_6122,
            0xfde5_380c,
            0xa4be_ea44,
            0x4bde_cfa9,
            0xf6bb_4b60,
            0xbebf_bc70,
            0x289b_7ec6,
            0xeaa1_27fa,
            0xd4ef_3085,
            0x0488_1d05,
            0xd9d4_d039,
            0xe6db_99e5,
            0x1fa2_7cf8,
            0xc4ac_5665,
            0xf429_2244,
            0x432a_ff97,
            0xab94_23a7,
            0xfc93_a039,
            0x655b_59c3,
            0x8f0c_cc92,
            0xffef_f47d,
            0x8584_5dd1,
            0x6fa8_7e4f,
            0xfe2c_e6e0,
            0xa301_4314,
            0x4e08_11a1,
            0xf753_7e82,
            0xbd3a_f235,
            0x2ad7_d2bb,
            0xeb86_d391,
        ];

        let mut m = [0u32; 16];
        for (i, word) in m.iter_mut().enumerate() {
            *word = u32::from_le_bytes(*block[i * 4..].first_chunk::<4>().expect("4-byte word"));
        }
        let [mut a, mut b, mut c, mut d] = self.state;
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | (!b & d), i),
                16..=31 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = temp;
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
    }
}

/// Compute RFC 1321 MD5 digest over `data`.
#[cfg(test)]
pub(crate) fn md5(data: &[u8]) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(data);
    h.finalize()
}

/// Decompress a raw Google Snappy block with strict output bound `max_out`.
pub(crate) fn snappy_decompress(src: &[u8], max_out: usize) -> io::Result<Vec<u8>> {
    let invalid = |m: &str| io::Error::new(io::ErrorKind::InvalidData, m.to_owned());
    let mut pos = 0usize;
    let mut expected_len = 0u64;
    let mut shift = 0u32;
    loop {
        let Some(&b) = src.get(pos) else {
            return Err(invalid("truncated Snappy length varint"));
        };
        pos += 1;
        if shift == 28 && (b & 0xF0) != 0 {
            return Err(invalid("Snappy length varint overflows u32"));
        }
        expected_len |= u64::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            break;
        }
        shift += 7;
        if shift > 28 {
            return Err(invalid("Snappy length varint exceeds 5 bytes"));
        }
    }
    if expected_len > max_out as u64 {
        return Err(invalid("Snappy uncompressed length exceeds safety bound"));
    }
    let expected = expected_len as usize;
    let mut out = Vec::with_capacity(expected.min(1024 * 1024));

    while pos < src.len() {
        let tag = src[pos];
        pos += 1;
        match tag & 0x03 {
            0 => {
                let len_m1 = (tag >> 2) as usize;
                let lit_len = if len_m1 < 60 {
                    len_m1 + 1
                } else {
                    let extra = len_m1 - 59; // 1..=4
                    let end = pos
                        .checked_add(extra)
                        .filter(|&e| e <= src.len())
                        .ok_or_else(|| invalid("truncated Snappy literal length"))?;
                    let mut v = 0u64;
                    for (i, &b) in src[pos..end].iter().enumerate() {
                        v |= u64::from(b) << (8 * i);
                    }
                    pos = end;
                    usize::try_from(v.checked_add(1).ok_or_else(|| invalid("Snappy overflow"))?)
                        .map_err(|_| invalid("Snappy literal length overflow"))?
                };
                if lit_len == 0 {
                    return Err(invalid("zero-length Snappy literal"));
                }
                let lit_end = pos
                    .checked_add(lit_len)
                    .filter(|&e| e <= src.len())
                    .ok_or_else(|| invalid("truncated Snappy literal payload"))?;
                if out.len().saturating_add(lit_len) > expected {
                    return Err(invalid("Snappy literal exceeds declared output size"));
                }
                out.extend_from_slice(&src[pos..lit_end]);
                pos = lit_end;
            }
            1 => {
                let Some(&lo) = src.get(pos) else {
                    return Err(invalid("truncated Snappy 1-byte copy offset"));
                };
                pos += 1;
                let copy_len = ((tag >> 2) & 0x07) as usize + 4;
                let offset = (((tag >> 5) as usize) << 8) | usize::from(lo);
                copy_backref(&mut out, offset, copy_len, expected, "Snappy")?;
            }
            2 => {
                let Some(bytes) = src.get(pos..).and_then(|s| s.first_chunk::<2>()) else {
                    return Err(invalid("truncated Snappy 2-byte copy offset"));
                };
                pos += 2;
                let copy_len = (tag >> 2) as usize + 1;
                let offset = usize::from(u16::from_le_bytes(*bytes));
                copy_backref(&mut out, offset, copy_len, expected, "Snappy")?;
            }
            _ => {
                let Some(bytes) = src.get(pos..).and_then(|s| s.first_chunk::<4>()) else {
                    return Err(invalid("truncated Snappy 4-byte copy offset"));
                };
                pos += 4;
                let copy_len = (tag >> 2) as usize + 1;
                let offset = usize::try_from(u32::from_le_bytes(*bytes))
                    .map_err(|_| invalid("Snappy copy offset overflow"))?;
                copy_backref(&mut out, offset, copy_len, expected, "Snappy")?;
            }
        }
    }
    if out.len() != expected {
        return Err(invalid("Snappy stream ended before declared output size"));
    }
    Ok(out)
}

/// Compress `src` into a spec-valid raw Google Snappy block.
pub(crate) fn snappy_compress(src: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(src.len() + 16);
    let mut n = src.len() as u64;
    loop {
        let b = (n & 0x7F) as u8;
        n >>= 7;
        if n == 0 {
            out.push(b);
            break;
        }
        out.push(b | 0x80);
    }
    if src.is_empty() {
        return out;
    }

    const HASH_BITS: usize = 12;
    const HASH_SIZE: usize = 1 << HASH_BITS;
    let mut table = vec![u32::MAX; HASH_SIZE];
    let hash4 = |s: &[u8], i: usize| -> usize {
        let v = u32::from_le_bytes(*s[i..].first_chunk::<4>().expect("4 bytes"));
        (v.wrapping_mul(0x1e35_a7bd) >> (32 - HASH_BITS)) as usize
    };

    let mut pos = 0usize;
    let mut anchor = 0usize;
    while pos + 4 <= src.len() {
        let h = hash4(src, pos);
        let cand = table[h];
        table[h] = pos as u32;
        if cand != u32::MAX {
            let cand = cand as usize;
            let dist = pos - cand;
            if dist > 0 && dist <= 65_535 && src[cand..cand + 4] == src[pos..pos + 4] {
                if anchor < pos {
                    emit_snappy_literal(&mut out, &src[anchor..pos]);
                }
                let mut mlen = 4usize;
                while pos + mlen < src.len() && src[cand + mlen] == src[pos + mlen] {
                    mlen += 1;
                }
                let mut rem = mlen;
                while rem > 0 {
                    if rem >= 4 && dist < 2048 && rem <= 11 {
                        out.push(
                            0x01 | (((rem - 4) as u8) << 2) | ((((dist >> 8) & 0x07) as u8) << 5),
                        );
                        out.push((dist & 0xFF) as u8);
                        break;
                    }
                    let take = rem.min(64);
                    out.push(0x02 | (((take - 1) as u8) << 2));
                    out.extend_from_slice(&(dist as u16).to_le_bytes());
                    rem -= take;
                }
                pos += mlen;
                anchor = pos;
                continue;
            }
        }
        pos += 1;
    }
    if anchor < src.len() {
        emit_snappy_literal(&mut out, &src[anchor..]);
    }
    out
}

fn emit_snappy_literal(out: &mut Vec<u8>, lit: &[u8]) {
    if lit.is_empty() {
        return;
    }
    let len_m1 = lit.len() - 1;
    if len_m1 < 60 {
        out.push((len_m1 as u8) << 2);
    } else if len_m1 <= u8::MAX as usize {
        out.push(60u8 << 2);
        out.push(len_m1 as u8);
    } else if len_m1 <= u16::MAX as usize {
        out.push(61u8 << 2);
        out.extend_from_slice(&(len_m1 as u16).to_le_bytes());
    } else if len_m1 <= 0x00FF_FFFF {
        out.push(62u8 << 2);
        let b = (len_m1 as u32).to_le_bytes();
        out.extend_from_slice(&b[..3]);
    } else {
        out.push(63u8 << 2);
        out.extend_from_slice(&(len_m1 as u32).to_le_bytes());
    }
    out.extend_from_slice(lit);
}

/// Decompress a raw LZ4 block expecting exactly `expected_len` bytes (bounded by `max_out`).
pub(crate) fn lz4_decompress(
    src: &[u8],
    expected_len: usize,
    max_out: usize,
) -> io::Result<Vec<u8>> {
    lz4_decompress_inner(src, Some(expected_len), max_out)
}

/// Decompress a raw LZ4 block whose uncompressed length is unknown up front, bounded by `max_out`.
pub(crate) fn lz4_decompress_bounded(src: &[u8], max_out: usize) -> io::Result<Vec<u8>> {
    lz4_decompress_inner(src, None, max_out)
}

fn lz4_decompress_inner(
    src: &[u8],
    expected_len: Option<usize>,
    max_out: usize,
) -> io::Result<Vec<u8>> {
    let invalid = |m: &str| io::Error::new(io::ErrorKind::InvalidData, m.to_owned());
    let limit = match expected_len {
        Some(n) if n > max_out => {
            return Err(invalid("LZ4 expected length exceeds safety bound"));
        }
        Some(n) => n,
        None => max_out,
    };
    let mut out = Vec::with_capacity(limit.min(1024 * 1024));
    let mut pos = 0usize;
    while pos < src.len() {
        let token = src[pos];
        pos += 1;
        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            lit_len = read_lz4_ext(src, &mut pos, lit_len, limit)?;
        }
        let lit_end = pos
            .checked_add(lit_len)
            .filter(|&e| e <= src.len())
            .ok_or_else(|| invalid("truncated LZ4 literal"))?;
        if out.len().saturating_add(lit_len) > limit {
            return Err(invalid("LZ4 literal exceeds expected chunk size"));
        }
        out.extend_from_slice(&src[pos..lit_end]);
        pos = lit_end;
        if pos == src.len() {
            break;
        }
        let Some(off_bytes) = src.get(pos..).and_then(|s| s.first_chunk::<2>()) else {
            return Err(invalid("truncated LZ4 match offset"));
        };
        pos += 2;
        let offset = usize::from(u16::from_le_bytes(*off_bytes));
        let mut match_len = (token & 0x0F) as usize + 4;
        if (token & 0x0F) == 15 {
            match_len = read_lz4_ext(src, &mut pos, match_len, limit)?;
        }
        copy_backref(&mut out, offset, match_len, limit, "LZ4")?;
    }
    if let Some(expected) = expected_len
        && out.len() != expected
    {
        return Err(invalid("LZ4 block decompressed to unexpected length"));
    }
    Ok(out)
}

fn read_lz4_ext(src: &[u8], pos: &mut usize, mut total: usize, limit: usize) -> io::Result<usize> {
    let invalid = |m: &str| io::Error::new(io::ErrorKind::InvalidData, m.to_owned());
    loop {
        let Some(&b) = src.get(*pos) else {
            return Err(invalid("truncated LZ4 length extension"));
        };
        *pos += 1;
        total = total
            .checked_add(usize::from(b))
            .filter(|&v| v <= limit)
            .ok_or_else(|| invalid("LZ4 length extension exceeds bound"))?;
        if b != 255 {
            return Ok(total);
        }
    }
}

/// Compress `src` into a spec-valid raw LZ4 block.
pub(crate) fn lz4_compress(src: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(src.len() + 16);
    if src.len() < 13 {
        emit_lz4_last_literals(&mut out, src);
        return out;
    }

    const HASH_BITS: usize = 12;
    const HASH_SIZE: usize = 1 << HASH_BITS;
    let mut table = vec![u32::MAX; HASH_SIZE];
    let hash4 = |s: &[u8], i: usize| -> usize {
        let v = u32::from_le_bytes(*s[i..].first_chunk::<4>().expect("4 bytes"));
        (v.wrapping_mul(0x9e37_79b1) >> (32 - HASH_BITS)) as usize
    };

    let match_limit = src.len() - 12;
    let last_lit_limit = src.len() - 5;
    let mut pos = 0usize;
    let mut anchor = 0usize;

    while pos <= match_limit {
        let h = hash4(src, pos);
        let cand = table[h];
        table[h] = pos as u32;
        if cand != u32::MAX {
            let cand = cand as usize;
            let dist = pos - cand;
            if dist > 0 && dist <= 65_535 && src[cand..cand + 4] == src[pos..pos + 4] {
                let mut mlen = 4usize;
                while pos + mlen < last_lit_limit && src[cand + mlen] == src[pos + mlen] {
                    mlen += 1;
                }
                let lit_len = pos - anchor;
                let match_ext = mlen - 4;
                let tok = ((lit_len.min(15) as u8) << 4) | (match_ext.min(15) as u8);
                out.push(tok);
                if lit_len >= 15 {
                    emit_lz4_ext(&mut out, lit_len - 15);
                }
                out.extend_from_slice(&src[anchor..pos]);
                out.extend_from_slice(&(dist as u16).to_le_bytes());
                if match_ext >= 15 {
                    emit_lz4_ext(&mut out, match_ext - 15);
                }
                pos += mlen;
                anchor = pos;
                continue;
            }
        }
        pos += 1;
    }
    emit_lz4_last_literals(&mut out, &src[anchor..]);
    out
}

fn emit_lz4_last_literals(out: &mut Vec<u8>, lit: &[u8]) {
    let tok = (lit.len().min(15) as u8) << 4;
    out.push(tok);
    if lit.len() >= 15 {
        emit_lz4_ext(out, lit.len() - 15);
    }
    out.extend_from_slice(lit);
}

fn emit_lz4_ext(out: &mut Vec<u8>, mut rem: usize) {
    while rem >= 255 {
        out.push(255);
        rem -= 255;
    }
    out.push(rem as u8);
}

fn copy_backref(
    out: &mut Vec<u8>,
    offset: usize,
    len: usize,
    limit: usize,
    codec: &str,
) -> io::Result<()> {
    if offset == 0 || offset > out.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{codec} copy offset {offset} out of bounds (have {})",
                out.len()
            ),
        ));
    }
    if out.len().saturating_add(len) > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{codec} copy exceeds declared output size"),
        ));
    }
    let start = out.len() - offset;
    for i in 0..len {
        let b = out[start + i];
        out.push(b);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adler32_matches_rfc1950_vectors() {
        assert_eq!(adler32(b""), 1);
        assert_eq!(adler32(b"Wikipedia"), 0x11e6_0398);
        assert_eq!(adler32(b"a"), 0x0062_0062);
    }

    #[test]
    fn md5_matches_rfc1321_vectors() {
        for (input, expected) in [
            (b"".as_slice(), "d41d8cd98f00b204e9800998ecf8427e"),
            (b"a", "0cc175b9c0f1b6a831c399e269772661"),
            (b"abc", "900150983cd24fb0d6963f7d28e17f72"),
            (b"message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
            (
                b"abcdefghijklmnopqrstuvwxyz",
                "c3fcd3d76192e4007dfb496cca67e13b",
            ),
            (
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "d174ab98d277d9f5a5611c2c9f419d9f",
            ),
        ] {
            assert_eq!(hex_lower(&md5(input)), expected);
        }
        // Streaming update across block boundary.
        let mut h = Md5::new();
        let data: Vec<u8> = (0..1000).map(|i| (i & 0xFF) as u8).collect();
        for chunk in data.chunks(17) {
            h.update(chunk);
        }
        assert_eq!(h.finalize(), md5(&data));
    }

    #[test]
    fn snappy_and_lz4_round_trip_and_reject_corrupt_inputs() {
        let mut payload = vec![0x42u8; 4096];
        for (i, b) in payload[1000..2200].iter_mut().enumerate() {
            *b = ((i * 29 + 3) & 0xFF) as u8;
        }
        payload[3000..3500].copy_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD].repeat(125));

        let sn = snappy_compress(&payload);
        assert!(sn.len() < payload.len());
        assert_eq!(snappy_decompress(&sn, 65_536).unwrap(), payload);

        // Long incompressible literal (> 60 bytes, > 255 bytes).
        let rand_buf: Vec<u8> = (0..5000)
            .map(|i| ((i * i * 17 + i * 31) & 0xFF) as u8)
            .collect();
        assert_eq!(
            snappy_decompress(&snappy_compress(&rand_buf), 65_536).unwrap(),
            rand_buf
        );

        let lz = lz4_compress(&payload);
        assert!(lz.len() < payload.len());
        assert_eq!(lz4_decompress(&lz, payload.len(), 65_536).unwrap(), payload);
        assert_eq!(
            lz4_decompress(&lz4_compress(&rand_buf), rand_buf.len(), 65_536).unwrap(),
            rand_buf
        );
        // Short buffer (< 13 bytes).
        assert_eq!(lz4_decompress(&lz4_compress(b"hi"), 2, 64).unwrap(), b"hi");
        assert_eq!(
            snappy_decompress(&snappy_compress(b"hi"), 64).unwrap(),
            b"hi"
        );

        // Corrupt offsets and truncated streams must error without panicking.
        assert!(snappy_decompress(&[0x04, 0x05, 0x00], 64).is_err());
        assert!(snappy_decompress(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF], 64).is_err());
        assert!(lz4_decompress(&[0x00, 0x01, 0x00], 16, 64).is_err());
        assert!(lz4_decompress(&[0xF0, 0xFF], 16, 64).is_err());
    }
}
