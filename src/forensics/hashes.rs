//! Streaming single-pass multi-hash (SHA-256, SHA-1, pure-Rust RFC 1321 MD5), Shannon entropy,
//! magic-byte capture, and IoC hashset matching.

use super::entropy::EntropyMeter;
use crate::{
    error::{Error, Result},
    fs_ext::recovery::Candidate,
};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs,
    io::{BufRead, BufReader},
    path::Path,
};

/// Maximum leading bytes captured for magic/MIME inspection.
pub(crate) const MAGIC_HEAD_BYTES: usize = 64;

const MD5_INIT: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];

const MD5_SHIFT: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

const MD5_K: [u32; 64] = [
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

/// Streaming pure-Rust MD5 hasher per RFC 1321.
#[derive(Clone)]
pub(crate) struct Md5 {
    state: [u32; 4],
    block: [u8; 64],
    block_len: usize,
    total_len: u64,
}

impl Default for Md5 {
    fn default() -> Self {
        Self::new()
    }
}

impl Md5 {
    /// Create a fresh RFC 1321 MD5 streaming state.
    pub(crate) fn new() -> Self {
        Self {
            state: MD5_INIT,
            block: [0u8; 64],
            block_len: 0,
            total_len: 0,
        }
    }

    /// Feed bytes into the MD5 state.
    pub(crate) fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.block_len > 0 {
            let take = (64 - self.block_len).min(data.len());
            self.block[self.block_len..self.block_len + take].copy_from_slice(&data[..take]);
            self.block_len += take;
            data = &data[take..];
            if self.block_len == 64 {
                let block = self.block;
                self.compress(&block);
                self.block_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.block[..data.len()].copy_from_slice(data);
            self.block_len = data.len();
        }
    }

    /// Finish hashing and return the 16-byte digest.
    pub(crate) fn finalize(mut self) -> [u8; 16] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.block[self.block_len] = 0x80;
        self.block_len += 1;
        if self.block_len > 56 {
            self.block[self.block_len..64].fill(0);
            let block = self.block;
            self.compress(&block);
            self.block_len = 0;
        }
        self.block[self.block_len..56].fill(0);
        self.block[56..64].copy_from_slice(&bit_len.to_le_bytes());
        let block = self.block;
        self.compress(&block);
        let mut out = [0u8; 16];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
        }
        out
    }

    /// Finish hashing and return the lowercase 32-character hex digest.
    pub(crate) fn finalize_hex(self) -> String {
        hex_lower(&self.finalize())
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut m = [0u32; 16];
        for (i, slot) in m.iter_mut().enumerate() {
            let off = i * 4;
            *slot =
                u32::from_le_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
        }
        let [mut a, mut b, mut c, mut d] = self.state;
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(MD5_K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(MD5_SHIFT[i]));
            a = temp;
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
    }
}

/// Format raw bytes as lowercase hexadecimal.
pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

/// Completed outputs of a single-pass streaming forensic hash.
pub(crate) struct HashDigests {
    pub sha256: String,
    pub sha1: String,
    pub md5: String,
    pub entropy: f64,
    pub head: Vec<u8>,
}

/// Single-pass streaming SHA-256 + SHA-1 + MD5 + Shannon entropy + leading magic bytes.
#[derive(Default)]
pub(crate) struct MultiHasher {
    sha256: Sha256,
    sha1: Sha1,
    md5: Md5,
    entropy: EntropyMeter,
    head: Vec<u8>,
}

impl MultiHasher {
    /// Create a new single-pass streaming hasher.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Feed one chunk of content bytes through all digests and entropy tracking.
    pub(crate) fn update(&mut self, chunk: &[u8]) {
        self.sha256.update(chunk);
        self.sha1.update(chunk);
        self.md5.update(chunk);
        self.entropy.update(chunk);
        if self.head.len() < MAGIC_HEAD_BYTES {
            let need = (MAGIC_HEAD_BYTES - self.head.len()).min(chunk.len());
            self.head.extend_from_slice(&chunk[..need]);
        }
    }

    /// Finalize all digests, Shannon entropy, and captured magic prefix.
    pub(crate) fn finalize(self) -> HashDigests {
        HashDigests {
            sha256: format!("{:x}", self.sha256.finalize()),
            sha1: format!("{:x}", self.sha1.finalize()),
            md5: self.md5.finalize_hex(),
            entropy: self.entropy.entropy(),
            head: self.head,
        }
    }
}

/// In-memory lookup table of IoC or NSRL-style whitelist hashes (SHA-256, SHA-1, MD5).
#[derive(Default)]
pub(crate) struct HashSetMatcher {
    sha256: HashSet<String>,
    sha1: HashSet<String>,
    md5: HashSet<String>,
}

impl HashSetMatcher {
    /// Load one hex hash per line from `path`. Blank lines and `#` comments are ignored.
    pub(crate) fn from_file(path: &Path) -> Result<Self> {
        let file = fs::File::open(path)
            .map_err(|e| Error::Invalid(format!("cannot open hashset {}: {e}", path.display())))?;
        let mut set = Self::default();
        for (idx, line) in BufReader::new(file).lines().enumerate() {
            let line_no = idx + 1;
            let raw = line.map_err(|e| {
                Error::Invalid(format!(
                    "cannot read hashset {} line {line_no}: {e}",
                    path.display()
                ))
            })?;
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(Error::Usage(format!(
                    "invalid hex hash in {} line {line_no}: {trimmed:?}",
                    path.display()
                )));
            }
            let lower = trimmed.to_ascii_lowercase();
            match lower.len() {
                64 => {
                    set.sha256.insert(lower);
                }
                40 => {
                    set.sha1.insert(lower);
                }
                32 => {
                    set.md5.insert(lower);
                }
                _ => {
                    return Err(Error::Usage(format!(
                        "unsupported hash length ({}) in {} line {line_no}; expected 32 (MD5), 40 (SHA-1), or 64 (SHA-256) hex chars",
                        lower.len(),
                        path.display()
                    )));
                }
            }
        }
        Ok(set)
    }

    /// True if any available digest of `c` appears in this hashset.
    pub(crate) fn matches_candidate(&self, c: &Candidate) -> bool {
        if self.sha256.contains(&c.content_sha256.to_ascii_lowercase()) {
            return true;
        }
        if let Some(sha1) = &c.content_sha1
            && self.sha1.contains(&sha1.to_ascii_lowercase())
        {
            return true;
        }
        if let Some(md5) = &c.content_md5
            && self.md5.contains(&md5.to_ascii_lowercase())
        {
            return true;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn md5_hex(data: &[u8]) -> String {
        let mut h = Md5::new();
        h.update(data);
        h.finalize_hex()
    }

    #[test]
    fn md5_matches_all_rfc1321_test_vectors_and_chunked_streaming() {
        let vectors = [
            ("", "d41d8cd98f00b204e9800998ecf8427e"),
            ("a", "0cc175b9c0f1b6a831c399e269772661"),
            ("abc", "900150983cd24fb0d6963f7d28e17f72"),
            ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
            (
                "abcdefghijklmnopqrstuvwxyz",
                "c3fcd3d76192e4007dfb496cca67e13b",
            ),
            (
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "d174ab98d277d9f5a5611c2c9f419d9f",
            ),
            (
                "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                "57edf4a22be3c955ac49da2e2107b67a",
            ),
        ];
        for (input, expected) in vectors {
            assert_eq!(md5_hex(input.as_bytes()), expected, "input={input:?}");
            let mut chunked = Md5::new();
            for chunk in input.as_bytes().chunks(3) {
                chunked.update(chunk);
            }
            assert_eq!(chunked.finalize_hex(), expected, "chunked input={input:?}");
        }
    }

    #[test]
    fn multi_hasher_matches_fips180_4_sha1_and_sha256_and_entropy() {
        let mut mh = MultiHasher::new();
        mh.update(b"abc");
        let d = mh.finalize();
        assert_eq!(d.md5, "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(d.sha1, "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(
            d.sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(d.entropy > 1.5 && d.entropy < 1.7);

        let mut uniform = MultiHasher::new();
        uniform.update(&(0u8..=255).collect::<Vec<_>>());
        let du = uniform.finalize();
        assert!((du.entropy - 8.0).abs() < 1e-9);
    }

    #[test]
    fn entropy_round_trips_identically_through_serde_json() {
        for i in 0..=80_000u32 {
            let v = f64::from(i) / 10_000.0;
            let text = serde_json::to_string(&v).unwrap();
            let parsed: f64 = serde_json::from_str(&text).unwrap();
            assert_eq!(parsed.to_bits(), v.to_bits(), "v={v} text={text}");
        }
    }

    #[test]
    fn grep_matcher_handles_chunk_boundaries_and_case_folding() {
        let mut m = crate::forensics::GrepMatcher::new("SecretToken", false).unwrap();
        m.update(b"prefix Secret");
        assert!(!m.matched());
        m.update(b"Token suffix");
        assert!(m.matched());

        let mut ci = crate::forensics::GrepMatcher::new("SecretToken", true).unwrap();
        ci.update(b"xx sEcR");
        ci.update(b"eTtOkEn yy");
        assert!(ci.matched());
    }

    #[test]
    fn pax_tar_handles_long_utf8_paths() {
        let long_name = format!(
            "dir/{}보고서-{}.txt",
            "nested-segment/".repeat(12),
            "evidence"
        );
        let payload = b"quarantined sample bytes";
        let mut raw = Vec::new();
        {
            let mut tar = crate::forensics::archive::TarWriter::new(&mut raw);
            tar.add_bytes(&long_name, payload).unwrap();
            tar.finish().unwrap();
        }
        // Pure-Rust check works identically on Unix and Windows without relying on `tar` crate.
        assert!(raw.len().is_multiple_of(512));
        assert_eq!(raw[156], b'x', "expected PAX extended header");
        let pax_len =
            usize::from_str_radix(std::str::from_utf8(&raw[124..135]).unwrap().trim(), 8).unwrap();
        let pax_body = std::str::from_utf8(&raw[512..512 + pax_len]).unwrap();
        assert!(
            pax_body.contains(&format!("path={long_name}\n")),
            "{pax_body:?}"
        );
        let file_hdr = 512 + pax_len.next_multiple_of(512);
        assert_eq!(raw[file_hdr + 156], b'0');
        let file_len = usize::from_str_radix(
            std::str::from_utf8(&raw[file_hdr + 124..file_hdr + 135])
                .unwrap()
                .trim(),
            8,
        )
        .unwrap();
        assert_eq!(file_len, payload.len());
        let data_off = file_hdr + 512;
        assert_eq!(&raw[data_off..data_off + file_len], payload);
    }
}
