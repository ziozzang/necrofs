//! Pure-Rust cryptographic primitives for read-only LUKS1/LUKS2 and BitLocker unlocking.
//!
//! Implemented directly from public standards (zero GPL source, zero C dependencies,
//! zero `unsafe` code, zero new external crates):
//! - AES-128 / AES-256 block cipher (FIPS 197)
//! - AES-XTS sector cipher with IEEE 1619 ciphertext stealing and `plain64` tweaks
//! - AES-CCM authenticated encryption/decryption (RFC 3610)
//! - HMAC & PBKDF2 over `sha1` / `sha2` (RFC 2104, RFC 4231, RFC 6070, RFC 8018)
//! - LUKS anti-forensic splitter AF-merge / AF-split (LUKS1 on-disk specification)
//! - BLAKE2b (RFC 7693) and Argon2i / Argon2id (RFC 9106 v0x13)
//! - BitLocker 48-digit recovery password validation and stretched SHA-256 KDF
//!
//! Secret buffers (`SecretArray`, `SecretBytes`) redact `Debug` output and overwrite
//! their contents with zeros on drop.

use crate::error::{Error, Result};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use std::{
    fmt,
    hint::black_box,
    ops::{Deref, DerefMut},
    sync::atomic::{Ordering, compiler_fence},
};

/// Upper bound on PBKDF2 iterations accepted from untrusted headers.
pub(crate) const MAX_PBKDF2_ITERS: u64 = 50_000_000;
/// Upper bound on Argon2 memory cost accepted from untrusted LUKS2 headers (2 GiB).
pub(crate) const MAX_ARGON2_MEMORY_KIB: u32 = 2 * 1024 * 1024;
/// Upper bound on Argon2 time cost accepted from untrusted LUKS2 headers.
pub(crate) const MAX_ARGON2_PASSES: u32 = 1000;
/// Upper bound on Argon2 parallelism accepted from untrusted LUKS2 headers.
pub(crate) const MAX_ARGON2_LANES: u32 = 64;

/// BitLocker default key-stretching iteration count (`0x100000`).
pub(crate) const BITLOCKER_STRETCH_ITERS: u64 = 0x10_0000;

/// Overwrite `bytes` with zeros in a way the compiler cannot elide.
pub(crate) fn zeroize(bytes: &mut [u8]) {
    bytes.fill(0);
    black_box(bytes.as_mut_ptr());
    compiler_fence(Ordering::SeqCst);
}

fn zeroize_u64(words: &mut [u64]) {
    words.fill(0);
    black_box(words.as_mut_ptr());
    compiler_fence(Ordering::SeqCst);
}

/// Fixed-size secret buffer cleared on drop and redacted in `Debug`.
#[derive(Clone)]
pub(crate) struct SecretArray<const N: usize>([u8; N]);

impl<const N: usize> SecretArray<N> {
    pub(crate) fn zeroed() -> Self {
        Self([0u8; N])
    }
    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl<const N: usize> Deref for SecretArray<N> {
    type Target = [u8; N];
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<const N: usize> DerefMut for SecretArray<N> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<const N: usize> Drop for SecretArray<N> {
    fn drop(&mut self) {
        zeroize(&mut self.0);
    }
}

impl<const N: usize> fmt::Debug for SecretArray<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Heap-allocated secret byte vector cleared on drop and redacted in `Debug`.
#[derive(Clone, Default)]
pub(crate) struct SecretBytes(Vec<u8>);

impl SecretBytes {
    pub(crate) fn new(data: Vec<u8>) -> Self {
        Self(data)
    }
    pub(crate) fn zeroed(len: usize) -> Self {
        Self(vec![0u8; len])
    }
    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.0
    }
    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0
    }
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }
}

impl PartialEq for SecretBytes {
    fn eq(&self, other: &Self) -> bool {
        ct_eq(&self.0, &other.0)
    }
}

impl Eq for SecretBytes {}

impl Deref for SecretBytes {
    type Target = [u8];
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for SecretBytes {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        zeroize(&mut self.0);
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Constant-time comparison of two equal-length byte slices.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    black_box(diff) == 0
}

// ============================================================================
// AES-128 / AES-256 (FIPS 197)
// ============================================================================

#[rustfmt::skip]
const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

#[rustfmt::skip]
const INV_SBOX: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

#[inline]
fn xtime(a: u8) -> u8 {
    let shifted = a << 1;
    if a & 0x80 != 0 {
        shifted ^ 0x1b
    } else {
        shifted
    }
}

#[inline]
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut out = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            out ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    out
}

/// Expanded AES-128 or AES-256 key schedule, cleared on drop.
pub(crate) struct AesKey {
    round_keys: [[u8; 16]; 15],
    rounds: usize,
}

impl Drop for AesKey {
    fn drop(&mut self) {
        for rk in &mut self.round_keys {
            zeroize(rk);
        }
    }
}

impl fmt::Debug for AesKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AesKey([REDACTED])")
    }
}

impl AesKey {
    /// Expand a 16-byte (AES-128) or 32-byte (AES-256) key according to FIPS 197 §5.2.
    pub(crate) fn new(key: &[u8]) -> Result<Self> {
        let (nk, rounds) = match key.len() {
            16 => (4usize, 10usize),
            32 => (8usize, 14usize),
            other => {
                return Err(Error::Invalid(format!(
                    "unsupported AES key length {other} bytes (expected 16 or 32)"
                )));
            }
        };
        let total_words = 4 * (rounds + 1);
        let mut w = [[0u8; 4]; 60];
        for i in 0..nk {
            w[i].copy_from_slice(&key[i * 4..(i + 1) * 4]);
        }
        for i in nk..total_words {
            let mut temp = w[i - 1];
            if i % nk == 0 {
                temp = [
                    SBOX[temp[1] as usize] ^ RCON[(i / nk) - 1],
                    SBOX[temp[2] as usize],
                    SBOX[temp[3] as usize],
                    SBOX[temp[0] as usize],
                ];
            } else if nk > 6 && i % nk == 4 {
                temp = [
                    SBOX[temp[0] as usize],
                    SBOX[temp[1] as usize],
                    SBOX[temp[2] as usize],
                    SBOX[temp[3] as usize],
                ];
            }
            let prev = w[i - nk];
            w[i] = [
                prev[0] ^ temp[0],
                prev[1] ^ temp[1],
                prev[2] ^ temp[2],
                prev[3] ^ temp[3],
            ];
        }
        let mut round_keys = [[0u8; 16]; 15];
        for (r, rk) in round_keys.iter_mut().enumerate().take(rounds + 1) {
            for c in 0..4 {
                rk[c * 4..(c + 1) * 4].copy_from_slice(&w[r * 4 + c]);
            }
        }
        for word in &mut w {
            zeroize(word);
        }
        Ok(Self { round_keys, rounds })
    }

    /// Encrypt one 16-byte block with AES (FIPS 197 §5.1).
    pub(crate) fn encrypt_block(&self, mut state: [u8; 16]) -> [u8; 16] {
        add_round_key(&mut state, &self.round_keys[0]);
        for rk in self.round_keys.iter().take(self.rounds).skip(1) {
            for b in &mut state {
                *b = SBOX[*b as usize];
            }
            shift_rows(&mut state);
            mix_columns(&mut state);
            add_round_key(&mut state, rk);
        }
        for b in &mut state {
            *b = SBOX[*b as usize];
        }
        shift_rows(&mut state);
        add_round_key(&mut state, &self.round_keys[self.rounds]);
        state
    }

    /// Decrypt one 16-byte block with AES (FIPS 197 §5.3).
    pub(crate) fn decrypt_block(&self, mut state: [u8; 16]) -> [u8; 16] {
        add_round_key(&mut state, &self.round_keys[self.rounds]);
        for round in (1..self.rounds).rev() {
            inv_shift_rows(&mut state);
            for b in &mut state {
                *b = INV_SBOX[*b as usize];
            }
            add_round_key(&mut state, &self.round_keys[round]);
            inv_mix_columns(&mut state);
        }
        inv_shift_rows(&mut state);
        for b in &mut state {
            *b = INV_SBOX[*b as usize];
        }
        add_round_key(&mut state, &self.round_keys[0]);
        state
    }
}

#[inline]
fn add_round_key(state: &mut [u8; 16], rk: &[u8; 16]) {
    for (s, k) in state.iter_mut().zip(rk.iter()) {
        *s ^= *k;
    }
}

#[inline]
fn shift_rows(s: &mut [u8; 16]) {
    let t1 = s[1];
    s[1] = s[5];
    s[5] = s[9];
    s[9] = s[13];
    s[13] = t1;

    s.swap(2, 10);
    s.swap(6, 14);

    let t15 = s[15];
    s[15] = s[11];
    s[11] = s[7];
    s[7] = s[3];
    s[3] = t15;
}

#[inline]
fn inv_shift_rows(s: &mut [u8; 16]) {
    let t13 = s[13];
    s[13] = s[9];
    s[9] = s[5];
    s[5] = s[1];
    s[1] = t13;

    s.swap(2, 10);
    s.swap(6, 14);

    let t3 = s[3];
    s[3] = s[7];
    s[7] = s[11];
    s[11] = s[15];
    s[15] = t3;
}

#[inline]
fn mix_columns(s: &mut [u8; 16]) {
    for c in 0..4 {
        let i = c * 4;
        let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
        s[i] = xtime(a0) ^ (xtime(a1) ^ a1) ^ a2 ^ a3;
        s[i + 1] = a0 ^ xtime(a1) ^ (xtime(a2) ^ a2) ^ a3;
        s[i + 2] = a0 ^ a1 ^ xtime(a2) ^ (xtime(a3) ^ a3);
        s[i + 3] = (xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3);
    }
}

#[inline]
fn inv_mix_columns(s: &mut [u8; 16]) {
    for c in 0..4 {
        let i = c * 4;
        let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
        s[i] = gf_mul(a0, 14) ^ gf_mul(a1, 11) ^ gf_mul(a2, 13) ^ gf_mul(a3, 9);
        s[i + 1] = gf_mul(a0, 9) ^ gf_mul(a1, 14) ^ gf_mul(a2, 11) ^ gf_mul(a3, 13);
        s[i + 2] = gf_mul(a0, 13) ^ gf_mul(a1, 9) ^ gf_mul(a2, 14) ^ gf_mul(a3, 11);
        s[i + 3] = gf_mul(a0, 11) ^ gf_mul(a1, 13) ^ gf_mul(a2, 9) ^ gf_mul(a3, 14);
    }
}

// ============================================================================
// AES-XTS (IEEE 1619 / NIST SP 800-38E)
// ============================================================================

/// Multiply a 128-bit GF(2^128) element (little-endian) by `alpha = x`
/// modulo `x^128 + x^7 + x^2 + x + 1`.
#[inline]
fn gf128_mul_alpha(t: &mut [u8; 16]) {
    let mut carry = 0u8;
    for byte in t.iter_mut() {
        let next = (*byte >> 7) & 1;
        *byte = (*byte << 1) | carry;
        carry = next;
    }
    if carry != 0 {
        t[0] ^= 0x87;
    }
}

/// AES-128-XTS (32-byte key) or AES-256-XTS (64-byte key) context.
pub(crate) struct XtsKey {
    data_key: AesKey,
    tweak_key: AesKey,
}

impl XtsKey {
    /// Construct an AES-XTS key from concatenated `(K1 || K2)` bytes.
    pub(crate) fn new(key: &[u8]) -> Result<Self> {
        let half = match key.len() {
            32 => 16,
            64 => 32,
            other => {
                return Err(Error::Invalid(format!(
                    "unsupported AES-XTS key length {other} bytes (expected 32 or 64)"
                )));
            }
        };
        Ok(Self {
            data_key: AesKey::new(&key[..half])?,
            tweak_key: AesKey::new(&key[half..])?,
        })
    }

    /// Decrypt a data unit in place using little-endian 128-bit `tweak` (`plain64`).
    pub(crate) fn decrypt_sector(&self, tweak: u128, data: &mut [u8]) -> Result<()> {
        if data.len() < 16 {
            return Err(Error::Invalid(
                "AES-XTS data unit must be at least 16 bytes".into(),
            ));
        }
        let mut t = self.tweak_key.encrypt_block(tweak.to_le_bytes());
        let full_blocks = data.len() / 16;
        let rem = data.len() % 16;
        let main_blocks = if rem == 0 {
            full_blocks
        } else {
            full_blocks - 1
        };

        for idx in 0..main_blocks {
            let block = &mut data[idx * 16..(idx + 1) * 16];
            let mut buf = [0u8; 16];
            for j in 0..16 {
                buf[j] = block[j] ^ t[j];
            }
            buf = self.data_key.decrypt_block(buf);
            for j in 0..16 {
                block[j] = buf[j] ^ t[j];
            }
            gf128_mul_alpha(&mut t);
        }

        if rem != 0 {
            let t1 = t;
            gf128_mul_alpha(&mut t);
            let t2 = t;
            let base = main_blocks * 16;
            let mut c_last = [0u8; 16];
            c_last.copy_from_slice(&data[base..base + 16]);
            for j in 0..16 {
                c_last[j] ^= t2[j];
            }
            let mut pp = self.data_key.decrypt_block(c_last);
            for j in 0..16 {
                pp[j] ^= t2[j];
            }
            let mut c_penult = pp;
            for j in 0..rem {
                let tail_byte = data[base + 16 + j];
                data[base + 16 + j] = pp[j];
                c_penult[j] = tail_byte;
            }
            for j in 0..16 {
                c_penult[j] ^= t1[j];
            }
            let mut p_penult = self.data_key.decrypt_block(c_penult);
            for j in 0..16 {
                p_penult[j] ^= t1[j];
            }
            data[base..base + 16].copy_from_slice(&p_penult);
        }
        zeroize(&mut t);
        Ok(())
    }

    /// Encrypt a data unit in place using little-endian 128-bit `tweak` (`plain64`).
    #[cfg(test)]
    pub(crate) fn encrypt_sector(&self, tweak: u128, data: &mut [u8]) -> Result<()> {
        if data.len() < 16 {
            return Err(Error::Invalid(
                "AES-XTS data unit must be at least 16 bytes".into(),
            ));
        }
        let mut t = self.tweak_key.encrypt_block(tweak.to_le_bytes());
        let full_blocks = data.len() / 16;
        let rem = data.len() % 16;
        let main_blocks = if rem == 0 {
            full_blocks
        } else {
            full_blocks - 1
        };

        for idx in 0..main_blocks {
            let block = &mut data[idx * 16..(idx + 1) * 16];
            let mut buf = [0u8; 16];
            for j in 0..16 {
                buf[j] = block[j] ^ t[j];
            }
            buf = self.data_key.encrypt_block(buf);
            for j in 0..16 {
                block[j] = buf[j] ^ t[j];
            }
            gf128_mul_alpha(&mut t);
        }

        if rem != 0 {
            let t1 = t;
            gf128_mul_alpha(&mut t);
            let t2 = t;
            let base = main_blocks * 16;
            let mut p_penult = [0u8; 16];
            p_penult.copy_from_slice(&data[base..base + 16]);
            for j in 0..16 {
                p_penult[j] ^= t1[j];
            }
            let mut cc = self.data_key.encrypt_block(p_penult);
            for j in 0..16 {
                cc[j] ^= t1[j];
            }
            let mut p_last = cc;
            for j in 0..rem {
                let tail_byte = data[base + 16 + j];
                data[base + 16 + j] = cc[j];
                p_last[j] = tail_byte;
            }
            for j in 0..16 {
                p_last[j] ^= t2[j];
            }
            let mut c_last = self.data_key.encrypt_block(p_last);
            for j in 0..16 {
                c_last[j] ^= t2[j];
            }
            data[base..base + 16].copy_from_slice(&c_last);
        }
        zeroize(&mut t);
        Ok(())
    }
}

// ============================================================================
// AES-CCM (RFC 3610)
// ============================================================================

fn ccm_validate_params(nonce_len: usize, tag_len: usize) -> Result<usize> {
    if !(7..=13).contains(&nonce_len) {
        return Err(Error::Invalid(format!(
            "unsupported AES-CCM nonce length {nonce_len} (expected 7..=13)"
        )));
    }
    if !(4..=16).contains(&tag_len) || !tag_len.is_multiple_of(2) {
        return Err(Error::Invalid(format!(
            "unsupported AES-CCM tag length {tag_len} (expected even 4..=16)"
        )));
    }
    Ok(15 - nonce_len)
}

fn ccm_cbc_mac(
    aes: &AesKey,
    nonce: &[u8],
    aad: &[u8],
    payload: &[u8],
    tag_len: usize,
    l: usize,
) -> Result<[u8; 16]> {
    let max_len = if l == 8 {
        u64::MAX
    } else {
        (1u64 << (l * 8)) - 1
    };
    if (payload.len() as u64) > max_len {
        return Err(Error::Invalid(
            "AES-CCM payload exceeds length field".into(),
        ));
    }
    let mut b0 = [0u8; 16];
    let has_aad = if aad.is_empty() { 0u8 } else { 1u8 };
    b0[0] = (has_aad << 6) | ((((tag_len - 2) / 2) as u8) << 3) | ((l - 1) as u8);
    b0[1..1 + nonce.len()].copy_from_slice(nonce);
    let len_be = (payload.len() as u64).to_be_bytes();
    b0[16 - l..16].copy_from_slice(&len_be[8 - l..8]);

    let mut x = aes.encrypt_block(b0);

    if !aad.is_empty() {
        let mut block = [0u8; 16];
        let mut pos;
        if aad.len() < 0xff00 {
            let hdr = (aad.len() as u16).to_be_bytes();
            block[0] = hdr[0];
            block[1] = hdr[1];
            pos = 2;
        } else if (aad.len() as u64) <= u32::MAX as u64 {
            block[0] = 0xff;
            block[1] = 0xfe;
            block[2..6].copy_from_slice(&(aad.len() as u32).to_be_bytes());
            pos = 6;
        } else {
            block[0] = 0xff;
            block[1] = 0xff;
            block[2..10].copy_from_slice(&(aad.len() as u64).to_be_bytes());
            pos = 10;
        }
        for &b in aad {
            block[pos] = b;
            pos += 1;
            if pos == 16 {
                for j in 0..16 {
                    x[j] ^= block[j];
                }
                x = aes.encrypt_block(x);
                block = [0u8; 16];
                pos = 0;
            }
        }
        if pos != 0 {
            for j in 0..16 {
                x[j] ^= block[j];
            }
            x = aes.encrypt_block(x);
        }
    }

    for chunk in payload.chunks(16) {
        for (j, &b) in chunk.iter().enumerate() {
            x[j] ^= b;
        }
        x = aes.encrypt_block(x);
    }
    Ok(x)
}

fn ccm_counter_block(nonce: &[u8], l: usize, counter: u64) -> [u8; 16] {
    let mut a = [0u8; 16];
    a[0] = (l - 1) as u8;
    a[1..1 + nonce.len()].copy_from_slice(nonce);
    let c_be = counter.to_be_bytes();
    a[16 - l..16].copy_from_slice(&c_be[8 - l..8]);
    a
}

/// Decrypt and authenticate an AES-CCM payload (RFC 3610).
/// Returns `None` (inside `Ok(None)`) when authentication fails so callers can
/// map wrong keys cleanly to `UNLOCK_FAILED` without leaking secrets.
pub(crate) fn ccm_decrypt_detached(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
) -> Result<Option<SecretBytes>> {
    let l = ccm_validate_params(nonce.len(), tag.len())?;
    let aes = AesKey::new(key)?;
    let s0 = aes.encrypt_block(ccm_counter_block(nonce, l, 0));

    let mut plain = SecretBytes::zeroed(ciphertext.len());
    for (idx, (ct_chunk, pt_chunk)) in ciphertext
        .chunks(16)
        .zip(plain.as_mut_slice().chunks_mut(16))
        .enumerate()
    {
        let s = aes.encrypt_block(ccm_counter_block(nonce, l, (idx + 1) as u64));
        for (j, (&c, p)) in ct_chunk.iter().zip(pt_chunk.iter_mut()).enumerate() {
            *p = c ^ s[j];
        }
    }

    let u = ccm_cbc_mac(&aes, nonce, aad, plain.as_slice(), tag.len(), l)?;
    let mut expected_tag = [0u8; 16];
    for j in 0..tag.len() {
        expected_tag[j] = u[j] ^ s0[j];
    }
    let ok = ct_eq(&expected_tag[..tag.len()], tag);
    zeroize(&mut expected_tag);
    if ok { Ok(Some(plain)) } else { Ok(None) }
}

/// Encrypt and authenticate an AES-CCM payload (RFC 3610). Used by tests.
#[cfg(test)]
pub(crate) fn ccm_encrypt_detached(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    tag_len: usize,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let l = ccm_validate_params(nonce.len(), tag_len)?;
    let aes = AesKey::new(key)?;
    let s0 = aes.encrypt_block(ccm_counter_block(nonce, l, 0));
    let u = ccm_cbc_mac(&aes, nonce, aad, plaintext, tag_len, l)?;
    let mut tag = vec![0u8; tag_len];
    for j in 0..tag_len {
        tag[j] = u[j] ^ s0[j];
    }
    let mut ct = vec![0u8; plaintext.len()];
    for (idx, (pt_chunk, ct_chunk)) in plaintext.chunks(16).zip(ct.chunks_mut(16)).enumerate() {
        let s = aes.encrypt_block(ccm_counter_block(nonce, l, (idx + 1) as u64));
        for (j, (&p, c)) in pt_chunk.iter().zip(ct_chunk.iter_mut()).enumerate() {
            *c = p ^ s[j];
        }
    }
    Ok((ct, tag))
}

// ============================================================================
// Hash / HMAC / PBKDF2 / LUKS AF-merge
// ============================================================================

/// Supported hash algorithms for HMAC, PBKDF2, and LUKS AF-merge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HashAlg {
    Sha1,
    Sha256,
    Sha512,
}

impl HashAlg {
    pub(crate) fn from_luks_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "sha1" => Some(Self::Sha1),
            "sha256" => Some(Self::Sha256),
            "sha512" => Some(Self::Sha512),
            _ => None,
        }
    }

    pub(crate) fn digest_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha512 => 64,
        }
    }

    pub(crate) fn block_len(self) -> usize {
        match self {
            Self::Sha1 | Self::Sha256 => 64,
            Self::Sha512 => 128,
        }
    }

    pub(crate) fn hash(self, parts: &[&[u8]]) -> Vec<u8> {
        match self {
            Self::Sha1 => {
                let mut h = Sha1::new();
                for p in parts {
                    h.update(p);
                }
                h.finalize().to_vec()
            }
            Self::Sha256 => {
                let mut h = Sha256::new();
                for p in parts {
                    h.update(p);
                }
                h.finalize().to_vec()
            }
            Self::Sha512 => {
                let mut h = Sha512::new();
                for p in parts {
                    h.update(p);
                }
                h.finalize().to_vec()
            }
        }
    }
}

/// Compute HMAC (RFC 2104) with `alg`.
pub(crate) fn hmac(alg: HashAlg, key: &[u8], data: &[u8]) -> SecretBytes {
    let block_len = alg.block_len();
    let mut k_pad = SecretBytes::zeroed(block_len);
    if key.len() > block_len {
        let hashed = alg.hash(&[key]);
        k_pad[..hashed.len()].copy_from_slice(&hashed);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }
    let mut ipad = SecretBytes::zeroed(block_len);
    let mut opad = SecretBytes::zeroed(block_len);
    for i in 0..block_len {
        ipad[i] = k_pad[i] ^ 0x36;
        opad[i] = k_pad[i] ^ 0x5c;
    }
    let inner = alg.hash(&[&ipad, data]);
    let outer = alg.hash(&[&opad, &inner]);
    SecretBytes::new(outer)
}

/// Derive `out_len` bytes using PBKDF2-HMAC (RFC 8018 §5.2).
pub(crate) fn pbkdf2(
    alg: HashAlg,
    password: &[u8],
    salt: &[u8],
    iterations: u64,
    out_len: usize,
) -> Result<SecretBytes> {
    if iterations == 0 {
        return Err(Error::Invalid("PBKDF2 iteration count must be >= 1".into()));
    }
    if iterations > MAX_PBKDF2_ITERS {
        return Err(Error::ResourceLimit(
            "PBKDF2 iteration count exceeds safety limit",
        ));
    }
    if out_len == 0 {
        return Ok(SecretBytes::default());
    }
    let hlen = alg.digest_len();
    let blocks = out_len.div_ceil(hlen);
    let mut out = SecretBytes::zeroed(out_len);
    let mut salt_block = Vec::with_capacity(salt.len().saturating_add(4));

    for block_idx in 1..=blocks {
        let idx_u32 = u32::try_from(block_idx)
            .map_err(|_| Error::ResourceLimit("PBKDF2 output length too large"))?;
        salt_block.clear();
        salt_block.extend_from_slice(salt);
        salt_block.extend_from_slice(&idx_u32.to_be_bytes());
        let mut u = hmac(alg, password, &salt_block);
        let mut t = u.clone();
        for _ in 1..iterations {
            u = hmac(alg, password, &u);
            for (tb, &ub) in t.iter_mut().zip(u.iter()) {
                *tb ^= ub;
            }
        }
        let start = (block_idx - 1) * hlen;
        let take = (out_len - start).min(hlen);
        out[start..start + take].copy_from_slice(&t[..take]);
    }
    Ok(out)
}

/// LUKS anti-forensic diffuse step: replace each digest-sized chunk with `H(be32(i) || chunk)`.
fn af_diffuse(buf: &mut [u8], alg: HashAlg) {
    let dlen = alg.digest_len();
    let full = buf.len() / dlen;
    for i in 0..full {
        let start = i * dlen;
        let iv = (i as u32).to_be_bytes();
        let digest = alg.hash(&[&iv, &buf[start..start + dlen]]);
        buf[start..start + dlen].copy_from_slice(&digest);
    }
    let rem = buf.len() % dlen;
    if rem != 0 {
        let start = full * dlen;
        let iv = (full as u32).to_be_bytes();
        let digest = alg.hash(&[&iv, &buf[start..]]);
        buf[start..].copy_from_slice(&digest[..rem]);
    }
}

/// Reconstruct a LUKS master key from `stripes` anti-forensic split stripes.
pub(crate) fn af_merge(
    src: &[u8],
    stripes: usize,
    key_len: usize,
    alg: HashAlg,
) -> Result<SecretBytes> {
    if stripes == 0 || key_len == 0 {
        return Err(Error::Invalid(
            "AF-merge requires stripes >= 1 and key_len >= 1".into(),
        ));
    }
    let total = stripes
        .checked_mul(key_len)
        .ok_or_else(|| Error::Invalid("AF-merge length overflow".into()))?;
    if src.len() < total {
        return Err(Error::Invalid(format!(
            "AF-merge source too short ({} < {total})",
            src.len()
        )));
    }
    let mut d = SecretBytes::zeroed(key_len);
    for i in 0..(stripes - 1) {
        let stripe = &src[i * key_len..(i + 1) * key_len];
        for (db, &sb) in d.iter_mut().zip(stripe.iter()) {
            *db ^= sb;
        }
        af_diffuse(&mut d, alg);
    }
    let last = &src[(stripes - 1) * key_len..total];
    for (db, &sb) in d.iter_mut().zip(last.iter()) {
        *db ^= sb;
    }
    Ok(d)
}

/// Deterministic LUKS AF-split for unit tests and synthetic LUKS image generation.
#[cfg(test)]
pub(crate) fn af_split(key: &[u8], stripes: usize, alg: HashAlg, seed: &[u8]) -> Result<Vec<u8>> {
    let key_len = key.len();
    if stripes == 0 || key_len == 0 {
        return Err(Error::Invalid(
            "AF-split requires stripes >= 1 and key_len >= 1".into(),
        ));
    }
    let total = stripes
        .checked_mul(key_len)
        .ok_or_else(|| Error::Invalid("AF-split length overflow".into()))?;
    let mut out = vec![0u8; total];
    let mut d = vec![0u8; key_len];
    for i in 0..(stripes - 1) {
        let start = i * key_len;
        let idx_bytes = (i as u32).to_be_bytes();
        // Expand deterministic pseudo-random stripe from seed + index.
        let mut pos = 0usize;
        let mut blk = 0u32;
        while pos < key_len {
            let h = alg.hash(&[seed, &idx_bytes, &blk.to_be_bytes()]);
            let take = (key_len - pos).min(h.len());
            out[start + pos..start + pos + take].copy_from_slice(&h[..take]);
            pos += take;
            blk += 1;
        }
        for (db, &sb) in d.iter_mut().zip(&out[start..start + key_len]) {
            *db ^= sb;
        }
        af_diffuse(&mut d, alg);
    }
    let last = (stripes - 1) * key_len;
    for j in 0..key_len {
        out[last + j] = d[j] ^ key[j];
    }
    Ok(out)
}

// ============================================================================
// BLAKE2b (RFC 7693)
// ============================================================================

const BLAKE2B_IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

const BLAKE2B_SIGMA: [[usize; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

#[inline]
fn b2b_mix(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

fn b2b_compress(h: &mut [u64; 8], block: &[u8; 128], t: u128, last: bool) {
    let mut m = [0u64; 16];
    for (i, word) in m.iter_mut().enumerate() {
        let off = i * 8;
        *word = u64::from_le_bytes([
            block[off],
            block[off + 1],
            block[off + 2],
            block[off + 3],
            block[off + 4],
            block[off + 5],
            block[off + 6],
            block[off + 7],
        ]);
    }
    let mut v = [0u64; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&BLAKE2B_IV);
    v[12] ^= t as u64;
    v[13] ^= (t >> 64) as u64;
    if last {
        v[14] = !v[14];
    }
    for s in &BLAKE2B_SIGMA {
        b2b_mix(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        b2b_mix(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        b2b_mix(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        b2b_mix(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        b2b_mix(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        b2b_mix(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        b2b_mix(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        b2b_mix(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
    zeroize_u64(&mut m);
    zeroize_u64(&mut v);
}

struct Blake2b {
    h: [u64; 8],
    buf: [u8; 128],
    buf_len: usize,
    total: u128,
    out_len: usize,
}

impl Blake2b {
    fn new(key: &[u8], out_len: usize) -> Result<Self> {
        if !(1..=64).contains(&out_len) {
            return Err(Error::Invalid(format!(
                "BLAKE2b output length {out_len} out of range 1..=64"
            )));
        }
        if key.len() > 64 {
            return Err(Error::Invalid("BLAKE2b key length exceeds 64 bytes".into()));
        }
        let mut h = BLAKE2B_IV;
        h[0] ^= 0x0101_0000u64 ^ ((key.len() as u64) << 8) ^ (out_len as u64);
        let mut s = Self {
            h,
            buf: [0u8; 128],
            buf_len: 0,
            total: 0,
            out_len,
        };
        if !key.is_empty() {
            let mut key_block = [0u8; 128];
            key_block[..key.len()].copy_from_slice(key);
            s.update(&key_block);
            zeroize(&mut key_block);
        }
        Ok(s)
    }

    fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.buf_len == 128 {
                self.total += 128;
                b2b_compress(&mut self.h, &self.buf, self.total, false);
                self.buf_len = 0;
            }
            let take = (128 - self.buf_len).min(input.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&input[..take]);
            self.buf_len += take;
            input = &input[take..];
        }
    }

    fn finalize(mut self) -> Vec<u8> {
        self.total += self.buf_len as u128;
        self.buf[self.buf_len..].fill(0);
        b2b_compress(&mut self.h, &self.buf, self.total, true);
        let mut out = vec![0u8; 64];
        for (i, &word) in self.h.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_le_bytes());
        }
        out.truncate(self.out_len);
        zeroize(&mut self.buf);
        zeroize_u64(&mut self.h);
        out
    }
}

/// Compute BLAKE2b (RFC 7693) with optional key and output length `1..=64`.
pub(crate) fn blake2b(data: &[u8], key: &[u8], out_len: usize) -> Result<Vec<u8>> {
    let mut s = Blake2b::new(key, out_len)?;
    s.update(data);
    Ok(s.finalize())
}

/// Argon2 variable-length BLAKE2b hash `H'` (RFC 9106 §3.3).
fn blake2b_long(data: &[u8], out_len: usize) -> Result<SecretBytes> {
    let len_le = (u32::try_from(out_len)
        .map_err(|_| Error::Invalid("BLAKE2b-long length overflow".into()))?)
    .to_le_bytes();
    if out_len <= 64 {
        let mut s = Blake2b::new(&[], out_len)?;
        s.update(&len_le);
        s.update(data);
        return Ok(SecretBytes::new(s.finalize()));
    }
    let mut out = SecretBytes::zeroed(out_len);
    let r = out_len.div_ceil(32) - 2;
    let mut s = Blake2b::new(&[], 64)?;
    s.update(&len_le);
    s.update(data);
    let mut v = SecretBytes::new(s.finalize());
    out[..32].copy_from_slice(&v[..32]);
    for i in 2..=r {
        v = SecretBytes::new(blake2b(&v, &[], 64)?);
        let start = (i - 1) * 32;
        out[start..start + 32].copy_from_slice(&v[..32]);
    }
    let rem = out_len - 32 * r;
    let tail = SecretBytes::new(blake2b(&v, &[], rem)?);
    out[32 * r..].copy_from_slice(&tail);
    Ok(out)
}

// ============================================================================
// Argon2i / Argon2id (RFC 9106 v0x13)
// ============================================================================

/// Argon2 KDF variant used by LUKS2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Argon2Variant {
    Argon2i = 1,
    Argon2id = 2,
}

#[derive(Clone)]
struct Block([u64; 128]);

impl Block {
    fn zeroed() -> Self {
        Self([0u64; 128])
    }
    fn load_bytes(&mut self, src: &[u8]) {
        for (i, word) in self.0.iter_mut().enumerate() {
            let off = i * 8;
            *word = u64::from_le_bytes([
                src[off],
                src[off + 1],
                src[off + 2],
                src[off + 3],
                src[off + 4],
                src[off + 5],
                src[off + 6],
                src[off + 7],
            ]);
        }
    }
    fn store_bytes(&self, dst: &mut [u8]) {
        for (i, &word) in self.0.iter().enumerate() {
            dst[i * 8..(i + 1) * 8].copy_from_slice(&word.to_le_bytes());
        }
    }
}

impl Drop for Block {
    fn drop(&mut self) {
        zeroize_u64(&mut self.0);
    }
}

#[inline]
fn arg_gb(a: &mut u64, b: &mut u64, c: &mut u64, d: &mut u64) {
    let f = |x: u64, y: u64| 2u64.wrapping_mul((x as u32 as u64).wrapping_mul(y as u32 as u64));
    *a = a.wrapping_add(*b).wrapping_add(f(*a, *b));
    *d = (*d ^ *a).rotate_right(32);
    *c = c.wrapping_add(*d).wrapping_add(f(*c, *d));
    *b = (*b ^ *c).rotate_right(24);
    *a = a.wrapping_add(*b).wrapping_add(f(*a, *b));
    *d = (*d ^ *a).rotate_right(16);
    *c = c.wrapping_add(*d).wrapping_add(f(*c, *d));
    *b = (*b ^ *c).rotate_right(63);
}

#[inline]
fn arg_perm(v: &mut [u64; 16]) {
    let (
        mut v0,
        mut v1,
        mut v2,
        mut v3,
        mut v4,
        mut v5,
        mut v6,
        mut v7,
        mut v8,
        mut v9,
        mut v10,
        mut v11,
        mut v12,
        mut v13,
        mut v14,
        mut v15,
    ) = (
        v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7], v[8], v[9], v[10], v[11], v[12], v[13],
        v[14], v[15],
    );
    arg_gb(&mut v0, &mut v4, &mut v8, &mut v12);
    arg_gb(&mut v1, &mut v5, &mut v9, &mut v13);
    arg_gb(&mut v2, &mut v6, &mut v10, &mut v14);
    arg_gb(&mut v3, &mut v7, &mut v11, &mut v15);
    arg_gb(&mut v0, &mut v5, &mut v10, &mut v15);
    arg_gb(&mut v1, &mut v6, &mut v11, &mut v12);
    arg_gb(&mut v2, &mut v7, &mut v8, &mut v13);
    arg_gb(&mut v3, &mut v4, &mut v9, &mut v14);
    *v = [
        v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
    ];
}

/// Argon2 compression function `G(x, y)` (RFC 9106 §3.5), optionally XORed into `dst`.
fn compress_block(x: &Block, y: &Block, dst: &mut Block, xor_dst: bool) {
    let mut r = [0u64; 128];
    for i in 0..128 {
        r[i] = x.0[i] ^ y.0[i];
    }
    let mut z = r;
    // Rows: 8 groups of 16 consecutive u64 words.
    for row in 0..8 {
        let base = row * 16;
        let mut v = [0u64; 16];
        v.copy_from_slice(&z[base..base + 16]);
        arg_perm(&mut v);
        z[base..base + 16].copy_from_slice(&v);
    }
    // Columns: 8 groups of 8 pairs spaced by 16 u64 words.
    for col in 0..8 {
        let mut v = [0u64; 16];
        for row in 0..8 {
            let idx = row * 16 + col * 2;
            v[row * 2] = z[idx];
            v[row * 2 + 1] = z[idx + 1];
        }
        arg_perm(&mut v);
        for row in 0..8 {
            let idx = row * 16 + col * 2;
            z[idx] = v[row * 2];
            z[idx + 1] = v[row * 2 + 1];
        }
    }
    if xor_dst {
        for i in 0..128 {
            dst.0[i] ^= z[i] ^ r[i];
        }
    } else {
        for i in 0..128 {
            dst.0[i] = z[i] ^ r[i];
        }
    }
    zeroize_u64(&mut r);
    zeroize_u64(&mut z);
}

fn next_addresses(zero_block: &Block, input_block: &mut Block, address_block: &mut Block) {
    input_block.0[6] = input_block.0[6].wrapping_add(1);
    let mut tmp = Block::zeroed();
    compress_block(zero_block, input_block, &mut tmp, false);
    compress_block(zero_block, &tmp, address_block, false);
}

fn map_ref_index(
    j1: u32,
    pass: u32,
    slice: u32,
    index: usize,
    seg_len: usize,
    lane_len: usize,
    same_lane: bool,
) -> usize {
    let ref_area_size = if pass == 0 {
        if slice == 0 {
            index.saturating_sub(1)
        } else if same_lane {
            slice as usize * seg_len + index - 1
        } else {
            slice as usize * seg_len - usize::from(index == 0)
        }
    } else if same_lane {
        lane_len - seg_len + index - 1
    } else {
        lane_len - seg_len - usize::from(index == 0)
    };
    let mut rel = u64::from(j1);
    rel = (rel * rel) >> 32;
    rel = (ref_area_size as u64)
        .saturating_sub(1)
        .saturating_sub((ref_area_size as u64).saturating_mul(rel) >> 32);
    let start_pos = if pass != 0 && slice != 3 {
        (slice as usize + 1) * seg_len
    } else {
        0
    };
    (start_pos + rel as usize) % lane_len
}

/// Derive a key using Argon2i or Argon2id (RFC 9106 version `0x13`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn argon2(
    variant: Argon2Variant,
    password: &[u8],
    salt: &[u8],
    secret: &[u8],
    ad: &[u8],
    mem_kib: u32,
    passes: u32,
    lanes: u32,
    out_len: usize,
) -> Result<SecretBytes> {
    if lanes == 0 || lanes > MAX_ARGON2_LANES {
        return Err(Error::Invalid(format!(
            "Argon2 parallelism {lanes} out of range 1..={MAX_ARGON2_LANES}"
        )));
    }
    if passes == 0 || passes > MAX_ARGON2_PASSES {
        return Err(Error::ResourceLimit(
            "Argon2 time cost out of supported bounds",
        ));
    }
    if mem_kib > MAX_ARGON2_MEMORY_KIB {
        return Err(Error::ResourceLimit(
            "Argon2 memory cost exceeds 2 GiB safety limit",
        ));
    }
    let min_mem = lanes
        .checked_mul(8)
        .ok_or_else(|| Error::Invalid("Argon2 memory overflow".into()))?;
    if mem_kib < min_mem {
        return Err(Error::Invalid(
            "Argon2 memory cost below 8 * lanes KiB".into(),
        ));
    }
    if salt.len() < 8 {
        return Err(Error::Invalid("Argon2 salt shorter than 8 bytes".into()));
    }
    if out_len < 4 {
        return Err(Error::Invalid(
            "Argon2 tag length shorter than 4 bytes".into(),
        ));
    }

    let p = lanes as usize;
    let q = (mem_kib as usize) / (4 * p) * 4;
    let seg_len = q / 4;
    let total_blocks = p
        .checked_mul(q)
        .ok_or_else(|| Error::Invalid("Argon2 block count overflow".into()))?;

    // Compute H0 (RFC 9106 §3.2).
    let mut h0_ctx = Blake2b::new(&[], 64)?;
    for field in [
        lanes,
        u32::try_from(out_len).map_err(|_| Error::Invalid("Argon2 tag length overflow".into()))?,
        mem_kib,
        passes,
        0x13u32,
        variant as u32,
    ] {
        h0_ctx.update(&field.to_le_bytes());
    }
    for slice in [password, salt, secret, ad] {
        let len = u32::try_from(slice.len())
            .map_err(|_| Error::Invalid("Argon2 input length overflow".into()))?;
        h0_ctx.update(&len.to_le_bytes());
        h0_ctx.update(slice);
    }
    let mut h0 = SecretBytes::new(h0_ctx.finalize());

    let mut mem = Vec::with_capacity(total_blocks);
    mem.resize_with(total_blocks, Block::zeroed);

    // Initialize B[lane][0] and B[lane][1].
    let mut seed = SecretBytes::zeroed(72);
    seed[..64].copy_from_slice(&h0);
    for lane in 0..p {
        seed[68..72].copy_from_slice(&(lane as u32).to_le_bytes());
        for col in 0..2u32 {
            seed[64..68].copy_from_slice(&col.to_le_bytes());
            let raw = blake2b_long(&seed, 1024)?;
            mem[lane * q + col as usize].load_bytes(&raw);
        }
    }
    zeroize(&mut h0);

    let zero_block = Block::zeroed();
    for pass in 0..passes {
        for slice in 0..4u32 {
            let data_indep = variant == Argon2Variant::Argon2i
                || (variant == Argon2Variant::Argon2id && pass == 0 && slice < 2);
            for lane in 0..p {
                let mut input_block = Block::zeroed();
                let mut address_block = Block::zeroed();
                if data_indep {
                    input_block.0[0] = u64::from(pass);
                    input_block.0[1] = lane as u64;
                    input_block.0[2] = u64::from(slice);
                    input_block.0[3] = total_blocks as u64;
                    input_block.0[4] = u64::from(passes);
                    input_block.0[5] = u64::from(variant as u32);
                }
                let start_idx = usize::from(pass == 0 && slice == 0) * 2;
                for index in start_idx..seg_len {
                    let cur_col = slice as usize * seg_len + index;
                    let prev_col = if cur_col == 0 { q - 1 } else { cur_col - 1 };
                    let pseudo_rand = if data_indep {
                        if index % 128 == 0 {
                            next_addresses(&zero_block, &mut input_block, &mut address_block);
                        }
                        address_block.0[index % 128]
                    } else {
                        mem[lane * q + prev_col].0[0]
                    };
                    let j1 = pseudo_rand as u32;
                    let j2 = (pseudo_rand >> 32) as u32;
                    let ref_lane = if pass == 0 && slice == 0 {
                        lane
                    } else {
                        (j2 as usize) % p
                    };
                    let ref_col =
                        map_ref_index(j1, pass, slice, index, seg_len, q, ref_lane == lane);
                    // Avoid simultaneous immutable and mutable borrows via temporary clone.
                    let prev_block = mem[lane * q + prev_col].clone();
                    let ref_block = mem[ref_lane * q + ref_col].clone();
                    compress_block(
                        &prev_block,
                        &ref_block,
                        &mut mem[lane * q + cur_col],
                        pass != 0,
                    );
                }
            }
        }
    }

    // XOR the final column of every lane.
    let mut final_block = Block::zeroed();
    for lane in 0..p {
        let last = &mem[lane * q + (q - 1)];
        for i in 0..128 {
            final_block.0[i] ^= last.0[i];
        }
    }
    let mut final_bytes = SecretBytes::zeroed(1024);
    final_block.store_bytes(&mut final_bytes);
    let tag = blake2b_long(&final_bytes, out_len)?;
    drop(mem);
    Ok(tag)
}

// ============================================================================
// BitLocker recovery password parser & stretched SHA-256 KDF
// ============================================================================

/// Parse and validate a 48-digit Microsoft BitLocker recovery password into its 16-byte key.
///
/// Accepts `XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX` (dashes and whitespace
/// are ignored). Each 6-digit group must be divisible by 11 and yield a `u16` quotient.
/// Error messages never echo the supplied password.
pub(crate) fn parse_bitlocker_recovery_password(input: &str) -> Result<SecretArray<16>> {
    let mut digits = SecretArray::<48>::zeroed();
    let mut len = 0usize;
    for ch in input.bytes() {
        if ch == b'-' || ch.is_ascii_whitespace() {
            continue;
        }
        if !ch.is_ascii_digit() {
            return Err(Error::Unlock(
                "UNLOCK_FAILED: BitLocker recovery password must contain 48 decimal digits".into(),
            ));
        }
        if len >= 48 {
            return Err(Error::Unlock(
                "UNLOCK_FAILED: BitLocker recovery password must contain exactly 48 digits".into(),
            ));
        }
        digits[len] = ch;
        len += 1;
    }
    if len != 48 {
        return Err(Error::Unlock(
            "UNLOCK_FAILED: BitLocker recovery password must contain exactly 48 digits".into(),
        ));
    }
    let mut key = SecretArray::<16>::zeroed();
    for idx in 0..8 {
        let mut val = 0u32;
        for &b in &digits[idx * 6..(idx + 1) * 6] {
            val = val * 10 + u32::from(b - b'0');
        }
        if !val.is_multiple_of(11) || val / 11 > u32::from(u16::MAX) {
            return Err(Error::Unlock(
                "UNLOCK_FAILED: BitLocker recovery password failed group checksum validation"
                    .into(),
            ));
        }
        let word = (val / 11) as u16;
        key[idx * 2..(idx + 1) * 2].copy_from_slice(&word.to_le_bytes());
    }
    Ok(key)
}

/// BitLocker stretched SHA-256 KDF:
/// `state = 0; for i in 0..iterations { state = SHA256(state || initial_hash || salt || le64(i)) }`.
pub(crate) fn bitlocker_stretch_key(
    initial_hash: &[u8; 32],
    salt: &[u8; 16],
    iterations: u64,
) -> SecretArray<32> {
    let mut buf = [0u8; 88];
    buf[32..64].copy_from_slice(initial_hash);
    buf[64..80].copy_from_slice(salt);
    for i in 0..iterations {
        buf[80..88].copy_from_slice(&i.to_le_bytes());
        let digest = Sha256::digest(buf);
        buf[..32].copy_from_slice(&digest);
    }
    let mut out = SecretArray::<32>::zeroed();
    out.copy_from_slice(&buf[..32]);
    zeroize(&mut buf);
    out
}

/// Compute the BitLocker 256-bit stretching key from a 16-byte parsed recovery password.
/// Per public BitLocker format specification, recovery passwords use a single SHA-256
/// for `initial_hash`.
pub(crate) fn bitlocker_recovery_stretch_key(
    recovery_key: &[u8; 16],
    salt: &[u8; 16],
    iterations: u64,
) -> SecretArray<32> {
    let digest = Sha256::digest(recovery_key);
    let mut initial = [0u8; 32];
    initial.copy_from_slice(&digest);
    let out = bitlocker_stretch_key(&initial, salt, iterations);
    zeroize(&mut initial);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
            .collect()
    }

    fn to_hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn aes128_and_aes256_fips197_vectors() {
        // FIPS 197 Appendix C.1 (AES-128)
        let k128 = hex("000102030405060708090a0b0c0d0e0f");
        let pt128: [u8; 16] = hex("00112233445566778899aabbccddeeff").try_into().unwrap();
        let ct128_exp: [u8; 16] = hex("69c4e0d86a7b0430d8cdb78070b4c55a").try_into().unwrap();
        let aes128 = AesKey::new(&k128).unwrap();
        assert_eq!(aes128.encrypt_block(pt128), ct128_exp);
        assert_eq!(aes128.decrypt_block(ct128_exp), pt128);

        // FIPS 197 Appendix C.3 (AES-256)
        let k256 = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let ct256_exp: [u8; 16] = hex("8ea2b7ca516745bfeafc49904b496089").try_into().unwrap();
        let aes256 = AesKey::new(&k256).unwrap();
        assert_eq!(aes256.encrypt_block(pt128), ct256_exp);
        assert_eq!(aes256.decrypt_block(ct256_exp), pt128);
    }

    #[test]
    fn aes_xts_ieee1619_vectors_and_cts() {
        // IEEE P1619 Vector 1 (AES-128-XTS, all-zero key, tweak 0, 32-byte all-zero block)
        let key1 = [0u8; 32];
        let xts1 = XtsKey::new(&key1).unwrap();
        let mut blk = [0u8; 32];
        xts1.encrypt_sector(0, &mut blk).unwrap();
        assert_eq!(
            to_hex(&blk),
            "917cf69ebd68b2ec9b9fe9a3eadda692cd43d2f59598ed858c02c2652fbf922e"
        );
        xts1.decrypt_sector(0, &mut blk).unwrap();
        assert_eq!(blk, [0u8; 32]);

        // IEEE P1619 Vector 10 (AES-256-XTS, tweak = 0xff, 64-byte ramp plaintext)
        let key10 = hex(
            "2718281828459045235360287471352662497757247093699959574966967627\
             3141592653589793238462643383279502884197169399375105820974944592",
        );
        let xts10 = XtsKey::new(&key10).unwrap();
        let tweak10 =
            u128::from_le_bytes(hex("ff000000000000000000000000000000").try_into().unwrap());
        let mut data10 = hex(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
             202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
        );
        let orig10 = data10.clone();
        xts10.encrypt_sector(tweak10, &mut data10).unwrap();
        assert_eq!(
            to_hex(&data10),
            "1c3b3a102f770386e4836c99e370cf9bea00803f5e482357a4ae12d414a3e63b\
             5d31e276f8fe4a8d66b317f9ac683f44680a86ac35adfc3345befecb4bb188fd"
        );
        xts10.decrypt_sector(tweak10, &mut data10).unwrap();
        assert_eq!(data10, orig10);

        // Ciphertext stealing round-trip on non-block-aligned length (41 bytes)
        let mut cts = (0u8..41).collect::<Vec<_>>();
        let orig_cts = cts.clone();
        xts10.encrypt_sector(42, &mut cts).unwrap();
        assert_ne!(cts, orig_cts);
        xts10.decrypt_sector(42, &mut cts).unwrap();
        assert_eq!(cts, orig_cts);
    }

    #[test]
    fn aes_ccm_rfc3610_vector1_and_bitlocker_shape() {
        // RFC 3610 Section 8 Packet Vector #1 (M=8, L=2, nonce=13, aad=8, payload=23)
        let key = hex("c0c1c2c3c4c5c6c7c8c9cacbcccdcecf");
        let nonce = hex("00000003020100a0a1a2a3a4a5");
        let aad = hex("0001020304050607");
        let payload = hex("08090a0b0c0d0e0f101112131415161718191a1b1c1d1e");
        let (ct, tag) = ccm_encrypt_detached(&key, &nonce, &aad, &payload, 8).unwrap();
        assert_eq!(
            to_hex(&ct),
            "588c979a61c663d2f066d0c2c0f989806d5f6b61dac384"
        );
        assert_eq!(to_hex(&tag), "17e8d12cfdf926e0");
        let dec = ccm_decrypt_detached(&key, &nonce, &aad, &ct, &tag)
            .unwrap()
            .unwrap();
        assert_eq!(dec.as_slice(), payload.as_slice());

        // Tampered tag rejected cleanly.
        let mut bad_tag = tag;
        bad_tag[0] ^= 0x01;
        assert!(
            ccm_decrypt_detached(&key, &nonce, &aad, &ct, &bad_tag)
                .unwrap()
                .is_none()
        );

        // BitLocker-shaped 32-byte key, 12-byte nonce, 16-byte tag, empty AAD
        let bl_key = [0x42u8; 32];
        let bl_nonce = [0x11u8; 12];
        let bl_pt = [0xabu8; 64];
        let (bl_ct, bl_tag) = ccm_encrypt_detached(&bl_key, &bl_nonce, &[], &bl_pt, 16).unwrap();
        let bl_dec = ccm_decrypt_detached(&bl_key, &bl_nonce, &[], &bl_ct, &bl_tag)
            .unwrap()
            .unwrap();
        assert_eq!(bl_dec.as_slice(), bl_pt.as_slice());
    }

    #[test]
    fn hmac_and_pbkdf2_rfc_vectors() {
        // RFC 4231 Test Case 2 (HMAC-SHA256)
        let mac = hmac(HashAlg::Sha256, b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            to_hex(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        // RFC 7914 §11 PBKDF2-HMAC-SHA256 ("password", "salt", c=1, dkLen=64)
        let dk1 = pbkdf2(HashAlg::Sha256, b"password", b"salt", 1, 32).unwrap();
        assert_eq!(
            to_hex(&dk1),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        // PBKDF2-HMAC-SHA256 ("password", "salt", c=2, dkLen=32)
        let dk2 = pbkdf2(HashAlg::Sha256, b"password", b"salt", 2, 32).unwrap();
        assert_eq!(
            to_hex(&dk2),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );

        // RFC 6070 PBKDF2-HMAC-SHA1 ("password", "salt", c=2, dkLen=20)
        let dk_sha1 = pbkdf2(HashAlg::Sha1, b"password", b"salt", 2, 20).unwrap();
        assert_eq!(to_hex(&dk_sha1), "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957");
    }

    #[test]
    fn blake2b_rfc7693_and_argon2id_rfc9106_vectors() {
        // RFC 7693 Appendix A: BLAKE2b-512("abc")
        let b2 = blake2b(b"abc", &[], 64).unwrap();
        assert_eq!(
            to_hex(&b2),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1\
             7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
        // RFC 7693 empty string
        let b2_empty = blake2b(b"", &[], 64).unwrap();
        assert_eq!(
            to_hex(&b2_empty),
            "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419\
             d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce"
        );

        // RFC 9106 Section 5.3 official Argon2id vector
        let tag = argon2(
            Argon2Variant::Argon2id,
            &[0x01; 32],
            &[0x02; 16],
            &[0x03; 8],
            &[0x04; 12],
            32,
            3,
            4,
            32,
        )
        .unwrap();
        assert_eq!(
            to_hex(&tag),
            "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
        );

        // RFC 9106 Section 5.2 official Argon2i vector
        let tag_i = argon2(
            Argon2Variant::Argon2i,
            &[0x01; 32],
            &[0x02; 16],
            &[0x03; 8],
            &[0x04; 12],
            32,
            3,
            4,
            32,
        )
        .unwrap();
        assert_eq!(
            to_hex(&tag_i),
            "c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8"
        );
    }

    #[test]
    fn af_split_and_merge_round_trip() {
        let key = hex("00112233445566778899aabbccddeeff102132435465768798a9bacbdcedfe0f");
        let split = af_split(&key, 4000, HashAlg::Sha256, b"test-seed").unwrap();
        let merged = af_merge(&split, 4000, key.len(), HashAlg::Sha256).unwrap();
        assert_eq!(merged.as_slice(), key.as_slice());

        // Single bit flip in any stripe breaks the recovered master key.
        let mut damaged = split;
        damaged[17] ^= 0x01;
        let bad = af_merge(&damaged, 4000, key.len(), HashAlg::Sha256).unwrap();
        assert_ne!(bad.as_slice(), key.as_slice());
    }

    #[test]
    fn bitlocker_recovery_password_validation_and_secret_redaction() {
        let raw_key: [u8; 16] = [
            0x01, 0x00, 0x02, 0x00, 0x03, 0x00, 0x04, 0x00, 0x05, 0x00, 0x06, 0x00, 0x07, 0x00,
            0x08, 0x00,
        ];
        let password: String = (0..8)
            .map(|i| {
                let w = u16::from_le_bytes([raw_key[i * 2], raw_key[i * 2 + 1]]) as u32;
                format!("{:06}", w * 11)
            })
            .collect::<Vec<_>>()
            .join("-");
        let parsed = parse_bitlocker_recovery_password(&password).unwrap();
        assert_eq!(parsed.as_slice(), &raw_key);
        assert_eq!(format!("{parsed:?}"), "[REDACTED]");

        let bad_err = parse_bitlocker_recovery_password(
            "000012-000022-000033-000044-000055-000066-000077-000088",
        )
        .unwrap_err();
        assert_eq!(bad_err.key(), "UNLOCK_FAILED");
        assert_eq!(bad_err.code(), 20);
        assert!(!bad_err.to_string().contains("000012"));
    }
}
