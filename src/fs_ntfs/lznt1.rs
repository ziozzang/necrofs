//! Pure-Rust, bounds-checked LZNT1 decompressor for NTFS compressed attributes.
//!
//! Follows the published MS-XCA §2.5.1 LZNT1 algorithm with strict output caps, chunk
//! signature/size validation, and zero unsafe code or panics on corrupt input.

use super::invalid;
use crate::error::Result;

/// Maximum uncompressed bytes produced by a single LZNT1 chunk.
const CHUNK_OUT_MAX: usize = 4096;
/// Required 3-bit signature (`(header >> 12) & 0x07`) on every valid LZNT1 chunk header.
const CHUNK_SIGNATURE: u16 = 0b011;
const CHUNK_COMPRESSED_BIT: u16 = 0x8000;

/// Compute `(displacement_shift, length_mask)` for a compressed match token at `rel > 0` bytes
/// into the current chunk (MS-XCA §2.5.1).
fn match_params(rel: usize) -> (u32, usize) {
    let mut s = rel - 1;
    let mut l_mask = 0x0FFFusize;
    let mut o_shift = 12u32;
    while s >= 0x10 && o_shift > 4 {
        l_mask >>= 1;
        o_shift -= 1;
        s >>= 1;
    }
    (o_shift, l_mask)
}

/// Decompress an LZNT1 stream up to `expected_len` bytes, refusing outputs above `cap`.
///
/// Stops cleanly at a zero chunk header (`0x0000`) or once `expected_len` bytes have been
/// produced. Returns `Err` on malformed headers, truncated chunks/tokens, invalid back-references,
/// or expansion beyond `CHUNK_OUT_MAX` per chunk.
pub(crate) fn decompress(src: &[u8], expected_len: usize, cap: usize) -> Result<Vec<u8>> {
    if expected_len > cap {
        return Err(invalid(format!(
            "LZNT1 output size {expected_len} exceeds the {cap}-byte bound"
        )));
    }
    let mut out = Vec::with_capacity(expected_len.min(64 << 10));
    let mut pos = 0usize;

    while out.len() < expected_len {
        let Some(hdr_bytes) = src.get(pos..pos.saturating_add(2)) else {
            // Trailing single zero padding byte at end of compression unit is harmless.
            break;
        };
        let header = u16::from_le_bytes([hdr_bytes[0], hdr_bytes[1]]);
        if header == 0 {
            break;
        }
        pos += 2;
        if (header >> 12) & 0x07 != CHUNK_SIGNATURE {
            return Err(invalid(format!(
                "invalid LZNT1 chunk header signature 0x{header:04x}"
            )));
        }
        let chunk_len = usize::from(header & 0x0FFF) + 1;
        let payload_end = pos
            .checked_add(chunk_len)
            .ok_or_else(|| invalid("LZNT1 chunk length overflow"))?;
        let payload = src
            .get(pos..payload_end)
            .ok_or_else(|| invalid("truncated LZNT1 chunk payload"))?;
        pos = payload_end;

        let chunk_start = out.len();
        if header & CHUNK_COMPRESSED_BIT == 0 {
            // Uncompressed chunk: copy literal bytes up to CHUNK_OUT_MAX / expected_len.
            if chunk_len > CHUNK_OUT_MAX {
                return Err(invalid("uncompressed LZNT1 chunk exceeds 4096 bytes"));
            }
            let take = chunk_len.min(expected_len - out.len());
            out.extend_from_slice(
                payload
                    .get(..take)
                    .ok_or_else(|| invalid("LZNT1 uncompressed slice out of bounds"))?,
            );
        } else {
            let mut idx = 0usize;
            while idx < payload.len() && out.len() < expected_len {
                let Some(&flags) = payload.get(idx) else {
                    break;
                };
                idx += 1;
                for bit in 0..8 {
                    if idx >= payload.len() || out.len() >= expected_len {
                        break;
                    }
                    let rel = out.len() - chunk_start;
                    if rel >= CHUNK_OUT_MAX {
                        break;
                    }
                    if (flags >> bit) & 1 == 0 {
                        let Some(&lit) = payload.get(idx) else {
                            break;
                        };
                        out.push(lit);
                        idx += 1;
                    } else {
                        let token_end = idx
                            .checked_add(2)
                            .ok_or_else(|| invalid("LZNT1 token offset overflow"))?;
                        let token_bytes = payload
                            .get(idx..token_end)
                            .ok_or_else(|| invalid("truncated LZNT1 match token"))?;
                        idx = token_end;
                        if rel == 0 {
                            return Err(invalid("LZNT1 match token at start of chunk"));
                        }
                        let token = u16::from_le_bytes([token_bytes[0], token_bytes[1]]);
                        let (o_shift, l_mask) = match_params(rel);
                        let length = (usize::from(token) & l_mask) + 3;
                        let displacement = (usize::from(token) >> o_shift) + 1;
                        if displacement > rel {
                            return Err(invalid("LZNT1 back-reference reaches before chunk start"));
                        }
                        if rel.checked_add(length).is_none_or(|n| n > CHUNK_OUT_MAX) {
                            return Err(invalid("LZNT1 match expands past 4096-byte chunk"));
                        }
                        for _ in 0..length {
                            if out.len() >= expected_len {
                                break;
                            }
                            let back = out
                                .len()
                                .checked_sub(displacement)
                                .and_then(|i| out.get(i).copied())
                                .ok_or_else(|| invalid("LZNT1 back-reference out of range"))?;
                            out.push(back);
                        }
                    }
                }
            }
        }

        // Check whether another chunk follows; a non-final chunk must emit a full 4096 bytes.
        let produced = out.len() - chunk_start;
        let more_chunks = src
            .get(pos..pos.saturating_add(2))
            .is_some_and(|b| u16::from_le_bytes([b[0], b[1]]) != 0);
        if more_chunks && produced != CHUNK_OUT_MAX && out.len() < expected_len {
            return Err(invalid("short non-final LZNT1 chunk"));
        }
    }

    Ok(out)
}

/// Minimal LZNT1 compressor used solely by synthetic NTFS unit and integration tests.
#[cfg(test)]
pub(crate) fn compress_for_test(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in input.chunks(CHUNK_OUT_MAX) {
        let mut payload = Vec::new();
        let mut i = 0usize;
        while i < chunk.len() {
            let flag_pos = payload.len();
            payload.push(0);
            let mut flags = 0u8;
            for bit in 0..8 {
                if i >= chunk.len() {
                    break;
                }
                let (o_shift, l_mask) = if i > 0 { match_params(i) } else { (12, 0xFFF) };
                let max_len = (l_mask + 3).min(chunk.len() - i);
                let mut best = (0usize, 0usize); // (len, disp)
                if i > 0 && max_len >= 3 {
                    let max_disp = i.min(1usize << (16 - o_shift));
                    for disp in 1..=max_disp {
                        let mut matched = 0usize;
                        while matched < max_len && chunk[i + matched] == chunk[i + matched - disp] {
                            matched += 1;
                        }
                        if matched >= 3 && matched > best.0 {
                            best = (matched, disp);
                            if matched == max_len {
                                break;
                            }
                        }
                    }
                }
                if best.0 >= 3 {
                    flags |= 1 << bit;
                    let token = (((best.1 - 1) as u16) << o_shift) | ((best.0 - 3) as u16);
                    payload.extend_from_slice(&token.to_le_bytes());
                    i += best.0;
                } else {
                    payload.push(chunk[i]);
                    i += 1;
                }
            }
            payload[flag_pos] = flags;
        }
        // If compressing expanded this chunk past its raw size or 4096 bytes, emit uncompressed.
        if payload.len() >= chunk.len() || payload.len() > CHUNK_OUT_MAX {
            let header = (CHUNK_SIGNATURE << 12) | ((chunk.len() - 1) as u16);
            out.extend_from_slice(&header.to_le_bytes());
            out.extend_from_slice(chunk);
        } else {
            let header =
                CHUNK_COMPRESSED_BIT | (CHUNK_SIGNATURE << 12) | ((payload.len() - 1) as u16);
            out.extend_from_slice(&header.to_le_bytes());
            out.extend_from_slice(&payload);
        }
    }
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}
