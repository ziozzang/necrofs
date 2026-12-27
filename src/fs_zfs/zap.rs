//! Safe bounded OpenZFS ZAP parser supporting both MicroZAP and FatZAP objects.

use super::layout::{
    ZAP_HEADER_MAGIC, ZAP_LEAF_MAGIC, ZBT_HEADER, ZBT_LEAF, ZBT_MICRO, u16_end, u32_end, u64_end,
};
use std::collections::BTreeMap;

const ZAP_CHUNK_ARRAY: u8 = 251;
const ZAP_CHUNK_ENTRY: u8 = 252;
const MAX_ZAP_ENTRIES: usize = 65_536;

/// One decoded ZAP entry (name -> raw big-endian/u64 integer value or bytes).
#[derive(Clone, Debug)]
pub(crate) struct ZapEntry {
    pub value_u64: u64,
    pub raw_bytes: Vec<u8>,
    pub int_len: u8,
}

/// Parse all entries of a ZAP object from its logical blocks.
pub(crate) fn parse_zap(blocks: &[Vec<u8>], le: bool) -> BTreeMap<String, ZapEntry> {
    let mut out = BTreeMap::new();
    let Some(first) = blocks.first() else {
        return out;
    };
    let Some(block_type) = u64_end(first, 0, le) else {
        return out;
    };
    if block_type == ZBT_MICRO {
        parse_microzap(first, le, &mut out);
        return out;
    }
    if block_type == ZBT_HEADER {
        if u64_end(first, 8, le) != Some(ZAP_HEADER_MAGIC) {
            return out;
        }
        for blk in blocks.iter().skip(1) {
            if u64_end(blk, 0, le) == Some(ZBT_LEAF) {
                parse_fatzap_leaf(blk, le, &mut out);
                if out.len() >= MAX_ZAP_ENTRIES {
                    break;
                }
            }
        }
    }
    out
}

fn parse_microzap(blk: &[u8], le: bool, out: &mut BTreeMap<String, ZapEntry>) {
    let mut off = 64usize;
    while off + 64 <= blk.len() && out.len() < MAX_ZAP_ENTRIES {
        let Some(val) = u64_end(blk, off, le) else {
            break;
        };
        let raw_name = &blk[off + 14..off + 64];
        if raw_name[0] != 0 {
            let end = raw_name
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(raw_name.len());
            let name = String::from_utf8_lossy(&raw_name[..end]).into_owned();
            out.insert(
                name,
                ZapEntry {
                    value_u64: val,
                    raw_bytes: val.to_be_bytes().to_vec(),
                    int_len: 8,
                },
            );
        }
        off += 64;
    }
}

fn read_chunk_chain(
    chunks: &[u8],
    nchunks: usize,
    start: u16,
    total_bytes: usize,
    le: bool,
) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(total_bytes.min(4096));
    let mut idx = usize::from(start);
    let mut steps = 0usize;
    while out.len() < total_bytes && steps < nchunks {
        if idx >= nchunks || idx == 0xFFFF {
            return None;
        }
        let off = idx * 24;
        if chunks[off] != ZAP_CHUNK_ARRAY {
            return None;
        }
        let take = (total_bytes - out.len()).min(21);
        out.extend_from_slice(&chunks[off + 1..off + 1 + take]);
        idx = usize::from(u16_end(chunks, off + 22, le)?);
        steps += 1;
    }
    (out.len() == total_bytes).then_some(out)
}

fn parse_fatzap_leaf(blk: &[u8], le: bool, out: &mut BTreeMap<String, ZapEntry>) {
    if blk.len() < 512 {
        return;
    }
    if u32_end(blk, 24, le) != Some(ZAP_LEAF_MAGIC) {
        return;
    }
    let hash_entries = blk.len() / 32;
    let hash_bytes = hash_entries * 2;
    let chunks_off = 48usize.saturating_add(hash_bytes);
    if chunks_off >= blk.len() {
        return;
    }
    let chunks = &blk[chunks_off..];
    let nchunks = chunks.len() / 24;
    for i in 0..nchunks {
        if out.len() >= MAX_ZAP_ENTRIES {
            break;
        }
        let off = i * 24;
        if chunks[off] != ZAP_CHUNK_ENTRY {
            continue;
        }
        let Some(name_chunk) = u16_end(chunks, off + 4, le) else {
            continue;
        };
        let Some(name_numints) = u16_end(chunks, off + 6, le).map(usize::from) else {
            continue;
        };
        let Some(val_chunk) = u16_end(chunks, off + 8, le) else {
            continue;
        };
        let val_intlen = chunks[off + 10];
        let Some(val_numints) = u16_end(chunks, off + 12, le).map(usize::from) else {
            continue;
        };
        if name_numints == 0 || name_numints > 4096 || val_intlen == 0 || val_intlen > 8 {
            continue;
        }
        let Some(name_raw) = read_chunk_chain(chunks, nchunks, name_chunk, name_numints, le) else {
            continue;
        };
        let end = name_raw
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(name_raw.len());
        let name = String::from_utf8_lossy(&name_raw[..end]).into_owned();
        if name.is_empty() {
            continue;
        }
        let Some(val_bytes_len) = val_numints.checked_mul(usize::from(val_intlen)) else {
            continue;
        };
        let raw_bytes = if val_bytes_len == 0 {
            Vec::new()
        } else if val_bytes_len <= 65_536 {
            match read_chunk_chain(chunks, nchunks, val_chunk, val_bytes_len, le) {
                Some(v) => v,
                None => continue,
            }
        } else {
            continue;
        };
        let mut value_u64 = 0u64;
        if val_numints >= 1 {
            for &b in raw_bytes.iter().take(usize::from(val_intlen)) {
                value_u64 = (value_u64 << 8) | u64::from(b);
            }
        }
        out.insert(
            name,
            ZapEntry {
                value_u64,
                raw_bytes,
                int_len: val_intlen,
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_microzap_and_fatzap() {
        let mut mz = vec![0u8; 512];
        mz[0..8].copy_from_slice(&ZBT_MICRO.to_le_bytes());
        mz[64..72].copy_from_slice(&42u64.to_le_bytes());
        mz[78..82].copy_from_slice(b"ROOT");
        let parsed = parse_zap(&[mz], true);
        assert_eq!(parsed.get("ROOT").map(|e| e.value_u64), Some(42));

        let mut hdr = vec![0u8; 512];
        hdr[0..8].copy_from_slice(&ZBT_HEADER.to_le_bytes());
        hdr[8..16].copy_from_slice(&ZAP_HEADER_MAGIC.to_le_bytes());
        let mut leaf = vec![0u8; 512];
        leaf[0..8].copy_from_slice(&ZBT_LEAF.to_le_bytes());
        leaf[24..28].copy_from_slice(&ZAP_LEAF_MAGIC.to_le_bytes());
        let chunks_off = 48 + (512 / 32) * 2; // 80
        // Chunk 0: entry pointing to name chunk 1, val chunk 2
        leaf[chunks_off] = ZAP_CHUNK_ENTRY;
        leaf[chunks_off + 4..chunks_off + 6].copy_from_slice(&1u16.to_le_bytes());
        leaf[chunks_off + 6..chunks_off + 8].copy_from_slice(&6u16.to_le_bytes());
        leaf[chunks_off + 8..chunks_off + 10].copy_from_slice(&2u16.to_le_bytes());
        leaf[chunks_off + 10] = 8;
        leaf[chunks_off + 12..chunks_off + 14].copy_from_slice(&1u16.to_le_bytes());
        // Chunk 1: name "hello\0"
        let c1 = chunks_off + 24;
        leaf[c1] = ZAP_CHUNK_ARRAY;
        leaf[c1 + 1..c1 + 7].copy_from_slice(b"hello\0");
        leaf[c1 + 22..c1 + 24].copy_from_slice(&0xFFFFu16.to_le_bytes());
        // Chunk 2: value 0x0800_0000_0000_0009 (DT_REG | ino 9)
        let c2 = chunks_off + 48;
        leaf[c2] = ZAP_CHUNK_ARRAY;
        let v: u64 = (8u64 << 60) | 9;
        leaf[c2 + 1..c2 + 9].copy_from_slice(&v.to_be_bytes());
        leaf[c2 + 22..c2 + 24].copy_from_slice(&0xFFFFu16.to_le_bytes());
        let fat = parse_zap(&[hdr, leaf], true);
        assert_eq!(fat.get("hello").map(|e| e.value_u64), Some(v));
    }
}
