//! Btrfs B-tree node parsing, safe iterative traversal, and extent decompression
//! (zlib via `flate2`, zstd via `zstd`, and clean-room pure-Rust LZO1X).
//!
//! References:
//! - Public Btrfs On-Disk Format specification (`btrfs.readthedocs.io`).
//! - Public LZO stream format description (`docs.kernel.org/staging/lzo.html`, protocol spec only).

use super::{
    Media,
    chunk::ChunkMap,
    invalid, layout as L,
    superblock::{CsumResult, Superblock},
};
use crate::error::Result;
use flate2::read::ZlibDecoder;
use std::{collections::BTreeSet, io::Read};

/// 17-byte `btrfs_disk_key`, ordered lexicographically by `(objectid, key_type, offset)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct DiskKey {
    pub objectid: u64,
    pub key_type: u8,
    pub offset: u64,
}

/// Parsed 101-byte `btrfs_header`.
#[derive(Clone, Debug)]
pub(crate) struct NodeHeader {
    pub fsid: [u8; 16],
    pub generation: u64,
    pub owner: u64,
    pub nritems: u32,
    pub level: u8,
}

/// One leaf item (`btrfs_item` + sliced payload).
#[derive(Clone, Debug)]
pub(crate) struct LeafItem {
    pub key: DiskKey,
    pub data: Vec<u8>,
}

/// One internal node key pointer (`btrfs_key_ptr`).
#[derive(Clone, Debug)]
pub(crate) struct KeyPtr {
    #[allow(dead_code)]
    pub key: DiskKey,
    pub blockptr: u64,
    #[allow(dead_code)]
    pub generation: u64,
}

/// Parse a 17-byte `btrfs_disk_key`.
pub(crate) fn parse_key(b: &[u8]) -> Result<DiskKey> {
    if b.len() < L::KEY_SIZE {
        return Err(invalid("truncated Btrfs key"));
    }
    Ok(DiskKey {
        objectid: L::le64(b, L::KEY_OBJECTID).ok_or_else(|| invalid("bad key objectid"))?,
        key_type: b[L::KEY_TYPE],
        offset: L::le64(b, L::KEY_OFFSET).ok_or_else(|| invalid("bad key offset"))?,
    })
}

/// Parse a 101-byte `btrfs_header`.
pub(crate) fn parse_header(raw: &[u8]) -> Result<NodeHeader> {
    if raw.len() < L::NODE_HDR_SIZE {
        return Err(invalid("truncated Btrfs node header"));
    }
    let fsid: [u8; 16] = raw[L::HDR_FSID..L::HDR_FSID + 16]
        .try_into()
        .map_err(|_| invalid("bad node fsid"))?;
    Ok(NodeHeader {
        fsid,
        generation: L::le64(raw, L::HDR_GENERATION).ok_or_else(|| invalid("bad node gen"))?,
        owner: L::le64(raw, L::HDR_OWNER).ok_or_else(|| invalid("bad node owner"))?,
        nritems: L::le32(raw, L::HDR_NRITEMS).ok_or_else(|| invalid("bad node nritems"))?,
        level: raw[L::HDR_LEVEL],
    })
}

/// Parse all `btrfs_item` records from a leaf node (`level == 0`) with strict bounds validation.
pub(crate) fn parse_leaf_items(raw: &[u8], hdr: &NodeHeader) -> Result<Vec<LeafItem>> {
    if hdr.level != 0 {
        return Err(invalid("parse_leaf_items called on internal Btrfs node"));
    }
    let count = usize::try_from(hdr.nritems).map_err(|_| invalid("nritems overflow"))?;
    let items_bytes = count
        .checked_mul(L::ITEM_SIZE)
        .ok_or_else(|| invalid("leaf item table overflow"))?;
    let items_end = L::NODE_HDR_SIZE
        .checked_add(items_bytes)
        .ok_or_else(|| invalid("leaf item table offset overflow"))?;
    if items_end > raw.len() {
        return Err(invalid(format!(
            "Btrfs leaf declares {count} items ({items_end} B) exceeding node size {} B",
            raw.len()
        )));
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let off = L::NODE_HDR_SIZE + i * L::ITEM_SIZE;
        let key = parse_key(&raw[off..off + L::KEY_SIZE])?;
        let rel_offset =
            L::le32(raw, off + L::ITEM_OFFSET).ok_or_else(|| invalid("bad item offset"))?;
        let data_size =
            L::le32(raw, off + L::ITEM_DATA_SIZE).ok_or_else(|| invalid("bad item size"))?;
        let start = L::NODE_HDR_SIZE
            .checked_add(rel_offset as usize)
            .ok_or_else(|| invalid("item data start overflow"))?;
        let end = start
            .checked_add(data_size as usize)
            .ok_or_else(|| invalid("item data end overflow"))?;
        if start < items_end || end > raw.len() {
            return Err(invalid(format!(
                "Btrfs leaf item {i} range [{start}..{end}) escapes node data area [{items_end}..{})",
                raw.len()
            )));
        }
        out.push(LeafItem {
            key,
            data: raw[start..end].to_vec(),
        });
    }
    Ok(out)
}

/// Parse all `btrfs_key_ptr` records from an internal node (`level > 0`).
pub(crate) fn parse_key_ptrs(raw: &[u8], hdr: &NodeHeader) -> Result<Vec<KeyPtr>> {
    if hdr.level == 0 {
        return Err(invalid("parse_key_ptrs called on leaf Btrfs node"));
    }
    let count = usize::try_from(hdr.nritems).map_err(|_| invalid("nritems overflow"))?;
    let ptrs_bytes = count
        .checked_mul(L::KEY_PTR_SIZE)
        .ok_or_else(|| invalid("internal key_ptr table overflow"))?;
    let ptrs_end = L::NODE_HDR_SIZE
        .checked_add(ptrs_bytes)
        .ok_or_else(|| invalid("internal key_ptr table offset overflow"))?;
    if ptrs_end > raw.len() {
        return Err(invalid(format!(
            "Btrfs internal node declares {count} pointers ({ptrs_end} B) exceeding node size {} B",
            raw.len()
        )));
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let off = L::NODE_HDR_SIZE + i * L::KEY_PTR_SIZE;
        let key = parse_key(&raw[off..off + L::KEY_SIZE])?;
        let blockptr = L::le64(raw, off + L::KEY_PTR_BLOCKPTR)
            .ok_or_else(|| invalid("bad key_ptr blockptr"))?;
        let generation = L::le64(raw, off + L::KEY_PTR_GENERATION)
            .ok_or_else(|| invalid("bad key_ptr generation"))?;
        out.push(KeyPtr {
            key,
            blockptr,
            generation,
        });
    }
    Ok(out)
}

/// Event emitted to visitors during `walk_tree`.
pub(crate) enum WalkIssue {
    Unreadable {
        logical: u64,
        detail: String,
    },
    BadChecksum {
        logical: u64,
    },
    Corrupt {
        logical: u64,
        detail: String,
    },
    BadGeneration {
        logical: u64,
        node_gen: u64,
        sb_gen: u64,
    },
}

/// Iteratively walk a Btrfs B-tree rooted at `root_bytenr`, defending against cycles,
/// excessive depth, and corrupted nodes. Records every visited logical address and its
/// physical copy offset(s) in `live_logical` / `live_physical`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn walk_tree(
    media: &mut impl Media,
    chunks: &ChunkMap,
    sb: &Superblock,
    root_bytenr: u64,
    live_logical: &mut BTreeSet<u64>,
    live_physical: &mut BTreeSet<u64>,
    mut on_leaf: impl FnMut(&NodeHeader, Vec<LeafItem>),
    mut on_issue: impl FnMut(WalkIssue),
) {
    let media_len = media.len();
    let mut visited = BTreeSet::new();
    let mut stack = vec![(root_bytenr, 0u8)];
    while let Some((logical, depth)) = stack.pop() {
        if depth > L::MAX_BTREE_DEPTH
            || !visited.insert(logical)
            || visited.len() > L::MAX_BTREE_NODES
        {
            continue;
        }
        live_logical.insert(logical);
        for phys in chunks.physical_copies(logical, sb.dev_id, media_len) {
            live_physical.insert(phys);
        }
        let raw = match chunks.read_node(media, logical, sb, sb.dev_id) {
            Ok(b) => b,
            Err(e) => {
                on_issue(WalkIssue::Unreadable {
                    logical,
                    detail: e.to_string(),
                });
                continue;
            }
        };
        let hdr = match parse_header(&raw) {
            Ok(h) => h,
            Err(e) => {
                on_issue(WalkIssue::Corrupt {
                    logical,
                    detail: e.to_string(),
                });
                continue;
            }
        };
        if sb.verify_node_csum(&raw) == CsumResult::Mismatch {
            on_issue(WalkIssue::BadChecksum { logical });
            continue;
        }
        if hdr.fsid != sb.fsid {
            on_issue(WalkIssue::Corrupt {
                logical,
                detail: "node fsid does not match superblock fsid".into(),
            });
            continue;
        }
        if hdr.generation > sb.generation && sb.generation > 0 {
            on_issue(WalkIssue::BadGeneration {
                logical,
                node_gen: hdr.generation,
                sb_gen: sb.generation,
            });
        }
        if hdr.level == 0 {
            match parse_leaf_items(&raw, &hdr) {
                Ok(items) => on_leaf(&hdr, items),
                Err(e) => on_issue(WalkIssue::Corrupt {
                    logical,
                    detail: e.to_string(),
                }),
            }
        } else {
            match parse_key_ptrs(&raw, &hdr) {
                Ok(ptrs) => {
                    for ptr in ptrs.into_iter().rev() {
                        stack.push((ptr.blockptr, depth + 1));
                    }
                }
                Err(e) => on_issue(WalkIssue::Corrupt {
                    logical,
                    detail: e.to_string(),
                }),
            }
        }
    }
}

/// Decompress a Btrfs extent payload (`compression`: 0 none, 1 zlib, 2 LZO, 3 zstd),
/// capped at `max_out` bytes (and `L::MAX_DECOMPRESSED_BYTES`) to defend against zip bombs.
pub(crate) fn decompress_extent(
    compression: u8,
    raw: &[u8],
    max_out: usize,
    sectorsize: u32,
) -> Result<Vec<u8>> {
    let cap = max_out.min(L::MAX_DECOMPRESSED_BYTES);
    match compression {
        L::COMPRESS_NONE => Ok(raw[..raw.len().min(cap)].to_vec()),
        L::COMPRESS_ZLIB => {
            let mut decoder = ZlibDecoder::new(raw).take((cap as u64).saturating_add(1));
            let mut out = Vec::new();
            decoder
                .read_to_end(&mut out)
                .map_err(|e| invalid(format!("Btrfs zlib decompression failed: {e}")))?;
            if out.len() > cap {
                return Err(invalid("Btrfs zlib stream exceeds expected ram_bytes"));
            }
            Ok(out)
        }
        L::COMPRESS_ZSTD => {
            let decoder = zstd::stream::Decoder::new(raw)
                .map_err(|e| invalid(format!("Btrfs zstd decoder init failed: {e}")))?;
            let mut bounded = decoder.take((cap as u64).saturating_add(1));
            let mut out = Vec::new();
            bounded
                .read_to_end(&mut out)
                .map_err(|e| invalid(format!("Btrfs zstd decompression failed: {e}")))?;
            if out.len() > cap {
                return Err(invalid("Btrfs zstd stream exceeds expected ram_bytes"));
            }
            Ok(out)
        }
        L::COMPRESS_LZO => decompress_btrfs_lzo(raw, cap, sectorsize),
        other => Err(invalid(format!(
            "unsupported Btrfs compression algorithm ({other})"
        ))),
    }
}

/// Decompress Btrfs-framed LZO1X extent payload:
/// `[total_len: le32]` followed by sector-aligned `[seg_len: le32][lzo1x_payload]` segments.
pub(crate) fn decompress_btrfs_lzo(raw: &[u8], max_out: usize, sectorsize: u32) -> Result<Vec<u8>> {
    if raw.len() < 4 {
        return Err(invalid("truncated Btrfs LZO extent header"));
    }
    let total_len = L::le32(raw, 0).unwrap_or(0) as usize;
    if total_len < 4 || total_len > raw.len() {
        return Err(invalid(format!(
            "invalid Btrfs LZO total_len {total_len} (buffer {} B)",
            raw.len()
        )));
    }
    let sec = (sectorsize as usize).max(4096);
    let mut out = Vec::new();
    let mut pos = 4usize;
    while pos < total_len && out.len() < max_out {
        let rem_in_sec = sec - (pos % sec);
        if rem_in_sec < 4 {
            // Segment headers never cross a sector boundary (zero padding up to 3 bytes).
            pos = pos.saturating_add(rem_in_sec);
            continue;
        }
        if pos + 4 > total_len {
            break;
        }
        let seg_len = L::le32(raw, pos).unwrap_or(0) as usize;
        pos += 4;
        if seg_len == 0 {
            break;
        }
        let seg_end = pos
            .checked_add(seg_len)
            .ok_or_else(|| invalid("Btrfs LZO segment length overflow"))?;
        if seg_end > total_len {
            return Err(invalid("truncated Btrfs LZO compressed segment"));
        }
        let rem_out = max_out - out.len();
        let piece = decompress_lzo1x(&raw[pos..seg_end], rem_out)?;
        out.extend_from_slice(&piece);
        pos = seg_end;
    }
    Ok(out)
}

/// Clean-room pure-Rust LZO1X decompressor written strictly from the public LZO stream format
/// specification (literal runs, M1/M2/M3/M4 back-references, EOF marker, strict bounds checks).
pub(crate) fn decompress_lzo1x(input: &[u8], max_out: usize) -> Result<Vec<u8>> {
    if input.is_empty() {
        return Err(invalid("empty LZO1X stream"));
    }
    let mut ip = 0usize;
    let mut out = Vec::new();

    let copy_literals = |ip: &mut usize, out: &mut Vec<u8>, count: usize| -> Result<()> {
        let end = ip
            .checked_add(count)
            .ok_or_else(|| invalid("LZO1X literal offset overflow"))?;
        if end > input.len() {
            return Err(invalid("LZO1X literal run exceeds input"));
        }
        if out.len().checked_add(count).is_none_or(|n| n > max_out) {
            return Err(invalid("LZO1X output exceeds bound"));
        }
        out.extend_from_slice(&input[*ip..end]);
        *ip = end;
        Ok(())
    };

    let read_ext_len = |ip: &mut usize, base: usize, extra_base: usize| -> Result<usize> {
        if base != 0 {
            return Ok(base);
        }
        let mut total = extra_base;
        loop {
            let b = *input
                .get(*ip)
                .ok_or_else(|| invalid("truncated LZO1X extended length"))?;
            *ip += 1;
            if b == 0 {
                total = total
                    .checked_add(255)
                    .ok_or_else(|| invalid("LZO1X length overflow"))?;
                if total > max_out {
                    return Err(invalid("LZO1X extended length exceeds bound"));
                }
            } else {
                return total
                    .checked_add(usize::from(b))
                    .ok_or_else(|| invalid("LZO1X length overflow"));
            }
        }
    };

    let copy_match = |out: &mut Vec<u8>, dist: usize, count: usize| -> Result<()> {
        if dist == 0 || dist > out.len() {
            return Err(invalid(format!(
                "LZO1X match distance {dist} exceeds output length {}",
                out.len()
            )));
        }
        if out.len().checked_add(count).is_none_or(|n| n > max_out) {
            return Err(invalid("LZO1X output exceeds bound"));
        }
        let start = out.len() - dist;
        for i in 0..count {
            let byte = out[start + i];
            out.push(byte);
        }
        Ok(())
    };

    let mut state: u8 = 0;
    let first = input[ip];
    if first > 17 {
        ip += 1;
        let t = usize::from(first - 17);
        copy_literals(&mut ip, &mut out, t)?;
        state = if t >= 4 { 4 } else { t as u8 };
    }

    loop {
        let op = *input
            .get(ip)
            .ok_or_else(|| invalid("truncated LZO1X stream before EOF marker"))?;
        ip += 1;
        let (m_len, dist, trail_lit) = if op < 16 {
            if state == 0 {
                let extra = read_ext_len(&mut ip, usize::from(op), 15)?;
                let lit_len = extra
                    .checked_add(3)
                    .ok_or_else(|| invalid("LZO1X literal length overflow"))?;
                copy_literals(&mut ip, &mut out, lit_len)?;
                state = 4;
                continue;
            }
            let h = *input
                .get(ip)
                .ok_or_else(|| invalid("truncated LZO1X M1 match"))?;
            ip += 1;
            let d = (usize::from(h) << 2) + usize::from(op >> 2);
            let s = usize::from(op & 3);
            if state < 4 {
                (2usize, d + 1, s)
            } else {
                (3usize, d + 2049, s)
            }
        } else if op < 32 {
            // M4 (or EOF when distance bits are zero).
            let h = usize::from((op & 8) >> 3);
            let l = read_ext_len(&mut ip, usize::from(op & 7), 7)?;
            let lo = *input
                .get(ip)
                .ok_or_else(|| invalid("truncated LZO1X M4 distance"))?;
            let hi = *input
                .get(ip + 1)
                .ok_or_else(|| invalid("truncated LZO1X M4 distance"))?;
            ip += 2;
            let word = u16::from_le_bytes([lo, hi]);
            let d = (h << 14) | usize::from(word >> 2);
            if d == 0 {
                // Canonical LZO1X EOF marker (e.g. 0x11 0x00 0x00).
                return Ok(out);
            }
            (l + 2, d + 16384, usize::from(word & 3))
        } else if op < 64 {
            // M3 (16 KiB distance).
            let l = read_ext_len(&mut ip, usize::from(op & 31), 31)?;
            let lo = *input
                .get(ip)
                .ok_or_else(|| invalid("truncated LZO1X M3 distance"))?;
            let hi = *input
                .get(ip + 1)
                .ok_or_else(|| invalid("truncated LZO1X M3 distance"))?;
            ip += 2;
            let word = u16::from_le_bytes([lo, hi]);
            (l + 2, usize::from(word >> 2) + 1, usize::from(word & 3))
        } else if op < 128 {
            // M2 short (3..4 bytes, 2 KiB distance).
            let h = *input
                .get(ip)
                .ok_or_else(|| invalid("truncated LZO1X M2 match"))?;
            ip += 1;
            let l = 3 + usize::from((op >> 5) & 1);
            let d = (usize::from(h) << 3) + usize::from((op >> 2) & 7) + 1;
            (l, d, usize::from(op & 3))
        } else {
            // M2 long (5..8 bytes, 2 KiB distance).
            let h = *input
                .get(ip)
                .ok_or_else(|| invalid("truncated LZO1X M2 match"))?;
            ip += 1;
            let l = 5 + usize::from((op >> 5) & 3);
            let d = (usize::from(h) << 3) + usize::from((op >> 2) & 7) + 1;
            (l, d, usize::from(op & 3))
        };

        copy_match(&mut out, dist, m_len)?;
        if trail_lit > 0 {
            copy_literals(&mut ip, &mut out, trail_lit)?;
        }
        state = trail_lit as u8;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lzo1x_decodes_literals_matches_rle_and_btrfs_framing() {
        // Initial literal "ABCD" (17 + 4 = 21), then M2 short copy len=4 dist=4 ("ABCD"),
        // then M1 2-byte? Wait: after M2 with S=0, state=0, then long literal "EFGH" (op=1 -> 4 B),
        // then EOF (0x11, 0x00, 0x00).
        let stream: Vec<u8> = vec![
            21,
            b'A',
            b'B',
            b'C',
            b'D', // initial 4 literals -> state = 4
            0x60 | (3 << 2),
            0x00, // M2: op=0b01_1_011_00 (len=4, d=3, s=0), h=0 -> dist=4
            1,
            b'E',
            b'F',
            b'G',
            b'H', // state=0 literal run: 3+1=4 bytes
            0x11,
            0x00,
            0x00, // EOF
        ];
        assert_eq!(
            decompress_lzo1x(&stream, 64).unwrap(),
            b"ABCDABCDEFGH".to_vec()
        );

        // Overlapping RLE copy via M3: "Z" then copy 10 bytes from dist=1.
        let rle: Vec<u8> = vec![
            18,
            b'Z', // 1 literal -> state = 1
            0x20 | 8,
            0x00,
            0x00, // M3: len=8+2=10, dist=0+1=1, s=0
            0x11,
            0x00,
            0x00, // EOF
        ];
        assert_eq!(decompress_lzo1x(&rle, 64).unwrap(), vec![b'Z'; 11]);

        // Btrfs LZO framing with total_len header + segment length.
        let mut framed = Vec::new();
        let total = 4 + 4 + stream.len();
        framed.extend_from_slice(&(total as u32).to_le_bytes());
        framed.extend_from_slice(&(stream.len() as u32).to_le_bytes());
        framed.extend_from_slice(&stream);
        assert_eq!(
            decompress_extent(L::COMPRESS_LZO, &framed, 64, 4096).unwrap(),
            b"ABCDABCDEFGH".to_vec()
        );

        // Zlib and Zstd decompression round-trip checks.
        let payload = b"Btrfs transparent compression check! ".repeat(20);
        use std::io::Write;
        let mut zenc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        zenc.write_all(&payload).unwrap();
        let zbytes = zenc.finish().unwrap();
        assert_eq!(
            decompress_extent(L::COMPRESS_ZLIB, &zbytes, payload.len(), 4096).unwrap(),
            payload
        );
        let zst_bytes = zstd::stream::encode_all(&payload[..], 3).unwrap();
        assert_eq!(
            decompress_extent(L::COMPRESS_ZSTD, &zst_bytes, payload.len(), 4096).unwrap(),
            payload
        );
    }
}
