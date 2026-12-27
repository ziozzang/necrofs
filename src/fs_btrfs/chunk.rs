//! Btrfs `sys_chunk_array` bootstrap and Chunk Tree (`CHUNK_ITEM` 228) logical-to-physical mapper.
//!
//! Supports `SINGLE`, `DUP`, `RAID0`, `RAID1`, `RAID1C3`, and `RAID1C4` (on single-device images).
//! Incomplete multi-device stripes and unsupported `RAID5`/`RAID6`/`RAID10` profiles are reported
//! honestly without guessing.

use super::{
    Media,
    btree::{self, DiskKey},
    invalid, layout as L, read_vec,
    superblock::{CsumResult, Superblock},
};
use crate::error::Result;
use serde::Serialize;
use std::collections::BTreeSet;

/// One physical stripe entry inside a `CHUNK_ITEM`.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct Stripe {
    pub devid: u64,
    pub offset: u64,
}

/// One parsed `CHUNK_ITEM` (key type 228).
#[derive(Clone, Debug, Serialize)]
pub(crate) struct Chunk {
    pub logical: u64,
    pub length: u64,
    pub owner: u64,
    pub stripe_len: u64,
    pub chunk_type: u64,
    pub profile: &'static str,
    pub num_stripes: u16,
    pub sub_stripes: u16,
    pub stripes: Vec<Stripe>,
}

/// Result of resolving a logical byte address to physical offset(s) on the opened device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum MapResult {
    Mapped {
        physical: u64,
        /// Maximum contiguous bytes valid from `physical` before the next stripe/chunk boundary.
        max_len: u64,
        /// Alternate physical offsets on the same device (`DUP` mirrors).
        fallback_mirrors: Vec<u64>,
        /// True when other mirror stripes reside on missing devices.
        degraded: bool,
    },
    MissingDevice {
        profile: &'static str,
        needed_devid: u64,
    },
    UnsupportedProfile {
        profile: &'static str,
    },
    Unmapped,
}

/// Return the canonical profile name for a `btrfs_chunk.type` bitmask.
pub(crate) fn profile_name(chunk_type: u64) -> &'static str {
    match chunk_type & L::BG_PROFILE_MASK {
        0 => "SINGLE",
        L::BG_DUP => "DUP",
        L::BG_RAID0 => "RAID0",
        L::BG_RAID1 => "RAID1",
        L::BG_RAID10 => "RAID10",
        L::BG_RAID5 => "RAID5",
        L::BG_RAID6 => "RAID6",
        L::BG_RAID1C3 => "RAID1C3",
        L::BG_RAID1C4 => "RAID1C4",
        _ => "UNKNOWN_PROFILE",
    }
}

/// Parse one `CHUNK_ITEM` payload starting at `data[0]`. Returns `(chunk, bytes_consumed)`.
pub(crate) fn parse_chunk_item(logical: u64, data: &[u8]) -> Result<(Chunk, usize)> {
    if data.len() < L::CHUNK_SIZE {
        return Err(invalid("truncated Btrfs CHUNK_ITEM header"));
    }
    let length = L::le64(data, L::CHUNK_LENGTH).ok_or_else(|| invalid("bad chunk length"))?;
    let owner = L::le64(data, L::CHUNK_OWNER).ok_or_else(|| invalid("bad chunk owner"))?;
    let stripe_len =
        L::le64(data, L::CHUNK_STRIPE_LEN).ok_or_else(|| invalid("bad chunk stripe_len"))?;
    let chunk_type = L::le64(data, L::CHUNK_TYPE).ok_or_else(|| invalid("bad chunk type"))?;
    let num_stripes =
        L::le16(data, L::CHUNK_NUM_STRIPES).ok_or_else(|| invalid("bad chunk num_stripes"))?;
    let sub_stripes =
        L::le16(data, L::CHUNK_SUB_STRIPES).ok_or_else(|| invalid("bad chunk sub_stripes"))?;
    if length == 0 {
        return Err(invalid("zero-length Btrfs chunk"));
    }
    if num_stripes == 0 || usize::from(num_stripes) > L::MAX_STRIPES {
        return Err(invalid(format!(
            "invalid Btrfs chunk num_stripes: {num_stripes}"
        )));
    }
    let consumed = L::CHUNK_SIZE
        .checked_add(usize::from(num_stripes).saturating_mul(L::STRIPE_SIZE))
        .ok_or_else(|| invalid("Btrfs chunk size overflow"))?;
    if consumed > data.len() {
        return Err(invalid("truncated Btrfs CHUNK_ITEM stripe array"));
    }
    let mut stripes = Vec::with_capacity(usize::from(num_stripes));
    for i in 0..usize::from(num_stripes) {
        let off = L::CHUNK_SIZE + i * L::STRIPE_SIZE;
        let devid = L::le64(data, off + L::STRIPE_DEVID).unwrap_or(0);
        let offset = L::le64(data, off + L::STRIPE_OFFSET).unwrap_or(0);
        stripes.push(Stripe { devid, offset });
    }
    Ok((
        Chunk {
            logical,
            length,
            owner,
            stripe_len,
            chunk_type,
            profile: profile_name(chunk_type),
            num_stripes,
            sub_stripes,
            stripes,
        },
        consumed,
    ))
}

/// Ordered logical-to-physical chunk table.
#[derive(Clone, Debug, Default)]
pub(crate) struct ChunkMap {
    chunks: Vec<Chunk>,
}

impl ChunkMap {
    /// Bootstrap initial `SYSTEM` chunks from `superblock.sys_chunk_array`.
    pub(crate) fn from_sys_chunk_array(bytes: &[u8]) -> (Self, Vec<String>) {
        let mut map = Self::default();
        let mut warnings = Vec::new();
        let mut pos = 0usize;
        while pos < bytes.len() && map.chunks.len() < L::MAX_CHUNKS {
            if pos + L::KEY_SIZE > bytes.len() {
                warnings.push("BTRFS_CHUNK_CORRUPT truncated key in sys_chunk_array.".into());
                break;
            }
            let key = match btree::parse_key(&bytes[pos..pos + L::KEY_SIZE]) {
                Ok(k) => k,
                Err(_) => {
                    warnings.push("BTRFS_CHUNK_CORRUPT unreadable key in sys_chunk_array.".into());
                    break;
                }
            };
            pos += L::KEY_SIZE;
            if key.key_type != L::KEY_CHUNK_ITEM {
                warnings.push(format!(
                    "BTRFS_CHUNK_CORRUPT unexpected key type {} in sys_chunk_array.",
                    key.key_type
                ));
                break;
            }
            match parse_chunk_item(key.offset, &bytes[pos..]) {
                Ok((chunk, consumed)) => {
                    pos += consumed;
                    map.insert(chunk);
                }
                Err(e) => {
                    warnings.push(format!(
                        "BTRFS_CHUNK_CORRUPT invalid sys_chunk_array entry: {e}"
                    ));
                    break;
                }
            }
        }
        (map, warnings)
    }

    pub(crate) fn insert(&mut self, chunk: Chunk) {
        if let Some(existing) = self.chunks.iter_mut().find(|c| c.logical == chunk.logical) {
            *existing = chunk;
            return;
        }
        if self.chunks.len() < L::MAX_CHUNKS {
            self.chunks.push(chunk);
            self.chunks.sort_by_key(|c| c.logical);
        }
    }

    pub(crate) fn all_chunks(&self) -> &[Chunk] {
        &self.chunks
    }

    /// Walk the Chunk Tree starting at `sb.chunk_root` using the bootstrapped `sys_chunk_array`
    /// and merge every `CHUNK_ITEM` (type 228). Returns any non-fatal warnings and records all
    /// visited logical tree-node addresses into `live_nodes`.
    pub(crate) fn load_chunk_tree(
        &mut self,
        media: &mut impl Media,
        sb: &Superblock,
        live_nodes: &mut BTreeSet<u64>,
    ) -> Vec<String> {
        let mut warnings = Vec::new();
        let mut seen = BTreeSet::new();
        let mut stack = vec![(sb.chunk_root, 0u8)];
        let mut new_chunks: Vec<Chunk> = Vec::new();
        while let Some((logical, depth)) = stack.pop() {
            if depth > L::MAX_BTREE_DEPTH
                || !seen.insert(logical)
                || seen.len() > L::MAX_BTREE_NODES
            {
                continue;
            }
            let raw = match self.read_node(media, logical, sb, sb.dev_id) {
                Ok(b) => b,
                Err(e) => {
                    warnings.push(format!(
                        "BTRFS_TREE_UNREADABLE chunk tree node at logical {logical}: {e}"
                    ));
                    continue;
                }
            };
            live_nodes.insert(logical);
            let hdr = match btree::parse_header(&raw) {
                Ok(h) => h,
                Err(e) => {
                    warnings.push(format!(
                        "BTRFS_TREE_CORRUPT chunk tree node header at logical {logical}: {e}"
                    ));
                    continue;
                }
            };
            if sb.verify_node_csum(&raw) == CsumResult::Mismatch {
                warnings.push(format!(
                    "BTRFS_TREE_CHECKSUM_BAD chunk tree node at logical {logical} failed {} checksum.",
                    sb.csum_algo
                ));
                continue;
            }
            if hdr.level == 0 {
                match btree::parse_leaf_items(&raw, &hdr) {
                    Ok(items) => {
                        for item in items {
                            if item.key.key_type == L::KEY_CHUNK_ITEM {
                                match parse_chunk_item(item.key.offset, &item.data) {
                                    Ok((chunk, _)) => new_chunks.push(chunk),
                                    Err(e) => warnings.push(format!(
                                        "BTRFS_CHUNK_CORRUPT bad CHUNK_ITEM at logical {}: {e}",
                                        item.key.offset
                                    )),
                                }
                            }
                        }
                    }
                    Err(e) => warnings.push(format!(
                        "BTRFS_TREE_CORRUPT chunk tree leaf at logical {logical}: {e}"
                    )),
                }
            } else {
                match btree::parse_key_ptrs(&raw, &hdr) {
                    Ok(ptrs) => {
                        for ptr in ptrs.into_iter().rev() {
                            stack.push((ptr.blockptr, depth + 1));
                        }
                    }
                    Err(e) => warnings.push(format!(
                        "BTRFS_TREE_CORRUPT chunk tree internal node at logical {logical}: {e}"
                    )),
                }
            }
        }
        for c in new_chunks {
            if matches!(c.profile, "RAID5" | "RAID6" | "RAID10") {
                warnings.push(format!(
                    "BTRFS_RAID_UNSUPPORTED chunk at logical {} uses unsupported {} profile.",
                    c.logical, c.profile
                ));
            }
            self.insert(c);
        }
        warnings
    }

    /// Resolve a logical byte offset to physical byte offset(s) on `primary_devid`.
    pub(crate) fn map_logical(
        &self,
        logical: u64,
        primary_devid: u64,
        media_len: u64,
    ) -> MapResult {
        let Some(chunk) = self
            .chunks
            .iter()
            .find(|c| c.logical <= logical && logical < c.logical.saturating_add(c.length))
        else {
            return MapResult::Unmapped;
        };
        let off_in_chunk = logical - chunk.logical;
        let rem_in_chunk = chunk.length - off_in_chunk;
        let profile_bits = chunk.chunk_type & L::BG_PROFILE_MASK;
        match profile_bits {
            0 => {
                // SINGLE
                let s = &chunk.stripes[0];
                if s.devid != primary_devid {
                    return MapResult::MissingDevice {
                        profile: chunk.profile,
                        needed_devid: s.devid,
                    };
                }
                let Some(phys) = s.offset.checked_add(off_in_chunk) else {
                    return MapResult::Unmapped;
                };
                if phys >= media_len {
                    return MapResult::Unmapped;
                }
                MapResult::Mapped {
                    physical: phys,
                    max_len: rem_in_chunk.min(media_len - phys),
                    fallback_mirrors: Vec::new(),
                    degraded: false,
                }
            }
            L::BG_DUP | L::BG_RAID1 | L::BG_RAID1C3 | L::BG_RAID1C4 => {
                let mut local = Vec::new();
                let mut missing = false;
                for s in &chunk.stripes {
                    if s.devid == primary_devid {
                        if let Some(phys) = s.offset.checked_add(off_in_chunk)
                            && phys < media_len
                        {
                            local.push(phys);
                        }
                    } else {
                        missing = true;
                    }
                }
                if local.is_empty() {
                    let needed = chunk.stripes.first().map_or(0, |s| s.devid);
                    return MapResult::MissingDevice {
                        profile: chunk.profile,
                        needed_devid: needed,
                    };
                }
                let primary = local[0];
                let fallback_mirrors = local[1..].to_vec();
                MapResult::Mapped {
                    physical: primary,
                    max_len: rem_in_chunk.min(media_len - primary),
                    fallback_mirrors,
                    degraded: missing,
                }
            }
            L::BG_RAID0 => {
                let slen = chunk.stripe_len.max(1);
                let num = u64::from(chunk.num_stripes.max(1));
                let stripe_idx = off_in_chunk / slen;
                let stripe_nr = (stripe_idx % num) as usize;
                let stripe_round = stripe_idx / num;
                let within_stripe = off_in_chunk % slen;
                let s = &chunk.stripes[stripe_nr];
                if s.devid != primary_devid {
                    return MapResult::MissingDevice {
                        profile: chunk.profile,
                        needed_devid: s.devid,
                    };
                }
                let Some(phys) = s
                    .offset
                    .checked_add(stripe_round.saturating_mul(slen))
                    .and_then(|base| base.checked_add(within_stripe))
                else {
                    return MapResult::Unmapped;
                };
                if phys >= media_len {
                    return MapResult::Unmapped;
                }
                let max_stripe = slen - within_stripe;
                MapResult::Mapped {
                    physical: phys,
                    max_len: max_stripe.min(rem_in_chunk).min(media_len - phys),
                    fallback_mirrors: Vec::new(),
                    degraded: false,
                }
            }
            L::BG_RAID5 | L::BG_RAID6 | L::BG_RAID10 => MapResult::UnsupportedProfile {
                profile: chunk.profile,
            },
            _ => MapResult::UnsupportedProfile {
                profile: chunk.profile,
            },
        }
    }

    /// Return all physical byte addresses belonging to `logical` (for live-node tracking in orphan scan).
    pub(crate) fn physical_copies(
        &self,
        logical: u64,
        primary_devid: u64,
        media_len: u64,
    ) -> Vec<u64> {
        match self.map_logical(logical, primary_devid, media_len) {
            MapResult::Mapped {
                physical,
                fallback_mirrors,
                ..
            } => {
                let mut out = vec![physical];
                out.extend(fallback_mirrors);
                out
            }
            _ => Vec::new(),
        }
    }

    /// Read `len` logical bytes, transparently crossing chunk/stripe boundaries and using
    /// `DUP`/`RAID1` mirror stripes on read error.
    pub(crate) fn read_logical(
        &self,
        media: &mut impl Media,
        logical: u64,
        len: usize,
        primary_devid: u64,
    ) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(len);
        let mut cur = logical;
        let mut rem = len;
        let media_len = media.len();
        while rem > 0 {
            match self.map_logical(cur, primary_devid, media_len) {
                MapResult::Mapped {
                    physical,
                    max_len,
                    fallback_mirrors,
                    ..
                } => {
                    let take = usize::try_from((rem as u64).min(max_len)).unwrap_or(0);
                    if take == 0 {
                        return Err(invalid(format!(
                            "Btrfs logical offset {cur} hit zero-length physical mapping"
                        )));
                    }
                    let mut chunk_buf = read_vec(media, physical, take as u64, take as u64);
                    if chunk_buf.is_err() {
                        for mirror in fallback_mirrors {
                            if mirror.saturating_add(take as u64) <= media_len
                                && let Ok(b) = read_vec(media, mirror, take as u64, take as u64)
                            {
                                chunk_buf = Ok(b);
                                break;
                            }
                        }
                    }
                    let data = chunk_buf?;
                    out.extend_from_slice(&data);
                    cur = cur
                        .checked_add(take as u64)
                        .ok_or_else(|| invalid("Btrfs logical cursor overflow"))?;
                    rem -= take;
                }
                MapResult::MissingDevice {
                    profile,
                    needed_devid,
                } => {
                    return Err(invalid(format!(
                        "BTRFS_MISSING_DEVICE logical offset {cur} requires missing devid {needed_devid} ({profile})"
                    )));
                }
                MapResult::UnsupportedProfile { profile } => {
                    return Err(invalid(format!(
                        "BTRFS_RAID_UNSUPPORTED logical offset {cur} uses unsupported profile {profile}"
                    )));
                }
                MapResult::Unmapped => {
                    return Err(invalid(format!(
                        "Btrfs logical offset {cur} is not mapped by the chunk tree"
                    )));
                }
            }
        }
        Ok(out)
    }

    /// Read a `nodesize` metadata tree node, falling back to `DUP`/`RAID1` mirrors if the
    /// primary copy fails checksum verification.
    pub(crate) fn read_node(
        &self,
        media: &mut impl Media,
        logical: u64,
        sb: &Superblock,
        primary_devid: u64,
    ) -> Result<Vec<u8>> {
        let ns = sb.nodesize as usize;
        let media_len = media.len();
        if let MapResult::Mapped {
            physical,
            max_len,
            fallback_mirrors,
            ..
        } = self.map_logical(logical, primary_devid, media_len)
            && max_len >= ns as u64
        {
            if let Ok(primary_bytes) = read_vec(media, physical, ns as u64, L::MAX_NODESIZE as u64)
                && sb.verify_node_csum(&primary_bytes) != CsumResult::Mismatch
            {
                return Ok(primary_bytes);
            }
            for mirror in fallback_mirrors {
                if mirror.saturating_add(ns as u64) <= media_len
                    && let Ok(bytes) = read_vec(media, mirror, ns as u64, L::MAX_NODESIZE as u64)
                    && sb.verify_node_csum(&bytes) != CsumResult::Mismatch
                {
                    return Ok(bytes);
                }
            }
            // Return primary bytes so callers (`check`) can report exact checksum mismatch.
            return read_vec(media, physical, ns as u64, L::MAX_NODESIZE as u64);
        }
        self.read_logical(media, logical, ns, primary_devid)
    }
}

/// Convenience helper for parsing a `(DiskKey, CHUNK_ITEM)` pair in unit tests or diagnostics.
#[allow(dead_code)]
pub(crate) fn _check_key_type(key: &DiskKey) -> bool {
    key.key_type == L::KEY_CHUNK_ITEM
}
