//! Btrfs superblock parsing, mirror selection, and checksum verification.
//!
//! Supports CRC32C (`csum_type = 0`, reusing `fs_ext::kernel_crc32c`), pure-Rust xxHash64
//! (`csum_type = 1`, seed 0), and SHA-256 (`csum_type = 2`, reusing `sha2`). BLAKE2b
//! (`csum_type = 3`) is recognized and reported honestly as unsupported without false errors.

use super::{Media, invalid, layout as L, read_vec};
use crate::error::Result;
use serde::Serialize;
use sha2::{Digest, Sha256};

/// Outcome of verifying a Btrfs checksum field (superblock or tree node header).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CsumResult {
    Ok,
    Mismatch,
    Unsupported(&'static str),
}

/// Compute Btrfs CRC32C (Castagnoli with initial seed `-1` and final inversion).
pub(crate) fn btrfs_crc32c(data: &[u8]) -> u32 {
    !crate::fs_ext::kernel_crc32c(!0u32, data)
}

/// Pure-Rust xxHash64 (XXH64 specification by Yann Collet, BSD-2-Clause public spec).
pub(crate) fn xxhash64(data: &[u8], seed: u64) -> u64 {
    const P1: u64 = 0x9E37_79B1_85EB_CA87;
    const P2: u64 = 0xC2B2_AE3D_27D4_EB4F;
    const P3: u64 = 0x1656_67B1_9E37_79F9;
    const P4: u64 = 0x85EB_CA77_C2B2_AE63;
    const P5: u64 = 0x27D4_EB2F_1656_67C5;

    let round = |acc: u64, input: u64| -> u64 {
        acc.wrapping_add(input.wrapping_mul(P2))
            .rotate_left(31)
            .wrapping_mul(P1)
    };
    let merge =
        |acc: u64, val: u64| -> u64 { (acc ^ round(0, val)).wrapping_mul(P1).wrapping_add(P4) };
    let read_u64 = |slice: &[u8]| -> u64 {
        let arr: [u8; 8] = slice.try_into().unwrap_or([0; 8]);
        u64::from_le_bytes(arr)
    };
    let read_u32 = |slice: &[u8]| -> u64 {
        let arr: [u8; 4] = slice.try_into().unwrap_or([0; 4]);
        u64::from(u32::from_le_bytes(arr))
    };

    let len = data.len();
    let mut i = 0usize;
    let mut h = if len >= 32 {
        let mut v1 = seed.wrapping_add(P1).wrapping_add(P2);
        let mut v2 = seed.wrapping_add(P2);
        let mut v3 = seed;
        let mut v4 = seed.wrapping_sub(P1);
        while i + 32 <= len {
            v1 = round(v1, read_u64(&data[i..i + 8]));
            v2 = round(v2, read_u64(&data[i + 8..i + 16]));
            v3 = round(v3, read_u64(&data[i + 16..i + 24]));
            v4 = round(v4, read_u64(&data[i + 24..i + 32]));
            i += 32;
        }
        let mut acc = v1
            .rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18));
        acc = merge(acc, v1);
        acc = merge(acc, v2);
        acc = merge(acc, v3);
        acc = merge(acc, v4);
        acc
    } else {
        seed.wrapping_add(P5)
    };

    h = h.wrapping_add(len as u64);
    while i + 8 <= len {
        let k1 = round(0, read_u64(&data[i..i + 8]));
        h ^= k1;
        h = h.rotate_left(27).wrapping_mul(P1).wrapping_add(P4);
        i += 8;
    }
    if i + 4 <= len {
        h ^= read_u32(&data[i..i + 4]).wrapping_mul(P1);
        h = h.rotate_left(23).wrapping_mul(P2).wrapping_add(P3);
        i += 4;
    }
    while i < len {
        h ^= u64::from(data[i]).wrapping_mul(P5);
        h = h.rotate_left(11).wrapping_mul(P1);
        i += 1;
    }
    h ^= h >> 33;
    h = h.wrapping_mul(P2);
    h ^= h >> 29;
    h = h.wrapping_mul(P3);
    h ^= h >> 32;
    h
}

/// Human-readable checksum algorithm name.
pub(crate) fn csum_name(csum_type: u16) -> &'static str {
    match csum_type {
        L::CSUM_CRC32C => "crc32c",
        L::CSUM_XXHASH64 => "xxhash64",
        L::CSUM_SHA256 => "sha256",
        L::CSUM_BLAKE2B => "blake2b",
        _ => "unknown",
    }
}

/// Compute a 32-byte padded Btrfs checksum slot for `body` when the algorithm is implemented.
#[cfg(test)]
pub(crate) fn compute_checksum(csum_type: u16, body: &[u8]) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    match csum_type {
        L::CSUM_CRC32C => {
            out[..4].copy_from_slice(&btrfs_crc32c(body).to_le_bytes());
            Some(out)
        }
        L::CSUM_XXHASH64 => {
            out[..8].copy_from_slice(&xxhash64(body, 0).to_le_bytes());
            Some(out)
        }
        L::CSUM_SHA256 => {
            let digest = Sha256::digest(body);
            out.copy_from_slice(&digest);
            Some(out)
        }
        _ => None,
    }
}

/// Verify the 32-byte `csum` header slot against `body`.
pub(crate) fn verify_checksum(csum_type: u16, stored: &[u8], body: &[u8]) -> CsumResult {
    if stored.len() < 32 {
        return CsumResult::Mismatch;
    }
    match csum_type {
        L::CSUM_CRC32C => {
            let expected = btrfs_crc32c(body).to_le_bytes();
            if stored[..4] == expected {
                CsumResult::Ok
            } else {
                CsumResult::Mismatch
            }
        }
        L::CSUM_XXHASH64 => {
            let expected = xxhash64(body, 0).to_le_bytes();
            if stored[..8] == expected {
                CsumResult::Ok
            } else {
                CsumResult::Mismatch
            }
        }
        L::CSUM_SHA256 => {
            let expected = Sha256::digest(body);
            if stored[..32] == expected[..] {
                CsumResult::Ok
            } else {
                CsumResult::Mismatch
            }
        }
        L::CSUM_BLAKE2B => CsumResult::Unsupported("blake2b"),
        _ => CsumResult::Unsupported("unknown"),
    }
}

/// One parsed `btrfs_root_backup` slot from `super_roots[4]`.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct BackupRoot {
    pub tree_root: u64,
    pub tree_root_gen: u64,
    pub chunk_root: u64,
    pub chunk_root_gen: u64,
    pub extent_root: u64,
    pub extent_root_gen: u64,
    pub fs_root: u64,
    pub fs_root_gen: u64,
    pub dev_root: u64,
    pub dev_root_gen: u64,
    pub csum_root: u64,
    pub csum_root_gen: u64,
    pub total_bytes: u64,
    pub bytes_used: u64,
    pub num_devices: u64,
    pub tree_root_level: u8,
    pub chunk_root_level: u8,
    pub extent_root_level: u8,
    pub fs_root_level: u8,
    pub dev_root_level: u8,
    pub csum_root_level: u8,
}

impl BackupRoot {
    /// Parse a 168-byte `btrfs_root_backup` slot; returns `None` when empty or truncated.
    pub(crate) fn parse(raw: &[u8]) -> Option<Self> {
        if raw.len() < L::ROOT_BACKUP_SIZE {
            return None;
        }
        let tree_root = L::le64(raw, L::RB_TREE_ROOT)?;
        let tree_root_gen = L::le64(raw, L::RB_TREE_ROOT_GEN)?;
        if tree_root == 0 || tree_root_gen == 0 {
            return None;
        }
        Some(Self {
            tree_root,
            tree_root_gen,
            chunk_root: L::le64(raw, L::RB_CHUNK_ROOT)?,
            chunk_root_gen: L::le64(raw, L::RB_CHUNK_ROOT_GEN)?,
            extent_root: L::le64(raw, L::RB_EXTENT_ROOT)?,
            extent_root_gen: L::le64(raw, L::RB_EXTENT_ROOT_GEN)?,
            fs_root: L::le64(raw, L::RB_FS_ROOT)?,
            fs_root_gen: L::le64(raw, L::RB_FS_ROOT_GEN)?,
            dev_root: L::le64(raw, L::RB_DEV_ROOT)?,
            dev_root_gen: L::le64(raw, L::RB_DEV_ROOT_GEN)?,
            csum_root: L::le64(raw, L::RB_CSUM_ROOT)?,
            csum_root_gen: L::le64(raw, L::RB_CSUM_ROOT_GEN)?,
            total_bytes: L::le64(raw, L::RB_TOTAL_BYTES)?,
            bytes_used: L::le64(raw, L::RB_BYTES_USED)?,
            num_devices: L::le64(raw, L::RB_NUM_DEVICES)?,
            tree_root_level: *raw.get(L::RB_TREE_ROOT_LEVEL)?,
            chunk_root_level: *raw.get(L::RB_CHUNK_ROOT_LEVEL)?,
            extent_root_level: *raw.get(L::RB_EXTENT_ROOT_LEVEL)?,
            fs_root_level: *raw.get(L::RB_FS_ROOT_LEVEL)?,
            dev_root_level: *raw.get(L::RB_DEV_ROOT_LEVEL)?,
            csum_root_level: *raw.get(L::RB_CSUM_ROOT_LEVEL)?,
        })
    }
}

/// Parsed Btrfs superblock copy (`primary`, `mirror1`, or `mirror2`).
#[derive(Clone, Debug, Serialize)]
pub(crate) struct Superblock {
    pub source_name: &'static str,
    pub physical_addr: u64,
    #[serde(skip)]
    pub fsid: [u8; 16],
    pub uuid: String,
    pub bytenr: u64,
    pub flags: u64,
    pub generation: u64,
    pub root: u64,
    pub chunk_root: u64,
    pub log_root: u64,
    pub total_bytes: u64,
    pub bytes_used: u64,
    pub root_dir_objectid: u64,
    pub num_devices: u64,
    pub sectorsize: u32,
    pub nodesize: u32,
    pub stripesize: u32,
    pub compat_flags: u64,
    pub compat_ro_flags: u64,
    pub incompat_flags: u64,
    pub csum_type: u16,
    pub csum_algo: &'static str,
    pub root_level: u8,
    pub chunk_root_level: u8,
    pub dev_id: u64,
    pub label: Option<String>,
    #[serde(skip)]
    pub sys_chunk_array: Vec<u8>,
    #[serde(skip)]
    pub backup_roots: Vec<BackupRoot>,
    #[serde(skip)]
    pub csum_ok: CsumResult,
    #[serde(skip)]
    pub csum_trailing_nonzero: bool,
}

impl Superblock {
    /// Parse a raw 4096-byte superblock buffer located at `physical_addr`.
    pub(crate) fn parse(raw: &[u8], source_name: &'static str, physical_addr: u64) -> Option<Self> {
        if raw.len() < L::SB_SIZE {
            return None;
        }
        let magic = raw.get(L::SB_MAGIC_OFF..L::SB_MAGIC_OFF + 8)?;
        if magic != L::SB_MAGIC {
            return None;
        }
        let sectorsize = L::le32(raw, L::SB_SECTORSIZE)?;
        let nodesize = L::le32(raw, L::SB_NODESIZE)?;
        if !sectorsize.is_power_of_two()
            || !(L::MIN_SECTORSIZE..=L::MAX_SECTORSIZE).contains(&sectorsize)
            || !nodesize.is_power_of_two()
            || !(L::MIN_NODESIZE..=L::MAX_NODESIZE).contains(&nodesize)
        {
            return None;
        }
        let sys_size = L::le32(raw, L::SB_SYS_CHUNK_ARRAY_SIZE)? as usize;
        if sys_size > L::SB_SYS_CHUNK_ARRAY_MAX {
            return None;
        }
        let fsid: [u8; 16] = raw.get(L::SB_FSID..L::SB_FSID + 16)?.try_into().ok()?;
        let csum_type = L::le16(raw, L::SB_CSUM_TYPE)?;
        let stored_csum = raw.get(L::SB_CSUM..L::SB_CSUM_END)?;
        let body = raw.get(L::SB_CSUM_END..L::SB_SIZE)?;
        let csum_ok = verify_checksum(csum_type, stored_csum, body);
        let csum_trailing_nonzero = match csum_type {
            L::CSUM_CRC32C => stored_csum[4..].iter().any(|&b| b != 0),
            L::CSUM_XXHASH64 => stored_csum[8..].iter().any(|&b| b != 0),
            _ => false,
        };
        let label_raw = raw.get(L::SB_LABEL..L::SB_LABEL + L::SB_LABEL_LEN)?;
        let label_end = label_raw
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(label_raw.len());
        let label_text: String = String::from_utf8_lossy(&label_raw[..label_end])
            .chars()
            .filter(|c| !c.is_control())
            .collect();
        let label = (!label_text.is_empty()).then_some(label_text);
        let sys_chunk_array = raw
            .get(L::SB_SYS_CHUNK_ARRAY..L::SB_SYS_CHUNK_ARRAY + sys_size)?
            .to_vec();
        let mut backup_roots = Vec::with_capacity(L::NUM_BACKUP_ROOTS);
        for slot in 0..L::NUM_BACKUP_ROOTS {
            let start = L::SB_SUPER_ROOTS + slot * L::ROOT_BACKUP_SIZE;
            if let Some(slice) = raw.get(start..start + L::ROOT_BACKUP_SIZE)
                && let Some(br) = BackupRoot::parse(slice)
            {
                backup_roots.push(br);
            }
        }
        let dev_id = L::le64(raw, L::SB_DEV_ITEM_DEVID).unwrap_or(1);
        Some(Self {
            source_name,
            physical_addr,
            fsid,
            uuid: L::format_uuid(&fsid),
            bytenr: L::le64(raw, L::SB_BYTENR)?,
            flags: L::le64(raw, L::SB_FLAGS)?,
            generation: L::le64(raw, L::SB_GENERATION)?,
            root: L::le64(raw, L::SB_ROOT)?,
            chunk_root: L::le64(raw, L::SB_CHUNK_ROOT)?,
            log_root: L::le64(raw, L::SB_LOG_ROOT)?,
            total_bytes: L::le64(raw, L::SB_TOTAL_BYTES)?,
            bytes_used: L::le64(raw, L::SB_BYTES_USED)?,
            root_dir_objectid: L::le64(raw, L::SB_ROOT_DIR_OBJECTID)?,
            num_devices: L::le64(raw, L::SB_NUM_DEVICES)?,
            sectorsize,
            nodesize,
            stripesize: L::le32(raw, L::SB_STRIPESIZE)?,
            compat_flags: L::le64(raw, L::SB_COMPAT_FLAGS)?,
            compat_ro_flags: L::le64(raw, L::SB_COMPAT_RO_FLAGS)?,
            incompat_flags: L::le64(raw, L::SB_INCOMPAT_FLAGS)?,
            csum_type,
            csum_algo: csum_name(csum_type),
            root_level: *raw.get(L::SB_ROOT_LEVEL)?,
            chunk_root_level: *raw.get(L::SB_CHUNK_ROOT_LEVEL)?,
            dev_id: if dev_id == 0 { 1 } else { dev_id },
            label,
            sys_chunk_array,
            backup_roots,
            csum_ok,
            csum_trailing_nonzero,
        })
    }

    /// True if checksum is either verified OK or an unrecognized algorithm reported honestly.
    pub(crate) fn csum_acceptable(&self) -> bool {
        !matches!(self.csum_ok, CsumResult::Mismatch)
    }

    /// Verify a metadata tree block's checksum using this superblock's `csum_type`.
    pub(crate) fn verify_node_csum(&self, node: &[u8]) -> CsumResult {
        if node.len() < L::NODE_HDR_SIZE {
            return CsumResult::Mismatch;
        }
        verify_checksum(
            self.csum_type,
            &node[L::HDR_CSUM..L::HDR_CSUM_END],
            &node[L::HDR_CSUM_END..],
        )
    }
}

/// Probe a 4096-byte slice at `physical_addr` as a valid Btrfs superblock copy.
pub(crate) fn probe_copy(
    raw: &[u8],
    source_name: &'static str,
    physical_addr: u64,
) -> Option<Option<String>> {
    let sb = Superblock::parse(raw, source_name, physical_addr)?;
    // Require acceptable checksum when probing so stray `_BHRfS_M` text does not false-match.
    sb.csum_acceptable().then_some(sb.label)
}

/// True if any Btrfs superblock magic (`_BHRfS_M`) exists at primary or mirror locations.
pub(crate) fn has_any_superblock(media: &mut impl Media) -> bool {
    let len = media.len();
    for &(_name, off) in &L::SB_MIRRORS {
        if off
            .checked_add(L::SB_SIZE as u64)
            .is_none_or(|end| end > len)
        {
            continue;
        }
        if let Ok(raw) = read_vec(media, off, L::SB_SIZE as u64, L::SB_SIZE as u64)
            && raw
                .get(L::SB_MAGIC_OFF..L::SB_MAGIC_OFF + 8)
                .is_some_and(|m| m == L::SB_MAGIC)
        {
            return true;
        }
    }
    false
}

/// True if the primary superblock location (64 KiB) holds the Btrfs magic signature.
pub(crate) fn has_primary_magic(media: &mut impl Media) -> bool {
    let off = L::SB_PRIMARY_OFF;
    if off
        .checked_add(L::SB_SIZE as u64)
        .is_none_or(|end| end > media.len())
    {
        return false;
    }
    read_vec(media, off, L::SB_SIZE as u64, L::SB_SIZE as u64)
        .ok()
        .and_then(|raw| {
            raw.get(L::SB_MAGIC_OFF..L::SB_MAGIC_OFF + 8)
                .map(|m| m == L::SB_MAGIC)
        })
        .unwrap_or(false)
}

/// Read all present superblock copies at 64 KiB, 64 MiB, and 256 GiB.
pub(crate) fn load_all(media: &mut impl Media) -> Vec<Superblock> {
    let mut copies = Vec::new();
    let len = media.len();
    for &(name, off) in &L::SB_MIRRORS {
        if off
            .checked_add(L::SB_SIZE as u64)
            .is_none_or(|end| end > len)
        {
            continue;
        }
        let Ok(raw) = read_vec(media, off, L::SB_SIZE as u64, L::SB_SIZE as u64) else {
            continue;
        };
        if let Some(sb) = Superblock::parse(&raw, name, off) {
            copies.push(sb);
        }
    }
    copies
}

/// Select the best valid superblock copy (highest generation; prefers primary on tie) and
/// return `(best, all_copies, warnings)`.
pub(crate) fn load_best(
    media: &mut impl Media,
) -> Result<(Superblock, Vec<Superblock>, Vec<String>)> {
    let all = load_all(media);
    if all.is_empty() {
        return Err(invalid(
            "no valid Btrfs superblock (_BHRfS_M) found at 64 KiB, 64 MiB, or 256 GiB",
        ));
    }
    let mut warnings = Vec::new();
    let primary_ok = all
        .iter()
        .any(|s| s.source_name == "primary" && s.csum_acceptable());
    let valid: Vec<&Superblock> = all.iter().filter(|s| s.csum_acceptable()).collect();
    let best = if valid.is_empty() {
        return Err(invalid(
            "all Btrfs superblock copies failed checksum verification",
        ));
    } else {
        (*valid
            .iter()
            .max_by_key(|s| (s.generation, s.source_name == "primary"))
            .expect("valid is non-empty"))
        .clone()
    };
    if !primary_ok || best.source_name != "primary" {
        warnings.push(format!(
            "BTRFS_BACKUP_SUPERBLOCK primary superblock is missing, damaged, or stale; using {} copy at byte {} (generation {}).",
            best.source_name, best.physical_addr, best.generation
        ));
    }
    if let CsumResult::Unsupported(algo) = best.csum_ok {
        warnings.push(format!(
            "BTRFS_CSUM_UNSUPPORTED checksum algorithm '{algo}' (csum_type={}) is not verified in this version; tree nodes are checked structurally only.",
            best.csum_type
        ));
    }
    if best.incompat_flags & L::INCOMPAT_RAID56 != 0 {
        warnings.push(
            "BTRFS_RAID_UNSUPPORTED filesystem advertises RAID5/6 incompat flag; parity stripes cannot be reconstructed.".into(),
        );
    }
    if best.num_devices > 1 {
        warnings.push(format!(
            "BTRFS_MISSING_DEVICE filesystem spans {} devices; this single-device read can only map stripes stored on devid {}.",
            best.num_devices, best.dev_id
        ));
    }
    Ok((best, all, warnings))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_vectors_match_public_specs() {
        // Standard Castagnoli CRC32C ("123456789" -> 0xE3069283).
        assert_eq!(btrfs_crc32c(b"123456789"), 0xE306_9283);
        // Official XXH64 seed 0 test vectors.
        assert_eq!(xxhash64(b"", 0), 0xEF46_DB37_51D8_E999);
        assert_eq!(xxhash64(b"a", 0), 0xD24E_C4F1_A98C_6E5B);
        assert_eq!(xxhash64(b"abc", 0), 0x44BC_2CF5_AD77_0999);
        let long_msg = b"abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        let digest = xxhash64(long_msg, 0);
        assert_ne!(digest, 0);
        assert_eq!(
            verify_checksum(
                L::CSUM_XXHASH64,
                &{
                    let mut b = [0u8; 32];
                    b[..8].copy_from_slice(&digest.to_le_bytes());
                    b
                },
                long_msg
            ),
            CsumResult::Ok
        );
        // SHA-256 verification.
        let sha = compute_checksum(L::CSUM_SHA256, b"btrfs").unwrap();
        assert_eq!(
            verify_checksum(L::CSUM_SHA256, &sha, b"btrfs"),
            CsumResult::Ok
        );
        assert_eq!(
            verify_checksum(L::CSUM_SHA256, &sha, b"BTRFS"),
            CsumResult::Mismatch
        );
        // BLAKE2b honestly reported as unsupported.
        assert_eq!(
            verify_checksum(L::CSUM_BLAKE2B, &[0u8; 32], b"btrfs"),
            CsumResult::Unsupported("blake2b")
        );
    }
}
