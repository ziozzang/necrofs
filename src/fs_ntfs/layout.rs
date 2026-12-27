//! NTFS on-disk byte offsets, constants, bounds, and boot-sector / time / UTF-16 helpers.
//!
//! Offsets follow public NTFS technical documentation (Microsoft NTFS file system reference,
//! MS-XCA, and Windows FILETIME / USN_RECORD specifications; see `docs/ONDISK.md`). All integer
//! fields on disk are little endian.

use super::{byte, le16, le64};

// Signatures and magic values.
pub(crate) const OEM_OFFSET: usize = 3;
pub(crate) const OEM_NTFS: &[u8; 8] = b"NTFS    ";
pub(crate) const OEM_BITLOCKER: &[u8; 8] = b"-FVE-FS-";
pub(crate) const BOOT_SIGNATURE_OFFSET: usize = 0x1FE;
pub(crate) const BOOT_SIGNATURE: u16 = 0xAA55;
pub(crate) const MFT_MAGIC: &[u8; 4] = b"FILE";
pub(crate) const INDX_MAGIC: &[u8; 4] = b"INDX";
pub(crate) const RSTR_MAGIC: &[u8; 4] = b"RSTR";
pub(crate) const RCRD_MAGIC: &[u8; 4] = b"RCRD";

/// Update Sequence Array fixups always operate on 512-byte strides in NTFS, even on 4K sectors.
pub(crate) const FIXUP_STRIDE: usize = 512;

// Boot sector offsets (BPB + NTFS extended BPB).
pub(crate) const BPB_BYTES_PER_SECTOR: usize = 0x0B;
pub(crate) const BPB_SECTORS_PER_CLUSTER: usize = 0x0D;
pub(crate) const BPB_RESERVED_SECTORS: usize = 0x0E;
pub(crate) const BPB_TOTAL_SECTORS: usize = 0x28;
pub(crate) const BPB_MFT_LCN: usize = 0x30;
pub(crate) const BPB_MFT_MIRR_LCN: usize = 0x38;
pub(crate) const BPB_CLUSTERS_PER_MFT: usize = 0x40;
pub(crate) const BPB_CLUSTERS_PER_INDEX: usize = 0x44;
pub(crate) const BPB_VOLUME_SERIAL: usize = 0x48;

// Well-known system MFT record numbers.
pub(crate) const MFT_REC_MFT: u64 = 0;
pub(crate) const MFT_REC_LOG_FILE: u64 = 2;
pub(crate) const MFT_REC_VOLUME: u64 = 3;
pub(crate) const MFT_REC_ROOT: u64 = 5;
pub(crate) const MFT_REC_BITMAP: u64 = 6;
pub(crate) const MFT_REC_EXTEND: u64 = 11;

// MFT FILE record header offsets.
pub(crate) const REC_USA_OFFSET: usize = 0x04;
pub(crate) const REC_USA_COUNT: usize = 0x06;
pub(crate) const REC_LOGFILE_SEQ: usize = 0x08;
pub(crate) const REC_SEQUENCE_NUM: usize = 0x10;
pub(crate) const REC_LINK_COUNT: usize = 0x12;
pub(crate) const REC_FIRST_ATTR: usize = 0x14;
pub(crate) const REC_FLAGS: usize = 0x16;
pub(crate) const REC_BYTES_USED: usize = 0x18;
pub(crate) const REC_BYTES_ALLOC: usize = 0x1C;
pub(crate) const REC_BASE_REF: usize = 0x20;
pub(crate) const REC_MIN_HEADER: usize = 0x2A;

// MFT record flags.
pub(crate) const FILE_RECORD_IN_USE: u16 = 0x0001;
pub(crate) const FILE_RECORD_DIRECTORY: u16 = 0x0002;

// Attribute header offsets.
pub(crate) const ATTR_TYPE: usize = 0x00;
pub(crate) const ATTR_LENGTH: usize = 0x04;
pub(crate) const ATTR_NON_RESIDENT: usize = 0x08;
pub(crate) const ATTR_NAME_LEN: usize = 0x09;
pub(crate) const ATTR_NAME_OFFSET: usize = 0x0A;
pub(crate) const ATTR_FLAGS: usize = 0x0C;
pub(crate) const ATTR_ID: usize = 0x0E;
pub(crate) const ATTR_END: u32 = 0xFFFF_FFFF;

// Resident attribute header offsets.
pub(crate) const ATTR_RES_VALUE_LEN: usize = 0x10;
pub(crate) const ATTR_RES_VALUE_OFFSET: usize = 0x14;
pub(crate) const ATTR_RES_HEADER_LEN: usize = 0x18;

// Non-resident attribute header offsets.
pub(crate) const ATTR_NR_LOWEST_VCN: usize = 0x10;
pub(crate) const ATTR_NR_HIGHEST_VCN: usize = 0x18;
pub(crate) const ATTR_NR_RUN_OFFSET: usize = 0x20;
pub(crate) const ATTR_NR_COMPRESSION_UNIT: usize = 0x22;
pub(crate) const ATTR_NR_DATA_SIZE: usize = 0x30;
pub(crate) const ATTR_NR_HEADER_LEN: usize = 0x40;

// Attribute flags.
pub(crate) const ATTR_FLAG_COMPRESSED: u16 = 0x0001;
pub(crate) const ATTR_FLAG_ENCRYPTED: u16 = 0x4000;
pub(crate) const ATTR_FLAG_SPARSE: u16 = 0x8000;

// Attribute type codes.
pub(crate) const AT_STANDARD_INFO: u32 = 0x10;
pub(crate) const AT_ATTRIBUTE_LIST: u32 = 0x20;
pub(crate) const AT_FILE_NAME: u32 = 0x30;
pub(crate) const AT_VOLUME_NAME: u32 = 0x60;
pub(crate) const AT_VOLUME_INFO: u32 = 0x70;
pub(crate) const AT_DATA: u32 = 0x80;
pub(crate) const AT_INDEX_ROOT: u32 = 0x90;
pub(crate) const AT_INDEX_ALLOC: u32 = 0xA0;
pub(crate) const AT_LOGGED_UTILITY_STREAM: u32 = 0x100;

// $STANDARD_INFORMATION offsets.
pub(crate) const SI_CREATED: usize = 0x00;
pub(crate) const SI_MODIFIED: usize = 0x08;
pub(crate) const SI_MFT_CHANGED: usize = 0x10;
pub(crate) const SI_ACCESSED: usize = 0x18;
pub(crate) const SI_FILE_ATTRS: usize = 0x20;
pub(crate) const SI_MIN_LEN: usize = 0x24;

// $VOLUME_INFORMATION offsets.
pub(crate) const VI_MAJOR: usize = 0x08;
pub(crate) const VI_MINOR: usize = 0x09;
pub(crate) const VI_FLAGS: usize = 0x0A;
pub(crate) const VI_MIN_LEN: usize = 0x0C;
pub(crate) const VOL_FLAG_DIRTY: u16 = 0x0001;

// DOS/NTFS file attribute bits.
pub(crate) const FILE_ATTR_ENCRYPTED: u32 = 0x4000;

// $FILE_NAME offsets.
pub(crate) const FN_PARENT_REF: usize = 0x00;
pub(crate) const FN_CREATED: usize = 0x08;
pub(crate) const FN_MODIFIED: usize = 0x10;
pub(crate) const FN_MFT_CHANGED: usize = 0x18;
pub(crate) const FN_ACCESSED: usize = 0x20;
pub(crate) const FN_REAL_SIZE: usize = 0x30;
pub(crate) const FN_FILE_ATTRS: usize = 0x38;
pub(crate) const FN_NAME_LEN: usize = 0x40;
pub(crate) const FN_NAMESPACE: usize = 0x41;
pub(crate) const FN_NAME: usize = 0x42;

// $FILE_NAME namespaces.
pub(crate) const NS_POSIX: u8 = 0;
pub(crate) const NS_WIN32: u8 = 1;
pub(crate) const NS_DOS: u8 = 2;
pub(crate) const NS_WIN32_AND_DOS: u8 = 3;

// $ATTRIBUTE_LIST entry offsets.
pub(crate) const AL_TYPE: usize = 0x00;
pub(crate) const AL_REC_LEN: usize = 0x04;
pub(crate) const AL_NAME_LEN: usize = 0x06;
pub(crate) const AL_NAME_OFFSET: usize = 0x07;
pub(crate) const AL_LOWEST_VCN: usize = 0x08;
pub(crate) const AL_MFT_REF: usize = 0x10;
pub(crate) const AL_ATTR_ID: usize = 0x18;
pub(crate) const AL_MIN_LEN: usize = 0x1A;

// $INDEX_ROOT offsets.
pub(crate) const IR_ATTR_TYPE: usize = 0x00;
pub(crate) const IR_INDEX_BLOCK_SIZE: usize = 0x08;
pub(crate) const IR_NODE_HEADER: usize = 0x10;

// INDX block header offsets.
pub(crate) const INDX_USA_OFFSET: usize = 0x04;
pub(crate) const INDX_USA_COUNT: usize = 0x06;
pub(crate) const INDX_VCN: usize = 0x10;
pub(crate) const INDX_NODE_HEADER: usize = 0x18;

// Index node header offsets (relative to IR_NODE_HEADER or INDX_NODE_HEADER).
pub(crate) const NODE_FIRST_ENTRY: usize = 0x00;
pub(crate) const NODE_TOTAL_SIZE: usize = 0x04;
pub(crate) const NODE_HEADER_LEN: usize = 0x10;

// Index entry offsets.
pub(crate) const IE_MFT_REF: usize = 0x00;
pub(crate) const IE_LEN: usize = 0x08;
pub(crate) const IE_KEY_LEN: usize = 0x0A;
pub(crate) const IE_FLAGS: usize = 0x0C;
pub(crate) const IE_KEY: usize = 0x10;
pub(crate) const IE_FLAG_SUBNODE: u16 = 0x0001;
pub(crate) const IE_FLAG_LAST: u16 = 0x0002;

// $LogFile RSTR restart page header offsets.
pub(crate) const RSTR_USA_OFFSET: usize = 0x04;
pub(crate) const RSTR_USA_COUNT: usize = 0x06;
pub(crate) const RSTR_SYS_PAGE_SIZE: usize = 0x14;
pub(crate) const RSTR_LOG_PAGE_SIZE: usize = 0x18;
pub(crate) const RSTR_AREA_OFFSET: usize = 0x1C;
pub(crate) const RSTR_MINOR_VER: usize = 0x1E;
pub(crate) const RSTR_MAJOR_VER: usize = 0x20;
// Inside RSTR restart area (relative to restart_area_offset).
pub(crate) const RA_CURRENT_LSN: usize = 0x00;
pub(crate) const RA_LOG_CLIENTS: usize = 0x08;
pub(crate) const RA_FLAGS: usize = 0x10;
pub(crate) const RA_CLIENT_ARRAY_OFF: usize = 0x1A;
pub(crate) const RA_FILE_SIZE: usize = 0x20;
pub(crate) const RA_MIN_LEN: usize = 0x28;
// Client record inside restart area.
pub(crate) const LCR_OLDEST_LSN: usize = 0x00;
pub(crate) const LCR_LEN: usize = 0xA0;

// $LogFile RCRD log page header offsets.
pub(crate) const RCRD_USA_OFFSET: usize = 0x04;
pub(crate) const RCRD_USA_COUNT: usize = 0x06;
pub(crate) const RCRD_LAST_LSN: usize = 0x08;
pub(crate) const RCRD_NEXT_REC_OFF: usize = 0x18;
pub(crate) const RCRD_LAST_END_LSN: usize = 0x20;
// Log record header offsets inside RCRD page.
pub(crate) const LREC_THIS_LSN: usize = 0x00;
pub(crate) const LREC_CLIENT_DATA_LEN: usize = 0x18;
pub(crate) const LREC_RECORD_TYPE: usize = 0x20;
pub(crate) const LREC_HEADER_LEN: usize = 0x30;
// NTFS redo/undo operation offsets inside client data (when record_type == 1).
pub(crate) const NTFS_OP_REDO: usize = 0x00;
pub(crate) const NTFS_OP_UNDO: usize = 0x02;
pub(crate) const NTFS_OP_TARGET_ATTR: usize = 0x0C;
pub(crate) const NTFS_OP_TARGET_VCN: usize = 0x18;
pub(crate) const NTFS_OP_MIN_LEN: usize = 0x20;
// Well-known NTFS log opcodes of interest for deletion/MFT evidence.
pub(crate) const OP_DEALLOC_FILE_REC: u16 = 0x0003;
pub(crate) const OP_DELETE_ATTR: u16 = 0x0006;
pub(crate) const OP_DELETE_INDEX_ROOT: u16 = 0x000C;
pub(crate) const OP_DELETE_INDEX_ALLOC: u16 = 0x000E;

// $UsnJrnl:$J record offsets (V2 and V3).
pub(crate) const USN_REC_LEN: usize = 0x00;
pub(crate) const USN_MAJOR_VER: usize = 0x04;
pub(crate) const USN_V2_FILE_REF: usize = 0x08;
pub(crate) const USN_V2_PARENT_REF: usize = 0x10;
pub(crate) const USN_V2_USN: usize = 0x18;
pub(crate) const USN_V2_TIMESTAMP: usize = 0x20;
pub(crate) const USN_V2_REASON: usize = 0x28;
pub(crate) const USN_V2_FILE_ATTRS: usize = 0x34;
pub(crate) const USN_V2_NAME_LEN: usize = 0x38;
pub(crate) const USN_V2_NAME_OFF: usize = 0x3A;
pub(crate) const USN_V2_MIN_LEN: usize = 0x3C;

pub(crate) const USN_V3_FILE_REF: usize = 0x08;
pub(crate) const USN_V3_PARENT_REF: usize = 0x18;
pub(crate) const USN_V3_USN: usize = 0x28;
pub(crate) const USN_V3_TIMESTAMP: usize = 0x30;
pub(crate) const USN_V3_REASON: usize = 0x38;
pub(crate) const USN_V3_FILE_ATTRS: usize = 0x44;
pub(crate) const USN_V3_NAME_LEN: usize = 0x48;
pub(crate) const USN_V3_NAME_OFF: usize = 0x4A;
pub(crate) const USN_V3_MIN_LEN: usize = 0x4C;

pub(crate) const USN_REASON_FILE_DELETE: u32 = 0x0000_0200;
pub(crate) const USN_REASON_FILE_CREATE: u32 = 0x0000_0100;
pub(crate) const USN_REASON_RENAME_OLD: u32 = 0x0000_1000;
pub(crate) const USN_REASON_RENAME_NEW: u32 = 0x0000_2000;

// Work bounds to prevent memory exhaustion or infinite loops on hostile images.
pub(crate) const MAX_CLUSTER_BYTES: u32 = 2 << 20;
pub(crate) const MAX_MFT_RECORD_SIZE: u32 = 64 << 10;
pub(crate) const MAX_INDEX_RECORD_SIZE: u32 = 64 << 10;
pub(crate) const MAX_MFT_RECORDS: u64 = 1_048_576;
pub(crate) const MAX_RUNS_PER_ATTR: usize = 131_072;
pub(crate) const MAX_ATTRS_PER_RECORD: usize = 256;
pub(crate) const MAX_ATTR_LIST_EXTENTS: usize = 1_024;
pub(crate) const MAX_ATTR_LIST_BYTES: u64 = 16 << 20;
pub(crate) const MAX_BITMAP_BYTES: u64 = 64 << 20;
pub(crate) const MAX_DIR_DEPTH: usize = 128;
pub(crate) const MAX_DIR_ENTRIES: usize = 1_000_000;
pub(crate) const MAX_FILE_LIST: usize = 1_000_000;
pub(crate) const MAX_INDEX_BLOCKS: usize = 65_536;
pub(crate) const MAX_LOGFILE_BYTES: u64 = 64 << 20;
pub(crate) const MAX_LOG_OPS_SAMPLE: usize = 256;
pub(crate) const MAX_USN_SCAN_BYTES: u64 = 64 << 20;
pub(crate) const MAX_USN_RECORDS: usize = 262_144;
pub(crate) const MAX_LZNT1_UNIT_BYTES: u64 = 32 << 20;
pub(crate) const MAX_COMPRESSION_UNIT_SHIFT: u16 = 6; // up to 64 clusters per unit
pub(crate) const DEFAULT_COMPRESSION_UNIT_SHIFT: u16 = 4; // 16 clusters per unit

/// Difference between the Windows FILETIME epoch (1601-01-01) and Unix epoch (1970-01-01).
const FILETIME_UNIX_DIFF_SECS: u64 = 11_644_473_600;
/// 100-nanosecond ticks per second.
const FILETIME_TICKS_PER_SEC: u64 = 10_000_000;
/// Upper sanity bound (year 9999-12-31 in Unix seconds).
const MAX_UNIX_SECS: i64 = 253_402_300_799;

/// Parsed geometry from an NTFS boot sector (primary or backup).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub(crate) struct BootGeometry {
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u32,
    pub cluster_bytes: u32,
    pub total_sectors: u64,
    pub total_clusters: u64,
    pub mft_lcn: u64,
    pub mft_mirr_lcn: u64,
    pub mft_record_size: u32,
    pub index_record_size: u32,
    pub volume_serial: u64,
    pub boot_source: &'static str,
}

impl BootGeometry {
    /// Byte offset of logical cluster `lcn` from the start of the volume.
    pub(crate) fn cluster_offset(&self, lcn: u64) -> Option<u64> {
        if lcn >= self.total_clusters {
            return None;
        }
        lcn.checked_mul(u64::from(self.cluster_bytes))
    }
}

/// True when bytes 3..11 hold the BitLocker signature `"-FVE-FS-"`.
pub(crate) fn is_bitlocker(b: &[u8]) -> bool {
    b.get(OEM_OFFSET..OEM_OFFSET + 8) == Some(OEM_BITLOCKER.as_slice())
}

/// Decode NTFS's signed-byte size encoding (`clusters_per_mft_record` / `clusters_per_index_buffer`).
///
/// Positive values count clusters; negative values `n` encode `2^|n|` bytes.
fn decode_record_size(raw: i8, cluster_bytes: u32, max: u32) -> Option<u32> {
    let size = if raw > 0 {
        u32::try_from(raw).ok()?.checked_mul(cluster_bytes)?
    } else if raw < 0 {
        let shift = u32::from(raw.unsigned_abs());
        if !(9..=20).contains(&shift) {
            return None;
        }
        1u32.checked_shl(shift)?
    } else {
        return None;
    };
    (size >= 512 && size <= max && size.is_power_of_two()).then_some(size)
}

/// Decode NTFS `sectors_per_cluster`: values 1..=128 are powers of two; negative two's complement
/// values encode `2^|val|` sectors per cluster.
fn decode_sectors_per_cluster(raw: u8, bytes_per_sector: u16) -> Option<(u32, u32)> {
    let spc = if raw == 0 {
        return None;
    } else if raw <= 128 {
        if !raw.is_power_of_two() {
            return None;
        }
        u32::from(raw)
    } else {
        // Negative i8: 0xF6 (-10) means 2^10 sectors per cluster in NTFS 3.1+.
        let shift = u32::from((raw as i8).unsigned_abs());
        if shift > 12 {
            return None;
        }
        1u32.checked_shl(shift)?
    };
    let cluster_bytes = spc.checked_mul(u32::from(bytes_per_sector))?;
    if cluster_bytes < u32::from(bytes_per_sector) || cluster_bytes > MAX_CLUSTER_BYTES {
        return None;
    }
    Some((spc, cluster_bytes))
}

/// Parse and strictly validate the first 512 bytes of an NTFS boot sector.
pub(crate) fn parse_boot_sector(b: &[u8]) -> Option<BootGeometry> {
    if b.len() < 512 {
        return None;
    }
    if b.get(OEM_OFFSET..OEM_OFFSET + 8) != Some(OEM_NTFS.as_slice()) {
        return None;
    }
    if le16(b, BOOT_SIGNATURE_OFFSET)? != BOOT_SIGNATURE {
        return None;
    }
    let bytes_per_sector = le16(b, BPB_BYTES_PER_SECTOR)?;
    if !matches!(bytes_per_sector, 512 | 1024 | 2048 | 4096) {
        return None;
    }
    if le16(b, BPB_RESERVED_SECTORS)? != 0 {
        return None;
    }
    let (sectors_per_cluster, cluster_bytes) =
        decode_sectors_per_cluster(byte(b, BPB_SECTORS_PER_CLUSTER)?, bytes_per_sector)?;
    let total_sectors = le64(b, BPB_TOTAL_SECTORS)?;
    if total_sectors == 0 {
        return None;
    }
    let total_clusters = total_sectors / u64::from(sectors_per_cluster);
    if total_clusters == 0 {
        return None;
    }
    let mft_lcn = le64(b, BPB_MFT_LCN)?;
    let mft_mirr_lcn = le64(b, BPB_MFT_MIRR_LCN)?;
    if mft_lcn >= total_clusters || mft_mirr_lcn >= total_clusters {
        return None;
    }
    let mft_record_size = decode_record_size(
        byte(b, BPB_CLUSTERS_PER_MFT)? as i8,
        cluster_bytes,
        MAX_MFT_RECORD_SIZE,
    )?;
    let index_record_size = decode_record_size(
        byte(b, BPB_CLUSTERS_PER_INDEX)? as i8,
        cluster_bytes,
        MAX_INDEX_RECORD_SIZE,
    )?;
    let volume_serial = le64(b, BPB_VOLUME_SERIAL)?;
    Some(BootGeometry {
        bytes_per_sector,
        sectors_per_cluster,
        cluster_bytes,
        total_sectors,
        total_clusters,
        mft_lcn,
        mft_mirr_lcn,
        mft_record_size,
        index_record_size,
        volume_serial,
        boot_source: "primary",
    })
}

/// Split a 64-bit NTFS MFT reference into `(record_number_48bit, sequence_number_16bit)`.
pub(crate) fn split_mft_ref(raw: u64) -> (u64, u16) {
    (raw & 0x0000_FFFF_FFFF_FFFF, (raw >> 48) as u16)
}

/// Convert a Windows FILETIME (100-ns ticks since 1601-01-01 UTC) to Unix seconds.
///
/// Returns `None` for zero, pre-1601 values, or implausibly far-future timestamps.
pub(crate) fn filetime_to_unix(ft: u64) -> Option<i64> {
    if ft == 0 {
        return None;
    }
    let secs = ft / FILETIME_TICKS_PER_SEC;
    let unix = i64::try_from(secs)
        .ok()?
        .checked_sub(FILETIME_UNIX_DIFF_SECS as i64)?;
    // Keep timestamps within a sane range (1900-01-01 ..= 9999-12-31).
    if !(-2_208_988_800..=MAX_UNIX_SECS).contains(&unix) {
        return None;
    }
    Some(unix)
}

/// Decode little-endian UTF-16 bytes safely, replacing unpaired surrogates with U+FFFD.
pub(crate) fn decode_utf16le(bytes: &[u8]) -> String {
    let units = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .copied()
        .map(u16::from_le_bytes);
    char::decode_utf16(units)
        .map(|r| r.unwrap_or('\u{FFFD}'))
        .collect()
}

/// Preference rank for NTFS `$FILE_NAME` namespaces so human names beat 8.3 short names.
pub(crate) fn namespace_rank(ns: u8) -> u8 {
    match ns {
        NS_WIN32_AND_DOS => 4,
        NS_WIN32 => 3,
        NS_POSIX => 2,
        NS_DOS => 1,
        _ => 0,
    }
}
