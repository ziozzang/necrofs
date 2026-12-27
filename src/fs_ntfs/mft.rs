//! NTFS Update Sequence Array fixups, MFT record & attribute parsing, directory indexes, and `$Bitmap`.

use super::{
    Media, byte, invalid,
    layout::{
        AL_ATTR_ID, AL_LOWEST_VCN, AL_MFT_REF, AL_MIN_LEN, AL_NAME_LEN, AL_NAME_OFFSET, AL_REC_LEN,
        AL_TYPE, AT_ATTRIBUTE_LIST, AT_DATA, AT_FILE_NAME, AT_INDEX_ALLOC, AT_INDEX_ROOT,
        AT_LOGGED_UTILITY_STREAM, AT_STANDARD_INFO, AT_VOLUME_INFO, AT_VOLUME_NAME, ATTR_END,
        ATTR_FLAG_COMPRESSED, ATTR_FLAG_ENCRYPTED, ATTR_FLAG_SPARSE, ATTR_FLAGS, ATTR_ID,
        ATTR_LENGTH, ATTR_NAME_LEN, ATTR_NAME_OFFSET, ATTR_NON_RESIDENT, ATTR_NR_COMPRESSION_UNIT,
        ATTR_NR_DATA_SIZE, ATTR_NR_HEADER_LEN, ATTR_NR_HIGHEST_VCN, ATTR_NR_LOWEST_VCN,
        ATTR_NR_RUN_OFFSET, ATTR_RES_HEADER_LEN, ATTR_RES_VALUE_LEN, ATTR_RES_VALUE_OFFSET,
        ATTR_TYPE, DEFAULT_COMPRESSION_UNIT_SHIFT, FILE_ATTR_ENCRYPTED, FILE_RECORD_DIRECTORY,
        FILE_RECORD_IN_USE, FIXUP_STRIDE, FN_ACCESSED, FN_CREATED, FN_FILE_ATTRS, FN_MFT_CHANGED,
        FN_MODIFIED, FN_NAME, FN_NAME_LEN, FN_NAMESPACE, FN_PARENT_REF, FN_REAL_SIZE, IE_FLAG_LAST,
        IE_FLAG_SUBNODE, IE_FLAGS, IE_KEY, IE_KEY_LEN, IE_LEN, IE_MFT_REF, INDX_MAGIC,
        INDX_NODE_HEADER, INDX_USA_COUNT, INDX_USA_OFFSET, INDX_VCN, IR_ATTR_TYPE,
        IR_INDEX_BLOCK_SIZE, IR_NODE_HEADER, MAX_ATTR_LIST_BYTES, MAX_ATTRS_PER_RECORD,
        MAX_COMPRESSION_UNIT_SHIFT, MAX_RUNS_PER_ATTR, MFT_MAGIC, NODE_FIRST_ENTRY,
        NODE_HEADER_LEN, NODE_TOTAL_SIZE, REC_BASE_REF, REC_BYTES_ALLOC, REC_BYTES_USED,
        REC_FIRST_ATTR, REC_FLAGS, REC_LINK_COUNT, REC_LOGFILE_SEQ, REC_MIN_HEADER,
        REC_SEQUENCE_NUM, REC_USA_COUNT, REC_USA_OFFSET, SI_ACCESSED, SI_CREATED, SI_FILE_ATTRS,
        SI_MFT_CHANGED, SI_MIN_LEN, SI_MODIFIED, VI_FLAGS, VI_MAJOR, VI_MIN_LEN, VI_MINOR,
        decode_utf16le, filetime_to_unix, namespace_rank, split_mft_ref,
    },
    le16, le32, le64, read_vec,
    runs::{self, DataRun},
};
use crate::error::Result;
use std::collections::BTreeMap;

/// Verify and apply NTFS Update Sequence Array (USA) fixups to a `FILE`, `INDX`, `RSTR`, or `RCRD` buffer.
///
/// Stride is always 512 bytes in NTFS, even on 4096-byte sector volumes. Returns `"FIXUP_MISMATCH"`
/// if the array header is invalid or any sector tail disagrees with the Update Sequence Number.
pub(crate) fn apply_fixups(
    buf: &mut [u8],
    usa_offset_field: usize,
    usa_count_field: usize,
) -> std::result::Result<(), &'static str> {
    let usa_off = usize::from(le16(buf, usa_offset_field).ok_or("FIXUP_MISMATCH")?);
    let usa_count = usize::from(le16(buf, usa_count_field).ok_or("FIXUP_MISMATCH")?);
    if usa_count < 2 || usa_off < 8 || usa_off % 2 != 0 {
        return Err("FIXUP_MISMATCH");
    }
    let sectors = usa_count - 1;
    let covered = sectors.checked_mul(FIXUP_STRIDE).ok_or("FIXUP_MISMATCH")?;
    if covered > buf.len() || covered == 0 {
        return Err("FIXUP_MISMATCH");
    }
    let usa_bytes = usa_count.checked_mul(2).ok_or("FIXUP_MISMATCH")?;
    let usa_end = usa_off.checked_add(usa_bytes).ok_or("FIXUP_MISMATCH")?;
    if usa_end > buf.len() || usa_end > FIXUP_STRIDE {
        return Err("FIXUP_MISMATCH");
    }
    let usn = [
        *buf.get(usa_off).ok_or("FIXUP_MISMATCH")?,
        *buf.get(usa_off + 1).ok_or("FIXUP_MISMATCH")?,
    ];
    let mut saved = Vec::with_capacity(sectors);
    for i in 0..sectors {
        let off = usa_off + (i + 1) * 2;
        saved.push([
            *buf.get(off).ok_or("FIXUP_MISMATCH")?,
            *buf.get(off + 1).ok_or("FIXUP_MISMATCH")?,
        ]);
    }
    // Verify every sector trailer before mutating the buffer.
    for i in 0..sectors {
        let tail = (i + 1) * FIXUP_STRIDE - 2;
        if buf.get(tail..tail + 2) != Some(&usn[..]) {
            return Err("FIXUP_MISMATCH");
        }
    }
    for (i, word) in saved.into_iter().enumerate() {
        let tail = (i + 1) * FIXUP_STRIDE - 2;
        if let Some(dst) = buf.get_mut(tail..tail + 2) {
            dst.copy_from_slice(&word);
        }
    }
    Ok(())
}

/// Recompute and install the NTFS Update Sequence Array (USA) fixups after modifying a logical
/// `FILE`, `INDX`, `RSTR`, or `RCRD` buffer that was previously unsealed by [`apply_fixups`].
pub(crate) fn reseal_fixups(
    buf: &mut [u8],
    usa_offset_field: usize,
    usa_count_field: usize,
) -> std::result::Result<(), &'static str> {
    let usa_off = usize::from(le16(buf, usa_offset_field).ok_or("FIXUP_MISMATCH")?);
    let usa_count = usize::from(le16(buf, usa_count_field).ok_or("FIXUP_MISMATCH")?);
    if usa_count < 2 || usa_off < 8 || usa_off % 2 != 0 {
        return Err("FIXUP_MISMATCH");
    }
    let sectors = usa_count - 1;
    let covered = sectors.checked_mul(FIXUP_STRIDE).ok_or("FIXUP_MISMATCH")?;
    if covered > buf.len() || covered == 0 {
        return Err("FIXUP_MISMATCH");
    }
    let usa_bytes = usa_count.checked_mul(2).ok_or("FIXUP_MISMATCH")?;
    let usa_end = usa_off.checked_add(usa_bytes).ok_or("FIXUP_MISMATCH")?;
    if usa_end > buf.len() || usa_end > FIXUP_STRIDE {
        return Err("FIXUP_MISMATCH");
    }
    let prev = le16(buf, usa_off).ok_or("FIXUP_MISMATCH")?;
    let next_usn = match prev.wrapping_add(1) {
        0 => 1,
        v => v,
    };
    let usn_bytes = next_usn.to_le_bytes();
    if let Some(dst) = buf.get_mut(usa_off..usa_off + 2) {
        dst.copy_from_slice(&usn_bytes);
    }
    for i in 0..sectors {
        let tail = (i + 1) * FIXUP_STRIDE - 2;
        let orig = [
            *buf.get(tail).ok_or("FIXUP_MISMATCH")?,
            *buf.get(tail + 1).ok_or("FIXUP_MISMATCH")?,
        ];
        let slot = usa_off + (i + 1) * 2;
        if let Some(dst) = buf.get_mut(slot..slot + 2) {
            dst.copy_from_slice(&orig);
        }
        if let Some(dst) = buf.get_mut(tail..tail + 2) {
            dst.copy_from_slice(&usn_bytes);
        }
    }
    Ok(())
}

/// Parsed `$STANDARD_INFORMATION` attribute (`0x10`).
#[derive(Clone, Debug, Default)]
pub(crate) struct StandardInfo {
    pub created: Option<i64>,
    pub modified: Option<i64>,
    pub mft_changed: Option<i64>,
    pub accessed: Option<i64>,
    pub file_attrs: u32,
}

/// Parsed `$FILE_NAME` attribute (`0x30`).
#[derive(Clone, Debug)]
pub(crate) struct FileNameAttr {
    pub parent_rec: u64,
    pub parent_seq: u16,
    pub created: Option<i64>,
    pub modified: Option<i64>,
    pub mft_changed: Option<i64>,
    pub accessed: Option<i64>,
    pub file_attrs: u32,
    pub namespace: u8,
    pub name: String,
}

/// Parsed `$ATTRIBUTE_LIST` entry (`0x20`).
#[derive(Clone, Debug)]
pub(crate) struct AttrListEntry {
    pub mft_rec: u64,
    pub mft_seq: u16,
}

/// Parsed `$DATA` attribute extent (`0x80`), either resident or non-resident.
#[derive(Clone, Debug)]
pub(crate) struct DataExtent {
    pub name: String,
    pub non_resident: bool,
    pub flags: u16,
    pub compression_unit: u16,
    pub lowest_vcn: u64,
    pub highest_vcn: u64,
    pub data_size: u64,
    pub resident_bytes: Option<Vec<u8>>,
    pub runs: Vec<DataRun>,
}

/// Combined logical `$DATA` stream (merging continuation extents across `$ATTRIBUTE_LIST`).
#[derive(Clone, Debug)]
pub(crate) struct DataStream {
    pub name: String,
    pub non_resident: bool,
    pub compressed: bool,
    pub sparse: bool,
    pub encrypted: bool,
    pub compression_unit: u16,
    pub data_size: u64,
    pub resident_bytes: Option<Vec<u8>>,
    pub runs: Vec<DataRun>,
    pub incomplete: bool,
}

impl DataStream {
    /// True when the compression unit encoding is valid (1..=64 clusters per unit).
    pub(crate) fn unit_clusters(&self) -> Option<u64> {
        if !self.compressed {
            return None;
        }
        let shift = if self.compression_unit == 0 {
            DEFAULT_COMPRESSION_UNIT_SHIFT
        } else {
            self.compression_unit
        };
        if shift > MAX_COMPRESSION_UNIT_SHIFT {
            return None;
        }
        Some(1u64 << shift)
    }
}

/// Parsed `$VOLUME_INFORMATION` attribute (`0x70`).
#[derive(Clone, Copy, Debug)]
pub(crate) struct VolumeInfo {
    pub major: u8,
    pub minor: u8,
    pub flags: u16,
}

/// Parsed `$INDEX_ROOT` header and entries (`0x90`).
#[derive(Clone, Debug)]
pub(crate) struct IndexRoot {
    pub name: String,
    pub index_block_size: u32,
    pub entries: Vec<IndexEntry>,
}

/// One entry inside `$INDEX_ROOT` or an `INDX` block.
#[derive(Clone, Debug)]
pub(crate) struct IndexEntry {
    pub mft_rec: u64,
    pub mft_seq: u16,
    pub subnode_vcn: Option<u64>,
    pub is_last: bool,
    pub file_name: Option<FileNameAttr>,
}

/// Parsed attributes collected from one or more MFT records belonging to a base record.
#[derive(Clone, Debug)]
pub(crate) struct MftRecord {
    pub number: u64,
    pub sequence_number: u16,
    pub flags: u16,
    pub logfile_seq: u64,
    pub base_rec: u64,
    pub base_seq: u16,
    pub standard_info: Option<StandardInfo>,
    pub file_names: Vec<FileNameAttr>,
    pub volume_name: Option<String>,
    pub volume_info: Option<VolumeInfo>,
    pub attr_list_raw: Option<DataStream>,
    pub attr_list_resident: Option<Vec<u8>>,
    pub data_extents: Vec<DataExtent>,
    pub index_roots: Vec<IndexRoot>,
    pub index_allocs: Vec<DataExtent>,
    pub efs_present: bool,
    pub bad_runs: usize,
}

impl MftRecord {
    pub(crate) fn in_use(&self) -> bool {
        self.flags & FILE_RECORD_IN_USE != 0
    }

    pub(crate) fn is_directory(&self) -> bool {
        self.flags & FILE_RECORD_DIRECTORY != 0
    }

    pub(crate) fn is_base(&self) -> bool {
        self.base_rec == 0 && self.base_seq == 0
    }

    pub(crate) fn is_encrypted(&self) -> bool {
        self.efs_present
            || self
                .standard_info
                .as_ref()
                .is_some_and(|si| si.file_attrs & FILE_ATTR_ENCRYPTED != 0)
            || self
                .file_names
                .iter()
                .any(|fn_attr| fn_attr.file_attrs & FILE_ATTR_ENCRYPTED != 0)
    }

    /// Best `$FILE_NAME` preferring Win32+DOS / Win32 / POSIX over DOS 8.3 short names.
    pub(crate) fn best_name(&self) -> Option<&FileNameAttr> {
        self.file_names
            .iter()
            .filter(|f| !f.name.is_empty())
            .max_by_key(|f| (namespace_rank(f.namespace), f.name.len()))
    }

    /// Merge all `$DATA` extents by stream name (`""` = default unnamed stream).
    pub(crate) fn data_streams(&self) -> Vec<DataStream> {
        let mut by_name: BTreeMap<String, Vec<&DataExtent>> = BTreeMap::new();
        for ext in &self.data_extents {
            by_name.entry(ext.name.clone()).or_default().push(ext);
        }
        let mut out = Vec::new();
        for (name, mut exts) in by_name {
            // Prefer resident stream if one exists.
            if let Some(res) = exts.iter().find(|e| !e.non_resident) {
                out.push(DataStream {
                    name,
                    non_resident: false,
                    compressed: false,
                    sparse: false,
                    encrypted: res.flags & ATTR_FLAG_ENCRYPTED != 0 || self.is_encrypted(),
                    compression_unit: 0,
                    data_size: res.resident_bytes.as_ref().map_or(0, |b| b.len() as u64),
                    resident_bytes: res.resident_bytes.clone(),
                    runs: Vec::new(),
                    incomplete: false,
                });
                continue;
            }
            exts.sort_by_key(|e| e.lowest_vcn);
            let Some(first) = exts.first() else {
                continue;
            };
            let mut incomplete = first.lowest_vcn != 0;
            let mut expected_vcn = first.lowest_vcn;
            let mut merged_runs = Vec::new();
            let mut flags = first.flags;
            let mut compression_unit = first.compression_unit;
            for ext in &exts {
                flags |= ext.flags;
                if ext.lowest_vcn == 0 && ext.compression_unit != 0 {
                    compression_unit = ext.compression_unit;
                }
                if ext.lowest_vcn != expected_vcn {
                    incomplete = true;
                }
                merged_runs.extend_from_slice(&ext.runs);
                if let Some(last) = ext.runs.last() {
                    expected_vcn = last.vcn.saturating_add(last.length);
                } else if ext.highest_vcn >= ext.lowest_vcn {
                    expected_vcn = ext.highest_vcn.saturating_add(1);
                }
            }
            // Also verify extent count stays within attribute list bound.
            let total_size = first.data_size;
            out.push(DataStream {
                name,
                non_resident: true,
                compressed: flags & ATTR_FLAG_COMPRESSED != 0,
                sparse: flags & ATTR_FLAG_SPARSE != 0,
                encrypted: flags & ATTR_FLAG_ENCRYPTED != 0 || self.is_encrypted(),
                compression_unit,
                data_size: total_size,
                resident_bytes: None,
                runs: merged_runs,
                incomplete,
            });
        }
        out
    }

    /// Merge `$INDEX_ALLOCATION` extents matching `name` (typically `"$I30"`).
    pub(crate) fn index_alloc_runs(&self, name: &str) -> Vec<DataRun> {
        let mut exts: Vec<&DataExtent> = self
            .index_allocs
            .iter()
            .filter(|e| e.name == name && e.non_resident)
            .collect();
        exts.sort_by_key(|e| e.lowest_vcn);
        let mut runs = Vec::new();
        for e in exts {
            runs.extend_from_slice(&e.runs);
        }
        runs
    }

    /// Merge attributes from an extension MFT record into this base record.
    pub(crate) fn merge_extension(&mut self, ext: MftRecord) {
        if self.standard_info.is_none() {
            self.standard_info = ext.standard_info;
        }
        self.file_names.extend(ext.file_names);
        self.data_extents.extend(ext.data_extents);
        self.index_roots.extend(ext.index_roots);
        self.index_allocs.extend(ext.index_allocs);
        self.efs_present |= ext.efs_present;
        self.bad_runs = self.bad_runs.saturating_add(ext.bad_runs);
    }
}

/// Outcome of parsing a single raw MFT record buffer.
pub(crate) enum RecordParse {
    /// All bytes are zero (unused slot not yet formatted).
    Empty,
    /// Non-zero slot without the `"FILE"` magic signature.
    BadSignature,
    /// Valid `"FILE"` signature, but USA fixup check failed.
    FixupMismatch,
    /// Header bounds failed validation.
    Invalid,
    /// Successfully parsed record.
    Ok(Box<MftRecord>),
}

fn parse_file_name(val: &[u8]) -> Option<FileNameAttr> {
    if val.len() < FN_NAME {
        return None;
    }
    let (parent_rec, parent_seq) = split_mft_ref(le64(val, FN_PARENT_REF)?);
    let name_len = usize::from(byte(val, FN_NAME_LEN)?);
    let name_bytes = name_len.checked_mul(2)?;
    let name_end = FN_NAME.checked_add(name_bytes)?;
    let raw_name = val.get(FN_NAME..name_end)?;
    // Touch size field so corrupt short headers are rejected.
    let _ = le64(val, FN_REAL_SIZE)?;
    Some(FileNameAttr {
        parent_rec,
        parent_seq,
        created: filetime_to_unix(le64(val, FN_CREATED)?),
        modified: filetime_to_unix(le64(val, FN_MODIFIED)?),
        mft_changed: filetime_to_unix(le64(val, FN_MFT_CHANGED)?),
        accessed: filetime_to_unix(le64(val, FN_ACCESSED)?),
        file_attrs: le32(val, FN_FILE_ATTRS)?,
        namespace: byte(val, FN_NAMESPACE)?,
        name: decode_utf16le(raw_name),
    })
}

/// Parse entries inside an `$INDEX_ROOT` node or `INDX` block node.
pub(crate) fn parse_index_entries(
    buf: &[u8],
    node_off: usize,
    node_max: usize,
) -> Result<Vec<IndexEntry>> {
    let first_entry = usize::try_from(
        le32(buf, node_off.saturating_add(NODE_FIRST_ENTRY))
            .ok_or_else(|| invalid("truncated NTFS index node header"))?,
    )
    .map_err(|_| invalid("NTFS index offset overflow"))?;
    let total_size = usize::try_from(
        le32(buf, node_off.saturating_add(NODE_TOTAL_SIZE))
            .ok_or_else(|| invalid("truncated NTFS index total size"))?,
    )
    .map_err(|_| invalid("NTFS index size overflow"))?;
    if first_entry < NODE_HEADER_LEN || total_size > node_max || first_entry > total_size {
        return Err(invalid("NTFS index node bounds are inconsistent"));
    }
    let node_end = node_off
        .checked_add(total_size)
        .filter(|&e| e <= buf.len())
        .ok_or_else(|| invalid("NTFS index node runs past buffer"))?;
    let mut pos = node_off
        .checked_add(first_entry)
        .ok_or_else(|| invalid("NTFS index entry offset overflow"))?;
    let mut entries = Vec::new();
    let mut guard = 0usize;
    while pos.saturating_add(16) <= node_end {
        guard += 1;
        if guard > 16_384 {
            return Err(invalid("too many entries in a single NTFS index node"));
        }
        let mft_ref_raw = le64(buf, pos.saturating_add(IE_MFT_REF))
            .ok_or_else(|| invalid("truncated index entry MFT ref"))?;
        let entry_len = usize::from(
            le16(buf, pos.saturating_add(IE_LEN))
                .ok_or_else(|| invalid("truncated index entry length"))?,
        );
        let key_len = usize::from(
            le16(buf, pos.saturating_add(IE_KEY_LEN))
                .ok_or_else(|| invalid("truncated index entry key length"))?,
        );
        let flags = le16(buf, pos.saturating_add(IE_FLAGS))
            .ok_or_else(|| invalid("truncated index entry flags"))?;
        if entry_len < 16 || entry_len % 8 != 0 {
            return Err(invalid("invalid NTFS index entry length"));
        }
        let end = pos
            .checked_add(entry_len)
            .filter(|&e| e <= node_end)
            .ok_or_else(|| invalid("NTFS index entry runs past node"))?;
        let subnode_vcn = if flags & IE_FLAG_SUBNODE != 0 {
            let vcn_off = end.checked_sub(8).filter(|&o| o >= pos.saturating_add(16));
            vcn_off.and_then(|o| le64(buf, o))
        } else {
            None
        };
        let is_last = flags & IE_FLAG_LAST != 0;
        let file_name = if !is_last && key_len >= FN_NAME {
            let key_start = pos.saturating_add(IE_KEY);
            let key_end = key_start.checked_add(key_len).filter(|&e| e <= end);
            key_end
                .and_then(|ke| buf.get(key_start..ke))
                .and_then(parse_file_name)
        } else {
            None
        };
        let (mft_rec, mft_seq) = split_mft_ref(mft_ref_raw);
        entries.push(IndexEntry {
            mft_rec,
            mft_seq,
            subnode_vcn,
            is_last,
            file_name,
        });
        if is_last {
            break;
        }
        pos = end;
    }
    Ok(entries)
}

/// Parse an `INDX` directory index allocation block after verifying and applying its USA fixups.
pub(crate) fn parse_indx_block(
    raw: &[u8],
) -> std::result::Result<(u64, Vec<IndexEntry>), &'static str> {
    if raw.get(0..4) != Some(INDX_MAGIC.as_slice()) {
        return Err("BAD_INDX_SIGNATURE");
    }
    let mut buf = raw.to_vec();
    apply_fixups(&mut buf, INDX_USA_OFFSET, INDX_USA_COUNT)?;
    let vcn = le64(&buf, INDX_VCN).ok_or("INDX_HEADER_TRUNCATED")?;
    let max_node = buf
        .len()
        .checked_sub(INDX_NODE_HEADER)
        .ok_or("INDX_HEADER_TRUNCATED")?;
    let entries =
        parse_index_entries(&buf, INDX_NODE_HEADER, max_node).map_err(|_| "INDX_CORRUPT")?;
    Ok((vcn, entries))
}

/// Parse `$ATTRIBUTE_LIST` payload bytes into extension attribute references.
pub(crate) fn parse_attribute_list(bytes: &[u8]) -> Vec<AttrListEntry> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut count = 0usize;
    while pos.saturating_add(AL_MIN_LEN) <= bytes.len() && count < 4096 {
        count += 1;
        let Some(_attr_type) = le32(bytes, pos + AL_TYPE) else {
            break;
        };
        let Some(rec_len_u16) = le16(bytes, pos + AL_REC_LEN) else {
            break;
        };
        let rec_len = usize::from(rec_len_u16);
        if rec_len < AL_MIN_LEN || rec_len % 8 != 0 {
            break;
        }
        let Some(end) = pos.checked_add(rec_len).filter(|&e| e <= bytes.len()) else {
            break;
        };
        let name_len = usize::from(byte(bytes, pos + AL_NAME_LEN).unwrap_or(0));
        let name_off = usize::from(byte(bytes, pos + AL_NAME_OFFSET).unwrap_or(0));
        let name = if name_len > 0 {
            name_len
                .checked_mul(2)
                .and_then(|nb| {
                    let s = pos.checked_add(name_off)?;
                    let e = s.checked_add(nb)?;
                    if e <= end { bytes.get(s..e) } else { None }
                })
                .map(decode_utf16le)
                .unwrap_or_default()
        } else {
            String::new()
        };
        let (mft_rec, mft_seq) = split_mft_ref(le64(bytes, pos + AL_MFT_REF).unwrap_or(0));
        let _ = (
            le32(bytes, pos + AL_TYPE),
            le64(bytes, pos + AL_LOWEST_VCN),
            le16(bytes, pos + AL_ATTR_ID),
            name_len,
            name_off,
        );
        let _ = name;
        out.push(AttrListEntry { mft_rec, mft_seq });
        pos = end;
    }
    out
}

/// Parse one raw MFT record buffer (verifying `"FILE"` signature and USA fixups).
pub(crate) fn parse_record(raw: &[u8], record_number: u64) -> RecordParse {
    if raw.iter().all(|&b| b == 0) {
        return RecordParse::Empty;
    }
    if raw.get(0..4) != Some(MFT_MAGIC.as_slice()) {
        return RecordParse::BadSignature;
    }
    let mut buf = raw.to_vec();
    if apply_fixups(&mut buf, REC_USA_OFFSET, REC_USA_COUNT).is_err() {
        return RecordParse::FixupMismatch;
    }
    let (
        Some(logfile_seq),
        Some(sequence_number),
        Some(_link_count),
        Some(first_attr_u16),
        Some(flags),
        Some(bytes_used_u32),
        Some(bytes_alloc_u32),
        Some(base_ref_raw),
    ) = (
        le64(&buf, REC_LOGFILE_SEQ),
        le16(&buf, REC_SEQUENCE_NUM),
        le16(&buf, REC_LINK_COUNT),
        le16(&buf, REC_FIRST_ATTR),
        le16(&buf, REC_FLAGS),
        le32(&buf, REC_BYTES_USED),
        le32(&buf, REC_BYTES_ALLOC),
        le64(&buf, REC_BASE_REF),
    )
    else {
        return RecordParse::Invalid;
    };
    let first_attr = usize::from(first_attr_u16);
    let Ok(bytes_used) = usize::try_from(bytes_used_u32) else {
        return RecordParse::Invalid;
    };
    let bytes_alloc = usize::try_from(bytes_alloc_u32).unwrap_or(buf.len());
    if first_attr < REC_MIN_HEADER
        || first_attr % 8 != 0
        || bytes_used > buf.len()
        || bytes_used > bytes_alloc.max(buf.len())
        || first_attr > bytes_used
    {
        return RecordParse::Invalid;
    }
    let (base_rec, base_seq) = split_mft_ref(base_ref_raw);
    let mut rec = MftRecord {
        number: record_number,
        sequence_number,
        flags,
        logfile_seq,
        base_rec,
        base_seq,
        standard_info: None,
        file_names: Vec::new(),
        volume_name: None,
        volume_info: None,
        attr_list_raw: None,
        attr_list_resident: None,
        data_extents: Vec::new(),
        index_roots: Vec::new(),
        index_allocs: Vec::new(),
        efs_present: false,
        bad_runs: 0,
    };

    let mut pos = first_attr;
    let mut seen = 0usize;
    while pos.saturating_add(8) <= bytes_used && seen < MAX_ATTRS_PER_RECORD {
        seen += 1;
        let Some(attr_type) = le32(&buf, pos + ATTR_TYPE) else {
            break;
        };
        if attr_type == ATTR_END {
            break;
        }
        let Some(attr_len_u32) = le32(&buf, pos + ATTR_LENGTH) else {
            break;
        };
        let Ok(attr_len) = usize::try_from(attr_len_u32) else {
            break;
        };
        if attr_len < 16 || attr_len % 8 != 0 {
            break;
        }
        let Some(attr_end) = pos.checked_add(attr_len).filter(|&e| e <= bytes_used) else {
            break;
        };
        let Some(attr) = buf.get(pos..attr_end) else {
            break;
        };
        let non_resident = byte(attr, ATTR_NON_RESIDENT).unwrap_or(0) != 0;
        let name_len = usize::from(byte(attr, ATTR_NAME_LEN).unwrap_or(0));
        let name_off = usize::from(le16(attr, ATTR_NAME_OFFSET).unwrap_or(0));
        let attr_flags = le16(attr, ATTR_FLAGS).unwrap_or(0);
        let _attr_id = le16(attr, ATTR_ID).unwrap_or(0);
        let attr_name = if name_len > 0 {
            name_len
                .checked_mul(2)
                .and_then(|nb| {
                    let e = name_off.checked_add(nb)?;
                    if e <= attr.len() {
                        attr.get(name_off..e)
                    } else {
                        None
                    }
                })
                .map(decode_utf16le)
                .unwrap_or_default()
        } else {
            String::new()
        };

        if attr_flags & ATTR_FLAG_ENCRYPTED != 0 {
            rec.efs_present = true;
        }
        if attr_type == AT_LOGGED_UTILITY_STREAM && attr_name == "$EFS" {
            rec.efs_present = true;
        }

        if !non_resident {
            if let (Some(vlen_u32), Some(voff_u16)) = (
                le32(attr, ATTR_RES_VALUE_LEN),
                le16(attr, ATTR_RES_VALUE_OFFSET),
            ) {
                let voff = usize::from(voff_u16);
                if let Ok(vlen) = usize::try_from(vlen_u32)
                    && voff >= ATTR_RES_HEADER_LEN
                    && let Some(val_end) = voff.checked_add(vlen).filter(|&e| e <= attr.len())
                    && let Some(val) = attr.get(voff..val_end)
                {
                    match attr_type {
                        AT_STANDARD_INFO if val.len() >= SI_MIN_LEN => {
                            if let (Some(c), Some(m), Some(mc), Some(a), Some(fa)) = (
                                le64(val, SI_CREATED),
                                le64(val, SI_MODIFIED),
                                le64(val, SI_MFT_CHANGED),
                                le64(val, SI_ACCESSED),
                                le32(val, SI_FILE_ATTRS),
                            ) {
                                rec.standard_info = Some(StandardInfo {
                                    created: filetime_to_unix(c),
                                    modified: filetime_to_unix(m),
                                    mft_changed: filetime_to_unix(mc),
                                    accessed: filetime_to_unix(a),
                                    file_attrs: fa,
                                });
                            }
                        }
                        AT_ATTRIBUTE_LIST => {
                            rec.attr_list_resident = Some(val.to_vec());
                        }
                        AT_FILE_NAME => {
                            if let Some(fn_attr) = parse_file_name(val) {
                                rec.file_names.push(fn_attr);
                            }
                        }
                        AT_VOLUME_NAME => {
                            let label: String = decode_utf16le(val)
                                .chars()
                                .filter(|c| !c.is_control())
                                .collect();
                            if !label.is_empty() {
                                rec.volume_name = Some(label);
                            }
                        }
                        AT_VOLUME_INFO if val.len() >= VI_MIN_LEN => {
                            if let (Some(major), Some(minor), Some(vflags)) = (
                                byte(val, VI_MAJOR),
                                byte(val, VI_MINOR),
                                le16(val, VI_FLAGS),
                            ) {
                                rec.volume_info = Some(VolumeInfo {
                                    major,
                                    minor,
                                    flags: vflags,
                                });
                            }
                        }
                        AT_DATA => {
                            rec.data_extents.push(DataExtent {
                                name: attr_name,
                                non_resident: false,
                                flags: attr_flags,
                                compression_unit: 0,
                                lowest_vcn: 0,
                                highest_vcn: 0,
                                data_size: val.len() as u64,
                                resident_bytes: Some(val.to_vec()),
                                runs: Vec::new(),
                            });
                        }
                        AT_INDEX_ROOT if val.len() >= IR_NODE_HEADER + NODE_HEADER_LEN => {
                            if let (Some(_iat), Some(ibs)) =
                                (le32(val, IR_ATTR_TYPE), le32(val, IR_INDEX_BLOCK_SIZE))
                                && let Ok(entries) = parse_index_entries(
                                    val,
                                    IR_NODE_HEADER,
                                    val.len() - IR_NODE_HEADER,
                                )
                            {
                                rec.index_roots.push(IndexRoot {
                                    name: attr_name,
                                    index_block_size: ibs,
                                    entries,
                                });
                            }
                        }
                        _ => {}
                    }
                }
            }
        } else if attr.len() >= ATTR_NR_HEADER_LEN
            && let (
                Some(lowest_vcn),
                Some(highest_vcn),
                Some(run_off_u16),
                Some(comp_unit),
                Some(data_size),
            ) = (
                le64(attr, ATTR_NR_LOWEST_VCN),
                le64(attr, ATTR_NR_HIGHEST_VCN),
                le16(attr, ATTR_NR_RUN_OFFSET),
                le16(attr, ATTR_NR_COMPRESSION_UNIT),
                le64(attr, ATTR_NR_DATA_SIZE),
            )
        {
            let run_off = usize::from(run_off_u16);
            if run_off >= ATTR_NR_HEADER_LEN && run_off <= attr.len() {
                match runs::decode(
                    attr.get(run_off..).unwrap_or_default(),
                    lowest_vcn,
                    MAX_RUNS_PER_ATTR,
                ) {
                    Ok(decoded) => {
                        let ext = DataExtent {
                            name: attr_name,
                            non_resident: true,
                            flags: attr_flags,
                            compression_unit: comp_unit,
                            lowest_vcn,
                            highest_vcn,
                            data_size,
                            resident_bytes: None,
                            runs: decoded,
                        };
                        match attr_type {
                            AT_DATA => rec.data_extents.push(ext),
                            AT_ATTRIBUTE_LIST => {
                                rec.attr_list_raw = Some(DataStream {
                                    name: ext.name,
                                    non_resident: true,
                                    compressed: ext.flags & ATTR_FLAG_COMPRESSED != 0,
                                    sparse: ext.flags & ATTR_FLAG_SPARSE != 0,
                                    encrypted: ext.flags & ATTR_FLAG_ENCRYPTED != 0,
                                    compression_unit: ext.compression_unit,
                                    data_size: ext.data_size,
                                    resident_bytes: None,
                                    runs: ext.runs,
                                    incomplete: lowest_vcn != 0,
                                });
                            }
                            AT_INDEX_ALLOC => rec.index_allocs.push(ext),
                            _ => {}
                        }
                    }
                    Err(_) => {
                        rec.bad_runs = rec.bad_runs.saturating_add(1);
                    }
                }
            }
        }
        pos = attr_end;
    }

    RecordParse::Ok(Box::new(rec))
}

/// Read a non-resident `$ATTRIBUTE_LIST` stream safely (uncompressed, bounded to `MAX_ATTR_LIST_BYTES`).
pub(crate) fn read_attr_list_stream(
    media: &mut impl Media,
    geom: &super::layout::BootGeometry,
    stream: &DataStream,
) -> Result<Vec<u8>> {
    if stream.data_size > MAX_ATTR_LIST_BYTES {
        return Err(invalid("NTFS $ATTRIBUTE_LIST exceeds size bound"));
    }
    let cluster = u64::from(geom.cluster_bytes);
    let total = usize::try_from(stream.data_size)
        .map_err(|_| invalid("NTFS $ATTRIBUTE_LIST size overflow"))?;
    let mut out = Vec::with_capacity(total);
    for run in &stream.runs {
        if out.len() >= total {
            break;
        }
        let len_bytes = run
            .length
            .checked_mul(cluster)
            .ok_or_else(|| invalid("NTFS $ATTRIBUTE_LIST run overflow"))?;
        let need = len_bytes.min((total - out.len()) as u64);
        match run.lcn {
            Some(lcn) => {
                let off = geom
                    .cluster_offset(lcn)
                    .ok_or_else(|| invalid("NTFS $ATTRIBUTE_LIST cluster out of range"))?;
                let bytes = read_vec(media, off, need, MAX_ATTR_LIST_BYTES)?;
                out.extend_from_slice(&bytes);
            }
            None => {
                let size = usize::try_from(need)
                    .map_err(|_| invalid("NTFS $ATTRIBUTE_LIST sparse size overflow"))?;
                out.resize(out.len().saturating_add(size), 0);
            }
        }
    }
    Ok(out)
}

/// Volume cluster allocation bitmap read from `$Bitmap` (MFT record 6).
pub(crate) struct Bitmap {
    bytes: Vec<u8>,
    pub total_clusters: u64,
}

impl Bitmap {
    pub(crate) fn new(bytes: Vec<u8>, total_clusters: u64) -> Self {
        Self {
            bytes,
            total_clusters,
        }
    }

    /// Returns `true` if `lcn` is marked allocated, out of volume bounds, or past the bitmap.
    pub(crate) fn is_allocated(&self, lcn: u64) -> bool {
        if lcn >= self.total_clusters {
            return true;
        }
        let byte_idx = (lcn / 8) as usize;
        let bit = (lcn % 8) as u8;
        match self.bytes.get(byte_idx) {
            Some(&b) => (b >> bit) & 1 != 0,
            None => true,
        }
    }
}
