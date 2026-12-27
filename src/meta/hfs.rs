//! HFS+ and HFSX volume metadata inspection and safe mount-free editing.
//!
//! Strictly follows Apple Technical Note TN1150 ("HFS Plus Volume Format"):
//! - Primary Volume Header at `volume_offset + 1024`; Alternate Volume Header at
//!   `volume_offset + volume_len - 1024` (both 512 bytes, big-endian).
//! - Unique 64-bit Volume ID sits in `finderInfo[6..8]` at offset `0x68` inside the Volume Header
//!   (NOT `0x1F8`, which is `startupFile.extents[7]`).
//! - Volume name is the root folder record (`parent_id == 1`, `folder_id == 2`) and its folder
//!   thread record (`parent_id == 2`, `REC_FOLDER_THREAD`) in the Catalog B-tree, stored in
//!   UTF-16BE NFD normalization.
//! - Refuses edits cleanly if rebuilding any B-tree node would overflow `node_size`.

use super::{EditPlan, FieldEdit, FsMetaInfo, Patch, format_serial64, parse_hex_u64, random_u64};

struct ModifiedNode {
    orig: Vec<u8>,
    recs: Vec<Vec<u8>>,
    label: &'static str,
}
use crate::error::{Error, Result};
use crate::fs_mac::{
    Media,
    hfs::{
        VolumeHeader,
        btree::{self, ForkReader},
        catalog, open_volume_header,
    },
    layout::hfs as L,
};
use std::collections::BTreeSet;
use unicode_normalization::UnicodeNormalization;

/// TN1150: `finderInfo[8]` starts at `0x50` (32 bytes); `finderInfo[6..8]` (`0x68..0x70`) holds
/// the 64-bit big-endian Volume ID used as the HFS+/HFSX volume UUID source.
const VH_FINDER_INFO_VOL_ID: usize = 0x68;
const BT_ATTR_VAR_INDEX_KEYS: u32 = 1 << 2;
const MAX_NAME_UNITS: usize = 255;

struct FnMedia<'a, F> {
    len: u64,
    read_at: &'a F,
}

impl<F: Fn(u64, &mut [u8]) -> Result<()>> Media for FnMedia<'_, F> {
    fn len(&self) -> u64 {
        self.len
    }
    fn read(&mut self, at: u64, out: &mut [u8]) -> Result<()> {
        (self.read_at)(at, out)
    }
    fn impaired(&self) -> bool {
        false
    }
}

fn be16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_be_bytes(*b.get(off..)?.first_chunk()?))
}
fn be32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_be_bytes(*b.get(off..)?.first_chunk()?))
}
fn be64(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_be_bytes(*b.get(off..)?.first_chunk()?))
}

fn encode_name_nfd(label: &str) -> Result<Vec<u16>> {
    if label.is_empty() {
        return Err(Error::Usage(
            "HFS+/HFSX volume name must not be empty".into(),
        ));
    }
    if label.contains(['\0', '/', ':']) {
        return Err(Error::Usage(format!(
            "HFS+/HFSX volume name '{label}' contains a forbidden character ('/', ':', or NUL)"
        )));
    }
    let nfd: String = label.nfd().collect();
    let units: Vec<u16> = nfd.encode_utf16().collect();
    if units.is_empty() || units.len() > MAX_NAME_UNITS {
        return Err(Error::Usage(format!(
            "HFS+/HFSX volume name '{label}' is {} UTF-16 code units after NFD (must be 1..={MAX_NAME_UNITS})",
            units.len()
        )));
    }
    Ok(units)
}

fn encode_utf16be(units: &[u16]) -> Vec<u8> {
    units.iter().flat_map(|u| u.to_be_bytes()).collect()
}

fn decode_utf16be_units(bytes: &[u8]) -> Vec<u16> {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_be_bytes(*c))
        .collect()
}

fn encode_catalog_key(
    parent_id: u32,
    name_units: &[u16],
    fixed_key_len: Option<u16>,
) -> Result<Vec<u8>> {
    let min_len = 6 + name_units.len() * 2;
    let key_len = match fixed_key_len {
        Some(max_len) => {
            if min_len > usize::from(max_len) {
                return Err(Error::Output(
                    "HFS_NODE_OVERFLOW: new volume name exceeds fixed B-tree index key size".into(),
                ));
            }
            usize::from(max_len)
        }
        None => min_len,
    };
    let mut k = vec![0u8; 2 + key_len];
    k[0..2].copy_from_slice(&(key_len as u16).to_be_bytes());
    k[2..6].copy_from_slice(&parent_id.to_be_bytes());
    k[6..8].copy_from_slice(&(name_units.len() as u16).to_be_bytes());
    let nb = encode_utf16be(name_units);
    k[8..8 + nb.len()].copy_from_slice(&nb);
    Ok(k)
}

fn parse_node_records(node: &[u8]) -> Result<Vec<Vec<u8>>> {
    let node_size = node.len();
    let count = usize::from(
        be16(node, L::BT_NODE_NUM_RECORDS)
            .ok_or_else(|| Error::Invalid("truncated HFS+ B-tree node".into()))?,
    );
    let table_start = node_size
        .checked_sub((count + 1) * 2)
        .ok_or_else(|| Error::Invalid("HFS+ B-tree offset table exceeds node size".into()))?;
    let mut offsets = Vec::with_capacity(count + 1);
    for i in 0..=count {
        let pos = node_size - (i + 1) * 2;
        let off = usize::from(
            be16(node, pos).ok_or_else(|| Error::Invalid("truncated HFS+ offset entry".into()))?,
        );
        if off < L::BT_NODE_DESC_SIZE || off > table_start {
            return Err(Error::Invalid(
                "HFS+ B-tree record offset out of bounds".into(),
            ));
        }
        if let Some(&prev) = offsets.last()
            && off < prev
        {
            return Err(Error::Invalid(
                "HFS+ B-tree record offsets not ascending".into(),
            ));
        }
        offsets.push(off);
    }
    let mut recs = Vec::with_capacity(count);
    for pair in offsets.windows(2) {
        recs.push(node[pair[0]..pair[1]].to_vec());
    }
    Ok(recs)
}

fn encode_node_records(orig_node: &[u8], records: &[Vec<u8>]) -> Result<Vec<u8>> {
    let node_size = orig_node.len();
    let count = records.len();
    let table_bytes = (count + 1) * 2;
    let body_bytes: usize = records.iter().map(Vec::len).sum();
    let free_off = L::BT_NODE_DESC_SIZE + body_bytes;
    if free_off + table_bytes > node_size {
        return Err(Error::Output(format!(
            "HFS_NODE_OVERFLOW: updated Catalog B-tree node ({} bytes needed) exceeds node size ({node_size} bytes)",
            free_off + table_bytes
        )));
    }
    let mut out = vec![0u8; node_size];
    out[..L::BT_NODE_DESC_SIZE].copy_from_slice(&orig_node[..L::BT_NODE_DESC_SIZE]);
    out[L::BT_NODE_NUM_RECORDS..L::BT_NODE_NUM_RECORDS + 2]
        .copy_from_slice(&(count as u16).to_be_bytes());
    let mut cursor = L::BT_NODE_DESC_SIZE;
    for (i, rec) in records.iter().enumerate() {
        let slot = node_size - (i + 1) * 2;
        out[slot..slot + 2].copy_from_slice(&(cursor as u16).to_be_bytes());
        out[cursor..cursor + rec.len()].copy_from_slice(rec);
        cursor += rec.len();
    }
    let free_slot = node_size - (count + 1) * 2;
    out[free_slot..free_slot + 2].copy_from_slice(&(cursor as u16).to_be_bytes());
    Ok(out)
}

fn parse_key_header(rec: &[u8]) -> Option<(u32, Vec<u16>, usize)> {
    let key_len = usize::from(be16(rec, 0)?);
    let data_off = 2usize.checked_add(key_len)?;
    if key_len < 6 || data_off > rec.len() {
        return None;
    }
    let parent_id = be32(rec, 2)?;
    let nlen = usize::from(be16(rec, 6)?);
    let name_end = 8usize.checked_add(nlen.checked_mul(2)?)?;
    if name_end > data_off {
        return None;
    }
    let units = decode_utf16be_units(&rec[8..name_end]);
    Some((parent_id, units, data_off))
}

fn map_fork_node_writes(
    fork: &ForkReader,
    vh: &VolumeHeader,
    node_idx: u32,
    node_bytes: &[u8],
    region_start: u64,
    label: &str,
) -> Result<Vec<Patch>> {
    let bs = u64::from(vh.block_size);
    let logical_off = u64::from(node_idx) * node_bytes.len() as u64;
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < node_bytes.len() {
        let cur = logical_off + pos as u64;
        let lbn = cur / bs;
        let in_blk = (cur % bs) as usize;
        let take = (node_bytes.len() - pos).min(vh.block_size as usize - in_blk);
        let pbn = fork
            .map_block(lbn)
            .ok_or_else(|| Error::Invalid("HFS+ Catalog B-tree node block unmapped".into()))?;
        let byte_off = vh.block_byte_offset(pbn).ok_or_else(|| {
            Error::Invalid("HFS+ Catalog B-tree physical block out of range".into())
        })?;
        out.push(Patch {
            offset: region_start + byte_off + in_blk as u64,
            bytes: node_bytes[pos..pos + take].to_vec(),
            label: label.to_owned(),
        });
        pos += take;
    }
    Ok(out)
}

fn read_vh_and_header(
    region_len: u64,
    read_at: &impl Fn(u64, &mut [u8]) -> Result<()>,
) -> Result<(VolumeHeader, [u8; L::VH_SIZE], Vec<String>)> {
    let mut warnings = Vec::new();
    let mut media = FnMedia {
        len: region_len,
        read_at,
    };
    let vh = open_volume_header(&mut media, &mut warnings)?;
    let mut raw = [0u8; L::VH_SIZE];
    read_at(vh.volume_offset + L::VH_OFFSET, &mut raw)?;
    Ok((vh, raw, warnings))
}

fn read_bt_header_info(
    fork: &ForkReader,
    vh: &VolumeHeader,
    region_len: u64,
    read_at: &impl Fn(u64, &mut [u8]) -> Result<()>,
) -> Result<(btree::BTreeHeader, u16, u16, bool)> {
    let mut media = FnMedia {
        len: region_len,
        read_at,
    };
    let hdr = btree::read_header(fork, &mut media, vh)?;
    let node0 = fork.read_at(&mut media, vh, 0, usize::from(hdr.node_size))?;
    let recs = parse_node_records(&node0)?;
    let rec0 = recs
        .first()
        .ok_or_else(|| Error::Invalid("HFS+ Catalog B-tree header node missing record 0".into()))?;
    let depth = be16(rec0, L::BT_HDR_TREE_DEPTH).unwrap_or(1);
    let max_key_len = be16(rec0, L::BT_HDR_MAX_KEY_LEN).unwrap_or(516);
    let attrs = be32(rec0, L::BT_HDR_ATTRIBUTES).unwrap_or(0);
    let var_index_keys = attrs & BT_ATTR_VAR_INDEX_KEYS != 0;
    Ok((hdr, depth, max_key_len, var_index_keys))
}

pub(crate) fn probe(region_len: u64, read_at: &impl Fn(u64, &mut [u8]) -> Result<()>) -> bool {
    let mut warnings = Vec::new();
    let mut media = FnMedia {
        len: region_len,
        read_at,
    };
    open_volume_header(&mut media, &mut warnings).is_ok()
}

pub(crate) fn inspect(
    region_len: u64,
    read_at: &impl Fn(u64, &mut [u8]) -> Result<()>,
) -> Result<FsMetaInfo> {
    let (vh, raw, mut warnings) = read_vh_and_header(region_len, read_at)?;
    let vol_id = be64(&raw, VH_FINDER_INFO_VOL_ID).unwrap_or(0);
    let mut media = FnMedia {
        len: region_len,
        read_at,
    };
    let ext_map = catalog::read_extents_tree(&mut media, &vh, &mut warnings).unwrap_or_default();
    let (cat_extents, _) =
        ext_map.resolve(L::CNID_CATALOG_FILE, L::FORK_TYPE_DATA, &vh.catalog_file);
    let fork = ForkReader::new(cat_extents, vh.catalog_file.logical_size, vh.block_size);
    let label = btree::read_header(&fork, &mut media, &vh)
        .ok()
        .and_then(|hdr| {
            let mut found = None;
            let _ = btree::walk_leaves(&fork, &hdr, &mut media, &vh, |rec| {
                if let Some(catalog::CatalogEntry::Folder(f)) = catalog::parse_catalog_record(rec)
                    && f.parent_id == L::CNID_ROOT_PARENT
                    && f.folder_id == L::CNID_ROOT_FOLDER
                {
                    found = Some(f.name);
                }
                Ok(())
            });
            found
        });
    let dirty = !vh.unmounted_cleanly;
    let dirty_reason = dirty.then(|| "kHFSVolumeUnmountedBit (bit 8) is cleared".into());

    Ok(FsMetaInfo {
        filesystem: vh.kind.name().into(),
        fs_version: Some(vh.version.to_string()),
        label,
        uuid: Some(format_serial64(vol_id)),
        uuid_kind: Some("finder_id64".into()),
        dirty: Some(dirty),
        dirty_reason,
        max_label_len: Some(MAX_NAME_UNITS),
        label_charset: Some("utf-16be-nfd (max 255)".into()),
        warnings,
        editable_fields: vec!["label".into(), "uuid".into(), "clear_dirty".into()],
    })
}

fn check_journal_clean(
    vh: &VolumeHeader,
    region_len: u64,
    read_at: &impl Fn(u64, &mut [u8]) -> Result<()>,
) -> Result<()> {
    if !vh.journaled {
        return Ok(());
    }
    if vh.journal_info_block == 0 {
        return Err(Error::Output(
            "DIRTY_FILESYSTEM: HFS+ journaled volume has invalid journalInfoBlock".into(),
        ));
    }
    let jib_off = vh.block_byte_offset(vh.journal_info_block).ok_or_else(|| {
        Error::Output("DIRTY_FILESYSTEM: HFS+ journalInfoBlock out of range".into())
    })?;
    let mut jib = vec![0u8; L::JIB_SIZE];
    read_at(jib_off, &mut jib)?;
    let flags = be32(&jib, L::JIB_FLAGS).unwrap_or(0);
    if flags & L::JIB_ON_OTHER_DEVICE != 0 {
        return Err(Error::Output(
            "DIRTY_FILESYSTEM: HFS+ journal resides on an external device".into(),
        ));
    }
    if flags & L::JIB_IN_FS == 0 || flags & L::JIB_NEED_INIT != 0 {
        return Ok(());
    }
    let j_off = vh
        .volume_offset
        .checked_add(be64(&jib, L::JIB_OFFSET).unwrap_or(0))
        .ok_or_else(|| Error::Output("DIRTY_FILESYSTEM: HFS+ journal offset overflow".into()))?;
    let j_size = be64(&jib, L::JIB_SIZE_FIELD).unwrap_or(0);
    if j_size < L::JHDR_MIN_SIZE as u64
        || j_off.saturating_add(L::JHDR_MIN_SIZE as u64) > region_len
    {
        return Err(Error::Output(
            "DIRTY_FILESYSTEM: HFS+ journal header is out of bounds".into(),
        ));
    }
    let mut jhdr = vec![0u8; L::JHDR_MIN_SIZE];
    read_at(j_off, &mut jhdr)?;
    let magic = be32(&jhdr, L::JHDR_MAGIC_OFF).unwrap_or(0);
    let endian = be32(&jhdr, L::JHDR_ENDIAN_OFF).unwrap_or(0);
    if magic != L::JHDR_MAGIC || endian != L::JHDR_ENDIAN_MAGIC {
        return Err(Error::Output(
            "DIRTY_FILESYSTEM: HFS+ journal header signature is invalid".into(),
        ));
    }
    let start = be64(&jhdr, L::JHDR_START_OFF).unwrap_or(0);
    let end = be64(&jhdr, L::JHDR_END_OFF).unwrap_or(1);
    if start != end {
        return Err(Error::Output(
            "DIRTY_FILESYSTEM: HFS+ journal has uncheckpointed transactions; run fsck_hfs first"
                .into(),
        ));
    }
    Ok(())
}

pub(crate) fn plan_edit(
    region_start: u64,
    region_len: u64,
    read_at: &impl Fn(u64, &mut [u8]) -> Result<()>,
    label: Option<&str>,
    uuid: Option<&str>,
    clear_dirty: bool,
) -> Result<EditPlan> {
    let (vh, mut primary_vh, mut warnings) = read_vh_and_header(region_len, read_at)?;
    let old_vol_id = be64(&primary_vh, VH_FINDER_INFO_VOL_ID).unwrap_or(0);
    let old_dirty = !vh.unmounted_cleanly;

    let new_vol_id = match uuid {
        Some(u) if u.eq_ignore_ascii_case("random") => Some(random_u64()),
        Some(u) => Some(parse_hex_u64(u)?),
        None => None,
    };
    let new_units = match label {
        Some(s) => Some(encode_name_nfd(s)?),
        None => None,
    };

    if clear_dirty {
        check_journal_clean(&vh, region_len, read_at)?;
    }

    let mut edits = Vec::new();
    let mut patches = Vec::new();

    if new_vol_id.is_some() || clear_dirty {
        if let Some(vid) = new_vol_id {
            primary_vh[VH_FINDER_INFO_VOL_ID..VH_FINDER_INFO_VOL_ID + 8]
                .copy_from_slice(&vid.to_be_bytes());
        }
        if clear_dirty {
            let attrs = be32(&primary_vh, L::VH_ATTRIBUTES).unwrap_or(0) | L::ATTR_UNMOUNTED;
            primary_vh[L::VH_ATTRIBUTES..L::VH_ATTRIBUTES + 4]
                .copy_from_slice(&attrs.to_be_bytes());
        }

        let mut vh_ranges = Vec::new();
        let prim_abs = region_start + vh.volume_offset + L::VH_OFFSET;
        let prim_lbl = "HFS+ primary Volume Header".to_owned();
        patches.push(Patch {
            offset: prim_abs,
            bytes: primary_vh.to_vec(),
            label: prim_lbl.clone(),
        });
        vh_ranges.push((prim_abs, L::VH_SIZE as u64, prim_lbl));

        if vh.volume_len >= L::ALT_VH_FROM_END + L::VH_OFFSET + L::VH_SIZE as u64 {
            let alt_rel = vh.volume_offset + vh.volume_len - L::ALT_VH_FROM_END;
            let mut alt_vh = [0u8; L::VH_SIZE];
            if read_at(alt_rel, &mut alt_vh).is_ok()
                && matches!(
                    be16(&alt_vh, L::VH_SIGNATURE),
                    Some(L::SIG_HFS_PLUS | L::SIG_HFSX)
                )
            {
                if let Some(vid) = new_vol_id {
                    alt_vh[VH_FINDER_INFO_VOL_ID..VH_FINDER_INFO_VOL_ID + 8]
                        .copy_from_slice(&vid.to_be_bytes());
                }
                if clear_dirty {
                    let attrs = be32(&alt_vh, L::VH_ATTRIBUTES).unwrap_or(0) | L::ATTR_UNMOUNTED;
                    alt_vh[L::VH_ATTRIBUTES..L::VH_ATTRIBUTES + 4]
                        .copy_from_slice(&attrs.to_be_bytes());
                }
                let alt_abs = region_start + alt_rel;
                let alt_lbl = "HFS+ alternate Volume Header".to_owned();
                patches.push(Patch {
                    offset: alt_abs,
                    bytes: alt_vh.to_vec(),
                    label: alt_lbl.clone(),
                });
                vh_ranges.push((alt_abs, L::VH_SIZE as u64, alt_lbl));
            } else {
                warnings
                    .push("Alternate HFS+ Volume Header not valid; updated primary only.".into());
            }
        }

        if let Some(vid) = new_vol_id {
            edits.push(FieldEdit {
                field: "uuid".into(),
                before: Some(format_serial64(old_vol_id)),
                after: Some(format_serial64(vid)),
                ranges: vh_ranges.clone(),
            });
        }
        if clear_dirty {
            edits.push(FieldEdit {
                field: "dirty".into(),
                before: Some(old_dirty.to_string()),
                after: Some("false".into()),
                ranges: vh_ranges,
            });
        }
    }

    if let Some(units) = new_units {
        let mut media = FnMedia {
            len: region_len,
            read_at,
        };
        let ext_map = catalog::read_extents_tree(&mut media, &vh, &mut warnings)?;
        let (cat_extents, complete) =
            ext_map.resolve(L::CNID_CATALOG_FILE, L::FORK_TYPE_DATA, &vh.catalog_file);
        if !complete || cat_extents.is_empty() {
            return Err(Error::Output(
                "HFS_CATALOG_INCOMPLETE: Catalog B-tree extents could not be resolved cleanly"
                    .into(),
            ));
        }
        let fork = ForkReader::new(cat_extents, vh.catalog_file.logical_size, vh.block_size);
        let (hdr, depth, max_key_len, var_index_keys) =
            read_bt_header_info(&fork, &vh, region_len, read_at)?;
        let node_size = usize::from(hdr.node_size);

        let mut old_label = None;
        let mut old_units = None;
        let mut modified_nodes: std::collections::BTreeMap<u32, ModifiedNode> =
            std::collections::BTreeMap::new();
        let mut found_folder = false;
        let mut found_thread = false;
        let mut visited = BTreeSet::new();
        let mut cur_leaf = hdr.first_leaf_node;

        while cur_leaf != 0 && cur_leaf < hdr.total_nodes && visited.insert(cur_leaf) {
            if visited.len() > 65_536 {
                return Err(Error::Invalid("HFS+ Catalog leaf walk exceeded cap".into()));
            }
            let raw = fork.read_at(
                &mut media,
                &vh,
                u64::from(cur_leaf) * node_size as u64,
                node_size,
            )?;
            let mut recs = parse_node_records(&raw)?;
            let mut dirty = false;
            for rec in &mut recs {
                let Some((parent_id, k_units, data_off)) = parse_key_header(rec) else {
                    continue;
                };
                let data = &rec[data_off..];
                let rec_type = be16(data, 0).unwrap_or(0);
                if parent_id == L::CNID_ROOT_PARENT
                    && rec_type == L::REC_FOLDER
                    && data.len() >= L::FOLDER_REC_SIZE
                    && be32(data, L::FOLDER_ID) == Some(L::CNID_ROOT_FOLDER)
                {
                    let (decoded, _) = btree::decode_utf16be(&encode_utf16be(&k_units));
                    old_label = Some(crate::fs_mac::normalize_mac_name(decoded));
                    old_units = Some(k_units);
                    let mut new_rec = encode_catalog_key(L::CNID_ROOT_PARENT, &units, None)?;
                    new_rec.extend_from_slice(data);
                    *rec = new_rec;
                    found_folder = true;
                    dirty = true;
                } else if parent_id == L::CNID_ROOT_FOLDER
                    && rec_type == L::REC_FOLDER_THREAD
                    && data.len() >= 10
                    && be32(data, 4) == Some(L::CNID_ROOT_PARENT)
                {
                    let mut new_rec = encode_catalog_key(L::CNID_ROOT_FOLDER, &[], None)?;
                    let nb = encode_utf16be(&units);
                    let mut new_data = vec![0u8; 10 + nb.len()];
                    new_data[0..2].copy_from_slice(&L::REC_FOLDER_THREAD.to_be_bytes());
                    new_data[4..8].copy_from_slice(&L::CNID_ROOT_PARENT.to_be_bytes());
                    new_data[8..10].copy_from_slice(&(units.len() as u16).to_be_bytes());
                    new_data[10..].copy_from_slice(&nb);
                    new_rec.extend_from_slice(&new_data);
                    *rec = new_rec;
                    found_thread = true;
                    dirty = true;
                }
            }
            if dirty {
                modified_nodes.insert(
                    cur_leaf,
                    ModifiedNode {
                        orig: raw.clone(),
                        recs,
                        label: "HFS+ Catalog B-tree leaf node",
                    },
                );
            }
            if found_folder && found_thread {
                break;
            }
            cur_leaf = be32(&raw, L::BT_NODE_FLINK).unwrap_or(0);
        }

        if !found_folder {
            return Err(Error::Invalid(
                "HFS+ Catalog B-tree missing root folder record (CNID 2)".into(),
            ));
        }
        if !found_thread {
            warnings.push(
                "HFS+ Catalog B-tree has no root folder thread record (CNID 2); updated root folder record only.".into(),
            );
        }

        // In multi-level trees, update index node keys referencing the old root folder name.
        if depth > 1
            && let Some(ref prev_units) = old_units
        {
            let fixed = (!var_index_keys).then_some(max_key_len);
            let mut cur_node = hdr.root_node;
            let mut seen_idx = BTreeSet::new();
            while cur_node != 0 && cur_node < hdr.total_nodes && seen_idx.insert(cur_node) {
                let raw = fork.read_at(
                    &mut media,
                    &vh,
                    u64::from(cur_node) * node_size as u64,
                    node_size,
                )?;
                let kind = raw[L::BT_NODE_KIND] as i8;
                if kind != L::BT_KIND_INDEX {
                    break;
                }
                let mut recs = parse_node_records(&raw)?;
                let mut next_child = None;
                let mut dirty = false;
                for rec in &mut recs {
                    let Some((parent_id, k_units, data_off)) = parse_key_header(rec) else {
                        continue;
                    };
                    if let Some(child_ptr) = be32(rec, data_off) {
                        if next_child.is_none() {
                            next_child = Some(child_ptr);
                        }
                        if parent_id == L::CNID_ROOT_PARENT && k_units == *prev_units {
                            let mut new_rec =
                                encode_catalog_key(L::CNID_ROOT_PARENT, &units, fixed)?;
                            new_rec.extend_from_slice(&rec[data_off..]);
                            *rec = new_rec;
                            dirty = true;
                        }
                    }
                }
                if dirty {
                    modified_nodes.insert(
                        cur_node,
                        ModifiedNode {
                            orig: raw,
                            recs,
                            label: "HFS+ Catalog B-tree index node",
                        },
                    );
                }
                match next_child {
                    Some(c) => cur_node = c,
                    None => break,
                }
            }
        }

        let mut lbl_ranges = Vec::new();
        for (node_idx, node) in modified_nodes {
            let encoded = encode_node_records(&node.orig, &node.recs)?;
            let node_patches =
                map_fork_node_writes(&fork, &vh, node_idx, &encoded, region_start, node.label)?;
            for p in node_patches {
                lbl_ranges.push((p.offset, p.bytes.len() as u64, p.label.clone()));
                patches.push(p);
            }
        }

        let display_new = label.map(str::to_owned);
        edits.push(FieldEdit {
            field: "label".into(),
            before: old_label,
            after: display_new,
            ranges: lbl_ranges,
        });
    }

    Ok((vh.kind.name().into(), edits, patches, warnings))
}
