//! HFS+ / HFSX Catalog B-tree and Extents Overflow B-tree record parsers (Apple TN1150).
use super::{
    ForkData, VolumeHeader,
    btree::{self, BTreeHeader, ForkReader},
};
use crate::error::Result;
use crate::fs_mac::{Media, be16, be32, hfs_time_to_unix, invalid, layout::hfs as L};
use std::collections::{BTreeMap, BTreeSet};

/// Parsed `HFSPlusCatalogFolder` record.
#[derive(Clone, Debug)]
pub(crate) struct FolderRecord {
    pub parent_id: u32,
    pub name: String,
    pub folder_id: u32,
}

/// Parsed `HFSPlusCatalogFile` record.
#[derive(Clone, Debug)]
pub(crate) struct FileRecord {
    pub parent_id: u32,
    pub name: String,
    pub file_id: u32,
    pub create_date: u32,
    pub mod_date: u32,
    pub attr_mod_date: u32,
    pub access_date: u32,
    pub owner_id: u32,
    /// `permissions.special` — holds `iNodeNum` for hard link proxy records.
    pub special: u32,
    pub user_type: [u8; 4],
    pub user_creator: [u8; 4],
    pub data_fork: ForkData,
    pub resource_fork: ForkData,
}

impl FileRecord {
    /// True when this record is an HFS+ file hard link pointing to `HFS+ Private Data/iNode<N>`.
    pub(crate) fn is_hard_link(&self) -> bool {
        &self.user_type == L::HARD_LINK_TYPE
            && &self.user_creator == L::HARD_LINK_CREATOR
            && self.special != 0
    }

    /// Creation time as Unix seconds (if nonzero).
    pub(crate) fn crtime_unix(&self) -> Option<i64> {
        hfs_time_to_unix(self.create_date)
    }

    /// Modification time as Unix seconds (if nonzero).
    pub(crate) fn mtime_unix(&self) -> Option<i64> {
        hfs_time_to_unix(self.mod_date)
    }

    /// Attribute modification (change) time as Unix seconds (if nonzero).
    pub(crate) fn ctime_unix(&self) -> Option<i64> {
        hfs_time_to_unix(self.attr_mod_date)
    }

    /// Access time as Unix seconds (if nonzero).
    pub(crate) fn atime_unix(&self) -> Option<i64> {
        hfs_time_to_unix(self.access_date)
    }
}

/// A parsed Catalog B-tree leaf record.
#[derive(Clone, Debug)]
pub(crate) enum CatalogEntry {
    Folder(FolderRecord),
    File(FileRecord),
    Thread {
        #[allow(dead_code)]
        is_file: bool,
        #[allow(dead_code)]
        cnid: u32,
        #[allow(dead_code)]
        parent_id: u32,
        #[allow(dead_code)]
        name: String,
    },
}

/// Key for an Extents Overflow entry: `(file_id, fork_type, start_block)`.
pub(crate) type ExtentKey = (u32, u8, u32);

/// Parsed Extents Overflow records mapping `(file_id, fork_type, start_block)` to 8 extents.
#[derive(Clone, Debug, Default)]
pub(crate) struct ExtentsMap {
    pub records: BTreeMap<ExtentKey, [(u32, u32); L::FORK_INLINE_EXTENT_COUNT]>,
}

impl ExtentsMap {
    /// Resolve all extents for `fork` belonging to `file_id` and `fork_type`.
    /// Returns `(extents, complete)`.
    pub(crate) fn resolve(
        &self,
        file_id: u32,
        fork_type: u8,
        fork: &ForkData,
    ) -> (Vec<(u32, u32)>, bool) {
        let mut out = Vec::new();
        let mut mapped_blocks = 0u64;
        let target_blocks = u64::from(fork.total_blocks);

        let push_record = |out: &mut Vec<(u32, u32)>,
                           mapped: &mut u64,
                           recs: &[(u32, u32); L::FORK_INLINE_EXTENT_COUNT]|
         -> bool {
            for &(start, count) in recs {
                if count == 0 {
                    continue;
                }
                if out.len() >= L::MAX_EXTENTS_PER_FORK {
                    return false;
                }
                out.push((start, count));
                *mapped = mapped.saturating_add(u64::from(count));
            }
            true
        };

        if !push_record(&mut out, &mut mapped_blocks, &fork.extents) {
            return (out, false);
        }
        let mut seen = BTreeSet::new();
        while mapped_blocks < target_blocks {
            let Ok(start_blk) = u32::try_from(mapped_blocks) else {
                break;
            };
            if !seen.insert(start_blk) {
                break;
            }
            let Some(ext) = self.records.get(&(file_id, fork_type, start_blk)) else {
                break;
            };
            let prev = mapped_blocks;
            if !push_record(&mut out, &mut mapped_blocks, ext) || mapped_blocks == prev {
                break;
            }
        }
        (out, mapped_blocks >= target_blocks)
    }

    /// Merge overflow records from another map without overwriting existing keys.
    pub(crate) fn merge_fallback(&mut self, other: &ExtentsMap) {
        for (&k, &v) in &other.records {
            self.records.entry(k).or_insert(v);
        }
    }
}

/// Parse one HFS+/HFSX Catalog B-tree leaf record. Returns `None` for unrecognized/corrupt records.
pub(crate) fn parse_catalog_record(rec: &[u8]) -> Option<CatalogEntry> {
    let key_len = usize::from(be16(rec, 0)?);
    let data_off = 2usize.checked_add(key_len)?;
    if key_len < 6 || data_off > rec.len() {
        return None;
    }
    let parent_id = be32(rec, 2)?;
    let name_units = usize::from(be16(rec, 6)?);
    if name_units > 255 {
        return None;
    }
    let name_bytes_len = name_units.checked_mul(2)?;
    let name_end = 8usize.checked_add(name_bytes_len)?;
    if name_end > data_off {
        return None;
    }
    let (raw_name, _) = btree::decode_utf16be(rec.get(8..name_end)?);
    let name = crate::fs_mac::normalize_mac_name(raw_name);
    let data = rec.get(data_off..)?;
    let rec_type = be16(data, 0)?;
    match rec_type {
        L::REC_FOLDER => {
            if data.len() < L::FOLDER_REC_SIZE {
                return None;
            }
            Some(CatalogEntry::Folder(FolderRecord {
                parent_id,
                name,
                folder_id: be32(data, L::FOLDER_ID)?,
            }))
        }
        L::REC_FILE => {
            if data.len() < L::FILE_REC_SIZE {
                return None;
            }
            let user_type: [u8; 4] = data
                .get(L::FILE_USER_TYPE..L::FILE_USER_TYPE + 4)?
                .try_into()
                .ok()?;
            let user_creator: [u8; 4] = data
                .get(L::FILE_USER_CREATOR..L::FILE_USER_CREATOR + 4)?
                .try_into()
                .ok()?;
            Some(CatalogEntry::File(FileRecord {
                parent_id,
                name,
                file_id: be32(data, L::FILE_ID)?,
                create_date: be32(data, L::FILE_CREATE_DATE)?,
                mod_date: be32(data, L::FILE_CONTENT_MOD_DATE)?,
                attr_mod_date: be32(data, L::FILE_ATTR_MOD_DATE)?,
                access_date: be32(data, L::FILE_ACCESS_DATE)?,
                owner_id: be32(data, L::FILE_OWNER_ID)?,
                special: be32(data, L::FILE_SPECIAL)?,
                user_type,
                user_creator,
                data_fork: ForkData::parse(data, L::FILE_DATA_FORK)?,
                resource_fork: ForkData::parse(data, L::FILE_RESOURCE_FORK)?,
            }))
        }
        L::REC_FOLDER_THREAD | L::REC_FILE_THREAD => {
            if data.len() < 10 {
                return None;
            }
            let t_parent = be32(data, 4)?;
            let t_units = usize::from(be16(data, 8)?);
            if t_units > 255 {
                return None;
            }
            let t_end = 10usize.checked_add(t_units.checked_mul(2)?)?;
            let (t_raw_name, _) = btree::decode_utf16be(data.get(10..t_end)?);
            let t_name = crate::fs_mac::normalize_mac_name(t_raw_name);
            Some(CatalogEntry::Thread {
                is_file: rec_type == L::REC_FILE_THREAD,
                cnid: parent_id,
                parent_id: t_parent,
                name: t_name,
            })
        }
        _ => None,
    }
}

/// Parse one HFS+/HFSX Extents Overflow B-tree leaf record.
pub(crate) fn parse_extent_record(
    rec: &[u8],
) -> Option<(ExtentKey, [(u32, u32); L::FORK_INLINE_EXTENT_COUNT])> {
    let key_len = usize::from(be16(rec, 0)?);
    if key_len < 10 {
        return None;
    }
    let data_off = 2usize.checked_add(key_len)?;
    let fork_type = *rec.get(2)?;
    let file_id = be32(rec, 4)?;
    let start_block = be32(rec, 8)?;
    let data = rec
        .get(data_off..data_off.checked_add(L::FORK_INLINE_EXTENT_COUNT * L::EXTENT_DESC_SIZE)?)?;
    let mut extents = [(0u32, 0u32); L::FORK_INLINE_EXTENT_COUNT];
    for (i, slot) in extents.iter_mut().enumerate() {
        let off = i * L::EXTENT_DESC_SIZE;
        *slot = (be32(data, off)?, be32(data, off + 4)?);
    }
    Some(((file_id, fork_type, start_block), extents))
}

/// Read the entire Extents Overflow B-tree into memory.
pub(crate) fn read_extents_tree(
    media: &mut impl Media,
    vh: &VolumeHeader,
    warnings: &mut Vec<String>,
) -> Result<ExtentsMap> {
    let mut map = ExtentsMap::default();
    if vh.extents_file.is_empty() {
        return Ok(map);
    }
    let extents: Vec<(u32, u32)> = vh
        .extents_file
        .extents
        .iter()
        .copied()
        .filter(|&(_, c)| c > 0)
        .collect();
    if extents.is_empty() {
        return Ok(map);
    }
    let fork = ForkReader::new(extents, vh.extents_file.logical_size, vh.block_size);
    let hdr = match btree::read_header(&fork, media, vh) {
        Ok(h) => h,
        Err(e) => {
            warnings.push(format!(
                "EXTENT_TREE_INCOMPLETE could not read HFS+ extents overflow B-tree: {e}"
            ));
            return Ok(map);
        }
    };
    let (_, limited) = btree::walk_leaves(&fork, &hdr, media, vh, |rec| {
        if let Some((k, v)) = parse_extent_record(rec) {
            map.records.insert(k, v);
        }
        Ok(())
    })?;
    if limited {
        warnings.push("EXTENT_TREE_INCOMPLETE HFS+ extents overflow walk hit safety bound".into());
    }
    Ok(map)
}

/// Complete contents of the Catalog B-tree needed for live listing and journal diffing.
pub(crate) struct CatalogSnapshot {
    pub header: BTreeHeader,
    pub folders: BTreeMap<u32, FolderRecord>,
    pub files: Vec<FileRecord>,
    /// Case-sensitivity flag from `BTHeaderRec.keyCompareType` (`0xBC` = binary/case-sensitive).
    pub case_sensitive: bool,
    pub limited: bool,
}

/// Read the entire Catalog B-tree (with optional journal-replay block overlay).
pub(crate) fn read_catalog_tree(
    media: &mut impl Media,
    vh: &VolumeHeader,
    extents_map: &ExtentsMap,
    warnings: &mut Vec<String>,
) -> Result<(CatalogSnapshot, Vec<(u32, u32)>)> {
    let (cat_extents, complete) =
        extents_map.resolve(L::CNID_CATALOG_FILE, L::FORK_TYPE_DATA, &vh.catalog_file);
    if !complete {
        warnings.push("EXTENT_TREE_INCOMPLETE HFS+ catalog file extents are incomplete".into());
    }
    if cat_extents.is_empty() {
        return Err(invalid("HFS+ catalog file has no extents"));
    }
    let fork = ForkReader::new(
        cat_extents.clone(),
        vh.catalog_file.logical_size,
        vh.block_size,
    );
    let header = btree::read_header(&fork, media, vh)?;
    let case_sensitive = header.key_compare_type == L::BT_KEY_COMPARE_BINARY;
    let mut folders = BTreeMap::new();
    let mut files = Vec::new();
    let (_, limited) = btree::walk_leaves(&fork, &header, media, vh, |rec| {
        match parse_catalog_record(rec) {
            Some(CatalogEntry::Folder(f)) => {
                folders.insert(f.folder_id, f);
            }
            Some(CatalogEntry::File(f)) => {
                files.push(f);
            }
            Some(CatalogEntry::Thread { .. }) | None => {}
        }
        Ok(())
    })?;
    if limited {
        warnings.push("HFS_CATALOG_LIMIT HFS+ catalog walk hit safety bound".into());
    }
    Ok((
        CatalogSnapshot {
            header,
            folders,
            files,
            case_sensitive,
            limited,
        },
        cat_extents,
    ))
}

/// Reconstruct the absolute path of a folder ID using live folders and optional journal fallback.
pub(crate) fn folder_path(
    folder_id: u32,
    live_folders: &BTreeMap<u32, FolderRecord>,
    extra_folders: &BTreeMap<u32, FolderRecord>,
) -> Option<String> {
    if folder_id == L::CNID_ROOT_FOLDER {
        return Some(String::new());
    }
    let mut parts = Vec::new();
    let mut cur = folder_id;
    let mut seen = BTreeSet::new();
    while cur != L::CNID_ROOT_FOLDER && cur != L::CNID_ROOT_PARENT && cur != 0 {
        if !seen.insert(cur) || parts.len() >= L::MAX_DIR_DEPTH {
            return None;
        }
        let rec = live_folders.get(&cur).or_else(|| extra_folders.get(&cur))?;
        parts.push(crate::fs_mac::sanitize_component(&rec.name));
        cur = rec.parent_id;
    }
    if cur != L::CNID_ROOT_FOLDER {
        return None;
    }
    parts.reverse();
    Some(format!("/{}", parts.join("/")))
}

/// Join parent directory path and filename into a clean leading-slash path.
pub(crate) fn join_path(parent_path: &str, name: &str) -> String {
    let clean = crate::fs_mac::sanitize_component(name);
    if parent_path.is_empty() || parent_path == "/" {
        format!("/{clean}")
    } else {
        format!("{parent_path}/{clean}")
    }
}

/// Read an extended attribute (`com.apple.decmpfs` or `com.apple.ResourceFork`) from the
/// Attributes B-tree if present and inline/single-fork. Returns `Ok(None)` if absent.
#[allow(dead_code)]
pub(crate) fn read_attr(
    media: &mut impl Media,
    vh: &VolumeHeader,
    extents_map: &ExtentsMap,
    file_id: u32,
    attr_name: &str,
) -> Result<Option<Vec<u8>>> {
    if vh.attributes_file.is_empty() {
        return Ok(None);
    }
    let (attr_extents, _) = extents_map.resolve(
        L::CNID_ATTRIBUTES_FILE,
        L::FORK_TYPE_DATA,
        &vh.attributes_file,
    );
    if attr_extents.is_empty() {
        return Ok(None);
    }
    let fork = ForkReader::new(attr_extents, vh.attributes_file.logical_size, vh.block_size);
    let Ok(hdr) = btree::read_header(&fork, media, vh) else {
        return Ok(None);
    };
    let mut found: Option<Vec<u8>> = None;
    let _ = btree::walk_leaves(&fork, &hdr, media, vh, |rec| {
        if found.is_some() {
            return Ok(());
        }
        let Some(key_len) = be16(rec, 0).map(usize::from) else {
            return Ok(());
        };
        let Some(data_off) = 2usize.checked_add(key_len) else {
            return Ok(());
        };
        if key_len < 12 || data_off > rec.len() {
            return Ok(());
        }
        let Some(fid) = be32(rec, 4) else {
            return Ok(());
        };
        if fid != file_id {
            return Ok(());
        }
        let Some(start_blk) = be32(rec, 8) else {
            return Ok(());
        };
        if start_blk != 0 {
            return Ok(());
        }
        let Some(nlen) = be16(rec, 12).map(usize::from) else {
            return Ok(());
        };
        let Some(nend) = 14usize.checked_add(nlen.saturating_mul(2)) else {
            return Ok(());
        };
        if nend > data_off {
            return Ok(());
        }
        let (name, _) = btree::decode_utf16be(&rec[14..nend]);
        if name != attr_name {
            return Ok(());
        }
        let data = &rec[data_off..];
        let Some(rtype) = be32(data, 0) else {
            return Ok(());
        };
        if rtype == L::ATTR_INLINE_DATA
            && let Some(size) = be32(data, 12).map(|v| v as usize)
            && let Some(slice) = data.get(16..16usize.saturating_add(size))
        {
            found = Some(slice.to_vec());
        }
        Ok(())
    });
    Ok(found)
}

/// List all inline extended attributes matching `attr_name` across the HFS+ Attributes B-tree.
pub(crate) fn list_inline_attrs(
    media: &mut impl Media,
    vh: &VolumeHeader,
    extents_map: &ExtentsMap,
    attr_name: &str,
) -> Vec<(u32, Vec<u8>)> {
    let mut out = Vec::new();
    if vh.attributes_file.is_empty() {
        return out;
    }
    let (attr_extents, _) = extents_map.resolve(
        L::CNID_ATTRIBUTES_FILE,
        L::FORK_TYPE_DATA,
        &vh.attributes_file,
    );
    if attr_extents.is_empty() {
        return out;
    }
    let fork = ForkReader::new(attr_extents, vh.attributes_file.logical_size, vh.block_size);
    let Ok(hdr) = btree::read_header(&fork, media, vh) else {
        return out;
    };
    let _ = btree::walk_leaves(&fork, &hdr, media, vh, |rec| {
        if out.len() >= 4096 {
            return Ok(());
        }
        let Some(key_len) = be16(rec, 0).map(usize::from) else {
            return Ok(());
        };
        let Some(data_off) = 2usize.checked_add(key_len) else {
            return Ok(());
        };
        if key_len < 12 || data_off > rec.len() {
            return Ok(());
        }
        let Some(fid) = be32(rec, 4) else {
            return Ok(());
        };
        if be32(rec, 8) != Some(0) {
            return Ok(());
        }
        let Some(nlen) = be16(rec, 12).map(usize::from) else {
            return Ok(());
        };
        let Some(nend) = 14usize.checked_add(nlen.saturating_mul(2)) else {
            return Ok(());
        };
        if nend > data_off {
            return Ok(());
        }
        let (name, _) = btree::decode_utf16be(&rec[14..nend]);
        if name != attr_name {
            return Ok(());
        }
        let data = &rec[data_off..];
        if be32(data, 0) == Some(L::ATTR_INLINE_DATA)
            && let Some(size) = be32(data, 12).map(|v| v as usize)
            && size <= 16 * 1024
            && let Some(slice) = data.get(16..16usize.saturating_add(size))
        {
            out.push((fid, slice.to_vec()));
        }
        Ok(())
    });
    out
}
