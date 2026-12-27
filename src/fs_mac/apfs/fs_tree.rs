//! APFS File-System B-tree and Snapshot Metadata B-tree record parsers.
//!
//! Layout follows Apple's public "Apple File System Reference".
use super::omap::{KvEntry, ObjectMap, collect_leaves_with};
use crate::error::Result;
use crate::fs_mac::{Media, apfs_time_to_unix, layout::apfs as L, le16, le32, le64, u8_at};
use std::collections::{BTreeMap, BTreeSet};

/// Parsed `j_inode_val_t` record.
#[derive(Clone, Debug)]
pub(crate) struct Inode {
    pub id: u64,
    pub private_id: u64,
    pub create_time: u64,
    pub mod_time: u64,
    pub change_time: u64,
    pub access_time: u64,
    pub internal_flags: u64,
    pub bsd_flags: u32,
    pub owner: u32,
    pub mode: u16,
    pub uncompressed_size: u64,
    /// Logical data stream length from `INO_EXT_TYPE_DSTREAM` if present.
    pub dstream_size: Option<u64>,
    /// Inline filename from `INO_EXT_TYPE_NAME` if present.
    pub inline_name: Option<String>,
}

impl Inode {
    pub(crate) fn is_file(&self) -> bool {
        (self.mode & 0xF000) == 0x8000
    }

    pub(crate) fn is_dir(&self) -> bool {
        (self.mode & 0xF000) == 0x4000
    }

    pub(crate) fn is_compressed(&self) -> bool {
        (self.bsd_flags & L::UF_COMPRESSED) != 0
    }

    pub(crate) fn logical_size(&self) -> u64 {
        if self.is_compressed() && (self.internal_flags & L::INODE_HAS_UNCOMPRESSED_SIZE) != 0 {
            self.uncompressed_size
        } else {
            self.dstream_size.unwrap_or(self.uncompressed_size)
        }
    }

    pub(crate) fn crtime_unix(&self) -> Option<i64> {
        apfs_time_to_unix(self.create_time)
    }

    pub(crate) fn mtime_unix(&self) -> Option<i64> {
        apfs_time_to_unix(self.mod_time)
    }

    pub(crate) fn ctime_unix(&self) -> Option<i64> {
        apfs_time_to_unix(self.change_time)
    }

    pub(crate) fn atime_unix(&self) -> Option<i64> {
        apfs_time_to_unix(self.access_time)
    }
}

/// Parsed directory record (`APFS_TYPE_DIR_REC`).
#[derive(Clone, Debug)]
pub(crate) struct DirRec {
    pub parent_id: u64,
    pub name: String,
    pub file_id: u64,
    pub flags: u16,
}

/// Parsed file extent (`APFS_TYPE_FILE_EXTENT`).
#[derive(Clone, Debug)]
pub(crate) struct FileExtent {
    pub logical_addr: u64,
    pub length: u64,
    pub phys_block: u64,
}

/// Parsed extended attribute (`APFS_TYPE_XATTR`).
#[derive(Clone, Debug)]
pub(crate) enum XattrData {
    Embedded(Vec<u8>),
    /// Data-stream backed xattr referencing `dstream_id` (read via `file_extents[dstream_id]`).
    Stream {
        dstream_id: u64,
        size: u64,
    },
}

/// Parsed snapshot metadata record (`APFS_TYPE_SNAP_METADATA`).
#[derive(Clone, Debug)]
pub(crate) struct SnapshotMeta {
    pub xid: u64,
    pub sblock_oid: u64,
    pub name: String,
}

/// Decoded contents of an APFS File-System B-tree (or a single orphan leaf node).
#[derive(Clone, Debug, Default)]
pub(crate) struct FsTreeData {
    pub inodes: BTreeMap<u64, Inode>,
    pub dirents: Vec<DirRec>,
    /// Map of `private_id / dstream_id` -> sorted list of file extents.
    pub extents: BTreeMap<u64, Vec<FileExtent>>,
    /// Map of `(inode_id, xattr_name)` -> xattr payload or stream reference.
    pub xattrs: BTreeMap<(u64, String), XattrData>,
    pub limited: bool,
}

impl FsTreeData {
    /// Load a complete FS-tree rooted at virtual `root_tree_oid` using volume `omap` at `max_xid`.
    pub(crate) fn load(
        media: &mut impl Media,
        block_size: u32,
        block_count: u64,
        omap: &ObjectMap,
        root_tree_oid: u64,
        max_xid: u64,
    ) -> Result<Self> {
        let Some(root_paddr) = omap.resolve(root_tree_oid, max_xid) else {
            return Ok(Self::default());
        };
        let (entries, limited) =
            collect_leaves_with(media, block_size, block_count, root_paddr, |oid| {
                omap.resolve(oid, max_xid)
            })?;
        let mut tree = Self::from_entries(&entries);
        tree.limited = limited;
        Ok(tree)
    }

    /// Parse FS-tree key/value entries (works for full trees and single orphan leaf nodes).
    pub(crate) fn from_entries(entries: &[KvEntry]) -> Self {
        let mut tree = Self::default();
        for kv in entries {
            tree.ingest(&kv.key, &kv.val);
        }
        for list in tree.extents.values_mut() {
            list.sort_by_key(|e| e.logical_addr);
        }
        tree
    }

    pub(crate) fn ingest(&mut self, key: &[u8], val: &[u8]) {
        let Some(id_and_type) = le64(key, 0) else {
            return;
        };
        let obj_id = id_and_type & L::J_OBJ_ID_MASK;
        let rec_type = (id_and_type >> L::J_OBJ_TYPE_SHIFT) as u8;
        match rec_type {
            L::APFS_TYPE_INODE => {
                if let Some(inode) = parse_inode(obj_id, val) {
                    self.inodes.insert(obj_id, inode);
                }
            }
            L::APFS_TYPE_DIR_REC => {
                if let Some(dr) = parse_drec(obj_id, key, val) {
                    self.dirents.push(dr);
                }
            }
            L::APFS_TYPE_FILE_EXTENT => {
                if let Some(ext) = parse_file_extent(key, val) {
                    self.extents.entry(obj_id).or_default().push(ext);
                }
            }
            L::APFS_TYPE_XATTR => {
                if let Some((name, data)) = parse_xattr(key, val) {
                    self.xattrs.insert((obj_id, name), data);
                }
            }
            _ => {}
        }
    }

    /// Reconstruct `(file_id -> full path)` for every file reachable from the root directory.
    pub(crate) fn build_paths(&self) -> BTreeMap<u64, String> {
        let mut children: BTreeMap<u64, Vec<&DirRec>> = BTreeMap::new();
        for dr in &self.dirents {
            children.entry(dr.parent_id).or_default().push(dr);
        }
        let mut paths = BTreeMap::new();
        let mut stack: Vec<(u64, String, usize)> = vec![(L::ROOT_DIR_INO_NUM, String::new(), 0)];
        let mut seen_dirs = BTreeSet::new();
        while let Some((dir_id, dir_path, depth)) = stack.pop() {
            if depth >= L::MAX_DIR_DEPTH || !seen_dirs.insert(dir_id) {
                continue;
            }
            if let Some(list) = children.get(&dir_id) {
                for dr in list {
                    let clean = crate::fs_mac::sanitize_component(&dr.name);
                    let full = if dir_path.is_empty() {
                        format!("/{clean}")
                    } else {
                        format!("{dir_path}/{clean}")
                    };
                    paths.entry(dr.file_id).or_insert_with(|| full.clone());
                    let is_dir = (dr.flags & L::DREC_TYPE_MASK) == L::DT_DIR
                        || self.inodes.get(&dr.file_id).is_some_and(Inode::is_dir);
                    if is_dir {
                        stack.push((dr.file_id, full, depth + 1));
                    }
                }
            }
        }
        paths
    }

    /// Reconstruct the best available path for an inode (using directory links, parent links, or
    /// inline `XF_NAME` when orphaned).
    pub(crate) fn fallback_path(
        &self,
        inode: &Inode,
        known_paths: &BTreeMap<u64, String>,
    ) -> String {
        if let Some(p) = known_paths.get(&inode.id) {
            return p.clone();
        }
        if let Some(dr) = self.dirents.iter().find(|d| d.file_id == inode.id) {
            let clean = crate::fs_mac::sanitize_component(&dr.name);
            if let Some(parent) = known_paths.get(&dr.parent_id) {
                return if parent.is_empty() {
                    format!("/{clean}")
                } else {
                    format!("{parent}/{clean}")
                };
            }
            return format!("/lost+found/{clean}");
        }
        if let Some(name) = &inode.inline_name {
            return format!("/lost+found/{}", crate::fs_mac::sanitize_component(name));
        }
        format!("/lost+found/inode_{}", inode.id)
    }

    /// Read bytes of a data stream (`dstream_id`) using `self.extents`. Zero-fills sparse holes
    /// (missing ranges between extents) and stops cleanly at `logical_size`.
    pub(crate) fn read_stream(
        &self,
        media: &mut impl Media,
        block_size: u32,
        block_count: u64,
        dstream_id: u64,
        logical_size: u64,
        cap: usize,
    ) -> Option<Vec<u8>> {
        if logical_size as usize > cap {
            return None;
        }
        let target = usize::try_from(logical_size).ok()?;
        let mut out = vec![0u8; target];
        let bs = u64::from(block_size);
        let Some(exts) = self.extents.get(&dstream_id) else {
            return (target == 0).then_some(out);
        };
        for ext in exts {
            if ext.logical_addr >= logical_size || ext.length == 0 {
                continue;
            }
            let copy_len = ext.length.min(logical_size - ext.logical_addr) as usize;
            let dst_start = ext.logical_addr as usize;
            let dst_end = dst_start.checked_add(copy_len)?;
            if dst_end > out.len() {
                return None;
            }
            if ext.phys_block == 0 {
                // Sparse extent: leave zeros.
                continue;
            }
            let byte_off = ext.phys_block.checked_mul(bs)?;
            let end_off = byte_off.checked_add(copy_len as u64)?;
            if end_off > block_count.saturating_mul(bs) || end_off > media.len() {
                return None;
            }
            if media.read(byte_off, &mut out[dst_start..dst_end]).is_err() {
                return None;
            }
        }
        Some(out)
    }

    /// Retrieve an extended attribute's full raw bytes (either embedded or stream-backed).
    pub(crate) fn get_xattr_bytes(
        &self,
        media: &mut impl Media,
        block_size: u32,
        block_count: u64,
        inode_id: u64,
        name: &str,
        cap: usize,
    ) -> Option<Vec<u8>> {
        match self.xattrs.get(&(inode_id, name.to_owned()))? {
            XattrData::Embedded(b) => (b.len() <= cap).then(|| b.clone()),
            XattrData::Stream { dstream_id, size } => {
                self.read_stream(media, block_size, block_count, *dstream_id, *size, cap)
            }
        }
    }
}

/// Read all snapshot metadata records from a volume's physical `snap_meta_tree_oid`.
pub(crate) fn read_snapshots(
    media: &mut impl Media,
    block_size: u32,
    block_count: u64,
    snap_meta_tree_oid: u64,
) -> Result<Vec<SnapshotMeta>> {
    if snap_meta_tree_oid == 0 || snap_meta_tree_oid >= block_count {
        return Ok(Vec::new());
    }
    let (entries, _) =
        collect_leaves_with(media, block_size, block_count, snap_meta_tree_oid, |p| {
            Some(p)
        })?;
    let mut snaps = Vec::new();
    for kv in entries {
        let Some(id_and_type) = le64(&kv.key, 0) else {
            continue;
        };
        let rec_type = (id_and_type >> L::J_OBJ_TYPE_SHIFT) as u8;
        let snap_xid = id_and_type & L::J_OBJ_ID_MASK;
        if rec_type != L::APFS_TYPE_SNAP_METADATA || kv.val.len() < L::SNAP_META_MIN_SIZE {
            continue;
        }
        let sblock_oid = le64(&kv.val, L::SNAP_META_SBLOCK_OID).unwrap_or(0);
        let name_len = usize::from(le16(&kv.val, L::SNAP_META_NAME_LEN).unwrap_or(0));
        let name = kv
            .val
            .get(L::SNAP_META_NAME_OFF..L::SNAP_META_NAME_OFF.saturating_add(name_len))
            .map(|s| {
                let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
                crate::fs_mac::normalize_mac_name(String::from_utf8_lossy(&s[..end]).into_owned())
            })
            .unwrap_or_else(|| format!("snap-{snap_xid}"));
        if sblock_oid != 0 {
            snaps.push(SnapshotMeta {
                xid: snap_xid,
                sblock_oid,
                name,
            });
        }
    }
    snaps.sort_by_key(|a| std::cmp::Reverse(a.xid));
    Ok(snaps)
}

fn parse_inode(id: u64, val: &[u8]) -> Option<Inode> {
    if val.len() < L::INODE_VAL_MIN_SIZE {
        return None;
    }
    let private_id = le64(val, L::INODE_PRIVATE_ID)?;
    let create_time = le64(val, L::INODE_CREATE_TIME)?;
    let mod_time = le64(val, L::INODE_MOD_TIME)?;
    let change_time = le64(val, L::INODE_CHANGE_TIME)?;
    let access_time = le64(val, L::INODE_ACCESS_TIME)?;
    let internal_flags = le64(val, L::INODE_INTERNAL_FLAGS)?;
    let bsd_flags = le32(val, L::INODE_BSD_FLAGS)?;
    let owner = le32(val, L::INODE_OWNER)?;
    let mode = le16(val, L::INODE_MODE)?;
    let uncompressed_size = le64(val, L::INODE_UNCOMPRESSED_SIZE)?;

    let mut dstream_size = None;
    let mut inline_name = None;

    // Parse optional extended fields blob (`xf_blob_t`) starting at offset 92.
    if val.len() >= L::INODE_VAL_MIN_SIZE + 4 {
        let xf_num = usize::from(le16(val, L::INODE_VAL_MIN_SIZE).unwrap_or(0));
        let xf_used = usize::from(le16(val, L::INODE_VAL_MIN_SIZE + 2).unwrap_or(0));
        let hdrs_start = L::INODE_VAL_MIN_SIZE + 4;
        let data_start = hdrs_start.checked_add(xf_num.checked_mul(4)?)?;
        if data_start <= val.len() && data_start.saturating_add(xf_used) <= val.len() + 8 {
            let mut cursor = data_start;
            for i in 0..xf_num {
                let h = hdrs_start + i * 4;
                let x_type = u8_at(val, h)?;
                let x_size = usize::from(le16(val, h + 2)?);
                let aligned = (x_size + 7) & !7;
                if let Some(slice) = val.get(cursor..cursor.checked_add(x_size)?) {
                    match x_type {
                        L::INO_EXT_TYPE_DSTREAM if slice.len() >= 8 => {
                            dstream_size = le64(slice, L::DSTREAM_DATA_LEN);
                        }
                        L::INO_EXT_TYPE_NAME => {
                            let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
                            let s = crate::fs_mac::normalize_mac_name(
                                String::from_utf8_lossy(&slice[..end]).into_owned(),
                            );
                            if !s.is_empty() {
                                inline_name = Some(s);
                            }
                        }
                        _ => {}
                    }
                }
                cursor = cursor.saturating_add(aligned);
            }
        }
    }

    Some(Inode {
        id,
        private_id,
        create_time,
        mod_time,
        change_time,
        access_time,
        internal_flags,
        bsd_flags,
        owner,
        mode,
        uncompressed_size,
        dstream_size,
        inline_name,
    })
}

fn parse_drec(parent_id: u64, key: &[u8], val: &[u8]) -> Option<DirRec> {
    if val.len() < L::DREC_VAL_MIN_SIZE {
        return None;
    }
    // Try hashed key format (`j_drec_hashed_key_t`: len_and_hash u32 at 8, name at 12).
    let name = if key.len() > L::DREC_HASHED_NAME_OFF {
        let lh = le32(key, L::DREC_NAME_LEN_AND_HASH)?;
        let nlen = (lh & L::DREC_NAME_LEN_MASK) as usize;
        if nlen > 0 && L::DREC_HASHED_NAME_OFF.saturating_add(nlen) == key.len() {
            let raw = &key[L::DREC_HASHED_NAME_OFF..L::DREC_HASHED_NAME_OFF + nlen];
            let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            crate::fs_mac::normalize_mac_name(String::from_utf8_lossy(&raw[..end]).into_owned())
        } else {
            // Fall back to unhashed `j_drec_key_t` (u16 name_len at 8, name at 10).
            let ulen = usize::from(le16(key, L::DREC_UNHASHED_NAME_LEN)?);
            let raw =
                key.get(L::DREC_UNHASHED_NAME_OFF..L::DREC_UNHASHED_NAME_OFF.checked_add(ulen)?)?;
            let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            crate::fs_mac::normalize_mac_name(String::from_utf8_lossy(&raw[..end]).into_owned())
        }
    } else {
        return None;
    };
    if name.is_empty() {
        return None;
    }
    Some(DirRec {
        parent_id,
        name,
        file_id: le64(val, L::DREC_VAL_FILE_ID)?,
        flags: le16(val, L::DREC_VAL_FLAGS)?,
    })
}

fn parse_file_extent(key: &[u8], val: &[u8]) -> Option<FileExtent> {
    if key.len() < L::EXT_KEY_MIN_SIZE || val.len() < L::EXT_VAL_MIN_SIZE {
        return None;
    }
    let logical_addr = le64(key, L::EXT_KEY_LOGICAL_ADDR)?;
    let len_and_flags = le64(val, L::EXT_VAL_LEN_AND_FLAGS)?;
    let length = len_and_flags & L::EXT_LEN_MASK;
    let phys_block = le64(val, L::EXT_VAL_PHYS_BLOCK)?;
    Some(FileExtent {
        logical_addr,
        length,
        phys_block,
    })
}

fn parse_xattr(key: &[u8], val: &[u8]) -> Option<(String, XattrData)> {
    if key.len() < L::XATTR_KEY_NAME_OFF + 1 || val.len() < L::XATTR_VAL_MIN_SIZE {
        return None;
    }
    let name_len = usize::from(le16(key, L::XATTR_KEY_NAME_LEN)?);
    let raw_name = key.get(L::XATTR_KEY_NAME_OFF..L::XATTR_KEY_NAME_OFF.checked_add(name_len)?)?;
    let end = raw_name
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(raw_name.len());
    let name = String::from_utf8_lossy(&raw_name[..end]).into_owned();
    let flags = le16(val, L::XATTR_VAL_FLAGS)?;
    let data_len = usize::from(le16(val, L::XATTR_VAL_DATA_LEN)?);
    let data = val.get(L::XATTR_VAL_DATA_OFF..L::XATTR_VAL_DATA_OFF.checked_add(data_len)?)?;
    if flags & L::XATTR_DATA_EMBEDDED != 0 {
        Some((name, XattrData::Embedded(data.to_vec())))
    } else if flags & L::XATTR_DATA_STREAM != 0 && data.len() >= 16 {
        let dstream_id = le64(data, L::XATTR_DSTREAM_OBJ_ID)?;
        let size = le64(data, 8)?;
        Some((name, XattrData::Stream { dstream_id, size }))
    } else {
        None
    }
}
