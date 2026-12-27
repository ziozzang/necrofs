//! High-level read-only OpenZFS pool reader.
//!
//! Reads vdev labels (L0..L3), XDR nvlist pool configuration, the uberblock ring (selecting
//! highest valid `ub_txg` AND retaining earlier valid uberblocks), MOS, DSL root directory,
//! active datasets, snapshots (`Engine::Snapshot`), earlier uberblock TXGs
//! (`Engine::Checkpoint`), and ZPL files with transparent LZ4 / gzip(zlib) / zstd decoding
//! and MACB timestamps.

use super::{
    Media,
    checksum::{ChecksumStatus, verify_bp, verify_eck},
    invalid,
    layout::{
        self as L, Blkptr, DnodePhys, DslDatasetPhys, DslDirPhys, Uberblock, ZnodeMeta,
        decompress_block,
    },
    nvlist::{NvValue, parse_packed_nvlist},
    read_vec, sanitize_component,
    zap::{self, ZapEntry},
};
use crate::{
    error::Result,
    forensics,
    fs_ext::{
        NameStatus, Run,
        attributes::{Attributes, Stamp},
        history::{Engine, Event, Evidence},
        recovery::Candidate,
    },
    progress::Progress,
};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
};

const MAX_DIR_DEPTH: usize = 64;
const MAX_OBJECTS: usize = 65_536;
const MAX_SNAPSHOTS: usize = 256;
const MAX_DATASETS: usize = 128;
const MAX_PRIOR_UBERS: usize = 16;

/// Pool metadata extracted from the vdev label XDR nvlist.
#[derive(Clone, Debug, Default, Serialize)]
pub(crate) struct PoolConfig {
    pub name: String,
    pub pool_guid: u64,
    pub version: u64,
    pub ashift: u64,
    pub vdev_id: u32,
    pub vdev_type: String,
    pub top_level_children: usize,
    pub incomplete_vdev: bool,
    pub label_count: usize,
    pub valid_labels: usize,
    pub label_checksum_errors: usize,
}

/// Summary of one valid uberblock in the ring.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct UberSummary {
    pub txg: u64,
    pub timestamp: u64,
    pub version: u64,
    pub label_index: usize,
    pub vdev_offset: u64,
    pub checksum_ok: bool,
}

/// Summary of one discovered dataset or snapshot.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct DatasetInfo {
    pub name: String,
    pub object_id: u64,
    pub is_snapshot: bool,
    pub creation_txg: u64,
    pub creation_time: u64,
    pub encrypted: bool,
    pub live_files: usize,
}

/// One live entry emitted for `inspect --live-tree`.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct LiveEntry {
    pub dataset: String,
    pub path: String,
    pub kind: &'static str,
    pub size: u64,
    pub atime: i64,
    pub mtime: i64,
    pub ctime: i64,
    pub crtime: i64,
    pub sha256: Option<String>,
    pub compressed: Option<&'static str>,
    pub problem: Option<String>,
}

/// One block-pointer integrity issue recorded during read-only checking.
#[derive(Clone, Debug)]
pub(crate) struct BlkCheckIssue {
    pub code: &'static str,
    pub location: String,
    pub detail: String,
}

/// One materialized file plan discovered from head, snapshot, or earlier uberblock TXG.
#[derive(Clone, Debug)]
struct FilePlan {
    dataset_name: String,
    dataset_obj: u64,
    path: String,
    name: String,
    obj_id: u64,
    meta: ZnodeMeta,
    dnode: DnodePhys,
    le: bool,
    txg: u64,
    engine: Engine,
    confidence: &'static str,
    is_prev_version: bool,
    encrypted: bool,
    missing_vdev: bool,
    compressed_codec: Option<&'static str>,
    flags: Vec<String>,
    details: Vec<String>,
    runs: Vec<Run>,
}

/// Opened read-only ZFS pool view.
pub(crate) struct Volume {
    pub config: PoolConfig,
    pub active_uber: Uberblock,
    pub all_ubers: Vec<Uberblock>,
    pub prior_ubers: Vec<Uberblock>,
    pub datasets: Vec<DatasetInfo>,
    plans: Vec<FilePlan>,
    pub warnings: Vec<String>,
    pub check_issues: Vec<BlkCheckIssue>,
    pub checked_blocks: usize,
}

fn push_warning(warnings: &mut Vec<String>, msg: String) {
    if !warnings.contains(&msg) {
        warnings.push(msg);
    }
}

fn attributes_from(meta: &ZnodeMeta) -> Attributes {
    let stamp = |sec: i64| Stamp {
        seconds_low: sec as u32,
        extra: 0,
    };
    Attributes {
        mode: (meta.mode & 0xFFFF) as u16,
        uid: meta.uid,
        gid: meta.gid,
        atime: stamp(meta.atime),
        mtime: stamp(meta.mtime),
        ctime: stamp(meta.ctime),
        crtime: Some(stamp(meta.crtime)),
    }
}

/// Read and verify one `blkptr_t`, returning the decompressed logical bytes.
fn read_bp(
    media: &mut impl Media,
    bp: &Blkptr,
    self_vdev: u32,
    location: &str,
    issues: &mut Vec<BlkCheckIssue>,
    checked: &mut usize,
) -> Result<(Vec<u8>, bool)> {
    let lsize =
        usize::try_from(bp.lsize).map_err(|_| invalid("ZFS block lsize overflows usize"))?;
    if lsize > L::MAX_BLOCK_BYTES {
        return Err(invalid("ZFS block lsize exceeds safety bound"));
    }
    if bp.is_hole() {
        return Ok((vec![0u8; lsize], false));
    }
    if bp.encrypted {
        issues.push(BlkCheckIssue {
            code: "ZFS_ENCRYPTED",
            location: location.to_owned(),
            detail: "Block pointer carries ZFS native encryption; payload cannot be decrypted without the key.".into(),
        });
        return Err(invalid("ZFS_ENCRYPTED: block pointer is encrypted"));
    }
    if bp.embedded {
        return Err(invalid("ZFS embedded block pointer payload is unsupported"));
    }
    let mut last_err = None;
    let mut saw_other_vdev = false;
    for dva in &bp.dvas {
        if dva.is_empty() {
            continue;
        }
        if dva.vdev != self_vdev {
            saw_other_vdev = true;
            continue;
        }
        if dva.gang {
            last_err = Some(invalid("ZFS gang block pointers are not supported"));
            continue;
        }
        let Some(phys) = dva.physical_offset() else {
            last_err = Some(invalid("ZFS DVA physical offset overflow"));
            continue;
        };
        let psize =
            usize::try_from(bp.psize).map_err(|_| invalid("ZFS block psize overflows usize"))?;
        if psize > L::MAX_BLOCK_BYTES {
            last_err = Some(invalid("ZFS block psize exceeds safety bound"));
            continue;
        }
        let raw = match read_vec(media, phys, bp.psize, L::MAX_BLOCK_BYTES as u64) {
            Ok(b) => b,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };
        *checked += 1;
        match verify_bp(bp.cksum_algo, bp.cksum, &raw, bp.little_endian) {
            ChecksumStatus::Ok | ChecksumStatus::Disabled => {
                let data = decompress_block(bp.comp, &raw, lsize)?;
                return Ok((data, false));
            }
            ChecksumStatus::Unsupported(_) => {
                let data = decompress_block(bp.comp, &raw, lsize)?;
                return Ok((data, false));
            }
            ChecksumStatus::Mismatch => {
                issues.push(BlkCheckIssue {
                    code: "ZFS_BLK_CHECKSUM_BAD",
                    location: format!("{location} (phys {phys})"),
                    detail: format!(
                        "Block pointer checksum mismatch (algo={}, lsize={}, psize={}).",
                        bp.cksum_algo, bp.lsize, bp.psize
                    ),
                });
                last_err = Some(invalid(format!(
                    "ZFS_BLK_CHECKSUM_BAD at {location} (phys {phys})"
                )));
            }
        }
    }
    if saw_other_vdev && last_err.is_none() {
        issues.push(BlkCheckIssue {
            code: "ZFS_MISSING_VDEV",
            location: location.to_owned(),
            detail: "Block pointer references a vdev missing from this single-disk image.".into(),
        });
        return Err(invalid("ZFS_MISSING_VDEV: block resides on a missing vdev"));
    }
    Err(last_err.unwrap_or_else(|| invalid("ZFS block pointer has no readable DVA")))
}

type DnodeBlock = (Vec<u8>, Option<&'static str>, bool);

/// Read logical block `blkid` of `dnode`, traversing indirect levels if `dn_nlevels > 1`.
#[allow(clippy::too_many_arguments)]
fn read_dnode_block(
    media: &mut impl Media,
    dnode: &DnodePhys,
    blkid: u64,
    le: bool,
    self_vdev: u32,
    location: &str,
    issues: &mut Vec<BlkCheckIssue>,
    checked: &mut usize,
) -> Result<Option<DnodeBlock>> {
    if dnode.nlevels == 0 || dnode.datablksz == 0 {
        return Ok(None);
    }
    if blkid > dnode.maxblkid {
        return Ok(None);
    }
    let levels = usize::from(dnode.nlevels);
    if levels > 8 {
        return Err(invalid("ZFS dnode indirect depth exceeds safety bound"));
    }
    let epb_shift = if levels > 1 {
        if dnode.indblkshift < 7 || dnode.indblkshift > 20 {
            return Err(invalid("ZFS dnode indblkshift out of bounds"));
        }
        usize::from(dnode.indblkshift - 7)
    } else {
        0
    };
    let mask = if epb_shift > 0 {
        (1u64 << epb_shift) - 1
    } else {
        0
    };
    let top_shift = (levels - 1) * epb_shift;
    let root_idx = blkid.checked_shr(top_shift as u32).unwrap_or(u64::MAX);
    let Some(mut cur_bp) = usize::try_from(root_idx)
        .ok()
        .and_then(|i| dnode.blkptrs.get(i))
        .cloned()
    else {
        return Ok(None);
    };
    let mut cur_le = cur_bp.little_endian || le;
    for lvl in (1..levels).rev() {
        if cur_bp.is_hole() {
            return Ok(Some((vec![0u8; dnode.datablksz as usize], None, false)));
        }
        let (ind_bytes, _) = read_bp(media, &cur_bp, self_vdev, location, issues, checked)?;
        let shift = (lvl - 1) * epb_shift;
        let idx = ((blkid >> shift) & mask) as usize;
        let off = idx.saturating_mul(L::BLKPTR_SIZE);
        let Some(slice) = ind_bytes.get(off..off + L::BLKPTR_SIZE) else {
            return Ok(None);
        };
        let Some(next) = Blkptr::parse(slice, cur_le) else {
            return Ok(None);
        };
        cur_le = next.little_endian || cur_le;
        cur_bp = next;
    }
    if cur_bp.is_hole() {
        return Ok(Some((vec![0u8; dnode.datablksz as usize], None, false)));
    }
    let codec = cur_bp.codec_name();
    let encrypted = cur_bp.encrypted;
    let (data, _) = read_bp(media, &cur_bp, self_vdev, location, issues, checked)?;
    let _ = encrypted;
    Ok(Some((data, codec, cur_bp.encrypted)))
}

#[allow(clippy::too_many_arguments)]
fn read_dnode(
    media: &mut impl Media,
    meta_dnode: &DnodePhys,
    obj_id: u64,
    le: bool,
    self_vdev: u32,
    label: &str,
    issues: &mut Vec<BlkCheckIssue>,
    checked: &mut usize,
) -> Result<Option<DnodePhys>> {
    if meta_dnode.datablksz < L::DNODE_SIZE as u64 {
        return Ok(None);
    }
    let byte_off = obj_id
        .checked_mul(L::DNODE_SIZE as u64)
        .ok_or_else(|| invalid("ZFS object ID overflow"))?;
    let blkid = byte_off / meta_dnode.datablksz;
    let in_blk = (byte_off % meta_dnode.datablksz) as usize;
    let loc = format!("{label} obj {obj_id} (dnode blk {blkid})");
    let Some((blk, _, _)) = read_dnode_block(
        media, meta_dnode, blkid, le, self_vdev, &loc, issues, checked,
    )?
    else {
        return Ok(None);
    };
    let Some(slice) = blk.get(in_blk..in_blk + L::DNODE_SIZE) else {
        return Ok(None);
    };
    Ok(DnodePhys::parse(slice, le))
}

#[allow(clippy::too_many_arguments)]
fn read_zap_map(
    media: &mut impl Media,
    meta_dnode: &DnodePhys,
    obj_id: u64,
    le: bool,
    self_vdev: u32,
    label: &str,
    issues: &mut Vec<BlkCheckIssue>,
    checked: &mut usize,
) -> Result<BTreeMap<String, ZapEntry>> {
    let Some(dn) = read_dnode(
        media, meta_dnode, obj_id, le, self_vdev, label, issues, checked,
    )?
    else {
        return Ok(BTreeMap::new());
    };
    let mut blocks = Vec::new();
    let max_blks = dn.maxblkid.min(255);
    for b in 0..=max_blks {
        let loc = format!("{label} zap obj {obj_id} blk {b}");
        if let Some((data, _, _)) =
            read_dnode_block(media, &dn, b, le, self_vdev, &loc, issues, checked)?
        {
            blocks.push(data);
        }
    }
    Ok(zap::parse_zap(&blocks, le))
}

#[allow(clippy::too_many_arguments)]
fn load_sa_tables(
    media: &mut impl Media,
    meta_dnode: &DnodePhys,
    sa_attrs_obj: u64,
    le: bool,
    self_vdev: u32,
    label: &str,
    issues: &mut Vec<BlkCheckIssue>,
    checked: &mut usize,
) -> (BTreeMap<u16, Vec<u16>>, BTreeMap<u16, usize>) {
    let mut layouts = BTreeMap::new();
    let mut attr_lens = BTreeMap::new();
    let Ok(sa_master) = read_zap_map(
        media,
        meta_dnode,
        sa_attrs_obj,
        le,
        self_vdev,
        label,
        issues,
        checked,
    ) else {
        return (layouts, attr_lens);
    };
    if let Some(reg_obj) = sa_master.get("REGISTRY").map(|e| e.value_u64)
        && let Ok(reg) = read_zap_map(
            media, meta_dnode, reg_obj, le, self_vdev, label, issues, checked,
        )
    {
        for entry in reg.values() {
            let v = entry.value_u64;
            let attr_id = (v & 0xFFFF) as u16;
            let len = ((v >> 16) & 0xFFFF) as usize;
            attr_lens.insert(attr_id, len);
        }
    }
    if let Some(lay_obj) = sa_master.get("LAYOUTS").map(|e| e.value_u64)
        && let Ok(lay) = read_zap_map(
            media, meta_dnode, lay_obj, le, self_vdev, label, issues, checked,
        )
    {
        for (k, entry) in lay {
            if let Ok(layout_id) = k.parse::<u16>()
                && entry.int_len == 2
            {
                let mut ids = Vec::new();
                for pair in entry.raw_bytes.as_chunks::<2>().0 {
                    ids.push(u16::from_be_bytes([pair[0], pair[1]]));
                }
                layouts.insert(layout_id, ids);
            }
        }
    }
    (layouts, attr_lens)
}

fn read_znode_meta(
    dn: &DnodePhys,
    le: bool,
    layouts: &BTreeMap<u16, Vec<u16>>,
    attr_lens: &BTreeMap<u16, usize>,
) -> Option<ZnodeMeta> {
    match dn.bonus_type {
        L::DMU_OT_ZNODE => ZnodeMeta::parse_znode(&dn.bonus, le),
        L::DMU_OT_SA => ZnodeMeta::parse_sa(&dn.bonus, le, layouts, attr_lens),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn is_dataset_encrypted(
    media: &mut impl Media,
    meta_dnode: &DnodePhys,
    ds_phys: &DslDatasetPhys,
    dir_phys: Option<&DslDirPhys>,
    le: bool,
    self_vdev: u32,
    issues: &mut Vec<BlkCheckIssue>,
    checked: &mut usize,
) -> bool {
    if ds_phys.bp.encrypted {
        return true;
    }
    if (ds_phys.flags & 0x20) != 0 {
        return true;
    }
    if let Some(dir) = dir_phys
        && dir.props_zapobj > 0
        && let Ok(props) = read_zap_map(
            media,
            meta_dnode,
            dir.props_zapobj,
            le,
            self_vdev,
            "dsl_dir_props",
            issues,
            checked,
        )
        && props.get("encryption").is_some_and(|e| e.value_u64 > 0)
    {
        return true;
    }
    false
}

struct WalkedFile {
    path: String,
    name: String,
    obj_id: u64,
    meta: ZnodeMeta,
    dnode: DnodePhys,
    le: bool,
    compressed_codec: Option<&'static str>,
    encrypted: bool,
    missing_vdev: bool,
    runs: Vec<Run>,
}

struct DatasetWalk {
    name: String,
    obj_id: u64,
    is_snapshot: bool,
    creation_txg: u64,
    creation_time: u64,
    encrypted: bool,
    files: Vec<WalkedFile>,
}

impl Volume {
    /// Open a ZFS pool image read-only from its vdev labels, uberblock ring, MOS, and ZPL trees.
    pub(crate) fn open(media: &mut impl Media, _progress: &Progress) -> Result<Self> {
        let offsets = L::label_offsets(media.len());
        if offsets.is_empty() {
            return Err(invalid("image is too small to hold a ZFS vdev label"));
        }
        let mut config = PoolConfig {
            label_count: offsets.len(),
            ..Default::default()
        };
        let mut warnings = Vec::new();
        let mut check_issues = Vec::new();
        let mut checked_blocks = 0usize;

        let mut parsed_nv = false;
        for (idx, &lab_off) in offsets.iter().enumerate() {
            let Some(nv_off) = lab_off.checked_add(L::VDEV_LABEL_NV_OFF) else {
                continue;
            };
            let Ok(nv_buf) = read_vec(
                media,
                nv_off,
                L::VDEV_LABEL_NV_SIZE as u64,
                L::VDEV_LABEL_NV_SIZE as u64,
            ) else {
                continue;
            };
            if nv_buf[0] != 1 || nv_buf[1] > 1 {
                continue;
            }
            let eck_le = nv_buf[1] == 1;
            let eck_status = verify_eck(&nv_buf, nv_off, eck_le);
            if eck_status == ChecksumStatus::Mismatch {
                config.label_checksum_errors += 1;
                check_issues.push(BlkCheckIssue {
                    code: "ZFS_LABEL_CHECKSUM_BAD",
                    location: format!("label L{idx} nvlist (offset {nv_off})"),
                    detail: format!("Vdev label L{idx} nvlist failed zio_eck_t SHA-256 checksum."),
                });
            }
            if let Ok(map) = parse_packed_nvlist(&nv_buf) {
                config.valid_labels += 1;
                if !parsed_nv {
                    parsed_nv = true;
                    config.name = map
                        .get("name")
                        .and_then(NvValue::as_str)
                        .unwrap_or("unnamed")
                        .to_owned();
                    config.pool_guid = map.get("pool_guid").and_then(NvValue::as_u64).unwrap_or(0);
                    config.version = map.get("version").and_then(NvValue::as_u64).unwrap_or(5000);
                    if let Some(vt) = map.get("vdev_tree").and_then(NvValue::as_nvlist) {
                        config.ashift = vt.get("ashift").and_then(NvValue::as_u64).unwrap_or(9);
                        config.vdev_id = vt.get("id").and_then(NvValue::as_u64).unwrap_or(0) as u32;
                        config.vdev_type = vt
                            .get("type")
                            .and_then(NvValue::as_str)
                            .unwrap_or("disk")
                            .to_owned();
                        let children = vt
                            .get("children")
                            .and_then(NvValue::as_nvlist_array)
                            .unwrap_or(&[]);
                        config.top_level_children = children.len();
                        if matches!(
                            config.vdev_type.as_str(),
                            "raidz" | "raidz1" | "raidz2" | "raidz3" | "draid"
                        ) || (config.vdev_type == "root" && children.len() > 1)
                        {
                            config.incomplete_vdev = true;
                        }
                        if config.vdev_type == "mirror" && children.len() > 1 {
                            push_warning(
                                &mut warnings,
                                "ZFS_MIRROR_SINGLE_MEMBER Reading from one surviving member of a ZFS mirror pool."
                                    .into(),
                            );
                        }
                    }
                }
            }
        }
        if config.incomplete_vdev {
            push_warning(
                &mut warnings,
                "ZFS_MISSING_VDEV Pool uses RAID-Z or multiple top-level vdevs; only single-vdev or mirror pools can be read from one image."
                    .into(),
            );
        }

        // Scan uberblock rings across all labels L0..L3.
        let ub_stride = (1u64 << config.ashift.clamp(10, 14)).min(L::VDEV_LABEL_UB_SIZE as u64);
        let slots_per_label = (L::VDEV_LABEL_UB_SIZE as u64 / ub_stride) as usize;
        let mut raw_ubers: Vec<Uberblock> = Vec::new();
        for (lidx, &lab_off) in offsets.iter().enumerate() {
            let Some(ub_base) = lab_off.checked_add(L::VDEV_LABEL_UB_OFF) else {
                continue;
            };
            for slot in 0..slots_per_label {
                let at = ub_base + (slot as u64) * ub_stride;
                let Ok(buf) = read_vec(media, at, ub_stride, ub_stride) else {
                    continue;
                };
                if let Some(ub) = Uberblock::parse(&buf, lidx, at) {
                    if !ub.checksum_ok {
                        check_issues.push(BlkCheckIssue {
                            code: "ZFS_UB_CHECKSUM_BAD",
                            location: format!("label L{lidx} uberblock slot {slot} (offset {at})"),
                            detail: format!(
                                "Uberblock txg={} failed zio_eck_t SHA-256 verification.",
                                ub.txg
                            ),
                        });
                    }
                    raw_ubers.push(ub);
                }
            }
        }

        let mut valid_by_txg: BTreeMap<u64, Uberblock> = BTreeMap::new();
        for ub in &raw_ubers {
            if ub.checksum_ok && ub.txg > 0 && !ub.rootbp.is_hole() {
                valid_by_txg.entry(ub.txg).or_insert_with(|| ub.clone());
            }
        }
        if valid_by_txg.is_empty() {
            return Err(invalid(
                "no valid checksum-verified ZFS uberblock (0x00BAB10C) found in vdev labels",
            ));
        }

        let mut desc_ubers: Vec<Uberblock> = valid_by_txg.into_values().collect();
        desc_ubers.sort_by_key(|a| std::cmp::Reverse(a.txg));
        let active_uber = desc_ubers[0].clone();
        let prior_ubers: Vec<Uberblock> = desc_ubers
            .iter()
            .skip(1)
            .take(MAX_PRIOR_UBERS)
            .cloned()
            .collect();

        let (active_ds, mut plans) = Self::read_txg_datasets(
            media,
            &active_uber,
            config.vdev_id,
            true,
            &mut warnings,
            &mut check_issues,
            &mut checked_blocks,
        )?;
        let mut datasets = Vec::new();
        let mut live_keys: BTreeMap<String, (u64, i64, String)> = BTreeMap::new();
        let mut seen_hist: BTreeSet<(String, String)> = BTreeSet::new();

        for ds in active_ds {
            let live_files = if !ds.is_snapshot { ds.files.len() } else { 0 };
            if ds.encrypted {
                push_warning(
                    &mut warnings,
                    format!(
                        "ZFS_ENCRYPTED Dataset '{}' uses ZFS native encryption and cannot be decrypted without the key.",
                        ds.name
                    ),
                );
            }
            datasets.push(DatasetInfo {
                name: ds.name.clone(),
                object_id: ds.obj_id,
                is_snapshot: ds.is_snapshot,
                creation_txg: ds.creation_txg,
                creation_time: ds.creation_time,
                encrypted: ds.encrypted,
                live_files,
            });
            if !ds.is_snapshot {
                for f in ds.files {
                    if !f.encrypted
                        && let Ok(bytes) = Self::eval_file_bytes(
                            media,
                            &f,
                            config.vdev_id,
                            &mut check_issues,
                            &mut checked_blocks,
                        )
                    {
                        let sha = sha256_hex(&bytes);
                        live_keys.insert(f.path.clone(), (f.meta.size, f.meta.mtime, sha));
                    }
                    let mut flags = Vec::new();
                    if let Some(codec) = f.compressed_codec {
                        forensics::push_flag(
                            &mut flags,
                            &format!("ZFS_COMPRESS_{}", codec.to_ascii_uppercase()),
                        );
                    }
                    if f.encrypted {
                        forensics::push_flag(&mut flags, "ZFS_ENCRYPTED");
                    }
                    if f.missing_vdev {
                        forensics::push_flag(&mut flags, "ZFS_MISSING_VDEV");
                    }
                    plans.push(FilePlan {
                        dataset_name: ds.name.clone(),
                        dataset_obj: ds.obj_id,
                        path: f.path,
                        name: f.name,
                        obj_id: f.obj_id,
                        meta: f.meta,
                        dnode: f.dnode,
                        le: f.le,
                        txg: active_uber.txg,
                        engine: Engine::Live,
                        confidence: "LIVE",
                        is_prev_version: false,
                        encrypted: f.encrypted,
                        missing_vdev: f.missing_vdev,
                        compressed_codec: f.compressed_codec,
                        flags,
                        details: vec![format!("ZFS live file in dataset '{}'", ds.name)],
                        runs: f.runs,
                    });
                }
            }
        }

        // Now add snapshot files (`Engine::Snapshot`) from the active uberblock.
        let active_snap_plans: Vec<FilePlan> = std::mem::take(&mut plans);
        let mut final_plans = Vec::new();
        let mut snap_only = Vec::new();
        for p in active_snap_plans {
            if p.engine == Engine::Snapshot {
                snap_only.push(p);
            } else {
                final_plans.push(p);
            }
        }
        for mut sp in snap_only {
            let sha = if !sp.encrypted {
                Self::eval_file_bytes_raw(
                    media,
                    &sp,
                    config.vdev_id,
                    &mut check_issues,
                    &mut checked_blocks,
                )
                .ok()
                .map(|b| sha256_hex(&b))
                .unwrap_or_default()
            } else {
                String::new()
            };
            if let Some((_, _, live_sha)) = live_keys.get(&sp.path) {
                if !sha.is_empty() && live_sha == &sha {
                    continue;
                }
                sp.is_prev_version = true;
            }
            if !sha.is_empty() {
                seen_hist.insert((sp.path.clone(), sha));
            }
            final_plans.push(sp);
        }

        // Tier 2: earlier valid uberblocks (`Engine::Checkpoint`).
        for ub in &prior_ubers {
            let Ok((older_ds, _)) = Self::read_txg_datasets(
                media,
                ub,
                config.vdev_id,
                false,
                &mut warnings,
                &mut Vec::new(),
                &mut checked_blocks,
            ) else {
                continue;
            };
            for ds in older_ds {
                if ds.is_snapshot {
                    continue;
                }
                for f in ds.files {
                    let sha = if !f.encrypted {
                        let mut dummy_issues = Vec::new();
                        Self::eval_file_bytes(
                            media,
                            &f,
                            config.vdev_id,
                            &mut dummy_issues,
                            &mut checked_blocks,
                        )
                        .ok()
                        .map(|b| sha256_hex(&b))
                        .unwrap_or_default()
                    } else {
                        String::new()
                    };
                    let is_prev = if let Some((_, _, live_sha)) = live_keys.get(&f.path) {
                        if !sha.is_empty() && live_sha == &sha {
                            continue;
                        }
                        true
                    } else {
                        false
                    };
                    if !sha.is_empty() && !seen_hist.insert((f.path.clone(), sha)) {
                        continue;
                    }
                    let mut flags = Vec::new();
                    if let Some(codec) = f.compressed_codec {
                        forensics::push_flag(
                            &mut flags,
                            &format!("ZFS_COMPRESS_{}", codec.to_ascii_uppercase()),
                        );
                    }
                    if f.encrypted {
                        forensics::push_flag(&mut flags, "ZFS_ENCRYPTED");
                    }
                    if f.missing_vdev {
                        forensics::push_flag(&mut flags, "ZFS_MISSING_VDEV");
                    }
                    final_plans.push(FilePlan {
                        dataset_name: ds.name.clone(),
                        dataset_obj: ds.obj_id,
                        path: f.path,
                        name: f.name,
                        obj_id: f.obj_id,
                        meta: f.meta,
                        dnode: f.dnode,
                        le: f.le,
                        txg: ub.txg,
                        engine: Engine::Checkpoint,
                        confidence: "CHECKPOINT",
                        is_prev_version: is_prev,
                        encrypted: f.encrypted,
                        missing_vdev: f.missing_vdev,
                        compressed_codec: f.compressed_codec,
                        flags,
                        details: vec![format!(
                            "ZFS earlier uberblock checkpoint txg={} dataset='{}'",
                            ub.txg, ds.name
                        )],
                        runs: f.runs,
                    });
                }
            }
        }

        if !check_issues.is_empty() {
            for ci in &check_issues {
                push_warning(&mut warnings, format!("{} {}", ci.code, ci.detail));
            }
        }

        Ok(Self {
            config,
            active_uber,
            all_ubers: raw_ubers,
            prior_ubers,
            datasets,
            plans: final_plans,
            warnings,
            check_issues,
            checked_blocks,
        })
    }

    fn read_txg_datasets(
        media: &mut impl Media,
        ub: &Uberblock,
        self_vdev: u32,
        collect_snapshots: bool,
        warnings: &mut Vec<String>,
        issues: &mut Vec<BlkCheckIssue>,
        checked: &mut usize,
    ) -> Result<(Vec<DatasetWalk>, Vec<FilePlan>)> {
        let le = ub.little_endian;
        let (mos_raw, _) = read_bp(
            media,
            &ub.rootbp,
            self_vdev,
            &format!("MOS (txg {})", ub.txg),
            issues,
            checked,
        )?;
        if mos_raw.len() < L::OBJSET_PHYS_SIZE {
            return Err(invalid("ZFS MOS objset_phys_t truncated"));
        }
        let os_type = L::u64_end(&mos_raw, 0x600, le).unwrap_or(L::DMU_OST_META);
        if os_type != L::DMU_OST_META && os_type != 0 {
            return Err(invalid(format!("unexpected ZFS MOS os_type {os_type}")));
        }
        let Some(meta_dnode) = DnodePhys::parse(&mos_raw[0..L::DNODE_SIZE], le) else {
            return Err(invalid("ZFS MOS meta dnode invalid"));
        };
        let obj_dir = read_zap_map(media, &meta_dnode, 1, le, self_vdev, "MOS", issues, checked)?;
        let Some(root_dsl_obj) = obj_dir.get("root_dataset").map(|e| e.value_u64) else {
            return Err(invalid("ZFS MOS object directory missing root_dataset"));
        };

        let mut datasets = Vec::new();
        let mut snap_plans = Vec::new();
        let mut visited_dirs = BTreeSet::new();
        let mut visited_ds = BTreeSet::new();
        let mut stack = vec![(root_dsl_obj, String::new(), 0usize)];

        while let Some((dir_obj, prefix, depth)) = stack.pop() {
            if depth > MAX_DIR_DEPTH
                || datasets.len() >= MAX_DATASETS
                || !visited_dirs.insert(dir_obj)
            {
                continue;
            }
            let Some(dir_dn) = read_dnode(
                media,
                &meta_dnode,
                dir_obj,
                le,
                self_vdev,
                "MOS",
                issues,
                checked,
            )?
            else {
                continue;
            };
            if dir_dn.obj_type != L::DMU_OT_DSL_DIR {
                continue;
            }
            let Some(dir_phys) = DslDirPhys::parse(&dir_dn.bonus, le) else {
                continue;
            };
            let ds_name = if prefix.is_empty() {
                "$ROOT".to_owned()
            } else {
                prefix.clone()
            };

            // Read head dataset if present.
            if dir_phys.head_dataset_obj > 0
                && visited_ds.insert(dir_phys.head_dataset_obj)
                && let Some((head_ds, head_phys)) = Self::read_single_dataset(
                    media,
                    &meta_dnode,
                    dir_phys.head_dataset_obj,
                    &ds_name,
                    false,
                    Some(&dir_phys),
                    le,
                    self_vdev,
                    issues,
                    checked,
                )
            {
                let mut snap_objs: Vec<(String, u64)> = Vec::new();
                if collect_snapshots {
                    if head_phys.snapnames_zapobj > 0
                        && let Ok(snaps) = read_zap_map(
                            media,
                            &meta_dnode,
                            head_phys.snapnames_zapobj,
                            le,
                            self_vdev,
                            "MOS",
                            issues,
                            checked,
                        )
                    {
                        for (sname, entry) in snaps {
                            snap_objs.push((sname, entry.value_u64));
                        }
                    }
                    // Also follow prev_snap_obj linked list up to MAX_SNAPSHOTS.
                    let mut prev = head_phys.prev_snap_obj;
                    let mut steps = 0usize;
                    while prev > 0 && steps < MAX_SNAPSHOTS {
                        steps += 1;
                        if !snap_objs.iter().any(|(_, id)| *id == prev) {
                            snap_objs.push((format!("snap-{prev}"), prev));
                        }
                        let Ok(Some(pdn)) = read_dnode(
                            media,
                            &meta_dnode,
                            prev,
                            le,
                            self_vdev,
                            "MOS",
                            issues,
                            checked,
                        ) else {
                            break;
                        };
                        let Some(pds) = DslDatasetPhys::parse(&pdn.bonus, le) else {
                            break;
                        };
                        prev = pds.prev_snap_obj;
                    }
                }
                datasets.push(head_ds);

                for (sname, sobj) in snap_objs.into_iter().take(MAX_SNAPSHOTS) {
                    if !visited_ds.insert(sobj) {
                        continue;
                    }
                    let full_snap = format!("{ds_name}@{sname}");
                    if let Some((sds, _)) = Self::read_single_dataset(
                        media,
                        &meta_dnode,
                        sobj,
                        &full_snap,
                        true,
                        Some(&dir_phys),
                        le,
                        self_vdev,
                        issues,
                        checked,
                    ) {
                        if sds.encrypted {
                            push_warning(
                                warnings,
                                format!(
                                    "ZFS_ENCRYPTED Snapshot '{full_snap}' uses ZFS native encryption."
                                ),
                            );
                        }
                        for f in &sds.files {
                            let mut flags = Vec::new();
                            if let Some(codec) = f.compressed_codec {
                                forensics::push_flag(
                                    &mut flags,
                                    &format!("ZFS_COMPRESS_{}", codec.to_ascii_uppercase()),
                                );
                            }
                            if f.encrypted {
                                forensics::push_flag(&mut flags, "ZFS_ENCRYPTED");
                            }
                            if f.missing_vdev {
                                forensics::push_flag(&mut flags, "ZFS_MISSING_VDEV");
                            }
                            snap_plans.push(FilePlan {
                                dataset_name: full_snap.clone(),
                                dataset_obj: sds.obj_id,
                                path: f.path.clone(),
                                name: f.name.clone(),
                                obj_id: f.obj_id,
                                meta: f.meta.clone(),
                                dnode: f.dnode.clone(),
                                le: f.le,
                                txg: sds.creation_txg,
                                engine: Engine::Snapshot,
                                confidence: "SNAPSHOT",
                                is_prev_version: false,
                                encrypted: f.encrypted,
                                missing_vdev: f.missing_vdev,
                                compressed_codec: f.compressed_codec,
                                flags,
                                details: vec![format!("ZFS snapshot '{full_snap}'")],
                                runs: f.runs.clone(),
                            });
                        }
                        datasets.push(sds);
                    }
                }
            }

            if dir_phys.child_dir_zapobj > 0
                && let Ok(children) = read_zap_map(
                    media,
                    &meta_dnode,
                    dir_phys.child_dir_zapobj,
                    le,
                    self_vdev,
                    "MOS",
                    issues,
                    checked,
                )
            {
                for (cname, entry) in children {
                    if cname.starts_with('$') {
                        continue;
                    }
                    let next_name = if prefix.is_empty() {
                        cname
                    } else {
                        format!("{prefix}/{cname}")
                    };
                    stack.push((entry.value_u64, next_name, depth + 1));
                }
            }
        }

        Ok((datasets, snap_plans))
    }

    #[allow(clippy::too_many_arguments)]
    fn read_single_dataset(
        media: &mut impl Media,
        mos_meta: &DnodePhys,
        ds_obj: u64,
        name: &str,
        is_snapshot: bool,
        dir_phys: Option<&DslDirPhys>,
        le: bool,
        self_vdev: u32,
        issues: &mut Vec<BlkCheckIssue>,
        checked: &mut usize,
    ) -> Option<(DatasetWalk, DslDatasetPhys)> {
        let ds_dn = read_dnode(
            media, mos_meta, ds_obj, le, self_vdev, "MOS", issues, checked,
        )
        .ok()??;
        if ds_dn.obj_type != L::DMU_OT_DSL_DATASET {
            return None;
        }
        let ds_phys = DslDatasetPhys::parse(&ds_dn.bonus, le)?;
        let encrypted = is_dataset_encrypted(
            media, mos_meta, &ds_phys, dir_phys, le, self_vdev, issues, checked,
        );
        if encrypted || ds_phys.bp.is_hole() {
            return Some((
                DatasetWalk {
                    name: name.to_owned(),
                    obj_id: ds_obj,
                    is_snapshot,
                    creation_txg: ds_phys.creation_txg,
                    creation_time: ds_phys.creation_time,
                    encrypted,
                    files: Vec::new(),
                },
                ds_phys,
            ));
        }
        let Ok((os_raw, _)) = read_bp(
            media,
            &ds_phys.bp,
            self_vdev,
            &format!("dataset '{name}' objset"),
            issues,
            checked,
        ) else {
            return Some((
                DatasetWalk {
                    name: name.to_owned(),
                    obj_id: ds_obj,
                    is_snapshot,
                    creation_txg: ds_phys.creation_txg,
                    creation_time: ds_phys.creation_time,
                    encrypted: false,
                    files: Vec::new(),
                },
                ds_phys,
            ));
        };
        if os_raw.len() < L::OBJSET_PHYS_SIZE {
            return None;
        }
        let os_le = ds_phys.bp.little_endian || le;
        let os_type = L::u64_end(&os_raw, 0x600, os_le).unwrap_or(0);
        if os_type != L::DMU_OST_ZFS {
            return None;
        }
        let meta_dnode = DnodePhys::parse(&os_raw[0..L::DNODE_SIZE], os_le)?;
        let master = read_zap_map(
            media,
            &meta_dnode,
            1,
            os_le,
            self_vdev,
            name,
            issues,
            checked,
        )
        .ok()?;
        let root_obj = master.get("ROOT").map(|e| e.value_u64)?;
        let (layouts, attr_lens) = match master.get("SA_ATTRS").map(|e| e.value_u64) {
            Some(sa_obj) if sa_obj > 0 => load_sa_tables(
                media,
                &meta_dnode,
                sa_obj,
                os_le,
                self_vdev,
                name,
                issues,
                checked,
            ),
            _ => (BTreeMap::new(), BTreeMap::new()),
        };

        let mut files = Vec::new();
        let mut visited_dirs = BTreeSet::new();
        let mut stack = vec![(root_obj, String::from("/"), 0usize)];
        while let Some((dir_obj, dir_path, depth)) = stack.pop() {
            if depth > MAX_DIR_DEPTH || files.len() >= MAX_OBJECTS || !visited_dirs.insert(dir_obj)
            {
                continue;
            }
            let Ok(entries) = read_zap_map(
                media,
                &meta_dnode,
                dir_obj,
                os_le,
                self_vdev,
                name,
                issues,
                checked,
            ) else {
                continue;
            };
            for (raw_name, entry) in entries {
                if raw_name == "." || raw_name == ".." {
                    continue;
                }
                let child_obj = entry.value_u64 & 0x0000_FFFF_FFFF_FFFF;
                let dtype = ((entry.value_u64 >> 60) & 0xF) as u8;
                let clean = sanitize_component(&raw_name);
                let child_path = if dir_path == "/" {
                    format!("/{clean}")
                } else {
                    format!("{dir_path}/{clean}")
                };
                let Ok(Some(dn)) = read_dnode(
                    media,
                    &meta_dnode,
                    child_obj,
                    os_le,
                    self_vdev,
                    name,
                    issues,
                    checked,
                ) else {
                    continue;
                };
                if dtype == L::DT_DIR || dn.obj_type == L::DMU_OT_DIRECTORY_CONTENTS {
                    stack.push((child_obj, child_path, depth + 1));
                } else if dtype == L::DT_REG
                    || dtype == 0
                    || dn.obj_type == L::DMU_OT_PLAIN_FILE_CONTENTS
                {
                    let meta =
                        read_znode_meta(&dn, os_le, &layouts, &attr_lens).unwrap_or_default();
                    let is_dir_mode = (meta.mode & 0o17_0000) == 0o04_0000;
                    if is_dir_mode {
                        stack.push((child_obj, child_path, depth + 1));
                        continue;
                    }
                    let mut compressed_codec = None;
                    let mut file_encrypted = false;
                    let mut missing_vdev = false;
                    let mut runs = Vec::new();
                    let bs = dn.datablksz.max(512);
                    for (idx, bp) in dn.blkptrs.iter().enumerate() {
                        if bp.is_hole() {
                            continue;
                        }
                        if compressed_codec.is_none() {
                            compressed_codec = bp.codec_name();
                        }
                        if bp.encrypted {
                            file_encrypted = true;
                        }
                        if bp.dvas.iter().all(|d| d.is_empty() || d.vdev != self_vdev)
                            && bp.dvas.iter().any(|d| !d.is_empty())
                        {
                            missing_vdev = true;
                        }
                        if let Some(dva) = bp
                            .dvas
                            .iter()
                            .find(|d| !d.is_empty() && d.vdev == self_vdev)
                            && let Some(phys) = dva.physical_offset()
                            && bp.codec_name().is_none()
                        {
                            runs.push(Run {
                                logical: idx as u64,
                                physical: phys / bs,
                                length: 1,
                                unwritten: false,
                            });
                        }
                    }
                    let prefix_path = if name == "$ROOT" {
                        child_path
                    } else if is_snapshot {
                        format!("/{}{}", name.replace('@', "/@"), child_path)
                    } else {
                        format!("/{name}{child_path}")
                    };
                    files.push(WalkedFile {
                        path: prefix_path,
                        name: clean,
                        obj_id: child_obj,
                        meta,
                        dnode: dn,
                        le: os_le,
                        compressed_codec,
                        encrypted: file_encrypted,
                        missing_vdev,
                        runs,
                    });
                } else if dtype == L::DT_LNK {
                    let _ = child_path;
                }
            }
        }
        files.sort_by(|a, b| a.path.cmp(&b.path));
        Some((
            DatasetWalk {
                name: name.to_owned(),
                obj_id: ds_obj,
                is_snapshot,
                creation_txg: ds_phys.creation_txg,
                creation_time: ds_phys.creation_time,
                encrypted: false,
                files,
            },
            ds_phys,
        ))
    }

    fn eval_file_bytes(
        media: &mut impl Media,
        f: &WalkedFile,
        self_vdev: u32,
        issues: &mut Vec<BlkCheckIssue>,
        checked: &mut usize,
    ) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(usize::try_from(f.meta.size.min(1 << 20)).unwrap_or(0));
        let bs = f.dnode.datablksz;
        if f.meta.size == 0 || bs == 0 {
            return Ok(out);
        }
        let nblks = f.meta.size.div_ceil(bs);
        let mut rem = f.meta.size;
        for b in 0..nblks {
            let take = rem.min(bs) as usize;
            match read_dnode_block(
                media, &f.dnode, b, f.le, self_vdev, &f.path, issues, checked,
            )? {
                Some((data, _, _)) => {
                    let avail = data.len().min(take);
                    out.extend_from_slice(&data[..avail]);
                    if avail < take {
                        out.resize(out.len() + (take - avail), 0);
                    }
                }
                None => out.resize(out.len() + take, 0),
            }
            rem -= take as u64;
        }
        Ok(out)
    }

    fn eval_file_bytes_raw(
        media: &mut impl Media,
        p: &FilePlan,
        self_vdev: u32,
        issues: &mut Vec<BlkCheckIssue>,
        checked: &mut usize,
    ) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let bs = p.dnode.datablksz;
        if p.meta.size == 0 || bs == 0 {
            return Ok(out);
        }
        let nblks = p.meta.size.div_ceil(bs);
        let mut rem = p.meta.size;
        for b in 0..nblks {
            let take = rem.min(bs) as usize;
            match read_dnode_block(
                media, &p.dnode, b, p.le, self_vdev, &p.path, issues, checked,
            )? {
                Some((data, _, _)) => {
                    let avail = data.len().min(take);
                    out.extend_from_slice(&data[..avail]);
                    if avail < take {
                        out.resize(out.len() + (take - avail), 0);
                    }
                }
                None => out.resize(out.len() + take, 0),
            }
            rem -= take as u64;
        }
        Ok(out)
    }

    fn plan_event(p: &FilePlan) -> Event {
        let kind = if p.engine == Engine::Live {
            "LIVE"
        } else if p.is_prev_version {
            "PREV_VERSION"
        } else {
            "DELETED"
        };
        let status = if p.encrypted || p.missing_vdev {
            "PARTIAL"
        } else if p.engine == Engine::Live {
            "LIVE"
        } else {
            "VERIFIED"
        };
        Event {
            attributes: Some(attributes_from(&p.meta)),
            ino: u32::try_from(p.obj_id).ok(),
            generation: u32::try_from(((p.txg & 0xFFFF) << 16) | (p.dataset_obj & 0xFFFF)).ok(),
            size: p.meta.size,
            atime: Some(p.meta.atime),
            mtime: Some(p.meta.mtime),
            ctime: Some(p.meta.ctime),
            crtime: Some(p.meta.crtime),
            uid: Some(p.meta.uid),
            deleted_at: None,
            deleted_seq: (p.engine != Engine::Live).then_some(p.txg as u32),
            commit_time: None,
            name: p.name.clone(),
            path: p.path.clone(),
            name_evidence: vec![p.path.clone()],
            runs: p.runs.clone(),
            kind: kind.into(),
            status: status.into(),
            trusted: true,
            evidence: Evidence {
                engine: p.engine,
                name_status: NameStatus::Verified,
                git_oid: None,
                name_hypotheses: Vec::new(),
                duplicate_group: None,
                orphan_map: None,
                confidence: p.confidence.into(),
                flags: p.flags.clone(),
                size_known: true,
                size_exact: true,
                variables: Vec::new(),
                details: p.details.clone(),
                reused_by: Vec::new(),
            },
        }
    }

    fn stream_plan(
        &self,
        media: &mut impl Media,
        p: &FilePlan,
        mut event: Event,
        out: &mut dyn Write,
    ) -> Result<Candidate> {
        let mut hasher = forensics::hashes::MultiHasher::new();
        let mut damage = Vec::new();
        let mut issues = Vec::new();
        let mut checked = 0usize;
        let file_size = p.meta.size;
        let bs = p.dnode.datablksz;
        let mut mapped_bytes = 0u64;
        let mut nonzero = false;
        let mut cursor = 0u64;

        let mut emit = |bytes: &[u8], nz: &mut bool| -> Result<()> {
            if !*nz && bytes.iter().any(|&b| b != 0) {
                *nz = true;
            }
            out.write_all(bytes)?;
            hasher.update(bytes);
            Ok(())
        };

        if p.encrypted {
            forensics::push_flag(&mut event.evidence.flags, "ZFS_ENCRYPTED");
            event
                .evidence
                .details
                .push("ZFS native encryption: payload cannot be decrypted without key.".into());
            if file_size > 0 {
                damage.push([0, file_size]);
                let zeros = vec![0u8; (file_size as usize).min(1 << 20)];
                let mut left = file_size;
                while left > 0 {
                    let take = left.min(zeros.len() as u64) as usize;
                    emit(&zeros[..take], &mut nonzero)?;
                    left -= take as u64;
                }
            }
        } else if file_size > 0 && bs > 0 {
            let nblks = file_size.div_ceil(bs);
            for b in 0..nblks {
                let take = file_size.saturating_sub(cursor).min(bs) as usize;
                let end = cursor + take as u64;
                match read_dnode_block(
                    media,
                    &p.dnode,
                    b,
                    p.le,
                    self.config.vdev_id,
                    &p.path,
                    &mut issues,
                    &mut checked,
                ) {
                    Ok(Some((data, _, _))) => {
                        let avail = data.len().min(take);
                        emit(&data[..avail], &mut nonzero)?;
                        mapped_bytes += avail as u64;
                        if avail < take {
                            damage.push([cursor + avail as u64, end]);
                            emit(&vec![0u8; take - avail], &mut nonzero)?;
                        }
                    }
                    Ok(None) => {
                        emit(&vec![0u8; take], &mut nonzero)?;
                    }
                    Err(e) => {
                        damage.push([cursor, end]);
                        if e.to_string().contains("ZFS_ENCRYPTED") {
                            forensics::push_flag(&mut event.evidence.flags, "ZFS_ENCRYPTED");
                        } else if e.to_string().contains("ZFS_MISSING_VDEV") {
                            forensics::push_flag(&mut event.evidence.flags, "ZFS_MISSING_VDEV");
                        } else {
                            forensics::push_flag(&mut event.evidence.flags, "ZFS_DECODE_FAILED");
                        }
                        event
                            .evidence
                            .details
                            .push(format!("block {b} failed: {e}"));
                        emit(&vec![0u8; take], &mut nonzero)?;
                    }
                }
                cursor = end;
            }
        }

        let is_live = event.is_live();
        event.status = if is_live {
            if !damage.is_empty() || media.impaired() {
                "PARTIAL"
            } else {
                "LIVE"
            }
        } else if !damage.is_empty() {
            "PARTIAL"
        } else if media.impaired() {
            "UNVERIFIED"
        } else if !nonzero && file_size > 0 {
            "TRIMMED_SUSPECT"
        } else {
            "VERIFIED"
        }
        .into();

        let digests = hasher.finalize();
        let mut candidate = Candidate {
            event,
            free_block_ratio: if is_live || file_size == 0 {
                0.0
            } else {
                mapped_bytes as f64 / file_size as f64
            },
            damaged_ranges: damage,
            content_sha256: digests.sha256.clone(),
            content_sha1: None,
            content_md5: None,
            entropy: None,
            mime: None,
            yara_matches: Vec::new(),
        };
        forensics::enrich_candidate(&mut candidate, digests);
        Ok(candidate)
    }

    /// Return candidates matching `only` (or all when `only` is empty).
    pub(crate) fn candidates_filtered(
        &self,
        media: &mut impl Media,
        progress: &Progress,
        only: &[String],
    ) -> Result<Vec<Candidate>> {
        let mut phase = progress.phase(
            "zfs_candidates",
            "Check ZFS candidates",
            self.plans.len() as u64,
        )?;
        let mut out = Vec::new();
        for p in &self.plans {
            if !crate::match_path::only_matches(only, &p.path, false) {
                phase.advance()?;
                continue;
            }
            let event = Self::plan_event(p);
            let mut sink = std::io::sink();
            out.push(self.stream_plan(media, p, event, &mut sink)?);
            phase.advance()?;
        }
        Ok(out)
    }

    /// Stream one previously cataloged candidate event into `out`.
    pub(crate) fn stream(
        &self,
        media: &mut impl Media,
        event: Event,
        out: &mut dyn Write,
    ) -> Result<Candidate> {
        let plan = self
            .plans
            .iter()
            .find(|p| p.path == event.path && p.engine == event.evidence.engine)
            .or_else(|| self.plans.iter().find(|p| p.path == event.path))
            .ok_or_else(|| invalid(format!("ZFS candidate not found: {}", event.path)))?;
        self.stream_plan(media, plan, event, out)
    }

    /// Return all live files across active head datasets for `inspect --live-tree`.
    pub(crate) fn live_tree(&self, media: &mut impl Media) -> Result<Vec<LiveEntry>> {
        let mut out = Vec::new();
        for p in self.plans.iter().filter(|p| p.engine == Engine::Live) {
            let event = Self::plan_event(p);
            let mut sink = std::io::sink();
            let (sha256, problem) = match self.stream_plan(media, p, event, &mut sink) {
                Ok(cand) if cand.damaged_ranges.is_empty() => (Some(cand.content_sha256), None),
                Ok(_) if p.encrypted => (None, Some("ZFS_ENCRYPTED".into())),
                Ok(_) if p.missing_vdev => (None, Some("ZFS_MISSING_VDEV".into())),
                Ok(_) => (None, Some("ZFS_BLOCK_UNREADABLE".into())),
                Err(e) => (None, Some(e.to_string())),
            };
            out.push(LiveEntry {
                dataset: p.dataset_name.clone(),
                path: p.path.clone(),
                kind: "file",
                size: p.meta.size,
                atime: p.meta.atime,
                mtime: p.meta.mtime,
                ctime: p.meta.ctime,
                crtime: p.meta.crtime,
                sha256,
                compressed: p.compressed_codec,
                problem,
            });
        }
        out.sort_by(|a, b| (&a.dataset, &a.path).cmp(&(&b.dataset, &b.path)));
        Ok(out)
    }

    /// JSON metadata report for `inspect`.
    pub(crate) fn report(&self) -> serde_json::Value {
        let uberblocks: Vec<UberSummary> = self
            .all_ubers
            .iter()
            .map(|ub| UberSummary {
                txg: ub.txg,
                timestamp: ub.timestamp,
                version: ub.version,
                label_index: ub.label_index,
                vdev_offset: ub.vdev_offset,
                checksum_ok: ub.checksum_ok,
            })
            .collect();
        serde_json::json!({
            "filesystem": "zfs",
            "pool_name": self.config.name,
            "pool_guid": format!("{:016x}", self.config.pool_guid),
            "version": self.config.version,
            "ashift": self.config.ashift,
            "block_size": 1u64 << self.config.ashift.clamp(9, 16),
            "vdev_type": self.config.vdev_type,
            "active_txg": self.active_uber.txg,
            "prior_uberblocks": self.prior_ubers.len(),
            "labels_valid": self.config.valid_labels,
            "labels_total": self.config.label_count,
            "datasets": self.datasets,
            "uberblocks": uberblocks,
            "journal": false,
            "deleted_candidates": self.plans.iter().filter(|p| p.engine != Engine::Live).count(),
        })
    }

    pub(crate) fn block_size(&self) -> u32 {
        (1u32 << self.config.ashift.clamp(9, 16)).max(512)
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(bytes))
}
