//! SquashFS v4.0 superblock, metadata blocks, fragment table, inodes, and decompression.

use super::{Media, SQUASHFS_MAGIC, SQUASHFS_SB_SIZE, invalid, read_vec, sanitize_component};
use crate::{
    disk::container::forensic_codecs,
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
use flate2::read::ZlibDecoder;
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Write},
};

const COMP_GZIP: u16 = 1;
const COMP_LZ4: u16 = 5;
const COMP_ZSTD: u16 = 6;
const NO_FRAGMENT: u32 = u32::MAX;
const NO_TABLE: u64 = u64::MAX;
const MAX_META_BLOCK: usize = 8192;
const MAX_DATA_BLOCK: usize = 1_048_576;
const MAX_DIR_DEPTH: usize = 64;
const MAX_FILES: usize = 65_536;

#[derive(Clone, Debug, Serialize)]
pub(crate) struct Superblock {
    pub inodes: u32,
    pub mkfs_time: u32,
    pub block_size: u32,
    pub fragments: u32,
    pub compression: u16,
    pub compression_name: &'static str,
    pub flags: u16,
    pub no_ids: u16,
    pub root_inode: u64,
    pub bytes_used: u64,
    pub id_table_start: u64,
    pub inode_table_start: u64,
    pub directory_table_start: u64,
    pub fragment_table_start: u64,
}

#[derive(Clone, Copy, Debug)]
struct FragEntry {
    start_block: u64,
    raw_size: u32,
}

#[derive(Clone, Debug)]
struct SqFile {
    path: String,
    name: String,
    ino_num: u32,
    kind: &'static str,
    mode: u16,
    uid: u32,
    gid: u32,
    mtime: u32,
    size: u64,
    blocks_start: u64,
    block_sizes: Vec<u32>,
    fragment: u32,
    frag_offset: u32,
    symlink_target: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct LiveEntry {
    pub path: String,
    pub kind: &'static str,
    pub size: u64,
    pub mtime: i64,
    pub sha256: Option<String>,
    pub symlink_target: Option<String>,
    pub problem: Option<String>,
}

pub(crate) struct SquashVolume {
    pub sb: Superblock,
    ids: Vec<u32>,
    fragments: Vec<FragEntry>,
    files: Vec<SqFile>,
    pub warnings: Vec<String>,
    pub check_issues: Vec<(String, String, String)>,
}

fn le16(b: &[u8], at: usize) -> Option<u16> {
    let s = b.get(at..at + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn le64(b: &[u8], at: usize) -> Option<u64> {
    let s = b.get(at..at + 8)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn comp_name(id: u16) -> &'static str {
    match id {
        COMP_GZIP => "gzip",
        2 => "lzma",
        3 => "lzo",
        4 => "xz",
        COMP_LZ4 => "lz4",
        COMP_ZSTD => "zstd",
        _ => "unknown",
    }
}

fn decompress(comp: u16, raw: &[u8], exact_len: Option<usize>, max_out: usize) -> Result<Vec<u8>> {
    match comp {
        COMP_GZIP => {
            let mut dec = ZlibDecoder::new(raw).take(max_out as u64 + 1);
            let mut out = Vec::new();
            dec.read_to_end(&mut out)
                .map_err(|e| invalid(format!("SquashFS gzip/zlib decode failed: {e}")))?;
            if out.len() > max_out {
                return Err(invalid("SquashFS gzip/zlib output exceeds safety bound"));
            }
            if let Some(exp) = exact_len
                && out.len() != exp
            {
                return Err(invalid(format!(
                    "SquashFS gzip/zlib output length {} != expected {exp}",
                    out.len()
                )));
            }
            Ok(out)
        }
        COMP_LZ4 => {
            let res = match exact_len {
                Some(exp) => forensic_codecs::lz4_decompress(raw, exp, max_out),
                None => forensic_codecs::lz4_decompress_bounded(raw, max_out),
            };
            res.map_err(|e| invalid(format!("SquashFS LZ4 decode failed: {e}")))
        }
        COMP_ZSTD => {
            let mut dec = zstd::stream::read::Decoder::new(raw)
                .map_err(|e| invalid(format!("SquashFS zstd init failed: {e}")))?
                .take(max_out as u64 + 1);
            let mut out = Vec::new();
            dec.read_to_end(&mut out)
                .map_err(|e| invalid(format!("SquashFS zstd decode failed: {e}")))?;
            if out.len() > max_out {
                return Err(invalid("SquashFS zstd output exceeds safety bound"));
            }
            if let Some(exp) = exact_len
                && out.len() != exp
            {
                return Err(invalid(format!(
                    "SquashFS zstd output length {} != expected {exp}",
                    out.len()
                )));
            }
            Ok(out)
        }
        other => Err(invalid(format!(
            "SQUASHFS_COMPRESS_UNSUPPORTED: compression algorithm {} ({}) is not supported",
            other,
            comp_name(other)
        ))),
    }
}

/// Cursor streaming seamlessly across consecutive 8 KiB SquashFS metadata blocks.
struct MetaReader<'a, M: Media> {
    media: &'a mut M,
    comp: u16,
    next_disk_off: u64,
    cur: Vec<u8>,
    pos: usize,
    cache: &'a mut BTreeMap<u64, (Vec<u8>, u64)>,
}

impl<'a, M: Media> MetaReader<'a, M> {
    fn new(
        media: &'a mut M,
        comp: u16,
        block_disk_off: u64,
        byte_off: usize,
        cache: &'a mut BTreeMap<u64, (Vec<u8>, u64)>,
    ) -> Result<Self> {
        let mut r = Self {
            media,
            comp,
            next_disk_off: block_disk_off,
            cur: Vec::new(),
            pos: 0,
            cache,
        };
        r.load_next()?;
        if byte_off > r.cur.len() {
            return Err(invalid(format!(
                "SquashFS metadata offset {byte_off} past block length {}",
                r.cur.len()
            )));
        }
        r.pos = byte_off;
        Ok(r)
    }

    fn load_next(&mut self) -> Result<()> {
        let off = self.next_disk_off;
        if let Some((cached, next)) = self.cache.get(&off) {
            self.cur = cached.clone();
            self.next_disk_off = *next;
            self.pos = 0;
            return Ok(());
        }
        let hdr_bytes = read_vec(self.media, off, 2, 2)?;
        let hdr = u16::from_le_bytes([hdr_bytes[0], hdr_bytes[1]]);
        let uncompressed = (hdr & 0x8000) != 0;
        let on_disk_len = usize::from(hdr & 0x7FFF);
        if on_disk_len == 0 || on_disk_len > MAX_META_BLOCK * 2 {
            return Err(invalid(format!(
                "invalid SquashFS metadata block size {on_disk_len} at offset {off}"
            )));
        }
        let raw = read_vec(
            self.media,
            off + 2,
            on_disk_len as u64,
            (MAX_META_BLOCK * 2) as u64,
        )?;
        let data = if uncompressed {
            if raw.len() > MAX_META_BLOCK {
                return Err(invalid(
                    "SquashFS uncompressed metadata block exceeds 8 KiB",
                ));
            }
            raw
        } else {
            decompress(self.comp, &raw, None, MAX_META_BLOCK)?
        };
        let next = off + 2 + on_disk_len as u64;
        if self.cache.len() < 4096 {
            self.cache.insert(off, (data.clone(), next));
        }
        self.cur = data;
        self.next_disk_off = next;
        self.pos = 0;
        Ok(())
    }

    fn read_exact(&mut self, mut n: usize) -> Result<Vec<u8>> {
        if n > MAX_DATA_BLOCK {
            return Err(invalid("SquashFS metadata read exceeds safety bound"));
        }
        let mut out = Vec::with_capacity(n);
        while n > 0 {
            if self.pos >= self.cur.len() {
                self.load_next()?;
            }
            let avail = self.cur.len() - self.pos;
            let take = avail.min(n);
            out.extend_from_slice(&self.cur[self.pos..self.pos + take]);
            self.pos += take;
            n -= take;
        }
        Ok(out)
    }
}

fn parse_inode(
    media: &mut impl Media,
    sb: &Superblock,
    inode_ref: u64,
    ids: &[u32],
    cache: &mut BTreeMap<u64, (Vec<u8>, u64)>,
) -> Result<(u16, u16, u32, u32, u32, u32, InodeBody)> {
    let blk_rel = inode_ref >> 16;
    let byte_off = (inode_ref & 0xFFFF) as usize;
    let disk_off = sb
        .inode_table_start
        .checked_add(blk_rel)
        .ok_or_else(|| invalid("SquashFS inode offset overflow"))?;
    let mut mr = MetaReader::new(media, sb.compression, disk_off, byte_off, cache)?;
    let hdr = mr.read_exact(16)?;
    let itype = le16(&hdr, 0).ok_or_else(|| invalid("truncated inode type"))?;
    let mode = le16(&hdr, 2).ok_or_else(|| invalid("truncated inode mode"))?;
    let uid_idx = usize::from(le16(&hdr, 4).unwrap_or(0));
    let gid_idx = usize::from(le16(&hdr, 6).unwrap_or(0));
    let mtime = le32(&hdr, 8).unwrap_or(0);
    let ino_num = le32(&hdr, 12).unwrap_or(0);
    let uid = ids.get(uid_idx).copied().unwrap_or(0);
    let gid = ids.get(gid_idx).copied().unwrap_or(0);

    let body = match itype {
        1 => {
            let b = mr.read_exact(16)?;
            InodeBody::Dir {
                start_block: le32(&b, 0).unwrap_or(0),
                file_size: u32::from(le16(&b, 8).unwrap_or(0)),
                offset: le16(&b, 10).unwrap_or(0),
            }
        }
        8 => {
            let b = mr.read_exact(24)?;
            InodeBody::Dir {
                file_size: le32(&b, 4).unwrap_or(0),
                start_block: le32(&b, 8).unwrap_or(0),
                offset: le16(&b, 18).unwrap_or(0),
            }
        }
        2 => {
            let b = mr.read_exact(16)?;
            let blocks_start = u64::from(le32(&b, 0).unwrap_or(0));
            let fragment = le32(&b, 4).unwrap_or(NO_FRAGMENT);
            let frag_offset = le32(&b, 8).unwrap_or(0);
            let file_size = u64::from(le32(&b, 12).unwrap_or(0));
            let nblocks = if fragment == NO_FRAGMENT {
                file_size.div_ceil(u64::from(sb.block_size))
            } else {
                file_size / u64::from(sb.block_size)
            };
            if nblocks > 65_536 {
                return Err(invalid("SquashFS file block count exceeds safety bound"));
            }
            let bs_raw = mr.read_exact((nblocks as usize) * 4)?;
            let block_sizes: Vec<u32> = bs_raw
                .as_chunks::<4>()
                .0
                .iter()
                .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                .collect();
            InodeBody::File {
                blocks_start,
                file_size,
                fragment,
                frag_offset,
                block_sizes,
            }
        }
        9 => {
            let b = mr.read_exact(40)?;
            let blocks_start = le64(&b, 0).unwrap_or(0);
            let file_size = le64(&b, 8).unwrap_or(0);
            let fragment = le32(&b, 28).unwrap_or(NO_FRAGMENT);
            let frag_offset = le32(&b, 32).unwrap_or(0);
            let nblocks = if fragment == NO_FRAGMENT {
                file_size.div_ceil(u64::from(sb.block_size))
            } else {
                file_size / u64::from(sb.block_size)
            };
            if nblocks > 65_536 {
                return Err(invalid(
                    "SquashFS ext file block count exceeds safety bound",
                ));
            }
            let bs_raw = mr.read_exact((nblocks as usize) * 4)?;
            let block_sizes: Vec<u32> = bs_raw
                .as_chunks::<4>()
                .0
                .iter()
                .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                .collect();
            InodeBody::File {
                blocks_start,
                file_size,
                fragment,
                frag_offset,
                block_sizes,
            }
        }
        3 | 10 => {
            let b = mr.read_exact(8)?;
            let target_len = le32(&b, 4).unwrap_or(0) as usize;
            if target_len > 65_536 {
                return Err(invalid("SquashFS symlink target too long"));
            }
            let target = mr.read_exact(target_len)?;
            InodeBody::Symlink(String::from_utf8_lossy(&target).into_owned())
        }
        _ => InodeBody::Other,
    };
    Ok((itype, mode, uid, gid, mtime, ino_num, body))
}

enum InodeBody {
    Dir {
        start_block: u32,
        file_size: u32,
        offset: u16,
    },
    File {
        blocks_start: u64,
        file_size: u64,
        fragment: u32,
        frag_offset: u32,
        block_sizes: Vec<u32>,
    },
    Symlink(String),
    Other,
}

impl SquashVolume {
    pub(crate) fn open(media: &mut impl Media, _progress: &Progress) -> Result<Self> {
        let mut warnings = Vec::new();
        let mut check_issues = Vec::new();
        let raw_sb = read_vec(media, 0, SQUASHFS_SB_SIZE as u64, SQUASHFS_SB_SIZE as u64)?;
        let magic = le32(&raw_sb, 0).unwrap_or(0);
        if magic != SQUASHFS_MAGIC {
            return Err(invalid("invalid SquashFS v4 magic (expected 'hsqs')"));
        }
        let major = le16(&raw_sb, 0x1C).unwrap_or(0);
        let minor = le16(&raw_sb, 0x1E).unwrap_or(0);
        if major != 4 || minor != 0 {
            return Err(invalid(format!(
                "unsupported SquashFS version {major}.{minor} (expected 4.0)"
            )));
        }
        let block_size = le32(&raw_sb, 0x0C).unwrap_or(0);
        let block_log = le16(&raw_sb, 0x16).unwrap_or(0);
        if !block_size.is_power_of_two()
            || !(4096..=MAX_DATA_BLOCK as u32).contains(&block_size)
            || (1u32 << block_log) != block_size
        {
            return Err(invalid(format!("invalid SquashFS block_size {block_size}")));
        }
        let compression = le16(&raw_sb, 0x14).unwrap_or(0);
        let bytes_used = le64(&raw_sb, 0x28).unwrap_or(0);
        let sb = Superblock {
            inodes: le32(&raw_sb, 0x04).unwrap_or(0),
            mkfs_time: le32(&raw_sb, 0x08).unwrap_or(0),
            block_size,
            fragments: le32(&raw_sb, 0x10).unwrap_or(0),
            compression,
            compression_name: comp_name(compression),
            flags: le16(&raw_sb, 0x18).unwrap_or(0),
            no_ids: le16(&raw_sb, 0x1A).unwrap_or(0),
            root_inode: le64(&raw_sb, 0x20).unwrap_or(0),
            bytes_used,
            id_table_start: le64(&raw_sb, 0x30).unwrap_or(NO_TABLE),
            inode_table_start: le64(&raw_sb, 0x40).unwrap_or(NO_TABLE),
            directory_table_start: le64(&raw_sb, 0x48).unwrap_or(NO_TABLE),
            fragment_table_start: le64(&raw_sb, 0x50).unwrap_or(NO_TABLE),
        };
        if bytes_used > media.len() {
            check_issues.push((
                "SQUASHFS_TRUNCATED".into(),
                "superblock bytes_used".into(),
                format!(
                    "Superblock declares bytes_used={bytes_used} exceeding image length {}.",
                    media.len()
                ),
            ));
        }
        for (tname, off) in [
            ("inode_table", sb.inode_table_start),
            ("directory_table", sb.directory_table_start),
            ("id_table", sb.id_table_start),
        ] {
            if off == NO_TABLE || off >= media.len() {
                check_issues.push((
                    "SQUASHFS_TABLE_OUT_OF_RANGE".into(),
                    tname.into(),
                    format!(
                        "Table offset {off} is outside image length {}.",
                        media.len()
                    ),
                ));
            }
        }
        if !matches!(compression, COMP_GZIP | COMP_LZ4 | COMP_ZSTD) {
            warnings.push(format!(
                "SQUASHFS_COMPRESS_UNSUPPORTED SquashFS compression '{}' (id={compression}) is not supported.",
                sb.compression_name
            ));
        }

        let mut meta_cache = BTreeMap::new();
        // Load ID table (uids/gids).
        let mut ids = Vec::new();
        if sb.no_ids > 0 && sb.id_table_start != NO_TABLE && sb.id_table_start < media.len() {
            let nblocks = usize::from(sb.no_ids).div_ceil(2048);
            if let Ok(ptrs_raw) = read_vec(
                media,
                sb.id_table_start,
                (nblocks * 8) as u64,
                (nblocks * 8) as u64,
            ) {
                for chunk in ptrs_raw.as_chunks::<8>().0 {
                    let ptr = u64::from_le_bytes([
                        chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6],
                        chunk[7],
                    ]);
                    if let Ok(mut mr) =
                        MetaReader::new(media, sb.compression, ptr, 0, &mut meta_cache)
                        && let Ok(blk) =
                            mr.read_exact((usize::from(sb.no_ids) - ids.len()).min(2048) * 4)
                    {
                        for c in blk.as_chunks::<4>().0 {
                            ids.push(u32::from_le_bytes([c[0], c[1], c[2], c[3]]));
                        }
                    }
                }
            }
        }

        // Load fragment table.
        let mut fragments = Vec::new();
        if sb.fragments > 0
            && sb.fragment_table_start != NO_TABLE
            && sb.fragment_table_start < media.len()
        {
            let nblocks = (sb.fragments as usize).div_ceil(512);
            if let Ok(ptrs_raw) = read_vec(
                media,
                sb.fragment_table_start,
                (nblocks * 8) as u64,
                (nblocks * 8) as u64,
            ) {
                for chunk in ptrs_raw.as_chunks::<8>().0 {
                    let ptr = u64::from_le_bytes([
                        chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6],
                        chunk[7],
                    ]);
                    let take_entries = (sb.fragments as usize - fragments.len()).min(512);
                    if let Ok(mut mr) =
                        MetaReader::new(media, sb.compression, ptr, 0, &mut meta_cache)
                        && let Ok(blk) = mr.read_exact(take_entries * 16)
                    {
                        for e in blk.as_chunks::<16>().0 {
                            fragments.push(FragEntry {
                                start_block: le64(e, 0).unwrap_or(0),
                                raw_size: le32(e, 8).unwrap_or(0),
                            });
                        }
                    } else {
                        check_issues.push((
                            "SQUASHFS_FRAGMENT_UNREADABLE".into(),
                            format!("fragment table block at {ptr}"),
                            "Fragment metadata block could not be decoded.".into(),
                        ));
                    }
                }
            }
        }

        // Walk directory tree starting at `sb.root_inode`.
        let mut files = Vec::new();
        let mut visited = BTreeSet::new();
        let mut stack = vec![(sb.root_inode, String::from("/"), 0usize)];
        while let Some((ino_ref, cur_path, depth)) = stack.pop() {
            if depth > MAX_DIR_DEPTH || files.len() >= MAX_FILES || !visited.insert(ino_ref) {
                continue;
            }
            let (itype, mode, uid, gid, mtime, ino_num, body) =
                match parse_inode(media, &sb, ino_ref, &ids, &mut meta_cache) {
                    Ok(parsed) => parsed,
                    Err(e) => {
                        check_issues.push((
                            "SQUASHFS_INODE_CORRUPT".into(),
                            cur_path.clone(),
                            format!("Inode ref 0x{ino_ref:x} failed to parse: {e}"),
                        ));
                        continue;
                    }
                };
            match body {
                InodeBody::Dir {
                    start_block,
                    file_size,
                    offset,
                } => {
                    let logical_len = file_size.saturating_sub(3) as usize;
                    if logical_len == 0 {
                        continue;
                    }
                    let disk_off = sb
                        .directory_table_start
                        .saturating_add(u64::from(start_block));
                    let Ok(mut mr) = MetaReader::new(
                        media,
                        sb.compression,
                        disk_off,
                        usize::from(offset),
                        &mut meta_cache,
                    ) else {
                        check_issues.push((
                            "SQUASHFS_DIR_UNREADABLE".into(),
                            cur_path.clone(),
                            format!("Directory table block at {disk_off} failed to decode."),
                        ));
                        continue;
                    };
                    let Ok(dir_bytes) = mr.read_exact(logical_len) else {
                        check_issues.push((
                            "SQUASHFS_DIR_UNREADABLE".into(),
                            cur_path.clone(),
                            "Directory stream truncated.".into(),
                        ));
                        continue;
                    };
                    let mut pos = 0usize;
                    while pos + 12 <= dir_bytes.len() {
                        let count = le32(&dir_bytes, pos).unwrap_or(0) as usize + 1;
                        let ent_start_blk = u64::from(le32(&dir_bytes, pos + 4).unwrap_or(0));
                        pos += 12;
                        for _ in 0..count {
                            if pos + 8 > dir_bytes.len() {
                                break;
                            }
                            let ent_off = u64::from(le16(&dir_bytes, pos).unwrap_or(0));
                            let name_len = usize::from(le16(&dir_bytes, pos + 6).unwrap_or(0)) + 1;
                            pos += 8;
                            if pos + name_len > dir_bytes.len() {
                                break;
                            }
                            let raw_name = String::from_utf8_lossy(&dir_bytes[pos..pos + name_len])
                                .into_owned();
                            pos += name_len;
                            let child_ref = (ent_start_blk << 16) | ent_off;
                            let clean = sanitize_component(&raw_name);
                            let child_path = if cur_path == "/" {
                                format!("/{clean}")
                            } else {
                                format!("{cur_path}/{clean}")
                            };
                            stack.push((child_ref, child_path, depth + 1));
                        }
                    }
                }
                InodeBody::File {
                    blocks_start,
                    file_size,
                    fragment,
                    frag_offset,
                    block_sizes,
                } => {
                    if fragment != NO_FRAGMENT && (fragment as usize) >= fragments.len() {
                        check_issues.push((
                            "SQUASHFS_FRAGMENT_OUT_OF_RANGE".into(),
                            cur_path.clone(),
                            format!(
                                "File references fragment index {fragment} >= table len {}.",
                                fragments.len()
                            ),
                        ));
                    }
                    let name = cur_path
                        .rsplit('/')
                        .next()
                        .filter(|s| !s.is_empty())
                        .unwrap_or("unnamed")
                        .to_owned();
                    files.push(SqFile {
                        path: cur_path,
                        name,
                        ino_num,
                        kind: "file",
                        mode: 0o10_0000 | (mode & 0o7777),
                        uid,
                        gid,
                        mtime,
                        size: file_size,
                        blocks_start,
                        block_sizes,
                        fragment,
                        frag_offset,
                        symlink_target: None,
                    });
                }
                InodeBody::Symlink(target) => {
                    let name = cur_path
                        .rsplit('/')
                        .next()
                        .filter(|s| !s.is_empty())
                        .unwrap_or("unnamed")
                        .to_owned();
                    files.push(SqFile {
                        path: cur_path,
                        name,
                        ino_num,
                        kind: "symlink",
                        mode: 0o12_0000 | (mode & 0o7777),
                        uid,
                        gid,
                        mtime,
                        size: target.len() as u64,
                        blocks_start: 0,
                        block_sizes: Vec::new(),
                        fragment: NO_FRAGMENT,
                        frag_offset: 0,
                        symlink_target: Some(target),
                    });
                }
                InodeBody::Other => {
                    let _ = itype;
                }
            }
        }
        files.sort_by(|a, b| a.path.cmp(&b.path));
        for (code, _, detail) in &check_issues {
            warnings.push(format!("{code} {detail}"));
        }
        Ok(Self {
            sb,
            ids,
            fragments,
            files,
            warnings,
            check_issues,
        })
    }

    fn event_for(&self, f: &SqFile) -> Event {
        let stamp = |s: u32| Stamp {
            seconds_low: s,
            extra: 0,
        };
        let mut flags = vec![format!(
            "SQUASHFS_COMPRESS_{}",
            self.sb.compression_name.to_ascii_uppercase()
        )];
        if f.fragment != NO_FRAGMENT {
            forensics::push_flag(&mut flags, "SQUASHFS_FRAGMENT");
        }
        let runs = if f.kind == "file" && f.blocks_start > 0 && !f.block_sizes.is_empty() {
            vec![Run {
                logical: 0,
                physical: f.blocks_start / u64::from(self.sb.block_size.max(1)),
                length: f.block_sizes.len() as u64,
                unwritten: false,
            }]
        } else {
            Vec::new()
        };
        Event {
            attributes: Some(Attributes {
                mode: f.mode,
                uid: f.uid,
                gid: f.gid,
                atime: stamp(f.mtime),
                mtime: stamp(f.mtime),
                ctime: stamp(f.mtime),
                crtime: Some(stamp(self.sb.mkfs_time)),
            }),
            ino: Some(f.ino_num),
            generation: None,
            size: f.size,
            atime: Some(i64::from(f.mtime)),
            mtime: Some(i64::from(f.mtime)),
            ctime: Some(i64::from(f.mtime)),
            crtime: Some(i64::from(self.sb.mkfs_time)),
            uid: Some(f.uid),
            deleted_at: None,
            deleted_seq: None,
            commit_time: None,
            name: f.name.clone(),
            path: f.path.clone(),
            name_evidence: vec![f.path.clone()],
            runs,
            kind: "LIVE".into(),
            status: "LIVE".into(),
            trusted: true,
            evidence: Evidence {
                engine: Engine::Live,
                name_status: NameStatus::Verified,
                git_oid: None,
                name_hypotheses: Vec::new(),
                duplicate_group: None,
                orphan_map: None,
                confidence: "LIVE".into(),
                flags,
                size_known: true,
                size_exact: true,
                variables: Vec::new(),
                details: vec!["SquashFS v4 read-only entry".into()],
                reused_by: Vec::new(),
            },
        }
    }

    fn read_data_chunk(
        &self,
        media: &mut impl Media,
        at: u64,
        raw_entry: u32,
        expected: Option<usize>,
    ) -> Result<Vec<u8>> {
        let bs = self.sb.block_size as usize;
        if raw_entry == 0 {
            return Ok(vec![0u8; expected.unwrap_or(bs)]);
        }
        let uncompressed = (raw_entry & 0x0100_0000) != 0;
        let on_disk = (raw_entry & 0x00FF_FFFF) as usize;
        let raw = read_vec(media, at, on_disk as u64, (MAX_DATA_BLOCK * 2) as u64)?;
        if uncompressed {
            Ok(raw)
        } else {
            decompress(self.sb.compression, &raw, expected, bs)
        }
    }

    fn stream_file(
        &self,
        media: &mut impl Media,
        f: &SqFile,
        mut event: Event,
        out: &mut dyn Write,
    ) -> Result<Candidate> {
        let mut hasher = forensics::hashes::MultiHasher::new();
        let mut damage = Vec::new();
        let mut cursor = 0u64;
        let bs = u64::from(self.sb.block_size);

        if let Some(ref target) = f.symlink_target {
            out.write_all(target.as_bytes())?;
            hasher.update(target.as_bytes());
        } else {
            let mut disk_off = f.blocks_start;
            for &entry in &f.block_sizes {
                let take = f.size.saturating_sub(cursor).min(bs) as usize;
                let end = cursor + take as u64;
                let on_disk_len = if entry == 0 {
                    0u64
                } else {
                    u64::from(entry & 0x00FF_FFFF)
                };
                match self.read_data_chunk(media, disk_off, entry, Some(take)) {
                    Ok(data) => {
                        let avail = data.len().min(take);
                        out.write_all(&data[..avail])?;
                        hasher.update(&data[..avail]);
                        if avail < take {
                            damage.push([cursor + avail as u64, end]);
                            let z = vec![0u8; take - avail];
                            out.write_all(&z)?;
                            hasher.update(&z);
                        }
                    }
                    Err(e) => {
                        damage.push([cursor, end]);
                        forensics::push_flag(&mut event.evidence.flags, "SQUASHFS_DECODE_FAILED");
                        event
                            .evidence
                            .details
                            .push(format!("block decode failed: {e}"));
                        let z = vec![0u8; take];
                        out.write_all(&z)?;
                        hasher.update(&z);
                    }
                }
                disk_off = disk_off.saturating_add(on_disk_len);
                cursor = end;
            }
            if cursor < f.size && f.fragment != NO_FRAGMENT {
                let rem = (f.size - cursor) as usize;
                let end = f.size;
                if let Some(frag) = self.fragments.get(f.fragment as usize) {
                    match self.read_data_chunk(media, frag.start_block, frag.raw_size, None) {
                        Ok(frag_buf) => {
                            let start = f.frag_offset as usize;
                            if start.saturating_add(rem) <= frag_buf.len() {
                                let slice = &frag_buf[start..start + rem];
                                out.write_all(slice)?;
                                hasher.update(slice);
                            } else {
                                damage.push([cursor, end]);
                                let z = vec![0u8; rem];
                                out.write_all(&z)?;
                                hasher.update(&z);
                            }
                        }
                        Err(e) => {
                            damage.push([cursor, end]);
                            forensics::push_flag(
                                &mut event.evidence.flags,
                                "SQUASHFS_DECODE_FAILED",
                            );
                            event
                                .evidence
                                .details
                                .push(format!("fragment decode failed: {e}"));
                            let z = vec![0u8; rem];
                            out.write_all(&z)?;
                            hasher.update(&z);
                        }
                    }
                } else {
                    damage.push([cursor, end]);
                    let z = vec![0u8; rem];
                    out.write_all(&z)?;
                    hasher.update(&z);
                }
                cursor = end;
            }
            if cursor < f.size {
                let z = vec![0u8; (f.size - cursor) as usize];
                out.write_all(&z)?;
                hasher.update(&z);
            }
        }

        event.status = if !damage.is_empty() || media.impaired() {
            "PARTIAL"
        } else {
            "LIVE"
        }
        .into();
        let digests = hasher.finalize();
        let mut cand = Candidate {
            event,
            free_block_ratio: 0.0,
            damaged_ranges: damage,
            content_sha256: digests.sha256.clone(),
            content_sha1: None,
            content_md5: None,
            entropy: None,
            mime: None,
            yara_matches: Vec::new(),
        };
        forensics::enrich_candidate(&mut cand, digests);
        Ok(cand)
    }

    pub(crate) fn candidates_filtered(
        &self,
        media: &mut impl Media,
        progress: &Progress,
        only: &[String],
    ) -> Result<Vec<Candidate>> {
        let mut phase = progress.phase(
            "squashfs_candidates",
            "Read SquashFS files",
            self.files.len() as u64,
        )?;
        let mut out = Vec::new();
        for f in &self.files {
            if f.kind != "file" {
                phase.advance()?;
                continue;
            }
            if !crate::match_path::only_matches(only, &f.path, false) {
                phase.advance()?;
                continue;
            }
            let ev = self.event_for(f);
            let mut sink = std::io::sink();
            out.push(self.stream_file(media, f, ev, &mut sink)?);
            phase.advance()?;
        }
        Ok(out)
    }

    pub(crate) fn stream(
        &self,
        media: &mut impl Media,
        event: Event,
        out: &mut dyn Write,
    ) -> Result<Candidate> {
        let f = self
            .files
            .iter()
            .find(|f| f.path == event.path)
            .ok_or_else(|| invalid(format!("SquashFS entry not found: {}", event.path)))?;
        self.stream_file(media, f, event, out)
    }

    pub(crate) fn live_tree(&self, media: &mut impl Media) -> Result<Vec<LiveEntry>> {
        let mut out = Vec::with_capacity(self.files.len());
        for f in &self.files {
            if f.kind == "symlink" {
                out.push(LiveEntry {
                    path: f.path.clone(),
                    kind: "symlink",
                    size: f.size,
                    mtime: i64::from(f.mtime),
                    sha256: None,
                    symlink_target: f.symlink_target.clone(),
                    problem: None,
                });
                continue;
            }
            let ev = self.event_for(f);
            let mut sink = std::io::sink();
            let (sha256, problem) = match self.stream_file(media, f, ev, &mut sink) {
                Ok(c) if c.damaged_ranges.is_empty() => (Some(c.content_sha256), None),
                Ok(_) => (None, Some("SQUASHFS_DECODE_FAILED".into())),
                Err(e) => (None, Some(e.to_string())),
            };
            out.push(LiveEntry {
                path: f.path.clone(),
                kind: "file",
                size: f.size,
                mtime: i64::from(f.mtime),
                sha256,
                symlink_target: None,
                problem,
            });
        }
        Ok(out)
    }

    pub(crate) fn report(&self) -> serde_json::Value {
        serde_json::json!({
            "filesystem": "squashfs",
            "version": "4.0",
            "compression": self.sb.compression_name,
            "block_size": self.sb.block_size,
            "inodes": self.sb.inodes,
            "fragments": self.fragments.len(),
            "ids": self.ids.len(),
            "bytes_used": self.sb.bytes_used,
            "live_files": self.files.iter().filter(|f| f.kind == "file").count(),
            "journal": false,
        })
    }
}
