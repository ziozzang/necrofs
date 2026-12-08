use super::{
    attributes::Attributes,
    dirent,
    layout::*,
    mapping::{self, Run},
    superblock::Superblock,
    volume::{Volume, invalid},
};
use crate::{error::Result, safety::reader::BlockReader};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{HashSet, VecDeque};

#[derive(Serialize)]
pub(crate) struct Entry {
    pub path: String,
    pub inode: u32,
    pub kind: &'static str,
    #[serde(skip)]
    pub attributes: Attributes,
    mode: u16,
    uid: u32,
    generation: u32,
    atime: i64,
    ctime: i64,
    mtime: i64,
    dtime: u32,
    links: u16,
    flags: u32,
    pub size: u64,
    inode_allocated: bool,
    all_blocks_allocated: Option<bool>,
    runs: Vec<Run>,
    pub sha256: Option<String>,
}

pub(super) fn timestamp(inode: &[u8], seconds: usize, extra: usize) -> Result<i64> {
    let base = i64::from(le32(inode, seconds)? as i32);
    let available = if inode.len() > I_EXTRA_SIZE {
        usize::from(le16(inode, I_EXTRA_SIZE)?)
    } else {
        0
    };
    let epoch = if extra + 4 <= inode.len() && extra + 4 <= I_EXTRA_SIZE + available {
        i64::from(le32(inode, extra)? & 3)
    } else {
        0
    };
    Ok(base + (epoch << 32))
}

impl Entry {
    fn read(vol: &mut Volume<'_>, inode: u32, path: String) -> Result<Self> {
        let b = vol.inode(inode)?;
        let mode = le16(&b, I_MODE)?;
        let kind = match mode & 0xf000 {
            0x8000 => "file",
            0x4000 => "directory",
            0xa000 => "symlink",
            0x1000 => "fifo",
            0x2000 => "char",
            0x6000 => "block",
            0xc000 => "socket",
            _ => return Err(invalid("invalid live inode mode")),
        };
        let flags = le32(&b, I_FLAGS)?;
        let hi = if kind == "file" || kind == "directory" {
            le32(&b, I_SIZE_HI)?
        } else {
            0
        };
        let size = (u64::from(hi) << 32) | u64::from(le32(&b, I_SIZE_LO)?);
        let links = le16(&b, I_LINKS)?;
        if links == 0 {
            return Err(invalid("directory references an unlinked inode"));
        }
        let mut runs = Vec::new();
        let mut allocation = None;
        if kind == "file" || kind == "directory" {
            if flags & (0x10000000 | 0x800 | 4) != 0 {
                return Err(invalid(
                    "unsupported inline, encrypted or compressed live inode",
                ));
            }
            runs = mapping::runs(vol, &b, size, flags)?;
            let mut allocated = true;
            for run in &runs {
                for block in run.physical..run.physical + run.length {
                    allocated &= vol.block_allocated(block)?;
                }
            }
            if !allocated {
                return Err(invalid("live inode references an unallocated data block"));
            }
            allocation = Some(allocated);
        }
        Ok(Self {
            inode,
            attributes: Attributes::read(&b)?,
            path,
            kind,
            mode,
            uid: u32::from(le16(&b, I_UID)?) | (u32::from(le16(&b, I_UID_HI)?) << 16),
            generation: le32(&b, I_GENERATION)?,
            atime: timestamp(&b, I_ATIME, I_ATIME_EXTRA)?,
            ctime: timestamp(&b, I_CTIME, I_CTIME_EXTRA)?,
            mtime: timestamp(&b, I_MTIME, I_MTIME_EXTRA)?,
            dtime: le32(&b, I_DTIME)?,
            links,
            flags,
            size,
            inode_allocated: true,
            all_blocks_allocated: allocation,
            runs,
            sha256: None,
        })
    }

    fn children(&self, vol: &mut Volume<'_>) -> Result<Vec<(u32, String)>> {
        let mut result = Vec::new();
        let bs = vol.fs.block_size;
        if !self.size.is_multiple_of(bs.into()) {
            return Err(invalid("partial directory block"));
        }
        let blocks = self.size / u64::from(bs);
        for run in &self.runs {
            if run.unwritten {
                continue;
            }
            for i in 0..run.length.min(blocks.saturating_sub(run.logical)) {
                let bytes = vol.block(run.physical + i)?;
                result.extend(dirent::entries(
                    &bytes,
                    bs,
                    vol.fs.incompat & 2 != 0,
                    vol.fs.inodes,
                )?);
            }
        }
        Ok(result)
    }

    fn hash(&self, vol: &mut Volume<'_>, scratch: &mut [u8]) -> Result<String> {
        let mut hash = Sha256::new();
        let mut cursor = 0u64;
        let bs = u64::from(vol.fs.block_size);
        for run in &self.runs {
            let start = (run.logical * bs).min(self.size);
            let end = ((run.logical + run.length) * bs).min(self.size);
            digest_range(vol, &mut hash, scratch, None, start - cursor)?;
            let at = if run.unwritten {
                None
            } else {
                Some(vol.offset(run.physical)?)
            };
            digest_range(vol, &mut hash, scratch, at, end - start)?;
            cursor = end;
            if cursor == self.size {
                break;
            }
        }
        digest_range(vol, &mut hash, scratch, None, self.size - cursor)?;
        Ok(format!("{:x}", hash.finalize()))
    }
}

fn digest_range(
    vol: &mut Volume<'_>,
    hash: &mut Sha256,
    scratch: &mut [u8],
    mut address: Option<u64>,
    mut bytes: u64,
) -> Result<()> {
    while bytes > 0 {
        let count = bytes.min(scratch.len() as u64) as usize;
        let chunk = &mut scratch[..count];
        if let Some(at) = address {
            vol.read_at(at, chunk)?;
            address = Some(
                at.checked_add(count as u64)
                    .ok_or_else(|| invalid("file offset overflow"))?,
            );
        } else {
            chunk.fill(0);
        }
        hash.update(chunk);
        bytes -= count as u64;
    }
    Ok(())
}

/// Walk allocated inodes reachable from inode 2. Reject malformed maps and directory cycles.
pub(crate) fn walk(reader: &mut BlockReader, fs: &Superblock) -> Result<Vec<Entry>> {
    walk_entries(reader, fs, true, None)
}

/// Read the live tree and optionally hash regular files.
pub(crate) fn walk_entries(
    reader: &mut BlockReader,
    fs: &Superblock,
    hashes: bool,
    mut phase: Option<&mut crate::progress::Phase<'_>>,
) -> Result<Vec<Entry>> {
    let mut vol = Volume::new(reader, fs)?;
    let mut queue = VecDeque::from([(2u32, String::from("/"))]);
    let mut dirs = HashSet::new();
    let mut result = Vec::new();
    let mut scratch = vec![0; 1024 * 1024];
    while let Some((ino, path)) = queue.pop_front() {
        let mut entry = Entry::read(&mut vol, ino, path)?;
        if ino == 2 && entry.kind != "directory" {
            return Err(invalid("root inode is not a directory"));
        }
        if entry.kind == "directory" {
            if !dirs.insert(ino) {
                return Err(invalid("cycle or repeated directory inode"));
            }
            let prefix = entry.path.trim_end_matches('/');
            for (child, name) in entry.children(&mut vol)? {
                queue.push_back((child, format!("{prefix}/{name}")));
            }
        } else if hashes && entry.kind == "file" {
            let digest = entry.hash(&mut vol, &mut scratch)?;
            if !vol.has_read_errors() {
                entry.sha256 = Some(digest);
            }
            if let Some(counter) = &mut phase {
                counter.advance()?;
            }
        }
        result.push(entry);
    }
    result.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(result)
}
