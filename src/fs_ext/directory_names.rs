//! Tie residual directory names to a carved file using its deleted inode.
//! A carved stream has no inode identity. Join only by exact byte size and complete run.
use super::{
    dirent,
    layout::*,
    mapping::{self, Run},
    naming::Hypothesis,
    volume::Volume,
};
use crate::error::Result;
use std::collections::BTreeMap;

const MAX_READS: usize = 8192;
const MAX_DIRECTORY_BLOCKS: u64 = 256;

#[derive(Default)]
pub(super) struct DirectoryNames {
    reads: usize,
    names: BTreeMap<(u64, u64), Vec<Hypothesis>>,
}

/// Require a free inode slot with deletion metadata and a complete in-inode extent map.
/// Deeper trees need additional mapping reads and are outside this clue's budget.
struct DeletedRun {
    size: u64,
    run: Run,
    dtime: u32,
    ctime: i64,
}

fn deleted_run(vol: &mut Volume<'_>, ino: u32, kind: u16) -> Result<Option<DeletedRun>> {
    if ino < 11 || ino > vol.fs.inodes || !vol.inode_free(ino)? {
        return Ok(None);
    }
    let inode = vol.inode_record(ino, false)?;
    let flags = le32(&inode, I_FLAGS)?;
    if le16(&inode, I_MODE)? & 0xf000 != kind
        || le32(&inode, I_DTIME)? == 0
        || le16(&inode, I_LINKS)? != 0
        || flags & 0x80000 == 0
        || flags & (0x10000000 | 0x800 | 4) != 0
        || le16(&inode, I_BLOCK + EH_DEPTH)? != 0
    {
        return Ok(None);
    }
    let size = u64::from(le32(&inode, I_SIZE_HI)?) << 32 | u64::from(le32(&inode, I_SIZE_LO)?);
    let runs = match mapping::runs(vol, &inode, size, flags) {
        Ok(runs) => runs,
        Err(crate::error::Error::Invalid(_)) => return Ok(None),
        Err(err) => return Err(err),
    };
    Ok(match runs.as_slice() {
        [r] if !r.unwritten
            && r.logical == 0
            && r.length == size.div_ceil(vol.fs.block_size.into()) =>
        {
            Some(DeletedRun {
                size,
                run: r.clone(),
                dtime: le32(&inode, I_DTIME)?,
                ctime: super::live::timestamp(&inode, I_CTIME, I_CTIME_EXTRA)?,
            })
        }
        _ => None,
    })
}

// Compare the actual prefix, digit count and extension; never fill a gap in a sequence.
fn series(name: &str) -> Option<(&str, usize, &str)> {
    let (stem, ext) = name.rsplit_once('.')?;
    let prefix = stem.trim_end_matches(|c: char| c.is_ascii_digit());
    let width = stem.len() - prefix.len();
    (!ext.is_empty() && !prefix.is_empty() && width > 0).then_some((prefix, width, ext))
}

impl DirectoryNames {
    /// Expose the read counter and collected names for a scan checkpoint.
    pub(super) fn parts(&self) -> (usize, &BTreeMap<(u64, u64), Vec<Hypothesis>>) {
        (self.reads, &self.names)
    }

    pub(super) fn from_parts(reads: usize, names: BTreeMap<(u64, u64), Vec<Hypothesis>>) -> Self {
        Self { reads, names }
    }

    fn take_read(&mut self) -> bool {
        if self.reads >= MAX_READS {
            return false;
        }
        self.reads += 1;
        true
    }

    fn directory_offsets(blocks: u64) -> std::ops::Range<u64> {
        0..blocks.min(MAX_DIRECTORY_BLOCKS)
    }

    fn record(
        &mut self,
        vol: &mut Volume<'_>,
        ino: u32,
        name: &str,
        source: &str,
        directory_death: Option<u32>,
    ) -> Result<()> {
        if name.len() > 255 || !self.take_read() {
            return Ok(());
        }
        if let Some(file) = deleted_run(vol, ino, 0x8000)?
            && directory_death.is_none_or(|end| file.dtime <= end && file.ctime <= i64::from(end))
        {
            let source = format!("{source}, file inode {ino}, matching size and extent");
            self.names
                .entry((file.run.physical, file.size))
                .or_default()
                .push(Hypothesis::new(name, 3, 0.80, &source));
        }
        Ok(())
    }

    /// An active directory can contain slack from several generations. Require two
    /// surviving numbered siblings in this leaf before associating a carved file.
    pub(super) fn numbered_siblings(
        &mut self,
        vol: &mut Volume<'_>,
        live: &[(u32, String, u8)],
        slack: &[(u32, String)],
        source: &str,
    ) -> Result<()> {
        if slack.is_empty() || self.reads >= MAX_READS {
            return Ok(());
        }
        let mut examples = BTreeMap::new();
        for (_, name, kind) in live {
            if *kind == 1
                && let Some(key) = series(name)
            {
                let pair = examples.entry(key).or_insert((name, None));
                if pair.0 != name {
                    pair.1 = Some(name);
                }
            }
        }
        for (ino, name) in slack {
            if let Some((first, Some(second))) = series(name).and_then(|key| examples.get(&key)) {
                self.record(
                    vol,
                    *ino,
                    name,
                    &format!("{source}, numbered siblings {first} and {second}"),
                    None,
                )?;
            }
        }
        Ok(())
    }

    pub(super) fn inspect(&mut self, vol: &mut Volume<'_>, block: u64, first: &[u8]) -> Result<()> {
        if self.reads >= MAX_READS
            || first.get(DE_NAME..DE_NAME + 1) != Some(b".")
            || first.get(DX_DOTDOT_NAME..DX_DOTDOT_NAME + 2) != Some(b"..")
            || le16(first, DE_RECORD)? != 12
            || first.get(DE_NAME_LEN) != Some(&1)
            || first.get(12 + DE_NAME_LEN) != Some(&2)
        {
            return Ok(());
        }
        if !self.take_read() {
            return Ok(());
        }
        let owner = le32(first, DE_INODE)?;
        let Some(dir) = deleted_run(vol, owner, 0x4000)? else {
            return Ok(());
        };
        if dir.run.physical != block {
            return Ok(());
        }
        for offset in Self::directory_offsets(dir.run.length) {
            if !self.take_read() {
                break;
            }
            let addr = block + offset; // mapping::runs checked the entire physical extent.
            let other;
            let bytes = if offset == 0 {
                first
            } else {
                if vol.block_allocated(addr)? {
                    continue;
                }
                other = vol.block(addr)?;
                &other
            };
            let typed = vol.fs.incompat & 2 != 0;
            let Ok(entries) = dirent::typed_entries(bytes, vol.fs.block_size, typed, vol.fs.inodes)
            else {
                continue;
            };
            let intact = entries
                .into_iter()
                .filter(|(_, _, kind)| *kind <= 1)
                .map(|(ino, name, _)| (ino, name));
            for (ino, name) in intact.chain(dirent::slack(bytes, typed, vol.fs.inodes)) {
                if self.reads >= MAX_READS {
                    break;
                }
                self.record(
                    vol,
                    ino,
                    &name,
                    &format!("removed directory inode {owner}, block {addr}"),
                    Some(dir.dtime),
                )?;
            }
        }
        Ok(())
    }

    pub(super) fn matching(&self, size: u64, runs: &[Run], block_size: u32) -> &[Hypothesis] {
        if let [r] = runs
            && r.logical == 0
            && !r.unwritten
            && r.length == size.div_ceil(block_size.into())
            && let Some(names) = self.names.get(&(r.physical, size))
        {
            return names;
        }
        &[]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn oversized_directory_cannot_exhaust_scan() {
        assert_eq!(
            DirectoryNames::directory_offsets(u64::MAX).count() as u64,
            MAX_DIRECTORY_BLOCKS
        );
        let mut names = DirectoryNames::default();
        for _ in 0..MAX_READS {
            assert!(names.take_read());
        }
        assert!(!names.take_read());
        assert_eq!(names.reads, MAX_READS);
    }
}
