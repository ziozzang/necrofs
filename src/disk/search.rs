//! Locate Ext filesystems by their superblocks when no partition table can be trusted.
//!
//! Every 512-byte boundary is tested for the Ext magic number. A match is parsed in
//! full, and the start of its filesystem is worked out from the block group number the
//! copy carries: the primary copy sits 1024 bytes in, a backup sits at the first block
//! of its group. A backup is therefore never mistaken for the start of a filesystem.
//! The claimed start is then cross-checked against another copy with the same UUID.
use super::{Ctx, Origin, ReadAt, Region, probe};
use crate::error::Result;
use crate::fs_ext::layout as ext;

const CHUNK: usize = 1 << 20;
const STEP: usize = 512;
const PIECE: usize = 4096;
/// Upper bound on candidates reported, so a hostile disk cannot grow the list forever.
const MAX_FOUND: usize = 64;

#[derive(PartialEq, Eq)]
enum Trust {
    /// A second copy with the same UUID sits where this one says it should.
    Confirmed,
    /// Claims to be the primary, but its first backup does not agree.
    Unconfirmed,
    /// Claims to be the primary of a filesystem with one block group, which has no
    /// backup copy that could agree or disagree.
    Alone,
    /// A backup whose primary is gone.
    PrimaryMissing,
}

struct Candidate {
    start: u64,
    copy: probe::ExtSuper,
    trust: Trust,
}

/// Parse the superblock copy at byte `at` and trace back to the start of its filesystem.
fn locate<R: ReadAt + ?Sized>(ctx: &Ctx<'_, R>, at: u64) -> Option<Candidate> {
    let copy = probe::ext_super(&ctx.read(at, ext::SUPER_SIZE)?)?;
    if copy.group >= copy.groups {
        return None;
    }
    let start = at.checked_sub(copy.copy_offset(copy.group)?)?;
    let other = |group| {
        let at = start.checked_add(copy.copy_offset(group)?)?;
        probe::ext_super(&ctx.read(at, ext::SUPER_SIZE)?)
    };
    let trust = if copy.group != 0 {
        match other(0) {
            Some(primary) if primary.uuid == copy.uuid && primary.group == 0 => Trust::Confirmed,
            _ => Trust::PrimaryMissing,
        }
    } else if copy.groups >= 2 {
        match other(1) {
            Some(backup) if backup.uuid == copy.uuid => Trust::Confirmed,
            _ => Trust::Unconfirmed,
        }
    } else {
        // A journal keeps copies of the superblock, and a copy of a one-group
        // filesystem looks exactly like a primary. Nothing here can tell them apart.
        Trust::Alone
    };
    Some(Candidate { start, copy, trust })
}

/// Add a candidate unless a region already starts there. Returns the end of a
/// confirmed filesystem, whose interior need not be searched.
fn add<R: ReadAt + ?Sized>(
    ctx: &mut Ctx<'_, R>,
    regions: &mut Vec<Region>,
    found: Candidate,
    at: u64,
) -> Option<u64> {
    let room = ctx.size.checked_sub(found.start)?;
    let wanted = found.copy.bytes()?;
    let len = wanted.min(room);
    let end = (found.trust == Trust::Confirmed).then_some(found.start + len);
    if regions
        .iter()
        .any(|r| r.start == found.start && r.origin != Origin::Whole)
    {
        return end;
    }
    let start = found.start;
    // The backup this copy promises is not there: evidence against it.
    if found.trust == Trust::Unconfirmed {
        ctx.unconfirmed.push(start);
    }
    match found.trust {
        Trust::Confirmed => {}
        Trust::Unconfirmed => ctx.note(format!(
            "SUPERBLOCK_UNCONFIRMED the Ext superblock at byte {at} places a filesystem at byte {start}, but its first backup copy does not agree. It may be a leftover or a filesystem image stored inside a file."
        )),
        Trust::Alone => ctx.note(format!(
            "SUPERBLOCK_UNCONFIRMED the Ext superblock at byte {at} places a filesystem with a single block group at byte {start}. Such a filesystem has no backup copy to confirm it. It may be a copy of a superblock kept inside a journal, a leftover, or a filesystem image stored inside a file. Inspect it before trusting it."
        )),
        Trust::PrimaryMissing => ctx.note(format!(
            "PRIMARY_SUPERBLOCK_MISSING a backup superblock of group {} at byte {at} places a filesystem at byte {start}, but the primary superblock there is gone. Select it with --offset {start}: necrofs then reads the filesystem from a backup superblock and marks the results BACKUP_SUPERBLOCK. Whatever lay in the lost part cannot be recovered.",
            found.copy.group
        )),
    }
    if wanted > room {
        ctx.note(format!(
            "PARTITION_TRUNCATED the filesystem found at byte {start} needs {wanted} bytes, but only {room} exist. The disk or image is shorter than the filesystem."
        ));
    }
    regions.push(Region {
        start,
        len,
        origin: Origin::Found,
        label: found.copy.label,
        fs: found.copy.kind,
    });
    end
}

/// Try one range named by a table copy that failed its checksum.
pub(super) fn hint<R: ReadAt + ?Sized>(
    ctx: &mut Ctx<'_, R>,
    regions: &mut Vec<Region>,
    start: u64,
    _len: u64,
) {
    let Some(at) = start.checked_add(ext::SUPER_OFFSET) else {
        return;
    };
    if let Some(found) = locate(ctx, at).filter(|c| c.start == start) {
        add(ctx, regions, found, at);
    }
}

/// Walk the disk for superblocks, skipping the inside of filesystems already confirmed.
///
/// Reads at most `budget` bytes and says so in a note when it stops early. Unreadable
/// stretches are skipped and counted. Fails only when `progress` does.
pub(super) fn superblocks<R: ReadAt + ?Sized>(
    ctx: &mut Ctx<'_, R>,
    regions: &mut Vec<Region>,
    budget: u64,
    progress: &mut impl FnMut(u64, u64) -> Result<()>,
) -> Result<()> {
    let size = ctx.size;
    let mut known: Vec<(u64, u64)> = regions
        .iter()
        .filter(|r| r.origin != Origin::Whole && r.fs.readable())
        .map(|r| (r.start, r.start.saturating_add(r.len)))
        .collect();
    // Filesystems already located in this search: start, end and UUID.
    let mut located: Vec<(u64, u64, [u8; 16])> = Vec::new();
    let mut buffer = vec![0u8; CHUNK];
    let (mut pos, mut spent, mut unreadable) = (0u64, 0u64, 0u64);
    'disk: while pos < size {
        if let Some(end) = known
            .iter()
            .filter(|(start, end)| *start <= pos && pos < *end)
            .map(|(_, end)| *end)
            .max()
        {
            match end.checked_next_multiple_of(STEP as u64) {
                Some(next) => pos = next,
                None => break,
            }
            continue;
        }
        if spent >= budget {
            ctx.note(format!(
                "SEARCH_LIMITED the search for filesystems stopped at byte {pos} of {size}. Run devices with --source and --deep-search to search the rest."
            ));
            break;
        }
        progress(pos, size)?;
        let wanted = (size - pos).min(CHUNK as u64) as usize;
        let Some(chunk) = buffer.get_mut(..wanted) else {
            break;
        };
        if ctx.r.read_at(pos, chunk).is_err() {
            // Read around the bad stretch in small pieces. An unreadable piece holds no match.
            let mut at = pos;
            for piece in chunk.chunks_mut(PIECE) {
                if ctx.r.read_at(at, piece).is_err() {
                    piece.fill(0);
                    unreadable += piece.len() as u64;
                }
                at += piece.len() as u64;
            }
        }
        spent = spent.saturating_add(wanted as u64);
        for offset in (0..wanted).step_by(STEP) {
            let magic = offset + ext::MAGIC;
            if chunk.get(magic..magic + 2) != Some(&[0x53, 0xef]) {
                continue;
            }
            let at = pos + offset as u64;
            let Some(found) = locate(ctx, at) else {
                continue;
            };
            // A filesystem keeps copies of its own superblock in its journal. Such a
            // copy lies inside a filesystem already located, carries the same UUID and
            // would claim a different start. It is not another filesystem.
            if located.iter().any(|(start, end, uuid)| {
                *uuid == found.copy.uuid && *start != found.start && (*start..*end).contains(&at)
            }) {
                continue;
            }
            located.push((
                found.start,
                found.start.saturating_add(found.copy.bytes().unwrap_or(0)),
                found.copy.uuid,
            ));
            if regions.iter().filter(|r| r.origin == Origin::Found).count() >= MAX_FOUND {
                ctx.note(format!(
                    "SEARCH_LIMITED more than {MAX_FOUND} filesystem candidates. The search stopped at byte {at} of {size}."
                ));
                break 'disk;
            }
            let start = found.start;
            if let Some(end) = add(ctx, regions, found, at)
                && end > at
            {
                // Resume after the confirmed filesystem instead of reading its inside.
                known.push((start, end));
                pos = at;
                continue 'disk;
            }
        }
        pos += wanted as u64;
    }
    if unreadable > 0 {
        ctx.note(format!(
            "SEARCH_READ_ERRORS {unreadable} bytes could not be read during the search and were skipped. A filesystem that starts there would not be listed."
        ));
    }
    progress(size, size)
}
