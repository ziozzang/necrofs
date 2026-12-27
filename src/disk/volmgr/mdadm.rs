//! Read-only Linux mdadm RAID (metadata v1.0, v1.1, v1.2) assembly layer.
//!
//! Assembles RAID 0 (striped), RAID 1 (mirror, including single-member degraded mode),
//! and RAID 5 (left/right symmetric/asymmetric parity, including 1-missing-member degraded
//! XOR reconstruction) strictly read-only from `--source` plus repeatable `--member <PATH>`.
//! Zero GPL source code used.

use crate::{
    error::{Error, Result},
    safety::reader::BlockReader,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;

const SECTOR: u64 = 512;
const MD_MAGIC: u32 = 0xa92b_4efc;
const ROLE_SPARE: u16 = 0xffff;
const ROLE_FAULTY: u16 = 0xfffe;
const MAX_RAID_DISKS: u32 = 64;

fn le16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(*b.get(at..)?.first_chunk()?))
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*b.get(at..)?.first_chunk()?))
}

fn le64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(*b.get(at..)?.first_chunk()?))
}

/// Compute Linux md v1 superblock checksum (`sb_csum` field at `0xD8` treated as zero).
pub(crate) fn calc_sb_1_csum(sb: &[u8]) -> u32 {
    let mut sum = 0u64;
    let mut pos = 0usize;
    while pos + 4 <= sb.len() {
        let word = if pos == 0xd8 {
            0u32
        } else {
            u32::from_le_bytes([sb[pos], sb[pos + 1], sb[pos + 2], sb[pos + 3]])
        };
        sum = sum.wrapping_add(u64::from(word));
        pos += 4;
    }
    if pos + 2 <= sb.len() {
        let tail = u16::from_le_bytes([sb[pos], sb[pos + 1]]);
        sum = sum.wrapping_add(u64::from(tail));
    }
    let folded = (sum & 0xffff_ffff).wrapping_add(sum >> 32);
    (folded as u32).wrapping_add((folded >> 32) as u32)
}

/// Parsed Linux mdadm version-1 superblock.
#[derive(Clone, Debug)]
pub(crate) struct MdSuperblock {
    pub minor_layout: &'static str,
    pub set_uuid: [u8; 16],
    pub set_name: String,
    pub level: i32,
    pub layout: u32,
    pub size_sectors: u64,
    pub chunk_sectors: u32,
    pub raid_disks: u32,
    pub data_offset_sectors: u64,
    pub dev_number: u32,
    pub events: u64,
    pub role: Option<u32>,
    pub csum_ok: bool,
}

fn format_uuid(u: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}:{:02x}{:02x}{:02x}{:02x}:{:02x}{:02x}{:02x}{:02x}:{:02x}{:02x}{:02x}{:02x}",
        u[0],
        u[1],
        u[2],
        u[3],
        u[4],
        u[5],
        u[6],
        u[7],
        u[8],
        u[9],
        u[10],
        u[11],
        u[12],
        u[13],
        u[14],
        u[15]
    )
}

fn parse_sb_at(
    reader: &BlockReader,
    offset: u64,
    minor_layout: &'static str,
) -> Option<MdSuperblock> {
    if offset.checked_add(256)? > reader.length {
        return None;
    }
    let mut fixed = [0u8; 256];
    reader.read_shared(offset, &mut fixed).ok()?;
    if le32(&fixed, 0)? != MD_MAGIC || le32(&fixed, 4)? != 1 {
        return None;
    }
    let raid_disks = le32(&fixed, 0x5c)?;
    if raid_disks == 0 || raid_disks > MAX_RAID_DISKS {
        return None;
    }
    let max_dev = le32(&fixed, 0xdc)?;
    if max_dev > 4096 {
        return None;
    }
    let full_len = 256usize.checked_add((max_dev as usize).checked_mul(2)?)?;
    let csum_ok = if offset.checked_add(full_len as u64)? <= reader.length {
        let mut full = vec![0u8; full_len];
        if reader.read_shared(offset, &mut full).is_ok() {
            let stored = le32(&full, 0xd8)?;
            calc_sb_1_csum(&full) == stored
        } else {
            false
        }
    } else {
        false
    };
    let dev_number = le32(&fixed, 0xa0)?;
    let role = if dev_number < max_dev {
        let role_off = offset
            .checked_add(256)?
            .checked_add(u64::from(dev_number) * 2)?;
        let mut rb = [0u8; 2];
        if reader.read_shared(role_off, &mut rb).is_ok() {
            let r = le16(&rb, 0)?;
            if r != ROLE_SPARE && r != ROLE_FAULTY && u32::from(r) < raid_disks {
                Some(u32::from(r))
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };
    let mut set_uuid = [0u8; 16];
    set_uuid.copy_from_slice(&fixed[0x10..0x20]);
    let raw_name = &fixed[0x20..0x40];
    let end = raw_name
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(raw_name.len());
    let set_name = String::from_utf8_lossy(&raw_name[..end]).into_owned();
    Some(MdSuperblock {
        minor_layout,
        set_uuid,
        set_name,
        level: le32(&fixed, 0x48)? as i32,
        layout: le32(&fixed, 0x4c)?,
        size_sectors: le64(&fixed, 0x50)?,
        chunk_sectors: le32(&fixed, 0x58)?,
        raid_disks,
        data_offset_sectors: le64(&fixed, 0x80)?,
        dev_number,
        events: le64(&fixed, 0xc8)?,
        role,
        csum_ok,
    })
}

/// Detect an mdadm v1.0, v1.1, or v1.2 superblock on `reader`.
pub(crate) fn probe(reader: &BlockReader) -> Option<MdSuperblock> {
    // Check v1.1 (byte 0), v1.2 (byte 4096), and v1.0 (8..12 KiB from end, 4 KiB aligned).
    if let Some(sb) = parse_sb_at(reader, 0, "1.1") {
        return Some(sb);
    }
    if let Some(sb) = parse_sb_at(reader, 4096, "1.2") {
        return Some(sb);
    }
    let sectors = reader.length / SECTOR;
    if let Some(tail_sector) = sectors.checked_sub(16).map(|s| s & !7)
        && let Some(sb) = parse_sb_at(reader, tail_sector * SECTOR, "1.0")
    {
        return Some(sb);
    }
    None
}

struct Member {
    reader: BlockReader,
    data_offset: u64,
    events: u64,
}

/// Opened read-only assembled mdadm RAID array (RAID 0, RAID 1, or RAID 5).
pub(crate) struct MdadmArray {
    level: i32,
    layout: u32,
    raid_disks: usize,
    chunk_bytes: u64,
    size: u64,
    /// Slot index (`0..raid_disks`) -> present member, if supplied.
    slots: Vec<Option<Member>>,
    /// Index of the primary slot kept in `slots` for metadata delegation.
    primary_slot: usize,
    degraded: bool,
    warnings: Vec<String>,
}

impl MdadmArray {
    pub(crate) fn format(&self) -> &'static str {
        match (self.level, self.degraded) {
            (0, _) => "mdadm-raid0",
            (1, false) => "mdadm-raid1",
            (1, true) => "mdadm-raid1-degraded",
            (5, false) => "mdadm-raid5",
            (5, true) => "mdadm-raid5-degraded",
            _ => "mdadm-raid",
        }
    }

    pub(crate) fn virtual_size(&self) -> u64 {
        self.size
    }

    pub(crate) fn warnings(&self) -> &[String] {
        &self.warnings
    }

    pub(crate) fn primary_reader(&self) -> &BlockReader {
        self.slots[self.primary_slot]
            .as_ref()
            .map(|m| &m.reader)
            .unwrap_or_else(|| {
                self.slots
                    .iter()
                    .find_map(|s| s.as_ref().map(|m| &m.reader))
                    .expect("validated >=1 member")
            })
    }

    fn read_member(&self, slot: usize, rel_off: u64, out: &mut [u8]) -> Result<()> {
        let Some(member) = self.slots.get(slot).and_then(Option::as_ref) else {
            return Err(Error::Invalid(format!(
                "RAID member slot {slot} is missing"
            )));
        };
        let abs = member
            .data_offset
            .checked_add(rel_off)
            .ok_or_else(|| Error::Invalid("RAID member read offset overflow".into()))?;
        member.reader.read_shared(abs, out)
    }

    fn raid5_map(&self, logical_chunk: u64) -> (usize, usize, u64) {
        let n = self.raid_disks as u64;
        let data_disks = n - 1;
        let stripe = logical_chunk / data_disks;
        let data_idx = logical_chunk % data_disks;
        let (parity_disk, data_disk) = match self.layout {
            // Left-asymmetric
            0 => {
                let p = (n - 1) - (stripe % n);
                let d = if data_idx < p { data_idx } else { data_idx + 1 };
                (p, d)
            }
            // Right-asymmetric
            1 => {
                let p = stripe % n;
                let d = if data_idx < p { data_idx } else { data_idx + 1 };
                (p, d)
            }
            // Right-symmetric
            3 => {
                let p = stripe % n;
                let d = (p + 1 + data_idx) % n;
                (p, d)
            }
            // Left-symmetric (2, mdadm default)
            _ => {
                let p = (n - 1) - (stripe % n);
                let d = (p + 1 + data_idx) % n;
                (p, d)
            }
        };
        let _ = parity_disk;
        (data_disk as usize, parity_disk as usize, stripe)
    }

    pub(crate) fn read_at(&self, offset: u64, out: &mut [u8]) -> Result<()> {
        match self.level {
            0 => self.read_raid0(offset, out),
            1 => self.read_raid1(offset, out),
            5 => self.read_raid5(offset, out),
            other => Err(Error::Invalid(format!(
                "mdadm RAID level {other} is not supported"
            ))),
        }
    }

    fn read_raid0(&self, offset: u64, out: &mut [u8]) -> Result<()> {
        let mut done = 0usize;
        let n = self.raid_disks as u64;
        while done < out.len() {
            let cur = offset + done as u64;
            let logical_chunk = cur / self.chunk_bytes;
            let in_chunk = cur % self.chunk_bytes;
            let slot = (logical_chunk % n) as usize;
            let member_chunk = logical_chunk / n;
            let take = (out.len() - done).min((self.chunk_bytes - in_chunk) as usize);
            let rel = member_chunk
                .checked_mul(self.chunk_bytes)
                .and_then(|v| v.checked_add(in_chunk))
                .ok_or_else(|| Error::Invalid("RAID0 offset overflow".into()))?;
            self.read_member(slot, rel, &mut out[done..done + take])?;
            done += take;
        }
        Ok(())
    }

    fn read_raid1(&self, offset: u64, out: &mut [u8]) -> Result<()> {
        let mut last_err = None;
        for (slot, member_opt) in self.slots.iter().enumerate() {
            if member_opt.is_some() {
                match self.read_member(slot, offset, out) {
                    Ok(()) => return Ok(()),
                    Err(e) => last_err = Some(e),
                }
            }
        }
        Err(last_err.unwrap_or_else(|| Error::Invalid("RAID1 has no readable members".into())))
    }

    fn read_raid5(&self, offset: u64, out: &mut [u8]) -> Result<()> {
        let mut done = 0usize;
        let mut scratch = Vec::new();
        while done < out.len() {
            let cur = offset + done as u64;
            let logical_chunk = cur / self.chunk_bytes;
            let in_chunk = cur % self.chunk_bytes;
            let take = (out.len() - done).min((self.chunk_bytes - in_chunk) as usize);
            let (data_disk, _parity_disk, stripe) = self.raid5_map(logical_chunk);
            let rel = stripe
                .checked_mul(self.chunk_bytes)
                .and_then(|v| v.checked_add(in_chunk))
                .ok_or_else(|| Error::Invalid("RAID5 offset overflow".into()))?;
            let dst = &mut out[done..done + take];
            if self.slots[data_disk].is_some() {
                self.read_member(data_disk, rel, dst)?;
            } else {
                // Reconstruct missing chunk by XORing all remaining (n - 1) disks in this stripe.
                dst.fill(0);
                scratch.resize(take, 0);
                for slot in 0..self.raid_disks {
                    if slot == data_disk {
                        continue;
                    }
                    self.read_member(slot, rel, &mut scratch)?;
                    for (d, &s) in dst.iter_mut().zip(scratch.iter()) {
                        *d ^= s;
                    }
                }
            }
            done += take;
        }
        Ok(())
    }
}

/// Assemble a read-only mdadm RAID0, RAID1, or RAID5 array from `primary` + `extras`.
pub(crate) fn open(primary: BlockReader, extras: Vec<BlockReader>) -> Result<MdadmArray> {
    let sb0 = probe(&primary)
        .ok_or_else(|| Error::Invalid("source is not a valid mdadm v1.x RAID member".into()))?;
    if !matches!(sb0.level, 0 | 1 | 5) {
        return Err(Error::Invalid(format!(
            "RAID_LEVEL_UNSUPPORTED: mdadm RAID level {} is not supported (supported: 0, 1, 5)",
            sb0.level
        )));
    }
    if sb0.level == 5 && !matches!(sb0.layout, 0..=3) {
        return Err(Error::Invalid(format!(
            "RAID_LAYOUT_UNSUPPORTED: unsupported RAID5 layout {}",
            sb0.layout
        )));
    }
    if sb0.level == 5 && sb0.raid_disks < 3 {
        return Err(Error::Invalid(
            "RAID5 array requires at least 3 configured disks".into(),
        ));
    }
    let chunk_bytes = if sb0.level == 1 {
        SECTOR
    } else {
        if sb0.chunk_sectors == 0 || !sb0.chunk_sectors.is_power_of_two() {
            return Err(Error::Invalid(
                "mdadm RAID chunk size must be a non-zero power of two".into(),
            ));
        }
        u64::from(sb0.chunk_sectors)
            .checked_mul(SECTOR)
            .ok_or_else(|| Error::Invalid("mdadm chunk size overflow".into()))?
    };

    let mut warnings = Vec::new();
    let mut all = Vec::with_capacity(1 + extras.len());
    all.push((primary, sb0.clone()));
    for extra in extras {
        let Some(sb) = probe(&extra) else {
            return Err(Error::Invalid(
                "supplied --member does not contain a valid mdadm v1.x superblock".into(),
            ));
        };
        if sb.set_uuid != sb0.set_uuid {
            return Err(Error::Invalid(
                "RAID_UUID_MISMATCH: supplied --member belongs to a different mdadm array".into(),
            ));
        }
        if sb.level != sb0.level
            || sb.raid_disks != sb0.raid_disks
            || sb.chunk_sectors != sb0.chunk_sectors
        {
            return Err(Error::Invalid(
                "RAID_GEOMETRY_MISMATCH: supplied --member disagrees with array geometry".into(),
            ));
        }
        all.push((extra, sb));
    }

    let raid_disks = sb0.raid_disks as usize;
    let mut role_map: BTreeMap<usize, Member> = BTreeMap::new();
    let mut primary_slot = 0usize;
    for (idx, (reader, sb)) in all.into_iter().enumerate() {
        if !sb.csum_ok {
            warnings.push(format!(
                "RAID_SUPERBLOCK_CHECKSUM_BAD: member {} (dev {}) failed sb_csum verification",
                sb.minor_layout, sb.dev_number
            ));
        }
        let Some(role) = sb.role.map(|r| r as usize) else {
            warnings.push(format!(
                "RAID_MEMBER_SKIPPED: device {} is marked spare/faulty and was ignored",
                sb.dev_number
            ));
            continue;
        };
        let data_offset = sb
            .data_offset_sectors
            .checked_mul(SECTOR)
            .ok_or_else(|| Error::Invalid("mdadm data_offset overflow".into()))?;
        let candidate = Member {
            reader,
            data_offset,
            events: sb.events,
        };
        let replace = role_map
            .get(&role)
            .is_none_or(|prev| candidate.events > prev.events);
        if replace {
            if idx == 0 {
                primary_slot = role;
            }
            role_map.insert(role, candidate);
        }
    }

    let mut slots: Vec<Option<Member>> = (0..raid_disks).map(|_| None).collect();
    for (role, m) in role_map {
        if role < raid_disks {
            slots[role] = Some(m);
        }
    }
    let present = slots.iter().filter(|s| s.is_some()).count();
    let degraded = present < raid_disks;

    match sb0.level {
        0 if degraded => {
            return Err(Error::Invalid(format!(
                "RAID0_MISSING_MEMBER: RAID0 requires all {raid_disks} members, only {present} supplied (pass --member <PATH>)"
            )));
        }
        1 if present == 0 => {
            return Err(Error::Invalid(
                "RAID1_NO_MEMBERS: no active RAID1 member supplied".into(),
            ));
        }
        5 if present + 1 < raid_disks => {
            return Err(Error::Invalid(format!(
                "RAID5_INSUFFICIENT_MEMBERS: RAID5 requires at least {} of {raid_disks} members, only {present} supplied (pass --member <PATH>)",
                raid_disks - 1
            )));
        }
        _ => {}
    }
    if degraded {
        warnings.push(format!(
            "RAID_DEGRADED: assembled mdadm RAID{} with {present}/{raid_disks} members",
            sb0.level
        ));
    }

    let comp_bytes = if sb0.size_sectors > 0 {
        sb0.size_sectors
            .checked_mul(SECTOR)
            .ok_or_else(|| Error::Invalid("mdadm component size overflow".into()))?
    } else {
        let base_off = sb0.data_offset_sectors.saturating_mul(SECTOR);
        slots
            .iter()
            .filter_map(|s| s.as_ref().map(|m| m.reader.length.saturating_sub(base_off)))
            .min()
            .unwrap_or(0)
    };
    let size = match sb0.level {
        0 => comp_bytes
            .checked_mul(raid_disks as u64)
            .ok_or_else(|| Error::Invalid("RAID0 size overflow".into()))?,
        1 => comp_bytes,
        5 => {
            let aligned = (comp_bytes / chunk_bytes) * chunk_bytes;
            aligned
                .checked_mul((raid_disks - 1) as u64)
                .ok_or_else(|| Error::Invalid("RAID5 size overflow".into()))?
        }
        _ => 0,
    };
    if size == 0 {
        return Err(Error::Invalid(
            "assembled mdadm RAID array has zero usable size".into(),
        ));
    }
    if slots[primary_slot].is_none() {
        primary_slot = slots.iter().position(Option::is_some).unwrap_or(0);
    }
    Ok(MdadmArray {
        level: sb0.level,
        layout: sb0.layout,
        raid_disks,
        chunk_bytes,
        size,
        slots,
        primary_slot,
        degraded,
        warnings,
    })
}

/// Produce JSON metadata describing an mdadm member for `devices --source`.
pub(crate) fn describe(reader: &BlockReader) -> Option<Value> {
    let sb = probe(reader)?;
    Some(json!({
        "kind": "mdadm",
        "metadata_version": sb.minor_layout,
        "set_uuid": format_uuid(&sb.set_uuid),
        "set_name": sb.set_name,
        "level": sb.level,
        "layout": sb.layout,
        "raid_disks": sb.raid_disks,
        "chunk_bytes": u64::from(sb.chunk_sectors) * SECTOR,
        "data_offset_bytes": sb.data_offset_sectors * SECTOR,
        "member_role": sb.role,
        "dev_number": sb.dev_number,
        "events": sb.events,
        "checksum_ok": sb.csum_ok,
    }))
}
