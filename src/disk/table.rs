//! MBR and GPT partition tables, read from untrusted bytes.
//!
//! Layout sources: the MBR partition entry is the classic 16-byte PC record. The GPT
//! header and entry layout follow the UEFI Specification, section 5.3 "GUID Partition
//! Table (GPT) Disk Layout". Neither format records the sector size, so both 512 and
//! 4096 are tried and the one that fits the bytes is kept.
use super::{Ctx, ReadAt, TableKind, crc32, probe};
use std::collections::BTreeSet;

// MBR sector (always the first 512 bytes, also on 4096-byte sector disks).
const MBR_TABLE: usize = 446;
const MBR_ENTRY: usize = 16;
const MBR_SIGNATURE: usize = 510;
const E_STATUS: usize = 0;
const E_TYPE: usize = 4;
const E_START: usize = 8;
const E_COUNT: usize = 12;
const TYPE_PROTECTIVE: u8 = 0xee;
const TYPE_EXTENDED: [u8; 3] = [0x05, 0x0f, 0x85];
/// Upper bound on extended boot records followed. A real disk has a handful.
const MAX_LOGICAL: usize = 128;

// GPT header.
const GPT_SIGNATURE: &[u8] = b"EFI PART";
const H_SIZE: usize = 12;
const H_CRC: usize = 16;
const H_MY_LBA: usize = 24;
const H_ALTERNATE_LBA: usize = 32;
const H_ENTRIES_LBA: usize = 72;
const H_COUNT: usize = 80;
const H_ENTRY_SIZE: usize = 84;
const H_ENTRIES_CRC: usize = 88;
const H_MIN_SIZE: u32 = 92;
// GPT partition entry.
const P_TYPE: usize = 0;
const P_FIRST: usize = 32;
const P_LAST: usize = 40;
const P_NAME: usize = 56;
const P_NAME_BYTES: usize = 72;
/// Upper bound on the entry array read into memory (the usual array is 16 KiB).
const MAX_TABLE_BYTES: u64 = 1 << 20;

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*b.get(at..)?.first_chunk()?))
}

fn le64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(*b.get(at..)?.first_chunk()?))
}

/// One table entry, already converted to bytes from the start of the disk.
pub(super) struct Slot {
    pub number: u32,
    pub start: u64,
    pub len: u64,
    pub name: Option<String>,
}

/// What the table sectors said.
pub(super) struct Tables {
    pub kind: TableKind,
    pub sector_size: u32,
    pub slots: Vec<Slot>,
    /// A table was there but could not be trusted in full. Search for what it lost.
    pub damaged: bool,
    /// Ranges named by a table copy that failed its checksum. Only worth a look.
    pub hints: Vec<(u64, u64)>,
}

#[derive(Clone, Copy)]
struct RawEntry {
    status: u8,
    kind: u8,
    start: u32,
    count: u32,
}

impl RawEntry {
    fn used(self) -> bool {
        self.kind != 0 && self.count != 0
    }
}

/// The four entries of a boot record, or `None` without the 55 AA signature.
fn boot_record(sector: &[u8]) -> Option<[RawEntry; 4]> {
    if sector.get(MBR_SIGNATURE..MBR_SIGNATURE + 2)? != [0x55, 0xaa] {
        return None;
    }
    let mut out = [RawEntry {
        status: 0,
        kind: 0,
        start: 0,
        count: 0,
    }; 4];
    for (i, entry) in out.iter_mut().enumerate() {
        let e = sector.get(MBR_TABLE + i * MBR_ENTRY..MBR_TABLE + (i + 1) * MBR_ENTRY)?;
        *entry = RawEntry {
            status: *e.get(E_STATUS)?,
            kind: *e.get(E_TYPE)?,
            start: le32(e, E_START)?,
            count: le32(e, E_COUNT)?,
        };
    }
    Some(out)
}

/// The entries of sector 0 when it is a partition table and not a filesystem boot sector.
fn master_boot_record<R: ReadAt + ?Sized>(ctx: &Ctx<'_, R>) -> Option<[RawEntry; 4]> {
    let first = ctx.read(0, 512)?;
    let raw = boot_record(&first)?;
    // FAT, exFAT and NTFS boot sectors end with the same signature.
    if probe::boot_sector(&first).is_some()
        || raw.iter().any(|e| e.status != 0 && e.status != 0x80)
        || !raw.iter().any(|e| e.used())
    {
        return None;
    }
    Some(raw)
}

struct Mbr {
    slots: Vec<Slot>,
    notes: Vec<String>,
    damaged: bool,
}

/// Convert the primary entries and walk the extended chain, for one assumed sector size.
fn mbr<R: ReadAt + ?Sized>(ctx: &Ctx<'_, R>, raw: &[RawEntry; 4], sector: u32) -> Mbr {
    let size = u64::from(sector);
    let mut out = Mbr {
        slots: Vec::new(),
        notes: Vec::new(),
        damaged: false,
    };
    let mut logical = 5;
    for (i, e) in raw.iter().enumerate() {
        if !e.used() || e.kind == TYPE_PROTECTIVE {
            continue;
        }
        if TYPE_EXTENDED.contains(&e.kind) {
            extended(ctx, *e, size, &mut logical, &mut out);
            continue;
        }
        // u32 sectors times at most 4096 cannot overflow u64.
        out.slots.push(Slot {
            number: i as u32 + 1,
            start: u64::from(e.start) * size,
            len: u64::from(e.count) * size,
            name: None,
        });
    }
    out
}

/// Follow the linked list of extended boot records. Each record holds one logical
/// partition, relative to itself, and a link, relative to the extended partition.
fn extended<R: ReadAt + ?Sized>(
    ctx: &Ctx<'_, R>,
    outer: RawEntry,
    size: u64,
    logical: &mut u32,
    out: &mut Mbr,
) {
    let first = u64::from(outer.start);
    let end = first + u64::from(outer.count);
    let mut at = first;
    let mut seen = BTreeSet::new();
    let stop = |out: &mut Mbr, why: String| {
        out.damaged = true;
        out.notes.push(format!(
            "EXTENDED_CHAIN_DAMAGED the chain of logical partitions stops early: {why}. Later logical partitions may be missing from the list."
        ));
    };
    loop {
        if !seen.insert(at) {
            return stop(
                out,
                format!("the record at sector {at} links back to itself"),
            );
        }
        if seen.len() > MAX_LOGICAL {
            return stop(out, format!("more than {MAX_LOGICAL} records"));
        }
        let Some(raw) = ctx
            .read(at.saturating_mul(size), 512)
            .as_deref()
            .and_then(boot_record)
        else {
            return stop(
                out,
                format!("sector {at} is unreadable or has no boot signature"),
            );
        };
        let [data, link, ..] = raw;
        if data.used() && !TYPE_EXTENDED.contains(&data.kind) {
            out.slots.push(Slot {
                number: *logical,
                start: (at + u64::from(data.start)) * size,
                len: u64::from(data.count) * size,
                name: None,
            });
            *logical += 1;
        }
        if !link.used() || !TYPE_EXTENDED.contains(&link.kind) {
            return;
        }
        let next = first + u64::from(link.start);
        if next >= end {
            return stop(
                out,
                format!("a link points to sector {next}, outside the extended partition"),
            );
        }
        at = next;
    }
}

enum Copy {
    /// No GPT signature here.
    Missing,
    /// A signature, but the checksums or sizes are wrong. Entries are only hints.
    Bad(Vec<Slot>),
    Good {
        slots: Vec<Slot>,
        impossible: Vec<u32>,
        entries_crc: u32,
        alternate: u64,
    },
}

/// Read and check one GPT header and its entry array at byte `at`.
fn gpt_copy<R: ReadAt + ?Sized>(ctx: &Ctx<'_, R>, at: u64, sector: u32) -> Copy {
    let Some(header) = ctx.read(at, sector as usize) else {
        return Copy::Missing;
    };
    if header.get(..GPT_SIGNATURE.len()) != Some(GPT_SIGNATURE) {
        return Copy::Missing;
    }
    let fields = (|| {
        Some((
            le32(&header, H_SIZE)?,
            le32(&header, H_CRC)?,
            le64(&header, H_MY_LBA)?,
            le64(&header, H_ALTERNATE_LBA)?,
            le64(&header, H_ENTRIES_LBA)?,
            le32(&header, H_COUNT)?,
            le32(&header, H_ENTRY_SIZE)?,
            le32(&header, H_ENTRIES_CRC)?,
        ))
    })();
    let Some((header_size, header_crc, my_lba, alternate, entries_lba, count, entry_size, crc)) =
        fields
    else {
        return Copy::Bad(Vec::new());
    };
    let size = u64::from(sector);
    let table_bytes = u64::from(count) * u64::from(entry_size);
    let sane = (H_MIN_SIZE..=sector).contains(&header_size)
        && my_lba.checked_mul(size) == Some(at)
        && (128..=4096).contains(&entry_size)
        && entry_size.is_power_of_two()
        && count > 0
        && table_bytes <= MAX_TABLE_BYTES;
    if !sane {
        return Copy::Bad(Vec::new());
    }
    let header_ok = header.get(..header_size as usize).is_some_and(|covered| {
        let mut covered = covered.to_vec();
        if let Some(field) = covered.get_mut(H_CRC..H_CRC + 4) {
            field.fill(0);
        }
        crc32(&covered) == header_crc
    });
    let Some(table) = entries_lba
        .checked_mul(size)
        .and_then(|pos| ctx.read(pos, table_bytes as usize))
    else {
        return Copy::Bad(Vec::new());
    };
    let mut slots = Vec::new();
    let mut impossible = Vec::new();
    for (i, entry) in table.chunks_exact(entry_size as usize).enumerate() {
        let number = i as u32 + 1;
        if entry
            .get(P_TYPE..P_TYPE + 16)
            .is_none_or(|kind| kind.iter().all(|&b| b == 0))
        {
            continue;
        }
        let range = (|| {
            let first = le64(entry, P_FIRST)?;
            let last = le64(entry, P_LAST)?;
            let sectors = last.checked_sub(first)?.checked_add(1)?;
            Some((first.checked_mul(size)?, sectors.checked_mul(size)?))
        })();
        let Some((start, len)) = range else {
            impossible.push(number);
            continue;
        };
        let name = entry.get(P_NAME..P_NAME + P_NAME_BYTES).and_then(|raw| {
            let units = raw
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_le_bytes(*pair))
                .take_while(|&unit| unit != 0);
            let name: String = char::decode_utf16(units)
                .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
                .filter(|c| !c.is_control())
                .collect();
            (!name.is_empty()).then_some(name)
        });
        slots.push(Slot {
            number,
            start,
            len,
            name,
        });
    }
    if header_ok && crc32(&table) == crc {
        Copy::Good {
            slots,
            impossible,
            entries_crc: crc,
            alternate,
        }
    } else {
        Copy::Bad(slots)
    }
}

/// How many partitions hold something recognizable under this sector size.
fn recognized<R: ReadAt + ?Sized>(ctx: &Ctx<'_, R>, slots: &[Slot]) -> usize {
    slots
        .iter()
        .filter(|s| {
            s.start < ctx.size
                && probe::kind(ctx, s.start, s.len.min(ctx.size - s.start), true).0
                    != super::FsKind::Unknown
        })
        .count()
}

/// Read whichever partition table the disk has. Never fails: a missing or broken table
/// is reported through `kind`, `damaged` and notes.
pub(super) fn read<R: ReadAt + ?Sized>(
    ctx: &mut Ctx<'_, R>,
    sizes: &[u32],
    reported: Option<u32>,
) -> Tables {
    let mut out = Tables {
        kind: TableKind::None,
        sector_size: 512,
        slots: Vec::new(),
        damaged: false,
        hints: Vec::new(),
    };
    let raw = master_boot_record(ctx);
    let protective = raw.is_some_and(|raw| raw.iter().any(|e| e.kind == TYPE_PROTECTIVE));
    if raw.is_none() || protective {
        let mut signature_seen = false;
        for &sector in sizes {
            match gpt_copy(ctx, u64::from(sector), sector) {
                Copy::Good {
                    slots,
                    impossible,
                    entries_crc,
                    alternate,
                } => {
                    match alternate
                        .checked_mul(u64::from(sector))
                        .map(|at| gpt_copy(ctx, at, sector))
                    {
                        Some(Copy::Good {
                            entries_crc: other, ..
                        }) if other == entries_crc => {}
                        Some(Copy::Good { .. }) => ctx.note(
                            "GPT_COPIES_DIFFER the backup partition table at the end of the disk lists different partitions than the primary. The primary is shown."
                                .into(),
                        ),
                        _ => ctx.note(
                            "GPT_BACKUP_DAMAGED the backup partition table at the end of the disk is missing or fails its checksum. The primary is intact and is shown."
                                .into(),
                        ),
                    }
                    if !protective {
                        ctx.note(
                            "GPT_WITHOUT_PROTECTIVE_MBR the first sector has no protective MBR, but the GPT itself is intact and is shown."
                                .into(),
                        );
                    }
                    return finish_gpt(ctx, out, sector, slots, &impossible);
                }
                Copy::Bad(slots) => {
                    signature_seen = true;
                    out.hints.extend(slots.iter().map(|s| (s.start, s.len)));
                }
                Copy::Missing => {}
            }
        }
        for &sector in sizes {
            let size = u64::from(sector);
            let Some(at) = (ctx.size / size).checked_sub(1).map(|last| last * size) else {
                continue;
            };
            match gpt_copy(ctx, at, sector) {
                Copy::Good {
                    slots, impossible, ..
                } => {
                    ctx.note(
                        "GPT_PRIMARY_DAMAGED the partition table at the start of the disk is missing or fails its checksum. The intact backup at the end of the disk is shown."
                            .into(),
                    );
                    return finish_gpt(ctx, out, sector, slots, &impossible);
                }
                Copy::Bad(slots) => {
                    signature_seen = true;
                    out.hints.extend(slots.iter().map(|s| (s.start, s.len)));
                }
                Copy::Missing => {}
            }
        }
        if signature_seen || protective {
            out.damaged = true;
            ctx.note(
                "PARTITION_TABLE_DAMAGED the disk was partitioned with GPT, but neither the primary nor the backup table passes its checks. Filesystems are searched for by their own signatures."
                    .into(),
            );
        }
    }
    let Some(raw) = raw else {
        return out;
    };
    let (sector, parsed) = match reported {
        Some(sector @ (512 | 4096)) => (sector, mbr(ctx, &raw, sector)),
        _ => {
            let small = mbr(ctx, &raw, 512);
            let large = mbr(ctx, &raw, 4096);
            if recognized(ctx, &large.slots) > recognized(ctx, &small.slots) {
                ctx.note(
                    "SECTOR_SIZE_ASSUMED an MBR does not record its sector size. 4096-byte sectors match the contents of the partitions, so that size is used."
                        .into(),
                );
                (4096, large)
            } else {
                (512, small)
            }
        }
    };
    for note in parsed.notes {
        ctx.note(note);
    }
    out.damaged |= parsed.damaged;
    if !parsed.slots.is_empty() || !protective {
        out.kind = TableKind::Mbr;
        out.sector_size = sector;
        out.slots = parsed.slots;
    }
    out
}

fn finish_gpt<R: ReadAt + ?Sized>(
    ctx: &mut Ctx<'_, R>,
    mut out: Tables,
    sector: u32,
    slots: Vec<Slot>,
    impossible: &[u32],
) -> Tables {
    for number in impossible {
        ctx.note(format!(
            "PARTITION_OUT_OF_RANGE gpt partition {number} ends before it starts or does not fit in 64 bits. Skipped."
        ));
    }
    out.kind = TableKind::Gpt;
    out.sector_size = sector;
    out.slots = slots;
    out.hints.clear();
    out
}
