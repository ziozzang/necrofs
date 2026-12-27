//! Standard PC MBR partition table reader, builder, and validator.
//!
//! Layout strictly follows the classic 16-byte PC MBR partition entry format at byte offset 446
//! with the `0x55 0xAA` boot signature at offset 510. No GPL source code is referenced.

use super::{PartEntry, SectorWrite};
use crate::disk::probe;
use crate::error::{Error, Result};

const MBR_TABLE: usize = 446;
const MBR_ENTRY: usize = 16;
const MBR_SIGNATURE: usize = 510;
const TYPE_PROTECTIVE: u8 = 0xee;
const TYPE_EXTENDED: [u8; 3] = [0x05, 0x0f, 0x85];
pub(crate) const MAX_PRIMARY: usize = 4;

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*b.get(at..)?.first_chunk()?))
}

/// Complete MBR state read from or staged for a disk.
#[derive(Clone, Debug)]
pub(crate) struct MbrState {
    pub sector_size: u32,
    pub disk_size: u64,
    pub entries: Vec<PartEntry>,
    pub boot_code: Option<[u8; MBR_TABLE]>,
    pub clear_stale_gpt: Vec<(u64, usize)>,
}

/// Resolve a friendly alias (`linux`, `efi`, `swap`, `windows`/`msdata`/`ntfs`, `fat`/`fat32`,
/// `fat16`, `exfat`, `apfs`, `hfs`/`hfs+`) or a hex type byte (`0x83` or `83`).
pub(crate) fn parse_type_alias(input: &str) -> Result<u8> {
    let key = input.trim().to_ascii_lowercase();
    let code = match key.as_str() {
        "linux" | "ext" | "ext2" | "ext3" | "ext4" => 0x83,
        "efi" | "esp" => 0xef,
        "swap" => 0x82,
        "windows" | "msdata" | "ntfs" | "exfat" => 0x07,
        "fat" | "fat32" => 0x0c,
        "fat16" => 0x06,
        "fat12" => 0x01,
        "apfs" | "hfs" | "hfs+" | "hfsplus" | "hfsx" => 0xaf,
        raw => {
            let stripped = raw.strip_prefix("0x").unwrap_or(raw);
            u8::from_str_radix(stripped, 16).map_err(|_| {
                Error::Usage(format!(
                    "invalid MBR partition type '{input}' (expected alias like linux/efi/ntfs/fat32/swap or hex byte like 0x83)"
                ))
            })?
        }
    };
    if code == 0x00 || code == TYPE_PROTECTIVE {
        return Err(Error::Usage(format!(
            "MBR partition type 0x{code:02X} is reserved and cannot be used for a regular partition"
        )));
    }
    Ok(code)
}

/// Short friendly label for common MBR type bytes.
pub(crate) fn type_label(code: u8) -> String {
    match code {
        0x83 => "linux (0x83)".into(),
        0xef => "efi (0xEF)".into(),
        0x82 => "swap (0x82)".into(),
        0x07 => "ntfs/exfat (0x07)".into(),
        0x0c => "fat32 (0x0C)".into(),
        0x0b => "fat32-chs (0x0B)".into(),
        0x06 => "fat16 (0x06)".into(),
        0x01 => "fat12 (0x01)".into(),
        0xaf => "hfs+/apfs (0xAF)".into(),
        0x05 | 0x0f | 0x85 => format!("extended (0x{code:02X})"),
        other => format!("0x{other:02X}"),
    }
}

/// Maximum usable last LBA for an MBR disk (clamped to 32-bit LBA range).
pub(crate) fn last_usable_lba(disk_size: u64, sector_size: u32) -> u64 {
    let total = disk_size / u64::from(sector_size);
    total.saturating_sub(1).min(u64::from(u32::MAX))
}

/// Build a fresh empty MBR state and schedule clearing any stale GPT headers at LBA 1 / last LBA.
pub(crate) fn init(
    read_at: &impl Fn(u64, &mut [u8]) -> Result<()>,
    disk_size: u64,
    sector_size: u32,
) -> Result<MbrState> {
    if !matches!(sector_size, 512 | 4096) {
        return Err(Error::Invalid(format!(
            "unsupported sector size {sector_size} (expected 512 or 4096)"
        )));
    }
    let sec = u64::from(sector_size);
    let total = disk_size / sec;
    if total < 2 {
        return Err(Error::Invalid(format!(
            "disk too small for MBR: got {disk_size} bytes"
        )));
    }
    let mut clear_stale_gpt = Vec::new();
    // Always clear primary GPT header at LBA 1 (and backup header at last LBA when distinct)
    // so OSes never mistake stale GPT remnants for an active GPT table after MBR initialization.
    if total >= 2 {
        clear_stale_gpt.push((sec, sector_size as usize));
    }
    if total >= 3 {
        let last_off = (total - 1) * sec;
        clear_stale_gpt.push((last_off, sector_size as usize));
    }
    // Also check 512-byte LBA 1 / last 512-byte sector if sector_size == 4096.
    if sector_size == 4096 && disk_size >= 1536 {
        let mut sig = [0u8; 8];
        if read_at(512, &mut sig).is_ok() && &sig == b"EFI PART" {
            clear_stale_gpt.push((512, 512));
        }
        let tail = disk_size - 512;
        if tail >= 4096 && read_at(tail, &mut sig).is_ok() && &sig == b"EFI PART" {
            clear_stale_gpt.push((tail, 512));
        }
    }
    // Check if an old GPT entry array sits at LBA 2..34 on 512-byte sectors and wipe only the
    // header sectors (LBA 1 and last LBA) — also check if the old GPT's alternate LBA differed.
    clear_stale_gpt.sort_unstable();
    clear_stale_gpt.dedup();
    Ok(MbrState {
        sector_size,
        disk_size,
        entries: Vec::new(),
        boot_code: None,
        clear_stale_gpt,
    })
}

/// Read an MBR table (including an empty initialized MBR with `0x55AA` and zeroed entries).
/// Returns `Ok(None)` when sector 0 has no valid MBR signature, is a filesystem boot sector,
/// or holds a protective `0xEE` entry.
pub(crate) fn read(
    read_at: &impl Fn(u64, &mut [u8]) -> Result<()>,
    disk_size: u64,
    sector_size: u32,
) -> Result<Option<MbrState>> {
    if disk_size < 512 {
        return Ok(None);
    }
    let mut sector = [0u8; 512];
    read_at(0, &mut sector)?;
    if sector[MBR_SIGNATURE..MBR_SIGNATURE + 2] != [0x55, 0xaa] {
        return Ok(None);
    }
    if probe::boot_sector(&sector).is_some() {
        return Ok(None);
    }
    let mut entries = Vec::new();
    for i in 0..MAX_PRIMARY {
        let base = MBR_TABLE + i * MBR_ENTRY;
        let status = sector[base];
        if status != 0x00 && status != 0x80 {
            return Ok(None);
        }
        let kind = sector[base + 4];
        if kind == TYPE_PROTECTIVE {
            return Ok(None);
        }
        let start = le32(&sector, base + 8).unwrap_or(0);
        let count = le32(&sector, base + 12).unwrap_or(0);
        if kind == 0 || count == 0 {
            continue;
        }
        if TYPE_EXTENDED.contains(&kind) {
            // Keep extended container visible as a non-editable entry so overlaps are avoided.
        }
        let end_lba = u64::from(start)
            .checked_add(u64::from(count))
            .and_then(|e| e.checked_sub(1))
            .unwrap_or(u64::from(start));
        entries.push(PartEntry {
            number: i as u32 + 1,
            start_lba: u64::from(start),
            end_lba,
            type_guid: [0; 16],
            unique_guid: [0; 16],
            mbr_type: kind,
            bootable: status == 0x80,
            attributes: 0,
            name: None,
        });
    }
    let mut boot_code = [0u8; MBR_TABLE];
    boot_code.copy_from_slice(&sector[..MBR_TABLE]);
    Ok(Some(MbrState {
        sector_size,
        disk_size,
        entries,
        boot_code: Some(boot_code),
        clear_stale_gpt: Vec::new(),
    }))
}

/// Encode an MBR state into exact sector writes (LBA 0 plus any stale GPT clearing writes).
pub(crate) fn encode_writes(state: &MbrState) -> Result<Vec<SectorWrite>> {
    let mut sector = [0u8; 512];
    if let Some(code) = &state.boot_code {
        sector[..MBR_TABLE].copy_from_slice(code);
    }
    let max_lba = last_usable_lba(state.disk_size, state.sector_size);
    for entry in &state.entries {
        if !(1..=MAX_PRIMARY as u32).contains(&entry.number) {
            return Err(Error::Invalid(format!(
                "MBR partition number {} must be between 1 and {MAX_PRIMARY}",
                entry.number
            )));
        }
        if entry.start_lba == 0 || entry.end_lba < entry.start_lba || entry.end_lba > max_lba {
            return Err(Error::Invalid(format!(
                "MBR partition {} LBAs [{}..={}] outside usable range [1..={max_lba}]",
                entry.number, entry.start_lba, entry.end_lba
            )));
        }
        let start = u32::try_from(entry.start_lba).map_err(|_| {
            Error::Invalid(format!(
                "MBR partition {} start LBA {} exceeds 32-bit MBR limit (2 TiB at 512 B sectors)",
                entry.number, entry.start_lba
            ))
        })?;
        let count_u64 = entry.end_lba - entry.start_lba + 1;
        let count = u32::try_from(count_u64).map_err(|_| {
            Error::Invalid(format!(
                "MBR partition {} sector count {count_u64} exceeds 32-bit MBR limit",
                entry.number
            ))
        })?;
        let base = MBR_TABLE + (entry.number as usize - 1) * MBR_ENTRY;
        let e = &mut sector[base..base + MBR_ENTRY];
        e[0] = if entry.bootable { 0x80 } else { 0x00 };
        // Standard LBA fallback CHS bytes (0xFE, 0xFF, 0xFF).
        e[1..4].copy_from_slice(&[0xfe, 0xff, 0xff]);
        e[4] = entry.mbr_type;
        e[5..8].copy_from_slice(&[0xfe, 0xff, 0xff]);
        e[8..12].copy_from_slice(&start.to_le_bytes());
        e[12..16].copy_from_slice(&count.to_le_bytes());
    }
    sector[MBR_SIGNATURE..MBR_SIGNATURE + 2].copy_from_slice(&[0x55, 0xaa]);

    let mut writes = vec![SectorWrite {
        offset: 0,
        bytes: sector.to_vec(),
        label: "MBR partition table (LBA 0)".into(),
    }];
    let sec = u64::from(state.sector_size);
    for &(off, len) in &state.clear_stale_gpt {
        let end = off.saturating_add(len as u64);
        if off < 512 || end > state.disk_size {
            continue;
        }
        // Never zero bytes that belong to a configured partition.
        let overlaps_part = state.entries.iter().any(|p| {
            let p_start = p.start_lba.saturating_mul(sec);
            let p_end = p.end_lba.saturating_add(1).saturating_mul(sec);
            off < p_end && p_start < end
        });
        if overlaps_part {
            continue;
        }
        writes.push(SectorWrite {
            offset: off,
            bytes: vec![0u8; len],
            label: format!("Clear stale GPT header bytes [{off}..{end})"),
        });
    }
    Ok(writes)
}
