//! UEFI GPT partition table reader, builder, validator, and repairer.
//!
//! Layout strictly follows the UEFI Specification, section 5.3 ("GUID Partition Table
//! (GPT) Disk Layout"). Reuses `crate::disk::crc32` (IEEE 802.3 CRC-32) with no extra crates.

use super::{PartEntry, SectorWrite};
use crate::disk::crc32;
use crate::error::{Error, Result};
use sha2::{Digest, Sha256};
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) const GPT_SIGNATURE: &[u8; 8] = b"EFI PART";
pub(crate) const GPT_REVISION: u32 = 0x0001_0000;
pub(crate) const HEADER_SIZE: u32 = 92;
pub(crate) const DEFAULT_ENTRY_COUNT: u32 = 128;
pub(crate) const DEFAULT_ENTRY_SIZE: u32 = 128;
pub(crate) const MAX_TABLE_BYTES: u64 = 1 << 20;

const H_SIZE: usize = 12;
const H_CRC: usize = 16;
const H_MY_LBA: usize = 24;
const H_ALTERNATE_LBA: usize = 32;
const H_FIRST_USABLE: usize = 40;
const H_LAST_USABLE: usize = 48;
const H_DISK_GUID: usize = 56;
const H_ENTRIES_LBA: usize = 72;
const H_COUNT: usize = 80;
const H_ENTRY_SIZE: usize = 84;
const H_ENTRIES_CRC: usize = 88;

const P_TYPE: usize = 0;
const P_UNIQUE: usize = 16;
const P_FIRST: usize = 32;
const P_LAST: usize = 40;
const P_ATTRS: usize = 48;
const P_NAME: usize = 56;
const P_NAME_BYTES: usize = 72;

const MBR_TABLE: usize = 446;
const MBR_SIGNATURE: usize = 510;
const TYPE_PROTECTIVE: u8 = 0xee;

// Canonical RFC 4122 / UEFI partition type GUID strings.
pub(crate) const GUID_UNUSED: [u8; 16] = [0; 16];
pub(crate) const GUID_LINUX_FS: &str = "0FC63DAF-8483-4772-8E79-3D69D8477DE4";
pub(crate) const GUID_EFI_SYSTEM: &str = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B";
pub(crate) const GUID_LINUX_SWAP: &str = "0657FD6D-A4AB-43C4-84E5-0933C84B4F4F";
pub(crate) const GUID_MS_BASIC_DATA: &str = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7";
pub(crate) const GUID_APPLE_APFS: &str = "7C3457EF-0000-11AA-AA11-00306543ECAC";
pub(crate) const GUID_APPLE_HFS: &str = "48465300-0000-11AA-AA11-00306543ECAC";

static GUID_COUNTER: AtomicU64 = AtomicU64::new(1);

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*b.get(at..)?.first_chunk()?))
}

fn le64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(*b.get(at..)?.first_chunk()?))
}

/// Convert a canonical dashed GUID string into UEFI mixed-endian 16-byte on-disk representation.
pub(crate) fn parse_guid(text: &str) -> Result<[u8; 16]> {
    let parts: Vec<&str> = text.trim().split('-').collect();
    if parts.len() != 5
        || parts[0].len() != 8
        || parts[1].len() != 4
        || parts[2].len() != 4
        || parts[3].len() != 4
        || parts[4].len() != 12
    {
        return Err(Error::Usage(format!(
            "invalid GUID '{text}' (expected XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX)"
        )));
    }
    let hex_u32 = |s: &str| {
        u32::from_str_radix(s, 16).map_err(|_| Error::Usage(format!("invalid GUID hex '{text}'")))
    };
    let hex_u16 = |s: &str| {
        u16::from_str_radix(s, 16).map_err(|_| Error::Usage(format!("invalid GUID hex '{text}'")))
    };
    let d1 = hex_u32(parts[0])?;
    let d2 = hex_u16(parts[1])?;
    let d3 = hex_u16(parts[2])?;
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&d1.to_le_bytes());
    out[4..6].copy_from_slice(&d2.to_le_bytes());
    out[6..8].copy_from_slice(&d3.to_le_bytes());
    for i in 0..2 {
        out[8 + i] = u8::from_str_radix(&parts[3][i * 2..i * 2 + 2], 16)
            .map_err(|_| Error::Usage(format!("invalid GUID hex '{text}'")))?;
    }
    for i in 0..6 {
        out[10 + i] = u8::from_str_radix(&parts[4][i * 2..i * 2 + 2], 16)
            .map_err(|_| Error::Usage(format!("invalid GUID hex '{text}'")))?;
    }
    Ok(out)
}

/// Format a UEFI mixed-endian 16-byte GUID into uppercase canonical dashed text.
pub(crate) fn format_guid(raw: &[u8; 16]) -> String {
    let d1 = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let d2 = u16::from_le_bytes([raw[4], raw[5]]);
    let d3 = u16::from_le_bytes([raw[6], raw[7]]);
    format!(
        "{d1:08X}-{d2:04X}-{d3:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15]
    )
}

/// Resolve a friendly type alias (`linux`, `efi`, `swap`, `windows`/`msdata`/`ntfs`/`fat`/`exfat`,
/// `apfs`, `hfs`/`hfs+`) or a raw GUID string into a UEFI mixed-endian type GUID.
pub(crate) fn parse_type_alias(input: &str) -> Result<[u8; 16]> {
    let key = input.trim().to_ascii_lowercase();
    let guid = match key.as_str() {
        "linux" | "ext" | "ext2" | "ext3" | "ext4" => GUID_LINUX_FS,
        "efi" | "esp" => GUID_EFI_SYSTEM,
        "swap" => GUID_LINUX_SWAP,
        "windows" | "msdata" | "ntfs" | "fat" | "fat12" | "fat16" | "fat32" | "exfat" => {
            GUID_MS_BASIC_DATA
        }
        "apfs" => GUID_APPLE_APFS,
        "hfs" | "hfs+" | "hfsplus" | "hfsx" => GUID_APPLE_HFS,
        _ => return parse_guid(input),
    };
    let parsed = parse_guid(guid)?;
    if parsed == GUID_UNUSED {
        return Err(Error::Usage(
            "partition type GUID cannot be all zeros".into(),
        ));
    }
    Ok(parsed)
}

/// Friendly label for well-known GPT partition type GUIDs.
pub(crate) fn type_label(guid: &[u8; 16]) -> String {
    let text = format_guid(guid);
    match text.as_str() {
        GUID_LINUX_FS => "linux".into(),
        GUID_EFI_SYSTEM => "efi".into(),
        GUID_LINUX_SWAP => "swap".into(),
        GUID_MS_BASIC_DATA => "msdata".into(),
        GUID_APPLE_APFS => "apfs".into(),
        GUID_APPLE_HFS => "hfs+".into(),
        _ => text,
    }
}

/// Generate a fresh RFC 4122 version 4 GUID in UEFI mixed-endian byte order.
///
/// Mixes OS-seeded `RandomState` hashes (seeded by the platform CSPRNG on Linux, macOS, and
/// Windows), current time, process ID, an atomic counter, and `/dev/urandom` bytes when on Unix.
pub(crate) fn random_v4_guid() -> [u8; 16] {
    let mut hasher = Sha256::new();
    for i in 0u64..4 {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(i);
        hasher.update(h.finish().to_le_bytes());
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0u128, |d| d.as_nanos());
    hasher.update(nanos.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(GUID_COUNTER.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    #[cfg(unix)]
    {
        use std::io::Read;
        let mut buf = [0u8; 16];
        if let Ok(mut f) = std::fs::File::open("/dev/urandom")
            && f.read_exact(&mut buf).is_ok()
        {
            hasher.update(buf);
        }
    }
    let digest = hasher.finalize();
    let mut raw = [0u8; 16];
    raw.copy_from_slice(&digest[..16]);
    // Set RFC 4122 version 4 (0b0100) and variant 1 (0b10xx) in canonical byte positions.
    // In UEFI mixed-endian layout: byte 7 holds high nibble of time_hi_and_version, byte 8 holds clock_seq_hi.
    raw[7] = (raw[7] & 0x0f) | 0x40;
    raw[8] = (raw[8] & 0x3f) | 0x80;
    raw
}

/// Decode a GPT UTF-16LE partition name (up to 72 bytes / 36 code units).
pub(crate) fn decode_name(raw: &[u8]) -> Option<String> {
    let slice = raw.get(..P_NAME_BYTES)?;
    let units = slice
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .take_while(|&u| u != 0);
    let name: String = char::decode_utf16(units)
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .filter(|c| !c.is_control())
        .collect();
    (!name.is_empty()).then_some(name)
}

/// Encode a partition name into the 72-byte UTF-16LE GPT field (truncated cleanly at 36 units).
pub(crate) fn encode_name(name: &str, out: &mut [u8]) {
    out.fill(0);
    for (i, unit) in name
        .chars()
        .filter(|c| !c.is_control())
        .flat_map(|c| c.encode_utf16(&mut [0; 2]).to_vec())
        .take(P_NAME_BYTES / 2)
        .enumerate()
    {
        out[i * 2..i * 2 + 2].copy_from_slice(&unit.to_le_bytes());
    }
}

/// Status of reading and checking one GPT copy (primary or backup).
#[derive(Clone, Debug)]
pub(crate) struct ParsedCopy {
    pub my_lba: u64,
    pub alternate_lba: u64,
    pub first_usable_lba: u64,
    pub last_usable_lba: u64,
    pub disk_guid: [u8; 16],
    pub entries_lba: u64,
    pub entry_count: u32,
    pub entry_size: u32,
    pub entries_crc: u32,
    pub header_ok: bool,
    pub entries_ok: bool,
    pub entries: Vec<PartEntry>,
}

impl ParsedCopy {
    pub(crate) fn valid(&self) -> bool {
        self.header_ok && self.entries_ok
    }
}

/// Complete GPT state read from or staged for a disk.
#[derive(Clone, Debug)]
pub(crate) struct GptState {
    pub sector_size: u32,
    pub disk_size: u64,
    pub disk_guid: [u8; 16],
    pub entry_count: u32,
    pub entry_size: u32,
    pub first_usable_lba: u64,
    pub last_usable_lba: u64,
    pub entries: Vec<PartEntry>,
    pub primary_ok: bool,
    pub backup_ok: bool,
    pub protective_mbr_ok: bool,
    pub copies_differ: bool,
    pub backup_lba_stale: bool,
    /// Original LBA 0 boot code bytes (0..440) preserved on edits, cleared on `init`.
    pub boot_code: Option<[u8; 440]>,
    /// Extra metadata ranges seen on disk (for backup coverage when table size exceeds defaults).
    pub extra_backup_ranges: Vec<(u64, u64)>,
}

/// Minimum usable geometry for a fresh GPT of `entry_count` entries of `entry_size` bytes.
pub(crate) fn table_sectors(entry_count: u32, entry_size: u32, sector_size: u32) -> Result<u64> {
    let bytes = u64::from(entry_count)
        .checked_mul(u64::from(entry_size))
        .ok_or_else(|| Error::Invalid("GPT entry array size overflow".into()))?;
    if bytes == 0 || bytes > MAX_TABLE_BYTES {
        return Err(Error::Invalid(format!(
            "GPT entry array size ({bytes} bytes) is out of bounds"
        )));
    }
    Ok(bytes.div_ceil(u64::from(sector_size)))
}

/// Create a fresh empty GPT layout for a disk of `disk_size` bytes and `sector_size` bytes/sector.
pub(crate) fn init(disk_size: u64, sector_size: u32) -> Result<GptState> {
    if !matches!(sector_size, 512 | 4096) {
        return Err(Error::Invalid(format!(
            "unsupported sector size {sector_size} (expected 512 or 4096)"
        )));
    }
    let total_sectors = disk_size / u64::from(sector_size);
    let t_secs = table_sectors(DEFAULT_ENTRY_COUNT, DEFAULT_ENTRY_SIZE, sector_size)?;
    // LBA 0 (MBR) + LBA 1 (primary hdr) + primary table + >=2 usable sectors + backup table + backup hdr.
    let min_sectors = 2 + t_secs * 2 + 2;
    if total_sectors < min_sectors {
        return Err(Error::Invalid(format!(
            "disk too small for GPT: need at least {} bytes ({min_sectors} sectors of {sector_size} B), got {disk_size} bytes",
            min_sectors * u64::from(sector_size)
        )));
    }
    let last_lba = total_sectors - 1;
    let first_usable_lba = 2 + t_secs;
    let last_usable_lba = last_lba - 1 - t_secs;
    Ok(GptState {
        sector_size,
        disk_size,
        disk_guid: random_v4_guid(),
        entry_count: DEFAULT_ENTRY_COUNT,
        entry_size: DEFAULT_ENTRY_SIZE,
        first_usable_lba,
        last_usable_lba,
        entries: Vec::new(),
        primary_ok: true,
        backup_ok: true,
        protective_mbr_ok: true,
        copies_differ: false,
        backup_lba_stale: false,
        boot_code: None,
        extra_backup_ranges: Vec::new(),
    })
}

/// Parse one GPT header and its entry array starting at `lba`.
pub(crate) fn parse_copy(
    read_at: &impl Fn(u64, &mut [u8]) -> Result<()>,
    disk_size: u64,
    sector_size: u32,
    lba: u64,
) -> Option<ParsedCopy> {
    let sec = u64::from(sector_size);
    let hdr_off = lba.checked_mul(sec)?;
    if hdr_off.checked_add(sec)? > disk_size {
        return None;
    }
    let mut header = vec![0u8; sector_size as usize];
    read_at(hdr_off, &mut header).ok()?;
    if header.get(..8)? != GPT_SIGNATURE {
        return None;
    }
    let header_size = le32(&header, H_SIZE)?;
    let stored_crc = le32(&header, H_CRC)?;
    let my_lba = le64(&header, H_MY_LBA)?;
    let alternate_lba = le64(&header, H_ALTERNATE_LBA)?;
    let first_usable_lba = le64(&header, H_FIRST_USABLE)?;
    let last_usable_lba = le64(&header, H_LAST_USABLE)?;
    let entries_lba = le64(&header, H_ENTRIES_LBA)?;
    let entry_count = le32(&header, H_COUNT)?;
    let entry_size = le32(&header, H_ENTRY_SIZE)?;
    let entries_crc = le32(&header, H_ENTRIES_CRC)?;

    let mut disk_guid = [0u8; 16];
    disk_guid.copy_from_slice(header.get(H_DISK_GUID..H_DISK_GUID + 16)?);

    let sane = (HEADER_SIZE..=sector_size).contains(&header_size)
        && my_lba == lba
        && (128..=4096).contains(&entry_size)
        && entry_size.is_power_of_two()
        && entry_count > 0;
    if !sane {
        return None;
    }
    let table_bytes = u64::from(entry_count).checked_mul(u64::from(entry_size))?;
    if table_bytes > MAX_TABLE_BYTES {
        return None;
    }

    let mut covered = header.get(..header_size as usize)?.to_vec();
    covered[H_CRC..H_CRC + 4].fill(0);
    let header_ok = crc32(&covered) == stored_crc;

    let table_off = entries_lba.checked_mul(sec)?;
    let (entries_ok, entries) = if table_off.checked_add(table_bytes)? <= disk_size {
        let mut table = vec![0u8; table_bytes as usize];
        if read_at(table_off, &mut table).is_ok() {
            let ok = crc32(&table) == entries_crc;
            let mut parsed = Vec::new();
            for (i, raw) in table.chunks_exact(entry_size as usize).enumerate() {
                let mut type_guid = [0u8; 16];
                type_guid.copy_from_slice(&raw[P_TYPE..P_TYPE + 16]);
                if type_guid == GUID_UNUSED {
                    continue;
                }
                let mut unique_guid = [0u8; 16];
                unique_guid.copy_from_slice(&raw[P_UNIQUE..P_UNIQUE + 16]);
                let Some(first_lba) = le64(raw, P_FIRST) else {
                    continue;
                };
                let Some(last_lba) = le64(raw, P_LAST) else {
                    continue;
                };
                if last_lba < first_lba {
                    continue;
                }
                let attrs = le64(raw, P_ATTRS).unwrap_or(0);
                let name = decode_name(&raw[P_NAME..P_NAME + P_NAME_BYTES]);
                parsed.push(PartEntry {
                    number: i as u32 + 1,
                    start_lba: first_lba,
                    end_lba: last_lba,
                    type_guid,
                    unique_guid,
                    mbr_type: 0,
                    bootable: false,
                    attributes: attrs,
                    name,
                });
            }
            (ok, parsed)
        } else {
            (false, Vec::new())
        }
    } else {
        (false, Vec::new())
    };

    Some(ParsedCopy {
        my_lba,
        alternate_lba,
        first_usable_lba,
        last_usable_lba,
        disk_guid,
        entries_lba,
        entry_count,
        entry_size,
        entries_crc,
        header_ok,
        entries_ok,
        entries,
    })
}

/// Check whether LBA 0 holds a valid protective MBR (signature `0x55AA` and a `0xEE` entry).
pub(crate) fn check_protective_mbr(mbr_sector: &[u8]) -> (bool, Option<[u8; 440]>) {
    if mbr_sector.len() < 512 {
        return (false, None);
    }
    let sig_ok = mbr_sector[MBR_SIGNATURE..MBR_SIGNATURE + 2] == [0x55, 0xaa];
    if !sig_ok {
        return (false, None);
    }
    let mut protective = false;
    for i in 0..4 {
        let base = MBR_TABLE + i * 16;
        if mbr_sector[base + 4] == TYPE_PROTECTIVE {
            protective = true;
            break;
        }
    }
    let boot = if protective {
        let mut b = [0u8; 440];
        b.copy_from_slice(&mbr_sector[..440]);
        Some(b)
    } else {
        None
    };
    (protective, boot)
}

/// Read a GPT from the disk (trying `sector_size` candidates in order).
/// Returns `Ok(None)` if neither Primary nor Backup carries `"EFI PART"` and no protective MBR is present.
pub(crate) fn read(
    read_at: &impl Fn(u64, &mut [u8]) -> Result<()>,
    disk_size: u64,
    sector_sizes: &[u32],
) -> Result<Option<(GptState, bool)>> {
    if disk_size < 512 {
        return Ok(None);
    }
    let mut mbr0 = [0u8; 512];
    read_at(0, &mut mbr0)?;
    let (protective_mbr_ok, boot_code) = check_protective_mbr(&mbr0);

    for &sector_size in sector_sizes {
        let sec = u64::from(sector_size);
        let total_sectors = disk_size / sec;
        if total_sectors < 4 {
            continue;
        }
        let last_lba = total_sectors - 1;
        let primary = parse_copy(read_at, disk_size, sector_size, 1);
        let backup_at_end = parse_copy(read_at, disk_size, sector_size, last_lba);
        let backup_at_alt = primary.as_ref().and_then(|p| {
            (p.alternate_lba != last_lba && p.alternate_lba > 1 && p.alternate_lba < total_sectors)
                .then(|| parse_copy(read_at, disk_size, sector_size, p.alternate_lba))
                .flatten()
        });

        if primary.is_none() && backup_at_end.is_none() && backup_at_alt.is_none() {
            continue;
        }

        let primary_ok = primary.as_ref().is_some_and(ParsedCopy::valid);
        let backup_end_ok = backup_at_end.as_ref().is_some_and(ParsedCopy::valid);
        let backup_alt_ok = backup_at_alt.as_ref().is_some_and(ParsedCopy::valid);
        let backup_ok = backup_end_ok;
        let backup_lba_stale = primary_ok && !backup_end_ok && backup_alt_ok;

        let chosen = if primary_ok {
            primary.as_ref().unwrap()
        } else if backup_end_ok {
            backup_at_end.as_ref().unwrap()
        } else if backup_alt_ok {
            backup_at_alt.as_ref().unwrap()
        } else {
            // Both copies exist (or one exists) and failed CRC validation.
            let broken = primary
                .as_ref()
                .or(backup_at_end.as_ref())
                .or(backup_at_alt.as_ref())
                .unwrap();
            let state = GptState {
                sector_size,
                disk_size,
                disk_guid: broken.disk_guid,
                entry_count: broken.entry_count,
                entry_size: broken.entry_size,
                first_usable_lba: broken.first_usable_lba,
                last_usable_lba: broken.last_usable_lba,
                entries: broken.entries.clone(),
                primary_ok: false,
                backup_ok: false,
                protective_mbr_ok,
                copies_differ: false,
                backup_lba_stale: false,
                boot_code,
                extra_backup_ranges: Vec::new(),
            };
            return Ok(Some((state, true)));
        };

        let other_valid = if primary_ok {
            backup_at_end
                .as_ref()
                .filter(|c| c.valid())
                .or_else(|| backup_at_alt.as_ref().filter(|c| c.valid()))
        } else {
            None
        };
        let copies_differ = other_valid.is_some_and(|b| b.entries_crc != chosen.entries_crc);

        let mut extra_backup_ranges = Vec::new();
        for copy in [
            primary.as_ref(),
            backup_at_end.as_ref(),
            backup_at_alt.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            if let Some(off) = copy.entries_lba.checked_mul(sec)
                && let Some(len) =
                    u64::from(copy.entry_count).checked_mul(u64::from(copy.entry_size))
                && off.checked_add(len).is_some_and(|end| end <= disk_size)
            {
                extra_backup_ranges.push((off, len));
            }
            if let Some(off) = copy.my_lba.checked_mul(sec)
                && off.checked_add(sec).is_some_and(|end| end <= disk_size)
            {
                extra_backup_ranges.push((off, sec));
            }
        }

        let state = GptState {
            sector_size,
            disk_size,
            disk_guid: chosen.disk_guid,
            entry_count: chosen.entry_count,
            entry_size: chosen.entry_size,
            first_usable_lba: chosen.first_usable_lba,
            last_usable_lba: chosen.last_usable_lba,
            entries: chosen.entries.clone(),
            primary_ok,
            backup_ok,
            protective_mbr_ok,
            copies_differ,
            backup_lba_stale,
            boot_code,
            extra_backup_ranges,
        };
        let damaged = !primary_ok || !backup_ok || !protective_mbr_ok || copies_differ;
        return Ok(Some((state, damaged)));
    }
    Ok(None)
}

/// Build the 512-byte Protective MBR (type `0xEE` spanning LBA 1 to end of disk, clamped to u32).
pub(crate) fn build_protective_mbr(total_sectors: u64, boot_code: Option<&[u8; 440]>) -> [u8; 512] {
    let mut sector = [0u8; 512];
    if let Some(code) = boot_code {
        sector[..440].copy_from_slice(code);
    }
    let e = &mut sector[MBR_TABLE..MBR_TABLE + 16];
    e[0] = 0x00; // non-bootable
    e[1] = 0x00;
    e[2] = 0x02;
    e[3] = 0x00;
    e[4] = TYPE_PROTECTIVE;
    e[5] = 0xff;
    e[6] = 0xff;
    e[7] = 0xff;
    let start_lba: u32 = 1;
    let count = total_sectors.saturating_sub(1).min(u64::from(u32::MAX)) as u32;
    e[8..12].copy_from_slice(&start_lba.to_le_bytes());
    e[12..16].copy_from_slice(&count.to_le_bytes());
    sector[MBR_SIGNATURE..MBR_SIGNATURE + 2].copy_from_slice(&[0x55, 0xaa]);
    sector
}

/// Encode a GPT state into exact sector writes (Protective MBR + Primary table/header + Backup table/header).
pub(crate) fn encode_writes(state: &GptState) -> Result<Vec<SectorWrite>> {
    let sec = u64::from(state.sector_size);
    let total_sectors = state.disk_size / sec;
    let t_secs = table_sectors(state.entry_count, state.entry_size, state.sector_size)?;
    let min_sectors = 2 + t_secs * 2 + 2;
    if total_sectors < min_sectors {
        return Err(Error::Invalid(
            "disk too small to encode GPT primary and backup copies".into(),
        ));
    }
    let last_lba = total_sectors - 1;
    let primary_entries_lba = 2u64;
    let backup_entries_lba = last_lba - t_secs;
    let first_usable = 2 + t_secs;
    let last_usable = last_lba - 1 - t_secs;

    // Build entry array bytes (exact length count * entry_size, then sector-padded if needed for writing).
    let raw_table_len = (u64::from(state.entry_count) * u64::from(state.entry_size)) as usize;
    let mut table = vec![0u8; raw_table_len];
    for entry in &state.entries {
        if entry.number == 0 || entry.number > state.entry_count {
            return Err(Error::Invalid(format!(
                "GPT partition number {} exceeds table capacity {}",
                entry.number, state.entry_count
            )));
        }
        if entry.start_lba < first_usable
            || entry.end_lba > last_usable
            || entry.end_lba < entry.start_lba
        {
            return Err(Error::Invalid(format!(
                "GPT partition {} LBAs [{}..={}] outside usable range [{first_usable}..={last_usable}]",
                entry.number, entry.start_lba, entry.end_lba
            )));
        }
        let off = (entry.number as usize - 1) * state.entry_size as usize;
        let slot = &mut table[off..off + state.entry_size as usize];
        slot[P_TYPE..P_TYPE + 16].copy_from_slice(&entry.type_guid);
        slot[P_UNIQUE..P_UNIQUE + 16].copy_from_slice(&entry.unique_guid);
        slot[P_FIRST..P_FIRST + 8].copy_from_slice(&entry.start_lba.to_le_bytes());
        slot[P_LAST..P_LAST + 8].copy_from_slice(&entry.end_lba.to_le_bytes());
        slot[P_ATTRS..P_ATTRS + 8].copy_from_slice(&entry.attributes.to_le_bytes());
        if let Some(name) = &entry.name {
            encode_name(name, &mut slot[P_NAME..P_NAME + P_NAME_BYTES]);
        }
    }
    let entries_crc = crc32(&table);

    // Pad written buffer to full sector boundary (the CRC covers exact entry_count * entry_size bytes).
    let padded_len = (t_secs * sec) as usize;
    let mut table_padded = table;
    table_padded.resize(padded_len, 0);

    let build_header = |my_lba: u64, alt_lba: u64, entries_lba: u64| -> Vec<u8> {
        let mut h = vec![0u8; state.sector_size as usize];
        h[0..8].copy_from_slice(GPT_SIGNATURE);
        h[8..12].copy_from_slice(&GPT_REVISION.to_le_bytes());
        h[H_SIZE..H_SIZE + 4].copy_from_slice(&HEADER_SIZE.to_le_bytes());
        h[H_MY_LBA..H_MY_LBA + 8].copy_from_slice(&my_lba.to_le_bytes());
        h[H_ALTERNATE_LBA..H_ALTERNATE_LBA + 8].copy_from_slice(&alt_lba.to_le_bytes());
        h[H_FIRST_USABLE..H_FIRST_USABLE + 8].copy_from_slice(&first_usable.to_le_bytes());
        h[H_LAST_USABLE..H_LAST_USABLE + 8].copy_from_slice(&last_usable.to_le_bytes());
        h[H_DISK_GUID..H_DISK_GUID + 16].copy_from_slice(&state.disk_guid);
        h[H_ENTRIES_LBA..H_ENTRIES_LBA + 8].copy_from_slice(&entries_lba.to_le_bytes());
        h[H_COUNT..H_COUNT + 4].copy_from_slice(&state.entry_count.to_le_bytes());
        h[H_ENTRY_SIZE..H_ENTRY_SIZE + 4].copy_from_slice(&state.entry_size.to_le_bytes());
        h[H_ENTRIES_CRC..H_ENTRIES_CRC + 4].copy_from_slice(&entries_crc.to_le_bytes());
        let header_crc = crc32(&h[..HEADER_SIZE as usize]);
        h[H_CRC..H_CRC + 4].copy_from_slice(&header_crc.to_le_bytes());
        h
    };

    let mbr = build_protective_mbr(total_sectors, state.boot_code.as_ref());
    let primary_hdr = build_header(1, last_lba, primary_entries_lba);
    let backup_hdr = build_header(last_lba, 1, backup_entries_lba);

    Ok(vec![
        SectorWrite {
            offset: 0,
            bytes: mbr.to_vec(),
            label: "Protective MBR (LBA 0)".into(),
        },
        SectorWrite {
            offset: sec,
            bytes: primary_hdr,
            label: "Primary GPT header (LBA 1)".into(),
        },
        SectorWrite {
            offset: primary_entries_lba * sec,
            bytes: table_padded.clone(),
            label: format!(
                "Primary GPT entry array (LBA {primary_entries_lba}..{})",
                primary_entries_lba + t_secs
            ),
        },
        SectorWrite {
            offset: backup_entries_lba * sec,
            bytes: table_padded,
            label: format!(
                "Backup GPT entry array (LBA {backup_entries_lba}..{})",
                backup_entries_lba + t_secs
            ),
        },
        SectorWrite {
            offset: last_lba * sec,
            bytes: backup_hdr,
            label: format!("Backup GPT header (LBA {last_lba})"),
        },
    ])
}

/// Produce a repaired GPT state if at least one copy passed its checks.
pub(crate) fn repair(state: &GptState) -> Result<(GptState, Vec<String>)> {
    if !state.primary_ok && !state.backup_ok && !state.backup_lba_stale {
        return Err(Error::Invalid(
            "both Primary and Backup GPT copies are damaged; run `necrofs part recover` to scan for filesystems".into(),
        ));
    }
    let t_secs = table_sectors(state.entry_count, state.entry_size, state.sector_size)?;
    let total_sectors = state.disk_size / u64::from(state.sector_size);
    if total_sectors < 2 + t_secs * 2 + 2 {
        return Err(Error::Invalid("disk too small for repaired GPT".into()));
    }
    let first_usable = 2 + t_secs;
    let last_usable = total_sectors - 1 - 1 - t_secs;
    let mut actions = Vec::new();
    if !state.primary_ok {
        actions.push("Rebuilt Primary GPT header and entry array from valid Backup GPT.".into());
    }
    if !state.backup_ok && !state.backup_lba_stale {
        actions.push("Rebuilt Backup GPT header and entry array from valid Primary GPT.".into());
    }
    if state.backup_lba_stale {
        actions.push(format!(
            "Moved Backup GPT to end of disk (LBA {}) and updated usable LBA range to [{first_usable}..={last_usable}].",
            total_sectors - 1
        ));
    }
    if !state.protective_mbr_ok {
        actions.push("Restored missing Protective MBR at LBA 0.".into());
    }
    if state.copies_differ {
        actions.push(
            "GPT_COPIES_DIFFER Primary and Backup GPT differed; synchronized Backup GPT from Primary GPT.".into(),
        );
    }
    if actions.is_empty() {
        actions.push("GPT Primary, Backup, and Protective MBR are already valid; refreshed CRCs and headers.".into());
    }
    let mut repaired = state.clone();
    repaired.first_usable_lba = first_usable;
    repaired.last_usable_lba = last_usable;
    repaired.primary_ok = true;
    repaired.backup_ok = true;
    repaired.protective_mbr_ok = true;
    repaired.copies_differ = false;
    repaired.backup_lba_stale = false;
    Ok((repaired, actions))
}
