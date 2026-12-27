//! Pure-Rust NTFS 3.1 formatter built solely from public NTFS on-disk specifications.
//!
//! Creates Primary + Backup Boot Sectors, `$MFT` (records 0..15 with valid USA fixups),
//! `$MFTMirr`, clean `$LogFile` (0xFF), `$Volume`, `$AttrDef`, root `.` (`$INDEX_ROOT` `$I30`
//! indexing `$Secure` so NTFS 3.1 and `ntfsfix` can resolve it), `$Bitmap`, `$Boot`, `$BadClus`,
//! `$Secure`, `$UpCase` (128 KiB BMP uppercase table), and `$Extend`.

use super::{FormatPlan, FsType, clear_signatures, serial_u64, too_small, zero_range};
use crate::error::{Error, Result};
use crate::fs_ntfs::layout::*;
use crate::part_resize::SliceIo;
use chrono::Utc;

const CLUSTER_SIZE: u32 = 4096;
const CLUSTER_SIZE_U64: u64 = 4096;
const MFT_REC_SIZE: usize = 1024;
const INDEX_REC_SIZE: usize = 4096;
const UPCASE_BYTES: u64 = 131_072; // 65536 UTF-16 code units
const UPCASE_CLUSTERS: u64 = UPCASE_BYTES / CLUSTER_SIZE_U64; // 32
const BOOT_FILE_BYTES: u64 = 8192;
const BOOT_CLUSTERS: u64 = BOOT_FILE_BYTES / CLUSTER_SIZE_U64; // 2
const MFT_MIRR_RECORDS: u64 = 4;
const MFT_MIRR_LCN: u64 = 2;
const MFT_START_LCN: u64 = 4;
const MIN_NTFS_BYTES: u64 = 2 << 20;
const LABEL_MAX_CHARS: usize = 32;
const FILETIME_UNIX_DIFF: u64 = 11_644_473_600;

const AT_SECURITY_DESC: u32 = 0x50;
const AT_BITMAP: u32 = 0xb0;
const AT_REPARSE_POINT: u32 = 0xc0;
const AT_EA_INFO: u32 = 0xd0;
const AT_EA: u32 = 0xe0;
const AT_INDEX_ALLOC_CODE: u32 = 0xa0;
const AT_DATA_CODE: u32 = 0x80;

const FILE_ATTR_HIDDEN_SYSTEM: u32 = 0x06;
const FILE_ATTR_DIR: u32 = 0x10;
const FILE_ATTR_DIR_INDEX: u32 = 0x1000_0000;

struct NtfsLayout {
    bps: u32,
    spc: u32,
    total_sectors: u64,
    total_clusters: u64,
    mft_records: u64,
    mft_clusters: u64,
    bitmap_bytes: u64,
    bitmap_lcn: u64,
    bitmap_clusters: u64,
    upcase_lcn: u64,
    attrdef_lcn: u64,
    attrdef_bytes: Vec<u8>,
    attrdef_clusters: u64,
    logfile_lcn: u64,
    logfile_clusters: u64,
    serial: u64,
    label: Option<String>,
}

fn validate_label(label: Option<&str>) -> Result<Option<String>> {
    let Some(raw) = label else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.encode_utf16().count() > LABEL_MAX_CHARS {
        return Err(Error::Usage(format!(
            "NTFS volume label '{raw}' exceeds {LABEL_MAX_CHARS} UTF-16 code units"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(Error::Usage(
            "NTFS volume label cannot contain control characters".into(),
        ));
    }
    Ok(Some(trimmed.to_owned()))
}

fn build_attrdef() -> Vec<u8> {
    // Standard NTFS 3.1 attribute definition entries (160 bytes each + zero terminator).
    let defs: &[(&str, u32, u32, u32, u64, u64)] = &[
        ("$STANDARD_INFORMATION", 0x10, 0, 0x40, 0x30, 0x48),
        ("$ATTRIBUTE_LIST", 0x20, 0, 0x80, 0, u64::MAX),
        ("$FILE_NAME", 0x30, 0, 0x42, 0x44, 0x242),
        ("$OBJECT_ID", 0x40, 0, 0x40, 0, 0x100),
        ("$SECURITY_DESCRIPTOR", 0x50, 0, 0x80, 0, u64::MAX),
        ("$VOLUME_NAME", 0x60, 0, 0x40, 0x02, 0x100),
        ("$VOLUME_INFORMATION", 0x70, 0, 0x40, 0x0c, 0x0c),
        ("$DATA", 0x80, 0, 0x00, 0, u64::MAX),
        ("$INDEX_ROOT", 0x90, 0, 0x40, 0, u64::MAX),
        ("$INDEX_ALLOCATION", 0xa0, 0, 0x80, 0, u64::MAX),
        ("$BITMAP", 0xb0, 0, 0x80, 0, u64::MAX),
        ("$REPARSE_POINT", 0xc0, 0, 0x80, 0, 0x4000),
        ("$EA_INFORMATION", 0xd0, 0, 0x40, 0x08, 0x08),
        ("$EA", 0xe0, 0, 0x00, 0, 0x10000),
        ("$LOGGED_UTILITY_STREAM", 0x100, 0, 0x80, 0, 0x10000),
    ];
    let mut out = vec![0u8; (defs.len() + 1) * 160];
    for (i, &(name, ty, display_rule, flags, min_sz, max_sz)) in defs.iter().enumerate() {
        let e = &mut out[i * 160..(i + 1) * 160];
        for (j, u) in name.encode_utf16().take(64).enumerate() {
            e[j * 2..j * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
        e[0x80..0x84].copy_from_slice(&ty.to_le_bytes());
        e[0x84..0x88].copy_from_slice(&display_rule.to_le_bytes());
        e[0x88..0x8c].copy_from_slice(&0u32.to_le_bytes()); // collation rule
        e[0x8c..0x90].copy_from_slice(&flags.to_le_bytes());
        e[0x90..0x98].copy_from_slice(&min_sz.to_le_bytes());
        e[0x98..0xa0].copy_from_slice(&max_sz.to_le_bytes());
    }
    out
}

fn choose_layout(
    bps: u32,
    part_len: u64,
    label: Option<&str>,
    entropy: [u8; 16],
) -> Result<NtfsLayout> {
    let clean_label = validate_label(label)?;
    if part_len < MIN_NTFS_BYTES {
        return Err(too_small(format!(
            "NTFS requires at least 2 MiB, got {part_len} B"
        )));
    }
    let bps_u64 = u64::from(bps);
    let spc = CLUSTER_SIZE / bps;
    let raw_sectors = part_len / bps_u64;
    if raw_sectors < 2 {
        return Err(too_small(format!(
            "NTFS partition ({part_len} B) is smaller than two sectors"
        )));
    }
    // Backup boot sector occupies the very last sector outside BPB TotalSectors.
    let total_sectors = raw_sectors - 1;
    let total_clusters = total_sectors / u64::from(spc);

    let mft_records = if part_len >= 4 << 20 { 64u64 } else { 32u64 };
    let mft_clusters = (mft_records * MFT_REC_SIZE as u64).div_ceil(CLUSTER_SIZE_U64);

    let bitmap_bytes = total_clusters.div_ceil(8).max(8);
    let bitmap_clusters = bitmap_bytes.div_ceil(CLUSTER_SIZE_U64).max(1);
    let bitmap_lcn = MFT_START_LCN + mft_clusters;

    let upcase_lcn = bitmap_lcn + bitmap_clusters;
    let attrdef_bytes = build_attrdef();
    let attrdef_clusters = (attrdef_bytes.len() as u64)
        .div_ceil(CLUSTER_SIZE_U64)
        .max(1);
    let attrdef_lcn = upcase_lcn + UPCASE_CLUSTERS;

    let logfile_lcn = attrdef_lcn + attrdef_clusters;
    let logfile_clusters = if part_len >= 8 << 20 { 64u64 } else { 16u64 };
    let meta_end = logfile_lcn + logfile_clusters;
    if meta_end >= total_clusters {
        return Err(too_small(format!(
            "NTFS partition ({part_len} B, {total_clusters} clusters) cannot fit system metadata ({meta_end} clusters)"
        )));
    }

    Ok(NtfsLayout {
        bps,
        spc,
        total_sectors,
        total_clusters,
        mft_records,
        mft_clusters,
        bitmap_bytes,
        bitmap_lcn,
        bitmap_clusters,
        upcase_lcn,
        attrdef_lcn,
        attrdef_bytes,
        attrdef_clusters,
        logfile_lcn,
        logfile_clusters,
        serial: serial_u64(&entropy),
        label: clean_label,
    })
}

fn to_plan(l: &NtfsLayout, part_len: u64) -> FormatPlan {
    FormatPlan {
        filesystem: FsType::Ntfs.as_str().into(),
        sector_size: l.bps,
        partition_bytes: part_len,
        unit_size: CLUSTER_SIZE,
        unit_kind: "cluster",
        total_units: l.total_clusters,
        volume_label: l.label.clone(),
        volume_id: format!("{:016X}", l.serial),
        gpt_type_guid: FsType::Ntfs.gpt_type_guid(),
        mbr_type_byte: format!("0x{:02X}", FsType::Ntfs.mbr_type_byte()),
        warnings: Vec::new(),
    }
}

pub(super) fn plan(
    bps: u32,
    part_len: u64,
    label: Option<&str>,
    entropy: [u8; 16],
) -> Result<FormatPlan> {
    let layout = choose_layout(bps, part_len, label, entropy)?;
    Ok(to_plan(&layout, part_len))
}

fn now_filetime() -> u64 {
    let now = Utc::now();
    let secs = u64::try_from(now.timestamp()).unwrap_or(0);
    secs.saturating_add(FILETIME_UNIX_DIFF)
        .saturating_mul(10_000_000)
        .saturating_add(u64::from(now.timestamp_subsec_nanos() / 100))
}

fn utf16le(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2);
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

fn write_fixups(buf: &mut [u8], usa_off: usize, usn: u16) {
    let sectors = buf.len() / FIXUP_STRIDE;
    let usa_count = (sectors + 1) as u16;
    buf[4..6].copy_from_slice(&(usa_off as u16).to_le_bytes());
    buf[6..8].copy_from_slice(&usa_count.to_le_bytes());
    buf[usa_off..usa_off + 2].copy_from_slice(&usn.to_le_bytes());
    for i in 0..sectors {
        let tail = (i + 1) * FIXUP_STRIDE - 2;
        let orig = [buf[tail], buf[tail + 1]];
        let slot = usa_off + (i + 1) * 2;
        buf[slot..slot + 2].copy_from_slice(&orig);
        buf[tail..tail + 2].copy_from_slice(&usn.to_le_bytes());
    }
}

fn min_unsigned(v: u64) -> Vec<u8> {
    let raw = v.to_le_bytes();
    let mut n = 8;
    while n > 1 && raw[n - 1] == 0 {
        n -= 1;
    }
    raw[..n].to_vec()
}

fn min_signed(v: i64) -> Vec<u8> {
    let raw = v.to_le_bytes();
    let mut n = 8;
    while n > 1 {
        let top = raw[n - 1];
        let prev_neg = raw[n - 2] & 0x80 != 0;
        if (top == 0 && !prev_neg) || (top == 0xff && prev_neg) {
            n -= 1;
        } else {
            break;
        }
    }
    raw[..n].to_vec()
}

fn encode_runs(runs: &[(u64, Option<u64>)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut prev_lcn = 0i64;
    for &(len, lcn_opt) in runs {
        let lb = min_unsigned(len);
        match lcn_opt {
            None => {
                out.push(lb.len() as u8);
                out.extend_from_slice(&lb);
            }
            Some(lcn) => {
                let delta = (lcn as i64) - prev_lcn;
                let ob = min_signed(delta);
                prev_lcn = lcn as i64;
                out.push(((ob.len() as u8) << 4) | (lb.len() as u8));
                out.extend_from_slice(&lb);
                out.extend_from_slice(&ob);
            }
        }
    }
    out.push(0);
    out
}

fn attr_resident(ty: u32, name: &str, id: u16, value: &[u8]) -> Vec<u8> {
    let nm = utf16le(name);
    let name_off = 0x18usize;
    let val_off = (name_off + nm.len()).next_multiple_of(8);
    let total = (val_off + value.len()).next_multiple_of(8);
    let mut a = vec![0u8; total];
    a[0..4].copy_from_slice(&ty.to_le_bytes());
    a[4..8].copy_from_slice(&(total as u32).to_le_bytes());
    a[9] = name.encode_utf16().count() as u8;
    a[0x0a..0x0c].copy_from_slice(&(name_off as u16).to_le_bytes());
    a[0x0e..0x10].copy_from_slice(&id.to_le_bytes());
    a[0x10..0x14].copy_from_slice(&(value.len() as u32).to_le_bytes());
    a[0x14..0x16].copy_from_slice(&(val_off as u16).to_le_bytes());
    a[name_off..name_off + nm.len()].copy_from_slice(&nm);
    a[val_off..val_off + value.len()].copy_from_slice(value);
    a
}

#[allow(clippy::too_many_arguments)]
fn attr_non_resident(
    ty: u32,
    name: &str,
    flags: u16,
    id: u16,
    alloc_size: u64,
    data_size: u64,
    init_size: u64,
    runs: &[(u64, Option<u64>)],
) -> Vec<u8> {
    let nm = utf16le(name);
    let total_c: u64 = runs.iter().map(|(len, _)| *len).sum();
    let highest_vcn = total_c.saturating_sub(1);
    let name_off = 0x40usize;
    let run_off = (name_off + nm.len()).next_multiple_of(8);
    let rb = encode_runs(runs);
    let total = (run_off + rb.len()).next_multiple_of(8);
    let mut a = vec![0u8; total];
    a[0..4].copy_from_slice(&ty.to_le_bytes());
    a[4..8].copy_from_slice(&(total as u32).to_le_bytes());
    a[8] = 1;
    a[9] = name.encode_utf16().count() as u8;
    a[0x0a..0x0c].copy_from_slice(&(name_off as u16).to_le_bytes());
    a[0x0c..0x0e].copy_from_slice(&flags.to_le_bytes());
    a[0x0e..0x10].copy_from_slice(&id.to_le_bytes());
    a[0x18..0x20].copy_from_slice(&highest_vcn.to_le_bytes());
    a[0x20..0x22].copy_from_slice(&(run_off as u16).to_le_bytes());
    a[0x28..0x30].copy_from_slice(&alloc_size.to_le_bytes());
    a[0x30..0x38].copy_from_slice(&data_size.to_le_bytes());
    a[0x38..0x40].copy_from_slice(&init_size.to_le_bytes());
    a[name_off..name_off + nm.len()].copy_from_slice(&nm);
    a[run_off..run_off + rb.len()].copy_from_slice(&rb);
    a
}

fn std_info(ft: u64, attrs: u32) -> Vec<u8> {
    let mut b = vec![0u8; 48];
    b[0x00..0x08].copy_from_slice(&ft.to_le_bytes());
    b[0x08..0x10].copy_from_slice(&ft.to_le_bytes());
    b[0x10..0x18].copy_from_slice(&ft.to_le_bytes());
    b[0x18..0x20].copy_from_slice(&ft.to_le_bytes());
    b[0x20..0x24].copy_from_slice(&attrs.to_le_bytes());
    b
}

fn file_name(name: &str, alloc_size: u64, data_size: u64, attrs: u32, ft: u64) -> Vec<u8> {
    let nm = utf16le(name);
    let pref = 5u64 | (5u64 << 48);
    let mut b = vec![0u8; 0x42 + nm.len()];
    b[0x00..0x08].copy_from_slice(&pref.to_le_bytes());
    b[0x08..0x10].copy_from_slice(&ft.to_le_bytes());
    b[0x10..0x18].copy_from_slice(&ft.to_le_bytes());
    b[0x18..0x20].copy_from_slice(&ft.to_le_bytes());
    b[0x20..0x28].copy_from_slice(&ft.to_le_bytes());
    b[0x28..0x30].copy_from_slice(&alloc_size.to_le_bytes());
    b[0x30..0x38].copy_from_slice(&data_size.to_le_bytes());
    b[0x38..0x3c].copy_from_slice(&attrs.to_le_bytes());
    b[0x40] = name.encode_utf16().count() as u8;
    b[0x41] = NS_WIN32_AND_DOS;
    b[0x42..].copy_from_slice(&nm);
    b
}

fn empty_index_root(attr_type: u32, collation: u32) -> Vec<u8> {
    // 16-byte INDEX_ROOT header + 16-byte INDEX_HEADER + 16-byte last index entry.
    let mut out = vec![0u8; 48];
    out[0x00..0x04].copy_from_slice(&attr_type.to_le_bytes());
    out[0x04..0x08].copy_from_slice(&collation.to_le_bytes());
    out[0x08..0x0c].copy_from_slice(&(INDEX_REC_SIZE as u32).to_le_bytes());
    out[0x0c] = 1; // 1 cluster per index record
    out[0x10..0x14].copy_from_slice(&0x10u32.to_le_bytes()); // entries_offset
    out[0x14..0x18].copy_from_slice(&0x20u32.to_le_bytes()); // index_length
    out[0x18..0x1c].copy_from_slice(&0x20u32.to_le_bytes()); // allocated_size
    // Last entry: length = 16, flags = IE_FLAG_LAST (0x0002).
    out[0x28..0x2a].copy_from_slice(&16u16.to_le_bytes());
    out[0x2c..0x2e].copy_from_slice(&IE_FLAG_LAST.to_le_bytes());
    out
}

fn build_record(rec: u64, seq: u16, flags: u16, attrs: &[Vec<u8>]) -> Vec<u8> {
    let mut buf = vec![0u8; MFT_REC_SIZE];
    buf[0..4].copy_from_slice(MFT_MAGIC);
    buf[0x10..0x12].copy_from_slice(&seq.to_le_bytes());
    buf[0x12..0x14].copy_from_slice(&1u16.to_le_bytes()); // hard link count
    let first_attr = 0x38usize;
    buf[0x14..0x16].copy_from_slice(&(first_attr as u16).to_le_bytes());
    buf[0x16..0x18].copy_from_slice(&flags.to_le_bytes());
    buf[0x1c..0x20].copy_from_slice(&(MFT_REC_SIZE as u32).to_le_bytes());
    buf[0x28..0x2a].copy_from_slice(&(attrs.len() as u16).to_le_bytes());
    buf[0x2c..0x30].copy_from_slice(&(rec as u32).to_le_bytes());
    let mut pos = first_attr;
    for a in attrs {
        debug_assert!(pos + a.len() + 8 <= MFT_REC_SIZE);
        buf[pos..pos + a.len()].copy_from_slice(a);
        pos += a.len();
    }
    buf[pos..pos + 4].copy_from_slice(&ATTR_END.to_le_bytes());
    pos += 8;
    buf[0x18..0x1c].copy_from_slice(&(pos as u32).to_le_bytes());
    write_fixups(&mut buf, 0x30, 1);
    buf
}

fn build_upcase() -> Vec<u8> {
    let mut out = Vec::with_capacity(UPCASE_BYTES as usize);
    for cp in 0..=0xffffu32 {
        let up = char::from_u32(cp)
            .and_then(|ch| {
                let mut it = ch.to_uppercase();
                match (it.next(), it.next()) {
                    (Some(u), None) if (u as u32) <= 0xffff => Some(u as u16),
                    _ => None,
                }
            })
            .unwrap_or(cp as u16);
        out.extend_from_slice(&up.to_le_bytes());
    }
    out
}

fn build_boot_sector(l: &NtfsLayout) -> [u8; 512] {
    let mut b = [0u8; 512];
    b[0..3].copy_from_slice(&[0xeb, 0x52, 0x90]);
    b[OEM_OFFSET..OEM_OFFSET + 8].copy_from_slice(OEM_NTFS);
    b[BPB_BYTES_PER_SECTOR..BPB_BYTES_PER_SECTOR + 2]
        .copy_from_slice(&(l.bps as u16).to_le_bytes());
    b[BPB_SECTORS_PER_CLUSTER] = l.spc as u8;
    b[0x15] = 0xf8; // fixed disk media descriptor
    b[0x18..0x1a].copy_from_slice(&63u16.to_le_bytes());
    b[0x1a..0x1c].copy_from_slice(&255u16.to_le_bytes());
    b[0x24..0x28].copy_from_slice(&[0x80, 0x00, 0x80, 0x00]);
    b[BPB_TOTAL_SECTORS..BPB_TOTAL_SECTORS + 8].copy_from_slice(&l.total_sectors.to_le_bytes());
    b[BPB_MFT_LCN..BPB_MFT_LCN + 8].copy_from_slice(&MFT_START_LCN.to_le_bytes());
    b[BPB_MFT_MIRR_LCN..BPB_MFT_MIRR_LCN + 8].copy_from_slice(&MFT_MIRR_LCN.to_le_bytes());
    // Negative byte -10 => 2^10 = 1024 B MFT records; positive 1 => 1 cluster = 4096 B index blocks.
    b[BPB_CLUSTERS_PER_MFT] = (-10i8) as u8;
    b[BPB_CLUSTERS_PER_INDEX] = 1;
    b[BPB_VOLUME_SERIAL..BPB_VOLUME_SERIAL + 8].copy_from_slice(&l.serial.to_le_bytes());
    b[BOOT_SIGNATURE_OFFSET..BOOT_SIGNATURE_OFFSET + 2]
        .copy_from_slice(&BOOT_SIGNATURE.to_le_bytes());
    b
}

pub(super) fn format(
    io: &mut SliceIo,
    bps: u32,
    part_len: u64,
    label: Option<&str>,
    entropy: [u8; 16],
) -> Result<FormatPlan> {
    let l = choose_layout(bps, part_len, label, entropy)?;
    let ft = now_filetime();
    let meta_end_lcn = l.logfile_lcn + l.logfile_clusters;

    // Clear stale signatures and zero all metadata clusters.
    clear_signatures(io, part_len)?;
    zero_range(io, 0, meta_end_lcn * CLUSTER_SIZE_U64)?;

    // Write Primary (offset 0) and Backup (last sector) Boot Sectors.
    let boot = build_boot_sector(&l);
    io.write_at(0, &boot)?;
    let backup_off = part_len - u64::from(l.bps);
    io.write_at(backup_off, &boot)?;

    // Write $LogFile filled with 0xFF (clean uninitialized NTFS log).
    let log_bytes = vec![0xffu8; (l.logfile_clusters * CLUSTER_SIZE_U64) as usize];
    io.write_at(l.logfile_lcn * CLUSTER_SIZE_U64, &log_bytes)?;

    // Write $UpCase (128 KiB BMP simple uppercase table).
    let upcase = build_upcase();
    io.write_at(l.upcase_lcn * CLUSTER_SIZE_U64, &upcase)?;

    // Write $AttrDef.
    io.write_at(l.attrdef_lcn * CLUSTER_SIZE_U64, &l.attrdef_bytes)?;

    // Build $Bitmap covering every cluster in the volume.
    let mut bitmap = vec![0u8; l.bitmap_bytes as usize];
    let mark = |bm: &mut [u8], start: u64, count: u64| {
        for c in start..start + count {
            let idx = (c / 8) as usize;
            let bit = (c % 8) as u8;
            if let Some(b) = bm.get_mut(idx) {
                *b |= 1u8 << bit;
            }
        }
    };
    mark(&mut bitmap, 0, BOOT_CLUSTERS); // $Boot (0..2)
    mark(&mut bitmap, MFT_MIRR_LCN, 1); // $MFTMirr (2..3)
    mark(&mut bitmap, MFT_START_LCN, l.mft_clusters); // $MFT
    mark(&mut bitmap, l.bitmap_lcn, l.bitmap_clusters); // $Bitmap
    mark(&mut bitmap, l.upcase_lcn, UPCASE_CLUSTERS); // $UpCase
    mark(&mut bitmap, l.attrdef_lcn, l.attrdef_clusters); // $AttrDef
    mark(&mut bitmap, l.logfile_lcn, l.logfile_clusters); // $LogFile
    io.write_at(l.bitmap_lcn * CLUSTER_SIZE_U64, &bitmap)?;

    // Build $MFT:$BITMAP marking records 0..24 reserved/in-use (user files start at 24).
    let mft_bm_len = (l.mft_records / 8).max(8) as usize;
    let mut mft_bm = vec![0u8; mft_bm_len];
    for r in 0..24usize.min(l.mft_records as usize) {
        mft_bm[r / 8] |= 1u8 << (r % 8);
    }

    let mft_bytes = l.mft_clusters * CLUSTER_SIZE_U64;
    let mut mft_records: Vec<Vec<u8>> = Vec::with_capacity(16);

    // Record 0: $MFT
    mft_records.push(build_record(
        0,
        1,
        FILE_RECORD_IN_USE,
        &[
            attr_resident(
                AT_STANDARD_INFO,
                "",
                0,
                &std_info(ft, FILE_ATTR_HIDDEN_SYSTEM),
            ),
            attr_resident(
                AT_FILE_NAME,
                "",
                1,
                &file_name("$MFT", mft_bytes, mft_bytes, FILE_ATTR_HIDDEN_SYSTEM, ft),
            ),
            attr_non_resident(
                AT_DATA_CODE,
                "",
                0,
                2,
                mft_bytes,
                mft_bytes,
                mft_bytes,
                &[(l.mft_clusters, Some(MFT_START_LCN))],
            ),
            attr_resident(AT_BITMAP, "", 3, &mft_bm),
        ],
    ));

    // Record 1: $MFTMirr (mirrors records 0..4)
    let mirr_size = MFT_MIRR_RECORDS * MFT_REC_SIZE as u64;
    mft_records.push(build_record(
        1,
        1,
        FILE_RECORD_IN_USE,
        &[
            attr_resident(
                AT_STANDARD_INFO,
                "",
                0,
                &std_info(ft, FILE_ATTR_HIDDEN_SYSTEM),
            ),
            attr_resident(
                AT_FILE_NAME,
                "",
                1,
                &file_name(
                    "$MFTMirr",
                    CLUSTER_SIZE_U64,
                    mirr_size,
                    FILE_ATTR_HIDDEN_SYSTEM,
                    ft,
                ),
            ),
            attr_non_resident(
                AT_DATA_CODE,
                "",
                0,
                2,
                CLUSTER_SIZE_U64,
                mirr_size,
                mirr_size,
                &[(1, Some(MFT_MIRR_LCN))],
            ),
        ],
    ));

    // Record 2: $LogFile
    let log_len = l.logfile_clusters * CLUSTER_SIZE_U64;
    mft_records.push(build_record(
        2,
        2,
        FILE_RECORD_IN_USE,
        &[
            attr_resident(
                AT_STANDARD_INFO,
                "",
                0,
                &std_info(ft, FILE_ATTR_HIDDEN_SYSTEM),
            ),
            attr_resident(
                AT_FILE_NAME,
                "",
                1,
                &file_name("$LogFile", log_len, log_len, FILE_ATTR_HIDDEN_SYSTEM, ft),
            ),
            attr_non_resident(
                AT_DATA_CODE,
                "",
                0,
                2,
                log_len,
                log_len,
                log_len,
                &[(l.logfile_clusters, Some(l.logfile_lcn))],
            ),
        ],
    ));

    // Record 3: $Volume
    let mut vinfo = [0u8; 12];
    vinfo[VI_MAJOR] = 3;
    vinfo[VI_MINOR] = 1;
    let mut vol_attrs = vec![
        attr_resident(
            AT_STANDARD_INFO,
            "",
            0,
            &std_info(ft, FILE_ATTR_HIDDEN_SYSTEM),
        ),
        attr_resident(
            AT_FILE_NAME,
            "",
            1,
            &file_name("$Volume", 0, 0, FILE_ATTR_HIDDEN_SYSTEM, ft),
        ),
    ];
    let vol_label_bytes = l.label.as_deref().map(utf16le).unwrap_or_default();
    vol_attrs.push(attr_resident(AT_VOLUME_NAME, "", 2, &vol_label_bytes));
    vol_attrs.push(attr_resident(AT_VOLUME_INFO, "", 3, &vinfo));
    mft_records.push(build_record(3, 3, FILE_RECORD_IN_USE, &vol_attrs));

    // Record 4: $AttrDef
    let ad_alloc = l.attrdef_clusters * CLUSTER_SIZE_U64;
    let ad_len = l.attrdef_bytes.len() as u64;
    mft_records.push(build_record(
        4,
        4,
        FILE_RECORD_IN_USE,
        &[
            attr_resident(
                AT_STANDARD_INFO,
                "",
                0,
                &std_info(ft, FILE_ATTR_HIDDEN_SYSTEM),
            ),
            attr_resident(
                AT_FILE_NAME,
                "",
                1,
                &file_name("$AttrDef", ad_alloc, ad_len, FILE_ATTR_HIDDEN_SYSTEM, ft),
            ),
            attr_non_resident(
                AT_DATA_CODE,
                "",
                0,
                2,
                ad_alloc,
                ad_len,
                ad_len,
                &[(l.attrdef_clusters, Some(l.attrdef_lcn))],
            ),
        ],
    ));

    // Record 5: `.` (root directory `$INDEX_ROOT` `$I30`)
    let mut root_ir = vec![0u8; 32];
    root_ir[0x00..0x04].copy_from_slice(&AT_FILE_NAME.to_le_bytes());
    root_ir[0x04..0x08].copy_from_slice(&1u32.to_le_bytes());
    root_ir[0x08..0x0c].copy_from_slice(&(INDEX_REC_SIZE as u32).to_le_bytes());
    root_ir[0x0c] = 1;
    let sec_fn = file_name("$Secure", 0, 0, FILE_ATTR_HIDDEN_SYSTEM, ft);
    let sec_ie_len = (0x10 + sec_fn.len()).next_multiple_of(8);
    let mut sec_ie = vec![0u8; sec_ie_len];
    let sec_ref = 9u64 | (9u64 << 48);
    sec_ie[0x00..0x08].copy_from_slice(&sec_ref.to_le_bytes());
    sec_ie[0x08..0x0a].copy_from_slice(&(sec_ie_len as u16).to_le_bytes());
    sec_ie[0x0a..0x0c].copy_from_slice(&(sec_fn.len() as u16).to_le_bytes());
    sec_ie[0x10..0x10 + sec_fn.len()].copy_from_slice(&sec_fn);
    let mut last_ie = [0u8; 16];
    last_ie[0x08..0x0a].copy_from_slice(&16u16.to_le_bytes());
    last_ie[0x0c..0x0e].copy_from_slice(&IE_FLAG_LAST.to_le_bytes());
    let total_node = 0x10 + sec_ie.len() + last_ie.len();
    root_ir[0x10..0x14].copy_from_slice(&0x10u32.to_le_bytes());
    root_ir[0x14..0x18].copy_from_slice(&(total_node as u32).to_le_bytes());
    root_ir[0x18..0x1c].copy_from_slice(&(total_node as u32).to_le_bytes());
    root_ir.extend_from_slice(&sec_ie);
    root_ir.extend_from_slice(&last_ie);
    mft_records.push(build_record(
        5,
        5,
        FILE_RECORD_IN_USE | FILE_RECORD_DIRECTORY,
        &[
            attr_resident(
                AT_STANDARD_INFO,
                "",
                0,
                &std_info(ft, FILE_ATTR_DIR | FILE_ATTR_HIDDEN_SYSTEM),
            ),
            attr_resident(
                AT_FILE_NAME,
                "",
                1,
                &file_name(".", 0, 0, FILE_ATTR_DIR | FILE_ATTR_DIR_INDEX, ft),
            ),
            attr_resident(AT_INDEX_ROOT, "$I30", 2, &root_ir),
        ],
    ));

    // Record 6: $Bitmap
    let bm_alloc = l.bitmap_clusters * CLUSTER_SIZE_U64;
    mft_records.push(build_record(
        6,
        6,
        FILE_RECORD_IN_USE,
        &[
            attr_resident(
                AT_STANDARD_INFO,
                "",
                0,
                &std_info(ft, FILE_ATTR_HIDDEN_SYSTEM),
            ),
            attr_resident(
                AT_FILE_NAME,
                "",
                1,
                &file_name(
                    "$Bitmap",
                    bm_alloc,
                    l.bitmap_bytes,
                    FILE_ATTR_HIDDEN_SYSTEM,
                    ft,
                ),
            ),
            attr_non_resident(
                AT_DATA_CODE,
                "",
                0,
                2,
                bm_alloc,
                l.bitmap_bytes,
                l.bitmap_bytes,
                &[(l.bitmap_clusters, Some(l.bitmap_lcn))],
            ),
        ],
    ));

    // Record 7: $Boot
    mft_records.push(build_record(
        7,
        7,
        FILE_RECORD_IN_USE,
        &[
            attr_resident(
                AT_STANDARD_INFO,
                "",
                0,
                &std_info(ft, FILE_ATTR_HIDDEN_SYSTEM),
            ),
            attr_resident(
                AT_FILE_NAME,
                "",
                1,
                &file_name(
                    "$Boot",
                    BOOT_FILE_BYTES,
                    BOOT_FILE_BYTES,
                    FILE_ATTR_HIDDEN_SYSTEM,
                    ft,
                ),
            ),
            attr_non_resident(
                AT_DATA_CODE,
                "",
                0,
                2,
                BOOT_FILE_BYTES,
                BOOT_FILE_BYTES,
                BOOT_FILE_BYTES,
                &[(BOOT_CLUSTERS, Some(0))],
            ),
        ],
    ));

    // Record 8: $BadClus (empty unnamed $DATA + sparse $Bad stream covering volume)
    let vol_bytes = l.total_clusters * CLUSTER_SIZE_U64;
    mft_records.push(build_record(
        8,
        8,
        FILE_RECORD_IN_USE,
        &[
            attr_resident(
                AT_STANDARD_INFO,
                "",
                0,
                &std_info(ft, FILE_ATTR_HIDDEN_SYSTEM),
            ),
            attr_resident(
                AT_FILE_NAME,
                "",
                1,
                &file_name("$BadClus", 0, 0, FILE_ATTR_HIDDEN_SYSTEM, ft),
            ),
            attr_resident(AT_DATA_CODE, "", 2, &[]),
            attr_non_resident(
                AT_DATA_CODE,
                "$Bad",
                ATTR_FLAG_SPARSE,
                3,
                vol_bytes,
                vol_bytes,
                0,
                &[(l.total_clusters, None)],
            ),
        ],
    ));

    // Record 9: $Secure (FILE_RECORD_IN_USE | FILE_RECORD_IS_VIEW_INDEX = 0x0009)
    mft_records.push(build_record(
        9,
        9,
        FILE_RECORD_IN_USE | 0x0008,
        &[
            attr_resident(
                AT_STANDARD_INFO,
                "",
                0,
                &std_info(ft, FILE_ATTR_HIDDEN_SYSTEM),
            ),
            attr_resident(
                AT_FILE_NAME,
                "",
                1,
                &file_name("$Secure", 0, 0, FILE_ATTR_HIDDEN_SYSTEM, ft),
            ),
            attr_resident(AT_DATA_CODE, "$SDS", 2, &[]),
            attr_resident(AT_INDEX_ROOT, "$SDH", 3, &empty_index_root(0, 0x12)),
            attr_resident(AT_INDEX_ROOT, "$SII", 4, &empty_index_root(0, 0x10)),
        ],
    ));

    // Record 10: $UpCase
    mft_records.push(build_record(
        10,
        10,
        FILE_RECORD_IN_USE,
        &[
            attr_resident(
                AT_STANDARD_INFO,
                "",
                0,
                &std_info(ft, FILE_ATTR_HIDDEN_SYSTEM),
            ),
            attr_resident(
                AT_FILE_NAME,
                "",
                1,
                &file_name(
                    "$UpCase",
                    UPCASE_BYTES,
                    UPCASE_BYTES,
                    FILE_ATTR_HIDDEN_SYSTEM,
                    ft,
                ),
            ),
            attr_non_resident(
                AT_DATA_CODE,
                "",
                0,
                2,
                UPCASE_BYTES,
                UPCASE_BYTES,
                UPCASE_BYTES,
                &[(UPCASE_CLUSTERS, Some(l.upcase_lcn))],
            ),
        ],
    ));

    // Record 11: $Extend
    mft_records.push(build_record(
        11,
        11,
        FILE_RECORD_IN_USE | FILE_RECORD_DIRECTORY,
        &[
            attr_resident(
                AT_STANDARD_INFO,
                "",
                0,
                &std_info(ft, FILE_ATTR_DIR | FILE_ATTR_HIDDEN_SYSTEM),
            ),
            attr_resident(
                AT_FILE_NAME,
                "",
                1,
                &file_name(
                    "$Extend",
                    0,
                    0,
                    FILE_ATTR_DIR | FILE_ATTR_DIR_INDEX | FILE_ATTR_HIDDEN_SYSTEM,
                    ft,
                ),
            ),
            attr_resident(AT_INDEX_ROOT, "$I30", 2, &empty_index_root(AT_FILE_NAME, 1)),
        ],
    ));

    // Records 12..=15: Reserved unused system FILE records with valid USA fixups.
    for r in 12..=15u64 {
        mft_records.push(build_record(r, 1, 0, &[]));
    }

    // Write records 0..15 to $MFT and mirror records 0..4 to $MFTMirr.
    let mft_off = MFT_START_LCN * CLUSTER_SIZE_U64;
    let mirr_off = MFT_MIRR_LCN * CLUSTER_SIZE_U64;
    for (i, rec) in mft_records.iter().enumerate() {
        io.write_at(mft_off + (i * MFT_REC_SIZE) as u64, rec)?;
        if i < MFT_MIRR_RECORDS as usize {
            io.write_at(mirr_off + (i * MFT_REC_SIZE) as u64, rec)?;
        }
    }

    // Suppress unused local constants warning while keeping AttrDef references readable.
    let _ = (
        AT_SECURITY_DESC,
        AT_REPARSE_POINT,
        AT_EA_INFO,
        AT_EA,
        AT_INDEX_ALLOC_CODE,
    );
    Ok(to_plan(&l, part_len))
}
