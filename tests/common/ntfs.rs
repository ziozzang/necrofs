//! Synthetic NTFS disk image builder built strictly from public on-disk format documentation.
//!
//! Shared by unit tests in `src/fs_ntfs/tests.rs` and integration tests in `tests/ntfs.rs`.
//! No `mkntfs`, `mount`, `losetup`, `sudo`, or real block devices are ever used.
#![allow(dead_code)]

pub const SECTOR_SIZE: usize = 512;
pub const SECTORS_PER_CLUSTER: u32 = 8;
pub const CLUSTER_SIZE: usize = SECTOR_SIZE * SECTORS_PER_CLUSTER as usize; // 4096
pub const MFT_REC_SIZE: usize = 1024;
pub const INDEX_REC_SIZE: usize = 4096;
pub const DEFAULT_CLUSTERS: usize = 512; // 2 MiB volume
pub const MFT_START_LCN: u64 = 4;
pub const MFT_MIRR_START_LCN: u64 = 1;
/// 2026-06-15T12:00:00Z in Unix seconds.
pub const SAMPLE_UNIX_TIME: i64 = 1_781_524_800;

/// Deterministic pseudo-random pattern that avoids accidental zeros or repeats.
pub fn pattern(len: usize, seed: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut s = u32::from(seed)
        .wrapping_mul(1_103_515_245)
        .wrapping_add(12_345);
    for i in 0..len {
        s = s.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let b = ((s >> 24) as u8).wrapping_add((i & 0xFF) as u8).max(1);
        out.push(b);
    }
    out
}

/// Convert Unix seconds to Windows FILETIME (100-ns ticks since 1601-01-01 UTC).
pub fn unix_to_filetime(unix: i64) -> u64 {
    ((unix as u64).saturating_add(11_644_473_600)).saturating_mul(10_000_000)
}

/// Encode UTF-16LE bytes.
pub fn utf16le(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2);
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

/// Apply NTFS Update Sequence Array fixups to a `FILE`, `INDX`, `RSTR`, or `RCRD` buffer.
pub fn write_fixups(buf: &mut [u8], usa_off: usize, usn: u16) {
    let sectors = buf.len() / 512;
    let usa_count = (sectors + 1) as u16;
    buf[4..6].copy_from_slice(&(usa_off as u16).to_le_bytes());
    buf[6..8].copy_from_slice(&usa_count.to_le_bytes());
    buf[usa_off..usa_off + 2].copy_from_slice(&usn.to_le_bytes());
    for i in 0..sectors {
        let tail = (i + 1) * 512 - 2;
        let orig = [buf[tail], buf[tail + 1]];
        let slot = usa_off + (i + 1) * 2;
        buf[slot..slot + 2].copy_from_slice(&orig);
        buf[tail..tail + 2].copy_from_slice(&usn.to_le_bytes());
    }
}

/// Encode minimal signed-delta NTFS data runs: `(cluster_count, Some(lcn) | None for sparse)`.
pub fn encode_runs(runs: &[(u64, Option<u64>)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut prev_lcn = 0i64;
    for &(len, lcn_opt) in runs {
        let len_bytes = minimal_unsigned(len);
        match lcn_opt {
            None => {
                out.push(len_bytes.len() as u8);
                out.extend_from_slice(&len_bytes);
            }
            Some(lcn) => {
                let delta = (lcn as i64) - prev_lcn;
                let off_bytes = minimal_signed(delta);
                prev_lcn = lcn as i64;
                out.push(((off_bytes.len() as u8) << 4) | (len_bytes.len() as u8));
                out.extend_from_slice(&len_bytes);
                out.extend_from_slice(&off_bytes);
            }
        }
    }
    out.push(0);
    out
}

fn minimal_unsigned(v: u64) -> Vec<u8> {
    let raw = v.to_le_bytes();
    let mut n = 8;
    while n > 1 && raw[n - 1] == 0 {
        n -= 1;
    }
    raw[..n].to_vec()
}

fn minimal_signed(v: i64) -> Vec<u8> {
    let raw = v.to_le_bytes();
    let mut n = 8;
    while n > 1 {
        let top = raw[n - 1];
        let prev_sign = (raw[n - 2] & 0x80) != 0;
        if (top == 0x00 && !prev_sign) || (top == 0xFF && prev_sign) {
            n -= 1;
        } else {
            break;
        }
    }
    raw[..n].to_vec()
}

/// Build a resident NTFS attribute.
pub fn attr_resident(
    attr_type: u32,
    name: &str,
    flags: u16,
    attr_id: u16,
    value: &[u8],
) -> Vec<u8> {
    let name_u16 = utf16le(name);
    let name_off = 0x18usize;
    let val_off = (name_off + name_u16.len()).next_multiple_of(8);
    let total_len = (val_off + value.len()).next_multiple_of(8);
    let mut out = vec![0u8; total_len];
    out[0x00..0x04].copy_from_slice(&attr_type.to_le_bytes());
    out[0x04..0x08].copy_from_slice(&(total_len as u32).to_le_bytes());
    out[0x08] = 0; // resident
    out[0x09] = name.encode_utf16().count() as u8;
    out[0x0A..0x0C].copy_from_slice(&(name_off as u16).to_le_bytes());
    out[0x0C..0x0E].copy_from_slice(&flags.to_le_bytes());
    out[0x0E..0x10].copy_from_slice(&attr_id.to_le_bytes());
    out[0x10..0x14].copy_from_slice(&(value.len() as u32).to_le_bytes());
    out[0x14..0x16].copy_from_slice(&(val_off as u16).to_le_bytes());
    out[name_off..name_off + name_u16.len()].copy_from_slice(&name_u16);
    out[val_off..val_off + value.len()].copy_from_slice(value);
    out
}

/// Build a non-resident NTFS attribute.
#[allow(clippy::too_many_arguments)]
pub fn attr_non_resident(
    attr_type: u32,
    name: &str,
    flags: u16,
    attr_id: u16,
    lowest_vcn: u64,
    highest_vcn: u64,
    compression_unit: u16,
    alloc_size: u64,
    data_size: u64,
    runs: &[(u64, Option<u64>)],
) -> Vec<u8> {
    let name_u16 = utf16le(name);
    let base_hdr = if compression_unit > 0 && lowest_vcn == 0 {
        0x48usize
    } else {
        0x40usize
    };
    let name_off = base_hdr;
    let run_off = (name_off + name_u16.len()).next_multiple_of(8);
    let run_bytes = encode_runs(runs);
    let total_len = (run_off + run_bytes.len()).next_multiple_of(8);
    let mut out = vec![0u8; total_len];
    out[0x00..0x04].copy_from_slice(&attr_type.to_le_bytes());
    out[0x04..0x08].copy_from_slice(&(total_len as u32).to_le_bytes());
    out[0x08] = 1; // non-resident
    out[0x09] = name.encode_utf16().count() as u8;
    out[0x0A..0x0C].copy_from_slice(&(name_off as u16).to_le_bytes());
    out[0x0C..0x0E].copy_from_slice(&flags.to_le_bytes());
    out[0x0E..0x10].copy_from_slice(&attr_id.to_le_bytes());
    out[0x10..0x18].copy_from_slice(&lowest_vcn.to_le_bytes());
    out[0x18..0x20].copy_from_slice(&highest_vcn.to_le_bytes());
    out[0x20..0x22].copy_from_slice(&(run_off as u16).to_le_bytes());
    out[0x22..0x24].copy_from_slice(&compression_unit.to_le_bytes());
    out[0x28..0x30].copy_from_slice(&alloc_size.to_le_bytes());
    out[0x30..0x38].copy_from_slice(&data_size.to_le_bytes());
    out[0x38..0x40].copy_from_slice(&data_size.to_le_bytes());
    if compression_unit > 0 && lowest_vcn == 0 {
        out[0x40..0x48].copy_from_slice(&alloc_size.to_le_bytes());
    }
    out[name_off..name_off + name_u16.len()].copy_from_slice(&name_u16);
    out[run_off..run_off + run_bytes.len()].copy_from_slice(&run_bytes);
    out
}

/// Build `$STANDARD_INFORMATION` value bytes.
pub fn std_info_bytes(mtime_unix: i64, file_attrs: u32) -> Vec<u8> {
    let ft = unix_to_filetime(mtime_unix);
    let mut b = vec![0u8; 48];
    b[0x00..0x08].copy_from_slice(&ft.to_le_bytes());
    b[0x08..0x10].copy_from_slice(&ft.to_le_bytes());
    b[0x10..0x18].copy_from_slice(&ft.to_le_bytes());
    b[0x18..0x20].copy_from_slice(&ft.to_le_bytes());
    b[0x20..0x24].copy_from_slice(&file_attrs.to_le_bytes());
    b
}

/// Build `$FILE_NAME` value bytes.
pub fn file_name_bytes(
    parent_rec: u64,
    parent_seq: u16,
    name: &str,
    namespace: u8,
    size: u64,
    file_attrs: u32,
    mtime_unix: i64,
) -> Vec<u8> {
    let name_u16 = utf16le(name);
    let ft = unix_to_filetime(mtime_unix);
    let pref = (parent_rec & 0x0000_FFFF_FFFF_FFFF) | (u64::from(parent_seq) << 48);
    let mut b = vec![0u8; 0x42 + name_u16.len()];
    b[0x00..0x08].copy_from_slice(&pref.to_le_bytes());
    b[0x08..0x10].copy_from_slice(&ft.to_le_bytes());
    b[0x10..0x18].copy_from_slice(&ft.to_le_bytes());
    b[0x18..0x20].copy_from_slice(&ft.to_le_bytes());
    b[0x20..0x28].copy_from_slice(&ft.to_le_bytes());
    b[0x28..0x30].copy_from_slice(&size.to_le_bytes());
    b[0x30..0x38].copy_from_slice(&size.to_le_bytes());
    b[0x38..0x3C].copy_from_slice(&file_attrs.to_le_bytes());
    b[0x40] = name.encode_utf16().count() as u8;
    b[0x41] = namespace;
    b[0x42..].copy_from_slice(&name_u16);
    b
}

/// Build one `$ATTRIBUTE_LIST` entry.
pub fn attr_list_entry(
    attr_type: u32,
    name: &str,
    lowest_vcn: u64,
    rec: u64,
    seq: u16,
    attr_id: u16,
) -> Vec<u8> {
    let name_u16 = utf16le(name);
    let name_off = 0x1Ausize;
    let rec_len = (name_off + name_u16.len()).next_multiple_of(8);
    let mut out = vec![0u8; rec_len];
    out[0x00..0x04].copy_from_slice(&attr_type.to_le_bytes());
    out[0x04..0x06].copy_from_slice(&(rec_len as u16).to_le_bytes());
    out[0x06] = name.encode_utf16().count() as u8;
    out[0x07] = name_off as u8;
    out[0x08..0x10].copy_from_slice(&lowest_vcn.to_le_bytes());
    let mref = (rec & 0x0000_FFFF_FFFF_FFFF) | (u64::from(seq) << 48);
    out[0x10..0x18].copy_from_slice(&mref.to_le_bytes());
    out[0x18..0x1A].copy_from_slice(&attr_id.to_le_bytes());
    out[name_off..name_off + name_u16.len()].copy_from_slice(&name_u16);
    out
}

/// Build one directory `$I30` index entry.
pub fn index_entry(rec: u64, seq: u16, fn_val: &[u8], subnode_vcn: Option<u64>) -> Vec<u8> {
    let mut len = (0x10 + fn_val.len()).next_multiple_of(8);
    let mut flags = 0u16;
    if subnode_vcn.is_some() {
        len += 8;
        flags |= 0x0001;
    }
    let mut out = vec![0u8; len];
    let mref = (rec & 0x0000_FFFF_FFFF_FFFF) | (u64::from(seq) << 48);
    out[0x00..0x08].copy_from_slice(&mref.to_le_bytes());
    out[0x08..0x0A].copy_from_slice(&(len as u16).to_le_bytes());
    out[0x0A..0x0C].copy_from_slice(&(fn_val.len() as u16).to_le_bytes());
    out[0x0C..0x0E].copy_from_slice(&flags.to_le_bytes());
    out[0x10..0x10 + fn_val.len()].copy_from_slice(fn_val);
    if let Some(vcn) = subnode_vcn {
        out[len - 8..len].copy_from_slice(&vcn.to_le_bytes());
    }
    out
}

/// Build terminating `$I30` index entry (optionally pointing to a child `INDX` VCN).
pub fn index_last_entry(subnode_vcn: Option<u64>) -> Vec<u8> {
    let (len, flags) = if subnode_vcn.is_some() {
        (24usize, 0x0003u16)
    } else {
        (16usize, 0x0002u16)
    };
    let mut out = vec![0u8; len];
    out[0x08..0x0A].copy_from_slice(&(len as u16).to_le_bytes());
    out[0x0C..0x0E].copy_from_slice(&flags.to_le_bytes());
    if let Some(vcn) = subnode_vcn {
        out[len - 8..len].copy_from_slice(&vcn.to_le_bytes());
    }
    out
}

/// Build `$INDEX_ROOT` value bytes wrapping index entries.
pub fn index_root_bytes(entries: &[Vec<u8>], has_large: bool) -> Vec<u8> {
    let mut body = Vec::new();
    for e in entries {
        body.extend_from_slice(e);
    }
    let total_node = 0x10 + body.len();
    let mut out = vec![0u8; 0x10 + total_node];
    out[0x00..0x04].copy_from_slice(&0x30u32.to_le_bytes()); // $FILE_NAME
    out[0x04..0x08].copy_from_slice(&1u32.to_le_bytes()); // FILENAME collation
    out[0x08..0x0C].copy_from_slice(&(INDEX_REC_SIZE as u32).to_le_bytes());
    out[0x0C] = 1; // 1 cluster per index block
    out[0x10..0x14].copy_from_slice(&0x10u32.to_le_bytes());
    out[0x14..0x18].copy_from_slice(&(total_node as u32).to_le_bytes());
    out[0x18..0x1C].copy_from_slice(&(total_node as u32).to_le_bytes());
    out[0x1C] = u8::from(has_large);
    out[0x20..].copy_from_slice(&body);
    out
}

/// Build a 4096-byte `INDX` block with USA fixups.
pub fn indx_block(vcn: u64, entries: &[Vec<u8>], usn: u16) -> Vec<u8> {
    let mut buf = vec![0u8; INDEX_REC_SIZE];
    buf[0..4].copy_from_slice(b"INDX");
    buf[0x08..0x10].copy_from_slice(&100u64.to_le_bytes());
    buf[0x10..0x18].copy_from_slice(&vcn.to_le_bytes());
    let mut body = Vec::new();
    for e in entries {
        body.extend_from_slice(e);
    }
    let first_entry = 0x28usize; // past USA at 0x28? Wait: node hdr starts at 0x18 -> first_entry relative to 0x18 = 0x28 puts entries at 0x40!
    let node_total = first_entry + body.len();
    buf[0x18..0x1C].copy_from_slice(&(first_entry as u32).to_le_bytes());
    buf[0x1C..0x20].copy_from_slice(&(node_total as u32).to_le_bytes());
    buf[0x20..0x24].copy_from_slice(&((INDEX_REC_SIZE - 0x18) as u32).to_le_bytes());
    let entry_abs = 0x18 + first_entry;
    buf[entry_abs..entry_abs + body.len()].copy_from_slice(&body);
    write_fixups(&mut buf, 0x28, usn);
    buf
}

/// Build a `USN_RECORD_V2`.
#[allow(clippy::too_many_arguments)]
pub fn usn_record_v2(
    file_rec: u64,
    file_seq: u16,
    parent_rec: u64,
    parent_seq: u16,
    usn: u64,
    mtime_unix: i64,
    reason: u32,
    name: &str,
) -> Vec<u8> {
    let name_u16 = utf16le(name);
    let rec_len = (0x3C + name_u16.len()).next_multiple_of(8);
    let mut b = vec![0u8; rec_len];
    b[0x00..0x04].copy_from_slice(&(rec_len as u32).to_le_bytes());
    b[0x04..0x06].copy_from_slice(&2u16.to_le_bytes());
    let fref = (file_rec & 0x0000_FFFF_FFFF_FFFF) | (u64::from(file_seq) << 48);
    let pref = (parent_rec & 0x0000_FFFF_FFFF_FFFF) | (u64::from(parent_seq) << 48);
    b[0x08..0x10].copy_from_slice(&fref.to_le_bytes());
    b[0x10..0x18].copy_from_slice(&pref.to_le_bytes());
    b[0x18..0x20].copy_from_slice(&usn.to_le_bytes());
    b[0x20..0x28].copy_from_slice(&unix_to_filetime(mtime_unix).to_le_bytes());
    b[0x28..0x2C].copy_from_slice(&reason.to_le_bytes());
    b[0x34..0x38].copy_from_slice(&0x20u32.to_le_bytes());
    b[0x38..0x3A].copy_from_slice(&(name_u16.len() as u16).to_le_bytes());
    b[0x3A..0x3C].copy_from_slice(&0x3Cu16.to_le_bytes());
    b[0x3C..0x3C + name_u16.len()].copy_from_slice(&name_u16);
    b
}

/// Build a `USN_RECORD_V3`.
#[allow(clippy::too_many_arguments)]
pub fn usn_record_v3(
    file_rec: u64,
    file_seq: u16,
    parent_rec: u64,
    parent_seq: u16,
    usn: u64,
    mtime_unix: i64,
    reason: u32,
    name: &str,
) -> Vec<u8> {
    let name_u16 = utf16le(name);
    let rec_len = (0x4C + name_u16.len()).next_multiple_of(8);
    let mut b = vec![0u8; rec_len];
    b[0x00..0x04].copy_from_slice(&(rec_len as u32).to_le_bytes());
    b[0x04..0x06].copy_from_slice(&3u16.to_le_bytes());
    let fref = (file_rec & 0x0000_FFFF_FFFF_FFFF) | (u64::from(file_seq) << 48);
    let pref = (parent_rec & 0x0000_FFFF_FFFF_FFFF) | (u64::from(parent_seq) << 48);
    b[0x08..0x10].copy_from_slice(&fref.to_le_bytes());
    b[0x18..0x20].copy_from_slice(&pref.to_le_bytes());
    b[0x28..0x30].copy_from_slice(&usn.to_le_bytes());
    b[0x30..0x38].copy_from_slice(&unix_to_filetime(mtime_unix).to_le_bytes());
    b[0x38..0x3C].copy_from_slice(&reason.to_le_bytes());
    b[0x44..0x48].copy_from_slice(&0x20u32.to_le_bytes());
    b[0x48..0x4A].copy_from_slice(&(name_u16.len() as u16).to_le_bytes());
    b[0x4A..0x4C].copy_from_slice(&0x4Cu16.to_le_bytes());
    b[0x4C..0x4C + name_u16.len()].copy_from_slice(&name_u16);
    b
}

/// Build an `$LogFile` `RSTR` restart page (4096 bytes) with USA fixups.
pub fn rstr_page(current_lsn: u64, oldest_lsn: u64, file_size: u64, usn: u16) -> Vec<u8> {
    let mut b = vec![0u8; 4096];
    b[0..4].copy_from_slice(b"RSTR");
    b[0x14..0x18].copy_from_slice(&4096u32.to_le_bytes());
    b[0x18..0x1C].copy_from_slice(&4096u32.to_le_bytes());
    let area_off = 0x40usize;
    b[0x1C..0x1E].copy_from_slice(&(area_off as u16).to_le_bytes());
    b[0x1E..0x20].copy_from_slice(&1i16.to_le_bytes());
    b[0x20..0x22].copy_from_slice(&1i16.to_le_bytes());
    b[area_off..area_off + 8].copy_from_slice(&current_lsn.to_le_bytes());
    b[area_off + 0x08..area_off + 0x0A].copy_from_slice(&1u16.to_le_bytes()); // log_clients
    let client_off = 0x40usize;
    b[area_off + 0x1A..area_off + 0x1C].copy_from_slice(&(client_off as u16).to_le_bytes());
    b[area_off + 0x20..area_off + 0x28].copy_from_slice(&file_size.to_le_bytes());
    b[area_off + client_off..area_off + client_off + 8].copy_from_slice(&oldest_lsn.to_le_bytes());
    write_fixups(&mut b, 0x28, usn);
    b
}

/// Build an `$LogFile` `RCRD` page (4096 bytes) containing one client delete-record entry.
pub fn rcrd_page(lsn: u64, redo_op: u16, target_vcn: u64, usn: u16) -> Vec<u8> {
    let mut b = vec![0u8; 4096];
    b[0..4].copy_from_slice(b"RCRD");
    b[0x08..0x10].copy_from_slice(&lsn.to_le_bytes());
    b[0x20..0x28].copy_from_slice(&lsn.to_le_bytes());
    // USA sits at 0x28..0x3A (9 words); records start at 8-byte aligned 0x40.
    let rec_pos = 0x40usize;
    let cdata_len = 0x28usize;
    b[rec_pos..rec_pos + 8].copy_from_slice(&lsn.to_le_bytes());
    b[rec_pos + 0x18..rec_pos + 0x1C].copy_from_slice(&(cdata_len as u32).to_le_bytes());
    b[rec_pos + 0x20..rec_pos + 0x24].copy_from_slice(&1u32.to_le_bytes()); // ClientRecord
    let cstart = rec_pos + 0x30;
    b[cstart..cstart + 2].copy_from_slice(&redo_op.to_le_bytes());
    b[cstart + 0x18..cstart + 0x20].copy_from_slice(&target_vcn.to_le_bytes());
    let next_off = cstart + cdata_len;
    b[0x18..0x1A].copy_from_slice(&(next_off as u16).to_le_bytes());
    write_fixups(&mut b, 0x28, usn);
    b
}

/// Standalone LZNT1 compressor (matching MS-XCA §2.5.1) for building compressed test files.
pub fn lznt1_compress(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in input.chunks(4096) {
        let mut payload = Vec::new();
        let mut i = 0usize;
        while i < chunk.len() {
            let flag_pos = payload.len();
            payload.push(0);
            let mut flags = 0u8;
            for bit in 0..8 {
                if i >= chunk.len() {
                    break;
                }
                let (o_shift, l_mask) = if i == 0 {
                    (12u32, 0x0FFFusize)
                } else {
                    let mut s = i - 1;
                    let mut lm = 0x0FFFusize;
                    let mut os = 12u32;
                    while s >= 0x10 && os > 4 {
                        lm >>= 1;
                        os -= 1;
                        s >>= 1;
                    }
                    (os, lm)
                };
                let max_len = (l_mask + 3).min(chunk.len() - i);
                let mut best = (0usize, 0usize);
                if i > 0 && max_len >= 3 {
                    let max_disp = i.min(1usize << (16 - o_shift));
                    for disp in 1..=max_disp {
                        let mut m = 0usize;
                        while m < max_len && chunk[i + m] == chunk[i + m - disp] {
                            m += 1;
                        }
                        if m >= 3 && m > best.0 {
                            best = (m, disp);
                            if m == max_len {
                                break;
                            }
                        }
                    }
                }
                if best.0 >= 3 {
                    flags |= 1 << bit;
                    let tok = (((best.1 - 1) as u16) << o_shift) | ((best.0 - 3) as u16);
                    payload.extend_from_slice(&tok.to_le_bytes());
                    i += best.0;
                } else {
                    payload.push(chunk[i]);
                    i += 1;
                }
            }
            payload[flag_pos] = flags;
        }
        if payload.len() >= chunk.len() || payload.len() > 4096 {
            let hdr = (0b011u16 << 12) | ((chunk.len() - 1) as u16);
            out.extend_from_slice(&hdr.to_le_bytes());
            out.extend_from_slice(chunk);
        } else {
            let hdr = 0x8000 | (0b011u16 << 12) | ((payload.len() - 1) as u16);
            out.extend_from_slice(&hdr.to_le_bytes());
            out.extend_from_slice(&payload);
        }
    }
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// Mutable NTFS synthetic volume builder.
pub struct NtfsBuilder {
    pub img: Vec<u8>,
    pub clusters: usize,
    pub mft_records: usize,
    bitmap: Vec<u8>,
    next_free_cluster: usize,
    next_mft_rec: u64,
    dir_entries: std::collections::BTreeMap<u64, Vec<(u64, u16, Vec<u8>)>>,
    dir_indx: std::collections::BTreeMap<u64, Vec<Vec<u8>>>,
    usn_records: Vec<Vec<u8>>,
    mft_runs: Vec<(u64, Option<u64>)>,
    label: String,
    dirty: bool,
    logfile_bytes: Vec<u8>,
    usn_sparse_prefix_clusters: u64,
    mft_mirror_stale: bool,
}

impl NtfsBuilder {
    /// Create a fresh 2 MiB NTFS volume with 4 KiB clusters, 64 MFT slots, `$MFTMirr`,
    /// `$Bitmap`, `$Volume`, root dir `.`, and `$Extend`.
    pub fn new(label: &str) -> Self {
        Self::with_layout(label, DEFAULT_CLUSTERS, 64, false)
    }

    /// Create an NTFS volume with optional fragmented `$MFT` (split across two LCN regions).
    pub fn with_layout(
        label: &str,
        clusters: usize,
        mft_records: usize,
        fragment_mft: bool,
    ) -> Self {
        let img = vec![0u8; clusters * CLUSTER_SIZE];
        let bitmap = vec![0u8; clusters.div_ceil(8)];
        let mft_clusters = (mft_records * MFT_REC_SIZE).div_ceil(CLUSTER_SIZE) as u64;
        let mft_runs = if fragment_mft && mft_clusters >= 4 {
            let first = mft_clusters / 2;
            let second = mft_clusters - first;
            vec![(first, Some(MFT_START_LCN)), (second, Some(40))]
        } else {
            vec![(mft_clusters, Some(MFT_START_LCN))]
        };
        let mut b = Self {
            img,
            clusters,
            mft_records,
            bitmap,
            next_free_cluster: 64,
            next_mft_rec: 16,
            dir_entries: std::collections::BTreeMap::new(),
            dir_indx: std::collections::BTreeMap::new(),
            usn_records: Vec::new(),
            mft_runs,
            label: label.to_owned(),
            dirty: false,
            logfile_bytes: Vec::new(),
            usn_sparse_prefix_clusters: 4,
            mft_mirror_stale: false,
        };
        // Reserve boot sector (0), $MFTMirr (1..2), $MFT runs, and bitmap area.
        b.mark_range(0, 4, true);
        for &(len, lcn) in &b.mft_runs.clone() {
            if let Some(c) = lcn {
                b.mark_range(c, len, true);
            }
        }
        b.dir_entries.insert(5, Vec::new());
        b.dir_entries.insert(11, Vec::new());
        // Install default $LogFile (RSTR + one RCRD delete record).
        let mut log = vec![0u8; 4 * 4096];
        log[0..4096].copy_from_slice(&rstr_page(500, 100, (4 * 4096) as u64, 1));
        log[4096..8192].copy_from_slice(&rstr_page(480, 100, (4 * 4096) as u64, 2));
        log[8192..12288].copy_from_slice(&rcrd_page(490, 0x0003, 5, 3));
        b.logfile_bytes = log;
        b
    }

    pub fn set_dirty(&mut self, dirty: bool) {
        self.dirty = dirty;
    }

    pub fn set_logfile(&mut self, bytes: Vec<u8>) {
        self.logfile_bytes = bytes;
    }

    pub fn mark_range(&mut self, start_lcn: u64, count: u64, used: bool) {
        for c in start_lcn..start_lcn + count {
            let idx = (c / 8) as usize;
            let bit = (c % 8) as u8;
            if idx < self.bitmap.len() {
                if used {
                    self.bitmap[idx] |= 1 << bit;
                } else {
                    self.bitmap[idx] &= !(1 << bit);
                }
            }
        }
    }

    pub fn set_next_free_cluster(&mut self, cluster: usize) -> usize {
        std::mem::replace(&mut self.next_free_cluster, cluster)
    }

    pub fn alloc_clusters(&mut self, count: usize) -> u64 {
        let start = self.next_free_cluster;
        assert!(start + count <= self.clusters, "out of test NTFS clusters");
        self.next_free_cluster += count;
        self.mark_range(start as u64, count as u64, true);
        start as u64
    }

    pub fn alloc_non_contiguous(&mut self, count: usize, gap: usize) -> u64 {
        self.next_free_cluster += gap;
        self.alloc_clusters(count)
    }

    pub fn write_cluster(&mut self, lcn: u64, data: &[u8]) {
        let off = lcn as usize * CLUSTER_SIZE;
        self.img[off..off + data.len()].copy_from_slice(data);
    }

    pub fn next_rec(&mut self) -> u64 {
        let r = self.next_mft_rec;
        assert!((r as usize) < self.mft_records, "out of test MFT slots");
        self.next_mft_rec += 1;
        r
    }

    /// Translate MFT record index to image byte offset using `$MFT`'s runlist.
    pub fn mft_record_offset(&self, rec: u64) -> usize {
        let target = rec as usize * MFT_REC_SIZE;
        let mut vcn_byte = 0usize;
        for &(len, lcn) in &self.mft_runs {
            let span = len as usize * CLUSTER_SIZE;
            if target >= vcn_byte && target + MFT_REC_SIZE <= vcn_byte + span {
                let c = lcn.unwrap() as usize;
                return c * CLUSTER_SIZE + (target - vcn_byte);
            }
            vcn_byte += span;
        }
        panic!("MFT record {rec} outside $MFT runs");
    }

    /// Serialize an MFT FILE record with USA fixups and write it into the image.
    pub fn write_mft_record(
        &mut self,
        rec: u64,
        seq: u16,
        flags: u16,
        base_ref: Option<(u64, u16)>,
        logfile_seq: u64,
        attrs: &[Vec<u8>],
    ) {
        let mut buf = vec![0u8; MFT_REC_SIZE];
        buf[0..4].copy_from_slice(b"FILE");
        buf[0x08..0x10].copy_from_slice(&logfile_seq.to_le_bytes());
        buf[0x10..0x12].copy_from_slice(&seq.to_le_bytes());
        buf[0x12..0x14].copy_from_slice(&1u16.to_le_bytes()); // hard links
        let first_attr = 0x38usize;
        buf[0x14..0x16].copy_from_slice(&(first_attr as u16).to_le_bytes());
        buf[0x16..0x18].copy_from_slice(&flags.to_le_bytes());
        buf[0x1C..0x20].copy_from_slice(&(MFT_REC_SIZE as u32).to_le_bytes());
        if let Some((brec, bseq)) = base_ref {
            let bref = (brec & 0x0000_FFFF_FFFF_FFFF) | (u64::from(bseq) << 48);
            buf[0x20..0x28].copy_from_slice(&bref.to_le_bytes());
        }
        buf[0x28..0x2A].copy_from_slice(&(attrs.len() as u16).to_le_bytes());
        buf[0x2C..0x30].copy_from_slice(&(rec as u32).to_le_bytes());
        let mut pos = first_attr;
        for a in attrs {
            assert!(
                pos + a.len() + 8 <= MFT_REC_SIZE,
                "MFT record {rec} overflow"
            );
            buf[pos..pos + a.len()].copy_from_slice(a);
            pos += a.len();
        }
        buf[pos..pos + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        pos += 8;
        buf[0x18..0x1C].copy_from_slice(&(pos as u32).to_le_bytes());
        write_fixups(&mut buf, 0x30, 0x0010u16.wrapping_add(rec as u16));
        let off = self.mft_record_offset(rec);
        self.img[off..off + MFT_REC_SIZE].copy_from_slice(&buf);
    }

    /// Add a directory under `parent_rec`.
    pub fn add_dir(&mut self, parent_rec: u64, parent_seq: u16, name: &str) -> u64 {
        let rec = self.next_rec();
        let fn_val = file_name_bytes(parent_rec, parent_seq, name, 1, 0, 0x10, SAMPLE_UNIX_TIME);
        self.dir_entries
            .entry(parent_rec)
            .or_default()
            .push((rec, 1, fn_val));
        self.dir_entries.insert(rec, Vec::new());
        // Remember own metadata by storing a record placeholder until flush.
        let attrs = vec![
            attr_resident(0x10, "", 0, 0, &std_info_bytes(SAMPLE_UNIX_TIME, 0x10)),
            attr_resident(
                0x30,
                "",
                0,
                1,
                &file_name_bytes(parent_rec, parent_seq, name, 1, 0, 0x10, SAMPLE_UNIX_TIME),
            ),
        ];
        self.write_mft_record(rec, 1, 0x0003, None, 200, &attrs);
        rec
    }

    /// Attach an `INDX` block to a directory (testing `$INDEX_ALLOCATION` B+tree walking).
    pub fn add_dir_indx_entry(
        &mut self,
        dir_rec: u64,
        child_rec: u64,
        child_seq: u16,
        fn_val: Vec<u8>,
    ) {
        self.dir_indx
            .entry(dir_rec)
            .or_default()
            .push(index_entry(child_rec, child_seq, &fn_val, None));
    }

    /// Add a live file with resident `$DATA`.
    pub fn add_resident_file(&mut self, parent_rec: u64, name: &str, data: &[u8]) -> u64 {
        let rec = self.next_rec();
        let fn_val = file_name_bytes(
            parent_rec,
            1,
            name,
            1,
            data.len() as u64,
            0x20,
            SAMPLE_UNIX_TIME,
        );
        self.dir_entries
            .entry(parent_rec)
            .or_default()
            .push((rec, 1, fn_val.clone()));
        let attrs = vec![
            attr_resident(0x10, "", 0, 0, &std_info_bytes(SAMPLE_UNIX_TIME, 0x20)),
            attr_resident(0x30, "", 0, 1, &fn_val),
            attr_resident(0x80, "", 0, 2, data),
        ];
        self.write_mft_record(rec, 1, 0x0001, None, 220, &attrs);
        rec
    }

    /// Add a live file with a DOS 8.3 name AND a Win32 name (verifies Win32 is preferred).
    pub fn add_file_with_dos_alias(
        &mut self,
        parent_rec: u64,
        dos: &str,
        win32: &str,
        data: &[u8],
    ) -> u64 {
        let rec = self.next_rec();
        let fn_dos = file_name_bytes(
            parent_rec,
            1,
            dos,
            2,
            data.len() as u64,
            0x20,
            SAMPLE_UNIX_TIME,
        );
        let fn_win = file_name_bytes(
            parent_rec,
            1,
            win32,
            1,
            data.len() as u64,
            0x20,
            SAMPLE_UNIX_TIME,
        );
        let list = self.dir_entries.entry(parent_rec).or_default();
        list.push((rec, 1, fn_dos.clone()));
        list.push((rec, 1, fn_win.clone()));
        let attrs = vec![
            attr_resident(0x10, "", 0, 0, &std_info_bytes(SAMPLE_UNIX_TIME, 0x20)),
            attr_resident(0x30, "", 0, 1, &fn_dos),
            attr_resident(0x30, "", 0, 2, &fn_win),
            attr_resident(0x80, "", 0, 3, data),
        ];
        self.write_mft_record(rec, 1, 0x0001, None, 230, &attrs);
        rec
    }

    /// Add a live file with non-resident `$DATA` split across `chunks` fragments.
    pub fn add_non_resident_file(
        &mut self,
        parent_rec: u64,
        name: &str,
        data: &[u8],
        fragments: usize,
    ) -> (u64, Vec<(u64, u64)>) {
        let total_clusters = data.len().div_ceil(CLUSTER_SIZE).max(1);
        let per_frag = total_clusters.div_ceil(fragments.max(1));
        let mut runs = Vec::new();
        let mut allocs = Vec::new();
        let mut pos = 0usize;
        let mut rem = total_clusters;
        while rem > 0 {
            let take = rem.min(per_frag);
            let lcn = self.alloc_non_contiguous(take, 2);
            for i in 0..take {
                let lo = pos;
                let hi = (pos + CLUSTER_SIZE).min(data.len());
                if lo < hi {
                    self.write_cluster(lcn + i as u64, &data[lo..hi]);
                }
                pos = hi;
            }
            runs.push((take as u64, Some(lcn)));
            allocs.push((lcn, take as u64));
            rem -= take;
        }
        let rec = self.next_rec();
        let fn_val = file_name_bytes(
            parent_rec,
            1,
            name,
            1,
            data.len() as u64,
            0x20,
            SAMPLE_UNIX_TIME,
        );
        self.dir_entries
            .entry(parent_rec)
            .or_default()
            .push((rec, 1, fn_val.clone()));
        let alloc_bytes = (total_clusters * CLUSTER_SIZE) as u64;
        let attrs = vec![
            attr_resident(0x10, "", 0, 0, &std_info_bytes(SAMPLE_UNIX_TIME, 0x20)),
            attr_resident(0x30, "", 0, 1, &fn_val),
            attr_non_resident(
                0x80,
                "",
                0,
                2,
                0,
                total_clusters as u64 - 1,
                0,
                alloc_bytes,
                data.len() as u64,
                &runs,
            ),
        ];
        self.write_mft_record(rec, 1, 0x0001, None, 240, &attrs);
        (rec, allocs)
    }

    /// Add a sparse file: `[allocated_head][sparse_hole][allocated_tail]`.
    pub fn add_sparse_file(
        &mut self,
        parent_rec: u64,
        name: &str,
        head: &[u8],
        hole_clusters: u64,
        tail: &[u8],
    ) -> u64 {
        let head_c = head.len().div_ceil(CLUSTER_SIZE).max(1) as u64;
        let tail_c = tail.len().div_ceil(CLUSTER_SIZE).max(1) as u64;
        let lcn1 = self.alloc_clusters(head_c as usize);
        let lcn2 = self.alloc_non_contiguous(tail_c as usize, 1);
        self.write_cluster(lcn1, &head[..head.len().min(CLUSTER_SIZE)]);
        self.write_cluster(lcn2, &tail[..tail.len().min(CLUSTER_SIZE)]);
        let total_c = head_c + hole_clusters + tail_c;
        let real_size = (head_c + hole_clusters) * CLUSTER_SIZE as u64 + tail.len() as u64;
        let runs = vec![
            (head_c, Some(lcn1)),
            (hole_clusters, None),
            (tail_c, Some(lcn2)),
        ];
        let rec = self.next_rec();
        let fn_val = file_name_bytes(parent_rec, 1, name, 1, real_size, 0x220, SAMPLE_UNIX_TIME);
        self.dir_entries
            .entry(parent_rec)
            .or_default()
            .push((rec, 1, fn_val.clone()));
        let attrs = vec![
            attr_resident(0x10, "", 0, 0, &std_info_bytes(SAMPLE_UNIX_TIME, 0x220)),
            attr_resident(0x30, "", 0, 1, &fn_val),
            attr_non_resident(
                0x80,
                "",
                0x8000, // SPARSE
                2,
                0,
                total_c - 1,
                0,
                total_c * CLUSTER_SIZE as u64,
                real_size,
                &runs,
            ),
        ];
        self.write_mft_record(rec, 1, 0x0001, None, 250, &attrs);
        rec
    }

    /// Add an LZNT1-compressed file stored in one 16-cluster compression unit (compressed prefix + sparse tail).
    pub fn add_compressed_file(&mut self, parent_rec: u64, name: &str, plaintext: &[u8]) -> u64 {
        let compressed = lznt1_compress(plaintext);
        let comp_clusters = compressed.len().div_ceil(CLUSTER_SIZE).max(1) as u64;
        assert!(
            comp_clusters < 16,
            "test compressed unit must fit in < 16 clusters"
        );
        let lcn = self.alloc_clusters(comp_clusters as usize);
        let mut padded = compressed;
        padded.resize(comp_clusters as usize * CLUSTER_SIZE, 0);
        for i in 0..comp_clusters as usize {
            self.write_cluster(
                lcn + i as u64,
                &padded[i * CLUSTER_SIZE..(i + 1) * CLUSTER_SIZE],
            );
        }
        let sparse_tail = 16 - comp_clusters;
        let runs = vec![(comp_clusters, Some(lcn)), (sparse_tail, None)];
        let rec = self.next_rec();
        let fn_val = file_name_bytes(
            parent_rec,
            1,
            name,
            1,
            plaintext.len() as u64,
            0x820,
            SAMPLE_UNIX_TIME,
        );
        self.dir_entries
            .entry(parent_rec)
            .or_default()
            .push((rec, 1, fn_val.clone()));
        let attrs = vec![
            attr_resident(0x10, "", 0, 0, &std_info_bytes(SAMPLE_UNIX_TIME, 0x820)),
            attr_resident(0x30, "", 0, 1, &fn_val),
            attr_non_resident(
                0x80,
                "",
                0x0001, // COMPRESSED
                2,
                0,
                15,
                4, // 2^4 = 16 clusters per unit
                16 * CLUSTER_SIZE as u64,
                plaintext.len() as u64,
                &runs,
            ),
        ];
        self.write_mft_record(rec, 1, 0x0001, None, 260, &attrs);
        rec
    }

    /// Add a file that also has a named resident Alternate Data Stream (`name:stream_name`).
    pub fn add_file_with_ads(
        &mut self,
        parent_rec: u64,
        name: &str,
        main: &[u8],
        stream: &str,
        ads: &[u8],
    ) -> u64 {
        let rec = self.next_rec();
        let fn_val = file_name_bytes(
            parent_rec,
            1,
            name,
            1,
            main.len() as u64,
            0x20,
            SAMPLE_UNIX_TIME,
        );
        self.dir_entries
            .entry(parent_rec)
            .or_default()
            .push((rec, 1, fn_val.clone()));
        let attrs = vec![
            attr_resident(0x10, "", 0, 0, &std_info_bytes(SAMPLE_UNIX_TIME, 0x20)),
            attr_resident(0x30, "", 0, 1, &fn_val),
            attr_resident(0x80, "", 0, 2, main),
            attr_resident(0x80, stream, 0, 3, ads),
        ];
        self.write_mft_record(rec, 1, 0x0001, None, 270, &attrs);
        rec
    }

    /// Add a file whose `$DATA` spans two MFT records linked via `$ATTRIBUTE_LIST`.
    pub fn add_attr_list_file(
        &mut self,
        parent_rec: u64,
        name: &str,
        part1: &[u8],
        part2: &[u8],
    ) -> u64 {
        assert_eq!(part1.len(), CLUSTER_SIZE);
        assert_eq!(part2.len(), CLUSTER_SIZE);
        let lcn1 = self.alloc_clusters(1);
        let lcn2 = self.alloc_non_contiguous(1, 2);
        self.write_cluster(lcn1, part1);
        self.write_cluster(lcn2, part2);
        let base = self.next_rec();
        let ext = self.next_rec();
        let fn_val = file_name_bytes(
            parent_rec,
            1,
            name,
            1,
            (CLUSTER_SIZE * 2) as u64,
            0x20,
            SAMPLE_UNIX_TIME,
        );
        self.dir_entries
            .entry(parent_rec)
            .or_default()
            .push((base, 1, fn_val.clone()));
        let mut al = Vec::new();
        al.extend_from_slice(&attr_list_entry(0x10, "", 0, base, 1, 0));
        al.extend_from_slice(&attr_list_entry(0x30, "", 0, base, 1, 1));
        al.extend_from_slice(&attr_list_entry(0x80, "", 0, base, 1, 2));
        al.extend_from_slice(&attr_list_entry(0x80, "", 1, ext, 1, 3));
        let base_attrs = vec![
            attr_resident(0x10, "", 0, 0, &std_info_bytes(SAMPLE_UNIX_TIME, 0x20)),
            attr_resident(0x20, "", 0, 4, &al),
            attr_resident(0x30, "", 0, 1, &fn_val),
            attr_non_resident(
                0x80,
                "",
                0,
                2,
                0,
                0,
                0,
                (CLUSTER_SIZE * 2) as u64,
                (CLUSTER_SIZE * 2) as u64,
                &[(1, Some(lcn1))],
            ),
        ];
        let ext_attrs = vec![attr_non_resident(
            0x80,
            "",
            0,
            3,
            1,
            1,
            0,
            (CLUSTER_SIZE * 2) as u64,
            (CLUSTER_SIZE * 2) as u64,
            &[(1, Some(lcn2))],
        )];
        self.write_mft_record(base, 1, 0x0001, None, 280, &base_attrs);
        self.write_mft_record(ext, 1, 0x0001, Some((base, 1)), 280, &ext_attrs);
        base
    }

    /// Add an EFS-encrypted file (`FILE_ATTRIBUTE_ENCRYPTED` + `$LOGGED_UTILITY_STREAM "$EFS"`).
    pub fn add_efs_file(&mut self, parent_rec: u64, name: &str, ciphertext: &[u8]) -> u64 {
        let rec = self.next_rec();
        let fn_val = file_name_bytes(
            parent_rec,
            1,
            name,
            1,
            ciphertext.len() as u64,
            0x4020,
            SAMPLE_UNIX_TIME,
        );
        self.dir_entries
            .entry(parent_rec)
            .or_default()
            .push((rec, 1, fn_val.clone()));
        let attrs = vec![
            attr_resident(0x10, "", 0, 0, &std_info_bytes(SAMPLE_UNIX_TIME, 0x4020)),
            attr_resident(0x30, "", 0, 1, &fn_val),
            attr_resident(0x80, "", 0x4000, 2, ciphertext),
            attr_resident(0x100, "$EFS", 0, 3, b"fake-efs-metadata"),
        ];
        self.write_mft_record(rec, 1, 0x0001, None, 290, &attrs);
        rec
    }

    /// Add a deleted non-resident file with caller-supplied runs and optional `$UsnJrnl` deletion entry.
    #[allow(clippy::too_many_arguments)]
    pub fn add_deleted_non_resident(
        &mut self,
        parent_rec: u64,
        name: &str,
        size: u64,
        runs: &[(u64, Option<u64>)],
        logfile_seq: u64,
        usn_delete_time: Option<i64>,
        usn_v3: bool,
    ) -> u64 {
        let rec = self.next_rec();
        let seq = 3u16;
        let total_c: u64 = runs.iter().map(|(l, _)| *l).sum();
        let fn_val = file_name_bytes(parent_rec, 1, name, 1, size, 0x20, SAMPLE_UNIX_TIME);
        let attrs = vec![
            attr_resident(0x10, "", 0, 0, &std_info_bytes(SAMPLE_UNIX_TIME, 0x20)),
            attr_resident(0x30, "", 0, 1, &fn_val),
            attr_non_resident(
                0x80,
                "",
                0,
                2,
                0,
                total_c.saturating_sub(1),
                0,
                total_c * CLUSTER_SIZE as u64,
                size,
                runs,
            ),
        ];
        self.write_mft_record(rec, seq, 0x0000, None, logfile_seq, &attrs);
        if let Some(ts) = usn_delete_time {
            let usn = (self.usn_records.len() as u64 + 1) * 128;
            let entry = if usn_v3 {
                usn_record_v3(rec, seq, parent_rec, 1, usn, ts, 0x0000_0200, name)
            } else {
                usn_record_v2(rec, seq, parent_rec, 1, usn, ts, 0x0000_0200, name)
            };
            self.usn_records.push(entry);
        }
        rec
    }

    /// Add a deleted resident file (optionally with an ADS stream and/or `$UsnJrnl` deletion record).
    pub fn add_deleted_resident(
        &mut self,
        parent_rec: u64,
        name: &str,
        data: &[u8],
        ads: Option<(&str, &[u8])>,
        usn_delete_time: Option<i64>,
    ) -> u64 {
        let rec = self.next_rec();
        let seq = 2u16;
        let fn_val = file_name_bytes(
            parent_rec,
            1,
            name,
            1,
            data.len() as u64,
            0x20,
            SAMPLE_UNIX_TIME,
        );
        let mut attrs = vec![
            attr_resident(0x10, "", 0, 0, &std_info_bytes(SAMPLE_UNIX_TIME, 0x20)),
            attr_resident(0x30, "", 0, 1, &fn_val),
            attr_resident(0x80, "", 0, 2, data),
        ];
        if let Some((sname, sdata)) = ads {
            attrs.push(attr_resident(0x80, sname, 0, 3, sdata));
        }
        self.write_mft_record(rec, seq, 0x0000, None, 310, &attrs);
        if let Some(ts) = usn_delete_time {
            let usn = (self.usn_records.len() as u64 + 1) * 128;
            self.usn_records.push(usn_record_v2(
                rec,
                seq,
                parent_rec,
                1,
                usn,
                ts,
                0x0000_0200,
                name,
            ));
        }
        rec
    }

    /// Finalize system metadata (`$MFT`, `$MFTMirr`, `$LogFile`, `$Volume`, root `.`, `$Bitmap`,
    /// `$Extend`, `$UsnJrnl`, primary + backup boot sector) and return the image bytes.
    pub fn finish(mut self) -> Vec<u8> {
        // 1. Write $UsnJrnl (record 12) if any USN records exist.
        if !self.usn_records.is_empty() {
            let mut j_data = Vec::new();
            for r in &self.usn_records {
                j_data.extend_from_slice(r);
            }
            let j_clusters = j_data.len().div_ceil(CLUSTER_SIZE).max(1);
            let j_lcn = self.alloc_clusters(j_clusters);
            let mut padded = j_data.clone();
            padded.resize(j_clusters * CLUSTER_SIZE, 0);
            for i in 0..j_clusters {
                self.write_cluster(
                    j_lcn + i as u64,
                    &padded[i * CLUSTER_SIZE..(i + 1) * CLUSTER_SIZE],
                );
            }
            let sparse_c = self.usn_sparse_prefix_clusters;
            let total_c = sparse_c + j_clusters as u64;
            let total_len = (sparse_c * CLUSTER_SIZE as u64) + j_data.len() as u64;
            let fn_val = file_name_bytes(11, 1, "$UsnJrnl", 1, total_len, 0x06, SAMPLE_UNIX_TIME);
            self.dir_entries
                .entry(11)
                .or_default()
                .push((12, 1, fn_val.clone()));
            let attrs = vec![
                attr_resident(0x10, "", 0, 0, &std_info_bytes(SAMPLE_UNIX_TIME, 0x06)),
                attr_resident(0x30, "", 0, 1, &fn_val),
                attr_non_resident(
                    0x80,
                    "$J",
                    0x8000,
                    2,
                    0,
                    total_c - 1,
                    0,
                    total_c * CLUSTER_SIZE as u64,
                    total_len,
                    &[(sparse_c, None), (j_clusters as u64, Some(j_lcn))],
                ),
            ];
            self.write_mft_record(12, 1, 0x0001, None, 100, &attrs);
        }

        // 2. Write $LogFile (record 2).
        let log_clusters = self.logfile_bytes.len().div_ceil(CLUSTER_SIZE).max(1);
        let log_lcn = self.alloc_clusters(log_clusters);
        let mut log_pad = self.logfile_bytes.clone();
        log_pad.resize(log_clusters * CLUSTER_SIZE, 0);
        for i in 0..log_clusters {
            self.write_cluster(
                log_lcn + i as u64,
                &log_pad[i * CLUSTER_SIZE..(i + 1) * CLUSTER_SIZE],
            );
        }
        let log_attrs = vec![
            attr_resident(0x10, "", 0, 0, &std_info_bytes(SAMPLE_UNIX_TIME, 0x06)),
            attr_resident(
                0x30,
                "",
                0,
                1,
                &file_name_bytes(
                    5,
                    5,
                    "$LogFile",
                    1,
                    self.logfile_bytes.len() as u64,
                    0x06,
                    SAMPLE_UNIX_TIME,
                ),
            ),
            attr_non_resident(
                0x80,
                "",
                0,
                2,
                0,
                log_clusters as u64 - 1,
                0,
                (log_clusters * CLUSTER_SIZE) as u64,
                self.logfile_bytes.len() as u64,
                &[(log_clusters as u64, Some(log_lcn))],
            ),
        ];
        self.write_mft_record(2, 2, 0x0001, None, 100, &log_attrs);

        // 3. Write $Volume (record 3).
        let mut vinfo = vec![0u8; 12];
        vinfo[8] = 3; // NTFS 3.1
        vinfo[9] = 1;
        if self.dirty {
            vinfo[10..12].copy_from_slice(&1u16.to_le_bytes());
        }
        let vol_attrs = vec![
            attr_resident(0x10, "", 0, 0, &std_info_bytes(SAMPLE_UNIX_TIME, 0x06)),
            attr_resident(0x60, "", 0, 1, &utf16le(&self.label)),
            attr_resident(0x70, "", 0, 2, &vinfo),
        ];
        self.write_mft_record(3, 3, 0x0001, None, 100, &vol_attrs);

        // 4. Write all directories (root 5, $Extend 11, and user directories).
        let dir_ids: Vec<u64> = self.dir_entries.keys().copied().collect();
        for dir_id in dir_ids {
            let children = self.dir_entries.get(&dir_id).cloned().unwrap_or_default();
            let indx_extra = self.dir_indx.get(&dir_id).cloned().unwrap_or_default();
            let mut root_entries = Vec::new();
            for (crec, cseq, fn_val) in children {
                root_entries.push(index_entry(crec, cseq, &fn_val, None));
            }
            let has_indx = !indx_extra.is_empty();
            root_entries.push(index_last_entry(has_indx.then_some(0)));
            let ir_val = index_root_bytes(&root_entries, has_indx);
            // Keep existing $STANDARD_INFORMATION and $FILE_NAME for user directories by preserving attributes when possible.
            let mut attrs = if dir_id == 5 {
                vec![
                    attr_resident(0x10, "", 0, 0, &std_info_bytes(SAMPLE_UNIX_TIME, 0x10)),
                    attr_resident(
                        0x30,
                        "",
                        0,
                        1,
                        &file_name_bytes(5, 5, ".", 1, 0, 0x10, SAMPLE_UNIX_TIME),
                    ),
                ]
            } else if dir_id == 11 {
                vec![
                    attr_resident(0x10, "", 0, 0, &std_info_bytes(SAMPLE_UNIX_TIME, 0x16)),
                    attr_resident(
                        0x30,
                        "",
                        0,
                        1,
                        &file_name_bytes(5, 5, "$Extend", 1, 0, 0x16, SAMPLE_UNIX_TIME),
                    ),
                ]
            } else {
                // Read back existing FN attribute from previously written stub record.
                let off = self.mft_record_offset(dir_id);
                let mut existing = self.img[off..off + MFT_REC_SIZE].to_vec();
                let usa_off = u16::from_le_bytes([existing[4], existing[5]]) as usize;
                let usa_cnt = u16::from_le_bytes([existing[6], existing[7]]) as usize;
                for i in 0..usa_cnt - 1 {
                    let slot = usa_off + (i + 1) * 2;
                    let tail = (i + 1) * 512 - 2;
                    let orig = [existing[slot], existing[slot + 1]];
                    existing[tail..tail + 2].copy_from_slice(&orig);
                }
                let mut kept = Vec::new();
                let mut pos = u16::from_le_bytes([existing[0x14], existing[0x15]]) as usize;
                while pos + 8 <= existing.len() {
                    let atype = u32::from_le_bytes(existing[pos..pos + 4].try_into().unwrap());
                    if atype == 0xFFFF_FFFF {
                        break;
                    }
                    let alen =
                        u32::from_le_bytes(existing[pos + 4..pos + 8].try_into().unwrap()) as usize;
                    if atype == 0x10 || atype == 0x30 {
                        kept.push(existing[pos..pos + alen].to_vec());
                    }
                    pos += alen;
                }
                kept
            };
            attrs.push(attr_resident(0x90, "$I30", 0, 2, &ir_val));
            if has_indx {
                let mut entries = indx_extra;
                entries.push(index_last_entry(None));
                let blk = indx_block(0, &entries, 0x0042);
                let lcn = self.alloc_clusters(1);
                self.write_cluster(lcn, &blk);
                attrs.push(attr_non_resident(
                    0xA0,
                    "$I30",
                    0,
                    3,
                    0,
                    0,
                    0,
                    CLUSTER_SIZE as u64,
                    CLUSTER_SIZE as u64,
                    &[(1, Some(lcn))],
                ));
            }
            let seq = if dir_id == 5 { 5 } else { 1 };
            self.write_mft_record(dir_id, seq, 0x0003, None, 100, &attrs);
        }

        // 5. Write $Bitmap (record 6) after all allocations are done.
        let bm_lcn = self.alloc_clusters(1);
        let bm_bytes = self.bitmap.clone();
        self.write_cluster(bm_lcn, &bm_bytes);
        let bm_attrs = vec![
            attr_resident(0x10, "", 0, 0, &std_info_bytes(SAMPLE_UNIX_TIME, 0x06)),
            attr_resident(
                0x30,
                "",
                0,
                1,
                &file_name_bytes(
                    5,
                    5,
                    "$Bitmap",
                    1,
                    bm_bytes.len() as u64,
                    0x06,
                    SAMPLE_UNIX_TIME,
                ),
            ),
            attr_non_resident(
                0x80,
                "",
                0,
                2,
                0,
                0,
                0,
                CLUSTER_SIZE as u64,
                bm_bytes.len() as u64,
                &[(1, Some(bm_lcn))],
            ),
        ];
        self.write_mft_record(6, 6, 0x0001, None, 100, &bm_attrs);

        // 6. Write $MFT (record 0) and $MFTMirr (record 1).
        let mft_bytes = (self.mft_records * MFT_REC_SIZE) as u64;
        let mft_clusters: u64 = self.mft_runs.iter().map(|(l, _)| *l).sum();
        let mft_attrs = vec![
            attr_resident(0x10, "", 0, 0, &std_info_bytes(SAMPLE_UNIX_TIME, 0x06)),
            attr_resident(
                0x30,
                "",
                0,
                1,
                &file_name_bytes(5, 5, "$MFT", 1, mft_bytes, 0x06, SAMPLE_UNIX_TIME),
            ),
            attr_non_resident(
                0x80,
                "",
                0,
                2,
                0,
                mft_clusters - 1,
                0,
                mft_bytes,
                mft_bytes,
                &self.mft_runs,
            ),
        ];
        self.write_mft_record(0, 1, 0x0001, None, 100, &mft_attrs);
        let mirr_attrs = vec![
            attr_resident(0x10, "", 0, 0, &std_info_bytes(SAMPLE_UNIX_TIME, 0x06)),
            attr_resident(
                0x30,
                "",
                0,
                1,
                &file_name_bytes(
                    5,
                    5,
                    "$MFTMirr",
                    1,
                    (4 * MFT_REC_SIZE) as u64,
                    0x06,
                    SAMPLE_UNIX_TIME,
                ),
            ),
            attr_non_resident(
                0x80,
                "",
                0,
                2,
                0,
                0,
                0,
                CLUSTER_SIZE as u64,
                (4 * MFT_REC_SIZE) as u64,
                &[(1, Some(MFT_MIRR_START_LCN))],
            ),
        ];
        self.write_mft_record(1, 1, 0x0001, None, 100, &mirr_attrs);

        // Copy first 4 MFT records into $MFTMirr.
        if !self.mft_mirror_stale {
            for r in 0..4u64 {
                let src_off = self.mft_record_offset(r);
                let dst_off =
                    MFT_MIRR_START_LCN as usize * CLUSTER_SIZE + r as usize * MFT_REC_SIZE;
                let copy = self.img[src_off..src_off + MFT_REC_SIZE].to_vec();
                self.img[dst_off..dst_off + MFT_REC_SIZE].copy_from_slice(&copy);
            }
        }

        // 7. Write primary boot sector (sector 0) and backup boot sector (last sector).
        let mut boot = vec![0u8; SECTOR_SIZE];
        boot[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
        boot[3..11].copy_from_slice(b"NTFS    ");
        boot[0x0B..0x0D].copy_from_slice(&(SECTOR_SIZE as u16).to_le_bytes());
        boot[0x0D] = SECTORS_PER_CLUSTER as u8;
        boot[0x15] = 0xF8;
        let total_sectors = (self.clusters as u64) * u64::from(SECTORS_PER_CLUSTER) - 1;
        boot[0x28..0x30].copy_from_slice(&total_sectors.to_le_bytes());
        boot[0x30..0x38].copy_from_slice(&MFT_START_LCN.to_le_bytes());
        boot[0x38..0x40].copy_from_slice(&MFT_MIRR_START_LCN.to_le_bytes());
        boot[0x40] = (-10i8) as u8; // 1024-byte MFT record
        boot[0x44] = 1; // 1 cluster = 4096-byte INDX buffer
        boot[0x48..0x50].copy_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
        boot[0x1FE..0x200].copy_from_slice(&0xAA55u16.to_le_bytes());
        self.img[0..SECTOR_SIZE].copy_from_slice(&boot);
        let backup_off = self.img.len() - SECTOR_SIZE;
        self.img[backup_off..backup_off + SECTOR_SIZE].copy_from_slice(&boot);
        self.img
    }
}

/// Wrap a raw NTFS volume image in an MBR partition table (partition 1 at LBA 2048, type `0x07`).
pub fn wrap_mbr(ntfs: &[u8]) -> Vec<u8> {
    let start_lba = 2048usize;
    let start_byte = start_lba * SECTOR_SIZE;
    let part_sectors = ntfs.len() / SECTOR_SIZE;
    let mut disk = vec![0u8; start_byte + ntfs.len()];
    let e = 446;
    disk[e + 4] = 0x07; // NTFS
    disk[e + 8..e + 12].copy_from_slice(&(start_lba as u32).to_le_bytes());
    disk[e + 12..e + 16].copy_from_slice(&(part_sectors as u32).to_le_bytes());
    disk[510] = 0x55;
    disk[511] = 0xAA;
    disk[start_byte..start_byte + ntfs.len()].copy_from_slice(ntfs);
    disk
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                0xEDB8_8320 ^ (crc >> 1)
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Wrap a raw NTFS volume image in a minimal valid GPT disk (primary + backup headers, LBA 2048).
pub fn wrap_gpt(ntfs: &[u8]) -> Vec<u8> {
    let part_sectors = (ntfs.len() / SECTOR_SIZE) as u64;
    let first_lba = 2048u64;
    let last_lba = first_lba + part_sectors - 1;
    let total_lbas = last_lba + 34; // 32 entry sectors + 1 backup header
    let mut disk = vec![0u8; total_lbas as usize * SECTOR_SIZE];

    // Protective MBR at LBA 0.
    disk[446 + 4] = 0xEE;
    disk[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    disk[446 + 12..446 + 16].copy_from_slice(&((total_lbas - 1) as u32).to_le_bytes());
    disk[510] = 0x55;
    disk[511] = 0xAA;

    // Partition entry array (128 entries x 128 bytes = 16 KiB).
    let mut entries = vec![0u8; 128 * 128];
    // Microsoft Basic Data partition type GUID: EBD0A0A2-B9E5-4433-87C0-68B6B72699C7
    entries[0..16].copy_from_slice(&[
        0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99,
        0xC7,
    ]);
    entries[16..32].copy_from_slice(&[1; 16]);
    entries[32..40].copy_from_slice(&first_lba.to_le_bytes());
    entries[40..48].copy_from_slice(&last_lba.to_le_bytes());
    let name_u16 = utf16le("Basic data");
    entries[56..56 + name_u16.len()].copy_from_slice(&name_u16);
    let entries_crc = crc32_ieee(&entries);

    let pri_entries_lba = 2u64;
    let bak_entries_lba = total_lbas - 33;
    disk[pri_entries_lba as usize * SECTOR_SIZE
        ..pri_entries_lba as usize * SECTOR_SIZE + entries.len()]
        .copy_from_slice(&entries);
    disk[bak_entries_lba as usize * SECTOR_SIZE
        ..bak_entries_lba as usize * SECTOR_SIZE + entries.len()]
        .copy_from_slice(&entries);

    let write_hdr = |disk: &mut [u8], my_lba: u64, alt_lba: u64, ent_lba: u64| {
        let mut h = vec![0u8; 92];
        h[0..8].copy_from_slice(b"EFI PART");
        h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        h[12..16].copy_from_slice(&92u32.to_le_bytes());
        h[24..32].copy_from_slice(&my_lba.to_le_bytes());
        h[32..40].copy_from_slice(&alt_lba.to_le_bytes());
        h[40..48].copy_from_slice(&34u64.to_le_bytes());
        h[48..56].copy_from_slice(&(total_lbas - 34).to_le_bytes());
        h[56..72].copy_from_slice(&[2; 16]);
        h[72..80].copy_from_slice(&ent_lba.to_le_bytes());
        h[80..84].copy_from_slice(&128u32.to_le_bytes());
        h[84..88].copy_from_slice(&128u32.to_le_bytes());
        h[88..92].copy_from_slice(&entries_crc.to_le_bytes());
        let crc = crc32_ieee(&h);
        h[16..20].copy_from_slice(&crc.to_le_bytes());
        let off = my_lba as usize * SECTOR_SIZE;
        disk[off..off + 92].copy_from_slice(&h);
    };
    write_hdr(&mut disk, 1, total_lbas - 1, pri_entries_lba);
    write_hdr(&mut disk, total_lbas - 1, 1, bak_entries_lba);

    let start = first_lba as usize * SECTOR_SIZE;
    disk[start..start + ntfs.len()].copy_from_slice(ntfs);
    disk
}

/// Build a minimal BitLocker header (`"-FVE-FS-"`).
pub fn bitlocker_image() -> Vec<u8> {
    let mut b = vec![0u8; 64 * 1024];
    b[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
    b[3..11].copy_from_slice(b"-FVE-FS-");
    b[0x1FE..0x200].copy_from_slice(&0xAA55u16.to_le_bytes());
    b
}
