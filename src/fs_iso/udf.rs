//! Read-only ECMA-167 / OSTA UDF 2.60 volume parser.
//!
//! Supports Extended Area (`BEA01`/`NSR02`/`NSR03`/`TEA01`), Anchor Volume Descriptor
//! Pointer (LBA 256), Primary/Partition/Logical Volume Descriptors, File Set Descriptor,
//! File Entry (tag 261) & Extended File Entry (tag 266), Short & Long Allocation
//! Descriptors, inline files, and OSTA CS0 / dstring decoding. Zero GPL source.

use super::{LiveEntry, Media, calendar_to_unix, invalid, read_vec, sanitize_component};
use crate::{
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
use std::{collections::BTreeSet, io::Write};

const MAX_DIR_DEPTH: usize = 64;
const MAX_FILES: usize = 65_536;
const MAX_DIR_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug)]
struct ExtentAd {
    len: u32,
    loc: u32,
}

#[derive(Clone, Copy, Debug)]
struct LongAd {
    len_bytes: u32,
    extent_type: u8,
    lb_num: u32,
}

#[derive(Clone, Debug)]
enum UdfAlloc {
    Inline(Vec<u8>),
    Extents(Vec<UdfExtent>),
}

#[derive(Clone, Debug)]
struct UdfExtent {
    phys_offset: u64,
    byte_len: u64,
    sparse: bool,
}

#[derive(Clone, Debug)]
struct UdfFile {
    path: String,
    name: String,
    icb_lba: u32,
    size: u64,
    mode: u16,
    uid: u32,
    gid: u32,
    atime: i64,
    mtime: i64,
    ctime: i64,
    crtime: i64,
    alloc: UdfAlloc,
}

#[derive(Clone, Debug)]
pub(crate) struct UdfVolume {
    pub label: Option<String>,
    pub block_size: u32,
    pub part_start: u32,
    pub part_len: u32,
    pub nsr_version: String,
    pub warnings: Vec<String>,
    pub check_issues: Vec<(String, String, String)>,
    files: Vec<UdfFile>,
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

/// ECMA-167 descriptor tag checksum (sum of bytes 0..4 and 5..16 mod 256).
pub(crate) fn tag_checksum_ok(tag: &[u8]) -> bool {
    if tag.len() < 16 {
        return false;
    }
    let mut sum = 0u8;
    for &b in &tag[0..4] {
        sum = sum.wrapping_add(b);
    }
    for &b in &tag[5..16] {
        sum = sum.wrapping_add(b);
    }
    sum == tag[4]
}

/// ECMA-167 CRC-ITU-T (XMODEM, polynomial 0x1021, init 0).
pub(crate) fn crc_itu_t(data: &[u8]) -> u16 {
    let mut crc = 0u16;
    for &b in data {
        crc ^= u16::from(b) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

fn verify_tag(buf: &[u8]) -> (Option<u16>, bool) {
    if buf.len() < 16 {
        return (None, false);
    }
    let tag_id = le16(buf, 0);
    let csum_ok = tag_checksum_ok(&buf[0..16]);
    let crc_stored = le16(buf, 8).unwrap_or(0);
    let crc_len = usize::from(le16(buf, 10).unwrap_or(0));
    let crc_ok = if crc_len == 0 {
        true
    } else if 16 + crc_len <= buf.len() {
        crc_itu_t(&buf[16..16 + crc_len]) == crc_stored
    } else {
        false
    };
    (tag_id, csum_ok && crc_ok)
}

fn parse_long_ad(b: &[u8]) -> Option<LongAd> {
    let raw_len = le32(b, 0)?;
    Some(LongAd {
        len_bytes: raw_len & 0x3FFF_FFFF,
        extent_type: (raw_len >> 30) as u8,
        lb_num: le32(b, 4)?,
    })
}

fn decode_cs0(raw: &[u8]) -> String {
    let Some(&cid) = raw.first() else {
        return String::new();
    };
    let body = &raw[1..];
    match cid {
        8 => body.iter().map(|&b| char::from(b)).collect(),
        16 => {
            let units: Vec<u16> = body
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        }
        _ => String::from_utf8_lossy(body).into_owned(),
    }
}

fn decode_dstring(raw: &[u8]) -> String {
    let Some(&n) = raw.last() else {
        return String::new();
    };
    let len = usize::from(n);
    if len == 0 || len >= raw.len() {
        return String::new();
    }
    decode_cs0(&raw[..len])
}

fn parse_timestamp(b: &[u8]) -> i64 {
    if b.len() < 12 {
        return 0;
    }
    let type_tz = le16(b, 0).unwrap_or(0);
    let raw_tz = (type_tz & 0x0FFF) as i16;
    // Sign-extend 12-bit signed offset in minutes.
    let tz_min = if (raw_tz & 0x0800) != 0 {
        i32::from(raw_tz | !0x0FFF)
    } else {
        i32::from(raw_tz)
    };
    let tz_min = if (-1440..=1440).contains(&tz_min) {
        tz_min
    } else {
        0
    };
    let year = i64::from(le16(b, 2).unwrap_or(0) as i16);
    calendar_to_unix(
        year,
        u32::from(b[4]),
        u32::from(b[5]),
        u32::from(b[6]),
        u32::from(b[7]),
        u32::from(b[8]),
        tz_min,
    )
}

struct ParsedFe {
    file_type: u8,
    uid: u32,
    gid: u32,
    mode: u16,
    info_len: u64,
    atime: i64,
    mtime: i64,
    ctime: i64,
    crtime: i64,
    alloc: UdfAlloc,
}

fn parse_fe_or_efe(
    buf: &[u8],
    part_start: u32,
    bs: u64,
    location: &str,
    issues: &mut Vec<(String, String, String)>,
) -> Option<ParsedFe> {
    let (tag_id, tag_ok) = verify_tag(buf);
    let tag_id = tag_id?;
    if !tag_ok {
        issues.push((
            "UDF_TAG_CHECKSUM_BAD".into(),
            location.to_owned(),
            format!("File Entry tag {tag_id} failed checksum/CRC verification."),
        ));
    }
    if tag_id != 261 && tag_id != 266 {
        return None;
    }
    let file_type = *buf.get(16 + 11)?;
    let icb_flags = le16(buf, 16 + 18)?;
    let alloc_type = icb_flags & 0x07;
    let uid = le32(buf, 36).unwrap_or(0);
    let gid = le32(buf, 40).unwrap_or(0);
    let perms = le32(buf, 44).unwrap_or(0o0444);
    let mode = if file_type == 4 {
        0o04_0000 | (perms as u16 & 0o0777)
    } else if file_type == 12 {
        0o12_0000 | (perms as u16 & 0o0777)
    } else {
        0o10_0000 | (perms as u16 & 0o0777)
    };
    let info_len = le64(buf, 56)?;
    let (atime, mtime, ctime, crtime, ad_off, ad_len) = if tag_id == 261 {
        if buf.len() < 176 {
            return None;
        }
        let at = parse_timestamp(&buf[72..84]);
        let mt = parse_timestamp(&buf[84..96]);
        let ct = parse_timestamp(&buf[96..108]);
        let lea = le32(buf, 168)? as usize;
        let lad = le32(buf, 172)? as usize;
        (at, mt, ct, mt, 176usize.checked_add(lea)?, lad)
    } else {
        if buf.len() < 216 {
            return None;
        }
        let at = parse_timestamp(&buf[80..92]);
        let mt = parse_timestamp(&buf[92..104]);
        let crt = parse_timestamp(&buf[104..116]);
        let ct = parse_timestamp(&buf[116..128]);
        let lea = le32(buf, 208)? as usize;
        let lad = le32(buf, 212)? as usize;
        (at, mt, ct, crt, 216usize.checked_add(lea)?, lad)
    };
    let ad_end = ad_off.checked_add(ad_len).filter(|&e| e <= buf.len())?;
    let ad_bytes = &buf[ad_off..ad_end];
    let alloc = match alloc_type {
        3 => UdfAlloc::Inline(ad_bytes.to_vec()),
        0 => {
            let mut exts = Vec::new();
            for chunk in ad_bytes.as_chunks::<8>().0 {
                let raw_len = le32(chunk, 0)?;
                let len = raw_len & 0x3FFF_FFFF;
                let etype = (raw_len >> 30) as u8;
                let pos = le32(chunk, 4)?;
                if etype == 3 || len == 0 {
                    continue;
                }
                let phys = u64::from(part_start)
                    .saturating_add(u64::from(pos))
                    .saturating_mul(bs);
                exts.push(UdfExtent {
                    phys_offset: phys,
                    byte_len: u64::from(len),
                    sparse: etype == 1 || etype == 2,
                });
            }
            UdfAlloc::Extents(exts)
        }
        1 => {
            let mut exts = Vec::new();
            for chunk in ad_bytes.as_chunks::<16>().0 {
                let Some(ad) = parse_long_ad(chunk) else {
                    break;
                };
                if ad.extent_type == 3 || ad.len_bytes == 0 {
                    continue;
                }
                let phys = u64::from(part_start)
                    .saturating_add(u64::from(ad.lb_num))
                    .saturating_mul(bs);
                exts.push(UdfExtent {
                    phys_offset: phys,
                    byte_len: u64::from(ad.len_bytes),
                    sparse: ad.extent_type == 1 || ad.extent_type == 2,
                });
            }
            UdfAlloc::Extents(exts)
        }
        _ => return None,
    };
    Some(ParsedFe {
        file_type,
        uid,
        gid,
        mode,
        info_len,
        atime,
        mtime,
        ctime,
        crtime,
        alloc,
    })
}

fn read_alloc_bytes(media: &mut impl Media, alloc: &UdfAlloc, max_bytes: u64) -> Result<Vec<u8>> {
    match alloc {
        UdfAlloc::Inline(data) => Ok(data[..data.len().min(max_bytes as usize)].to_vec()),
        UdfAlloc::Extents(exts) => {
            let mut out = Vec::new();
            for ext in exts {
                if out.len() as u64 >= max_bytes {
                    break;
                }
                let want = ext.byte_len.min(max_bytes - out.len() as u64);
                if ext.sparse {
                    out.resize(out.len() + want as usize, 0);
                } else {
                    let chunk = read_vec(media, ext.phys_offset, want, max_bytes)?;
                    out.extend_from_slice(&chunk);
                }
            }
            Ok(out)
        }
    }
}

impl UdfVolume {
    pub(crate) fn open(media: &mut impl Media, _progress: &Progress) -> Result<Self> {
        let mut warnings = Vec::new();
        let mut check_issues = Vec::new();

        // Check Volume Recognition Sequence (Extended Area).
        let mut nsr_version = String::new();
        for i in 0..16u64 {
            let off = 32768 + i * 2048;
            if off + 2048 > media.len() {
                break;
            }
            let Ok(sec) = read_vec(media, off, 2048, 2048) else {
                break;
            };
            match &sec[1..6] {
                b"NSR02" => nsr_version = "NSR02".into(),
                b"NSR03" => nsr_version = "NSR03".into(),
                b"TEA01" => break,
                _ => {}
            }
        }
        if nsr_version.is_empty() {
            return Err(invalid(
                "UDF Volume Recognition Sequence missing NSR02/NSR03",
            ));
        }

        // Locate AVDP at LBA 256 (trying 2048, 512, 4096 B sectors).
        let mut avdp = None;
        let mut sector_size = 2048u32;
        for bs in [2048u64, 512, 4096] {
            let at = 256 * bs;
            if at + bs > media.len() {
                continue;
            }
            if let Ok(buf) = read_vec(media, at, bs, bs) {
                let (tag_id, ok) = verify_tag(&buf);
                if tag_id == Some(2) {
                    if !ok {
                        check_issues.push((
                            "UDF_TAG_CHECKSUM_BAD".into(),
                            format!("AVDP (offset {at})"),
                            "Anchor Volume Descriptor Pointer failed checksum/CRC verification."
                                .into(),
                        ));
                    }
                    let main = ExtentAd {
                        len: le32(&buf, 16).unwrap_or(0),
                        loc: le32(&buf, 20).unwrap_or(0),
                    };
                    let reserve = ExtentAd {
                        len: le32(&buf, 24).unwrap_or(0),
                        loc: le32(&buf, 28).unwrap_or(0),
                    };
                    sector_size = bs as u32;
                    avdp = Some((main, reserve));
                    break;
                }
            }
        }
        let Some((main_vds, reserve_vds)) = avdp else {
            return Err(invalid(
                "UDF Anchor Volume Descriptor Pointer (tag 2) missing",
            ));
        };

        let mut label = None;
        let mut part_start = None;
        let mut part_len = 0u32;
        let mut block_size = sector_size;
        let mut fsd_ad: Option<LongAd> = None;

        for (vds_name, vds) in [("main VDS", main_vds), ("reserve VDS", reserve_vds)] {
            if vds.len == 0 || vds.loc == 0 {
                continue;
            }
            let bs = u64::from(sector_size);
            let count = (u64::from(vds.len) / bs).min(64);
            for i in 0..count {
                let at = (u64::from(vds.loc) + i).saturating_mul(bs);
                let Ok(buf) = read_vec(media, at, bs, bs) else {
                    continue;
                };
                let (tag_id, ok) = verify_tag(&buf);
                let Some(tid) = tag_id else {
                    continue;
                };
                if tid == 0 {
                    continue;
                }
                if !ok {
                    check_issues.push((
                        "UDF_TAG_CHECKSUM_BAD".into(),
                        format!("{vds_name} sector {} (tag {tid})", vds.loc as u64 + i),
                        format!("UDF descriptor tag {tid} failed checksum/CRC verification."),
                    ));
                }
                match tid {
                    1 if buf.len() >= 56 && label.is_none() => {
                        let s = decode_dstring(&buf[24..56]).trim().to_owned();
                        if !s.is_empty() {
                            label = Some(s);
                        }
                    }
                    5 if buf.len() >= 196 && part_start.is_none() => {
                        part_start = le32(&buf, 188);
                        part_len = le32(&buf, 192).unwrap_or(0);
                    }
                    6 if buf.len() >= 264 => {
                        let lvid = decode_dstring(&buf[84..212]).trim().to_owned();
                        if !lvid.is_empty() {
                            label = Some(lvid);
                        }
                        if let Some(lbs) = le32(&buf, 212)
                            && matches!(lbs, 512 | 1024 | 2048 | 4096)
                        {
                            block_size = lbs;
                        }
                        fsd_ad = parse_long_ad(&buf[248..264]);
                    }
                    8 => break,
                    _ => {}
                }
            }
            if part_start.is_some() && fsd_ad.is_some() {
                break;
            }
        }

        let Some(part_start) = part_start else {
            return Err(invalid("UDF Partition Descriptor (tag 5) missing"));
        };
        let Some(fsd_ad) = fsd_ad else {
            return Err(invalid("UDF Logical Volume Descriptor missing FSD pointer"));
        };
        let bs = u64::from(block_size);
        let fsd_off = u64::from(part_start)
            .saturating_add(u64::from(fsd_ad.lb_num))
            .saturating_mul(bs);
        let fsd_buf = read_vec(media, fsd_off, bs, bs)?;
        let (fsd_tag, fsd_ok) = verify_tag(&fsd_buf);
        if fsd_tag != Some(256) {
            return Err(invalid("UDF File Set Descriptor (tag 256) missing"));
        }
        if !fsd_ok {
            check_issues.push((
                "UDF_TAG_CHECKSUM_BAD".into(),
                format!("FSD (offset {fsd_off})"),
                "UDF File Set Descriptor failed checksum/CRC verification.".into(),
            ));
        }
        let Some(root_icb) = parse_long_ad(&fsd_buf[400..416]) else {
            return Err(invalid("UDF FSD missing root directory ICB"));
        };

        let mut files = Vec::new();
        let mut visited_dirs = BTreeSet::new();
        let mut stack = vec![(root_icb.lb_num, String::from("/"), 0usize)];
        while let Some((dir_lba, dir_path, depth)) = stack.pop() {
            if depth > MAX_DIR_DEPTH || files.len() >= MAX_FILES || !visited_dirs.insert(dir_lba) {
                continue;
            }
            let fe_off = u64::from(part_start)
                .saturating_add(u64::from(dir_lba))
                .saturating_mul(bs);
            let Ok(fe_buf) = read_vec(media, fe_off, bs, bs) else {
                check_issues.push((
                    "UDF_FE_UNREADABLE".into(),
                    format!("dir ICB LBA {dir_lba}"),
                    "Directory File Entry could not be read.".into(),
                ));
                continue;
            };
            let Some(dir_fe) = parse_fe_or_efe(
                &fe_buf,
                part_start,
                bs,
                &format!("dir '{dir_path}' ICB LBA {dir_lba}"),
                &mut check_issues,
            ) else {
                continue;
            };
            let Ok(dir_data) =
                read_alloc_bytes(media, &dir_fe.alloc, dir_fe.info_len.min(MAX_DIR_BYTES))
            else {
                continue;
            };
            let mut pos = 0usize;
            while pos + 38 <= dir_data.len() {
                let (fid_tag, fid_ok) = verify_tag(&dir_data[pos..]);
                if fid_tag != Some(257) {
                    break;
                }
                if !fid_ok {
                    check_issues.push((
                        "UDF_TAG_CHECKSUM_BAD".into(),
                        format!("{dir_path}+{pos}"),
                        "UDF File Identifier Descriptor failed checksum/CRC verification.".into(),
                    ));
                }
                let chars = dir_data[pos + 18];
                let l_fi = usize::from(dir_data[pos + 19]);
                let Some(child_icb) = parse_long_ad(&dir_data[pos + 20..pos + 36]) else {
                    break;
                };
                let l_iu = usize::from(le16(&dir_data, pos + 36).unwrap_or(0));
                let raw_rec_len = 38usize.saturating_add(l_iu).saturating_add(l_fi);
                let padded = (raw_rec_len + 3) & !3;
                if pos + raw_rec_len > dir_data.len() {
                    break;
                }
                let name_start = pos + 38 + l_iu;
                let name_raw = &dir_data[name_start..name_start + l_fi];
                pos += padded;

                // Skip deleted (bit 2) and parent (bit 3) entries.
                if (chars & 0x0C) != 0 {
                    continue;
                }
                let clean = sanitize_component(&decode_cs0(name_raw));
                let child_path = if dir_path == "/" {
                    format!("/{clean}")
                } else {
                    format!("{dir_path}/{clean}")
                };
                if (chars & 0x02) != 0 {
                    stack.push((child_icb.lb_num, child_path, depth + 1));
                } else {
                    let cfe_off = u64::from(part_start)
                        .saturating_add(u64::from(child_icb.lb_num))
                        .saturating_mul(bs);
                    let Ok(cfe_buf) = read_vec(media, cfe_off, bs, bs) else {
                        check_issues.push((
                            "UDF_FE_UNREADABLE".into(),
                            child_path.clone(),
                            format!("File Entry at LBA {} could not be read.", child_icb.lb_num),
                        ));
                        continue;
                    };
                    let Some(fe) =
                        parse_fe_or_efe(&cfe_buf, part_start, bs, &child_path, &mut check_issues)
                    else {
                        continue;
                    };
                    if let UdfAlloc::Extents(ref exts) = fe.alloc {
                        for ext in exts {
                            if !ext.sparse
                                && ext.phys_offset.saturating_add(ext.byte_len) > media.len()
                            {
                                check_issues.push((
                                    "UDF_EXTENT_OUT_OF_RANGE".into(),
                                    child_path.clone(),
                                    format!(
                                        "UDF extent [{}+{}) exceeds image size {} B.",
                                        ext.phys_offset,
                                        ext.byte_len,
                                        media.len()
                                    ),
                                ));
                            }
                        }
                    }
                    if fe.file_type == 4 {
                        stack.push((child_icb.lb_num, child_path, depth + 1));
                    } else if fe.file_type == 5 || fe.file_type == 0 {
                        files.push(UdfFile {
                            path: child_path,
                            name: clean,
                            icb_lba: child_icb.lb_num,
                            size: fe.info_len,
                            mode: fe.mode,
                            uid: fe.uid,
                            gid: fe.gid,
                            atime: fe.atime,
                            mtime: fe.mtime,
                            ctime: fe.ctime,
                            crtime: fe.crtime,
                            alloc: fe.alloc,
                        });
                    }
                }
            }
        }
        files.sort_by(|a, b| a.path.cmp(&b.path));
        for (code, _, detail) in &check_issues {
            warnings.push(format!("{code} {detail}"));
        }
        Ok(Self {
            label,
            block_size,
            part_start,
            part_len,
            nsr_version,
            warnings,
            check_issues,
            files,
        })
    }

    fn event_for(&self, f: &UdfFile) -> Event {
        let stamp = |s: i64| Stamp {
            seconds_low: s as u32,
            extra: 0,
        };
        let bs = u64::from(self.block_size.max(1));
        let mut flags = Vec::new();
        let mut runs = Vec::new();
        match &f.alloc {
            UdfAlloc::Inline(_) => forensics::push_flag(&mut flags, "INLINE_DATA"),
            UdfAlloc::Extents(exts) => {
                let mut logical = 0u64;
                for ext in exts {
                    let blks = ext.byte_len.div_ceil(bs).max(u64::from(ext.byte_len > 0));
                    runs.push(Run {
                        logical,
                        physical: ext.phys_offset / bs,
                        length: blks,
                        unwritten: ext.sparse,
                    });
                    logical += blks;
                }
            }
        }
        Event {
            attributes: Some(Attributes {
                mode: f.mode,
                uid: f.uid,
                gid: f.gid,
                atime: stamp(f.atime),
                mtime: stamp(f.mtime),
                ctime: stamp(f.ctime),
                crtime: Some(stamp(f.crtime)),
            }),
            ino: Some(f.icb_lba),
            generation: None,
            size: f.size,
            atime: Some(f.atime),
            mtime: Some(f.mtime),
            ctime: Some(f.ctime),
            crtime: Some(f.crtime),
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
                details: vec!["UDF read-only volume entry".into()],
                reused_by: Vec::new(),
            },
        }
    }

    fn stream_file(
        &self,
        media: &mut impl Media,
        f: &UdfFile,
        mut event: Event,
        out: &mut dyn Write,
    ) -> Result<Candidate> {
        let mut hasher = forensics::hashes::MultiHasher::new();
        let mut damage = Vec::new();
        let mut cursor = 0u64;
        match &f.alloc {
            UdfAlloc::Inline(data) => {
                let take = (f.size as usize).min(data.len());
                out.write_all(&data[..take])?;
                hasher.update(&data[..take]);
                cursor = take as u64;
            }
            UdfAlloc::Extents(exts) => {
                let mut buf = vec![0u8; 64 * 1024];
                for ext in exts {
                    if cursor >= f.size {
                        break;
                    }
                    let mut left = ext.byte_len.min(f.size - cursor);
                    let mut at = ext.phys_offset;
                    while left > 0 {
                        let take = left.min(buf.len() as u64) as usize;
                        if ext.sparse {
                            let z = vec![0u8; take];
                            out.write_all(&z)?;
                            hasher.update(&z);
                        } else if at.saturating_add(take as u64) <= media.len()
                            && media.read(at, &mut buf[..take]).is_ok()
                        {
                            out.write_all(&buf[..take])?;
                            hasher.update(&buf[..take]);
                        } else {
                            damage.push([cursor, cursor + take as u64]);
                            let z = vec![0u8; take];
                            out.write_all(&z)?;
                            hasher.update(&z);
                        }
                        at = at.saturating_add(take as u64);
                        cursor += take as u64;
                        left -= take as u64;
                    }
                }
            }
        }
        if cursor < f.size {
            let tail = f.size - cursor;
            let z = vec![0u8; (tail as usize).min(64 * 1024)];
            let mut left = tail;
            while left > 0 {
                let take = left.min(z.len() as u64) as usize;
                out.write_all(&z[..take])?;
                hasher.update(&z[..take]);
                left -= take as u64;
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
        let mut phase =
            progress.phase("udf_candidates", "Read UDF files", self.files.len() as u64)?;
        let mut out = Vec::new();
        for f in &self.files {
            if !crate::match_path::only_matches(only, &f.path, false) {
                phase.advance()?;
                continue;
            }
            let event = self.event_for(f);
            let mut sink = std::io::sink();
            out.push(self.stream_file(media, f, event, &mut sink)?);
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
            .ok_or_else(|| invalid(format!("UDF entry not found: {}", event.path)))?;
        self.stream_file(media, f, event, out)
    }

    pub(crate) fn live_tree(&self, media: &mut impl Media) -> Result<Vec<LiveEntry>> {
        let mut out = Vec::with_capacity(self.files.len());
        for f in &self.files {
            let ev = self.event_for(f);
            let mut sink = std::io::sink();
            let (sha256, problem) = match self.stream_file(media, f, ev, &mut sink) {
                Ok(c) if c.damaged_ranges.is_empty() => (Some(c.content_sha256), None),
                Ok(_) => (None, Some("UDF_EXTENT_UNREADABLE".into())),
                Err(e) => (None, Some(e.to_string())),
            };
            out.push(LiveEntry {
                path: f.path.clone(),
                kind: "file",
                size: f.size,
                atime: f.atime,
                mtime: f.mtime,
                ctime: f.ctime,
                crtime: f.crtime,
                sha256,
                problem,
            });
        }
        Ok(out)
    }

    pub(crate) fn report(&self) -> serde_json::Value {
        serde_json::json!({
            "filesystem": "udf",
            "label": self.label,
            "block_size": self.block_size,
            "nsr_version": self.nsr_version,
            "partition_start_lba": self.part_start,
            "partition_length_blocks": self.part_len,
            "live_files": self.files.len(),
            "journal": false,
        })
    }
}
