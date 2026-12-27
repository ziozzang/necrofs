//! Read-only ISO 9660 (ECMA-119) parser with Joliet UTF-16BE, Rock Ridge (`NM`/`PX`/`TF`/`CE`),
//! and multi-extent file support. Zero GPL source.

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
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
};

const MAX_DIR_DEPTH: usize = 64;
const MAX_FILES: usize = 65_536;
const MAX_EXTENT_BYTES: u64 = 16 * 1024 * 1024;
const PVD_START_OFF: u64 = 16 * 2048;

#[derive(Clone, Debug)]
struct IsoExtent {
    lba: u32,
    byte_len: u64,
}

#[derive(Clone, Debug)]
struct IsoFile {
    path: String,
    name: String,
    extents: Vec<IsoExtent>,
    size: u64,
    mode: u16,
    uid: u32,
    gid: u32,
    atime: i64,
    mtime: i64,
    ctime: i64,
    crtime: i64,
    has_joliet: bool,
    has_rock_ridge: bool,
    multi_extent: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct IsoVolume {
    pub label: Option<String>,
    pub block_size: u32,
    pub volume_space_blocks: u32,
    pub has_joliet: bool,
    pub has_rock_ridge: bool,
    pub warnings: Vec<String>,
    pub check_issues: Vec<(String, String, String)>,
    files: Vec<IsoFile>,
}

struct DirRecord {
    lba: u32,
    len: u32,
    is_dir: bool,
    multi_extent: bool,
    raw_ident: Vec<u8>,
    rec_time: i64,
    susp: Vec<u8>,
}

struct RrInfo {
    nm: Option<String>,
    mode: Option<u16>,
    uid: Option<u32>,
    gid: Option<u32>,
    crtime: Option<i64>,
    mtime: Option<i64>,
    atime: Option<i64>,
    ctime: Option<i64>,
}

fn le16(b: &[u8], at: usize) -> Option<u16> {
    let s = b.get(at..at + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn decode_utf16be(raw: &[u8]) -> String {
    let units: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

fn strip_iso_version(name: &str) -> &str {
    if let Some((base, ver)) = name.rsplit_once(';')
        && !ver.is_empty()
        && ver.bytes().all(|b| b.is_ascii_digit())
    {
        return base;
    }
    name
}

fn parse_recording_time(b: &[u8]) -> i64 {
    if b.len() < 7 {
        return 0;
    }
    let year = 1900 + i64::from(b[0]);
    let tz_min = i32::from(b[6] as i8) * 15;
    calendar_to_unix(
        year,
        u32::from(b[1]),
        u32::from(b[2]),
        u32::from(b[3]),
        u32::from(b[4]),
        u32::from(b[5]),
        tz_min,
    )
}

fn parse_long_time(b: &[u8]) -> i64 {
    if b.len() < 17 {
        return 0;
    }
    let digits = |s: &[u8]| std::str::from_utf8(s).ok()?.parse::<i64>().ok();
    let Some(year) = digits(&b[0..4]) else {
        return 0;
    };
    let month = digits(&b[4..6]).unwrap_or(0) as u32;
    let day = digits(&b[6..8]).unwrap_or(0) as u32;
    let hour = digits(&b[8..10]).unwrap_or(0) as u32;
    let min = digits(&b[10..12]).unwrap_or(0) as u32;
    let sec = digits(&b[12..14]).unwrap_or(0) as u32;
    let tz_min = i32::from(b[16] as i8) * 15;
    calendar_to_unix(year, month, day, hour, min, sec, tz_min)
}

fn parse_dir_record(slice: &[u8]) -> Option<(DirRecord, usize)> {
    let rec_len = usize::from(*slice.first()?);
    if rec_len == 0 {
        return None;
    }
    if rec_len < 34 || rec_len > slice.len() {
        return None;
    }
    let lba = le32(slice, 2)?;
    let len = le32(slice, 10)?;
    let rec_time = parse_recording_time(&slice[18..25]);
    let flags = slice[25];
    let fi_len = usize::from(slice[32]);
    let fi_end = 33usize.checked_add(fi_len)?;
    if fi_end > rec_len {
        return None;
    }
    let raw_ident = slice[33..fi_end].to_vec();
    let susp_start = fi_end + usize::from(fi_len.is_multiple_of(2));
    let susp = if susp_start < rec_len {
        slice[susp_start..rec_len].to_vec()
    } else {
        Vec::new()
    };
    Some((
        DirRecord {
            lba,
            len,
            is_dir: (flags & 0x02) != 0,
            multi_extent: (flags & 0x80) != 0,
            raw_ident,
            rec_time,
            susp,
        },
        rec_len,
    ))
}

fn parse_rr(media: &mut impl Media, bs: u64, mut area: Vec<u8>) -> RrInfo {
    let mut info = RrInfo {
        nm: None,
        mode: None,
        uid: None,
        gid: None,
        crtime: None,
        mtime: None,
        atime: None,
        ctime: None,
    };
    let mut nm_buf = Vec::new();
    let mut nm_active = false;
    let mut depth = 0usize;

    while depth < 4 {
        depth += 1;
        let mut next_ce: Option<(u32, u32, u32)> = None;
        let mut pos = 0usize;
        while pos + 4 <= area.len() {
            let sig = [area[pos], area[pos + 1]];
            let elen = usize::from(area[pos + 2]);
            if elen < 4 || pos + elen > area.len() {
                break;
            }
            let entry = &area[pos..pos + elen];
            pos += elen;
            match &sig {
                b"NM" if elen >= 5 => {
                    let flags = entry[4];
                    if flags & 0x06 == 0 {
                        nm_active = true;
                        nm_buf.extend_from_slice(&entry[5..]);
                        if flags & 0x01 == 0 {
                            info.nm = Some(String::from_utf8_lossy(&nm_buf).into_owned());
                            nm_buf.clear();
                        }
                    }
                }
                b"PX" if elen >= 36 => {
                    info.mode = le32(entry, 4).map(|m| (m & 0xFFFF) as u16);
                    info.uid = le32(entry, 20);
                    info.gid = le32(entry, 28);
                }
                b"TF" if elen >= 5 => {
                    let flags = entry[4];
                    let long_form = (flags & 0x80) != 0;
                    let step = if long_form { 17 } else { 7 };
                    let mut off = 5usize;
                    let read_ts = |cur: &mut usize| -> Option<i64> {
                        if *cur + step > entry.len() {
                            return None;
                        }
                        let ts = if long_form {
                            parse_long_time(&entry[*cur..*cur + 17])
                        } else {
                            parse_recording_time(&entry[*cur..*cur + 7])
                        };
                        *cur += step;
                        Some(ts)
                    };
                    if flags & 0x01 != 0 {
                        info.crtime = read_ts(&mut off);
                    }
                    if flags & 0x02 != 0 {
                        info.mtime = read_ts(&mut off);
                    }
                    if flags & 0x04 != 0 {
                        info.atime = read_ts(&mut off);
                    }
                    if flags & 0x08 != 0 {
                        info.ctime = read_ts(&mut off);
                    }
                }
                b"CE" if elen >= 28 => {
                    if let (Some(blk), Some(off), Some(clen)) =
                        (le32(entry, 4), le32(entry, 12), le32(entry, 20))
                        && clen <= 65_536
                    {
                        next_ce = Some((blk, off, clen));
                    }
                }
                _ => {}
            }
        }
        if let Some((blk, off, clen)) = next_ce {
            let at = u64::from(blk)
                .saturating_mul(bs)
                .saturating_add(u64::from(off));
            match read_vec(media, at, u64::from(clen), 65_536) {
                Ok(buf) => area = buf,
                Err(_) => break,
            }
        } else {
            break;
        }
    }
    if nm_active && info.nm.is_none() && !nm_buf.is_empty() {
        info.nm = Some(String::from_utf8_lossy(&nm_buf).into_owned());
    }
    info
}

fn is_joliet_escape(esc: &[u8]) -> bool {
    esc.starts_with(b"%/@") || esc.starts_with(b"%/C") || esc.starts_with(b"%/E")
}

struct WalkedRaw {
    rel_path: String,
    name: String,
    extents: Vec<IsoExtent>,
    size: u64,
    mode: u16,
    uid: u32,
    gid: u32,
    atime: i64,
    mtime: i64,
    ctime: i64,
    crtime: i64,
    rr_has_nm: bool,
    has_rr: bool,
    multi_extent: bool,
}

fn walk_tree(
    media: &mut impl Media,
    bs: u64,
    root: DirRecord,
    joliet: bool,
    issues: &mut Vec<(String, String, String)>,
) -> Vec<WalkedRaw> {
    let mut files = Vec::new();
    let mut visited = BTreeSet::new();
    let mut stack = vec![(root.lba, root.len, String::from("/"), 0usize)];
    while let Some((dir_lba, dir_len, dir_path, depth)) = stack.pop() {
        if depth > MAX_DIR_DEPTH || files.len() >= MAX_FILES || !visited.insert(dir_lba) {
            continue;
        }
        let dir_off = u64::from(dir_lba).saturating_mul(bs);
        let Ok(buf) = read_vec(media, dir_off, u64::from(dir_len), MAX_EXTENT_BYTES) else {
            issues.push((
                "ISO_DIR_UNREADABLE".into(),
                format!("LBA {dir_lba}"),
                format!("Directory extent at LBA {dir_lba} ({dir_len} B) could not be read."),
            ));
            continue;
        };
        let mut pos = 0usize;
        let mut pending_extents: Vec<IsoExtent> = Vec::new();
        while pos < buf.len() {
            if buf[pos] == 0 {
                // Jump to next logical block boundary.
                let step = bs as usize;
                let rem = pos % step;
                pos = pos.saturating_add(step - rem);
                continue;
            }
            let Some((rec, rlen)) = parse_dir_record(&buf[pos..]) else {
                issues.push((
                    "ISO_DIR_CORRUPT".into(),
                    format!("LBA {dir_lba}+{pos}"),
                    "Malformed ISO 9660 directory record.".into(),
                ));
                break;
            };
            pos += rlen;
            if rec.raw_ident == [0] || rec.raw_ident == [1] {
                continue;
            }
            let rr = if !joliet && !rec.susp.is_empty() {
                parse_rr(media, bs, rec.susp.clone())
            } else {
                RrInfo {
                    nm: None,
                    mode: None,
                    uid: None,
                    gid: None,
                    crtime: None,
                    mtime: None,
                    atime: None,
                    ctime: None,
                }
            };
            let has_rr = rr.nm.is_some() || rr.mode.is_some() || rr.mtime.is_some();
            let base_name = if joliet {
                strip_iso_version(&decode_utf16be(&rec.raw_ident)).to_owned()
            } else if let Some(ref nm) = rr.nm {
                nm.clone()
            } else {
                strip_iso_version(&String::from_utf8_lossy(&rec.raw_ident)).to_owned()
            };
            let clean = sanitize_component(&base_name);
            let full_path = if dir_path == "/" {
                format!("/{clean}")
            } else {
                format!("{dir_path}/{clean}")
            };
            if rec.is_dir {
                stack.push((rec.lba, rec.len, full_path, depth + 1));
                pending_extents.clear();
            } else {
                pending_extents.push(IsoExtent {
                    lba: rec.lba,
                    byte_len: u64::from(rec.len),
                });
                if rec.multi_extent {
                    continue;
                }
                let total_size: u64 = pending_extents.iter().map(|e| e.byte_len).sum();
                let multi = pending_extents.len() > 1;
                let extents = std::mem::take(&mut pending_extents);
                for ext in &extents {
                    let end = u64::from(ext.lba)
                        .saturating_mul(bs)
                        .saturating_add(ext.byte_len);
                    if end > media.len() {
                        issues.push((
                            "ISO_EXTENT_OUT_OF_RANGE".into(),
                            full_path.clone(),
                            format!(
                                "File extent at LBA {} ({} B) exceeds image size {} B.",
                                ext.lba,
                                ext.byte_len,
                                media.len()
                            ),
                        ));
                    }
                }
                let mtime = rr.mtime.unwrap_or(rec.rec_time);
                files.push(WalkedRaw {
                    rel_path: full_path,
                    name: clean,
                    extents,
                    size: total_size,
                    mode: rr.mode.unwrap_or(0o10_0444),
                    uid: rr.uid.unwrap_or(0),
                    gid: rr.gid.unwrap_or(0),
                    atime: rr.atime.unwrap_or(mtime),
                    mtime,
                    ctime: rr.ctime.unwrap_or(mtime),
                    crtime: rr.crtime.unwrap_or(mtime),
                    rr_has_nm: rr.nm.is_some(),
                    has_rr,
                    multi_extent: multi,
                });
            }
        }
    }
    files
}

impl IsoVolume {
    pub(crate) fn open(media: &mut impl Media, _progress: &Progress) -> Result<Self> {
        let mut warnings = Vec::new();
        let mut check_issues = Vec::new();
        let mut pvd_root = None;
        let mut joliet_root = None;
        let mut label = None;
        let mut block_size = 2048u32;
        let mut volume_space_blocks = 0u32;

        for idx in 0..64u64 {
            let off = PVD_START_OFF + idx * 2048;
            if off + 2048 > media.len() {
                break;
            }
            let vd = read_vec(media, off, 2048, 2048)?;
            if &vd[1..6] != b"CD001" {
                if idx == 0 {
                    return Err(invalid(
                        "ISO 9660 Primary Volume Descriptor (CD001) missing",
                    ));
                }
                break;
            }
            match vd[0] {
                1 => {
                    let bs = le16(&vd, 128).unwrap_or(2048);
                    if !matches!(bs, 512 | 1024 | 2048 | 4096) {
                        return Err(invalid(format!("invalid ISO 9660 logical block size {bs}")));
                    }
                    block_size = u32::from(bs);
                    volume_space_blocks = le32(&vd, 80).unwrap_or(0);
                    let raw_lbl = String::from_utf8_lossy(&vd[40..72]).trim().to_owned();
                    if !raw_lbl.is_empty() && label.is_none() {
                        label = Some(raw_lbl);
                    }
                    pvd_root = parse_dir_record(&vd[156..190]).map(|(r, _)| r);
                }
                2 => {
                    if is_joliet_escape(&vd[88..120]) {
                        let j_lbl = decode_utf16be(&vd[40..72]).trim().to_owned();
                        if !j_lbl.is_empty() {
                            label = Some(j_lbl);
                        }
                        joliet_root = parse_dir_record(&vd[156..190]).map(|(r, _)| r);
                    }
                }
                255 => break,
                _ => {}
            }
        }
        let Some(pvd_root) = pvd_root else {
            return Err(invalid(
                "ISO 9660 volume descriptor set missing PVD root directory",
            ));
        };
        let bs = u64::from(block_size);
        let declared_bytes = u64::from(volume_space_blocks).saturating_mul(bs);
        if declared_bytes > media.len() {
            check_issues.push((
                "ISO_TRUNCATED".into(),
                "PVD volume_space_size".into(),
                format!(
                    "PVD declares {volume_space_blocks} blocks ({declared_bytes} B) exceeding image length {} B.",
                    media.len()
                ),
            ));
        }

        let pvd_files = walk_tree(media, bs, pvd_root, false, &mut check_issues);
        let has_joliet = joliet_root.is_some();
        let has_rock_ridge = pvd_files.iter().any(|f| f.has_rr);

        let mut files: Vec<IsoFile> = Vec::with_capacity(pvd_files.len());
        let mut rr_named: Vec<bool> = Vec::with_capacity(pvd_files.len());
        let mut extent_groups: BTreeMap<(u32, u64), Vec<usize>> = BTreeMap::new();
        for f in pvd_files {
            let first_lba = f.extents.first().map_or(0, |e| e.lba);
            let key = (first_lba, f.size);
            let idx = files.len();
            rr_named.push(f.rr_has_nm);
            extent_groups.entry(key).or_default().push(idx);
            files.push(IsoFile {
                path: f.rel_path,
                name: f.name,
                extents: f.extents,
                size: f.size,
                mode: f.mode,
                uid: f.uid,
                gid: f.gid,
                atime: f.atime,
                mtime: f.mtime,
                ctime: f.ctime,
                crtime: f.crtime,
                has_joliet: false,
                has_rock_ridge: f.has_rr,
                multi_extent: f.multi_extent,
            });
        }
        if let Some(jroot) = joliet_root {
            let jfiles = walk_tree(media, bs, jroot, true, &mut check_issues);
            let mut j_groups: BTreeMap<(u32, u64), Vec<WalkedRaw>> = BTreeMap::new();
            for jf in jfiles {
                let key = (jf.extents.first().map_or(0, |e| e.lba), jf.size);
                j_groups.entry(key).or_default().push(jf);
            }
            let mut drop_indices = BTreeSet::new();
            let mut extra_files = Vec::new();
            let push_joliet = |dst: &mut Vec<IsoFile>, jf: WalkedRaw| {
                dst.push(IsoFile {
                    path: jf.rel_path,
                    name: jf.name,
                    extents: jf.extents,
                    size: jf.size,
                    mode: jf.mode,
                    uid: jf.uid,
                    gid: jf.gid,
                    atime: jf.atime,
                    mtime: jf.mtime,
                    ctime: jf.ctime,
                    crtime: jf.crtime,
                    has_joliet: true,
                    has_rock_ridge: false,
                    multi_extent: jf.multi_extent,
                });
            };
            for (key, jlist) in j_groups {
                let Some(pidxs) = extent_groups.get(&key) else {
                    for jf in jlist {
                        push_joliet(&mut extra_files, jf);
                    }
                    continue;
                };
                if pidxs.len() == 1 && jlist.len() == 1 {
                    let idx = pidxs[0];
                    let existing = &mut files[idx];
                    let jf = &jlist[0];
                    let j_non_ascii = !jf.name.is_ascii();
                    let ex_non_ascii = !existing.name.is_ascii();
                    let prefer_joliet = !rr_named[idx] || (j_non_ascii && !ex_non_ascii);
                    if prefer_joliet {
                        existing.path = jf.rel_path.clone();
                        existing.name = jf.name.clone();
                        existing.has_joliet = true;
                    }
                } else if !has_rock_ridge {
                    // Without Rock Ridge, replace the PVD 8.3 group with the Joliet UTF-16BE names
                    // (preserves multiple empty files sharing a dummy LBA).
                    drop_indices.extend(pidxs.iter().copied());
                    for jf in jlist {
                        push_joliet(&mut extra_files, jf);
                    }
                } else {
                    let all_rr = pidxs.iter().all(|&i| rr_named[i]);
                    if all_rr && pidxs.len() == jlist.len() {
                        continue;
                    }
                    for jf in jlist {
                        if pidxs.iter().any(|&i| files[i].path == jf.rel_path) {
                            continue;
                        }
                        if let Some(&ci_idx) = pidxs.iter().find(|&&i| {
                            !rr_named[i] && files[i].path.eq_ignore_ascii_case(&jf.rel_path)
                        }) {
                            files[ci_idx].path = jf.rel_path;
                            files[ci_idx].name = jf.name;
                            files[ci_idx].has_joliet = true;
                        } else {
                            push_joliet(&mut extra_files, jf);
                        }
                    }
                }
            }
            if !drop_indices.is_empty() {
                files = files
                    .into_iter()
                    .enumerate()
                    .filter(|(i, _)| !drop_indices.contains(i))
                    .map(|(_, f)| f)
                    .collect();
            }
            files.extend(extra_files);
        }

        files.sort_by(|a, b| a.path.cmp(&b.path));
        for (code, _, detail) in &check_issues {
            warnings.push(format!("{code} {detail}"));
        }
        Ok(Self {
            label,
            block_size,
            volume_space_blocks,
            has_joliet,
            has_rock_ridge,
            warnings,
            check_issues,
            files,
        })
    }

    fn event_for(&self, f: &IsoFile) -> Event {
        let stamp = |s: i64| Stamp {
            seconds_low: s as u32,
            extra: 0,
        };
        let bs = u64::from(self.block_size.max(1));
        let mut runs = Vec::new();
        let mut logical = 0u64;
        for ext in &f.extents {
            let blks = ext.byte_len.div_ceil(bs).max(u64::from(ext.byte_len > 0));
            runs.push(Run {
                logical,
                physical: u64::from(ext.lba),
                length: blks,
                unwritten: false,
            });
            logical += blks;
        }
        let mut flags = Vec::new();
        if f.has_joliet {
            forensics::push_flag(&mut flags, "ISO_JOLIET");
        }
        if f.has_rock_ridge {
            forensics::push_flag(&mut flags, "ISO_ROCK_RIDGE");
        }
        if f.multi_extent {
            forensics::push_flag(&mut flags, "ISO_MULTI_EXTENT");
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
            ino: f.extents.first().map(|e| e.lba),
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
                details: vec!["ISO 9660 read-only volume entry".into()],
                reused_by: Vec::new(),
            },
        }
    }

    fn stream_file(
        &self,
        media: &mut impl Media,
        f: &IsoFile,
        mut event: Event,
        out: &mut dyn Write,
    ) -> Result<Candidate> {
        let bs = u64::from(self.block_size.max(1));
        let mut hasher = forensics::hashes::MultiHasher::new();
        let mut damage = Vec::new();
        let mut cursor = 0u64;
        let mut buf = vec![0u8; 64 * 1024];
        for ext in &f.extents {
            let mut left = ext.byte_len;
            let mut at = u64::from(ext.lba).saturating_mul(bs);
            while left > 0 {
                let take = left.min(buf.len() as u64) as usize;
                let end = at.saturating_add(take as u64);
                if end <= media.len() && media.read(at, &mut buf[..take]).is_ok() {
                    out.write_all(&buf[..take])?;
                    hasher.update(&buf[..take]);
                } else {
                    damage.push([cursor, cursor + take as u64]);
                    let z = vec![0u8; take];
                    out.write_all(&z)?;
                    hasher.update(&z);
                }
                at = end;
                cursor += take as u64;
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
        let mut phase = progress.phase(
            "iso_candidates",
            "Read ISO 9660 files",
            self.files.len() as u64,
        )?;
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
            .ok_or_else(|| invalid(format!("ISO 9660 entry not found: {}", event.path)))?;
        self.stream_file(media, f, event, out)
    }

    pub(crate) fn live_tree(&self, media: &mut impl Media) -> Result<Vec<LiveEntry>> {
        let mut out = Vec::with_capacity(self.files.len());
        for f in &self.files {
            let ev = self.event_for(f);
            let mut sink = std::io::sink();
            let (sha256, problem) = match self.stream_file(media, f, ev, &mut sink) {
                Ok(c) if c.damaged_ranges.is_empty() => (Some(c.content_sha256), None),
                Ok(_) => (None, Some("ISO_EXTENT_UNREADABLE".into())),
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
            "filesystem": "iso9660",
            "label": self.label,
            "block_size": self.block_size,
            "volume_space_blocks": self.volume_space_blocks,
            "joliet": self.has_joliet,
            "rock_ridge": self.has_rock_ridge,
            "live_files": self.files.len(),
            "journal": false,
        })
    }
}
