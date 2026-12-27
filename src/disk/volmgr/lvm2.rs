//! Read-only LVM2 physical volume label (`LABELONE` + `LVM2 001`) and MDA0 metadata parser.
//!
//! Assembles `linear` and `striped` logical volumes as virtual read-only `BlockReader`
//! streams without mounting or device-mapper. Zero GPL source code used.

use crate::{
    error::{Error, Result},
    safety::reader::BlockReader,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;

const SECTOR: u64 = 512;
const LABEL_MAGIC: &[u8; 8] = b"LABELONE";
const LVM2_TYPE: &[u8; 8] = b"LVM2 001";
const MDA_MAGIC: &[u8; 16] = b" LVM2 x[5A%r0N*>";
const MAX_MDA_BYTES: u64 = 16 * 1024 * 1024;
const MAX_PV_LOCNS: usize = 64;
const MAX_RAW_LOCNS: usize = 64;
const MAX_SEGMENTS: usize = 4096;
const MAX_DEPTH: usize = 16;

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*b.get(at..)?.first_chunk()?))
}

fn le64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(*b.get(at..)?.first_chunk()?))
}

/// LVM2 CRC-32 (initial value `0xf597a6cf`, reflected IEEE polynomial `0xedb88320`, no final invert).
pub(crate) fn lvm2_crc32(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xf597_a6cf;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xedb8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

/// Parsed LVM2 physical volume header (`LABELONE` + `pv_header`).
#[derive(Clone, Debug)]
pub(crate) struct PvHeader {
    pub pv_uuid: String,
    pub data_start: Option<u64>,
    pub mda_locs: Vec<(u64, u64)>,
    pub crc_ok: bool,
}

/// Detect an LVM2 PV header in the first four 512-byte sectors.
pub(crate) fn probe(reader: &BlockReader) -> Option<PvHeader> {
    let mut head = [0u8; 2048];
    let want = reader.length.min(head.len() as u64) as usize;
    if want < 512 {
        return None;
    }
    reader.read_shared(0, &mut head[..want]).ok()?;
    for sec in 0..4usize {
        let base = sec * 512;
        let Some(slice) = head.get(base..base + 512) else {
            break;
        };
        if slice.get(0..8) != Some(LABEL_MAGIC.as_slice())
            || slice.get(24..32) != Some(LVM2_TYPE.as_slice())
        {
            continue;
        }
        let stored_crc = le32(slice, 16)?;
        let calc_crc = lvm2_crc32(&slice[20..]);
        let pv_off = le32(slice, 20)? as usize;
        let Some(pv) = slice.get(pv_off..) else {
            continue;
        };
        if pv.len() < 48 {
            continue;
        }
        let pv_uuid = String::from_utf8_lossy(&pv[0..32])
            .trim_end_matches('\0')
            .to_owned();
        let _device_size = le64(pv, 32)?;
        let mut cursor = 40usize;
        let mut data_start = None;
        for _ in 0..MAX_PV_LOCNS {
            let off = le64(pv, cursor)?;
            let sz = le64(pv, cursor + 8)?;
            cursor += 16;
            if off == 0 && sz == 0 {
                break;
            }
            if data_start.is_none() {
                data_start = Some(off);
            }
        }
        let mut mda_locs = Vec::new();
        for _ in 0..MAX_PV_LOCNS {
            if cursor + 16 > pv.len() {
                break;
            }
            let off = le64(pv, cursor)?;
            let sz = le64(pv, cursor + 8)?;
            cursor += 16;
            if off == 0 && sz == 0 {
                break;
            }
            mda_locs.push((off, sz));
        }
        return Some(PvHeader {
            pv_uuid,
            data_start,
            mda_locs,
            crc_ok: stored_crc == calc_crc,
        });
    }
    None
}

// ============================================================================
// Minimal non-recursive LVM2 metadata text AST
// ============================================================================

#[derive(Clone, Debug)]
enum Val {
    Int(u64),
    Str(String),
    List(Vec<Val>),
    Section(BTreeMap<String, Val>),
}

impl Val {
    fn as_section(&self) -> Option<&BTreeMap<String, Val>> {
        match self {
            Self::Section(m) => Some(m),
            _ => None,
        }
    }
    fn as_int(&self) -> Option<u64> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }
    fn as_list(&self) -> Option<&[Val]> {
        match self {
            Self::List(l) => Some(l.as_slice()),
            _ => None,
        }
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn skip_ws_and_comments(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_whitespace() {
                self.pos += 1;
            } else if b == b'#' {
                while let Some(&c) = self.bytes.get(self.pos) {
                    self.pos += 1;
                    if c == b'\n' {
                        break;
                    }
                }
            } else {
                break;
            }
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws_and_comments();
        self.bytes.get(self.pos).copied()
    }

    fn parse_ident(&mut self) -> Option<String> {
        self.skip_ws_and_comments();
        let start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+' | b'.') {
                self.pos += 1;
            } else {
                break;
            }
        }
        (self.pos > start)
            .then(|| String::from_utf8_lossy(&self.bytes[start..self.pos]).into_owned())
    }

    fn parse_string(&mut self) -> Result<String> {
        self.pos += 1; // skip opening '"'
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.bytes.get(self.pos).copied().ok_or_else(|| {
                        Error::Invalid("truncated escape in LVM2 metadata".into())
                    })?;
                    self.pos += 1;
                    out.push(esc as char);
                }
                _ => out.push(b as char),
            }
        }
        Err(Error::Invalid(
            "unterminated string in LVM2 metadata".into(),
        ))
    }

    fn parse_value(&mut self, depth: usize) -> Result<Val> {
        if depth > MAX_DEPTH {
            return Err(Error::ResourceLimit("LVM2 metadata nesting too deep"));
        }
        let b = self
            .peek()
            .ok_or_else(|| Error::Invalid("unexpected EOF in LVM2 metadata".into()))?;
        match b {
            b'"' => Ok(Val::Str(self.parse_string()?)),
            b'[' => {
                self.pos += 1;
                let mut items = Vec::new();
                loop {
                    match self.peek() {
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(Val::List(items));
                        }
                        Some(_) => {
                            items.push(self.parse_value(depth + 1)?);
                            if self.peek() == Some(b',') {
                                self.pos += 1;
                            }
                        }
                        None => {
                            return Err(Error::Invalid(
                                "unterminated list in LVM2 metadata".into(),
                            ));
                        }
                    }
                }
            }
            b'0'..=b'9' => {
                let start = self.pos;
                while let Some(&c) = self.bytes.get(self.pos) {
                    if c.is_ascii_digit() {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                let s = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|_| Error::Invalid("invalid integer in LVM2 metadata".into()))?;
                let n = s
                    .parse::<u64>()
                    .map_err(|_| Error::Invalid("integer overflow in LVM2 metadata".into()))?;
                Ok(Val::Int(n))
            }
            _ => {
                // Unquoted token (rare, e.g. flags)
                let ident = self
                    .parse_ident()
                    .ok_or_else(|| Error::Invalid("unexpected token in LVM2 metadata".into()))?;
                Ok(Val::Str(ident))
            }
        }
    }

    fn parse_map(&mut self, expect_close: bool, depth: usize) -> Result<BTreeMap<String, Val>> {
        if depth > MAX_DEPTH {
            return Err(Error::ResourceLimit("LVM2 metadata nesting too deep"));
        }
        let mut map = BTreeMap::new();
        loop {
            match self.peek() {
                None if !expect_close => return Ok(map),
                Some(b'}') if expect_close => {
                    self.pos += 1;
                    return Ok(map);
                }
                Some(b'}') | None => {
                    return Err(Error::Invalid("unbalanced braces in LVM2 metadata".into()));
                }
                Some(_) => {
                    let key = self.parse_ident().ok_or_else(|| {
                        Error::Invalid("expected identifier in LVM2 metadata".into())
                    })?;
                    match self.peek() {
                        Some(b'=') => {
                            self.pos += 1;
                            let val = self.parse_value(depth + 1)?;
                            map.insert(key, val);
                        }
                        Some(b'{') => {
                            self.pos += 1;
                            let sub = self.parse_map(true, depth + 1)?;
                            map.insert(key, Val::Section(sub));
                        }
                        _ => {
                            return Err(Error::Invalid(format!(
                                "expected '=' or '{{' after '{key}' in LVM2 metadata"
                            )));
                        }
                    }
                }
            }
        }
    }
}

fn read_mda_text(reader: &BlockReader, pv: &PvHeader) -> Result<(String, Vec<String>)> {
    let mut warnings = Vec::new();
    if !pv.crc_ok {
        warnings.push(
            "LVM2_LABEL_CHECKSUM_BAD: PV label CRC-32 mismatch; continuing cautiously".into(),
        );
    }
    for &(mda_off, mda_size) in &pv.mda_locs {
        let end = mda_off
            .checked_add(SECTOR)
            .ok_or_else(|| Error::Invalid("LVM2 MDA offset overflow".into()))?;
        if end > reader.length {
            continue;
        }
        let mut hdr = [0u8; 512];
        reader.read_shared(mda_off, &mut hdr)?;
        if hdr.get(4..20) != Some(MDA_MAGIC.as_slice()) {
            continue;
        }
        let stored_crc = le32(&hdr, 0).unwrap_or(0);
        if stored_crc != lvm2_crc32(&hdr[4..]) {
            warnings.push("LVM2_MDA_CHECKSUM_BAD: MDA header CRC-32 mismatch".into());
        }
        let version = le32(&hdr, 20).unwrap_or(0);
        if version != 1 {
            continue;
        }
        let area_start = le64(&hdr, 24).unwrap_or(mda_off);
        let area_size = le64(&hdr, 32).unwrap_or(mda_size);
        let effective_size = area_size.max(mda_size);
        let mut loc_off = 40usize;
        for _ in 0..MAX_RAW_LOCNS {
            if loc_off + 24 > hdr.len() {
                break;
            }
            let rel_off = le64(&hdr, loc_off).unwrap_or(0);
            let txt_len = le64(&hdr, loc_off + 8).unwrap_or(0);
            let txt_crc = le32(&hdr, loc_off + 16).unwrap_or(0);
            let flags = le32(&hdr, loc_off + 20).unwrap_or(0);
            loc_off += 24;
            if rel_off == 0 && txt_len == 0 {
                break;
            }
            if flags & 1 != 0 {
                continue; // LVM_MDA_IGNORED
            }
            if txt_len == 0 || txt_len > MAX_MDA_BYTES {
                return Err(Error::ResourceLimit(
                    "LVM2 metadata text exceeds 16 MiB safety limit",
                ));
            }
            let mut text = vec![0u8; txt_len as usize];
            // Support circular buffer wrap inside MDA area.
            let body_base = area_start
                .checked_add(SECTOR)
                .ok_or_else(|| Error::Invalid("LVM2 MDA body overflow".into()))?;
            let body_len = effective_size.saturating_sub(SECTOR);
            let first_abs = area_start
                .checked_add(rel_off)
                .ok_or_else(|| Error::Invalid("LVM2 raw_locn overflow".into()))?;
            let area_end = area_start
                .checked_add(effective_size)
                .ok_or_else(|| Error::Invalid("LVM2 MDA end overflow".into()))?;
            if rel_off >= SECTOR && body_len > 0 && first_abs.saturating_add(txt_len) > area_end {
                let first_part = area_end.saturating_sub(first_abs) as usize;
                let second_part = text.len().saturating_sub(first_part);
                reader.read_shared(first_abs, &mut text[..first_part])?;
                reader.read_shared(body_base, &mut text[first_part..first_part + second_part])?;
            } else {
                reader.read_shared(first_abs, &mut text)?;
            }
            if txt_crc != 0 && lvm2_crc32(&text) != txt_crc {
                warnings.push("LVM2_TEXT_CHECKSUM_BAD: metadata text CRC-32 mismatch".into());
            }
            let trimmed = match text.iter().position(|&b| b == 0) {
                Some(idx) => &text[..idx],
                None => &text[..],
            };
            let s = String::from_utf8_lossy(trimmed).into_owned();
            return Ok((s, warnings));
        }
    }
    Err(Error::Invalid(
        "LVM2 physical volume contains no active MDA0 metadata".into(),
    ))
}

#[derive(Clone, Debug)]
struct PvMeta {
    name: String,
    uuid: String,
    pe_start_bytes: u64,
}

#[derive(Clone, Debug)]
enum SegmentKind {
    Linear {
        pv_name: String,
        start_pe: u64,
    },
    Striped {
        stripe_size_bytes: u64,
        stripes: Vec<(String, u64)>,
    },
}

#[derive(Clone, Debug)]
struct LvSegment {
    start_extent: u64,
    extent_count: u64,
    kind: SegmentKind,
}

#[derive(Clone, Debug)]
struct LvMeta {
    vg_name: String,
    lv_name: String,
    extent_size_bytes: u64,
    segments: Vec<LvSegment>,
}

impl LvMeta {
    fn full_name(&self) -> String {
        format!("{}/{}", self.vg_name, self.lv_name)
    }

    fn size_bytes(&self) -> Option<u64> {
        let total_extents = self
            .segments
            .iter()
            .map(|s| s.start_extent.checked_add(s.extent_count))
            .try_fold(0u64, |acc, end| end.map(|e| acc.max(e)))?;
        total_extents.checked_mul(self.extent_size_bytes)
    }

    fn is_striped(&self) -> bool {
        self.segments
            .iter()
            .any(|s| matches!(s.kind, SegmentKind::Striped { .. }))
    }
}

#[derive(Clone, Debug)]
struct VgMeta {
    vg_name: String,
    extent_size_bytes: u64,
    pvs: Vec<PvMeta>,
    lvs: Vec<LvMeta>,
}

fn normalize_uuid(u: &str) -> String {
    u.chars().filter(|c| *c != '-').collect()
}

fn parse_vg_metadata(text: &str) -> Result<VgMeta> {
    let mut parser = Parser {
        bytes: text.as_bytes(),
        pos: 0,
    };
    let root = parser.parse_map(false, 0)?;
    let (vg_name, vg_sec) = root
        .iter()
        .find_map(|(k, v)| v.as_section().map(|s| (k.clone(), s)))
        .ok_or_else(|| Error::Invalid("LVM2 metadata contains no volume group section".into()))?;
    let extent_sectors = vg_sec
        .get("extent_size")
        .and_then(Val::as_int)
        .filter(|&n| n > 0)
        .ok_or_else(|| Error::Invalid("LVM2 volume group missing valid extent_size".into()))?;
    let extent_size_bytes = extent_sectors
        .checked_mul(SECTOR)
        .ok_or_else(|| Error::Invalid("LVM2 extent_size overflow".into()))?;

    let mut pvs = Vec::new();
    if let Some(pv_map) = vg_sec.get("physical_volumes").and_then(Val::as_section) {
        for (pv_name, pv_val) in pv_map {
            let Some(pv_sec) = pv_val.as_section() else {
                continue;
            };
            let uuid = pv_sec
                .get("id")
                .and_then(Val::as_str)
                .unwrap_or("")
                .to_owned();
            let pe_start_sectors = pv_sec.get("pe_start").and_then(Val::as_int).unwrap_or(2048);
            let pe_start_bytes = pe_start_sectors
                .checked_mul(SECTOR)
                .ok_or_else(|| Error::Invalid("LVM2 pe_start overflow".into()))?;
            pvs.push(PvMeta {
                name: pv_name.clone(),
                uuid,
                pe_start_bytes,
            });
        }
    }

    let mut lvs = Vec::new();
    if let Some(lv_map) = vg_sec.get("logical_volumes").and_then(Val::as_section) {
        for (lv_name, lv_val) in lv_map {
            let Some(lv_sec) = lv_val.as_section() else {
                continue;
            };
            let seg_count = lv_sec
                .get("segment_count")
                .and_then(Val::as_int)
                .unwrap_or(0) as usize;
            if seg_count > MAX_SEGMENTS {
                return Err(Error::ResourceLimit(
                    "LVM2 logical volume has too many segments",
                ));
            }
            let mut segments = Vec::with_capacity(seg_count);
            for i in 1..=seg_count {
                let key = format!("segment{i}");
                let Some(seg_sec) = lv_sec.get(&key).and_then(Val::as_section) else {
                    break;
                };
                let start_extent = seg_sec
                    .get("start_extent")
                    .and_then(Val::as_int)
                    .unwrap_or(0);
                let extent_count = match seg_sec.get("extent_count").and_then(Val::as_int) {
                    Some(n) if n > 0 => n,
                    _ => continue,
                };
                let seg_type = seg_sec
                    .get("type")
                    .and_then(Val::as_str)
                    .unwrap_or("striped");
                let stripes_list = match seg_sec.get("stripes").and_then(Val::as_list) {
                    Some(l) if l.len() >= 2 && l.len() % 2 == 0 => l,
                    _ => {
                        return Err(Error::Invalid(format!(
                            "LVM2 logical volume {vg_name}/{lv_name} segment '{key}' has invalid stripes"
                        )));
                    }
                };
                let mut pairs = Vec::with_capacity(stripes_list.len() / 2);
                for pair in stripes_list.as_chunks::<2>().0 {
                    let pv_name = pair[0].as_str().ok_or_else(|| {
                        Error::Invalid("LVM2 stripe PV name must be a string".into())
                    })?;
                    let start_pe = pair[1].as_int().ok_or_else(|| {
                        Error::Invalid("LVM2 stripe start PE must be an integer".into())
                    })?;
                    pairs.push((pv_name.to_owned(), start_pe));
                }
                let kind = match seg_type {
                    "linear" => {
                        let (pv_name, start_pe) = pairs.remove(0);
                        SegmentKind::Linear { pv_name, start_pe }
                    }
                    "striped" if pairs.len() == 1 => {
                        let (pv_name, start_pe) = pairs.remove(0);
                        SegmentKind::Linear { pv_name, start_pe }
                    }
                    "striped" => {
                        let stripe_sectors = seg_sec
                            .get("stripe_size")
                            .and_then(Val::as_int)
                            .filter(|&n| n > 0)
                            .ok_or_else(|| {
                                Error::Invalid(format!(
                                    "LVM2 striped LV {vg_name}/{lv_name} missing stripe_size"
                                ))
                            })?;
                        let stripe_size_bytes = stripe_sectors
                            .checked_mul(SECTOR)
                            .ok_or_else(|| Error::Invalid("LVM2 stripe_size overflow".into()))?;
                        SegmentKind::Striped {
                            stripe_size_bytes,
                            stripes: pairs,
                        }
                    }
                    other => {
                        return Err(Error::Invalid(format!(
                            "LVM2_SEGMENT_UNSUPPORTED: logical volume {vg_name}/{lv_name} uses unsupported segment type '{other}'"
                        )));
                    }
                };
                segments.push(LvSegment {
                    start_extent,
                    extent_count,
                    kind,
                });
            }
            if !segments.is_empty() {
                segments.sort_by_key(|s| s.start_extent);
                lvs.push(LvMeta {
                    vg_name: vg_name.clone(),
                    lv_name: lv_name.clone(),
                    extent_size_bytes,
                    segments,
                });
            }
        }
    }

    Ok(VgMeta {
        vg_name,
        extent_size_bytes,
        pvs,
        lvs,
    })
}

struct FoundVg {
    vg: VgMeta,
    primary_pvs: Vec<PvHeader>,
    extra_pvs: Vec<Option<PvHeader>>,
    warnings: Vec<String>,
}

/// Find the best MDA0 text across the primary and extra member PVs.
fn find_vg_metadata(primary: &BlockReader, extras: &[BlockReader]) -> Result<FoundVg> {
    let pv0 = probe(primary)
        .ok_or_else(|| Error::Invalid("source is not a valid LVM2 physical volume".into()))?;
    let extra_pvs: Vec<Option<PvHeader>> = extras.iter().map(probe).collect();

    let mut last_err;
    let mut warnings = Vec::new();
    match read_mda_text(primary, &pv0) {
        Ok((text, w)) => {
            warnings.extend(w);
            return Ok(FoundVg {
                vg: parse_vg_metadata(&text)?,
                primary_pvs: vec![pv0],
                extra_pvs,
                warnings,
            });
        }
        Err(e) => last_err = Some(e),
    }
    for (r, pv_opt) in extras.iter().zip(extra_pvs.iter()) {
        if let Some(pv) = pv_opt {
            match read_mda_text(r, pv) {
                Ok((text, w)) => {
                    warnings.extend(w);
                    return Ok(FoundVg {
                        vg: parse_vg_metadata(&text)?,
                        primary_pvs: vec![pv0],
                        extra_pvs,
                        warnings,
                    });
                }
                Err(e) => last_err = Some(e),
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        Error::Invalid("LVM2 physical volumes contain no readable MDA0 metadata".into())
    }))
}

struct ResolvedPv {
    reader_idx: usize, // 0 = primary, 1+ = extras[idx - 1]
    pe_start_bytes: u64,
}

/// Opened read-only LVM2 logical volume backed by one or more physical volume readers.
pub(crate) struct LvmVolume {
    readers: Vec<BlockReader>,
    pv_map: BTreeMap<String, ResolvedPv>,
    lv: LvMeta,
    size: u64,
    warnings: Vec<String>,
}

impl LvmVolume {
    pub(crate) fn format(&self) -> &'static str {
        if self.lv.is_striped() {
            "lvm2-striped"
        } else {
            "lvm2-linear"
        }
    }

    pub(crate) fn virtual_size(&self) -> u64 {
        self.size
    }

    pub(crate) fn warnings(&self) -> &[String] {
        &self.warnings
    }

    pub(crate) fn primary_reader(&self) -> &BlockReader {
        &self.readers[0]
    }

    fn read_pv(&self, pv_name: &str, start_pe: u64, rel_off: u64, out: &mut [u8]) -> Result<()> {
        let Some(rpv) = self.pv_map.get(pv_name) else {
            return Err(Error::Invalid(format!(
                "LVM2_MISSING_PV: physical volume '{pv_name}' required by {} was not supplied (pass --member <PATH>)",
                self.lv.full_name()
            )));
        };
        let pe_off = start_pe
            .checked_mul(self.lv.extent_size_bytes)
            .ok_or_else(|| Error::Invalid("LVM2 PE offset overflow".into()))?;
        let abs = rpv
            .pe_start_bytes
            .checked_add(pe_off)
            .and_then(|v| v.checked_add(rel_off))
            .ok_or_else(|| Error::Invalid("LVM2 physical read offset overflow".into()))?;
        self.readers[rpv.reader_idx].read_shared(abs, out)
    }

    pub(crate) fn read_at(&self, offset: u64, out: &mut [u8]) -> Result<()> {
        let mut done = 0usize;
        while done < out.len() {
            let cur = offset
                .checked_add(done as u64)
                .ok_or_else(|| Error::Invalid("LVM2 read offset overflow".into()))?;
            let cur_extent = cur / self.lv.extent_size_bytes;
            let seg = self
                .lv
                .segments
                .iter()
                .find(|s| {
                    cur_extent >= s.start_extent
                        && cur_extent < s.start_extent.saturating_add(s.extent_count)
                })
                .ok_or_else(|| {
                    Error::Invalid(format!(
                        "LVM2 read at byte {cur} falls outside mapped segments"
                    ))
                })?;
            let seg_start_byte = seg.start_extent * self.lv.extent_size_bytes;
            let seg_len_bytes = seg.extent_count * self.lv.extent_size_bytes;
            let seg_rel = cur - seg_start_byte;
            let take = (out.len() - done).min((seg_len_bytes - seg_rel) as usize);
            match &seg.kind {
                SegmentKind::Linear { pv_name, start_pe } => {
                    self.read_pv(pv_name, *start_pe, seg_rel, &mut out[done..done + take])?;
                }
                SegmentKind::Striped {
                    stripe_size_bytes,
                    stripes,
                } => {
                    let count = stripes.len() as u64;
                    let mut inner_done = 0usize;
                    while inner_done < take {
                        let s_pos = seg_rel + inner_done as u64;
                        let chunk_idx = s_pos / *stripe_size_bytes;
                        let in_chunk = s_pos % *stripe_size_bytes;
                        let stripe_num = (chunk_idx % count) as usize;
                        let stripe_row = chunk_idx / count;
                        let step =
                            (take - inner_done).min((*stripe_size_bytes - in_chunk) as usize);
                        let (pv_name, start_pe) = &stripes[stripe_num];
                        let pv_rel = stripe_row
                            .checked_mul(*stripe_size_bytes)
                            .and_then(|v| v.checked_add(in_chunk))
                            .ok_or_else(|| Error::Invalid("LVM2 stripe offset overflow".into()))?;
                        self.read_pv(
                            pv_name,
                            *start_pe,
                            pv_rel,
                            &mut out[done + inner_done..done + inner_done + step],
                        )?;
                        inner_done += step;
                    }
                }
            }
            done += take;
        }
        Ok(())
    }
}

/// Open an LVM2 logical volume (`VG/LV` or `LV`) from `primary` and optional `extras`.
pub(crate) fn open(
    primary: BlockReader,
    extras: Vec<BlockReader>,
    requested_lv: Option<&str>,
) -> Result<LvmVolume> {
    let FoundVg {
        vg,
        primary_pvs,
        extra_pvs: extra_pv_headers,
        warnings,
    } = find_vg_metadata(&primary, &extras)?;
    let available: Vec<String> = vg.lvs.iter().map(LvMeta::full_name).collect();
    let Some(req) = requested_lv else {
        let hint = if available.is_empty() {
            "no logical volumes found in metadata".to_owned()
        } else {
            format!("available LVs: {}", available.join(", "))
        };
        return Err(Error::Region(format!(
            "source is an LVM2 physical volume (vg '{}'). Pass --lv <NAME> ({hint})",
            vg.vg_name
        )));
    };
    let lv = vg
        .lvs
        .iter()
        .find(|lv| lv.full_name() == req || lv.lv_name == req)
        .cloned()
        .ok_or_else(|| {
            Error::Region(format!(
                "LVM2 logical volume '{req}' not found in vg '{}'. Available LVs: {}",
                vg.vg_name,
                available.join(", ")
            ))
        })?;
    let size = lv
        .size_bytes()
        .filter(|&s| s > 0)
        .ok_or_else(|| Error::Invalid("LVM2 logical volume has zero or overflowing size".into()))?;

    let mut pv_map = BTreeMap::new();
    let mut all_pvs: Vec<(usize, PvHeader)> = vec![(0, primary_pvs[0].clone())];
    for (idx, opt) in extra_pv_headers.into_iter().enumerate() {
        if let Some(p) = opt {
            all_pvs.push((idx + 1, p));
        }
    }
    for pm in &vg.pvs {
        let norm_meta = normalize_uuid(&pm.uuid);
        if let Some((reader_idx, hdr)) = all_pvs
            .iter()
            .find(|(_, h)| !norm_meta.is_empty() && normalize_uuid(&h.pv_uuid) == norm_meta)
        {
            let pe_start_bytes = if pm.pe_start_bytes > 0 {
                pm.pe_start_bytes
            } else {
                hdr.data_start.unwrap_or(1024 * 1024)
            };
            pv_map.insert(
                pm.name.clone(),
                ResolvedPv {
                    reader_idx: *reader_idx,
                    pe_start_bytes,
                },
            );
        }
    }
    // Check that every PV required by the selected LV is present.
    for seg in &lv.segments {
        match &seg.kind {
            SegmentKind::Linear { pv_name, .. } => {
                if !pv_map.contains_key(pv_name) {
                    return Err(Error::Invalid(format!(
                        "LVM2_MISSING_PV: physical volume '{pv_name}' required by {} was not supplied (pass --member <PATH>)",
                        lv.full_name()
                    )));
                }
            }
            SegmentKind::Striped { stripes, .. } => {
                for (pv_name, _) in stripes {
                    if !pv_map.contains_key(pv_name) {
                        return Err(Error::Invalid(format!(
                            "LVM2_MISSING_PV: physical volume '{pv_name}' required by {} was not supplied (pass --member <PATH>)",
                            lv.full_name()
                        )));
                    }
                }
            }
        }
    }

    let mut readers = Vec::with_capacity(1 + extras.len());
    readers.push(primary);
    readers.extend(extras);
    Ok(LvmVolume {
        readers,
        pv_map,
        lv,
        size,
        warnings,
    })
}

/// Produce JSON metadata describing an LVM2 PV and its logical volumes for `devices --source`.
pub(crate) fn describe(reader: &BlockReader, members: &[BlockReader]) -> Option<Value> {
    let pv = probe(reader)?;
    let FoundVg { vg, warnings, .. } = find_vg_metadata(reader, members).ok()?;
    let lvs: Vec<Value> = vg
        .lvs
        .iter()
        .map(|lv| {
            let full = lv.full_name();
            json!({
                "vg": lv.vg_name,
                "name": lv.lv_name,
                "full_name": full,
                "size_bytes": lv.size_bytes(),
                "layout": if lv.is_striped() { "striped" } else { "linear" },
                "select": ["--lv", full],
            })
        })
        .collect();
    Some(json!({
        "kind": "lvm2",
        "pv_uuid": pv.pv_uuid,
        "vg": vg.vg_name,
        "extent_size_bytes": vg.extent_size_bytes,
        "logical_volumes": lvs,
        "warnings": warnings,
    }))
}
