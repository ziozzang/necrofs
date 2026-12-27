//! Pure-Rust Windows Event Log (`.evtx`) header, chunk, record, and BinXML summary parser.
//!
//! Parses public `ElfFile\0` / `ElfChnk\0` structures without external crates or GPL source.

use serde::Serialize;

const FILE_MAGIC: &[u8; 8] = b"ElfFile\0";
const CHUNK_MAGIC: &[u8; 8] = b"ElfChnk\0";
const RECORD_MAGIC: u32 = 0x0000_2A2A;
const CHUNK_SIZE: usize = 65_536;
const CHUNK_RECORDS_OFF: usize = 0x200;
const MAX_CHUNKS: usize = 4_096;
const MAX_BINXML_STRINGS: usize = 32;

/// Summary extracted from one Windows Event Log (`.evtx`) file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EvtxArtifact {
    pub path: String,
    pub deleted: bool,
    pub major_version: u16,
    pub minor_version: u16,
    pub header_chunk_count: u16,
    pub chunks_parsed: usize,
    pub record_count: u64,
    pub next_record_id: u64,
    pub dirty: bool,
    pub full: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_event_time: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_event_time: Option<String>,
    pub binxml_fragments: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub binxml_strings_sample: Vec<String>,
}

/// Parse an `.evtx` binary file into header, chunk, record-count, timestamp, and BinXML summaries.
pub fn parse(path: &str, deleted: bool, data: &[u8]) -> Option<EvtxArtifact> {
    if data.len() < 128 || data.get(0..8)? != FILE_MAGIC {
        return None;
    }

    let next_record_id = le64(data, 0x18)?;
    let minor_version = le16(data, 0x24)?;
    let major_version = le16(data, 0x26)?;
    let header_block_size = usize::from(le16(data, 0x28)?);
    let header_chunk_count = le16(data, 0x2A)?;
    let flags = le32(data, 0x78)?;
    let dirty = flags & 0x1 != 0;
    let full = flags & 0x2 != 0;

    let first_chunk_off = if (128..=65_536).contains(&header_block_size) {
        header_block_size
    } else {
        4096
    };

    let mut chunks_parsed = 0usize;
    let mut record_count = 0u64;
    let mut first_raw: Option<u64> = None;
    let mut last_raw: Option<u64> = None;
    let mut binxml_fragments = 0u64;
    let mut binxml_strings_sample: Vec<String> = Vec::new();

    let mut chunk_off = first_chunk_off;
    while chunk_off < data.len() && chunks_parsed < MAX_CHUNKS {
        let avail = data.len() - chunk_off;
        let chunk_len = avail.min(CHUNK_SIZE);
        if chunk_len < CHUNK_RECORDS_OFF {
            break;
        }
        let chunk = &data[chunk_off..chunk_off + chunk_len];
        if chunk.get(0..8) != Some(CHUNK_MAGIC.as_slice()) {
            chunk_off = chunk_off.saturating_add(CHUNK_SIZE);
            continue;
        }
        chunks_parsed += 1;

        let free_space_off = (le32(chunk, 0x30).unwrap_or(chunk_len as u32) as usize)
            .clamp(CHUNK_RECORDS_OFF, chunk_len);
        let mut rpos = CHUNK_RECORDS_OFF;
        let mut guard = 0usize;
        while rpos + 28 <= free_space_off && guard < 16_384 {
            guard += 1;
            if le32(chunk, rpos) != Some(RECORD_MAGIC) {
                break;
            }
            let rec_size = le32(chunk, rpos + 4).unwrap_or(0) as usize;
            if !(28..=CHUNK_SIZE).contains(&rec_size) {
                break;
            }
            let Some(rend) = rpos.checked_add(rec_size).filter(|&e| e <= chunk_len) else {
                break;
            };
            let written_time = le64(chunk, rpos + 0x10).unwrap_or(0);
            if written_time != 0 && super::filetime_to_unix(written_time).is_some() {
                first_raw = Some(first_raw.map_or(written_time, |prev| prev.min(written_time)));
                last_raw = Some(last_raw.map_or(written_time, |prev| prev.max(written_time)));
            }
            let payload = &chunk[rpos + 0x18..rend - 4];
            if payload.first() == Some(&0x0F) {
                binxml_fragments += 1;
            }
            if binxml_strings_sample.len() < MAX_BINXML_STRINGS {
                extract_binxml_strings(payload, &mut binxml_strings_sample);
            }
            record_count += 1;
            rpos = rend;
        }

        chunk_off = chunk_off.saturating_add(CHUNK_SIZE);
    }

    Some(EvtxArtifact {
        path: path.to_owned(),
        deleted,
        major_version,
        minor_version,
        header_chunk_count,
        chunks_parsed,
        record_count,
        next_record_id,
        dirty,
        full,
        first_event_time: first_raw.and_then(super::filetime_to_rfc3339),
        last_event_time: last_raw.and_then(super::filetime_to_rfc3339),
        binxml_fragments,
        binxml_strings_sample,
    })
}

/// Extract a bounded sample of readable UTF-16LE text tokens from a BinXML fragment body.
fn extract_binxml_strings(payload: &[u8], out: &mut Vec<String>) {
    let mut i = 0usize;
    while i + 8 <= payload.len() && out.len() < MAX_BINXML_STRINGS {
        let mut units = Vec::new();
        let mut j = i;
        while j + 1 < payload.len() && units.len() < 80 {
            let u = u16::from_le_bytes([payload[j], payload[j + 1]]);
            if (0x20..=0x7E).contains(&u) {
                units.push(u);
                j += 2;
            } else {
                break;
            }
        }
        if units.len() >= 4 {
            let s = String::from_utf16_lossy(&units);
            if !out.contains(&s) {
                out.push(s);
            }
            i = j + 2;
        } else {
            i += 2;
        }
    }
}

fn le16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(*b.get(at..)?.first_chunk()?))
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*b.get(at..)?.first_chunk()?))
}

fn le64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(*b.get(at..)?.first_chunk()?))
}
