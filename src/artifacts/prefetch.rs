//! Pure-Rust Windows Prefetch (`.pf`) parser (`SCCA` v17/23/26/30 + `MAM\x04` detection).

use serde::Serialize;

/// Parsed Windows Prefetch artifact summary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PrefetchArtifact {
    pub path: String,
    pub deleted: bool,
    pub compressed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compression: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uncompressed_size: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format_version: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executable: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefetch_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub last_run_timestamps: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Parse an uncompressed `SCCA` (v17/23/26/30) or compressed `MAM\x04` Windows Prefetch file.
pub fn parse(path: &str, deleted: bool, data: &[u8]) -> Option<PrefetchArtifact> {
    if data.len() < 8 {
        return None;
    }

    // Windows 10/11 compressed Prefetch (`MAM\x04`, or legacy `MAM\x02`/`MAM\x03`).
    if data.starts_with(b"MAM") && matches!(data[3], 2..=4) {
        let uncompressed_size = le32(data, 4);
        let exe_hint = executable_from_pf_path(path);
        return Some(PrefetchArtifact {
            path: path.to_owned(),
            deleted,
            compressed: true,
            compression: Some(if data[3] == 4 {
                "XPRESS_HUFFMAN".to_owned()
            } else {
                format!("MAM_V{}", data[3])
            }),
            uncompressed_size,
            format_version: None,
            executable: exe_hint,
            prefetch_hash: None,
            run_count: None,
            last_run_timestamps: Vec::new(),
            note: Some(
                "Compressed Windows Prefetch header detected (MAM); full XPRESS Huffman decompression is not implemented in this zero-dependency parser.".to_owned(),
            ),
        });
    }

    // Uncompressed Prefetch (`SCCA` magic at offset 4).
    if data.len() < 0x54 || data.get(4..8)? != b"SCCA" {
        return None;
    }
    let version = le32(data, 0)?;
    if !matches!(version, 17 | 23 | 26 | 30) {
        return None;
    }

    let executable = data.get(0x10..0x4C).and_then(decode_utf16le_nul);
    let prefetch_hash = le32(data, 0x4C).map(|h| format!("{h:08X}"));

    let mut last_run_timestamps = Vec::new();
    let run_count = match version {
        17 => {
            if let Some(ft) = le64(data, 0x78).and_then(super::filetime_to_rfc3339) {
                last_run_timestamps.push(ft);
            }
            le32(data, 0x90)
        }
        23 => {
            if let Some(ft) = le64(data, 0x80).and_then(super::filetime_to_rfc3339) {
                last_run_timestamps.push(ft);
            }
            le32(data, 0x98)
        }
        26 => {
            for idx in 0..8usize {
                if let Some(ft) = le64(data, 0x80 + idx * 8).and_then(super::filetime_to_rfc3339) {
                    last_run_timestamps.push(ft);
                }
            }
            le32(data, 0xD0)
        }
        30 => {
            for idx in 0..8usize {
                if let Some(ft) = le64(data, 0x80 + idx * 8).and_then(super::filetime_to_rfc3339) {
                    last_run_timestamps.push(ft);
                }
            }
            // Windows 10 v1903+ shifted run_count to 0xCC (metrics_array_offset == 0x128/0x12C).
            let metrics_off = le32(data, 0x54).unwrap_or(0);
            if matches!(metrics_off, 0x128 | 0x12C) {
                le32(data, 0xCC)
            } else {
                le32(data, 0xD0)
            }
        }
        _ => None,
    };

    Some(PrefetchArtifact {
        path: path.to_owned(),
        deleted,
        compressed: false,
        compression: None,
        uncompressed_size: None,
        format_version: Some(version),
        executable,
        prefetch_hash,
        run_count,
        last_run_timestamps,
        note: None,
    })
}

fn executable_from_pf_path(path: &str) -> Option<String> {
    let name = path.rsplit(['/', '\\']).next()?;
    let stem = name
        .strip_suffix(".pf")
        .or_else(|| name.strip_suffix(".PF"))?;
    let (exe, hash) = stem.rsplit_once('-')?;
    if hash.len() == 8 && hash.bytes().all(|b| b.is_ascii_hexdigit()) && !exe.is_empty() {
        Some(exe.to_owned())
    } else {
        None
    }
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*b.get(at..)?.first_chunk()?))
}

fn le64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(*b.get(at..)?.first_chunk()?))
}

fn decode_utf16le_nul(b: &[u8]) -> Option<String> {
    let mut units = Vec::new();
    for pair in b.as_chunks::<2>().0 {
        let u = u16::from_le_bytes(*pair);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    let s = String::from_utf16_lossy(&units);
    (!s.is_empty()).then_some(s)
}
