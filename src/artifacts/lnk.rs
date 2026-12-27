//! Pure-Rust MS-SHLLINK (`.lnk`) binary shortcut parser.
//!
//! Reference: Microsoft Open Specification `[MS-SHLLINK]` (Shell Link Binary File Format).

use serde::Serialize;

const HEADER_SIZE: u32 = 0x4C;
const LINK_CLSID: [u8; 16] = [
    0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];

// LinkFlags bits
const HAS_LINK_TARGET_ID_LIST: u32 = 1 << 0;
const HAS_LINK_INFO: u32 = 1 << 1;
const HAS_NAME: u32 = 1 << 2;
const HAS_RELATIVE_PATH: u32 = 1 << 3;
const HAS_WORKING_DIR: u32 = 1 << 4;
const HAS_ARGUMENTS: u32 = 1 << 5;
const HAS_ICON_LOCATION: u32 = 1 << 6;
const IS_UNICODE: u32 = 1 << 7;

// LinkInfoFlags bits
const VOLUME_ID_AND_LOCAL_BASE_PATH: u32 = 1 << 0;
const COMMON_NETWORK_RELATIVE_LINK_AND_PATH_SUFFIX: u32 = 1 << 1;

// ExtraData signatures
const TRACKER_DATA_BLOCK_SIG: u32 = 0xA000_0003;

/// Parsed fields extracted from a Windows `.lnk` shortcut file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LnkArtifact {
    pub path: String,
    pub deleted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub creation_time: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_time: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub write_time: Option<String>,
    pub file_size: u32,
    pub file_attributes: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_base_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network_share: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub common_path_suffix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relative_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub working_dir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arguments: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon_location: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<String>,
}

/// Parse an MS-SHLLINK `.lnk` byte slice strictly read-only. Returns `None` if magic/header fails.
pub fn parse(path: &str, deleted: bool, data: &[u8]) -> Option<LnkArtifact> {
    if data.len() < HEADER_SIZE as usize {
        return None;
    }
    if le32(data, 0x00)? != HEADER_SIZE {
        return None;
    }
    if data.get(0x04..0x14)? != LINK_CLSID {
        return None;
    }

    let flags = le32(data, 0x14)?;
    let file_attributes = le32(data, 0x18)?;
    let creation_time = super::filetime_to_rfc3339(le64(data, 0x1C)?);
    let access_time = super::filetime_to_rfc3339(le64(data, 0x24)?);
    let write_time = super::filetime_to_rfc3339(le64(data, 0x2C)?);
    let file_size = le32(data, 0x34)?;

    let mut pos = HEADER_SIZE as usize;

    // 1. Optional LinkTargetIDList
    if flags & HAS_LINK_TARGET_ID_LIST != 0 {
        let id_len = usize::from(le16(data, pos)?);
        pos = pos.checked_add(2)?.checked_add(id_len)?;
        if pos > data.len() {
            return None;
        }
    }

    // 2. Optional LinkInfo
    let mut local_base_path = None;
    let mut network_share = None;
    let mut common_path_suffix = None;
    if flags & HAS_LINK_INFO != 0
        && let Some(info_size) = le32(data, pos).map(|n| n as usize)
        && info_size >= 0x1C
        && let Some(info_end) = pos.checked_add(info_size).filter(|&e| e <= data.len())
    {
        let info = &data[pos..info_end];
        let hdr_size = le32(info, 0x04).unwrap_or(0) as usize;
        let info_flags = le32(info, 0x08).unwrap_or(0);
        let local_off = le32(info, 0x10).unwrap_or(0) as usize;
        let net_off = le32(info, 0x14).unwrap_or(0) as usize;
        let suffix_off = le32(info, 0x18).unwrap_or(0) as usize;

        let (local_off_u, suffix_off_u) = if hdr_size >= 0x24 && info.len() >= 0x24 {
            (
                le32(info, 0x1C).unwrap_or(0) as usize,
                le32(info, 0x20).unwrap_or(0) as usize,
            )
        } else {
            (0, 0)
        };

        if info_flags & VOLUME_ID_AND_LOCAL_BASE_PATH != 0 {
            if local_off_u > 0 && local_off_u < info.len() {
                local_base_path = read_cstr_utf16le(&info[local_off_u..]);
            }
            if local_base_path.is_none() && local_off > 0 && local_off < info.len() {
                local_base_path = read_cstr_ascii(&info[local_off..]);
            }
        }

        if info_flags & COMMON_NETWORK_RELATIVE_LINK_AND_PATH_SUFFIX != 0
            && net_off > 0
            && net_off + 0x14 <= info.len()
        {
            let net = &info[net_off..];
            let net_name_off = le32(net, 0x08).unwrap_or(0) as usize;
            let net_name_off_u = if net_name_off > 0x14 && net.len() >= 0x18 {
                le32(net, 0x14).unwrap_or(0) as usize
            } else {
                0
            };
            if net_name_off_u > 0 && net_name_off_u < net.len() {
                network_share = read_cstr_utf16le(&net[net_name_off_u..]);
            }
            if network_share.is_none() && net_name_off > 0 && net_name_off < net.len() {
                network_share = read_cstr_ascii(&net[net_name_off..]);
            }
        }

        if suffix_off_u > 0 && suffix_off_u < info.len() {
            common_path_suffix = read_cstr_utf16le(&info[suffix_off_u..]);
        }
        if common_path_suffix.is_none() && suffix_off > 0 && suffix_off < info.len() {
            common_path_suffix = read_cstr_ascii(&info[suffix_off..]);
        }

        pos = info_end;
    }

    // 3. Optional StringData entries (strict MS-SHLLINK flag order)
    let unicode = flags & IS_UNICODE != 0;
    let mut read_string = |present: bool| -> Option<String> {
        if !present || pos + 2 > data.len() {
            return None;
        }
        let count = usize::from(le16(data, pos)?);
        let byte_len = if unicode {
            count.checked_mul(2)?
        } else {
            count
        };
        let start = pos + 2;
        let end = start.checked_add(byte_len)?;
        if end > data.len() {
            return None;
        }
        let raw = &data[start..end];
        pos = end;
        let s = if unicode {
            decode_utf16le_exact(raw)
        } else {
            String::from_utf8_lossy(raw).into_owned()
        };
        let trimmed = s.trim_end_matches('\0');
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    };

    let name = read_string(flags & HAS_NAME != 0);
    let relative_path = read_string(flags & HAS_RELATIVE_PATH != 0);
    let working_dir = read_string(flags & HAS_WORKING_DIR != 0);
    let arguments = read_string(flags & HAS_ARGUMENTS != 0);
    let icon_location = read_string(flags & HAS_ICON_LOCATION != 0);

    // 4. Optional ExtraData blocks (extract TrackerDataBlock machine_id)
    let mut machine_id = None;
    let mut guard = 0usize;
    while pos + 4 <= data.len() && guard < 128 {
        guard += 1;
        let block_size = le32(data, pos).unwrap_or(0) as usize;
        if block_size < 4 {
            break;
        }
        let Some(end) = pos.checked_add(block_size).filter(|&e| e <= data.len()) else {
            break;
        };
        if block_size >= 0x60
            && le32(data, pos + 4) == Some(TRACKER_DATA_BLOCK_SIG)
            && let Some(raw_mid) = data.get(pos + 0x10..pos + 0x20)
        {
            let nul = raw_mid
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(raw_mid.len());
            let s = String::from_utf8_lossy(&raw_mid[..nul]).trim().to_owned();
            if !s.is_empty() {
                machine_id = Some(s);
            }
        }
        pos = end;
    }

    Some(LnkArtifact {
        path: path.to_owned(),
        deleted,
        creation_time,
        access_time,
        write_time,
        file_size,
        file_attributes,
        local_base_path,
        network_share,
        common_path_suffix,
        name,
        relative_path,
        working_dir,
        arguments,
        icon_location,
        machine_id,
    })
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

fn read_cstr_ascii(b: &[u8]) -> Option<String> {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    let s = String::from_utf8_lossy(&b[..end]).into_owned();
    (!s.is_empty()).then_some(s)
}

fn read_cstr_utf16le(b: &[u8]) -> Option<String> {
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

fn decode_utf16le_exact(b: &[u8]) -> String {
    let units: Vec<u16> = b
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    String::from_utf16_lossy(&units)
}
