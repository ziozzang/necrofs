//! Download provenance extractors: Windows `Zone.Identifier` NTFS Alternate Data Streams
//! and macOS `com.apple.quarantine` extended attributes (across live and deleted files).

use serde::Serialize;

/// Parsed Windows `Zone.Identifier` Alternate Data Stream (`[ZoneTransfer]`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ZoneIdentifierArtifact {
    pub path: String,
    pub deleted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zone_id: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zone_label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub referrer_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_zone_id: Option<u32>,
}

/// Parsed macOS `com.apple.quarantine` extended attribute.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct QuarantineArtifact {
    pub path: String,
    pub deleted: bool,
    pub flags: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp_unix: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
}

/// Parse a Windows `Zone.Identifier` ADS payload (UTF-8 or UTF-16LE with optional BOM).
pub fn parse_zone_identifier(
    path: &str,
    deleted: bool,
    bytes: &[u8],
) -> Option<ZoneIdentifierArtifact> {
    let text = decode_text(bytes)?;
    let mut zone_id = None;
    let mut referrer_url = None;
    let mut host_url = None;
    let mut app_zone_id = None;
    let mut saw_field = false;

    for raw_line in text.lines() {
        let line = raw_line.trim().trim_matches('\0');
        if line.is_empty() || line.starts_with('[') || line.starts_with(';') {
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let k = key.trim();
        let v = val.trim();
        if v.is_empty() {
            continue;
        }
        if k.eq_ignore_ascii_case("ZoneId") {
            zone_id = v.parse::<u32>().ok();
            saw_field |= zone_id.is_some();
        } else if k.eq_ignore_ascii_case("ReferrerUrl") {
            referrer_url = Some(v.to_owned());
            saw_field = true;
        } else if k.eq_ignore_ascii_case("HostUrl") {
            host_url = Some(v.to_owned());
            saw_field = true;
        } else if k.eq_ignore_ascii_case("AppZoneId") {
            app_zone_id = v.parse::<u32>().ok();
            saw_field |= app_zone_id.is_some();
        }
    }

    if !saw_field {
        return None;
    }

    let zone_label = zone_id.map(|id| {
        match id {
            0 => "LocalMachine",
            1 => "Intranet",
            2 => "TrustedSites",
            3 => "Internet",
            4 => "RestrictedSites",
            _ => "Unknown",
        }
        .to_owned()
    });

    Some(ZoneIdentifierArtifact {
        path: path.to_owned(),
        deleted,
        zone_id,
        zone_label,
        referrer_url,
        host_url,
        app_zone_id,
    })
}

/// Parse a macOS `com.apple.quarantine` extended attribute payload
/// (`<flags_hex>;<timestamp_hex>;<agent>;<uuid>`).
pub fn parse_quarantine(path: &str, deleted: bool, bytes: &[u8]) -> Option<QuarantineArtifact> {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let text = std::str::from_utf8(&bytes[..end]).ok()?.trim();
    if text.is_empty() {
        return None;
    }
    let parts: Vec<&str> = text.splitn(4, ';').collect();
    if parts.len() < 3 {
        return None;
    }
    let flags = parts[0].trim().to_owned();
    if flags.is_empty() || !flags.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let ts_hex = parts[1].trim();
    let timestamp_unix = (!ts_hex.is_empty())
        .then(|| u64::from_str_radix(ts_hex, 16).ok())
        .flatten()
        .and_then(|secs| i64::try_from(secs).ok());
    let timestamp = timestamp_unix.and_then(super::unix_to_rfc3339);
    let agent = {
        let a = parts[2].trim();
        (!a.is_empty()).then(|| a.to_owned())
    };
    let uuid = parts
        .get(3)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    Some(QuarantineArtifact {
        path: path.to_owned(),
        deleted,
        flags,
        timestamp_unix,
        timestamp,
        agent,
        uuid,
    })
}

fn decode_text(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let units: Vec<u16> = rest
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        return Some(String::from_utf16_lossy(&units));
    }
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return Some(String::from_utf8_lossy(rest).into_owned());
    }
    // Heuristic for UTF-16LE without BOM.
    if bytes.len() >= 4 && bytes.len().is_multiple_of(2) && bytes[1] == 0 {
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        return Some(String::from_utf16_lossy(&units));
    }
    Some(String::from_utf8_lossy(bytes).into_owned())
}
