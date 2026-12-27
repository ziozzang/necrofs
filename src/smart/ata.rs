//! Pure-Rust decoders for ATA/ACS-4 `IDENTIFY DEVICE` and SMART attribute structures.
//!
//! Reference: INCITS 529 (ATA/ATAPI Command Set - 4, ACS-4, public):
//! - `IDENTIFY DEVICE` (`0xEC`, 512 bytes / 256 LE words)
//! - `SMART READ DATA` (`0xB0` / feature `0xD0`, 512 bytes)
//! - `SMART READ THRESHOLDS` (`0xB0` / feature `0xD1`, 512 bytes)

use crate::error::{Error, Result};
use serde::Serialize;
use std::collections::BTreeMap;

pub(crate) const SECTOR_LEN: usize = 512;

/// Key ATA SMART attribute IDs referenced by health assessment.
pub(crate) const ATTR_REALLOCATED_SECTOR_CT: u8 = 0x05;
pub(crate) const ATTR_POWER_ON_HOURS: u8 = 0x09;
pub(crate) const ATTR_POWER_CYCLE_COUNT: u8 = 0x0C;
pub(crate) const ATTR_REPORTED_UNCORRECT: u8 = 0xBB;
pub(crate) const ATTR_TEMPERATURE_CELSIUS: u8 = 0xC2;
pub(crate) const ATTR_CURRENT_PENDING_SECTOR: u8 = 0xC5;
pub(crate) const ATTR_OFFLINE_UNCORRECTABLE: u8 = 0xC6;
pub(crate) const ATTR_SSD_LIFE_LEFT: u8 = 0xE7;
pub(crate) const ATTR_TOTAL_LBAS_WRITTEN: u8 = 0xF1;

/// Parsed fields from a 512-byte ATA `IDENTIFY DEVICE` response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct AtaIdentify {
    pub serial: Option<String>,
    pub firmware: Option<String>,
    pub model: Option<String>,
    /// 64-bit World Wide Name formatted as 16 lowercase hex digits when supported and non-zero.
    pub wwn: Option<String>,
    /// `true` when word 217 equals `0x0001` (non-rotating SSD), `false` for HDD RPM, `None` otherwise.
    pub is_ssd: Option<bool>,
    /// Nominal media rotation rate in RPM when reporting a rotational HDD (`0x0401..=0xFFFE`).
    pub rotation_rate_rpm: Option<u16>,
    pub smart_supported: bool,
    pub smart_enabled: bool,
    pub trim_supported: bool,
    pub lba48_supported: bool,
    pub logical_sector_size: u32,
    pub physical_sector_size: u32,
    pub total_sectors: u64,
    pub capacity_bytes: u64,
}

/// One decoded ATA SMART attribute slot (joined with optional threshold data).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct AtaAttribute {
    pub id: u8,
    pub id_hex: String,
    pub name: String,
    pub flags: u16,
    pub prefail: bool,
    pub value: u8,
    pub worst: u8,
    pub threshold: Option<u8>,
    /// Raw 48-bit little-endian integer decoded from bytes 5..11.
    pub raw_value: u64,
    /// Decoded physical value for temperature (°C) or low 32-bit hours when relevant.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decoded_value: Option<i64>,
    pub raw_hex: String,
    pub failed: bool,
}

/// Combined ATA SMART Data + optional Thresholds report.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub(crate) struct AtaSmartReport {
    pub data_revision: u16,
    pub data_checksum_ok: bool,
    pub thresholds_revision: Option<u16>,
    pub thresholds_checksum_ok: Option<bool>,
    pub attributes: Vec<AtaAttribute>,
    pub reallocated_sectors: Option<u64>,
    pub power_on_hours: Option<u64>,
    pub power_cycle_count: Option<u64>,
    pub reported_uncorrect: Option<u64>,
    pub temperature_celsius: Option<i32>,
    pub current_pending_sectors: Option<u64>,
    pub offline_uncorrectable_sectors: Option<u64>,
    pub ssd_life_left_percent: Option<u8>,
    pub total_lbas_written: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tbw_tb: Option<f64>,
}

fn word_le(buf: &[u8], word: usize) -> u16 {
    let off = word * 2;
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

/// Decode ATA byte-swapped ASCII strings stored across inclusive word range `start..=end`.
fn decode_ata_string(buf: &[u8], start_word: usize, end_word: usize) -> Option<String> {
    let mut chars = String::with_capacity((end_word - start_word + 1) * 2);
    for word in start_word..=end_word {
        let off = word * 2;
        for b in [buf[off + 1], buf[off]] {
            if b == 0 {
                continue;
            }
            chars.push(if (0x20..=0x7E).contains(&b) {
                b as char
            } else {
                ' '
            });
        }
    }
    let trimmed = chars.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

/// Verify the ATA 512-byte SMART two's-complement checksum (sum of all 512 bytes mod 256 == 0).
pub(crate) fn verify_checksum(buf: &[u8; SECTOR_LEN]) -> bool {
    buf.iter().fold(0u8, |acc, &b| acc.wrapping_add(b)) == 0
}

/// Map a standard ATA SMART attribute ID to its common name.
pub(crate) fn attribute_name(id: u8) -> String {
    match id {
        0x01 => "Raw_Read_Error_Rate".into(),
        0x03 => "Spin_Up_Time".into(),
        0x04 => "Start_Stop_Count".into(),
        ATTR_REALLOCATED_SECTOR_CT => "Reallocated_Sector_Ct".into(),
        0x07 => "Seek_Error_Rate".into(),
        ATTR_POWER_ON_HOURS => "Power_On_Hours".into(),
        0x0A => "Spin_Retry_Count".into(),
        ATTR_POWER_CYCLE_COUNT => "Power_Cycle_Count".into(),
        0xB8 => "End-to-End_Error".into(),
        ATTR_REPORTED_UNCORRECT => "Reported_Uncorrect".into(),
        0xBC => "Command_Timeout".into(),
        0xBE => "Airflow_Temperature_Cel".into(),
        ATTR_TEMPERATURE_CELSIUS => "Temperature_Celsius".into(),
        0xC4 => "Reallocated_Event_Count".into(),
        ATTR_CURRENT_PENDING_SECTOR => "Current_Pending_Sector".into(),
        ATTR_OFFLINE_UNCORRECTABLE => "Offline_Uncorrectable".into(),
        0xC7 => "UDMA_CRC_Error_Count".into(),
        ATTR_SSD_LIFE_LEFT => "SSD_Life_Left".into(),
        0xE8 => "Available_Reservd_Space".into(),
        0xE9 => "Media_Wearout_Indicator".into(),
        ATTR_TOTAL_LBAS_WRITTEN => "Total_LBAs_Written".into(),
        0xF2 => "Total_LBAs_Read".into(),
        other => format!("Attribute_0x{other:02X}"),
    }
}

/// Parse a 512-byte ATA `IDENTIFY DEVICE` (`0xEC`) response.
pub(crate) fn parse_identify(buf: &[u8]) -> Result<AtaIdentify> {
    if buf.len() < SECTOR_LEN {
        return Err(Error::Invalid(format!(
            "ATA IDENTIFY DEVICE buffer too short: {} bytes (expected {SECTOR_LEN})",
            buf.len()
        )));
    }
    let serial = decode_ata_string(buf, 10, 19);
    let firmware = decode_ata_string(buf, 23, 26);
    let model = decode_ata_string(buf, 27, 46);

    let w82 = word_le(buf, 82);
    let w83 = word_le(buf, 83);
    let w85 = word_le(buf, 85);
    let w87 = word_le(buf, 87);
    let w106 = word_le(buf, 106);
    let w169 = word_le(buf, 169);
    let w217 = word_le(buf, 217);

    let smart_supported = (w82 & 0x0001) != 0;
    let smart_enabled = (w85 & 0x0001) != 0;
    let lba48_supported = (w83 & (1 << 10)) != 0;
    let trim_supported = (w169 & 0x0001) != 0;

    let (is_ssd, rotation_rate_rpm) = match w217 {
        0x0001 => (Some(true), None),
        0x0401..=0xFFFE => (Some(false), Some(w217)),
        _ => (None, None),
    };

    let wwn = if (w87 & (1 << 8)) != 0 {
        let words = [
            word_le(buf, 108),
            word_le(buf, 109),
            word_le(buf, 110),
            word_le(buf, 111),
        ];
        if words.iter().any(|&w| w != 0) {
            Some(format!(
                "{:04x}{:04x}{:04x}{:04x}",
                words[0], words[1], words[2], words[3]
            ))
        } else {
            None
        }
    } else {
        None
    };

    let w106_valid = (w106 & 0xC000) == 0x4000;
    let logical_sector_size = if w106_valid && (w106 & (1 << 12)) != 0 {
        let words_per_sector = u32::from(word_le(buf, 117)) | (u32::from(word_le(buf, 118)) << 16);
        let bytes = words_per_sector.saturating_mul(2);
        if bytes >= 512 { bytes } else { 512 }
    } else {
        512
    };
    let physical_sector_size = if w106_valid && (w106 & (1 << 13)) != 0 {
        let exp = u32::from(w106 & 0x000F);
        logical_sector_size.saturating_mul(1u32 << exp.min(12))
    } else {
        logical_sector_size
    };

    let lba28 = u64::from(word_le(buf, 60)) | (u64::from(word_le(buf, 61)) << 16);
    let lba48 = u64::from(word_le(buf, 100))
        | (u64::from(word_le(buf, 101)) << 16)
        | (u64::from(word_le(buf, 102)) << 32)
        | (u64::from(word_le(buf, 103)) << 48);
    let total_sectors = if lba48_supported && lba48 > 0 {
        lba48
    } else {
        lba28
    };
    let capacity_bytes = total_sectors.saturating_mul(u64::from(logical_sector_size));

    Ok(AtaIdentify {
        serial,
        firmware,
        model,
        wwn,
        is_ssd,
        rotation_rate_rpm,
        smart_supported,
        smart_enabled,
        trim_supported,
        lba48_supported,
        logical_sector_size,
        physical_sector_size,
        total_sectors,
        capacity_bytes,
    })
}

/// Parse a 512-byte ATA `SMART READ THRESHOLDS` (`0xB0`/`0xD1`) response.
pub(crate) fn parse_thresholds(buf: &[u8]) -> Result<(u16, bool, BTreeMap<u8, u8>)> {
    if buf.len() < SECTOR_LEN {
        return Err(Error::Invalid(format!(
            "ATA SMART thresholds buffer too short: {} bytes (expected {SECTOR_LEN})",
            buf.len()
        )));
    }
    let page: &[u8; SECTOR_LEN] = buf[..SECTOR_LEN].try_into().expect("checked length");
    let revision = u16::from_le_bytes([page[0], page[1]]);
    let checksum_ok = verify_checksum(page);
    let mut map = BTreeMap::new();
    for slot in 0..30 {
        let base = 2 + slot * 12;
        let id = page[base];
        if id != 0 {
            map.insert(id, page[base + 1]);
        }
    }
    Ok((revision, checksum_ok, map))
}

/// Parse a 512-byte ATA `SMART READ DATA` (`0xB0`/`0xD0`) response, optionally joining thresholds
/// and sector size from `IDENTIFY DEVICE` (for TBW computation from `Total_LBAs_Written`).
pub(crate) fn parse_smart_data(
    data: &[u8],
    thresholds: Option<&[u8]>,
    logical_sector_size: Option<u32>,
) -> Result<AtaSmartReport> {
    if data.len() < SECTOR_LEN {
        return Err(Error::Invalid(format!(
            "ATA SMART data buffer too short: {} bytes (expected {SECTOR_LEN})",
            data.len()
        )));
    }
    let page: &[u8; SECTOR_LEN] = data[..SECTOR_LEN].try_into().expect("checked length");
    let data_revision = u16::from_le_bytes([page[0], page[1]]);
    let data_checksum_ok = verify_checksum(page);

    let (thresholds_revision, thresholds_checksum_ok, thresh_map) = match thresholds {
        Some(raw) => {
            let (rev, ok, map) = parse_thresholds(raw)?;
            (Some(rev), Some(ok), map)
        }
        None => (None, None, BTreeMap::new()),
    };

    let mut attributes = Vec::new();
    let mut reallocated_sectors = None;
    let mut power_on_hours = None;
    let mut power_cycle_count = None;
    let mut reported_uncorrect = None;
    let mut temperature_celsius = None;
    let mut current_pending_sectors = None;
    let mut offline_uncorrectable_sectors = None;
    let mut ssd_life_left_percent = None;
    let mut total_lbas_written = None;

    for slot in 0..30 {
        let base = 2 + slot * 12;
        let id = page[base];
        if id == 0 {
            continue;
        }
        let flags = u16::from_le_bytes([page[base + 1], page[base + 2]]);
        let value = page[base + 3];
        let worst = page[base + 4];
        let raw_bytes = &page[base + 5..base + 11];
        let raw_value = u64::from_le_bytes([
            raw_bytes[0],
            raw_bytes[1],
            raw_bytes[2],
            raw_bytes[3],
            raw_bytes[4],
            raw_bytes[5],
            0,
            0,
        ]);
        let raw_hex = format!(
            "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            raw_bytes[5], raw_bytes[4], raw_bytes[3], raw_bytes[2], raw_bytes[1], raw_bytes[0]
        );
        let threshold = thresh_map.get(&id).copied();
        // Per ATA convention, threshold 0 means "always passing" (unused) and 0xFE is invalid.
        let failed = matches!(threshold, Some(t) if t > 0 && t < 0xFE && value <= t);

        let decoded_value = match id {
            ATTR_REALLOCATED_SECTOR_CT => {
                reallocated_sectors = Some(raw_value);
                Some(raw_value as i64)
            }
            ATTR_POWER_ON_HOURS => {
                let hours = raw_value & 0xFFFF_FFFF;
                power_on_hours = Some(hours);
                Some(hours as i64)
            }
            ATTR_POWER_CYCLE_COUNT => {
                power_cycle_count = Some(raw_value);
                Some(raw_value as i64)
            }
            ATTR_REPORTED_UNCORRECT => {
                reported_uncorrect = Some(raw_value);
                Some(raw_value as i64)
            }
            ATTR_TEMPERATURE_CELSIUS => {
                let temp_c = i32::from(raw_bytes[0]);
                temperature_celsius = Some(temp_c);
                Some(i64::from(temp_c))
            }
            ATTR_CURRENT_PENDING_SECTOR => {
                current_pending_sectors = Some(raw_value);
                Some(raw_value as i64)
            }
            ATTR_OFFLINE_UNCORRECTABLE => {
                offline_uncorrectable_sectors = Some(raw_value);
                Some(raw_value as i64)
            }
            ATTR_SSD_LIFE_LEFT => {
                ssd_life_left_percent = Some(value);
                Some(i64::from(value))
            }
            ATTR_TOTAL_LBAS_WRITTEN => {
                total_lbas_written = Some(raw_value);
                Some(raw_value as i64)
            }
            _ => None,
        };

        attributes.push(AtaAttribute {
            id,
            id_hex: format!("0x{id:02X}"),
            name: attribute_name(id),
            flags,
            prefail: (flags & 0x0001) != 0,
            value,
            worst,
            threshold,
            raw_value,
            decoded_value,
            raw_hex,
            failed,
        });
    }

    let tbw_tb = total_lbas_written.map(|lbas| {
        let sector = f64::from(logical_sector_size.unwrap_or(512));
        (lbas as f64) * sector / 1_000_000_000_000.0
    });

    Ok(AtaSmartReport {
        data_revision,
        data_checksum_ok,
        thresholds_revision,
        thresholds_checksum_ok,
        attributes,
        reallocated_sectors,
        power_on_hours,
        power_cycle_count,
        reported_uncorrect,
        temperature_celsius,
        current_pending_sectors,
        offline_uncorrectable_sectors,
        ssd_life_left_percent,
        total_lbas_written,
        tbw_tb,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_swapped_ascii(buf: &mut [u8], start_word: usize, end_word: usize, text: &str) {
        let total = (end_word - start_word + 1) * 2;
        let mut padded = vec![b' '; total];
        let bytes = text.as_bytes();
        padded[..bytes.len().min(total)].copy_from_slice(&bytes[..bytes.len().min(total)]);
        for (i, chunk) in padded.as_chunks::<2>().0.iter().enumerate() {
            let off = (start_word + i) * 2;
            buf[off] = chunk[1];
            buf[off + 1] = chunk[0];
        }
    }

    fn set_word(buf: &mut [u8], word: usize, val: u16) {
        let off = word * 2;
        buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
    }

    fn finalize_checksum(buf: &mut [u8; SECTOR_LEN]) {
        let sum = buf[..511].iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        buf[511] = 0u8.wrapping_sub(sum);
    }

    fn put_attr(buf: &mut [u8], slot: usize, id: u8, flags: u16, val: u8, worst: u8, raw: u64) {
        let off = 2 + slot * 12;
        buf[off] = id;
        buf[off + 1..off + 3].copy_from_slice(&flags.to_le_bytes());
        buf[off + 3] = val;
        buf[off + 4] = worst;
        let r = raw.to_le_bytes();
        buf[off + 5..off + 11].copy_from_slice(&r[..6]);
    }

    fn put_thresh(buf: &mut [u8], slot: usize, id: u8, threshold: u8) {
        let off = 2 + slot * 12;
        buf[off] = id;
        buf[off + 1] = threshold;
    }

    #[test]
    fn decodes_ata_identify_hdd_and_ssd() {
        let mut hdd = vec![0u8; SECTOR_LEN];
        write_swapped_ascii(&mut hdd, 10, 19, "WD-WCC4E1234567");
        write_swapped_ascii(&mut hdd, 23, 26, "82.00A82");
        write_swapped_ascii(&mut hdd, 27, 46, "WDC WD40EFRX-68WT0N0");
        set_word(&mut hdd, 82, 0x0001); // SMART supported
        set_word(&mut hdd, 83, 1 << 10); // LBA48
        set_word(&mut hdd, 85, 0x0001); // SMART enabled
        set_word(&mut hdd, 87, 1 << 8); // WWN supported
        // 4096-byte physical sectors, 512-byte logical (2^3 = 8)
        set_word(&mut hdd, 106, 0x4000 | (1 << 13) | 3);
        set_word(&mut hdd, 108, 0x5001);
        set_word(&mut hdd, 109, 0x4EE2);
        set_word(&mut hdd, 110, 0x0911);
        set_word(&mut hdd, 111, 0x2233);
        let lba48: u64 = 7_814_037_168; // 4 TB
        set_word(&mut hdd, 100, (lba48 & 0xFFFF) as u16);
        set_word(&mut hdd, 101, ((lba48 >> 16) & 0xFFFF) as u16);
        set_word(&mut hdd, 102, ((lba48 >> 32) & 0xFFFF) as u16);
        set_word(&mut hdd, 103, ((lba48 >> 48) & 0xFFFF) as u16);
        set_word(&mut hdd, 217, 5400);

        let parsed = parse_identify(&hdd).unwrap();
        assert_eq!(parsed.serial.as_deref(), Some("WD-WCC4E1234567"));
        assert_eq!(parsed.firmware.as_deref(), Some("82.00A82"));
        assert_eq!(parsed.model.as_deref(), Some("WDC WD40EFRX-68WT0N0"));
        assert_eq!(parsed.wwn.as_deref(), Some("50014ee209112233"));
        assert_eq!(parsed.is_ssd, Some(false));
        assert_eq!(parsed.rotation_rate_rpm, Some(5400));
        assert!(!parsed.trim_supported);
        assert_eq!(parsed.logical_sector_size, 512);
        assert_eq!(parsed.physical_sector_size, 4096);
        assert_eq!(parsed.capacity_bytes, lba48 * 512);

        let mut ssd = hdd.clone();
        set_word(&mut ssd, 169, 0x0001); // TRIM / DSM
        set_word(&mut ssd, 217, 0x0001); // non-rotating
        let ssd_parsed = parse_identify(&ssd).unwrap();
        assert_eq!(ssd_parsed.is_ssd, Some(true));
        assert_eq!(ssd_parsed.rotation_rate_rpm, None);
        assert!(ssd_parsed.trim_supported);
    }

    #[test]
    fn decodes_smart_data_thresholds_and_checksum() {
        let mut data = [0u8; SECTOR_LEN];
        data[0..2].copy_from_slice(&16u16.to_le_bytes());
        put_attr(&mut data, 0, ATTR_REALLOCATED_SECTOR_CT, 0x0033, 95, 95, 4);
        put_attr(&mut data, 1, ATTR_POWER_ON_HOURS, 0x0032, 99, 99, 8760);
        put_attr(&mut data, 2, ATTR_POWER_CYCLE_COUNT, 0x0032, 99, 99, 51);
        put_attr(&mut data, 3, ATTR_REPORTED_UNCORRECT, 0x0032, 99, 99, 1);
        put_attr(
            &mut data,
            4,
            ATTR_TEMPERATURE_CELSIUS,
            0x0022,
            62,
            55,
            38 | (45 << 32),
        );
        put_attr(
            &mut data,
            5,
            ATTR_CURRENT_PENDING_SECTOR,
            0x0012,
            100,
            100,
            2,
        );
        put_attr(
            &mut data,
            6,
            ATTR_OFFLINE_UNCORRECTABLE,
            0x0010,
            100,
            100,
            0,
        );
        put_attr(&mut data, 7, ATTR_SSD_LIFE_LEFT, 0x0013, 88, 88, 0);
        put_attr(
            &mut data,
            8,
            ATTR_TOTAL_LBAS_WRITTEN,
            0x0032,
            100,
            100,
            2_000_000_000,
        );
        finalize_checksum(&mut data);

        let mut thresh = [0u8; SECTOR_LEN];
        thresh[0..2].copy_from_slice(&16u16.to_le_bytes());
        put_thresh(&mut thresh, 0, ATTR_REALLOCATED_SECTOR_CT, 10);
        put_thresh(&mut thresh, 1, ATTR_SSD_LIFE_LEFT, 10);
        finalize_checksum(&mut thresh);

        let report = parse_smart_data(&data, Some(&thresh), Some(512)).unwrap();
        assert!(report.data_checksum_ok);
        assert_eq!(report.thresholds_checksum_ok, Some(true));
        assert_eq!(report.reallocated_sectors, Some(4));
        assert_eq!(report.power_on_hours, Some(8760));
        assert_eq!(report.power_cycle_count, Some(51));
        assert_eq!(report.reported_uncorrect, Some(1));
        assert_eq!(report.temperature_celsius, Some(38));
        assert_eq!(report.current_pending_sectors, Some(2));
        assert_eq!(report.offline_uncorrectable_sectors, Some(0));
        assert_eq!(report.ssd_life_left_percent, Some(88));
        assert_eq!(report.total_lbas_written, Some(2_000_000_000));
        assert!((report.tbw_tb.unwrap() - 1.024).abs() < 1e-9);
        assert!(report.attributes.iter().all(|a| !a.failed));

        // Corrupt checksum and push value <= threshold.
        put_attr(&mut data, 0, ATTR_REALLOCATED_SECTOR_CT, 0x0033, 10, 10, 4);
        let bad = parse_smart_data(&data, Some(&thresh), Some(512)).unwrap();
        assert!(!bad.data_checksum_ok);
        assert!(bad.attributes.iter().find(|a| a.id == 0x05).unwrap().failed);
    }
}
