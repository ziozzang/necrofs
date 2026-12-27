//! Pure-Rust decoders for NVMe 2.0 Base Specification Identify and SMART/Health structures.
//!
//! Reference: NVM Express Base Specification, Revision 2.0 (public):
//! - Identify Controller (`CNS = 0x01`, 4096 bytes)
//! - Identify Namespace (`CNS = 0x00`, 4096 bytes)
//! - SMART / Health Information Log Page (`LID = 0x02`, 512 bytes)

use crate::error::{Error, Result};
use serde::Serialize;

pub(crate) const IDENTIFY_LEN: usize = 4096;
pub(crate) const SMART_LOG_LEN: usize = 512;

/// `critical_warning` bit definitions from NVMe 2.0 SMART/Health Information Log Page.
pub(crate) const CRIT_SPARE_BELOW_THRESHOLD: u8 = 1 << 0;
pub(crate) const CRIT_TEMPERATURE_EXCEEDED: u8 = 1 << 1;
pub(crate) const CRIT_RELIABILITY_DEGRADED: u8 = 1 << 2;
pub(crate) const CRIT_MEDIA_READ_ONLY: u8 = 1 << 3;
pub(crate) const CRIT_VOLATILE_BACKUP_FAILED: u8 = 1 << 4;
pub(crate) const CRIT_PMR_READ_ONLY: u8 = 1 << 5;

/// Each `data_units_read` / `data_units_written` unit equals 1,000 * 512 bytes (512,000 bytes).
pub(crate) const DATA_UNIT_BYTES: u128 = 512_000;

/// Parsed fields from an NVMe Identify Controller data structure (4096 bytes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct NvmeIdentifyController {
    pub pci_vendor_id: u16,
    pub pci_subsystem_vendor_id: u16,
    pub serial: Option<String>,
    pub model: Option<String>,
    pub firmware: Option<String>,
    /// 24-bit IEEE OUI formatted as 6 uppercase hex digits (MSB first).
    pub ieee_oui: Option<String>,
    pub num_namespaces: u32,
    pub trim_supported: bool,
    pub subsystem_nqn: Option<String>,
}

/// Parsed identity and capacity fields from an NVMe Identify Namespace data structure (4096 bytes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct NvmeIdentifyNamespace {
    pub size_blocks: u64,
    pub capacity_blocks: u64,
    pub sector_size: Option<u32>,
    pub size_bytes: Option<u64>,
    pub nguid: Option<String>,
    pub eui64: Option<String>,
    /// Canonical WWN string derived from EUI-64 (`eui.<hex>`) or NGUID (`nguid.<hex>`).
    pub wwn: Option<String>,
}

/// Decoded flags from the NVMe SMART/Health `critical_warning` byte.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CriticalWarningFlags {
    pub available_spare_below_threshold: bool,
    pub temperature_threshold_exceeded: bool,
    pub nvm_subsystem_reliability_degraded: bool,
    pub media_read_only: bool,
    pub volatile_memory_backup_failed: bool,
    pub persistent_memory_read_only: bool,
}

impl CriticalWarningFlags {
    pub(crate) fn from_byte(mask: u8) -> Self {
        Self {
            available_spare_below_threshold: (mask & CRIT_SPARE_BELOW_THRESHOLD) != 0,
            temperature_threshold_exceeded: (mask & CRIT_TEMPERATURE_EXCEEDED) != 0,
            nvm_subsystem_reliability_degraded: (mask & CRIT_RELIABILITY_DEGRADED) != 0,
            media_read_only: (mask & CRIT_MEDIA_READ_ONLY) != 0,
            volatile_memory_backup_failed: (mask & CRIT_VOLATILE_BACKUP_FAILED) != 0,
            persistent_memory_read_only: (mask & CRIT_PMR_READ_ONLY) != 0,
        }
    }

    pub(crate) fn active_descriptions(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.available_spare_below_threshold {
            out.push("available spare dropped below threshold");
        }
        if self.temperature_threshold_exceeded {
            out.push("temperature threshold exceeded");
        }
        if self.nvm_subsystem_reliability_degraded {
            out.push("NVM subsystem reliability degraded");
        }
        if self.media_read_only {
            out.push("media placed in read-only mode");
        }
        if self.volatile_memory_backup_failed {
            out.push("volatile memory backup device failed");
        }
        if self.persistent_memory_read_only {
            out.push("persistent memory region read-only");
        }
        out
    }
}

/// Parsed fields from NVMe Log Page `0x02` (SMART / Health Information, 512 bytes).
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct NvmeSmartLog {
    pub critical_warning: u8,
    pub critical_warning_flags: CriticalWarningFlags,
    pub composite_temperature_kelvin: u16,
    pub temperature_celsius: Option<i32>,
    pub available_spare: u8,
    pub available_spare_threshold: u8,
    pub percentage_used: u8,
    pub endurance_group_critical_warning_summary: u8,
    pub data_units_read: u64,
    pub data_units_written: u64,
    pub bytes_read: u64,
    pub bytes_written: u64,
    /// Decimal terabytes written (1 TB = 10^12 bytes).
    pub tbw_tb: f64,
    pub host_read_commands: u64,
    pub host_write_commands: u64,
    pub controller_busy_time_minutes: u64,
    pub power_cycles: u64,
    pub power_on_hours: u64,
    pub unsafe_shutdowns: u64,
    pub media_errors: u64,
    pub num_err_log_entries: u64,
    pub warning_composite_temp_time_minutes: u32,
    pub critical_composite_temp_time_minutes: u32,
    pub temperature_sensors_celsius: Vec<i32>,
}

fn u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

fn u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]
fn u64_le(buf: &[u8], off: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&buf[off..off + 8]);
    u64::from_le_bytes(b)
}

fn u128_le(buf: &[u8], off: usize) -> u128 {
    let mut b = [0u8; 16];
    b.copy_from_slice(&buf[off..off + 16]);
    u128::from_le_bytes(b)
}

fn saturating_u64(v: u128) -> u64 {
    u64::try_from(v).unwrap_or(u64::MAX)
}

fn clean_ascii(bytes: &[u8]) -> Option<String> {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let s: String = bytes[..end]
        .iter()
        .map(|&b| {
            if (0x20..=0x7E).contains(&b) {
                b as char
            } else {
                ' '
            }
        })
        .collect();
    let trimmed = s.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

#[cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]
fn hex_if_nonzero(bytes: &[u8]) -> Option<String> {
    if bytes.iter().all(|&b| b == 0) {
        return None;
    }
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    Some(out)
}

/// Parse a 4096-byte NVMe Identify Controller (`CNS = 0x01`) buffer.
pub(crate) fn parse_identify_controller(buf: &[u8]) -> Result<NvmeIdentifyController> {
    if buf.len() < IDENTIFY_LEN {
        return Err(Error::Invalid(format!(
            "NVMe Identify Controller buffer too short: {} bytes (expected {IDENTIFY_LEN})",
            buf.len()
        )));
    }
    let ieee_raw = [buf[75], buf[74], buf[73]];
    let ieee_oui = (ieee_raw != [0, 0, 0])
        .then(|| format!("{:02X}{:02X}{:02X}", ieee_raw[0], ieee_raw[1], ieee_raw[2]));
    let oncs = u16_le(buf, 520);
    Ok(NvmeIdentifyController {
        pci_vendor_id: u16_le(buf, 0),
        pci_subsystem_vendor_id: u16_le(buf, 2),
        serial: clean_ascii(&buf[4..24]),
        model: clean_ascii(&buf[24..64]),
        firmware: clean_ascii(&buf[64..72]),
        ieee_oui,
        num_namespaces: u32_le(buf, 516),
        trim_supported: (oncs & (1 << 2)) != 0,
        subsystem_nqn: clean_ascii(&buf[768..1024]),
    })
}

/// Parse a 4096-byte NVMe Identify Namespace (`CNS = 0x00`) buffer.
#[cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]
pub(crate) fn parse_identify_namespace(buf: &[u8]) -> Result<NvmeIdentifyNamespace> {
    if buf.len() < IDENTIFY_LEN {
        return Err(Error::Invalid(format!(
            "NVMe Identify Namespace buffer too short: {} bytes (expected {IDENTIFY_LEN})",
            buf.len()
        )));
    }
    let size_blocks = u64_le(buf, 0);
    let capacity_blocks = u64_le(buf, 8);
    let nlbaf = usize::from(buf[25]);
    let flbas = buf[26];
    let lba_idx = usize::from((flbas & 0x0F) | (((flbas >> 5) & 0x03) << 4));
    let sector_size = if lba_idx <= nlbaf && 128 + lba_idx * 4 + 4 <= buf.len() {
        let lbads = buf[128 + lba_idx * 4 + 2];
        (9..=31).contains(&lbads).then_some(1u32 << lbads)
    } else {
        None
    };
    let size_bytes = sector_size.and_then(|s| size_blocks.checked_mul(u64::from(s)));
    let nguid = hex_if_nonzero(&buf[104..120]);
    let eui64 = hex_if_nonzero(&buf[120..128]);
    let wwn = eui64
        .as_deref()
        .map(|h| format!("eui.{h}"))
        .or_else(|| nguid.as_deref().map(|h| format!("nguid.{h}")));
    Ok(NvmeIdentifyNamespace {
        size_blocks,
        capacity_blocks,
        sector_size,
        size_bytes,
        nguid,
        eui64,
        wwn,
    })
}

/// Parse a 512-byte NVMe Log Page `0x02` (SMART / Health Information) buffer.
pub(crate) fn parse_smart_log(buf: &[u8]) -> Result<NvmeSmartLog> {
    if buf.len() < SMART_LOG_LEN {
        return Err(Error::Invalid(format!(
            "NVMe SMART/Health log buffer too short: {} bytes (expected {SMART_LOG_LEN})",
            buf.len()
        )));
    }
    let critical_warning = buf[0];
    let composite_temperature_kelvin = u16_le(buf, 1);
    let temperature_celsius =
        (composite_temperature_kelvin > 0).then_some(i32::from(composite_temperature_kelvin) - 273);
    let read_units = u128_le(buf, 32);
    let written_units = u128_le(buf, 48);
    let bytes_read_u128 = read_units.saturating_mul(DATA_UNIT_BYTES);
    let bytes_written_u128 = written_units.saturating_mul(DATA_UNIT_BYTES);
    let tbw_tb = (bytes_written_u128 as f64) / 1_000_000_000_000.0;

    let mut temperature_sensors_celsius = Vec::new();
    for i in 0..8 {
        let k = u16_le(buf, 200 + i * 2);
        if k > 0 {
            temperature_sensors_celsius.push(i32::from(k) - 273);
        }
    }

    Ok(NvmeSmartLog {
        critical_warning,
        critical_warning_flags: CriticalWarningFlags::from_byte(critical_warning),
        composite_temperature_kelvin,
        temperature_celsius,
        available_spare: buf[3],
        available_spare_threshold: buf[4],
        percentage_used: buf[5],
        endurance_group_critical_warning_summary: buf[6],
        data_units_read: saturating_u64(read_units),
        data_units_written: saturating_u64(written_units),
        bytes_read: saturating_u64(bytes_read_u128),
        bytes_written: saturating_u64(bytes_written_u128),
        tbw_tb,
        host_read_commands: saturating_u64(u128_le(buf, 64)),
        host_write_commands: saturating_u64(u128_le(buf, 80)),
        controller_busy_time_minutes: saturating_u64(u128_le(buf, 96)),
        power_cycles: saturating_u64(u128_le(buf, 112)),
        power_on_hours: saturating_u64(u128_le(buf, 128)),
        unsafe_shutdowns: saturating_u64(u128_le(buf, 144)),
        media_errors: saturating_u64(u128_le(buf, 160)),
        num_err_log_entries: saturating_u64(u128_le(buf, 176)),
        warning_composite_temp_time_minutes: u32_le(buf, 192),
        critical_composite_temp_time_minutes: u32_le(buf, 196),
        temperature_sensors_celsius,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_ascii(buf: &mut [u8], off: usize, len: usize, text: &str) {
        buf[off..off + len].fill(b' ');
        let bytes = text.as_bytes();
        let n = bytes.len().min(len);
        buf[off..off + n].copy_from_slice(&bytes[..n]);
    }

    #[test]
    fn decodes_identify_controller_and_namespace() {
        let mut ctrl = vec![0u8; IDENTIFY_LEN];
        ctrl[0..2].copy_from_slice(&0x144Du16.to_le_bytes());
        ctrl[2..4].copy_from_slice(&0x144Du16.to_le_bytes());
        put_ascii(&mut ctrl, 4, 20, "S649NX0T123456");
        put_ascii(&mut ctrl, 24, 40, "Samsung SSD 980 PRO 1TB");
        put_ascii(&mut ctrl, 64, 8, "5B2QGXA7");
        // IEEE OUI 0x002538 stored LSB-first at bytes 73..76.
        ctrl[73..76].copy_from_slice(&[0x38, 0x25, 0x00]);
        ctrl[516..520].copy_from_slice(&1u32.to_le_bytes());
        ctrl[520..522].copy_from_slice(&(1u16 << 2).to_le_bytes());
        put_ascii(&mut ctrl, 768, 256, "nqn.2026.test:nvme0");

        let parsed = parse_identify_controller(&ctrl).unwrap();
        assert_eq!(parsed.pci_vendor_id, 0x144D);
        assert_eq!(parsed.serial.as_deref(), Some("S649NX0T123456"));
        assert_eq!(parsed.model.as_deref(), Some("Samsung SSD 980 PRO 1TB"));
        assert_eq!(parsed.firmware.as_deref(), Some("5B2QGXA7"));
        assert_eq!(parsed.ieee_oui.as_deref(), Some("002538"));
        assert_eq!(parsed.num_namespaces, 1);
        assert!(parsed.trim_supported);
        assert_eq!(parsed.subsystem_nqn.as_deref(), Some("nqn.2026.test:nvme0"));

        let mut ns = vec![0u8; IDENTIFY_LEN];
        ns[0..8].copy_from_slice(&2_000_000u64.to_le_bytes());
        ns[8..16].copy_from_slice(&2_000_000u64.to_le_bytes());
        ns[25] = 0; // NLBAF = 0 (1 format)
        ns[26] = 0; // FLBAS = index 0
        ns[120..128].copy_from_slice(&[0x00, 0x25, 0x38, 0x51, 0x11, 0x22, 0x33, 0x44]);
        ns[130] = 9; // 512-byte sectors

        let ns_parsed = parse_identify_namespace(&ns).unwrap();
        assert_eq!(ns_parsed.sector_size, Some(512));
        assert_eq!(ns_parsed.size_bytes, Some(2_000_000 * 512));
        assert_eq!(ns_parsed.eui64.as_deref(), Some("0025385111223344"));
        assert_eq!(ns_parsed.wwn.as_deref(), Some("eui.0025385111223344"));
    }

    #[test]
    fn decodes_smart_log_page_02_values() {
        let mut log = vec![0u8; SMART_LOG_LEN];
        log[0] = CRIT_RELIABILITY_DEGRADED;
        log[1..3].copy_from_slice(&312u16.to_le_bytes()); // 39 C
        log[3] = 8; // available_spare
        log[4] = 10; // threshold
        log[5] = 93; // percentage_used
        // 20_000_000 data units written = 10.24 TB
        log[32..48].copy_from_slice(&5_000_000u128.to_le_bytes());
        log[48..64].copy_from_slice(&20_000_000u128.to_le_bytes());
        log[112..128].copy_from_slice(&42u128.to_le_bytes());
        log[128..144].copy_from_slice(&1234u128.to_le_bytes());
        log[144..160].copy_from_slice(&3u128.to_le_bytes());
        log[160..176].copy_from_slice(&7u128.to_le_bytes());
        log[176..192].copy_from_slice(&2u128.to_le_bytes());
        log[200..202].copy_from_slice(&315u16.to_le_bytes()); // sensor 1: 42 C

        let parsed = parse_smart_log(&log).unwrap();
        assert_eq!(parsed.critical_warning, CRIT_RELIABILITY_DEGRADED);
        assert!(
            parsed
                .critical_warning_flags
                .nvm_subsystem_reliability_degraded
        );
        assert_eq!(parsed.temperature_celsius, Some(39));
        assert_eq!(parsed.available_spare, 8);
        assert_eq!(parsed.available_spare_threshold, 10);
        assert_eq!(parsed.percentage_used, 93);
        assert_eq!(parsed.bytes_written, 20_000_000 * 512_000);
        assert!((parsed.tbw_tb - 10.24).abs() < 1e-9);
        assert_eq!(parsed.power_cycles, 42);
        assert_eq!(parsed.power_on_hours, 1234);
        assert_eq!(parsed.unsafe_shutdowns, 3);
        assert_eq!(parsed.media_errors, 7);
        assert_eq!(parsed.num_err_log_entries, 2);
        assert_eq!(parsed.temperature_sensors_celsius, vec![42]);
    }

    #[test]
    fn rejects_short_nvme_buffers() {
        assert!(parse_identify_controller(&[0u8; 512]).is_err());
        assert!(parse_identify_namespace(&[0u8; 512]).is_err());
        assert!(parse_smart_log(&[0u8; 256]).is_err());
    }
}
