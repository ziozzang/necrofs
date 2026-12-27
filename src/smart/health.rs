//! Unified S.M.A.R.T. health assessment, JSON report model, and human-readable formatter.

use super::{
    ata::{AtaIdentify, AtaSmartReport},
    nvme::{NvmeIdentifyController, NvmeIdentifyNamespace, NvmeSmartLog},
};
use serde::Serialize;
use std::fmt::Write as _;

pub(crate) const CRITICAL_IMAGING_ADVICE: &str =
    "Run `necrofs image create` immediately before scanning!";

/// Overall pre-recovery drive health assessment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(crate) enum HealthStatus {
    Healthy,
    Warning,
    CriticalImagingRecommended,
    Unsupported,
}

impl HealthStatus {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "HEALTHY",
            Self::Warning => "WARNING",
            Self::CriticalImagingRecommended => "CRITICAL_IMAGING_RECOMMENDED",
            Self::Unsupported => "UNSUPPORTED",
        }
    }
}

/// Hardware identity and geometry metadata gathered from controller/sysfs/OS descriptors.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub(crate) struct HardwareInfo {
    pub model: Option<String>,
    pub serial: Option<String>,
    pub firmware: Option<String>,
    pub bus: Option<String>,
    /// `"ssd"`, `"hdd"`, or `"unknown"`.
    pub media_type: Option<String>,
    pub rotation_rate_rpm: Option<u16>,
    pub trim_supported: Option<bool>,
    pub wwn: Option<String>,
    pub ieee_oui: Option<String>,
    pub eui64: Option<String>,
    pub nguid: Option<String>,
    pub logical_sector_size: Option<u32>,
    pub physical_sector_size: Option<u32>,
    pub capacity_bytes: Option<u64>,
}

/// Unified S.M.A.R.T. & hardware inspection report emitted by `necrofs smart` and `devices --smart`.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub(crate) struct SmartReport {
    pub source: String,
    pub protocol: String,
    pub supported: bool,
    pub status: HealthStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub advice: Option<String>,
    pub reasons: Vec<String>,
    pub warnings: Vec<String>,
    pub hardware: HardwareInfo,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub temperature_celsius: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub power_on_hours: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub power_cycles: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nvme: Option<NvmeSmartLog>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ata: Option<AtaSmartReport>,
}

impl SmartReport {
    /// Construct an honest `UNSUPPORTED` report when S.M.A.R.T. data cannot be queried.
    pub(crate) fn unsupported(
        source: impl Into<String>,
        protocol: impl Into<String>,
        reason_code: impl Into<String>,
        message: impl Into<String>,
        hardware: HardwareInfo,
    ) -> Self {
        let code = reason_code.into();
        let msg = message.into();
        Self {
            source: source.into(),
            protocol: protocol.into(),
            supported: false,
            status: HealthStatus::Unsupported,
            reason_code: Some(code.clone()),
            message: Some(msg),
            advice: None,
            reasons: Vec::new(),
            warnings: vec![code],
            hardware,
            temperature_celsius: None,
            power_on_hours: None,
            power_cycles: None,
            nvme: None,
            ata: None,
        }
    }

    /// Build a unified report from decoded NVMe Identify Controller/Namespace and SMART log `0x02`.
    pub(crate) fn from_nvme(
        source: impl Into<String>,
        mut hardware: HardwareInfo,
        ctrl: Option<&NvmeIdentifyController>,
        ns: Option<&NvmeIdentifyNamespace>,
        log: NvmeSmartLog,
    ) -> Self {
        if hardware.bus.is_none() {
            hardware.bus = Some("nvme".into());
        }
        hardware.media_type = Some("ssd".into());
        if let Some(c) = ctrl {
            if c.model.is_some() {
                hardware.model = c.model.clone();
            }
            if c.serial.is_some() {
                hardware.serial = c.serial.clone();
            }
            if c.firmware.is_some() {
                hardware.firmware = c.firmware.clone();
            }
            if c.ieee_oui.is_some() {
                hardware.ieee_oui = c.ieee_oui.clone();
            }
            hardware.trim_supported = Some(c.trim_supported);
        }
        if let Some(n) = ns {
            if n.eui64.is_some() {
                hardware.eui64 = n.eui64.clone();
            }
            if n.nguid.is_some() {
                hardware.nguid = n.nguid.clone();
            }
            if n.wwn.is_some() {
                hardware.wwn = n.wwn.clone();
            }
            if n.sector_size.is_some() {
                hardware.logical_sector_size = n.sector_size;
            }
            if n.size_bytes.is_some() {
                hardware.capacity_bytes = n.size_bytes;
            }
        }

        let mut critical_reasons = Vec::new();
        let mut warning_reasons = Vec::new();
        let mut warnings = Vec::new();

        if log.critical_warning != 0 {
            let details = log.critical_warning_flags.active_descriptions().join(", ");
            if details.is_empty() {
                critical_reasons.push(format!(
                    "NVMe critical_warning is non-zero (0x{:02X})",
                    log.critical_warning
                ));
            } else {
                critical_reasons.push(format!(
                    "NVMe critical_warning is non-zero (0x{:02X}): {details}",
                    log.critical_warning
                ));
            }
        }
        if log.media_errors > 0 {
            critical_reasons.push(format!("NVMe media_errors = {} (> 0)", log.media_errors));
        }
        if log.available_spare_threshold > 0 && log.available_spare < log.available_spare_threshold
        {
            critical_reasons.push(format!(
                "NVMe available_spare {}% is below threshold {}%",
                log.available_spare, log.available_spare_threshold
            ));
        }

        if log.percentage_used >= 90 {
            warning_reasons.push(format!(
                "NVMe percentage_used is {}% (>= 90%)",
                log.percentage_used
            ));
        }
        if let Some(temp) = log.temperature_celsius
            && temp >= 70
        {
            warning_reasons.push(format!(
                "NVMe composite temperature is {temp} °C (>= 70 °C)"
            ));
        }
        if log.num_err_log_entries > 0 {
            warning_reasons.push(format!(
                "NVMe error log contains {} entries",
                log.num_err_log_entries
            ));
        }

        let (status, advice, reasons) = if !critical_reasons.is_empty() {
            warnings.push("CRITICAL_IMAGING_RECOMMENDED".into());
            let mut all = critical_reasons;
            all.extend(warning_reasons);
            (
                HealthStatus::CriticalImagingRecommended,
                Some(CRITICAL_IMAGING_ADVICE.to_owned()),
                all,
            )
        } else if !warning_reasons.is_empty() {
            (HealthStatus::Warning, None, warning_reasons)
        } else {
            (HealthStatus::Healthy, None, Vec::new())
        };

        Self {
            source: source.into(),
            protocol: "nvme".into(),
            supported: true,
            status,
            reason_code: None,
            message: None,
            advice,
            reasons,
            warnings,
            hardware,
            temperature_celsius: log.temperature_celsius,
            power_on_hours: Some(log.power_on_hours),
            power_cycles: Some(log.power_cycles),
            nvme: Some(log),
            ata: None,
        }
    }

    /// Build a unified report from decoded ATA `IDENTIFY DEVICE` and SMART Data/Thresholds.
    pub(crate) fn from_ata(
        source: impl Into<String>,
        protocol: impl Into<String>,
        mut hardware: HardwareInfo,
        ident: Option<&AtaIdentify>,
        ata: AtaSmartReport,
    ) -> Self {
        if let Some(id) = ident {
            if id.model.is_some() {
                hardware.model = id.model.clone();
            }
            if id.serial.is_some() {
                hardware.serial = id.serial.clone();
            }
            if id.firmware.is_some() {
                hardware.firmware = id.firmware.clone();
            }
            if id.wwn.is_some() {
                hardware.wwn = id.wwn.clone();
            }
            hardware.rotation_rate_rpm = id.rotation_rate_rpm;
            hardware.media_type = match id.is_ssd {
                Some(true) => Some("ssd".into()),
                Some(false) => Some("hdd".into()),
                None => hardware.media_type,
            };
            hardware.trim_supported = Some(id.trim_supported);
            hardware.logical_sector_size = Some(id.logical_sector_size);
            hardware.physical_sector_size = Some(id.physical_sector_size);
            if id.capacity_bytes > 0 {
                hardware.capacity_bytes = Some(id.capacity_bytes);
            }
        }

        let mut critical_reasons = Vec::new();
        let mut warning_reasons = Vec::new();
        let mut warnings = Vec::new();

        if let Some(count) = ata.reallocated_sectors
            && count > 0
        {
            critical_reasons.push(format!(
                "ATA Reallocated_Sector_Ct (0x05) raw = {count} (> 0)"
            ));
        }
        if let Some(count) = ata.current_pending_sectors
            && count > 0
        {
            critical_reasons.push(format!(
                "ATA Current_Pending_Sector (0xC5) raw = {count} (> 0)"
            ));
        }
        if let Some(count) = ata.offline_uncorrectable_sectors
            && count > 0
        {
            critical_reasons.push(format!(
                "ATA Offline_Uncorrectable (0xC6) raw = {count} (> 0)"
            ));
        }
        for attr in &ata.attributes {
            if attr.failed {
                critical_reasons.push(format!(
                    "ATA {} ({}) value {} <= threshold {}",
                    attr.name,
                    attr.id_hex,
                    attr.value,
                    attr.threshold.unwrap_or(0)
                ));
            }
        }

        if !ata.data_checksum_ok {
            warning_reasons.push("ATA SMART data checksum failed".into());
            warnings.push("SMART_CHECKSUM_BAD".into());
        }
        if ata.thresholds_checksum_ok == Some(false) {
            warning_reasons.push("ATA SMART thresholds checksum failed".into());
            if !warnings.iter().any(|w| w == "SMART_CHECKSUM_BAD") {
                warnings.push("SMART_CHECKSUM_BAD".into());
            }
        }
        if let Some(count) = ata.reported_uncorrect
            && count > 0
        {
            warning_reasons.push(format!("ATA Reported_Uncorrect (0xBB) raw = {count} (> 0)"));
        }
        if let Some(temp) = ata.temperature_celsius
            && temp >= 60
        {
            warning_reasons.push(format!("ATA temperature is {temp} °C (>= 60 °C)"));
        }
        if let Some(life) = ata.ssd_life_left_percent
            && life > 0
            && life <= 10
        {
            warning_reasons.push(format!("ATA SSD_Life_Left (0xE7) is {life}% (<= 10%)"));
        }

        let (status, advice, reasons) = if !critical_reasons.is_empty() {
            warnings.push("CRITICAL_IMAGING_RECOMMENDED".into());
            let mut all = critical_reasons;
            all.extend(warning_reasons);
            (
                HealthStatus::CriticalImagingRecommended,
                Some(CRITICAL_IMAGING_ADVICE.to_owned()),
                all,
            )
        } else if !warning_reasons.is_empty() {
            (HealthStatus::Warning, None, warning_reasons)
        } else {
            (HealthStatus::Healthy, None, Vec::new())
        };

        let temperature_celsius = ata.temperature_celsius;
        let power_on_hours = ata.power_on_hours;
        let power_cycles = ata.power_cycle_count;

        Self {
            source: source.into(),
            protocol: protocol.into(),
            supported: true,
            status,
            reason_code: None,
            message: None,
            advice,
            reasons,
            warnings,
            hardware,
            temperature_celsius,
            power_on_hours,
            power_cycles,
            nvme: None,
            ata: Some(ata),
        }
    }

    /// Format a compact, plain-language summary for human operators.
    pub(crate) fn format_human(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "S.M.A.R.T. & Hardware Report: {}", self.source);
        let _ = writeln!(out, "Status: {}", self.status.as_str());
        if let Some(code) = &self.reason_code {
            let _ = writeln!(out, "Reason: {code}");
        }
        if let Some(msg) = &self.message {
            let _ = writeln!(out, "Detail: {msg}");
        }
        if let Some(advice) = &self.advice {
            let _ = writeln!(out, "ACTION REQUIRED: {advice}");
        }
        for reason in &self.reasons {
            let _ = writeln!(out, "  - {reason}");
        }

        let hw = &self.hardware;
        let _ = writeln!(out, "Protocol: {}", self.protocol);
        if let Some(v) = &hw.model {
            let _ = writeln!(out, "Model: {v}");
        }
        if let Some(v) = &hw.serial {
            let _ = writeln!(out, "Serial: {v}");
        }
        if let Some(v) = &hw.firmware {
            let _ = writeln!(out, "Firmware: {v}");
        }
        if let Some(v) = &hw.bus {
            let _ = writeln!(out, "Bus: {v}");
        }
        if let Some(media) = &hw.media_type {
            match hw.rotation_rate_rpm {
                Some(rpm) => {
                    let _ = writeln!(out, "Media: {media} ({rpm} RPM)");
                }
                None => {
                    let _ = writeln!(out, "Media: {media}");
                }
            }
        }
        if let Some(trim) = hw.trim_supported {
            let _ = writeln!(out, "TRIM/DSM: {}", if trim { "yes" } else { "no" });
        }
        if let Some(v) = &hw.wwn {
            let _ = writeln!(out, "WWN: {v}");
        }
        if let Some(v) = &hw.ieee_oui {
            let _ = writeln!(out, "IEEE OUI: {v}");
        }
        if let (Some(log_s), Some(phy_s)) = (hw.logical_sector_size, hw.physical_sector_size) {
            let _ = writeln!(out, "Sector size: {log_s} B logical / {phy_s} B physical");
        } else if let Some(log_s) = hw.logical_sector_size {
            let _ = writeln!(out, "Logical sector size: {log_s} B");
        }
        if let Some(cap) = hw.capacity_bytes {
            let _ = writeln!(out, "Capacity: {cap} bytes");
        }
        if let Some(temp) = self.temperature_celsius {
            let _ = writeln!(out, "Temperature: {temp} °C");
        }
        if let Some(hours) = self.power_on_hours {
            let _ = writeln!(out, "Power-on hours: {hours} h");
        }
        if let Some(cycles) = self.power_cycles {
            let _ = writeln!(out, "Power cycles: {cycles}");
        }

        if let Some(nvme) = &self.nvme {
            let _ = writeln!(
                out,
                "NVMe Spare: {}% (threshold {}%), Used: {}%, TBW: {:.2} TB, Unsafe shutdowns: {}, Media errors: {}, Error log entries: {}",
                nvme.available_spare,
                nvme.available_spare_threshold,
                nvme.percentage_used,
                nvme.tbw_tb,
                nvme.unsafe_shutdowns,
                nvme.media_errors,
                nvme.num_err_log_entries
            );
        }
        if let Some(ata) = &self.ata {
            let _ = writeln!(
                out,
                "ATA SMART checksum: data={}, thresholds={}",
                if ata.data_checksum_ok { "ok" } else { "FAILED" },
                match ata.thresholds_checksum_ok {
                    Some(true) => "ok",
                    Some(false) => "FAILED",
                    None => "unavailable",
                }
            );
            if let Some(tbw) = ata.tbw_tb {
                let _ = writeln!(out, "TBW (estimated from Total_LBAs_Written): {tbw:.2} TB");
            }
            if !ata.attributes.is_empty() {
                let _ = writeln!(out, "Attributes:");
                for a in &ata.attributes {
                    let thresh = a.threshold.map_or_else(|| "-".into(), |t| t.to_string());
                    let mark = if a.failed { " [FAIL]" } else { "" };
                    let _ = writeln!(
                        out,
                        "  {} {:<24} val={:>3} worst={:>3} thresh={:>3} raw={}{}",
                        a.id_hex, a.name, a.value, a.worst, thresh, a.raw_value, mark
                    );
                }
            }
        }
        out.trim_end().to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::smart::{ata, nvme};

    fn sample_nvme_log() -> nvme::NvmeSmartLog {
        nvme::parse_smart_log(&{
            let mut buf = [0u8; nvme::SMART_LOG_LEN];
            buf[1..3].copy_from_slice(&308u16.to_le_bytes());
            buf[3] = 100;
            buf[4] = 10;
            buf[5] = 20;
            buf
        })
        .unwrap()
    }

    #[test]
    fn nvme_assessment_tiers_and_advice() {
        let ok = SmartReport::from_nvme(
            "nvme0",
            HardwareInfo::default(),
            None,
            None,
            sample_nvme_log(),
        );
        assert_eq!(ok.status, HealthStatus::Healthy);
        assert!(ok.advice.is_none());

        let mut worn = sample_nvme_log();
        worn.percentage_used = 92;
        let warn = SmartReport::from_nvme("nvme0", HardwareInfo::default(), None, None, worn);
        assert_eq!(warn.status, HealthStatus::Warning);
        assert!(warn.advice.is_none());

        let mut low_spare = sample_nvme_log();
        low_spare.available_spare = 9;
        let crit = SmartReport::from_nvme("nvme0", HardwareInfo::default(), None, None, low_spare);
        assert_eq!(crit.status, HealthStatus::CriticalImagingRecommended);
        assert_eq!(crit.advice.as_deref(), Some(CRITICAL_IMAGING_ADVICE));
        assert!(crit.format_human().contains(CRITICAL_IMAGING_ADVICE));
    }

    #[test]
    fn ata_assessment_tiers_cover_warning_and_threshold_failure() {
        let mut data = [0u8; ata::SECTOR_LEN];
        data[2] = ata::ATTR_REPORTED_UNCORRECT;
        data[5] = 99;
        data[6] = 99;
        data[7] = 1; // raw = 1 -> WARNING
        let sum = data[..511].iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        data[511] = 0u8.wrapping_sub(sum);

        let parsed = ata::parse_smart_data(&data, None, Some(512)).unwrap();
        let warn = SmartReport::from_ata("sda", "ata", HardwareInfo::default(), None, parsed);
        assert_eq!(warn.status, HealthStatus::Warning);
        assert!(warn.advice.is_none());

        let mut thresh = [0u8; ata::SECTOR_LEN];
        thresh[2] = ata::ATTR_SSD_LIFE_LEFT;
        thresh[3] = 20;
        let tsum = thresh[..511]
            .iter()
            .fold(0u8, |acc, &b| acc.wrapping_add(b));
        thresh[511] = 0u8.wrapping_sub(tsum);

        let mut failing = [0u8; ata::SECTOR_LEN];
        failing[2] = ata::ATTR_SSD_LIFE_LEFT;
        failing[5] = 15; // <= threshold 20
        failing[6] = 15;
        let fsum = failing[..511]
            .iter()
            .fold(0u8, |acc, &b| acc.wrapping_add(b));
        failing[511] = 0u8.wrapping_sub(fsum);

        let parsed_fail = ata::parse_smart_data(&failing, Some(&thresh), Some(512)).unwrap();
        let crit = SmartReport::from_ata("sda", "ata", HardwareInfo::default(), None, parsed_fail);
        assert_eq!(crit.status, HealthStatus::CriticalImagingRecommended);
        assert_eq!(crit.advice.as_deref(), Some(CRITICAL_IMAGING_ADVICE));
    }
}
