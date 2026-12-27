//! Pure-Rust disk S.M.A.R.T. health inspection and hardware identity details
//! (`necrofs smart` and `necrofs devices --smart`).
//!
//! Strictly read-only: never modifies disks, images, or device state, and safe in `--agent` mode.

pub use crate::api::smart::{
    AtaAttribute, AtaSmartReport, CriticalWarningFlags, HardwareInfo, HealthStatus, NvmeSmartLog,
    SmartReport, decode_ata_smart, decode_nvme_smart, read_smart,
};

pub(crate) mod ata;
pub(crate) mod health;
pub(crate) mod nvme;
pub(crate) mod platform;

use crate::agent::Output;
use crate::error::{Error, Result};
#[cfg(feature = "cli")]
use clap::{Args, ValueEnum};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "cli", derive(ValueEnum))]
pub(crate) enum DumpKind {
    Nvme,
    Ata,
}

/// CLI options for `necrofs smart`.
#[cfg_attr(feature = "cli", derive(Args))]
pub(crate) struct SmartArgs {
    /// Disk device or image file to inspect (read-only; regular image files report NOT_A_PHYSICAL_DISK).
    #[cfg_attr(
        feature = "cli",
        arg(
            long,
            required_unless_present = "from_dump",
            conflicts_with = "from_dump"
        )
    )]
    pub source: Option<PathBuf>,
    /// Emit machine-readable JSON.
    #[cfg_attr(feature = "cli", arg(long))]
    pub json: bool,
    /// Inspect a raw NVMe (4608 B Identify+Log02, or 512 B with --dump-kind nvme) or ATA (1536 B Identify+Data+Thresholds, 1024 B Data+Thresholds, or 512 B with --dump-kind ata) binary dump without touching /dev.
    #[cfg_attr(feature = "cli", arg(long, value_name = "BIN", hide_short_help = true))]
    pub from_dump: Option<PathBuf>,
    /// Format hint for --from-dump when buffer length alone is ambiguous (512 or 1024 bytes).
    #[cfg_attr(
        feature = "cli",
        arg(long, value_enum, requires = "from_dump", hide_short_help = true)
    )]
    pub dump_kind: Option<DumpKind>,
}

/// Query S.M.A.R.T. health and hardware identity for a device or image path.
pub(crate) fn inspect_source(path: &Path) -> SmartReport {
    platform::inspect(path)
}

/// Decode a raw binary S.M.A.R.T. dump file (for offline review and deterministic testing).
pub(crate) fn inspect_dump(path: &Path, kind: Option<DumpKind>) -> Result<SmartReport> {
    let raw = std::fs::read(path)?;
    let label = path.display().to_string();
    match (raw.len(), kind) {
        (len, Some(DumpKind::Nvme) | None) if len == nvme::IDENTIFY_LEN + nvme::SMART_LOG_LEN => {
            let ctrl = nvme::parse_identify_controller(&raw[..nvme::IDENTIFY_LEN])?;
            let log = nvme::parse_smart_log(&raw[nvme::IDENTIFY_LEN..])?;
            Ok(SmartReport::from_nvme(
                label,
                HardwareInfo::default(),
                Some(&ctrl),
                None,
                log,
            ))
        }
        (len, Some(DumpKind::Nvme)) if len == nvme::SMART_LOG_LEN => {
            let log = nvme::parse_smart_log(&raw)?;
            Ok(SmartReport::from_nvme(
                label,
                HardwareInfo::default(),
                None,
                None,
                log,
            ))
        }
        (len, Some(DumpKind::Ata) | None) if len == ata::SECTOR_LEN * 3 => {
            let ident = ata::parse_identify(&raw[..ata::SECTOR_LEN])?;
            let data = ata::parse_smart_data(
                &raw[ata::SECTOR_LEN..ata::SECTOR_LEN * 2],
                Some(&raw[ata::SECTOR_LEN * 2..]),
                Some(ident.logical_sector_size),
            )?;
            Ok(SmartReport::from_ata(
                label,
                "ata",
                HardwareInfo::default(),
                Some(&ident),
                data,
            ))
        }
        (len, Some(DumpKind::Ata)) if len == ata::SECTOR_LEN * 2 => {
            let data = ata::parse_smart_data(
                &raw[..ata::SECTOR_LEN],
                Some(&raw[ata::SECTOR_LEN..]),
                None,
            )?;
            Ok(SmartReport::from_ata(
                label,
                "ata",
                HardwareInfo::default(),
                None,
                data,
            ))
        }
        (len, Some(DumpKind::Ata)) if len == ata::SECTOR_LEN => {
            let data = ata::parse_smart_data(&raw, None, None)?;
            Ok(SmartReport::from_ata(
                label,
                "ata",
                HardwareInfo::default(),
                None,
                data,
            ))
        }
        (len, None) if len == ata::SECTOR_LEN || len == ata::SECTOR_LEN * 2 => {
            Err(Error::Usage(format!(
                "--from-dump buffer of {len} bytes is ambiguous; pass --dump-kind nvme or --dump-kind ata"
            )))
        }
        (len, _) => Err(Error::Invalid(format!(
            "unsupported --from-dump size {len} bytes (expected 4608 for NVMe Identify+Log02, 512 for single page with --dump-kind, 1536 for ATA Identify+Data+Thresholds, or 1024 for ATA Data+Thresholds with --dump-kind ata)"
        ))),
    }
}

/// Execute `necrofs smart`.
pub(crate) fn run(args: SmartArgs, output: Output) -> Result<()> {
    let report = if let Some(dump) = args.from_dump.as_deref() {
        inspect_dump(dump, args.dump_kind)?
    } else if let Some(source) = args.source.as_deref() {
        inspect_source(source)
    } else {
        return Err(Error::Usage(
            "pass --source <DISK_OR_IMG> or --from-dump <BIN>".into(),
        ));
    };

    if args.json || output.agent {
        output.report(&report)
    } else {
        output.text(&report.format_human())
    }
}
