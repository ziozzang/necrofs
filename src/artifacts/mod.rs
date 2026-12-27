//! Pure-Rust forensic OS artifact extractor (`necrofs artifacts`).
//!
//! Strictly read-only (`O_RDONLY`, zero bytes written) and permitted in `--agent` mode.
//! Works across all supported filesystems, virtual/forensic containers, and remote HTTP/HTTPS sources.

pub mod evtx;
pub mod lnk;
pub mod prefetch;
pub mod provenance;
pub mod registry;
pub mod sqlite;

use crate::{
    error::{Error, Result},
    fs_ext::recovery::Candidate,
    progress::Progress,
    safety::reader::BlockReader,
};
use serde::Serialize;
#[cfg(feature = "cli")]
use std::io::{self, Write};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

const MAX_ARTIFACT_BYTES: u64 = 64 * 1024 * 1024;

/// Artifact family selector for `necrofs artifacts --kind` and [`extract_artifacts`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "cli", derive(clap::ValueEnum))]
#[serde(rename_all = "lowercase")]
pub enum ArtifactKind {
    #[default]
    All,
    Sqlite,
    Lnk,
    Prefetch,
    Evtx,
    Registry,
    Quarantine,
    Zone,
}

impl ArtifactKind {
    /// Lowercase identifier matching CLI values and JSON output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Sqlite => "sqlite",
            Self::Lnk => "lnk",
            Self::Prefetch => "prefetch",
            Self::Evtx => "evtx",
            Self::Registry => "registry",
            Self::Quarantine => "quarantine",
            Self::Zone => "zone",
        }
    }

    fn wants_sqlite(self) -> bool {
        matches!(self, Self::All | Self::Sqlite)
    }
    fn wants_lnk(self) -> bool {
        matches!(self, Self::All | Self::Lnk)
    }
    fn wants_prefetch(self) -> bool {
        matches!(self, Self::All | Self::Prefetch)
    }
    fn wants_evtx(self) -> bool {
        matches!(self, Self::All | Self::Evtx)
    }
    fn wants_registry(self) -> bool {
        matches!(self, Self::All | Self::Registry)
    }
    fn wants_quarantine(self) -> bool {
        matches!(self, Self::All | Self::Quarantine)
    }
    fn wants_zone(self) -> bool {
        matches!(self, Self::All | Self::Zone)
    }

    fn candidate_patterns(self) -> Vec<String> {
        let mut out = Vec::new();
        if self.wants_sqlite() {
            for ext in [
                "*.db",
                "*.DB",
                "*.sqlite",
                "*.SQLITE",
                "*.sqlite3",
                "*.SQLITE3",
                "*.db3",
                "*-wal",
                "*-WAL",
            ] {
                out.push(ext.to_owned());
            }
        }
        if self.wants_lnk() {
            out.push("*.lnk".to_owned());
            out.push("*.LNK".to_owned());
        }
        if self.wants_prefetch() {
            out.push("*.pf".to_owned());
            out.push("*.PF".to_owned());
        }
        if self.wants_evtx() {
            out.push("*.evtx".to_owned());
            out.push("*.EVTX".to_owned());
        }
        if self.wants_registry() {
            for pat in [
                "SOFTWARE",
                "software",
                "SYSTEM",
                "system",
                "SAM",
                "sam",
                "SECURITY",
                "security",
                "DEFAULT",
                "default",
                "NTUSER.DAT",
                "ntuser.dat",
                "USRCLASS.DAT",
                "usrclass.dat",
                "AMCACHE.HVE",
                "amcache.hve",
                "*.hiv",
                "*.HIV",
                "*.hive",
                "*.reg",
            ] {
                out.push(pat.to_owned());
            }
        }
        if self.wants_zone() {
            out.push("*:Zone.Identifier".to_owned());
            out.push("*.Zone.Identifier".to_owned());
        }
        out
    }
}

/// CLI arguments for `necrofs artifacts`.
#[cfg_attr(feature = "cli", derive(clap::Args))]
pub(crate) struct ArtifactsArgs {
    /// Disk, partition, raw image, container, or remote HTTP/HTTPS URL (strictly read-only).
    #[cfg_attr(feature = "cli", arg(long))]
    pub source: PathBuf,
    #[cfg_attr(feature = "cli", command(flatten))]
    pub region: crate::disk::Selection,
    /// Artifact family to extract (default: all).
    #[cfg_attr(feature = "cli", arg(long, value_enum, default_value_t = ArtifactKind::All))]
    pub kind: ArtifactKind,
    /// Emit machine-readable JSON.
    #[cfg_attr(feature = "cli", arg(long))]
    pub json: bool,
}

/// Options controlling [`extract_artifacts`].
#[derive(Clone, Debug, Default)]
pub struct ArtifactOptions {
    pub partition: Option<u32>,
    pub offset: Option<u64>,
    pub length: Option<u64>,
    pub kind: ArtifactKind,
}

/// Aggregated forensic artifact report returned by [`extract_artifacts`] and `necrofs artifacts`.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ArtifactsReport {
    pub filesystem: String,
    pub kind: ArtifactKind,
    pub sqlite: Vec<sqlite::SqliteArtifact>,
    pub lnk: Vec<lnk::LnkArtifact>,
    pub prefetch: Vec<prefetch::PrefetchArtifact>,
    pub evtx: Vec<evtx::EvtxArtifact>,
    pub registry: Vec<registry::RegistryHiveArtifact>,
    pub zone_identifier: Vec<provenance::ZoneIdentifierArtifact>,
    pub quarantine: Vec<provenance::QuarantineArtifact>,
    pub warnings: Vec<String>,
}

/// Extract forensic OS artifacts read-only from a disk image, partition, container, or HTTP/HTTPS URL.
pub fn extract_artifacts(
    path: impl AsRef<Path>,
    opts: &ArtifactOptions,
) -> Result<ArtifactsReport> {
    let region = crate::disk::Selection {
        partition: opts.partition,
        offset: opts.offset,
        length: opts.length,
        overlay: None,
        unlock: Default::default(),
        http_headers: Vec::new(),
        http_token_file: None,
    };
    extract_artifacts_with_selection(path.as_ref(), &region, opts.kind)
}

/// Internal variant preserving HTTP auth headers and unlock options from [`crate::disk::Selection`].
pub(crate) fn extract_artifacts_with_selection(
    path: &Path,
    region: &crate::disk::Selection,
    kind: ArtifactKind,
) -> Result<ArtifactsReport> {
    let (source, mut reader) = region.open(path)?;
    source.access()?;
    let progress = Progress::new(false);
    let mut warnings = reader.container_warnings().to_vec();
    warnings.extend(source.warnings());

    let is_fat = crate::fs_fat::app::is_fat(&reader);
    let mac_kind = (!is_fat)
        .then(|| crate::fs_mac::app::kind(&reader))
        .flatten();
    let is_ntfs = !is_fat && mac_kind.is_none() && crate::fs_ntfs::app::is_ntfs(&reader);
    let is_xfs = !is_fat && mac_kind.is_none() && !is_ntfs && crate::fs_xfs::app::is_xfs(&reader);
    let is_btrfs = !is_fat
        && mac_kind.is_none()
        && !is_ntfs
        && !is_xfs
        && crate::fs_btrfs::app::is_btrfs(&reader);
    let is_f2fs = !is_fat
        && mac_kind.is_none()
        && !is_ntfs
        && !is_xfs
        && !is_btrfs
        && crate::fs_f2fs::app::is_f2fs(&reader);

    let filesystem = if is_fat {
        crate::fs_fat::app::kind(&reader)
            .map_or("fat", crate::fs_fat::Kind::name)
            .to_owned()
    } else if let Some(mk) = mac_kind {
        mk.name().to_owned()
    } else if is_ntfs {
        "ntfs".to_owned()
    } else if is_xfs {
        "xfs".to_owned()
    } else if is_btrfs {
        "btrfs".to_owned()
    } else if is_f2fs {
        "f2fs".to_owned()
    } else {
        "ext".to_owned()
    };

    let patterns = kind.candidate_patterns();
    let mut sqlite_out = Vec::new();
    let mut lnk_out = Vec::new();
    let mut prefetch_out = Vec::new();
    let mut evtx_out = Vec::new();
    let mut registry_out = Vec::new();
    let mut zone_out = Vec::new();
    let mut quarantine_out = Vec::new();
    let mut seen_zone: BTreeSet<(String, bool, Option<String>)> = BTreeSet::new();
    let mut seen_quarantine: BTreeSet<(String, bool, String)> = BTreeSet::new();

    // 1. Direct filesystem-native provenance extraction (NTFS ADS, APFS/HFS+ xattrs).
    if is_ntfs && kind.wants_zone() {
        let vol = crate::fs_ntfs::Volume::open(&mut reader, &progress)?;
        for (ads_path, deleted, bytes) in vol.extract_zone_identifiers(&mut reader) {
            if let Some(parsed) = provenance::parse_zone_identifier(&ads_path, deleted, &bytes)
                && seen_zone.insert((ads_path, deleted, parsed.host_url.clone()))
            {
                zone_out.push(parsed);
            }
        }
    }

    if let Some(mk) = mac_kind
        && kind.wants_quarantine()
    {
        match mk {
            crate::fs_mac::MacKind::Apfs => {
                let container =
                    crate::fs_mac::apfs::volume::Container::open(&mut reader, &progress)?;
                for (xpath, deleted, bytes) in &container.quarantine_xattrs {
                    if let Some(parsed) = provenance::parse_quarantine(xpath, *deleted, bytes)
                        && seen_quarantine.insert((xpath.clone(), *deleted, parsed.flags.clone()))
                    {
                        quarantine_out.push(parsed);
                    }
                }
            }
            crate::fs_mac::MacKind::HfsPlus | crate::fs_mac::MacKind::HfsX => {
                let vol = crate::fs_mac::hfs::volume::Volume::open(&mut reader, &progress)?;
                let mut id_paths: BTreeMap<u32, (String, bool)> = BTreeMap::new();
                for f in &vol.catalog.files {
                    if let Some(parent) = crate::fs_mac::hfs::catalog::folder_path(
                        f.parent_id,
                        &vol.catalog.folders,
                        &BTreeMap::new(),
                    ) {
                        id_paths.insert(
                            f.file_id,
                            (
                                crate::fs_mac::hfs::catalog::join_path(&parent, &f.name),
                                false,
                            ),
                        );
                    }
                }
                for (_, _, f) in &vol.journal.file_records {
                    id_paths.entry(f.file_id).or_insert_with(|| {
                        let parent = crate::fs_mac::hfs::catalog::folder_path(
                            f.parent_id,
                            &vol.catalog.folders,
                            &vol.journal.folder_records,
                        )
                        .unwrap_or_else(|| format!("/lost+found/dir_{}", f.parent_id));
                        (
                            crate::fs_mac::hfs::catalog::join_path(&parent, &f.name),
                            true,
                        )
                    });
                }
                for (fid, bytes) in crate::fs_mac::hfs::catalog::list_inline_attrs(
                    &mut reader,
                    &vol.header,
                    &vol.extents,
                    "com.apple.quarantine",
                ) {
                    let (fpath, deleted) = id_paths
                        .get(&fid)
                        .cloned()
                        .unwrap_or_else(|| (format!("/cnid_{fid}"), false));
                    if let Some(parsed) = provenance::parse_quarantine(&fpath, deleted, &bytes)
                        && seen_quarantine.insert((fpath, deleted, parsed.flags.clone()))
                    {
                        quarantine_out.push(parsed);
                    }
                }
            }
        }
    }

    // 2. Gather matching file candidates across the volume (only when file-based kinds are selected).
    if !patterns.is_empty() {
        let (rows, extra_warnings) = if is_fat {
            let vol = crate::fs_fat::Volume::open(&mut reader, &progress)?;
            let rows = vol.candidates_filtered(&mut reader, &progress, &patterns)?;
            (rows, vol.warnings)
        } else if mac_kind.is_some() {
            crate::fs_mac::app::targeted_rows(&source, &mut reader, &patterns, &progress)?
        } else if is_ntfs {
            let vol = crate::fs_ntfs::Volume::open(&mut reader, &progress)?;
            let rows = vol.candidates_filtered(&mut reader, &progress, &patterns)?;
            (rows, vol.warnings)
        } else if is_xfs {
            crate::fs_xfs::app::targeted_rows(&source, &mut reader, &patterns, &progress)?
        } else if is_btrfs {
            crate::fs_btrfs::app::targeted_rows(&source, &mut reader, &patterns, &progress)?
        } else if is_f2fs {
            crate::fs_f2fs::app::targeted_rows(&source, &mut reader, &patterns, &progress)?
        } else {
            let q = crate::recover::targeted_evidence(source, reader, &patterns, &progress)?;
            let (rows, w, reopened_reader) = (q.rows, q.history.journal.warnings, q.input.reader);
            reader = reopened_reader;
            (rows, w)
        };
        warnings.extend(extra_warnings);

        let ext_fs =
            if !is_fat && mac_kind.is_none() && !is_ntfs && !is_xfs && !is_btrfs && !is_f2fs {
                Some(crate::fs_ext::superblock::Superblock::read(&mut reader)?)
            } else {
                None
            };

        let read_candidate = |r: &mut BlockReader, cand: &Candidate| -> Option<Vec<u8>> {
            if cand.event.size == 0 || cand.event.size > MAX_ARTIFACT_BYTES {
                return None;
            }
            let mut buf = Vec::with_capacity(cand.event.size.min(1024 * 1024) as usize);
            let res = if is_fat {
                crate::fs_fat::app::stream(r, cand.event.clone(), &mut buf, &progress).map(|_| ())
            } else if mac_kind.is_some() {
                crate::fs_mac::app::stream(r, cand.event.clone(), &mut buf, &progress).map(|_| ())
            } else if is_ntfs {
                crate::fs_ntfs::app::stream(r, cand.event.clone(), &mut buf, &progress).map(|_| ())
            } else if is_xfs {
                crate::fs_xfs::app::stream(r, cand.event.clone(), &mut buf, &progress).map(|_| ())
            } else if is_btrfs {
                crate::fs_btrfs::app::stream(r, cand.event.clone(), &mut buf, &progress).map(|_| ())
            } else if is_f2fs {
                crate::fs_f2fs::app::stream(r, cand.event.clone(), &mut buf, &progress).map(|_| ())
            } else {
                let fs = ext_fs.as_ref()?;
                let mut rec = crate::fs_ext::recovery::Recovery::for_dump(r, fs, &progress).ok()?;
                rec.stream(cand.event.clone(), &mut buf).map(|_| ())
            };
            res.ok()?;
            Some(buf)
        };

        // Pre-index sibling `-wal` files by lowercase path (prefer live over deleted).
        let mut wal_by_lower: BTreeMap<String, &Candidate> = BTreeMap::new();
        for c in &rows {
            let lower = c.event.path.to_ascii_lowercase();
            if lower.ends_with("-wal") {
                wal_by_lower
                    .entry(lower)
                    .and_modify(|existing| {
                        if !existing.event.is_live() && c.event.is_live() {
                            *existing = c;
                        }
                    })
                    .or_insert(c);
            }
        }

        let mut seen_files: BTreeSet<(String, bool, String)> = BTreeSet::new();
        for cand in &rows {
            let path = &cand.event.path;
            let lower = path.to_ascii_lowercase();
            let deleted = !cand.event.is_live();
            if !seen_files.insert((path.clone(), deleted, cand.content_sha256.clone())) {
                continue;
            }

            if kind.wants_sqlite() && is_sqlite_name(&lower) {
                if let Some(db_bytes) = read_candidate(&mut reader, cand) {
                    let wal_key = format!("{lower}-wal");
                    let wal_loaded = wal_by_lower.get(&wal_key).and_then(|wc| {
                        read_candidate(&mut reader, wc).map(|b| (wc.event.path.clone(), b))
                    });
                    let wal_ref = wal_loaded.as_ref().map(|(p, b)| (p.as_str(), b.as_slice()));
                    if let Some(parsed) = sqlite::parse(path, deleted, &db_bytes, wal_ref) {
                        sqlite_out.push(parsed);
                    }
                }
                continue;
            }

            if kind.wants_lnk() && lower.ends_with(".lnk") {
                if let Some(bytes) = read_candidate(&mut reader, cand)
                    && let Some(parsed) = lnk::parse(path, deleted, &bytes)
                {
                    lnk_out.push(parsed);
                }
                continue;
            }

            if kind.wants_prefetch() && lower.ends_with(".pf") {
                if let Some(bytes) = read_candidate(&mut reader, cand)
                    && let Some(parsed) = prefetch::parse(path, deleted, &bytes)
                {
                    prefetch_out.push(parsed);
                }
                continue;
            }

            if kind.wants_evtx() && lower.ends_with(".evtx") {
                if let Some(bytes) = read_candidate(&mut reader, cand)
                    && let Some(parsed) = evtx::parse(path, deleted, &bytes)
                {
                    evtx_out.push(parsed);
                }
                continue;
            }

            if kind.wants_registry() && is_registry_name(&lower) {
                if let Some(bytes) = read_candidate(&mut reader, cand)
                    && let Some(parsed) = registry::parse(path, deleted, &bytes)
                {
                    registry_out.push(parsed);
                }
                continue;
            }

            if kind.wants_zone()
                && (lower.ends_with(":zone.identifier") || lower.ends_with(".zone.identifier"))
                && let Some(bytes) = read_candidate(&mut reader, cand)
                && let Some(parsed) = provenance::parse_zone_identifier(path, deleted, &bytes)
                && seen_zone.insert((path.clone(), deleted, parsed.host_url.clone()))
            {
                zone_out.push(parsed);
            }
        }
    }

    Ok(ArtifactsReport {
        filesystem,
        kind,
        sqlite: sqlite_out,
        lnk: lnk_out,
        prefetch: prefetch_out,
        evtx: evtx_out,
        registry: registry_out,
        zone_identifier: zone_out,
        quarantine: quarantine_out,
        warnings,
    })
}

fn is_sqlite_name(lower: &str) -> bool {
    lower.ends_with(".db")
        || lower.ends_with(".sqlite")
        || lower.ends_with(".sqlite3")
        || lower.ends_with(".db3")
}

fn is_registry_name(lower: &str) -> bool {
    let base = lower.rsplit(['/', '\\']).next().unwrap_or(lower);
    matches!(
        base,
        "software"
            | "system"
            | "sam"
            | "security"
            | "default"
            | "ntuser.dat"
            | "usrclass.dat"
            | "amcache.hve"
    ) || base.ends_with(".hiv")
        || base.ends_with(".hive")
        || base.ends_with(".reg")
}

/// CLI handler for `necrofs artifacts` (strictly read-only; permitted in `--agent` mode).
#[cfg(feature = "cli")]
pub(crate) fn run(args: ArtifactsArgs, output: crate::agent::Output) -> Result<()> {
    let report = extract_artifacts_with_selection(&args.source, &args.region, args.kind)?;
    if args.json || output.agent {
        return output.report(&report);
    }
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "Forensic OS Artifacts ({}, kind={}): sqlite={}, lnk={}, prefetch={}, evtx={}, registry={}, zone_identifier={}, quarantine={}",
        report.filesystem,
        report.kind.as_str(),
        report.sqlite.len(),
        report.lnk.len(),
        report.prefetch.len(),
        report.evtx.len(),
        report.registry.len(),
        report.zone_identifier.len(),
        report.quarantine.len()
    )?;
    for db in &report.sqlite {
        writeln!(
            out,
            "[SQLITE] {} (page_size={}, pages={}, tables={}, wal={}, recovered={})",
            db.path,
            db.page_size,
            db.page_count,
            db.tables.len(),
            db.wal_present,
            db.recovered_records.len()
        )?;
        for rec in &db.recovered_records {
            writeln!(
                out,
                "  [{}] table={} page={} values={}",
                rec.provenance.as_str(),
                rec.table.as_deref().unwrap_or("?"),
                rec.page_number,
                serde_json::to_string(&rec.values).unwrap_or_default()
            )?;
        }
    }
    for item in &report.lnk {
        writeln!(
            out,
            "[LNK] {} target={} args={} machine={}",
            item.path,
            item.local_base_path
                .as_deref()
                .or(item.network_share.as_deref())
                .or(item.relative_path.as_deref())
                .unwrap_or("-"),
            item.arguments.as_deref().unwrap_or("-"),
            item.machine_id.as_deref().unwrap_or("-")
        )?;
    }
    for pf in &report.prefetch {
        writeln!(
            out,
            "[PREFETCH] {} exe={} compressed={} runs={}",
            pf.path,
            pf.executable.as_deref().unwrap_or("-"),
            pf.compressed,
            pf.run_count
                .map_or_else(|| "-".to_owned(), |n| n.to_string())
        )?;
    }
    for ev in &report.evtx {
        writeln!(
            out,
            "[EVTX] {} chunks={} records={} first={} last={}",
            ev.path,
            ev.chunks_parsed,
            ev.record_count,
            ev.first_event_time.as_deref().unwrap_or("-"),
            ev.last_event_time.as_deref().unwrap_or("-")
        )?;
    }
    for hive in &report.registry {
        writeln!(
            out,
            "[REGISTRY] {} hive={} computer={} run_keys={} user_assist={}",
            hive.path,
            hive.hive_name.as_deref().unwrap_or("-"),
            hive.computer_name.as_deref().unwrap_or("-"),
            hive.run_keys.len(),
            hive.user_assist_present
        )?;
        for rk in &hive.run_keys {
            writeln!(out, "  RUN {}\\{} = {}", rk.key_path, rk.name, rk.value)?;
        }
    }
    for z in &report.zone_identifier {
        writeln!(
            out,
            "[ZONE] {} deleted={} zone_id={} host_url={} referrer_url={}",
            z.path,
            z.deleted,
            z.zone_id.map_or_else(|| "-".to_owned(), |n| n.to_string()),
            z.host_url.as_deref().unwrap_or("-"),
            z.referrer_url.as_deref().unwrap_or("-")
        )?;
    }
    for q in &report.quarantine {
        writeln!(
            out,
            "[QUARANTINE] {} deleted={} agent={} time={} uuid={}",
            q.path,
            q.deleted,
            q.agent.as_deref().unwrap_or("-"),
            q.timestamp.as_deref().unwrap_or("-"),
            q.uuid.as_deref().unwrap_or("-")
        )?;
    }
    for w in &report.warnings {
        writeln!(out, "Warning: {w}")?;
    }
    Ok(())
}

/// Convert a Windows FILETIME (100ns ticks since 1601-01-01 UTC) to Unix seconds.
pub(crate) fn filetime_to_unix(filetime: u64) -> Option<i64> {
    const EPOCH_DIFF_SECS: u64 = 11_644_473_600;
    if filetime == 0 {
        return None;
    }
    let secs = filetime / 10_000_000;
    let unix = i64::try_from(secs)
        .ok()?
        .checked_sub(EPOCH_DIFF_SECS as i64)?;
    // Reject absurd dates outside [1970, 2200].
    (0..=7_258_118_400).contains(&unix).then_some(unix)
}

/// Convert a Windows FILETIME to an RFC 3339 UTC timestamp string.
pub(crate) fn filetime_to_rfc3339(filetime: u64) -> Option<String> {
    let unix = filetime_to_unix(filetime)?;
    unix_to_rfc3339(unix)
}

/// Convert Unix epoch seconds to an RFC 3339 UTC timestamp string.
pub(crate) fn unix_to_rfc3339(unix: i64) -> Option<String> {
    chrono::DateTime::from_timestamp(unix, 0).map(|dt| dt.to_rfc3339())
}

/// Helper keeping unused error import clean when compiled under `--no-default-features`.
#[allow(dead_code)]
fn _unused_error(_: Error) {}
