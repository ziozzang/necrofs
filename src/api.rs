//! Ergonomic, SemVer-friendly public Rust API wrapping the `necrofs` engine.
//!
//! All read-only entry points operate directly on disk bytes or supported virtual/forensic
//! containers without mounting volumes and without leaking CLI (`clap`) or TUI internals.

use crate::error::{Error, Result};
use crate::fs_ext::recovery::Candidate;
use crate::progress::Progress;
use crate::safety::reader::BlockReader;
use std::path::{Path, PathBuf};

/// Filesystem and partition-table probing.
pub mod disk {
    use super::*;
    use serde::Serialize;

    /// Recognized filesystem family or container classification.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize)]
    #[serde(rename_all = "snake_case")]
    pub enum FilesystemKind {
        Ext2,
        Ext3,
        Ext4,
        Xfs,
        Btrfs,
        F2fs,
        Zfs,
        Iso9660,
        Udf,
        Squashfs,
        Fat12,
        Fat16,
        Fat32,
        ExFat,
        Ntfs,
        HfsPlus,
        Hfsx,
        Apfs,
        Lvm,
        Raid,
        Encrypted,
        Other(String),
        Unknown,
    }

    impl FilesystemKind {
        /// Short lowercase identifier matching CLI JSON output.
        pub fn name(&self) -> &str {
            match self {
                Self::Ext2 => "ext2",
                Self::Ext3 => "ext3",
                Self::Ext4 => "ext4",
                Self::Xfs => "xfs",
                Self::Btrfs => "btrfs",
                Self::F2fs => "f2fs",
                Self::Zfs => "zfs",
                Self::Iso9660 => "iso9660",
                Self::Udf => "udf",
                Self::Squashfs => "squashfs",
                Self::Fat12 => "fat12",
                Self::Fat16 => "fat16",
                Self::Fat32 => "fat32",
                Self::ExFat => "exfat",
                Self::Ntfs => "ntfs",
                Self::HfsPlus => "hfs+",
                Self::Hfsx => "hfsx",
                Self::Apfs => "apfs",
                Self::Lvm => "lvm",
                Self::Raid => "raid",
                Self::Encrypted => "encrypted",
                Self::Other(s) => s.as_str(),
                Self::Unknown => "unknown",
            }
        }

        /// True when `necrofs` can read files from this filesystem today.
        pub fn readable(&self) -> bool {
            matches!(
                self,
                Self::Ext2
                    | Self::Ext3
                    | Self::Ext4
                    | Self::Xfs
                    | Self::Btrfs
                    | Self::F2fs
                    | Self::Zfs
                    | Self::Iso9660
                    | Self::Udf
                    | Self::Squashfs
                    | Self::Fat12
                    | Self::Fat16
                    | Self::Fat32
                    | Self::ExFat
                    | Self::Ntfs
                    | Self::HfsPlus
                    | Self::Hfsx
                    | Self::Apfs
            )
        }

        pub(crate) fn from_internal(kind: crate::disk::FsKind) -> Self {
            match kind {
                crate::disk::FsKind::Ext2 => Self::Ext2,
                crate::disk::FsKind::Ext3 => Self::Ext3,
                crate::disk::FsKind::Ext4 => Self::Ext4,
                crate::disk::FsKind::Xfs => Self::Xfs,
                crate::disk::FsKind::Btrfs => Self::Btrfs,
                crate::disk::FsKind::F2fs => Self::F2fs,
                crate::disk::FsKind::Zfs => Self::Zfs,
                crate::disk::FsKind::Iso9660 => Self::Iso9660,
                crate::disk::FsKind::Udf => Self::Udf,
                crate::disk::FsKind::Squashfs => Self::Squashfs,
                crate::disk::FsKind::Fat(crate::fs_fat::Kind::Fat12) => Self::Fat12,
                crate::disk::FsKind::Fat(crate::fs_fat::Kind::Fat16) => Self::Fat16,
                crate::disk::FsKind::Fat(crate::fs_fat::Kind::Fat32) => Self::Fat32,
                crate::disk::FsKind::Fat(crate::fs_fat::Kind::Exfat) => Self::ExFat,
                crate::disk::FsKind::Mac(crate::fs_mac::MacKind::HfsPlus) => Self::HfsPlus,
                crate::disk::FsKind::Mac(crate::fs_mac::MacKind::HfsX) => Self::Hfsx,
                crate::disk::FsKind::Mac(crate::fs_mac::MacKind::Apfs) => Self::Apfs,
                crate::disk::FsKind::Ntfs => Self::Ntfs,
                crate::disk::FsKind::Lvm => Self::Lvm,
                crate::disk::FsKind::Raid => Self::Raid,
                crate::disk::FsKind::Encrypted => Self::Encrypted,
                crate::disk::FsKind::Other(name) => Self::Other(name.to_owned()),
                crate::disk::FsKind::Unknown => Self::Unknown,
            }
        }
    }

    /// Partition-table scheme detected from disk bytes.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
    #[serde(rename_all = "lowercase")]
    pub enum PartitionTableKind {
        None,
        Mbr,
        Gpt,
    }

    impl PartitionTableKind {
        /// Short lowercase name (`"none"`, `"mbr"`, or `"gpt"`).
        pub fn name(self) -> &'static str {
            match self {
                Self::None => "none",
                Self::Mbr => "mbr",
                Self::Gpt => "gpt",
            }
        }

        pub(crate) fn from_internal(kind: crate::disk::TableKind) -> Self {
            match kind {
                crate::disk::TableKind::None => Self::None,
                crate::disk::TableKind::Mbr => Self::Mbr,
                crate::disk::TableKind::Gpt => Self::Gpt,
            }
        }
    }

    /// One byte region discovered inside a disk or disk image.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize)]
    pub struct RegionInfo {
        pub start: u64,
        pub len: u64,
        /// Origin label: `"whole"`, `"gpt:<N>"`, `"mbr:<N>"`, or `"found"`.
        pub origin: String,
        /// Optional partition number when `origin` comes from MBR or GPT.
        pub partition: Option<u32>,
        pub label: Option<String>,
        pub fs: FilesystemKind,
        pub readable: bool,
    }

    /// Alias kept for ergonomic compatibility with concise imports.
    pub type Region = RegionInfo;

    /// High-level summary returned by [`probe_disk`] and [`probe_reader`].
    #[derive(Clone, Debug, PartialEq, Eq, Serialize)]
    pub struct DiskSummary {
        pub size: u64,
        pub sector_size: u32,
        pub container: Option<String>,
        pub table: PartitionTableKind,
        pub regions: Vec<RegionInfo>,
        pub notes: Vec<String>,
    }

    /// Inspect an already opened read-only [`BlockReader`] without writing any bytes.
    pub fn probe_reader(reader: &BlockReader) -> Result<DiskSummary> {
        let layout =
            crate::disk::layout(reader, &crate::disk::Options::default(), &mut |_, _| Ok(()))?;
        let regions = layout
            .regions
            .into_iter()
            .map(|r| {
                let (origin, partition) = match r.origin {
                    crate::disk::Origin::Whole => ("whole".to_owned(), None),
                    crate::disk::Origin::Mbr(n) => (format!("mbr:{n}"), Some(n)),
                    crate::disk::Origin::Gpt(n) => (format!("gpt:{n}"), Some(n)),
                    crate::disk::Origin::Found => ("found".to_owned(), None),
                };
                let fs = FilesystemKind::from_internal(r.fs);
                let readable = fs.readable();
                RegionInfo {
                    start: r.start,
                    len: r.len,
                    origin,
                    partition,
                    label: r.label,
                    fs,
                    readable,
                }
            })
            .collect();
        Ok(DiskSummary {
            size: reader.length,
            sector_size: reader.sector_size(),
            container: reader.container_format().map(str::to_owned),
            table: PartitionTableKind::from_internal(layout.table),
            regions,
            notes: layout.notes,
        })
    }

    /// Open a disk, partition, raw image, or supported container read-only and probe its layout.
    ///
    /// # Example
    ///
    /// ```no_run
    /// let summary = necrofs::disk::probe_disk("disk.img")?;
    /// println!("{} bytes, {} regions", summary.size, summary.regions.len());
    /// # Ok::<(), necrofs::Error>(())
    /// ```
    pub fn probe_disk(path: impl AsRef<Path>) -> Result<DiskSummary> {
        let reader = BlockReader::open_path(path.as_ref())?;
        probe_reader(&reader)
    }
}

/// Progress counters that print nothing: a library call must not write to the caller's
/// stderr or stdout. The counters still advance, so nothing else changes.
fn silent_progress() -> Progress {
    Progress::monitored(std::sync::Arc::new(crate::progress::Monitor::default()))
}

fn make_selection(
    partition: Option<u32>,
    offset: Option<u64>,
    length: Option<u64>,
) -> crate::disk::Selection {
    crate::disk::Selection {
        partition,
        offset,
        length,
        overlay: None,
        unlock: Default::default(),
        http_headers: Vec::new(),
        http_token_file: None,
    }
}

fn build_scan_args(
    source: &Path,
    catalog: PathBuf,
    partition: Option<u32>,
    offset: Option<u64>,
    length: Option<u64>,
    only: Vec<String>,
) -> crate::cli::Scan {
    crate::cli::Scan {
        source: source.to_path_buf(),
        region: make_selection(partition, offset, length),
        catalog,
        json: false,
        deleted_after: None,
        deleted_before: None,
        uid: None,
        path_prefix: None,
        only,
        hashset: None,
        exclude_hashset: None,
        grep: None,
        grep_ignore_case: false,
        rules: Vec::new(),
        predicates: Vec::new(),
        max_inferred_files: None,
        max_inferred_bytes: None,
    }
}

fn detect_fs_name(reader: &BlockReader) -> &'static str {
    if let Some(kind) = crate::fs_fat::app::kind(reader) {
        return kind.name();
    }
    if let Some(kind) = crate::fs_mac::app::kind(reader) {
        return kind.name();
    }
    if crate::fs_ntfs::app::is_ntfs(reader) {
        return "ntfs";
    }
    if crate::fs_xfs::app::is_xfs(reader) {
        return "xfs";
    }
    if crate::fs_btrfs::app::is_btrfs(reader) {
        return "btrfs";
    }
    if crate::fs_f2fs::app::is_f2fs(reader) {
        return "f2fs";
    }
    if crate::disk::probe::is_ext_primary(reader) {
        return "ext";
    }
    if crate::fs_squashfs::app::is_squashfs(reader) {
        return "squashfs";
    }
    if let Some(k) = crate::fs_iso::app::kind(reader) {
        return k.name();
    }
    if crate::fs_zfs::app::is_zfs(reader) {
        return "zfs";
    }
    "ext"
}

struct CollectedCandidates {
    filesystem: String,
    container: Option<String>,
    source_size: u64,
    rows: Vec<Candidate>,
    warnings: Vec<String>,
    partial: bool,
}

/// What [`collect_candidates`] reads and how it narrows the rows.
struct CollectRequest<'a> {
    partition: Option<u32>,
    offset: Option<u64>,
    length: Option<u64>,
    selection: Option<&'a crate::disk::Selection>,
    only: &'a [String],
    quick: bool,
    /// Keep the full-scan catalog at this path instead of a temporary folder.
    catalog: Option<&'a Path>,
    /// Filter expressions in the `necrofs filter --filter` grammar, all of which must match.
    filters: &'a [String],
}

/// Parse filter expressions in the CLI `--filter` grammar (for example `kind:deleted`,
/// `size>=1024`, `ext:pdf,docx`, `mime:image/*`, `path-prefix:/home`).
///
/// # Errors
///
/// [`Error::Usage`] names the first expression that does not parse.
fn parse_filters(filters: &[String]) -> Result<Vec<crate::cli::Predicate>> {
    filters
        .iter()
        .map(|f| {
            f.parse::<crate::cli::Predicate>()
                .map_err(|e| Error::Usage(format!("invalid filter {f:?}: {e}")))
        })
        .collect()
}

fn collect_candidates(source_path: &Path, req: &CollectRequest<'_>) -> Result<CollectedCandidates> {
    let CollectRequest {
        partition,
        offset,
        length,
        selection,
        only,
        quick,
        catalog: keep_catalog,
        filters,
    } = *req;
    let predicates = parse_filters(filters)?;
    if keep_catalog.is_some() && (quick || !only.is_empty()) {
        return Err(Error::Usage(
            "a catalog is written only by a full scan; drop quick and only, or the catalog".into(),
        ));
    }
    let fallback_region = make_selection(partition, offset, length);
    let region = selection.unwrap_or(&fallback_region);
    let (source, mut reader) = region.open(source_path)?;
    source.access()?;
    let progress = silent_progress();
    let source_size = reader.length;
    let container = reader.container_format().map(str::to_owned);
    let fs_name = detect_fs_name(&reader).to_owned();
    let mut warnings: Vec<String> = reader.container_warnings().to_vec();
    warnings.extend(source.warnings());
    let temp = tempfile::tempdir()?;
    let catalog = match keep_catalog {
        Some(path) => path.to_path_buf(),
        None => temp.path().join("catalog.sqlite"),
    };
    let mut opts = build_scan_args(
        source_path,
        catalog,
        partition,
        offset,
        length,
        only.to_vec(),
    );

    let (rows, extra_warnings, partial) = if !only.is_empty() {
        if crate::fs_fat::app::is_fat(&reader) {
            let vol = crate::fs_fat::Volume::open(&mut reader, &progress)?;
            let mut rows = vol.candidates_filtered(&mut reader, &progress, only)?;
            if reader.impaired() {
                for r in &mut rows {
                    r.event.mark_read_error();
                }
            }
            let mut w = vec![crate::fs_fat::app::NO_JOURNAL.to_owned()];
            w.extend(vol.warnings);
            (rows, w, false)
        } else if crate::fs_mac::app::is_mac(&reader) {
            let (rows, w) =
                crate::fs_mac::app::targeted_rows(&source, &mut reader, only, &progress)?;
            (rows, w, false)
        } else if crate::fs_ntfs::app::is_ntfs(&reader) {
            let vol = crate::fs_ntfs::Volume::open(&mut reader, &progress)?;
            let mut rows = vol.candidates_filtered(&mut reader, &progress, only)?;
            if reader.impaired() {
                for r in &mut rows {
                    r.event.mark_read_error();
                }
            }
            let mut w = vec![crate::fs_ntfs::app::NTFS_NOTICE.to_owned()];
            w.extend(vol.warnings);
            (rows, w, false)
        } else if crate::fs_xfs::app::is_xfs(&reader) {
            let (rows, w) =
                crate::fs_xfs::app::targeted_rows(&source, &mut reader, only, &progress)?;
            (rows, w, false)
        } else if crate::fs_btrfs::app::is_btrfs(&reader) {
            let (rows, w) =
                crate::fs_btrfs::app::targeted_rows(&source, &mut reader, only, &progress)?;
            (rows, w, false)
        } else if crate::fs_f2fs::app::is_f2fs(&reader) {
            let (rows, w) =
                crate::fs_f2fs::app::targeted_rows(&source, &mut reader, only, &progress)?;
            (rows, w, false)
        } else if crate::disk::probe::is_ext_primary(&reader) {
            let q = crate::recover::targeted_evidence(source, reader, only, &progress)?;
            (q.rows, q.history.journal.warnings, false)
        } else if crate::fs_squashfs::app::is_squashfs(&reader) {
            let (rows, w) =
                crate::fs_squashfs::app::targeted_rows(&source, &mut reader, only, &progress)?;
            (rows, w, false)
        } else if let Some(k) = crate::fs_iso::app::kind(&reader) {
            let (rows, w) =
                crate::fs_iso::app::targeted_rows(k, &source, &mut reader, only, &progress)?;
            (rows, w, false)
        } else if crate::fs_zfs::app::is_zfs(&reader) {
            let (rows, w) =
                crate::fs_zfs::app::targeted_rows(&source, &mut reader, only, &progress)?;
            (rows, w, false)
        } else {
            let q = crate::recover::targeted_evidence(source, reader, only, &progress)?;
            (q.rows, q.history.journal.warnings, false)
        }
    } else if quick {
        if crate::fs_fat::app::is_fat(&reader) {
            let (rows, w, _) = crate::fs_fat::app::quick_rows(&source, &mut reader, &progress)?;
            (rows, w, true)
        } else if crate::fs_mac::app::is_mac(&reader) {
            let (rows, w, _) = crate::fs_mac::app::quick_rows(&source, &mut reader, &progress)?;
            (rows, w, true)
        } else if crate::fs_ntfs::app::is_ntfs(&reader) {
            let (rows, w) = crate::fs_ntfs::app::quick_rows(&source, &mut reader, &progress)?;
            (rows, w, true)
        } else if crate::fs_xfs::app::is_xfs(&reader) {
            let (rows, w) = crate::fs_xfs::app::quick_rows(&source, &mut reader, &progress)?;
            (rows, w, true)
        } else if crate::fs_btrfs::app::is_btrfs(&reader) {
            let (rows, w) = crate::fs_btrfs::app::quick_rows(&source, &mut reader, &progress)?;
            (rows, w, true)
        } else if crate::fs_f2fs::app::is_f2fs(&reader) {
            let (rows, w) = crate::fs_f2fs::app::quick_rows(&source, &mut reader, &progress)?;
            (rows, w, true)
        } else if crate::disk::probe::is_ext_primary(&reader) {
            let q = crate::recover::quick_evidence(source, reader, &progress)?;
            (q.rows, q.history.journal.warnings, true)
        } else if crate::fs_squashfs::app::is_squashfs(&reader) {
            let (rows, w) = crate::fs_squashfs::app::quick_rows(&source, &mut reader, &progress)?;
            (rows, w, true)
        } else if let Some(k) = crate::fs_iso::app::kind(&reader) {
            let (rows, w) = crate::fs_iso::app::quick_rows(k, &source, &mut reader, &progress)?;
            (rows, w, true)
        } else if crate::fs_zfs::app::is_zfs(&reader) {
            let (rows, w) = crate::fs_zfs::app::quick_rows(&source, &mut reader, &progress)?;
            (rows, w, true)
        } else {
            let q = crate::recover::quick_evidence(source, reader, &progress)?;
            (q.rows, q.history.journal.warnings, true)
        }
    } else if crate::fs_fat::app::is_fat(&reader) {
        let full = crate::fs_fat::app::inventory(&opts, false, &progress, (source, reader))?;
        (full.view.rows, full.view.warnings, false)
    } else if crate::fs_mac::app::is_mac(&reader) {
        let full = crate::fs_mac::app::inventory(&opts, false, &progress, (source, reader))?;
        (full.view.rows, full.view.warnings, false)
    } else if crate::fs_ntfs::app::is_ntfs(&reader) {
        let full = crate::fs_ntfs::app::inventory(&opts, false, &progress, (source, reader))?;
        (full.view.rows, full.view.warnings, false)
    } else if crate::fs_xfs::app::is_xfs(&reader) {
        let full = crate::fs_xfs::app::inventory(&opts, false, &progress, (source, reader))?;
        (full.view.rows, full.view.warnings, false)
    } else if crate::fs_btrfs::app::is_btrfs(&reader) {
        let full = crate::fs_btrfs::app::inventory(&opts, false, &progress, (source, reader))?;
        (full.view.rows, full.view.warnings, false)
    } else if crate::fs_f2fs::app::is_f2fs(&reader) {
        let full = crate::fs_f2fs::app::inventory(&opts, false, &progress, (source, reader))?;
        (full.view.rows, full.view.warnings, false)
    } else if crate::disk::probe::is_ext_primary(&reader) {
        drop((source, reader));
        let full = crate::recover::full_inventory(&opts, false, &progress, |_| ())?;
        (full.view.rows, full.view.warnings, false)
    } else if crate::fs_squashfs::app::is_squashfs(&reader) {
        let full = crate::fs_squashfs::app::inventory(&opts, false, &progress, (source, reader))?;
        (full.view.rows, full.view.warnings, false)
    } else if let Some(k) = crate::fs_iso::app::kind(&reader) {
        let full = crate::fs_iso::app::inventory(k, &opts, false, &progress, (source, reader))?;
        (full.view.rows, full.view.warnings, false)
    } else if crate::fs_zfs::app::is_zfs(&reader) {
        let full = crate::fs_zfs::app::inventory(&opts, false, &progress, (source, reader))?;
        (full.view.rows, full.view.warnings, false)
    } else {
        drop((source, reader));
        let full = crate::recover::full_inventory(&opts, false, &progress, |_| ())?;
        (full.view.rows, full.view.warnings, false)
    };
    warnings.extend(extra_warnings);
    let rows = if predicates.is_empty() {
        rows
    } else {
        opts.predicates = predicates;
        rows.into_iter()
            .filter(|c| crate::catalog::selected(&opts, c))
            .collect()
    };
    Ok(CollectedCandidates {
        filesystem: fs_name,
        container,
        source_size,
        rows,
        warnings,
        partial,
    })
}

/// Collected scan payload handed to `necrofs report`.
pub(crate) struct ReportScanData {
    pub filesystem: String,
    pub container: Option<String>,
    pub rows: Vec<Candidate>,
    pub warnings: Vec<String>,
}

/// Collect candidates for `necrofs report` strictly read-only with an optional `NFOVL001` overlay.
pub(crate) fn scan_for_report_with_overlay(
    source_path: &Path,
    partition: Option<u32>,
    offset: Option<u64>,
    length: Option<u64>,
    overlay: Option<&Path>,
    rules: Option<&crate::forensics::yara::RuleSet>,
) -> Result<ReportScanData> {
    let mut region = make_selection(partition, offset, length);
    region.overlay = overlay.map(Path::to_path_buf);
    let mut collected = collect_candidates(
        source_path,
        &CollectRequest {
            partition,
            offset,
            length,
            only: &[],
            quick: false,
            catalog: None,
            filters: &[],
            selection: Some(&region),
        },
    )?;
    if let Some(ruleset) = rules
        && !collected.rows.is_empty()
    {
        let (src, mut reader) = region.open(source_path)?;
        src.access()?;
        let progress = silent_progress();
        let is_fat = crate::fs_fat::app::is_fat(&reader);
        let is_mac = !is_fat && crate::fs_mac::app::is_mac(&reader);
        let is_ntfs = !is_fat && !is_mac && crate::fs_ntfs::app::is_ntfs(&reader);
        let is_xfs = !is_fat && !is_mac && !is_ntfs && crate::fs_xfs::app::is_xfs(&reader);
        let is_btrfs =
            !is_fat && !is_mac && !is_ntfs && !is_xfs && crate::fs_btrfs::app::is_btrfs(&reader);
        let is_f2fs = !is_fat
            && !is_mac
            && !is_ntfs
            && !is_xfs
            && !is_btrfs
            && crate::fs_f2fs::app::is_f2fs(&reader);
        let is_ext_fast = !is_fat
            && !is_mac
            && !is_ntfs
            && !is_xfs
            && !is_btrfs
            && !is_f2fs
            && crate::disk::probe::is_ext_primary(&reader);
        let is_squashfs = !is_fat
            && !is_mac
            && !is_ntfs
            && !is_xfs
            && !is_btrfs
            && !is_f2fs
            && !is_ext_fast
            && crate::fs_squashfs::app::is_squashfs(&reader);
        let optical = (!is_fat
            && !is_mac
            && !is_ntfs
            && !is_xfs
            && !is_btrfs
            && !is_f2fs
            && !is_ext_fast
            && !is_squashfs)
            .then(|| crate::fs_iso::app::kind(&reader))
            .flatten();
        let is_zfs = !is_fat
            && !is_mac
            && !is_ntfs
            && !is_xfs
            && !is_btrfs
            && !is_f2fs
            && !is_ext_fast
            && !is_squashfs
            && optical.is_none()
            && crate::fs_zfs::app::is_zfs(&reader);
        let ext_fs = if !is_fat
            && !is_mac
            && !is_ntfs
            && !is_xfs
            && !is_btrfs
            && !is_f2fs
            && !is_squashfs
            && optical.is_none()
            && !is_zfs
        {
            Some(crate::fs_ext::superblock::Superblock::read(&mut reader)?)
        } else {
            None
        };
        crate::forensics::apply_yara_rules(ruleset, &mut collected.rows, |event, mut out| {
            if is_fat {
                crate::fs_fat::app::stream(&mut reader, event, out, &progress).map(|_| ())
            } else if is_mac {
                crate::fs_mac::app::stream(&mut reader, event, out, &progress).map(|_| ())
            } else if is_ntfs {
                crate::fs_ntfs::app::stream(&mut reader, event, out, &progress).map(|_| ())
            } else if is_xfs {
                crate::fs_xfs::app::stream(&mut reader, event, out, &progress).map(|_| ())
            } else if is_btrfs {
                crate::fs_btrfs::app::stream(&mut reader, event, out, &progress).map(|_| ())
            } else if is_f2fs {
                crate::fs_f2fs::app::stream(&mut reader, event, out, &progress).map(|_| ())
            } else if is_squashfs {
                crate::fs_squashfs::app::stream(&mut reader, event, &mut out, &progress).map(|_| ())
            } else if let Some(k) = optical {
                crate::fs_iso::app::stream(k, &mut reader, event, &mut out, &progress).map(|_| ())
            } else if is_zfs {
                crate::fs_zfs::app::stream(&mut reader, event, &mut out, &progress).map(|_| ())
            } else {
                let fs = ext_fs.as_ref().expect("ext superblock present");
                let mut rec =
                    crate::fs_ext::recovery::Recovery::for_dump(&mut reader, fs, &progress)?;
                rec.stream(event, &mut out).map(|_| ())
            }
        })?;
    }
    Ok(ReportScanData {
        filesystem: collected.filesystem,
        container: collected.container,
        rows: collected.rows,
        warnings: collected.warnings,
    })
}

/// Live and deleted file scanning across all 12 supported filesystem families.
pub mod scan {
    use super::*;
    use serde::Serialize;

    /// High-level entry state discovered during a scan.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
    #[serde(rename_all = "snake_case")]
    pub enum EntryKind {
        Live,
        Deleted,
        PreviousVersion,
        Other,
    }

    /// Options controlling [`scan_image`] and [`scan_targeted`].
    #[derive(Clone, Debug)]
    pub struct ScanOptions {
        pub partition: Option<u32>,
        pub offset: Option<u64>,
        pub length: Option<u64>,
        pub include_live: bool,
        pub include_deleted: bool,
        pub only: Vec<String>,
        pub quick: bool,
        pub max_entries: Option<usize>,
        /// Stop scanning cleanly once this many matching entries are found.
        pub stop_after: Option<usize>,
        /// Keep the persistent SQLite catalog of a full scan at this path (on storage other
        /// than the source). A later full scan of the same unchanged source reuses it.
        /// Rejected together with `quick` or `only`, which never write a catalog.
        pub catalog: Option<PathBuf>,
        /// Filter expressions in the `necrofs filter --filter` grammar, all of which must
        /// match: `kind:live|deleted|prev`, `size>=BYTES`, `size<=BYTES`, `ext:pdf,docx`,
        /// `mime:image/*`, `path-prefix:TEXT`, `deleted>=TIME`, `mtime<TIME`, `status:NAME`,
        /// `engine:NAME`, `flag:NAME`, `uid:NUMBER`.
        pub filters: Vec<String>,
    }

    impl Default for ScanOptions {
        fn default() -> Self {
            Self {
                partition: None,
                offset: None,
                length: None,
                include_live: true,
                include_deleted: true,
                only: Vec::new(),
                quick: false,
                max_entries: None,
                stop_after: None,
                catalog: None,
                filters: Vec::new(),
            }
        }
    }

    /// Normalized metadata for one live or deleted candidate entry.
    #[derive(Clone, Debug, PartialEq, Serialize)]
    pub struct FileEntry {
        pub path: String,
        pub name: String,
        pub kind: EntryKind,
        pub size: u64,
        pub inode: Option<u32>,
        pub deleted: bool,
        pub live: bool,
        pub status: String,
        pub confidence: String,
        pub sha256: String,
        pub sha1: Option<String>,
        pub md5: Option<String>,
        pub entropy: Option<f64>,
        pub mime: Option<String>,
        pub modified: Option<i64>,
        pub accessed: Option<i64>,
        pub changed: Option<i64>,
        pub created: Option<i64>,
        pub damaged_ranges: Vec<[u64; 2]>,
        pub flags: Vec<String>,
    }

    /// Report returned by [`scan_image`] and [`scan_targeted`].
    #[derive(Clone, Debug, PartialEq, Serialize)]
    pub struct ScanReport {
        pub filesystem: String,
        pub source_size: u64,
        pub entries: Vec<FileEntry>,
        pub warnings: Vec<String>,
        pub partial: bool,
    }

    pub(crate) fn entry_from_candidate(c: &Candidate) -> FileEntry {
        let live = c.event.is_live();
        let kind = if live {
            EntryKind::Live
        } else if c.event.kind == "PREV_VERSION" {
            EntryKind::PreviousVersion
        } else if c.event.kind == "DELETED" || c.event.kind == "INFERRED" {
            EntryKind::Deleted
        } else {
            EntryKind::Other
        };
        let deleted = matches!(kind, EntryKind::Deleted | EntryKind::PreviousVersion);
        FileEntry {
            path: c.event.path.clone(),
            name: c.event.name.clone(),
            kind,
            size: c.event.size,
            inode: c.event.ino,
            deleted,
            live,
            status: c.event.status.clone(),
            confidence: c.event.evidence.confidence.clone(),
            sha256: c.content_sha256.clone(),
            sha1: c.content_sha1.clone(),
            md5: c.content_md5.clone(),
            entropy: c.entropy,
            mime: c.mime.clone(),
            modified: c.event.mtime,
            accessed: c.event.atime,
            changed: c.event.ctime,
            created: c.event.crtime,
            damaged_ranges: c.damaged_ranges.clone(),
            flags: c.event.evidence.flags.clone(),
        }
    }

    /// Scan a disk image or partition read-only and return normalized live/deleted entries.
    ///
    /// # Errors
    ///
    /// [`Error::Usage`] for an unparsable filter or a `catalog` combined with `quick`/`only`;
    /// I/O, safety (live or system source) and format errors from the scan itself.
    pub fn scan_image(path: impl AsRef<Path>, opts: &ScanOptions) -> Result<ScanReport> {
        let collected = collect_candidates(
            path.as_ref(),
            &CollectRequest {
                partition: opts.partition,
                offset: opts.offset,
                length: opts.length,
                selection: None,
                only: &opts.only,
                quick: opts.quick,
                catalog: opts.catalog.as_deref(),
                filters: &opts.filters,
            },
        )?;
        let mut entries: Vec<FileEntry> = collected
            .rows
            .iter()
            .map(entry_from_candidate)
            .filter(|e| (e.live && opts.include_live) || (!e.live && opts.include_deleted))
            .collect();
        let mut partial = collected.partial;
        if let Some(limit) = opts.stop_after {
            if limit == 0 {
                return Err(Error::Usage("stop_after must be at least 1".into()));
            }
            if entries.len() >= limit {
                entries.truncate(limit);
                partial = true;
            }
        }
        if let Some(limit) = opts.max_entries {
            entries.truncate(limit);
        }
        Ok(ScanReport {
            filesystem: collected.filesystem,
            source_size: collected.source_size,
            entries,
            warnings: collected.warnings,
            partial,
        })
    }

    /// Fast targeted scan matching only paths, filenames, or globs in `only`.
    pub fn scan_targeted(
        path: impl AsRef<Path>,
        only: &[impl AsRef<str>],
        opts: &ScanOptions,
    ) -> Result<ScanReport> {
        if only.is_empty() {
            return Err(Error::Usage(
                "scan_targeted requires at least one path, filename, or glob pattern".into(),
            ));
        }
        let mut targeted = opts.clone();
        targeted.only = only.iter().map(|s| s.as_ref().to_owned()).collect();
        targeted.quick = false;
        targeted.catalog = None;
        scan_image(path, &targeted)
    }
}

/// Safe read-only file extraction to separate destination storage.
pub mod extract {
    use super::*;
    use serde::Serialize;
    use std::fs::{self, OpenOptions};
    use std::io::Write;

    /// Options controlling [`extract_files`].
    #[derive(Clone, Debug)]
    pub struct ExtractOptions {
        pub partition: Option<u32>,
        pub offset: Option<u64>,
        pub length: Option<u64>,
        pub only: Vec<String>,
        pub include_live: bool,
        pub include_deleted: bool,
        pub preserve_paths: bool,
        pub overwrite: bool,
        /// Filter expressions in the `necrofs filter --filter` grammar (see
        /// [`crate::scan::ScanOptions::filters`]), all of which must match.
        pub filters: Vec<String>,
        /// Read every written file back from the destination and compare its SHA-256 with
        /// the bytes streamed from the source and with the scan's content hash when known.
        pub verify: bool,
    }

    impl Default for ExtractOptions {
        fn default() -> Self {
            Self {
                partition: None,
                offset: None,
                length: None,
                only: Vec::new(),
                include_live: true,
                include_deleted: true,
                preserve_paths: true,
                overwrite: false,
                filters: Vec::new(),
                verify: false,
            }
        }
    }

    /// One file written by [`extract_files`].
    #[derive(Clone, Debug, PartialEq, Eq, Serialize)]
    pub struct ExtractedFile {
        /// Path of the file inside the source filesystem.
        pub path: String,
        /// Where the file was written (lossy UTF-8 for display).
        pub output: String,
        pub bytes: u64,
        /// Whether the file came from a deleted (or previous-version) record.
        pub deleted: bool,
        /// SHA-256 of the bytes streamed from the source into `output`.
        pub sha256: String,
        /// Content SHA-256 recorded by the scan, when the scan computed one.
        pub expected_sha256: Option<String>,
        /// `Some(true)` when `verify` was requested and the file read back matched;
        /// `Some(false)` on a mismatch; `None` without `verify`.
        pub verified: Option<bool>,
    }

    /// Summary returned by [`extract_files`].
    #[derive(Clone, Debug, PartialEq, Eq, Serialize)]
    pub struct ExtractReport {
        pub filesystem: String,
        pub extracted: usize,
        pub skipped: usize,
        pub bytes_written: u64,
        pub warnings: Vec<String>,
        /// Every written file, in extraction order.
        pub files: Vec<ExtractedFile>,
        /// Number of files whose read-back verification failed (always 0 without `verify`).
        pub verify_failures: usize,
    }

    /// Forwards writes and keeps a running SHA-256 of every byte that was accepted.
    struct HashingWriter<'a, W: Write> {
        inner: &'a mut W,
        hasher: sha2::Sha256,
    }

    impl<W: Write> Write for HashingWriter<'_, W> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            use sha2::Digest;
            let n = self.inner.write(buf)?;
            self.hasher.update(&buf[..n.min(buf.len())]);
            Ok(n)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.inner.flush()
        }
    }

    fn hex(digest: &[u8]) -> String {
        use std::fmt::Write as _;
        let mut out = String::with_capacity(digest.len() * 2);
        for b in digest {
            let _ = write!(out, "{b:02x}");
        }
        out
    }

    fn sha256_of_file(path: &Path) -> Result<String> {
        use sha2::{Digest, Sha256};
        use std::io::Read;
        let mut file = fs::File::open(path)?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        Ok(hex(&hasher.finalize()))
    }

    fn safe_rel_path(raw: &str, preserve_paths: bool) -> PathBuf {
        let components: Vec<&str> = raw
            .split(['/', '\\'])
            .filter(|c| !c.is_empty() && *c != "." && *c != "..")
            .collect();
        if !preserve_paths || components.is_empty() {
            let name = components.last().copied().unwrap_or("recovered.bin");
            let clean: String = name
                .chars()
                .map(|ch| if ch == '\0' { '_' } else { ch })
                .collect();
            return PathBuf::from(clean);
        }
        let mut out = PathBuf::new();
        for part in components {
            let clean: String = part
                .chars()
                .map(|ch| if ch == '\0' { '_' } else { ch })
                .collect();
            out.push(clean);
        }
        out
    }

    /// Extract matched live/deleted files read-only into `destination` on separate storage.
    ///
    /// # Errors
    ///
    /// [`Error::Output`] when `destination` lies on the source, [`Error::Usage`] for an
    /// unparsable filter, and I/O, safety and format errors. A file that fails to stream is
    /// skipped with an `EXTRACT_FAILED` warning; a failed `verify` adds `VERIFY_MISMATCH`.
    pub fn extract_files(
        source_path: impl AsRef<Path>,
        destination: impl AsRef<Path>,
        opts: &ExtractOptions,
    ) -> Result<ExtractReport> {
        let src_path = source_path.as_ref();
        let dest_root = destination.as_ref();
        let region = make_selection(opts.partition, opts.offset, opts.length);
        let (source, mut reader) = region.open(src_path)?;
        source.access()?;
        source.assert_not_on_source(dest_root)?;
        fs::create_dir_all(dest_root)?;

        let collected = collect_candidates(
            src_path,
            &CollectRequest {
                partition: opts.partition,
                offset: opts.offset,
                length: opts.length,
                selection: None,
                only: &opts.only,
                quick: false,
                catalog: None,
                filters: &opts.filters,
            },
        )?;
        let filesystem = collected.filesystem;
        let mut warnings = collected.warnings;
        let selected: Vec<Candidate> = collected
            .rows
            .into_iter()
            .filter(|c| {
                let live = c.event.is_live();
                (live && opts.include_live) || (!live && opts.include_deleted)
            })
            .collect();

        let progress = silent_progress();
        let mut extracted = 0usize;
        let mut skipped = 0usize;
        let mut bytes_written = 0u64;
        let mut files = Vec::new();
        let mut verify_failures = 0usize;

        let is_fat = crate::fs_fat::app::is_fat(&reader);
        let is_mac = !is_fat && crate::fs_mac::app::is_mac(&reader);
        let is_ntfs = !is_fat && !is_mac && crate::fs_ntfs::app::is_ntfs(&reader);
        let is_xfs = !is_fat && !is_mac && !is_ntfs && crate::fs_xfs::app::is_xfs(&reader);
        let is_btrfs =
            !is_fat && !is_mac && !is_ntfs && !is_xfs && crate::fs_btrfs::app::is_btrfs(&reader);
        let is_f2fs = !is_fat
            && !is_mac
            && !is_ntfs
            && !is_xfs
            && !is_btrfs
            && crate::fs_f2fs::app::is_f2fs(&reader);
        let is_ext_fast = !is_fat
            && !is_mac
            && !is_ntfs
            && !is_xfs
            && !is_btrfs
            && !is_f2fs
            && crate::disk::probe::is_ext_primary(&reader);
        let is_squashfs = !is_fat
            && !is_mac
            && !is_ntfs
            && !is_xfs
            && !is_btrfs
            && !is_f2fs
            && !is_ext_fast
            && crate::fs_squashfs::app::is_squashfs(&reader);
        let iso_kind = (!is_fat
            && !is_mac
            && !is_ntfs
            && !is_xfs
            && !is_btrfs
            && !is_f2fs
            && !is_ext_fast
            && !is_squashfs)
            .then(|| crate::fs_iso::app::kind(&reader))
            .flatten();
        let is_zfs = !is_fat
            && !is_mac
            && !is_ntfs
            && !is_xfs
            && !is_btrfs
            && !is_f2fs
            && !is_ext_fast
            && !is_squashfs
            && iso_kind.is_none()
            && crate::fs_zfs::app::is_zfs(&reader);

        let ext_fs = if !is_fat
            && !is_mac
            && !is_ntfs
            && !is_xfs
            && !is_btrfs
            && !is_f2fs
            && !is_squashfs
            && iso_kind.is_none()
            && !is_zfs
        {
            Some(crate::fs_ext::superblock::Superblock::read(&mut reader)?)
        } else {
            None
        };

        for cand in selected {
            let rel = safe_rel_path(&cand.event.path, opts.preserve_paths);
            let out_path = dest_root.join(&rel);
            if out_path.exists() && !opts.overwrite {
                skipped += 1;
                continue;
            }
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out_file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&out_path)?;
            let mut file = HashingWriter {
                inner: &mut out_file,
                hasher: sha2::Sha256::default(),
            };
            let res = if is_fat {
                crate::fs_fat::app::stream(&mut reader, cand.event.clone(), &mut file, &progress)
                    .map(|_| ())
            } else if is_mac {
                crate::fs_mac::app::stream(&mut reader, cand.event.clone(), &mut file, &progress)
                    .map(|_| ())
            } else if is_ntfs {
                crate::fs_ntfs::app::stream(&mut reader, cand.event.clone(), &mut file, &progress)
                    .map(|_| ())
            } else if is_xfs {
                crate::fs_xfs::app::stream(&mut reader, cand.event.clone(), &mut file, &progress)
                    .map(|_| ())
            } else if is_btrfs {
                crate::fs_btrfs::app::stream(&mut reader, cand.event.clone(), &mut file, &progress)
                    .map(|_| ())
            } else if is_f2fs {
                crate::fs_f2fs::app::stream(&mut reader, cand.event.clone(), &mut file, &progress)
                    .map(|_| ())
            } else if is_squashfs {
                crate::fs_squashfs::app::stream(
                    &mut reader,
                    cand.event.clone(),
                    &mut file,
                    &progress,
                )
                .map(|_| ())
            } else if let Some(k) = iso_kind {
                crate::fs_iso::app::stream(k, &mut reader, cand.event.clone(), &mut file, &progress)
                    .map(|_| ())
            } else if is_zfs {
                crate::fs_zfs::app::stream(&mut reader, cand.event.clone(), &mut file, &progress)
                    .map(|_| ())
            } else {
                let fs = ext_fs.as_ref().expect("ext superblock present");
                let mut rec =
                    crate::fs_ext::recovery::Recovery::for_dump(&mut reader, fs, &progress)?;
                rec.stream(cand.event.clone(), &mut file).map(|_| ())
            };
            match res {
                Ok(()) => {
                    use sha2::Digest;
                    file.flush()?;
                    let streamed = hex(&file.hasher.finalize());
                    drop(out_file);
                    let bytes = out_path.metadata()?.len();
                    bytes_written += bytes;
                    extracted += 1;
                    let expected = Some(cand.content_sha256.clone()).filter(|h| h.len() == 64);
                    let verified = if opts.verify {
                        let on_disk = sha256_of_file(&out_path)?;
                        let ok = on_disk == streamed
                            && expected
                                .as_deref()
                                .is_none_or(|h| h.eq_ignore_ascii_case(&on_disk));
                        if !ok {
                            verify_failures += 1;
                            warnings.push(format!(
                                "VERIFY_MISMATCH {}: written {on_disk}, streamed {streamed}, expected {}",
                                cand.event.path,
                                expected.as_deref().unwrap_or("unknown")
                            ));
                        }
                        Some(ok)
                    } else {
                        None
                    };
                    files.push(ExtractedFile {
                        path: cand.event.path.clone(),
                        output: out_path.to_string_lossy().into_owned(),
                        bytes,
                        deleted: !cand.event.is_live(),
                        sha256: streamed,
                        expected_sha256: expected,
                        verified,
                    });
                }
                Err(e) => {
                    drop(out_file);
                    let _ = fs::remove_file(&out_path);
                    skipped += 1;
                    warnings.push(format!("EXTRACT_FAILED {}: {e}", cand.event.path));
                }
            }
        }

        Ok(ExtractReport {
            filesystem,
            extracted,
            skipped,
            bytes_written,
            warnings,
            files,
            verify_failures,
        })
    }
}

/// Strictly read-only filesystem and partition-table integrity checking.
pub mod check {
    use super::*;
    use serde::Serialize;

    /// Region selection options for [`check_image`].
    #[derive(Clone, Debug, Default)]
    pub struct CheckOptions {
        pub partition: Option<u32>,
        pub offset: Option<u64>,
        pub length: Option<u64>,
    }

    /// Severity of one reported integrity issue.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
    #[serde(rename_all = "lowercase")]
    pub enum CheckSeverity {
        Info,
        Warning,
        Error,
    }

    /// One integrity issue returned in [`CheckReport`].
    #[derive(Clone, Debug, PartialEq, Eq, Serialize)]
    pub struct Issue {
        pub code: String,
        pub severity: CheckSeverity,
        pub repairable: bool,
        pub location: String,
        pub detail: String,
    }

    /// Read-only integrity verification report returned by [`check_image`].
    #[derive(Clone, Debug, PartialEq, Eq, Serialize)]
    pub struct CheckReport {
        pub filesystem: String,
        pub ok: bool,
        pub repair_supported: bool,
        pub issues: Vec<Issue>,
        pub warnings: Vec<String>,
    }

    /// Check partition-table or filesystem integrity strictly read-only (0 bytes written).
    pub fn check_image(path: impl AsRef<Path>, opts: &CheckOptions) -> Result<CheckReport> {
        let region = make_selection(opts.partition, opts.offset, opts.length);
        check_image_with_selection(path.as_ref(), &region)
    }

    /// Internal variant preserving `--overlay` (and unlock/HTTP options) from [`crate::disk::Selection`].
    pub(crate) fn check_image_with_selection(
        path: &Path,
        region: &crate::disk::Selection,
    ) -> Result<CheckReport> {
        let whole_disk = !region.has_region();
        let (src, mut reader) = if region.is_set() {
            region.open(path)?
        } else {
            crate::disk::Selection::open_all(path)?
        };
        src.access()?;
        let outcome = crate::check::check_reader(&mut reader, whole_disk);
        let ok = outcome.is_ok();
        let mut warnings = reader.container_warnings().to_vec();
        warnings.extend(src.warnings());
        warnings.extend(outcome.warnings);
        let issues = outcome
            .issues
            .into_iter()
            .map(|i| Issue {
                code: i.code,
                severity: match i.severity {
                    crate::check::Severity::Info => CheckSeverity::Info,
                    crate::check::Severity::Warning => CheckSeverity::Warning,
                    crate::check::Severity::Error => CheckSeverity::Error,
                },
                repairable: i.repairable,
                location: i.location,
                detail: i.detail,
            })
            .collect();
        Ok(CheckReport {
            filesystem: outcome.filesystem,
            ok,
            repair_supported: outcome.repair_supported,
            issues,
            warnings,
        })
    }
}

/// Pure-Rust cryptographic multi-hashing, Shannon entropy, and magic-byte MIME detection.
pub mod forensics {
    use super::*;
    use serde::Serialize;
    use std::io::Read;

    /// Single-pass SHA-256, SHA-1, MD5, Shannon entropy, and magic-based MIME summary.
    #[derive(Clone, Debug, PartialEq, Serialize)]
    pub struct MultiHash {
        pub sha256: String,
        pub sha1: String,
        pub md5: String,
        pub bytes: u64,
        pub entropy: f64,
        pub mime: Option<String>,
    }

    /// Compute SHA-256, SHA-1, MD5, Shannon entropy, and MIME type in a single pass over `bytes`.
    ///
    /// # Example
    ///
    /// ```
    /// let h = necrofs::forensics::compute_hashes(b"hello world");
    /// assert_eq!(h.md5, "5eb63bbbe01eeed093cb22bb8f5acdc3");
    /// assert_eq!(h.sha1, "2aae6c35c94fcfb415dbe95f408b9ce91ee846ed");
    /// assert_eq!(h.sha256, "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9");
    /// assert_eq!(h.bytes, 11);
    /// ```
    pub fn compute_hashes(bytes: &[u8]) -> MultiHash {
        let mut hasher = crate::forensics::hashes::MultiHasher::default();
        hasher.update(bytes);
        let d = hasher.finalize();
        let mime = crate::forensics::entropy::detect_magic_mime(&d.head).map(str::to_owned);
        MultiHash {
            sha256: d.sha256,
            sha1: d.sha1,
            md5: d.md5,
            bytes: bytes.len() as u64,
            entropy: d.entropy,
            mime,
        }
    }

    /// Stream-compute SHA-256, SHA-1, MD5, Shannon entropy, and MIME type from any reader.
    pub fn compute_reader_hashes(mut reader: impl Read) -> Result<MultiHash> {
        let mut hasher = crate::forensics::hashes::MultiHasher::default();
        let mut buf = [0u8; 64 * 1024];
        let mut bytes = 0u64;
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            bytes += n as u64;
        }
        let d = hasher.finalize();
        let mime = crate::forensics::entropy::detect_magic_mime(&d.head).map(str::to_owned);
        Ok(MultiHash {
            sha256: d.sha256,
            sha1: d.sha1,
            md5: d.md5,
            bytes,
            entropy: d.entropy,
            mime,
        })
    }

    /// Compute Shannon entropy in bits per byte (`0.0..=8.0`).
    ///
    /// # Example
    ///
    /// ```
    /// assert_eq!(necrofs::forensics::shannon_entropy(&[0u8; 128]), 0.0);
    /// ```
    pub fn shannon_entropy(bytes: &[u8]) -> f64 {
        let mut meter = crate::forensics::entropy::EntropyMeter::default();
        meter.update(bytes);
        meter.entropy()
    }

    /// Detect a well-known MIME type strictly from leading magic bytes.
    ///
    /// # Example
    ///
    /// ```
    /// assert_eq!(necrofs::forensics::detect_mime(b"%PDF-1.7\n"), Some("application/pdf"));
    /// assert_eq!(necrofs::forensics::detect_mime(b"\x7fELF"), Some("application/x-elf"));
    /// ```
    pub fn detect_mime(head: &[u8]) -> Option<&'static str> {
        crate::forensics::entropy::detect_magic_mime(head)
    }
}

/// Strictly read-only disk S.M.A.R.T. health inspection and offline page decoders.
pub mod smart {
    use super::*;
    pub use crate::smart::ata::{AtaAttribute, AtaSmartReport};
    pub use crate::smart::health::{HardwareInfo, HealthStatus, SmartReport};
    pub use crate::smart::nvme::{CriticalWarningFlags, NvmeSmartLog};

    /// Query S.M.A.R.T. telemetry and hardware identity for a device or image path (read-only).
    pub fn read_smart(path: impl AsRef<Path>) -> SmartReport {
        crate::smart::platform::inspect(path.as_ref())
    }

    /// Decode a raw 512-byte NVMe SMART/Health log page (`0x02`) and optional 4096-byte Identify Controller page.
    pub fn decode_nvme_smart(log_page: &[u8], identify_ctrl: Option<&[u8]>) -> Result<SmartReport> {
        let ctrl = identify_ctrl
            .map(crate::smart::nvme::parse_identify_controller)
            .transpose()?;
        let log = crate::smart::nvme::parse_smart_log(log_page)?;
        Ok(SmartReport::from_nvme(
            "nvme-buffer",
            HardwareInfo::default(),
            ctrl.as_ref(),
            None,
            log,
        ))
    }

    /// Decode raw 512-byte ATA SMART Data, optional Thresholds, and optional IDENTIFY DEVICE pages.
    pub fn decode_ata_smart(
        data_page: &[u8],
        thresholds_page: Option<&[u8]>,
        identify_page: Option<&[u8]>,
    ) -> Result<SmartReport> {
        let ident = identify_page
            .map(crate::smart::ata::parse_identify)
            .transpose()?;
        let logical_sector = ident.as_ref().map(|i| i.logical_sector_size);
        let data = crate::smart::ata::parse_smart_data(data_page, thresholds_page, logical_sector)?;
        Ok(SmartReport::from_ata(
            "ata-buffer",
            "ata",
            HardwareInfo::default(),
            ident.as_ref(),
            data,
        ))
    }
}

/// Read-only GPT and MBR partition-table listing.
pub mod part {
    use super::*;
    use crate::api::disk::PartitionTableKind;
    use serde::Serialize;

    /// One partition entry reported by [`list_partitions`].
    #[derive(Clone, Debug, PartialEq, Eq, Serialize)]
    pub struct PartitionInfo {
        pub number: u32,
        pub start_lba: u64,
        pub end_lba: u64,
        pub start_byte: u64,
        pub len_bytes: u64,
        pub type_label: String,
        pub mbr_type: u8,
        pub bootable: bool,
        pub name: Option<String>,
    }

    /// Partition table summary returned by [`list_partitions`].
    #[derive(Clone, Debug, PartialEq, Eq, Serialize)]
    pub struct PartitionTableInfo {
        pub scheme: PartitionTableKind,
        pub sector_size: u32,
        pub disk_size: u64,
        pub gpt_needs_repair: bool,
        pub partitions: Vec<PartitionInfo>,
    }

    /// Alias matching concise crate-level naming.
    pub type PartitionTable = PartitionTableInfo;

    /// Read and decode GPT or MBR partitions from a disk or image file without writing any bytes.
    pub fn list_partitions(path: impl AsRef<Path>) -> Result<PartitionTableInfo> {
        let reader = BlockReader::open_path(path.as_ref())?;
        let sector = reader.sector_size();
        let disk_size = reader.length;
        let sizes = match sector {
            4096 => [4096u32, 512],
            _ => [512u32, 4096],
        };
        let table = crate::part::read_table(
            &|off, buf| reader.read_shared(off, buf),
            disk_size,
            &sizes,
            sector,
        )?;
        let scheme = match table.scheme() {
            Some(crate::part::Scheme::Gpt) => PartitionTableKind::Gpt,
            Some(crate::part::Scheme::Mbr) => PartitionTableKind::Mbr,
            None => PartitionTableKind::None,
        };
        let sector_size = table.sector_size();
        let gpt_needs_repair = table.gpt_needs_repair();
        let partitions = table
            .entries()
            .iter()
            .map(|e| PartitionInfo {
                number: e.number,
                start_lba: e.start_lba,
                end_lba: e.end_lba,
                start_byte: e.start_byte(sector_size),
                len_bytes: e.len_bytes(sector_size),
                type_label: e.type_display(table.scheme()),
                mbr_type: e.mbr_type,
                bootable: e.bootable,
                name: e.name.clone(),
            })
            .collect();
        Ok(PartitionTableInfo {
            scheme,
            sector_size,
            disk_size: table.disk_size(),
            gpt_needs_repair,
            partitions,
        })
    }
}

/// Offline filesystem resize planning (read-only).
pub mod part_resize {
    use super::*;
    pub use crate::part_resize::types::ResizePlan;

    /// Compute a read-only resize plan for a partition slice at `[offset, offset + current_len)`.
    pub fn plan_resize(
        path: impl AsRef<Path>,
        offset: u64,
        current_len: u64,
        target_len: u64,
    ) -> Result<ResizePlan> {
        crate::part_resize::plan_resize_internal(path.as_ref(), offset, current_len, target_len)
    }
}

/// Read-only raw and smart used-blocks-only disk imaging.
pub mod image {
    use super::*;
    use serde::Serialize;
    use sha2::{Digest, Sha256};
    use std::fs::OpenOptions;
    use std::io::{Seek, SeekFrom, Write};

    /// Options controlling [`create_image`] and [`create_raw_image`].
    #[derive(Clone, Debug, Default)]
    pub struct ImageOptions {
        pub partition: Option<u32>,
        pub offset: Option<u64>,
        pub length: Option<u64>,
        /// Skip unallocated free space on clean supported filesystems (Norton Ghost-style sparse copy).
        pub used_only: bool,
    }

    /// Summary returned by [`create_image`] and [`create_raw_image`].
    #[derive(Clone, Debug, PartialEq, Eq, Serialize)]
    pub struct ImageReport {
        pub source_bytes: u64,
        pub bytes_written: u64,
        pub sparse_zero_bytes: u64,
        pub sha256: String,
        pub warnings: Vec<String>,
    }

    /// Create a raw disk or partition image read-only, optionally skipping unallocated blocks (`used_only`).
    pub fn create_image(
        source_path: impl AsRef<Path>,
        out_path: impl AsRef<Path>,
        opts: &ImageOptions,
    ) -> Result<ImageReport> {
        let out = out_path.as_ref();
        if out.exists() {
            return Err(Error::Output(format!(
                "destination {} already exists",
                out.display()
            )));
        }
        let region = make_selection(opts.partition, opts.offset, opts.length);
        let whole_disk = opts.partition.is_none() && opts.offset.is_none() && opts.length.is_none();
        let (src, reader) = if whole_disk {
            crate::disk::Selection::open_all(source_path.as_ref())?
        } else {
            region.open(source_path.as_ref())?
        };
        src.access()?;
        src.assert_not_on_source(out)?;
        let total = reader.length;
        let mut warnings = reader.container_warnings().to_vec();
        warnings.extend(src.warnings());

        let mut file = OpenOptions::new().write(true).create_new(true).open(out)?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 1024 * 1024];
        let mut bytes_written = 0u64;
        let mut sparse_zero_bytes = 0u64;

        if opts.used_only {
            let map = crate::clone::allocated_ranges_for_disk(&reader, whole_disk);
            warnings.extend(map.warnings);
            file.set_len(total)?;
            let mut cursor = 0u64;
            let zeros = vec![0u8; 1024 * 1024];
            for r in map.ranges {
                while cursor < r.offset {
                    let step = (r.offset - cursor).min(zeros.len() as u64) as usize;
                    hasher.update(&zeros[..step]);
                    sparse_zero_bytes += step as u64;
                    cursor += step as u64;
                }
                let end = r.offset.saturating_add(r.length).min(total);
                file.seek(SeekFrom::Start(r.offset))?;
                let mut pos = r.offset;
                while pos < end {
                    let step = (end - pos).min(buf.len() as u64) as usize;
                    reader.read_at(pos, &mut buf[..step])?;
                    file.write_all(&buf[..step])?;
                    hasher.update(&buf[..step]);
                    bytes_written += step as u64;
                    pos += step as u64;
                }
                cursor = end;
            }
            while cursor < total {
                let step = (total - cursor).min(zeros.len() as u64) as usize;
                hasher.update(&zeros[..step]);
                sparse_zero_bytes += step as u64;
                cursor += step as u64;
            }
        } else {
            let mut pos = 0u64;
            while pos < total {
                let step = (total - pos).min(buf.len() as u64) as usize;
                reader.read_at(pos, &mut buf[..step])?;
                file.write_all(&buf[..step])?;
                hasher.update(&buf[..step]);
                bytes_written += step as u64;
                pos += step as u64;
            }
        }
        file.flush()?;
        file.sync_all()?;

        let digest = hasher.finalize();
        let mut sha256 = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(sha256, "{b:02x}");
        }
        Ok(ImageReport {
            source_bytes: total,
            bytes_written,
            sparse_zero_bytes,
            sha256,
            warnings,
        })
    }

    /// Alias for [`create_image`] kept for callers referencing `create_raw_image`.
    pub fn create_raw_image(
        source_path: impl AsRef<Path>,
        out_path: impl AsRef<Path>,
        opts: &ImageOptions,
    ) -> Result<ImageReport> {
        create_image(source_path, out_path, opts)
    }
}

/// Filesystem-aware multi-pass bad-sector rescue imaging (`necrofs image rescue`).
pub mod rescue {
    use super::*;

    pub use crate::rescue::{
        BlockReaderSource, BlockStatus, EngineConfig, EngineOutcome, MAPFILE_MAGIC, MapRange,
        MapStats, PriorityMode, PriorityPlan, PriorityRange, PriorityTier, RescueConfig, RescueMap,
        RescueReport, RescueSource, plan_with_reader, run_engine,
    };

    /// Rescue a failing disk, partition, or image strictly read-only into `out_path` with an
    /// atomic GNU-ddrescue-compatible mapfile at `mapfile_path`.
    pub fn rescue_image(
        source_path: impl AsRef<Path>,
        out_path: impl AsRef<Path>,
        mapfile_path: impl AsRef<Path>,
        config: &RescueConfig,
    ) -> Result<RescueReport> {
        let region = make_selection(config.partition, config.offset, config.length);
        crate::rescue::execute_rescue(
            source_path.as_ref(),
            out_path.as_ref(),
            mapfile_path.as_ref(),
            &region,
            config,
        )
    }
}

/// Strictly read-only two-image forensic diff across all 8 supported filesystem families.
pub mod diff {
    use super::*;
    use serde::Serialize;

    /// Region and block-diff options controlling [`diff_images`].
    #[derive(Clone, Debug)]
    pub struct DiffOptions {
        pub partition: Option<u32>,
        pub offset: Option<u64>,
        pub length: Option<u64>,
        /// Compare raw or virtual container byte streams block by block.
        pub blocks: bool,
        /// Block size in bytes used when `blocks` is `true` (default: 4096).
        pub block_size: u64,
    }

    impl Default for DiffOptions {
        fn default() -> Self {
            Self {
                partition: None,
                offset: None,
                length: None,
                blocks: false,
                block_size: crate::diff::DEFAULT_BLOCK_SIZE,
            }
        }
    }

    /// Metadata describing a created or deleted live file.
    #[derive(Clone, Debug, PartialEq, Serialize)]
    pub struct DiffFile {
        pub path: String,
        pub size: u64,
        pub content_sha256: String,
        pub entropy: Option<f64>,
        pub mtime: Option<i64>,
    }

    /// Metadata describing a file present in both images whose hash or size changed.
    #[derive(Clone, Debug, PartialEq, Serialize)]
    pub struct ModifiedFile {
        pub path: String,
        pub before_size: u64,
        pub after_size: u64,
        pub before_sha256: String,
        pub after_sha256: String,
        pub before_entropy: Option<f64>,
        pub after_entropy: Option<f64>,
        pub entropy_delta: Option<f64>,
        pub before_mtime: Option<i64>,
        pub after_mtime: Option<i64>,
        pub ransomware_suspect: bool,
    }

    /// Metadata describing a deleted+created pair sharing the same non-empty SHA-256.
    #[derive(Clone, Debug, PartialEq, Serialize)]
    pub struct RenamedFile {
        pub before_path: String,
        pub after_path: String,
        pub size: u64,
        pub content_sha256: String,
        pub entropy: Option<f64>,
        pub before_mtime: Option<i64>,
        pub after_mtime: Option<i64>,
    }

    /// One flagged ransomware-suspect change (entropy jump or prefix-matched encrypted replacement).
    #[derive(Clone, Debug, PartialEq, Serialize)]
    pub struct RansomwareSuspect {
        /// `"entropy_jump"` or `"deleted_replaced_by_high_entropy"`.
        pub reason: String,
        pub before_path: String,
        pub after_path: String,
        pub before_size: u64,
        pub after_size: u64,
        pub before_sha256: String,
        pub after_sha256: String,
        pub before_entropy: Option<f64>,
        pub after_entropy: Option<f64>,
        pub entropy_delta: Option<f64>,
    }

    /// Byte-stream comparison summary produced when [`DiffOptions::blocks`] is `true`.
    #[derive(Clone, Debug, PartialEq, Serialize)]
    pub struct BlockDiffReport {
        pub block_size: u64,
        pub total_bytes: u64,
        pub before_bytes: u64,
        pub after_bytes: u64,
        pub changed_bytes: u64,
        pub changed_ratio: f64,
        /// Merged half-open `[start, end)` byte intervals that differ between the two streams.
        pub changed_ranges: Vec<[u64; 2]>,
    }

    /// Full forensic diff report returned by [`diff_images`].
    #[derive(Clone, Debug, PartialEq, Serialize)]
    pub struct DiffReport {
        pub before: String,
        pub after: String,
        pub before_filesystem: String,
        pub after_filesystem: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub before_container: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub after_container: Option<String>,
        pub before_source_size: u64,
        pub after_source_size: u64,
        pub before_file_count: usize,
        pub after_file_count: usize,
        pub unchanged_count: usize,
        pub created: Vec<DiffFile>,
        pub deleted: Vec<DiffFile>,
        pub modified: Vec<ModifiedFile>,
        pub renamed: Vec<RenamedFile>,
        pub ransomware_suspect: Vec<RansomwareSuspect>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub block_diff: Option<BlockDiffReport>,
        pub warnings: Vec<String>,
    }

    fn push_unique(warnings: &mut Vec<String>, msg: String) {
        if !warnings.contains(&msg) {
            warnings.push(msg);
        }
    }

    /// Compare two disk/partition images (raw or any supported container) strictly read-only.
    pub fn diff_images(
        before: impl AsRef<Path>,
        after: impl AsRef<Path>,
        opts: &DiffOptions,
    ) -> Result<DiffReport> {
        let region = make_selection(opts.partition, opts.offset, opts.length);
        diff_images_with_selection(
            before.as_ref(),
            after.as_ref(),
            &region,
            opts.blocks,
            opts.block_size,
        )
    }

    /// Internal variant preserving HTTP auth headers and unlock options from [`crate::disk::Selection`].
    pub(crate) fn diff_images_with_selection(
        before_path: &Path,
        after_path: &Path,
        region: &crate::disk::Selection,
        blocks: bool,
        block_size: u64,
    ) -> Result<DiffReport> {
        if blocks && block_size == 0 {
            return Err(Error::Usage("block_size must be greater than 0".into()));
        }

        let before_region = crate::disk::Selection {
            overlay: None,
            ..region.clone()
        };
        let before_col = collect_candidates(
            before_path,
            &CollectRequest {
                partition: before_region.partition,
                offset: before_region.offset,
                length: before_region.length,
                selection: Some(&before_region),
                only: &[],
                quick: true,
                catalog: None,
                filters: &[],
            },
        )?;
        let after_col = collect_candidates(
            after_path,
            &CollectRequest {
                partition: region.partition,
                offset: region.offset,
                length: region.length,
                selection: Some(region),
                only: &[],
                quick: true,
                catalog: None,
                filters: &[],
            },
        )?;

        let before_live: Vec<crate::diff::LiveSnapshot> = before_col
            .rows
            .iter()
            .filter(|c| c.event.is_live())
            .map(|c| {
                let entry = crate::api::scan::entry_from_candidate(c);
                crate::diff::LiveSnapshot::from_entry(&entry)
            })
            .collect();
        let after_live: Vec<crate::diff::LiveSnapshot> = after_col
            .rows
            .iter()
            .filter(|c| c.event.is_live())
            .map(|c| {
                let entry = crate::api::scan::entry_from_candidate(c);
                crate::diff::LiveSnapshot::from_entry(&entry)
            })
            .collect();

        let outcome = crate::diff::compare_files(before_live, after_live);

        let mut warnings = Vec::new();
        for w in before_col
            .warnings
            .into_iter()
            .chain(after_col.warnings)
            .chain(outcome.warnings)
        {
            push_unique(&mut warnings, w);
        }

        let block_diff = if blocks {
            let (b_src, mut b_reader) = before_region.open(before_path)?;
            b_src.access()?;
            let (a_src, mut a_reader) = region.open(after_path)?;
            a_src.access()?;
            let diff = crate::diff::diff_blocks(&mut b_reader, &mut a_reader, block_size)?;
            if b_reader.impaired() {
                push_unique(
                    &mut warnings,
                    "BAD_RANGES before image had unreadable sectors replaced by zeros during block diff."
                        .to_owned(),
                );
            }
            if a_reader.impaired() {
                push_unique(
                    &mut warnings,
                    "BAD_RANGES after image had unreadable sectors replaced by zeros during block diff."
                        .to_owned(),
                );
            }
            Some(diff)
        } else {
            None
        };

        Ok(DiffReport {
            before: before_path.display().to_string(),
            after: after_path.display().to_string(),
            before_filesystem: before_col.filesystem,
            after_filesystem: after_col.filesystem,
            before_container: before_col.container,
            after_container: after_col.container,
            before_source_size: before_col.source_size,
            after_source_size: after_col.source_size,
            before_file_count: outcome.before_file_count,
            after_file_count: outcome.after_file_count,
            unchanged_count: outcome.unchanged_count,
            created: outcome.created,
            deleted: outcome.deleted,
            modified: outcome.modified,
            renamed: outcome.renamed,
            ransomware_suspect: outcome.ransomware_suspect,
            block_diff,
            warnings,
        })
    }
}

/// Read-only forensic OS artifact extraction (SQLite deleted records, `.lnk`, `.pf`, `.evtx`,
/// Windows Registry hives, `Zone.Identifier` ADS, and macOS `com.apple.quarantine` xattrs).
pub mod artifacts {
    pub use crate::artifacts::{
        ArtifactKind, ArtifactOptions, ArtifactsReport, evtx, extract_artifacts, lnk, prefetch,
        provenance, registry, sqlite,
    };
}

/// Pure-Rust YARA-lite rule parsing and bounded-memory streaming matching.
pub mod yara {
    pub use crate::forensics::yara::{RuleSet, RuleSetMatcher, YaraMatch, YaraRuleMeta};
}

/// Universal strictly read-only unallocated-space file carving across supported filesystems and raw images.
pub mod carve {
    pub use crate::forensics::carve_uni::{
        CarveOptions, CarveReport, CarvedFile, DEFAULT_MAX_FILE_BYTES, DEFAULT_MAX_FILES,
        SUPPORTED_TYPES, carve_image,
    };
}

/// Offline single-file HTML and Markdown forensic case reporting.
pub mod report {
    pub use crate::report::{ReportFormat, ReportOptions, ReportSummary, generate_report};
}

/// Mount-free UEFI/BIOS boot diagnostics and safe offline repair planning.
pub mod boot {
    pub use crate::boot::{
        BootIssue, BootPartitionInfo, BootRepairAction, BootRepairOutcome, BootRepairPlan,
        BootReport, BootSeverity, BootloaderEntry, check_boot, plan_boot_repair,
    };
}

/// Copy-on-Write shadow repair overlay inspection, safe commit, and rollback (`NFOVL001`).
pub mod overlay {
    use crate::error::Result;
    pub use crate::overlay::{
        OverlayApplyOptions, OverlayApplyReport, OverlayInspectReport, OverlayRangeReport,
    };
    use std::path::Path;

    /// Inspect an `NFOVL001` overlay file against `source_path` strictly read-only.
    ///
    /// Returns `OVERLAY_SOURCE_MISMATCH` (exit code 20) if the source size or identity
    /// fingerprint does not match the overlay base metadata.
    pub fn inspect_overlay(
        source_path: impl AsRef<Path>,
        overlay_path: impl AsRef<Path>,
    ) -> Result<OverlayInspectReport> {
        crate::overlay::inspect_overlay(source_path.as_ref(), overlay_path.as_ref())
    }

    /// Preview (default dry-run) or safely commit a verified `NFOVL001` overlay onto `source_path`.
    pub fn apply_overlay(
        source_path: impl AsRef<Path>,
        overlay_path: impl AsRef<Path>,
        opts: &OverlayApplyOptions,
    ) -> Result<OverlayApplyReport> {
        crate::overlay::apply_overlay(source_path.as_ref(), overlay_path.as_ref(), opts)
    }

    /// Preview (default dry-run) or revert original pre-patch bytes from a `.nfovlbak` rollback backup.
    pub fn rollback_overlay(
        source_path: impl AsRef<Path>,
        backup_path: impl AsRef<Path>,
        opts: &OverlayApplyOptions,
    ) -> Result<OverlayApplyReport> {
        crate::overlay::rollback_overlay(source_path.as_ref(), backup_path.as_ref(), opts)
    }
}

/// Norton Disk Doctor (NDD)-style 2D visual sector map and read-only Hex+ASCII sector inspector.
pub mod sectormap {
    pub use crate::sectormap::{
        CellKind, HexDump, HexRow, KindSummary, SectorCell, SectorMapOptions, SectorMapReport,
        SectorMapSummary, build_sector_map, read_sector_hex,
    };
}

/// Mount-free volume and partition metadata inspection and safe disk-only editing.
pub mod meta {
    use crate::error::Result;
    pub use crate::meta::{
        MetaByteRange, MetaChange, MetaEditOptions, MetaEditOutcome, MetaRegion, MetaReport,
        PartitionMeta,
    };
    use std::path::Path;

    /// Inspect filesystem label, UUID/serial, dirty flag, and GPT/MBR identifiers read-only.
    pub fn inspect_metadata(
        source_path: impl AsRef<Path>,
        partition: Option<u32>,
        offset: Option<u64>,
        length: Option<u64>,
        overlay_path: Option<&Path>,
    ) -> Result<MetaReport> {
        crate::meta::inspect_metadata(
            source_path.as_ref(),
            partition,
            offset,
            length,
            overlay_path,
        )
    }

    /// Preview (default dry-run) or safely apply metadata edits on `source_path`.
    pub fn edit_metadata(
        source_path: impl AsRef<Path>,
        opts: &MetaEditOptions,
    ) -> Result<MetaEditOutcome> {
        crate::meta::edit_metadata(source_path.as_ref(), opts)
    }
}
