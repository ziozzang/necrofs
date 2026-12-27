use crate::disk::Selection;
#[cfg(feature = "cli")]
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[cfg(feature = "cli")]
#[derive(Parser)]
#[cfg_attr(
    feature = "cli",
    command(
        version,
        about = "Inspect and recover Ext3/Ext4 files from read-only evidence",
        after_long_help = "Workflow
  1. Stop writes. Do not mount the disk. List disks with devices, and the
     regions inside one with devices --source. Prefer working on an image.
  2. Record its SHA-256 and run doctor.
  3. Inspect geometry and review plan. For a whole disk add --partition or --offset.
  4. Scan and review the deletion timeline.
  5. Filter candidates and dump to separate storage.
  6. Check manifest hashes against independent evidence and rehash the source.

Safety
  Work on the unmounted disk or a copy. Mounting is never required.
  Keep the source read-only.
  Store catalogs and output on separate media.
  Review damaged ranges before using recovered data.
  Require human authorization for device writes.

Exit codes
  0 Completed   1 Read, format or verification error   2 Usage
  20 Unsafe destination or capacity   22 Writable source or agent safety override
  23 Source device disconnected during a read

AI agents should start with necrofs agent-guide."
    )
)]
pub(crate) struct Cli {
    /// Emit noninteractive NDJSON events ending in a result, including on errors.
    #[cfg_attr(
        feature = "cli",
        arg(
            long,
            global = true,
            long_help = "Write one JSON event per stdout line. Read the final result on both success and failure. Diagnostics go to stderr. Agent mode refuses safety overrides."
        )
    )]
    pub agent: bool,
    /// Language of the screen. auto follows the system language and falls back to English. Reports and files do not change.
    #[cfg(feature = "tui")]
    #[cfg_attr(
        feature = "cli",
        arg(
            long,
            default_value = "auto",
            value_parser = clap::builder::PossibleValuesParser::new(crate::tui::languages())
        )
    )]
    pub lang: String,
    #[cfg_attr(feature = "cli", command(subcommand))]
    pub command: Cmd,
}

#[cfg(feature = "cli")]
#[derive(Subcommand)]
pub(crate) enum Cmd {
    /// Open the two-panel screen to choose a disk, scan, trace and recover files.
    #[cfg(feature = "tui")]
    Tui {
        /// Skip the disk list and open this disk, partition or image.
        #[cfg_attr(feature = "cli", arg(long))]
        source: Option<PathBuf>,
        /// Language of the screen. auto follows the system language and falls back to English. Reports and files do not change.
        #[cfg_attr(feature = "cli", arg(long, default_value = "auto", value_parser = clap::builder::PossibleValuesParser::new(crate::tui::languages())))]
        lang: String,
    },
    /// List disks, or the regions inside one disk or disk image, as JSON for --source.
    Devices {
        /// List only devices connected through USB, including their partitions.
        #[cfg_attr(feature = "cli", arg(long))]
        usb: bool,
        /// Show the partitions and filesystems inside this disk or whole-disk image.
        #[cfg_attr(feature = "cli", arg(long, conflicts_with_all = ["usb", "watch"]))]
        source: Option<PathBuf>,
        /// With --source, search the whole disk for Ext filesystems instead of the first 64 MiB.
        #[cfg_attr(feature = "cli", arg(long, requires = "source"))]
        deep_search: bool,
        /// Keep running and print one JSON line when a disk is plugged in or pulled out.
        #[cfg_attr(feature = "cli", arg(long))]
        watch: bool,
        /// With --source, compare the disk with an earlier devices --source report saved in this file.
        #[cfg_attr(feature = "cli", arg(long, value_name = "REPORT", requires = "source"))]
        same_as: Option<PathBuf>,
        /// Enrich listed physical disks with read-only S.M.A.R.T. health and hardware identity details.
        #[cfg_attr(feature = "cli", arg(long, conflicts_with_all = ["source", "watch"]))]
        smart: bool,
        /// Additional LVM2 physical volume or mdadm RAID member path (repeatable, with --source).
        #[cfg_attr(
            feature = "cli",
            arg(long = "member", value_name = "PATH", requires = "source")
        )]
        members: Vec<PathBuf>,
        /// Extra HTTP header for remote evidence URLs (repeatable, "Name: Value"). Never echoed.
        #[cfg_attr(
            feature = "cli",
            arg(
                long = "http-header",
                value_name = "NAME:VALUE",
                requires = "source",
                hide_short_help = true
            )
        )]
        http_headers: Vec<crate::disk::remote::SecretHeader>,
        /// Read a Bearer token for remote HTTP/HTTPS evidence URLs from this file (with --source).
        #[cfg_attr(
            feature = "cli",
            arg(
                long = "http-token-file",
                value_name = "FILE",
                requires = "source",
                hide_short_help = true
            )
        )]
        http_token_file: Option<PathBuf>,
        /// Read through an NFOVL001 shadow repair overlay without modifying --source.
        #[cfg_attr(feature = "cli", arg(long, value_name = "PATH", requires = "source"))]
        overlay: Option<PathBuf>,
    },
    /// Inspect geometry, features and risks without creating output files.
    Inspect(Inspect),
    /// Inspect historical transactions, metadata block copies and checksums.
    Journal(JournalArgs),
    /// List historical file versions and deletion evidence.
    Timeline(Timeline),
    /// Catalog journal evidence, orphan maps and files inferred from free blocks.
    Scan {
        #[cfg_attr(feature = "cli", command(flatten))]
        options: Scan,
        /// Quick scan: read only the journal, replayed in memory. Skips the source hash, orphan maps and the free-space search. No catalog is read or saved. Finding nothing does not mean nothing is recoverable.
        #[cfg_attr(feature = "cli", arg(long, conflicts_with = "full"))]
        quick: bool,
        /// Full scan (the default): hash the source, read the journal, then search orphan maps and all free space. Builds the catalog and resumes an interrupted scan of the same source.
        #[cfg_attr(feature = "cli", arg(long))]
        full: bool,
        /// Stream NDJSON file, progress (rate, elapsed, ETA), and summary events as candidates are discovered. Allowed in --agent mode.
        #[cfg_attr(feature = "cli", arg(long))]
        stream: bool,
        /// Stop scanning cleanly once this many matching files are found.
        #[cfg_attr(feature = "cli", arg(long, value_name = "COUNT"))]
        stop_after: Option<usize>,
    },
    /// Recover catalog candidates to a directory, new image or unmounted block device.
    Dump(Dump),
    /// List matching candidates without writing a catalog or recovering files.
    Filter(Scan),
    /// Read the embedded recovery manual.
    AgentGuide {
        /// Topic from the table of contents.
        topic: Option<String>,
        /// Print every topic.
        #[cfg_attr(feature = "cli", arg(long, conflicts_with = "topic"))]
        all: bool,
        /// Read the Korean edition.
        #[cfg_attr(feature = "cli", arg(long))]
        ko: bool,
    },
    /// Inspect an unmounted source and print a read-only recovery plan.
    Plan {
        #[cfg_attr(feature = "cli", arg(long))]
        source: PathBuf,
        #[cfg_attr(feature = "cli", command(flatten))]
        region: Selection,
        /// Proposed directory on recovery storage. Defaults to ./recovered.
        #[cfg_attr(feature = "cli", arg(long))]
        target: Option<PathBuf>,
        /// Targeted fast scan path, filename, or glob pattern to plan (repeatable).
        #[cfg_attr(feature = "cli", arg(long = "only", value_name = "PATH_OR_GLOB"))]
        only: Vec<String>,
    },
    /// Explain a status, warning, exit code, engine, filter or manifest field.
    Explain { key: String },
    /// Print a JSON Schema for a report or protocol message.
    Schema { name: String },
    /// Inspect source access, mount state, target space and optional export tools.
    Doctor {
        #[cfg_attr(feature = "cli", arg(long))]
        source: Option<PathBuf>,
        #[cfg_attr(feature = "cli", command(flatten))]
        region: Selection,
        /// Proposed recovery directory. Defaults to the working directory.
        #[cfg_attr(feature = "cli", arg(long))]
        target: Option<PathBuf>,
    },
    /// Replace this executable with a newer GitHub release verified against SHA256SUMS.
    #[cfg(feature = "update")]
    #[command(visible_alias = "self-update")]
    Update(crate::update::UpdateArgs),
    /// Selectively zero-fill matched file data, metadata and journal records (dry-run by default).
    Wipe(WipeArgs),
    /// Create a raw, E01, or AFF4 backup image, or write an image to an unmounted target.
    Image(crate::image::ImageArgs),
    /// Inspect or safely edit GPT/MBR partition tables (dry-run by default; disk-only writes).
    Part(crate::part::PartArgs),
    /// Check filesystem and partition-table integrity, with selective safe offline repair (dry-run by default).
    Check(crate::check::CheckArgs),
    /// Mount-free file injection, mkdir, and removal on FAT16/32, exFAT, Ext2/3/4, NTFS, and HFS+/HFSX (dry-run by default).
    Fs(crate::fs_write::FsArgs),
    /// Inspect disk S.M.A.R.T. health and hardware identity details (strictly read-only).
    Smart(crate::smart::SmartArgs),
    /// Smart direct disk/partition clone with optional auto-expand, auto-shrink, and GUID regeneration (dry-run by default; refuses --agent).
    Clone(crate::clone::CloneArgs),
    /// Compare two disk or container images read-only across live files, ransomware indicators, and optional byte blocks.
    Diff(crate::diff::DiffArgs),
    /// Extract forensic OS artifacts (SQLite deleted rows, .lnk, .pf, .evtx, Registry, Zone.Identifier, com.apple.quarantine) strictly read-only.
    Artifacts(crate::artifacts::ArtifactsArgs),
    /// Carve deleted files from unallocated free space across supported filesystems and raw images (strictly read-only).
    Carve(crate::forensics::carve_uni::CarveArgs),
    /// Generate a self-contained offline HTML or Markdown forensic case report (strictly read-only).
    Report(crate::report::ReportArgs),
    /// Serve a disk, partition, raw image, or container strictly read-only over HTTP/1.1 byte ranges.
    Serve(crate::serve::ServeArgs),
    /// Inspect or safely repair UEFI/BIOS bootloaders, Windows BCD, Linux loader/fstab UUIDs, and MBR flags (dry-run by default).
    Boot(crate::boot::BootArgs),
    /// Inspect, safely apply, or roll back NFOVL001 Copy-on-Write shadow repair overlays.
    Overlay(crate::overlay::OverlayArgs),
    /// Render a Norton Disk Doctor-style 2D visual sector map and optional Hex+ASCII sector dump (strictly read-only).
    Map(crate::sectormap::MapArgs),
    /// Inspect or safely edit volume labels, UUIDs/serials, GPT/MBR IDs, and dirty flags (dry-run by default).
    Meta(crate::meta::MetaArgs),
}

#[cfg_attr(feature = "cli", derive(clap::Args))]
pub(crate) struct WipeArgs {
    /// Unmounted disk, partition or image. Opened read-only unless both --allow-write and --i-understand-this-erases are passed.
    #[cfg_attr(feature = "cli", arg(long))]
    pub source: PathBuf,
    #[cfg_attr(feature = "cli", command(flatten))]
    pub region: Selection,
    /// Path or glob pattern of files to selectively zero-fill (repeatable).
    #[cfg_attr(
        feature = "cli",
        arg(long = "match", alias = "target-path", value_name = "PATH_OR_GLOB")
    )]
    pub matches: Vec<String>,
    /// Repeatable alias for --match.
    #[cfg_attr(feature = "cli", arg(long = "path", value_name = "PATH_OR_GLOB"))]
    pub paths: Vec<String>,
    /// Read-only sanitized copy mode: keep --source O_RDONLY and write a new image with matched records zeroed.
    #[cfg_attr(feature = "cli", arg(long, value_name = "NEW_FILE"))]
    pub out_image: Option<PathBuf>,
    /// Zero the entire journal area cleanly (JBD2 on Ext3/Ext4, circular buffer on HFS+, $LogFile/$UsnJrnl:$J data on NTFS).
    #[cfg_attr(feature = "cli", arg(long))]
    pub clear_journal: bool,
    /// Report planned byte ranges and warnings without writing any bytes (default unless --allow-write or --out-image is given).
    #[cfg_attr(feature = "cli", arg(long))]
    pub dry_run: bool,
    /// Human mode only: explicitly permit read-write selective zero-fill of --source. Requires --i-understand-this-erases.
    #[cfg_attr(feature = "cli", arg(long, hide_short_help = true))]
    pub allow_write: bool,
    /// Human mode only: acknowledge that matched data, metadata and journal records will be permanently zeroed.
    #[cfg_attr(feature = "cli", arg(long, hide_short_help = true))]
    pub i_understand_this_erases: bool,
    /// Emit machine-readable JSON.
    #[cfg_attr(feature = "cli", arg(long))]
    pub json: bool,
}

#[cfg_attr(feature = "cli", derive(clap::Args))]
pub(crate) struct Inspect {
    /// Unmounted disk, partition, whole-disk image or filesystem image. Opened read-only and parsed without the kernel's filesystem code.
    #[cfg_attr(feature = "cli", arg(long))]
    pub source: PathBuf,
    #[cfg_attr(feature = "cli", command(flatten))]
    pub region: Selection,
    /// List currently reachable files and hash their mapped contents (reads file data).
    #[cfg_attr(feature = "cli", arg(long))]
    pub live_tree: bool,
    /// Emit machine-readable JSON.
    #[cfg_attr(feature = "cli", arg(long))]
    pub json: bool,
    /// Legacy option without effect. A writable or undeterminable source is always refused.
    #[cfg_attr(feature = "cli", arg(long))]
    pub force_live: bool,
    /// Check a proposed recovery directory without creating it.
    #[cfg_attr(feature = "cli", arg(long))]
    pub target: Option<PathBuf>,
    /// Check a proposed SQLite catalog and its sidecars.
    #[cfg_attr(feature = "cli", arg(long))]
    pub catalog: Option<PathBuf>,
    /// Check a proposed log path.
    #[cfg_attr(feature = "cli", arg(long))]
    pub log: Option<PathBuf>,
    /// Check a proposed plugin working directory.
    #[cfg_attr(feature = "cli", arg(long))]
    pub plugin_work_dir: Option<PathBuf>,
}

#[cfg_attr(feature = "cli", derive(clap::Args))]
pub(crate) struct JournalArgs {
    /// Unmounted disk, partition or image holding an Ext filesystem. Opened read-only.
    #[cfg_attr(feature = "cli", arg(long))]
    pub source: PathBuf,
    #[cfg_attr(feature = "cli", command(flatten))]
    pub region: Selection,
    /// Emit the complete machine-readable report.
    #[cfg_attr(feature = "cli", arg(long))]
    pub json: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "cli", derive(clap::ValueEnum))]
pub(crate) enum TimelineFormat {
    Text,
    Json,
    Csv,
    Bodyfile,
}

#[cfg_attr(feature = "cli", derive(clap::Args))]
pub(crate) struct Timeline {
    #[cfg_attr(feature = "cli", command(flatten))]
    pub input: JournalArgs,
    /// Print deletion events as CSV with a header.
    #[cfg_attr(feature = "cli", arg(long, conflicts_with_all = ["json", "format"]))]
    pub csv: bool,
    /// Output format: text, json, csv, or Sleuth Kit 11-field mactime bodyfile.
    #[cfg_attr(feature = "cli", arg(long, value_enum, conflicts_with_all = ["json", "csv"]))]
    pub format: Option<TimelineFormat>,
}

impl Timeline {
    pub(crate) fn output_format(&self) -> TimelineFormat {
        if self.csv {
            TimelineFormat::Csv
        } else {
            self.format.unwrap_or(TimelineFormat::Json)
        }
    }
}

fn instant(s: &str) -> Result<i64, String> {
    if let Ok(n) = s.parse::<i64>() {
        return Ok(n);
    }
    if let Ok(d) = chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d")
        && let Some(t) = d.and_hms_opt(0, 0, 0)
    {
        return Ok(t.and_utc().timestamp());
    }
    chrono::DateTime::parse_from_rfc3339(s)
        .map(|t| t.timestamp())
        .map_err(|_| "expected UTC date, RFC3339 timestamp or Unix seconds".to_string())
}

#[derive(Clone)]
#[cfg_attr(feature = "cli", derive(clap::Args))]
#[cfg_attr(feature = "cli", group(id = "ScanOptions"))]
pub(crate) struct Scan {
    /// Unmounted disk, partition or image. Opened read-only.
    #[cfg_attr(feature = "cli", arg(long))]
    pub source: PathBuf,
    #[cfg_attr(feature = "cli", command(flatten))]
    pub region: Selection,
    /// Persistent SQLite catalog bound to the source SHA-256 (optional with --only).
    #[cfg_attr(feature = "cli", arg(long, default_value = "necrofs_catalog.sqlite"))]
    pub catalog: PathBuf,
    /// Report results as JSON.
    #[cfg_attr(feature = "cli", arg(long))]
    pub json: bool,
    /// Select deletions at or after this UTC date, RFC3339 time or Unix second.
    #[cfg_attr(feature = "cli", arg(long,value_parser=instant))]
    pub deleted_after: Option<i64>,
    /// Select deletions strictly before this UTC date, RFC3339 time or Unix second.
    #[cfg_attr(feature = "cli", arg(long,value_parser=instant))]
    pub deleted_before: Option<i64>,
    /// Select an original numeric user ID.
    #[cfg_attr(feature = "cli", arg(long))]
    pub uid: Option<u32>,
    /// Select paths beginning with this prefix.
    #[cfg_attr(feature = "cli", arg(long))]
    pub path_prefix: Option<String>,
    /// Targeted fast scan: inspect only files matching this path, filename, or glob (repeatable). Skips full-source hashing and free-space carving.
    #[cfg_attr(feature = "cli", arg(long = "only", value_name = "PATH_OR_GLOB"))]
    pub only: Vec<String>,
    /// Select only files whose SHA-256, SHA-1, or MD5 appears in this hashset file (flags HASHSET_MATCH).
    #[cfg_attr(feature = "cli", arg(long, value_name = "FILE"))]
    pub hashset: Option<PathBuf>,
    /// Exclude known-good files whose SHA-256, SHA-1, or MD5 appears in this whitelist file.
    #[cfg_attr(feature = "cli", arg(long, value_name = "FILE"))]
    pub exclude_hashset: Option<PathBuf>,
    /// Stream-search candidate file contents for this literal substring without writing files to disk.
    #[cfg_attr(feature = "cli", arg(long, value_name = "PATTERN"))]
    pub grep: Option<String>,
    /// Perform case-insensitive matching for --grep.
    #[cfg_attr(feature = "cli", arg(long, requires = "grep"))]
    pub grep_ignore_case: bool,
    /// Apply YARA-lite rule file(s) (repeatable); flags matching files with YARA_MATCH and records matched rule names.
    #[cfg_attr(feature = "cli", arg(long = "rules", value_name = "PATH"))]
    pub rules: Vec<PathBuf>,
    /// Require a predicate (repeat for AND). See agent-guide filters for grammar.
    #[cfg_attr(
        feature = "cli",
        arg(
            long = "filter",
            value_name = "EXPR",
            long_help = "Repeat for AND: deleted>=TIME, deleted<TIME, atime>=TIME, atime<TIME, mtime>=TIME, mtime<TIME, ctime>=TIME, ctime<TIME, created>=TIME, created<TIME, size>=BYTES, size<=BYTES, ext:pdf,docx, mime:image/*, flag:NAME, uid:NUMBER, path-prefix:TEXT, kind:live|deleted|prev, engine:NAME or status:NAME. Quote comparisons in a shell."
        )
    )]
    pub predicates: Vec<Predicate>,
    /// Most files a full scan infers from free space before it stops looking (default 4096).
    #[cfg_attr(
        feature = "cli",
        arg(
            long,
            value_name = "COUNT",
            hide_short_help = true,
            long_help = "Most files a full scan infers from free space (default 4096). When the limit is reached the search stops, the report says LIMIT REACHED and lists it under limits_reached, and more deleted files may remain unlisted. Raise it for a large disk that was in use for a long time, with a new --catalog. An existing catalog and an interrupted scan keep the limit they were made with. Journal-backed files are never limited."
        )
    )]
    pub max_inferred_files: Option<usize>,
    /// Most bytes of files inferred from free space, in total (default 1GiB). Accepts KiB, MiB, GiB, TiB.
    #[cfg_attr(feature = "cli", arg(
        long,
        value_name = "BYTES",
        value_parser = capacity,
        hide_short_help = true,
        long_help = "Most bytes of files inferred from free space, in total, and most bytes read to test file formats there (default 1GiB). When the limit is reached the report says LIMIT REACHED and lists it under limits_reached. Bytes, or a number followed by KiB, MiB, GiB or TiB. An existing catalog and an interrupted scan keep the limit they were made with. Journal-backed files are never limited."
    ))]
    pub max_inferred_bytes: Option<u64>,
}

impl Scan {
    /// The bounds of the free-space search: what the command line asks for, otherwise
    /// what `earlier` work (a catalog or an interrupted scan) was made with, otherwise
    /// the defaults.
    pub(crate) fn limits(&self, earlier: Option<crate::fs_ext::Limits>) -> crate::fs_ext::Limits {
        let base = earlier.unwrap_or_default();
        crate::fs_ext::Limits {
            files: self.max_inferred_files.unwrap_or(base.files),
            bytes: self.max_inferred_bytes.unwrap_or(base.bytes),
        }
    }

    /// True when targeted `--only` mode was requested.
    pub(crate) fn is_targeted(&self) -> bool {
        !self.only.is_empty()
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(feature = "cli", derive(clap::ValueEnum))]
pub(crate) enum TargetKind {
    Directory,
    Image,
    Block,
}

pub(crate) fn capacity(value: &str) -> Result<u64, String> {
    for (suffix, factor) in [
        ("TiB", 1u64 << 40),
        ("GiB", 1 << 30),
        ("MiB", 1 << 20),
        ("KiB", 1 << 10),
        ("", 1),
    ] {
        if let Some(number) = value.strip_suffix(suffix) {
            return number
                .parse::<u64>()
                .ok()
                .and_then(|n| n.checked_mul(factor))
                .filter(|&n| n > 0)
                .ok_or_else(|| {
                    "expected a positive byte count, optionally followed by KiB, MiB, GiB or TiB"
                        .into()
                });
        }
    }
    Err("invalid capacity".into())
}

fn capacity_allow_zero(value: &str) -> Result<u64, String> {
    for (suffix, factor) in [
        ("TiB", 1u64 << 40),
        ("GiB", 1 << 30),
        ("MiB", 1 << 20),
        ("KiB", 1 << 10),
        ("", 1),
    ] {
        if let Some(number) = value.strip_suffix(suffix) {
            return number
                .parse::<u64>()
                .ok()
                .and_then(|n| n.checked_mul(factor))
                .ok_or_else(|| {
                    "expected a non-negative byte count, optionally followed by KiB, MiB, GiB or TiB"
                        .into()
                });
        }
    }
    Err("invalid capacity".into())
}

#[cfg_attr(feature = "cli", derive(clap::Args))]
pub(crate) struct Dump {
    #[cfg_attr(feature = "cli", command(flatten))]
    pub scan: Scan,
    /// Output format. Directory keeps the existing new-or-empty directory behavior.
    #[cfg_attr(feature = "cli", arg(long, value_enum, default_value = "directory"))]
    pub target_kind: TargetKind,
    /// Print the target, estimated capacity and file count without creating output or catalog.
    #[cfg_attr(feature = "cli", arg(long))]
    pub dry_run: bool,
    /// Filesystem size in bytes or KiB/MiB/GiB/TiB. Defaults to the compact estimate.
    #[cfg_attr(feature = "cli", arg(long, value_parser=capacity, hide_short_help = true))]
    pub size: Option<u64>,
    /// Filesystem to create on image or block output (default ext4).
    #[cfg_attr(feature = "cli", arg(long, value_parser=["ext4","ext3"], hide_short_help = true))]
    pub fs_type: Option<String>,
    /// Repeatable mke2fs setting: label=NAME, block-size=1024|2048|4096, reserved-percent=0..10.
    #[cfg_attr(feature = "cli", arg(long, hide_short_help = true))]
    pub mkfs_option: Vec<String>,
    /// Human mode only: authorize block writes by repeating the exact spelling of --target.
    #[cfg_attr(
        feature = "cli",
        arg(long, value_name = "DEVICE", hide_short_help = true)
    )]
    pub i_understand_this_erases: Option<PathBuf>,
    /// Directory, new filesystem image or existing block-device path.
    #[cfg_attr(
        feature = "cli",
        arg(long, required_unless_present = "archive", conflicts_with = "archive")
    )]
    pub target: Option<PathBuf>,
    /// Stream extracted files, manifest.json, recovery.log and SHA256SUMS into a single .tar.zst, .tar.gz or .tar archive.
    #[cfg_attr(feature = "cli", arg(
        long,
        value_name = "FILE",
        conflicts_with_all = ["target", "i_understand_this_erases", "size", "fs_type", "mkfs_option"]
    ))]
    pub archive: Option<PathBuf>,
    /// Flatten the original directory hierarchy.
    #[cfg_attr(feature = "cli", arg(long, hide_short_help = true))]
    pub no_preserve_tree: bool,
    /// Human mode only: skip rereading directory output files for hash verification.
    #[cfg_attr(feature = "cli", arg(long, hide_short_help = true))]
    pub no_verify_hash: bool,
    /// Write only names that Windows and macOS can also hold. Renamed files are listed in the manifest.
    #[cfg_attr(
        feature = "cli",
        arg(
            long,
            hide_short_help = true,
            long_help = "Directory output only. Write names that every desktop system can hold, for a target such as an exFAT or NTFS drive. Characters Windows forbids, device names such as CON, trailing dots and names that differ only in letter case are rewritten. Each rewritten name is listed in the manifest with the original and the reason. Always on when necrofs itself runs on Windows."
        )
    )]
    pub portable_names: bool,
}

#[derive(Clone)]
pub(crate) enum Predicate {
    After(i64),
    Before(i64),
    AtimeAfter(i64),
    AtimeBefore(i64),
    MtimeAfter(i64),
    MtimeBefore(i64),
    CtimeAfter(i64),
    CtimeBefore(i64),
    CreatedAfter(i64),
    CreatedBefore(i64),
    SizeMin(u64),
    SizeMax(u64),
    Ext(Vec<String>),
    Mime(String),
    Flag(String),
    Uid(u32),
    Prefix(String),
    Engine(crate::fs_ext::history::Engine),
    Status(String),
    Kind(String),
}

impl std::str::FromStr for Predicate {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        use crate::fs_ext::history::Engine;
        for (prefix, ctor) in [
            ("deleted>=", Self::After as fn(i64) -> Self),
            ("deleted<", Self::Before as fn(i64) -> Self),
            ("atime>=", Self::AtimeAfter as fn(i64) -> Self),
            ("atime<", Self::AtimeBefore as fn(i64) -> Self),
            ("mtime>=", Self::MtimeAfter as fn(i64) -> Self),
            ("mtime<", Self::MtimeBefore as fn(i64) -> Self),
            ("ctime>=", Self::CtimeAfter as fn(i64) -> Self),
            ("ctime<", Self::CtimeBefore as fn(i64) -> Self),
            ("created>=", Self::CreatedAfter as fn(i64) -> Self),
            ("created<", Self::CreatedBefore as fn(i64) -> Self),
        ] {
            if let Some(value) = s.strip_prefix(prefix) {
                return instant(value).map(ctor);
            }
        }
        if let Some(value) = s.strip_prefix("size>=") {
            return capacity_allow_zero(value).map(Self::SizeMin);
        }
        if let Some(value) = s.strip_prefix("size<=") {
            return capacity_allow_zero(value).map(Self::SizeMax);
        }
        let (key, value) = s
            .split_once(':')
            .filter(|(_, v)| !v.is_empty())
            .ok_or("expected a nonempty key:value or comparison predicate")?;
        match key {
            "uid" => value
                .parse()
                .map(Self::Uid)
                .map_err(|_| "expected numeric uid".into()),
            "path-prefix" => Ok(Self::Prefix(value.into())),
            "ext" => {
                let exts: Vec<String> = value
                    .split(',')
                    .map(|part| part.trim().trim_start_matches('.').to_ascii_lowercase())
                    .filter(|part| !part.is_empty())
                    .collect();
                if exts.is_empty() {
                    return Err("expected one or more comma-separated extensions".into());
                }
                Ok(Self::Ext(exts))
            }
            "mime" => {
                if !value.contains('/') {
                    return Err("expected MIME type such as image/* or application/pdf".into());
                }
                Ok(Self::Mime(value.to_ascii_lowercase()))
            }
            "flag" => Ok(Self::Flag(value.to_ascii_uppercase())),
            "kind" | "state" => match value.to_ascii_lowercase().as_str() {
                "live" => Ok(Self::Kind("LIVE".into())),
                "deleted" | "del" => Ok(Self::Kind("DELETED".into())),
                "prev" | "prev_version" | "previous" => Ok(Self::Kind("PREV_VERSION".into())),
                _ => Err("unknown file kind (expected live, deleted, or prev)".into()),
            },
            "engine" => match value.to_ascii_lowercase().as_str() {
                "journal" => Ok(Self::Engine(Engine::Journal)),
                "orphan" => Ok(Self::Engine(Engine::Orphan)),
                "carve" => Ok(Self::Engine(Engine::Carve)),
                "auxiliary" => Ok(Self::Engine(Engine::Auxiliary)),
                "directory" => Ok(Self::Engine(Engine::Directory)),
                "snapshot" => Ok(Self::Engine(Engine::Snapshot)),
                "checkpoint" => Ok(Self::Engine(Engine::Checkpoint)),
                "mft" => Ok(Self::Engine(Engine::Mft)),
                "live" => Ok(Self::Engine(Engine::Live)),
                _ => Err("unknown recovery engine".into()),
            },
            "status" => match value.to_ascii_uppercase().as_str() {
                v @ ("LIVE" | "VERIFIED" | "PARTIAL" | "UNVERIFIED" | "TRIMMED_SUSPECT") => {
                    Ok(Self::Status(v.into()))
                }
                _ => Err("unknown recovery status".into()),
            },
            _ => Err("unknown filter key".into()),
        }
    }
}

#[cfg(feature = "cli")]
struct ManualEntry {
    name: &'static str,
    scope: &'static str,
    examples: &'static [&'static str],
    topic: &'static str,
}

#[cfg(feature = "cli")]
macro_rules! entry {
    ($name:literal, $scope:literal, $topic:literal, $($example:literal),+) => {
        ManualEntry { name:$name, scope:$scope, topic:$topic, examples:&[$($example),+] }
    };
}
#[cfg(feature = "cli")]
const HELP: &[ManualEntry] = &[
    entry!(
        "tui",
        "Needs an interactive terminal. Running necrofs without arguments in a terminal opens the same screen. Reads disks and images directly and read-only, without mounting them. Writes a catalog for a full scan and one new recovery folder, both at paths you confirm. Never writes to a block device. Refused with --agent.",
        "workflow",
        "",
        "--source disk.img",
        "--source /dev/sdX"
    ),
    entry!(
        "devices",
        "Lists disks from operating system metadata without opening them: path, bus, model, serial, size. With --source, opens that one disk or image read-only and lists the partitions and Ext filesystems found in its own bytes, so the operating system need not know them. Pass --partition or --offset from that list to inspect or scan.",
        "workflow",
        "",
        "--usb",
        "--source disk.img"
    ),
    entry!(
        "inspect",
        "Reads the source superblock. --live-tree also reads file contents. Proposed output paths are checked without creating files.",
        "safety",
        "--source copy.img",
        "--source copy.img --live-tree --json",
        "--source copy.img --target restored"
    ),
    entry!(
        "journal",
        "Reads journal metadata from an unmounted source. Prints transactions in journal order and their checksums. Writes only stdout.",
        "engines",
        "--source copy.img",
        "--source copy.img --json",
        "--source copy.img --agent"
    ),
    entry!(
        "timeline",
        "Reads journal history and candidate blocks from an unmounted source. Prints recorded deletions in transaction order. Supports --format text|json|csv|bodyfile (Sleuth Kit 11-field mactime bodyfile with MD5 and MACB timestamps). CSV includes atime, mtime, ctime and crtime Unix seconds.",
        "status",
        "--source copy.img",
        "--source copy.img --format bodyfile",
        "--source copy.img --csv"
    ),
    entry!(
        "scan",
        "Reads the source read-only. A full scan (default, --full) builds or opens a matching SQLite catalog. A quick scan (--quick) reads only the journal, replayed in memory, and leaves the catalog untouched. Computes single-pass SHA-256, SHA-1, MD5, Shannon entropy, and MIME metadata, and supports --hashset, --exclude-hashset, and streaming --grep. Each report names its scan_kind and what was not_examined. LIMIT REACHED and limits_reached mean the free-space search stopped at --max-inferred-files or --max-inferred-bytes.",
        "filters",
        "--source copy.img --catalog case.sqlite",
        "--source copy.img --hashset iocs.txt --json",
        "--source copy.img --grep password --json"
    ),
    entry!(
        "filter",
        "Reads an unmounted source and a matching catalog if present. With no catalog, scans in memory. Outputs matching candidate records as JSON with SHA-256/SHA-1/MD5, entropy, MIME, and forensic anomaly flags. All predicates must match.",
        "filters",
        "--source copy.img --uid 1000",
        "--source copy.img --filter flag:TIMESTOMP_SUSPECT",
        "--source copy.img --filter ext:pdf,docx --filter 'size>=1KiB'"
    ),
    entry!(
        "dump",
        "Reads an unmounted source and its catalog. By default, writes to a new or empty directory, creating a catalog if necessary. Pass --archive <FILE> (.tar.zst, .tar.gz, or .tar) to stream recovered files, manifest.json, recovery.log, and SHA256SUMS into a single archive without writing extracted files to the host filesystem. Disk outputs require tar-capable mke2fs and debugfs.",
        "outputs",
        "--source copy.img --target restored",
        "--source copy.img --archive quarantine.tar.zst",
        "--source copy.img --target restored.img --target-kind image --dry-run"
    ),
    entry!(
        "agent-guide",
        "Reads the manual embedded in this binary. The default prints its contents and workflow in English. Writes only stdout.",
        "workflow",
        "",
        "safety",
        "--all --ko"
    ),
    entry!(
        "plan",
        "Inspects the source read-only and checks the proposed destination. Prints steps and argv without creating a catalog or output. The default target is ./recovered.",
        "workflow",
        "--source copy.img",
        "--source copy.img --target restored",
        "--source copy.img --agent"
    ),
    entry!(
        "explain",
        "Looks up one key in the embedded glossary. Keys are case-insensitive. Writes only stdout.",
        "status",
        "PARTIAL",
        "20",
        "name_source"
    ),
    entry!(
        "schema",
        "Prints a draft 2020-12 JSON Schema. Input is the report or protocol name. No filesystem access is needed.",
        "outputs",
        "event",
        "manifest",
        "plugin-request"
    ),
    entry!(
        "doctor",
        "Checks effective access permissions and free bytes at the proposed destination. Specify a source to learn what uses its storage. Diagnoses to the end and exits 0 even when the source is in use: the report then says ready false and lists the reasons in not_ready. Reports optional disk export tools at the paths used by dump. Default target is the working directory. Creates no files.",
        "troubleshooting",
        "",
        "--source copy.img",
        "--source copy.img --target restored"
    ),
    entry!(
        "update",
        "Checks GitHub Releases for a newer necrofs build and replaces the running executable after verifying its SHA-256 against SHA256SUMS. Pass --check to inspect without changing anything. Set NECROFS_NO_UPDATE_CHECK=1 to disable the daily background update notice.",
        "workflow",
        "--check",
        "",
        "--version v0.4.0 --force"
    ),
    entry!(
        "wipe",
        "Plans or performs selective zero-fill of matched file data, metadata and journal records (Ext3/Ext4, FAT12/16/32, exFAT, NTFS, HFS+/HFSX; APFS is honestly refused with APFS_COW_UNSUPPORTED). Default mode is read-only --dry-run. In-place writes require BOTH --allow-write and --i-understand-this-erases, refuse any mounted source (exit 22), and are unconditionally refused in --agent mode (exit 22, HUMAN_REQUIRED). Pass --out-image NEW_FILE to keep --source strictly O_RDONLY and produce a sanitized copy. Always emits SSD_WEAR_LEVELING_CAVEAT.",
        "safety",
        "--source copy.img --match /secret.txt --dry-run",
        "--source copy.img --match /secret.txt --out-image sanitized.img",
        "--source copy.img --match /secret.txt --allow-write --i-understand-this-erases"
    ),
    entry!(
        "image",
        "Creates raw .img (optional --used-only, --compress none|zst|gzip, and --split BYTES), E01 (EWF v1, optional --used-only and --split BYTES / --segment-size), or AFF4 v1.0 ZIP64 (optional --used-only and --compression stored|deflate|snappy|lz4) forensic backup images from whole disks, partitions, or supported containers (read-only with bad-sector mapping, resume for raw, SHA-256/MD5/SHA-1 sidecar metadata, dual raw/compressed hashes for streaming compression, used_only/allocated_bytes/skipped_free_bytes/savings_ratio for --used-only, and optional case/evidence/examiner/description fields), performs filesystem-aware multi-pass bad-sector rescue imaging (`image rescue` with atomic GNU-ddrescue-compatible mapfiles, --priority metadata|files|allocated|none, --only patterns, --max-bytes, and --resume; read-only on --source and permitted in --agent mode), or writes raw/container images to an unmounted target. image write defaults to --dry-run, rejects scope mismatches (SCOPE_MISMATCH), requires both --allow-write and --i-understand-this-erases, and is unconditionally refused with --agent.",
        "outputs",
        "create --source disk.img --out backup.img",
        "create --source disk.img --used-only --compress zst --out backup.img.zst",
        "create --source disk.img --out backup.img.zst --compress zst --split 4GiB",
        "create --source disk.img --format e01 --out case01.E01 --case-number 2026-01 --examiner \"Alice\"",
        "create --source disk.img --format aff4 --out case01.aff4 --compression deflate",
        "rescue --source failing.img --out rescued.img --mapfile rescue.map --priority files --only report.txt",
        "write --source backup.img --target /dev/sdX --dry-run"
    ),
    entry!(
        "part",
        "Inspects or safely edits GPT/MBR partition tables, formats partitions cleanly (FAT16, FAT32, exFAT, Ext4, NTFS) in pure Rust, and resizes supported filesystems offline (FAT16/FAT32, exFAT, Ext2/Ext3/Ext4, NTFS, HFS+/HFSX; APFS is honestly refused with APFS_RESIZE_UNSUPPORTED) on raw disks or raw .img files (refuses virtual disk containers with READONLY_CONTAINER). Mutating subcommands including `part resize` and `part format` default to --dry-run (0 bytes written), save an automatic .nfpart backup before writing, write strictly to disk sectors only without notifying the OS kernel, require BOTH --allow-write and --i-understand-this-erases <EXACT_SOURCE> (or --out-image NEW_FILE for read-only copy operations), refuse mounted/system disks (exit 22), refuse undersized partitions (PARTITION_TOO_SMALL, exit 20), and refuse all writes in --agent mode (exit 22, HUMAN_REQUIRED).",
        "safety",
        "list --source disk.img",
        "init --source disk.img --scheme gpt --dry-run",
        "format --source disk.img --partition 1 --fs ext4 --label DATA --dry-run",
        "resize --source disk.img --partition 1 --size 16MiB --dry-run"
    ),
    entry!(
        "check",
        "Checks GPT/MBR partition tables and all supported filesystems (Ext2/3/4, FAT12/16/32, exFAT, NTFS, HFS+/HFSX, APFS) strictly read-only by default (0 bytes written), including read-only virtual disk containers. With --repair (defaulting to --dry-run), applies selective safe repairs (header/superblock/boot restoration, FAT1->FAT2 sync, checksum/FSInfo recomputation, clean orphan bitmap reclaim) while refusing unsafe repairs (cross-linked blocks, dirty journals, broken B-trees, APFS with APFS_REPAIR_UNSUPPORTED). In-place repair requires BOTH --allow-write and --i-understand-this-erases <EXACT_SOURCE> (or --out-image NEW_FILE), refuses mounted/system disks and --agent writes (exit 22), and refuses container repair (READONLY_CONTAINER, exit 20).",
        "safety",
        "--source copy.img --json",
        "--source disk.img --partition 1 --repair --dry-run",
        "--source copy.img --repair --out-image repaired.img"
    ),
    entry!(
        "fs",
        "Performs mount-free file injection (put), directory creation (mkdir), and removal (rm) on FAT16, FAT32, exFAT, Ext2/Ext3/Ext4, NTFS, and HFS+/HFSX raw disks or raw .img files (APFS and FAT12 are honestly refused with FS_WRITE_UNSUPPORTED; BitLocker with BITLOCKER_ENCRYPTED; virtual disk containers with READONLY_CONTAINER). Defaults to --dry-run (0 bytes written). In-place writes require BOTH --allow-write and --i-understand-this-erases <EXACT_SOURCE>, refuse mounted/system disks (exit 22), refuse dirty filesystems and journals (DIRTY_FILESYSTEM, exit 20), and refuse all writes in --agent mode (exit 22, HUMAN_REQUIRED). Pass --out-image NEW_FILE to keep --source strictly O_RDONLY. Writes go strictly to disk only without notifying the OS kernel.",
        "safety",
        "put --source disk.img --file report.txt --dest /report.txt --dry-run",
        "mkdir --source disk.img --path /notes --out-image updated.img",
        "rm --source disk.img --path /old.txt --dry-run"
    ),
    entry!(
        "smart",
        "Reads disk S.M.A.R.T. health telemetry and hardware identity details directly (NVMe Identify/Log Page 0x02 and ATA IDENTIFY/SMART Data+Thresholds via SAT-4 pass-through on Linux, read-only OS storage queries on Windows, and honest fallback reporting on macOS) without calling smartctl. Strictly read-only (0 bytes written) and permitted in --agent mode. Regular image files report NOT_A_PHYSICAL_DISK. Flags dying drives as CRITICAL_IMAGING_RECOMMENDED and advises running necrofs image create immediately before scanning.",
        "safety",
        "--source /dev/nvme0n1 --json",
        "--source disk.img --json",
        "--source /dev/sda"
    ),
    entry!(
        "clone",
        "Clones a disk, partition, raw image, or supported container directly onto an unmounted raw disk or pre-sized image file. With --smart, skips unallocated free space on clean Ext2/3/4, FAT12/16/32, exFAT, NTFS, and HFS+/HFSX volumes (honestly falling back with BITMAP_UNAVAILABLE_FULL_COPY otherwise). Relocates Backup GPT automatically when target size differs, grows the last resizable partition with --auto-expand, shrinks the last resizable partition safely via a staging copy (never modifying --source) with --auto-shrink, regenerates GPT Disk and Partition GUIDs with --new-uuids, and verifies read-back by default (--no-verify skips). Defaults to --dry-run (0 bytes written), requires BOTH --allow-write and --i-understand-this-erases <EXACT_TARGET>, refuses mounted targets (LIVE_SOURCE), system disks (SYSTEM_DISK), same-storage source==target (UNSAFE_OUTPUT), read-only container targets (READONLY_CONTAINER), undersized targets (INSUFFICIENT_SPACE), and unconditionally refuses --agent (HUMAN_REQUIRED, exit 22). Writes go strictly to disk only without notifying the OS kernel.",
        "safety",
        "--source old.img --target new.img --smart --auto-expand --new-uuids --dry-run",
        "--source big.img --target small.img --smart --auto-shrink --dry-run"
    ),
    entry!(
        "diff",
        "Compares two disk, partition, raw image, or supported container images (VHD, VHDX, QCOW/QCOW2, VMDK, VDI, DMG, E01/EWF v1, AFF4 v1.0) strictly read-only across all 12 supported filesystem families (Ext2/3/4, FAT/exFAT, HFS+/APFS, NTFS, XFS, Btrfs, F2FS, ZFS, ISO 9660/UDF, SquashFS v4). Reports created, deleted, modified, renamed (1-to-1 exact non-empty SHA-256 pairing), and ransomware_suspect entries (entropy jump >= 1.5 reaching >= 7.8, or matching-prefix high-entropy replacement such as report.txt deleted and report.txt.locked created). Pass --blocks (with optional --block-size BYTES, default 4096) to also compare byte streams and report merged changed_ranges. Permitted in --agent mode.",
        "status",
        "--before before.img --after after.img --json",
        "--before before.img --after after.qcow2 --blocks --block-size 4096 --json",
        "--before before.img --after after.img --partition 1"
    ),
    entry!(
        "artifacts",
        "Extracts forensic OS artifacts strictly read-only (0 bytes written; permitted in --agent mode) across all supported filesystems, virtual/forensic containers, and remote HTTP/HTTPS byte-range sources. Parses SQLite databases and sibling -wal files (recovering deleted rows with FREELIST, UNALLOCATED_CELL, and WAL_FRAME provenance), Windows .lnk shortcuts, Prefetch .pf (SCCA v17/23/26/30 and MAM header detection), Event Log .evtx, Registry hives (regf, Run/RunOnce, ComputerName, UserAssist), NTFS Zone.Identifier ADS, and macOS com.apple.quarantine xattrs across live and deleted files.",
        "outputs",
        "--source disk.img --json",
        "--source disk.img --partition 1 --kind sqlite --json",
        "--source http://127.0.0.1:8080/disk.img --partition 1 --kind all"
    ),
    entry!(
        "carve",
        "Carves deleted files across FAT/exFAT, NTFS, HFS+/HFSX, XFS, Ext, and raw unformatted or corrupted images strictly read-only (0 bytes written; permitted in --agent mode). Automatically skips live allocated ranges via allocation bitmaps when available (pass --include-allocated to scan all bytes). Emits honest CARVED / UNVERIFIED status with exact offset, validated size, SHA-256/SHA-1/MD5, and optional --out extraction with manifest.json and SHA256SUMS.",
        "outputs",
        "--source disk.img --json",
        "--source disk.img --partition 1 --types pdf,png,jpg,zip,sqlite --out carved",
        "--source raw.img --include-allocated --max-files 100 --json"
    ),
    entry!(
        "report",
        "Generates a single self-contained offline HTML or Markdown forensic case report strictly read-only (0 bytes written; permitted in --agent mode). Inline CSS only, zero external CDN/JS/fonts, print-friendly, and strictly HTML-escapes all filenames, paths, artifact strings, and rule metadata. Optionally includes --before diff & ransomware suspects, --rules YARA-lite matches, --include-artifacts, --include-check, and --include-smart.",
        "outputs",
        "--source disk.img --out case.html",
        "--source after.img --before before.img --out case.html --rules ioc.yar --include-artifacts --include-check",
        "--source disk.img --out case.md --format markdown --json"
    ),
    entry!(
        "serve",
        "Serves a disk, partition, raw image, or supported container strictly read-only over HTTP/1.1 HEAD and GET byte-range requests. Rejects PUT/POST/DELETE with 405 Method Not Allowed. Optional Bearer auth (--token, --token-file, or NECROFS_SERVE_TOKEN) is checked in constant time and never echoed. Refuses binding non-loopback addresses without authentication unless --allow-unauthenticated is explicitly passed.",
        "safety",
        "--source disk.img --bind 127.0.0.1:8787 --read-only",
        "--source disk.img --bind 127.0.0.1:0 --token-file token.txt --json",
        "--source disk.img --bind 0.0.0.0:8787 --token-file token.txt"
    ),
    entry!(
        "boot",
        "Diagnoses and safely repairs mount-free UEFI/BIOS boot issues across Windows (ESP + BCD regf hive) and Linux (ESP + systemd-boot + GRUB + /etc/fstab UUID/PARTUUID mismatches + MBR boot flags). `boot check` is strictly read-only and permitted in --agent mode (supports raw images and read-only containers). `boot repair` defaults to --dry-run (0 bytes written), saves a .nfpart backup before in-place writes, writes strictly to disk without notifying the OS kernel (kernel_notified: false), requires BOTH --allow-write and --i-understand-this-erases <EXACT_SOURCE> (or --out-image NEW_FILE), refuses mounted/system disks and --agent writes (exit 22), and refuses container repair (READONLY_CONTAINER, exit 20).",
        "safety",
        "check --source disk.img --json",
        "repair --source disk.img --dry-run",
        "repair --source disk.img --out-image repaired.img --json"
    ),
    entry!(
        "overlay",
        "Inspects, previews, safely commits, or rolls back NFOVL001 Copy-on-Write shadow repair overlays created with --shadow-overlay. `overlay inspect` is strictly read-only and verifies source size/identity (OVERLAY_SOURCE_MISMATCH, exit 20). `overlay apply` and `overlay rollback` default to --dry-run (0 bytes written), save a reversible .nfovlbak backup before writing, require BOTH --allow-write and --i-understand-this-erases <EXACT_SOURCE>, refuse --agent writes (HUMAN_REQUIRED, exit 22), refuse mounted/system disks (exit 22), refuse read-only containers (READONLY_CONTAINER, exit 20), and write strictly to disk without notifying the OS kernel.",
        "safety",
        "inspect --source disk.img --overlay fix.ovl --json",
        "apply --source disk.img --overlay fix.ovl --dry-run",
        "apply --source disk.img --overlay fix.ovl --allow-write --i-understand-this-erases disk.img",
        "rollback --source disk.img --backup fix.nfovlbak --allow-write --i-understand-this-erases disk.img"
    ),
    entry!(
        "meta",
        "Inspects or safely edits volume labels, UUIDs/serials, GPT disk/partition GUIDs and names, MBR disk signatures, and dirty flags across Ext2/3/4, FAT16/32, exFAT, NTFS, HFS+/HFSX, XFS v4/v5, and GPT/MBR. `meta show` is strictly read-only (allowed in --agent mode; supports --overlay). `meta set` defaults to --dry-run (0 bytes written), supports --shadow-overlay (allowed in --agent mode) and --out-image (keeps --source O_RDONLY). In-place writes require BOTH --allow-write and --i-understand-this-erases <EXACT_SOURCE>, save a reversible .nfovlbak backup (unless --no-backup), refuse --agent writes (HUMAN_REQUIRED, exit 22), refuse mounted/system disks (exit 22), refuse read-only containers (READONLY_CONTAINER, exit 20), maintain exact checksums and backup copies, and write strictly to disk without notifying the OS kernel (kernel_notified: false).",
        "safety",
        "show --source disk.img --partition 1 --json",
        "set --source disk.img --partition 1 --label DATA --uuid random --dry-run",
        "set --source disk.img --partition 1 --label DATA --shadow-overlay meta.ovl",
        "set --source disk.img --partition 1 --label DATA --allow-write --i-understand-this-erases disk.img"
    ),
];

#[cfg(feature = "cli")]
pub(crate) fn command_name(name: &str) -> Option<&'static str> {
    if name == "self-update" {
        return Some("update");
    }
    HELP.iter().find(|e| e.name == name).map(|e| e.name)
}

#[cfg(feature = "cli")]
pub(crate) fn with_help(mut command: clap::Command) -> clap::Command {
    for e in HELP {
        let examples = e
            .examples
            .iter()
            .map(|args| format!("  necrofs {} {args}", e.name).trim_end().to_owned())
            .collect::<Vec<_>>()
            .join("\n");
        let detail = format!(
            "{}\n\nExamples\n{examples}\n\nExit codes\n  0 Completed   1 I/O, format or verification error   2 Usage\n  20 Unsafe output or capacity   22 Writable source or safety override\n  23 Source device disconnected during a read\n\nSee necrofs agent-guide {}.",
            e.scope, e.topic
        );
        command = command.mut_subcommand(e.name, |cmd| cmd.after_long_help(detail));
    }
    command
}
