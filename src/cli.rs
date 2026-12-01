use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    version,
    about = "Inspect and recover Ext3/Ext4 files from read-only evidence"
)]
pub(crate) struct Cli {
    /// Noninteractive JSON output for dump, with all destination safeguards.
    #[arg(long, global = true)]
    pub agent: bool,
    #[command(subcommand)]
    pub command: Cmd,
}

#[derive(Subcommand)]
pub(crate) enum Cmd {
    /// Inspect geometry, features and risks without creating output files.
    Inspect(Inspect),
    /// Inspect historical transactions, metadata block copies and checksums.
    Journal(JournalArgs),
    /// List historical file versions and deletion evidence.
    Timeline(Timeline),
    /// Catalog journal evidence, orphan maps and files inferred from free blocks.
    Scan(Scan),
    /// Recover catalog candidates to a directory, new image or unmounted block device.
    Dump(Dump),
}

#[derive(clap::Args)]
pub(crate) struct Inspect {
    /// Filesystem image, block device or mounted directory.
    #[arg(long)]
    pub source: PathBuf,
    /// List currently reachable files and hash their mapped contents (reads file data).
    #[arg(long)]
    pub live_tree: bool,
    /// Emit machine-readable JSON.
    #[arg(long)]
    pub json: bool,
    /// Permit reading a live rw mount and mark results LIVE_SOURCE.
    #[arg(long)]
    pub force_live: bool,
    /// Check a proposed recovery directory without creating it.
    #[arg(long)]
    pub target: Option<PathBuf>,
    /// Check a proposed SQLite catalog and its sidecars.
    #[arg(long)]
    pub catalog: Option<PathBuf>,
    /// Check a proposed log path.
    #[arg(long)]
    pub log: Option<PathBuf>,
    /// Check a proposed plugin working directory.
    #[arg(long)]
    pub plugin_work_dir: Option<PathBuf>,
}

#[derive(clap::Args)]
pub(crate) struct JournalArgs {
    /// Read an unmounted Ext filesystem image or block device.
    #[arg(long)]
    pub source: PathBuf,
    /// Emit the complete machine-readable report.
    #[arg(long)]
    pub json: bool,
}
#[derive(clap::Args)]
pub(crate) struct Timeline {
    #[command(flatten)]
    pub input: JournalArgs,
    /// Print deletion events as CSV with a header.
    #[arg(long, conflicts_with = "json")]
    pub csv: bool,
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

#[derive(clap::Args)]
pub(crate) struct Scan {
    /// Unmounted filesystem evidence. Opened read-only.
    #[arg(long)]
    pub source: PathBuf,
    /// Persistent SQLite catalog bound to the source SHA-256.
    #[arg(long, default_value = "necrofs_catalog.sqlite")]
    pub catalog: PathBuf,
    /// Report results as JSON.
    #[arg(long)]
    pub json: bool,
    /// Select deletions at or after this UTC date, RFC3339 time or Unix second.
    #[arg(long,value_parser=instant)]
    pub deleted_after: Option<i64>,
    /// Select deletions strictly before this UTC date, RFC3339 time or Unix second.
    #[arg(long,value_parser=instant)]
    pub deleted_before: Option<i64>,
    /// Select an original numeric user ID.
    #[arg(long)]
    pub uid: Option<u32>,
    /// Select paths beginning with this prefix.
    #[arg(long)]
    pub path_prefix: Option<String>,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug, clap::ValueEnum)]
pub(crate) enum TargetKind {
    Directory,
    Image,
    Block,
}

fn capacity(value: &str) -> Result<u64, String> {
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

#[derive(clap::Args)]
#[command(after_long_help = "Examples
  necrofs dump --source case.img --target restored
  necrofs dump --source case.img --target restored.img --target-kind image --dry-run
  necrofs dump --source case.img --target restored.img --target-kind image --mkfs-option label=RESTORED
  necrofs dump --source case.img --target /dev/loopN --target-kind block --i-understand-this-erases /dev/loopN

Image and block outputs require e2fsprogs with tar input. Every file is verified on readback.
Exit 0 on success, 1 on I/O or verification errors, 2 on usage errors, 20 on unsafe output or insufficient space, 22 on a writable source. See docs/agent/workflow.md.")]
pub(crate) struct Dump {
    #[command(flatten)]
    pub scan: Scan,
    /// Output format. Directory keeps the existing new-or-empty directory behavior.
    #[arg(long, value_enum, default_value = "directory")]
    pub target_kind: TargetKind,
    /// Print the target, estimated capacity and file count without creating output or catalog.
    #[arg(long)]
    pub dry_run: bool,
    /// Filesystem size in bytes or KiB/MiB/GiB/TiB. Defaults to the compact estimate.
    #[arg(long, value_parser=capacity)]
    pub size: Option<u64>,
    /// Filesystem to create on image or block output (default ext4).
    #[arg(long, value_parser=["ext4","ext3"])]
    pub fs_type: Option<String>,
    /// Repeatable mke2fs setting: label=NAME, block-size=1024|2048|4096, reserved-percent=0..10.
    #[arg(long)]
    pub mkfs_option: Vec<String>,
    /// Authorize block writes by repeating the exact spelling of --target.
    #[arg(long, value_name = "DEVICE")]
    pub i_understand_this_erases: Option<PathBuf>,
    /// Directory, new filesystem image or existing block-device path.
    #[arg(long)]
    pub target: PathBuf,
    /// Flatten the original directory hierarchy.
    #[arg(long)]
    pub no_preserve_tree: bool,
    /// Skip rereading output files for hash verification (directory output only).
    #[arg(long)]
    pub no_verify_hash: bool,
}
