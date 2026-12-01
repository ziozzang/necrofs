use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(version, about = "Read-only Ext3/Ext4 filesystem inspection")]
pub(crate) struct Cli {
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
    /// Check journal candidates for surviving blocks and save a SQLite catalog.
    Scan(Scan),
    /// Recover catalog candidates to a separate directory, scanning first if needed.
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
#[derive(clap::Args)]
pub(crate) struct Dump {
    #[command(flatten)]
    pub scan: Scan,
    /// New or empty directory for recovered files and manifest.
    #[arg(long)]
    pub target: PathBuf,
    /// Flatten the original directory hierarchy.
    #[arg(long)]
    pub no_preserve_tree: bool,
    /// Skip rereading output files for hash verification.
    #[arg(long)]
    pub no_verify_hash: bool,
}
