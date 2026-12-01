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
