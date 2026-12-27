//! Cross-platform, mount-free, safety-first filesystem forensics, recovery, inspection,
//! imaging, cloning, and partition library.
//!
//! Embed `necrofs` as a lightweight core library without CLI, TUI, or HTTP self-updater
//! dependencies by disabling default features in `Cargo.toml`:
//!
//! ```toml
//! [dependencies]
//! necrofs = { version = "0.8.0", default-features = false }
//! ```
//!
//! All read-only entry points operate directly on disk bytes or supported virtual/forensic
//! containers (raw, VHD, VHDX, QCOW/QCOW2, VMDK, VDI, DMG, E01/EWF v1, AFF4 v1.0) without
//! mounting volumes.
//!
//! # Quick Example
//!
//! ```no_run
//! use necrofs::disk::probe_disk;
//! use necrofs::forensics::{compute_hashes, detect_mime, shannon_entropy};
//!
//! let summary = probe_disk("disk.img")?;
//! println!("table: {}, regions: {}", summary.table.name(), summary.regions.len());
//!
//! let digest = compute_hashes(b"%PDF-1.7 sample");
//! assert_eq!(detect_mime(b"%PDF-1.7"), Some("application/pdf"));
//! assert!(shannon_entropy(b"%PDF-1.7 sample") > 0.0);
//! # Ok::<(), necrofs::Error>(())
//! ```

#![cfg_attr(not(feature = "cli"), allow(dead_code))]

mod agent;
pub mod api;
pub mod artifacts;
mod catalog;
pub mod check;
mod cli;
mod clone;
pub mod diff;
pub mod disk;
mod error;
mod export;
pub mod forensics;
mod fs_btrfs;
mod fs_ext;
mod fs_f2fs;
mod fs_fat;
mod fs_mac;
mod fs_ntfs;
mod fs_write;
mod fs_xfs;
pub mod image;
// The command-line entry for every operating system. It keeps its first name because
// several branches of work touch it at once.
#[cfg(feature = "cli")]
mod linux_app;
mod match_path;
pub mod part;
pub mod part_resize;
mod progress;
mod recover;
mod safety;
mod schema;
pub mod smart;
#[cfg(feature = "tui")]
mod tui;
#[cfg(feature = "update")]
mod update;
mod wipe;

/// Shared error type returned by every public `necrofs` library function.
pub use error::{Error, Result};
/// Unreadable sector interval recorded by [`BlockReader`].
pub use safety::reader::BadRange;
/// Read-only block reader supporting raw disks, images, and virtual/forensic containers.
pub use safety::reader::BlockReader;

/// Safe read-only file extraction facade.
pub use api::extract;
/// Live and deleted file scanning facade.
pub use api::scan;

/// Write a single serialized JSON object followed by a newline to stdout.
pub(crate) fn json(value: &impl serde::Serialize) -> Result<()> {
    use std::io::{self, Write};
    let mut out = io::stdout().lock();
    serde_json::to_writer(&mut out, value).map_err(io::Error::other)?;
    writeln!(out)?;
    Ok(())
}

/// Run the full `necrofs` command-line interface and return its process exit code.
///
/// Available when the `cli` feature is enabled (enabled by default).
#[cfg(feature = "cli")]
pub fn run_cli() -> std::process::ExitCode {
    linux_app::run()
}
