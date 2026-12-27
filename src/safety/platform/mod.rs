//! The only door between the recovery code and the operating system.
//!
//! Scanning, cataloguing, recovery and the screens use the names exported here and
//! never name an operating system. Each system implements the same set of names in
//! its own folder (`linux/`, `macos/`, `windows/`), chosen at compile time, so the
//! read path has no dynamic dispatch.
//!
//! | Name | Meaning |
//! |---|---|
//! | [`devices`] | List disks without reading their contents: path, bus, removable, model, serial, size, sector size. |
//! | [`Input`] | A source opened for reading only. `open` rejects a different object at the same path. `read_exact_at`, `sector_size`, `fault`. |
//! | [`Fault`] | Why a read failed: bad sector (`Media`), device unplugged (`Gone`) or something else. |
//! | [`guard::Source`] | A resolved source. Lists what uses its storage (`uses`), lets the shared rule decide (`access`, `recheck`) and says whether an output path lies on it (`assert_not_on_source`, `guard_staging_parent`, `guard_catalog`). `select` narrows those decisions to a byte region of a disk. |
//! | [`output`] | Safe output files: `private_dir`, `Anchor`, `available_bytes`, `can_read`, `can_write_dir`, `same_filesystem`, `sqlite_uri`. |
//! | [`image_export`] | Writing a new Ext image or block device. Needs Linux tools, and says so elsewhere. |
//! | [`watch::DiskWatch`] | Report disks that appear or disappear, by listing again. |
//! | [`identity`] | Decide whether a disk seen now is the disk seen earlier. |
use crate::error::Result;
use serde::Serialize;
use std::{
    io,
    path::{Path, PathBuf},
};

pub(crate) mod aligned;
pub(crate) mod console;
pub(crate) mod identity;
// The decisions of the macOS and Windows layers that need no system call. They are
// built everywhere for tests, so fabricated facts exercise them on any machine.
#[cfg(any(target_os = "macos", test))]
#[path = "macos/rules.rs"]
pub(crate) mod macos_rules;
#[cfg(not(target_os = "linux"))]
pub(crate) mod no_image_export;
pub(crate) mod paths;
#[cfg(unix)]
mod unix;
pub(crate) mod watch;
#[cfg(any(windows, test))]
#[path = "windows/rules.rs"]
pub(crate) mod windows_rules;

/// One disk or partition as the operating system lists it. Contents are not read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Device {
    /// Path to pass as `--source`.
    pub source: PathBuf,
    /// "disk" or "partition".
    pub kind: &'static str,
    /// True when the disk is attached through USB.
    pub usb: bool,
    pub size_bytes: u64,
    /// How the system says the disk is attached: "usb", "sata", "sas", "nvme", "scsi",
    /// "mmc", "virtio", "xen", "loop", "md", "dm", "nbd", "zram", "optical", "image",
    /// "apfs", "spaces", "raid" and so on, or "unknown". Never guessed from the name.
    pub bus: &'static str,
    /// What kind of thing it is: "disk" (a real or virtual-machine disk), "image"
    /// (backed by a file), "stacked" (built on other disks), "memory", "network",
    /// "optical" or "unknown".
    pub class: &'static str,
    /// Whether the disk sits outside the machine. `None` when the system does not say.
    pub external: Option<bool>,
    /// The system's "removable media" flag, as reported. External disks often say false,
    /// so this does not decide whether a disk is USB or external.
    pub removable: Option<bool>,
    pub model: Option<String>,
    /// Serial number as reported. Some USB enclosures report none or a made-up one.
    pub serial: Option<String>,
    /// Logical sector size in bytes. `None` when it could not be learned without opening the disk.
    pub sector_size: Option<u32>,
    /// Why this row is incomplete, for example "no media". The rest of the list is unaffected.
    pub problem: Option<String>,
}

/// Why a read from the source failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fault {
    /// The device answered that these sectors cannot be read. Other sectors still can.
    Media,
    /// The device is no longer there (unplugged, powered off, detached).
    Gone,
    /// The open device refuses for the moment. A disk on its way out answers like this for
    /// a few milliseconds, so the answer only means something once it has settled.
    // Only macOS is known to answer this way.
    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    Unsettled,
    /// Anything else. Not safe to paper over.
    Other,
}

pub(crate) trait ReadOnlyInput: Sized {
    /// Identity established by this platform's resolver before opening evidence.
    type Identity;
    /// Open an identified source read-only. Reject a different object at the same path.
    fn open(path: &Path, expected: &Self::Identity) -> Result<(Self, u64)>;
    /// Read the entire buffer at the byte offset, or return the native read error.
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()>;
    /// Logical sector size of the source in bytes. 512 for an image file.
    fn sector_size(&self) -> u32;
    /// Classify a failed read. May ask the device whether it is still there.
    fn fault(&self, error: &io::Error) -> Fault;
    /// Report whether this handle refers to a physical/kernel block or raw character device
    /// rather than a regular file. Regular files may be probed as virtual disk containers.
    fn is_device(&self) -> bool {
        false
    }
    /// Report whether the device behind this handle still exists. Asked after every failed
    /// read: a failed read on a device that is gone means "unplugged", not "bad sector",
    /// whatever error code came back. An image file is always present.
    fn present(&self) -> bool;
}

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux as os;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
use macos as os;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as os;

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
compile_error!(
    "necrofs reads disks through an operating-system layer that exists for Linux, macOS and Windows only"
);

pub(crate) use os::{Input, devices, guard, image_export, output};

/// Something that says which object a path must still name when it is opened.
///
/// A resolved source carries its platform identity. A plain `std::fs::Metadata`, as
/// tests and freshly written output files have, is accepted too.
pub(crate) trait Identify {
    /// The identity to verify at open time. Fails when it cannot be established.
    fn identify(
        &self,
        path: &Path,
    ) -> Result<std::borrow::Cow<'_, <Input as ReadOnlyInput>::Identity>>;
}

#[cfg(unix)]
impl Identify for std::fs::Metadata {
    fn identify(&self, _path: &Path) -> Result<std::borrow::Cow<'_, Self>> {
        Ok(std::borrow::Cow::Borrowed(self))
    }
}
