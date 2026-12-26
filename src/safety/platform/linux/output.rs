//! Safe output locations on Linux.
use crate::export::names::Rules;
pub(crate) use crate::safety::platform::unix::{
    available_bytes, can_read, can_write_dir, component_from_bytes, private_dir, publish_dir,
    same_filesystem, sqlite_uri,
};
use std::{
    fs::File,
    io,
    os::fd::AsRawFd,
    path::{Path, PathBuf},
};

/// Linux filesystems store any Ext file name unchanged.
pub(crate) const NAME_RULES: Rules = Rules::BYTES;

/// Folder output on Linux has always written contents and modification time only.
/// The manifest of earlier versions says nothing more, and stays as it was.
pub(crate) const NOT_PRESERVED: &[&str] = &[];

/// An output directory held open, so staging and publishing keep using the same
/// directory even if a symlink in the path the user typed is retargeted meanwhile.
pub(crate) struct Anchor {
    handle: File,
    path: PathBuf,
}

impl Anchor {
    /// Open an existing, already resolved directory.
    pub(crate) fn open(dir: &Path) -> io::Result<Self> {
        let handle = File::open(dir)?;
        let path = PathBuf::from(format!("/proc/self/fd/{}", handle.as_raw_fd()));
        Ok(Self { handle, path })
    }

    /// A path that reaches the held directory itself, not whatever its name points at now.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Whether `dir` still names the held directory.
    pub(crate) fn is(&self, dir: &Path) -> io::Result<bool> {
        use std::os::unix::fs::MetadataExt;
        let held = self.handle.metadata()?;
        let named = std::fs::metadata(dir)?;
        Ok((held.dev(), held.ino()) == (named.dev(), named.ino()))
    }

    /// Flush the directory entry of a newly published file.
    pub(crate) fn sync(&self) -> io::Result<()> {
        self.handle.sync_all()
    }
}
