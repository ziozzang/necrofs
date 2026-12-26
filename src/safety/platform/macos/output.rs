//! Safe output locations on macOS.
use crate::export::names::Rules;
pub(crate) use crate::safety::platform::unix::{
    available_bytes, can_read, can_write_dir, component_from_bytes, private_dir, publish_dir,
    same_filesystem, sqlite_uri,
};
use std::{
    fs, io,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

/// The usual macOS volume ignores letter case and holds only UTF-8 names.
pub(crate) const NAME_RULES: Rules = Rules::MACOS;

/// What folder output does not carry over on this system. Each recovered file's
/// original values remain in its `attributes` field of the manifest.
pub(crate) const NOT_PRESERVED: &[&str] = &[
    "owner and group: recovered files belong to the user who ran necrofs",
    "permission bits: recovered files get the default permissions of the output folder",
    "access, change and creation times: only the modification time is restored",
];

/// An output directory remembered by identity. macOS has no path that reaches an open
/// directory handle, so the resolved path is used and `is` detects a later swap.
pub(crate) struct Anchor {
    path: PathBuf,
    id: (u64, u64),
}

impl Anchor {
    /// Remember an existing, already resolved directory.
    pub(crate) fn open(dir: &Path) -> io::Result<Self> {
        let meta = fs::metadata(dir)?;
        Ok(Self {
            path: dir.to_path_buf(),
            id: (meta.dev(), meta.ino()),
        })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Whether `dir` still names the remembered directory.
    // Image output, which exists only on Linux, is what re-checks and syncs the anchor.
    #[allow(dead_code)]
    pub(crate) fn is(&self, dir: &Path) -> io::Result<bool> {
        let meta = fs::metadata(dir)?;
        Ok((meta.dev(), meta.ino()) == self.id)
    }

    /// Flush the directory entry of a newly published file.
    #[allow(dead_code)]
    pub(crate) fn sync(&self) -> io::Result<()> {
        fs::File::open(&self.path)?.sync_all()
    }
}
