//! Safe output locations on Windows.
use super::sys;
use crate::{
    error::{Error, Result},
    export::names::Rules,
};
use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io,
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

/// Windows cannot create some names and ignores letter case.
pub(crate) const NAME_RULES: Rules = Rules::WINDOWS;

/// What folder output does not carry over on this system. Each recovered file's
/// original values remain in its `attributes` field of the manifest.
pub(crate) const NOT_PRESERVED: &[&str] = &[
    "owner and group: recovered files belong to the user who ran necrofs",
    "permission bits: recovered files get the default permissions of the output folder",
    "access, change and creation times: only the modification time is restored",
];

/// Create a staging directory. It inherits the access rules of its parent.
pub(crate) fn private_dir(parent: &Path, prefix: &str) -> io::Result<tempfile::TempDir> {
    tempfile::Builder::new().prefix(prefix).tempdir_in(parent)
}

/// Bytes this user can still write on the volume holding `dir`.
pub(crate) fn available_bytes(dir: &Path) -> Result<u64> {
    Ok(sys::free_bytes(dir)?)
}

/// Whether this process can open the file, folder or device for reading right now.
pub(crate) fn can_read(path: &Path) -> Result<bool> {
    Ok(OpenOptions::new()
        .read(true)
        .share_mode(sys::SHARE_ALL)
        .custom_flags(sys::FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .is_ok())
}

/// Whether the folder is not marked read-only. Access control lists are not evaluated,
/// so a later write can still be refused.
pub(crate) fn can_write_dir(path: &Path) -> Result<bool> {
    Ok(!fs::metadata(path)?.permissions().readonly())
}

/// Whether two existing paths are on the same volume.
pub(crate) fn same_filesystem(a: &Path, b: &Path) -> io::Result<bool> {
    // `C:\` and `\\?\C:\` are the same volume. Compare the volume names, and fall
    // back to the mount point text where a volume has no name, as on a network share.
    let identify = |path: &Path| -> io::Result<OsString> {
        let root = sys::volume_root(path)?;
        Ok(sys::volume_name(&root).unwrap_or(root))
    };
    Ok(identify(a)? == identify(b)?)
}

/// A `file:` URI for SQLite that opens exactly this path.
pub(crate) fn sqlite_uri(path: &Path) -> Result<String> {
    let text = path
        .to_str()
        .ok_or_else(|| Error::Invalid("the catalog path is not valid Unicode".into()))?;
    Ok(uri_from(text))
}

/// `\\?\C:\dir\x.db` becomes `file:///C:/dir/x.db`, and a share becomes `file://server/share/x.db`.
fn uri_from(text: &str) -> String {
    let (prefix, rest) = if let Some(share) = text.strip_prefix(r"\\?\UNC\") {
        ("file://", share)
    } else if let Some(plain) = text.strip_prefix(r"\\?\") {
        ("file:///", plain)
    } else if let Some(share) = text.strip_prefix(r"\\") {
        ("file://", share)
    } else {
        ("file:///", text)
    };
    let mut uri = String::from(prefix);
    for byte in rest.bytes() {
        match byte {
            b'\\' => uri.push('/'),
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' | b':' => {
                uri.push(char::from(byte))
            }
            other => uri.push_str(&format!("%{other:02X}")),
        }
    }
    uri
}

/// Turn the bytes of an Ext file name into one path component. Windows names are
/// Unicode, so bytes that are not UTF-8 must have been rewritten before this point.
pub(crate) fn component_from_bytes(bytes: Vec<u8>) -> Result<OsString> {
    String::from_utf8(bytes)
        .map(OsString::from)
        .map_err(|_| Error::Invalid("a file name is not valid Unicode".into()))
}

/// Move a finished staging directory to its final name. Windows cannot rename onto an
/// existing directory, so an empty one at the target is removed first.
pub(crate) fn publish_dir(staging: &Path, target: &Path) -> io::Result<()> {
    match fs::remove_dir(target) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    fs::rename(staging, target)
}

/// An output directory held open and remembered by identity.
// Image output, which exists only on Linux, is what re-checks and syncs the anchor.
#[allow(dead_code)]
pub(crate) struct Anchor {
    handle: File,
    path: PathBuf,
}

impl Anchor {
    /// Open an existing, already resolved directory.
    pub(crate) fn open(dir: &Path) -> io::Result<Self> {
        let handle = OpenOptions::new()
            .read(true)
            .share_mode(sys::SHARE_ALL)
            .custom_flags(sys::FILE_FLAG_BACKUP_SEMANTICS)
            .open(dir)?;
        Ok(Self {
            handle,
            path: dir.to_path_buf(),
        })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Whether `dir` still names the held directory.
    #[allow(dead_code)]
    pub(crate) fn is(&self, dir: &Path) -> io::Result<bool> {
        let named = OpenOptions::new()
            .read(true)
            .share_mode(sys::SHARE_ALL)
            .custom_flags(sys::FILE_FLAG_BACKUP_SEMANTICS)
            .open(dir)?;
        Ok(sys::file_identity(&named)? == sys::file_identity(&self.handle)?)
    }

    /// Directory entries are flushed by the filesystem itself on Windows.
    #[allow(dead_code)]
    pub(crate) fn sync(&self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_uris_keep_the_drive_and_escape_everything_else() {
        assert_eq!(
            uri_from(r"\\?\C:\case 1\cat#1.sqlite"),
            "file:///C:/case%201/cat%231.sqlite"
        );
        assert_eq!(uri_from(r"D:\x.db"), "file:///D:/x.db");
        assert_eq!(uri_from(r"\\?\UNC\nas\share\x.db"), "file://nas/share/x.db");
        assert_eq!(uri_from("C:\\\u{d55c}.db"), "file:///C:/%ED%95%9C.db");
    }
}
