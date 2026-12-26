//! Output helpers shared by Linux and macOS.
use crate::error::{Error, Result};
use std::{
    ffi::CString,
    fs::{self, File, Permissions},
    io,
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, PermissionsExt},
        },
    },
    path::Path,
};

/// Create a directory only its owner can enter, for staging output before publishing.
pub(crate) fn private_dir(parent: &Path, prefix: &str) -> io::Result<tempfile::TempDir> {
    tempfile::Builder::new()
        .prefix(prefix)
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(parent)
}

/// Bytes an unprivileged writer can still use on the filesystem holding `dir`.
pub(crate) fn available_bytes(dir: &Path) -> Result<u64> {
    let directory = File::open(dir)?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: fd remains open; fstatvfs initializes one aligned statvfs on success.
    let status = unsafe { libc::fstatvfs(directory.as_raw_fd(), stat.as_mut_ptr()) };
    if status < 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: the call succeeded and initialized the structure.
    let stat = unsafe { stat.assume_init() };
    // The field widths differ between Linux and macOS.
    #[allow(clippy::unnecessary_cast)]
    Ok((stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64))
}

pub(crate) fn access(path: &Path, mode: i32) -> Result<bool> {
    let c = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| Error::Invalid("invalid pathname".into()))?;
    // SAFETY: the C string is NUL-terminated and lives through the access check.
    Ok(unsafe { libc::faccessat(libc::AT_FDCWD, c.as_ptr(), mode, libc::AT_EACCESS) } == 0)
}

/// Whether this process may read the file or device with its effective identity.
pub(crate) fn can_read(path: &Path) -> Result<bool> {
    access(path, libc::R_OK)
}

/// Whether this process may create entries in the directory.
pub(crate) fn can_write_dir(path: &Path) -> Result<bool> {
    access(path, libc::W_OK | libc::X_OK)
}

/// Whether two existing paths are on the same mounted filesystem.
pub(crate) fn same_filesystem(a: &Path, b: &Path) -> io::Result<bool> {
    Ok(fs::metadata(a)?.dev() == fs::metadata(b)?.dev())
}

/// A `file:` URI for SQLite that opens exactly this path, whatever bytes it contains.
pub(crate) fn sqlite_uri(path: &Path) -> Result<String> {
    let encoded: String = path
        .as_os_str()
        .as_bytes()
        .iter()
        .map(|b| format!("%{b:02X}"))
        .collect();
    Ok(format!("file:{encoded}"))
}

/// Turn the bytes of an Ext file name into one path component, unchanged.
pub(crate) fn component_from_bytes(bytes: Vec<u8>) -> Result<std::ffi::OsString> {
    use std::os::unix::ffi::OsStringExt;
    Ok(std::ffi::OsString::from_vec(bytes))
}

/// Move a finished staging directory to its final name. An existing empty directory
/// at the target is replaced, as `rename` does on Unix.
pub(crate) fn publish_dir(staging: &Path, target: &Path) -> io::Result<()> {
    fs::rename(staging, target)
}
