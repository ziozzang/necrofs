use super::super::device_id;
use crate::error::{Error, Result};
use std::{collections::HashSet, ffi::OsString, os::unix::ffi::OsStringExt, path::PathBuf};

fn mount_path(field: &[u8]) -> Result<PathBuf> {
    let mut name = Vec::new();
    let mut bytes = field.iter().copied();
    while let Some(b) = bytes.next() {
        name.push(if b == b'\\' {
            match [bytes.next(), bytes.next(), bytes.next()] {
                [Some(b'0'), Some(b'4'), Some(b'0')] => b' ',
                [Some(b'0'), Some(b'1'), Some(b'1')] => b'\t',
                [Some(b'0'), Some(b'1'), Some(b'2')] => b'\n',
                [Some(b'1'), Some(b'3'), Some(b'4')] => b'\\',
                _ => return Err(Error::Invalid("invalid mountinfo path escape".into())),
            }
        } else {
            b
        });
    }
    let path = PathBuf::from(OsString::from_vec(name));
    if !path.is_absolute() {
        return Err(Error::Invalid("invalid mountinfo path".into()));
    }
    Ok(path)
}

/// One mount of storage that belongs to the source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Mount {
    pub device: u64,
    pub point: PathBuf,
    pub fs_type: String,
    /// The per-mount flag. A read-only view (for example a read-only bind) does not stop
    /// writes that reach the same filesystem through another mount.
    pub view_read_only: bool,
    /// The superblock flag from the super options. Only this makes the filesystem itself read-only.
    pub filesystem_read_only: bool,
    /// The mount was made with norecovery or noload, so this mount did not replay the journal.
    pub no_recovery: bool,
}

fn undetermined(reason: &str) -> Error {
    Error::Live(format!(
        "cannot determine whether the source is in use: {reason} in the mount table. \
         necrofs refuses storage whose state it cannot establish. \
         Work on an unmounted disk or an image of it."
    ))
}

fn read_only(options: &[u8]) -> Option<bool> {
    let mut modes = options.split(|&b| b == b',');
    if modes.clone().any(|o| o == b"rw") {
        Some(false)
    } else {
        modes.any(|o| o == b"ro").then_some(true)
    }
}

/// Read every mount of the source devices from mountinfo text.
/// An incomplete or unreadable record is a refusal (exit 22), never a guess.
pub(super) fn source_mounts(devices: &HashSet<u64>, mountinfo: &[u8]) -> Result<Vec<Mount>> {
    let mut mounts = Vec::new();
    for line in mountinfo.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
        let mut fields = line.split(|&b| b == b' ');
        let device = fields
            .nth(2)
            .and_then(|s| std::str::from_utf8(s).ok())
            .and_then(|s| device_id(s).ok())
            .ok_or_else(|| undetermined("unreadable device number"))?;
        if !devices.contains(&device) {
            continue;
        }
        let incomplete = || undetermined("incomplete record for a source device");
        let point = fields.nth(1).ok_or_else(incomplete)?;
        let view = fields.next().ok_or_else(incomplete)?;
        fields.find(|&f| f == b"-").ok_or_else(incomplete)?;
        let fs_type = fields.next().ok_or_else(incomplete)?;
        let options = fields.nth(1).ok_or_else(incomplete)?;
        let mode = || undetermined("neither ro nor rw for a source device");
        mounts.push(Mount {
            device,
            point: mount_path(point).map_err(|_| undetermined("invalid mount point"))?,
            fs_type: String::from_utf8_lossy(fs_type).into_owned(),
            view_read_only: read_only(view).ok_or_else(mode)?,
            filesystem_read_only: read_only(options).ok_or_else(mode)?,
            no_recovery: options
                .split(|&b| b == b',')
                .any(|o| o == b"norecovery" || o == b"noload"),
        });
    }
    Ok(mounts)
}

/// List source devices that a filesystem driver has active according to sysfs.
/// A filesystem mounted only in another mount namespace is invisible in mountinfo but listed here.
pub(super) fn active_filesystems(
    sys: &std::path::Path,
    names: &[(u64, String)],
) -> Result<Vec<(u64, String)>> {
    let mut active = Vec::new();
    for (device, name) in names {
        for driver in ["ext4", "xfs", "f2fs"] {
            if sys.join("fs").join(driver).join(name).try_exists()? {
                active.push((*device, format!("{name} ({driver})")));
            }
        }
    }
    Ok(active)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROW: &str =
        "42 1 7:3 / /example VIEW,nodev shared:8 - ext4 fixture SUPER,errors=remount-ro\n";

    #[test]
    fn reads_view_and_filesystem_modes_separately() {
        let ids = HashSet::from([libc::makedev(7, 3)]);
        for (view, volume) in [("ro", "ro"), ("ro", "rw"), ("rw", "ro"), ("rw", "rw")] {
            let row = ROW.replace("VIEW", view).replace("SUPER", volume);
            let mounts = source_mounts(&ids, row.as_bytes()).unwrap();
            assert_eq!(mounts.len(), 1);
            assert_eq!(mounts[0].view_read_only, view == "ro", "{view}/{volume}");
            assert_eq!(
                mounts[0].filesystem_read_only,
                volume == "ro",
                "{view}/{volume}"
            );
            assert_eq!(mounts[0].fs_type, "ext4");
            assert!(!mounts[0].no_recovery);
        }
        let row = "9 1 7:3 / /e ro - ext4 dev ro,norecovery\n";
        assert!(source_mounts(&ids, row.as_bytes()).unwrap()[0].no_recovery);
    }

    #[test]
    fn decodes_mount_paths_and_refuses_incomplete_records() {
        let ids = HashSet::from([libc::makedev(7, 3)]);
        let info = b"7 1 7:3 / /sp\\040ace/\xff\\134 ro - ext4 dev ro\n8 1 7:8 / /other rw - ext4 dev rw\n";
        let mounts = source_mounts(&ids, info).unwrap();
        assert_eq!(mounts.len(), 1);
        assert!(mounts[0].filesystem_read_only);
        assert_eq!(
            mounts[0].point,
            PathBuf::from(OsString::from_vec(b"/sp ace/\xff\\".to_vec()))
        );
        for bad in [
            b"7 1 7:3 / /p ro - ext4 dev".as_slice(),
            b"7 1 7:3 / /p ro - ext4 dev errors=remount-ro",
            b"7 1 7:3 / /p nodev - ext4 dev ro",
            b"7 1 seven / /p ro - ext4 dev ro",
            b"7 1",
        ] {
            let error = source_mounts(&ids, bad).unwrap_err();
            assert_eq!(error.code(), 22, "{}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn sysfs_lists_filesystems_hidden_from_this_namespace() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("fs/ext4/sdz1")).unwrap();
        let names = [(1, "sdz1".to_string()), (2, "sdz2".to_string())];
        assert_eq!(
            active_filesystems(dir.path(), &names).unwrap(),
            [(1, "sdz1 (ext4)".to_string())]
        );
    }
}
