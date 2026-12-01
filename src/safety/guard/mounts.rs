use super::devices::device_id;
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

/// Read mount modes and byte-preserving paths for source devices, rejecting incomplete records.
pub(super) fn source_mounts(
    devices: &HashSet<u64>,
    mountinfo: &[u8],
) -> Result<(bool, Vec<PathBuf>)> {
    let mut writable = false;
    let mut points = Vec::new();
    let invalid = || Error::Invalid("invalid mountinfo record".into());
    for line in mountinfo.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
        let mut fields = line.split(|&b| b == b' ');
        let dev = fields
            .nth(2)
            .and_then(|s| std::str::from_utf8(s).ok())
            .ok_or_else(invalid)?;
        if !devices.contains(&device_id(dev)?) {
            continue;
        }
        let point = fields.nth(1).ok_or_else(invalid)?;
        let view = fields.next().ok_or_else(invalid)?;
        fields.find(|&f| f == b"-").ok_or_else(invalid)?;
        let volume = fields.nth(2).ok_or_else(invalid)?;
        for options in [view, volume] {
            let mut modes = options.split(|&b| b == b',');
            if modes.clone().any(|o| o == b"rw") {
                writable = true;
            } else if !modes.any(|o| o == b"ro") {
                return Err(invalid());
            }
        }
        points.push(mount_path(point)?);
    }
    Ok((writable, points))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn checks_both_mount_modes() {
        let ids = HashSet::from([libc::makedev(7, 3)]);
        for (view, volume, expected) in [
            ("ro", "ro", false),
            ("ro", "rw", true),
            ("rw", "ro", true),
            ("rw", "rw", true),
        ] {
            let row = format!(
                "42 1 7:3 / /example {view},nodev shared:8 - ext4 fixture {volume},errors=remount-ro\n"
            );
            assert_eq!(
                source_mounts(&ids, row.as_bytes()).unwrap().0,
                expected,
                "{view}/{volume}"
            );
        }
    }

    #[test]
    fn decodes_mount_paths_and_rejects_incomplete_modes() {
        let ids = HashSet::from([libc::makedev(7, 3)]);
        let info = b"7 1 7:3 / /sp\\040ace/\xff\\134 ro - ext4 dev ro\n8 1 7:8 / /other rw - ext4 dev rw\n";
        let (rw, paths) = source_mounts(&ids, info).unwrap();
        assert!(!rw);
        assert_eq!(
            paths,
            [PathBuf::from(OsString::from_vec(
                b"/sp ace/\xff\\".to_vec()
            ))]
        );
        for bad in [
            b"7 1 7:3 / /p ro - ext4 dev".as_slice(),
            b"7 1 7:3 / /p ro - ext4 dev errors=remount-ro",
        ] {
            assert!(source_mounts(&ids, bad).is_err());
        }
    }
}
