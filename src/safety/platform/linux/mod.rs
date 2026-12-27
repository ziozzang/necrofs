//! Linux block nodes, read-only device queries, mount and output safety checks.
mod discovery;
pub(crate) mod guard;
pub(crate) mod image_export;
pub(crate) mod output;
use super::{Fault, ReadOnlyInput};
use crate::error::{Error, Result};
pub(crate) use discovery::devices;
use std::{
    fs::{File, Metadata, OpenOptions},
    io::{self, Seek, SeekFrom},
    os::unix::fs::{FileExt, FileTypeExt, MetadataExt, OpenOptionsExt},
    path::Path,
};

/// An ioctl request number in the type this C library takes: unsigned long with
/// glibc, int with musl. The bits are the same either way.
pub(crate) fn request(code: u32) -> libc::Ioctl {
    code as libc::Ioctl
}

/// Decode a kernel major:minor pair or report an invalid field.
fn device_id(s: &str) -> Result<u64> {
    let invalid = || Error::Invalid("invalid kernel major:minor device number".into());
    let (major, minor) = s.trim().split_once(':').ok_or_else(invalid)?;
    Ok(libc::makedev(
        major.parse().map_err(|_| invalid())?,
        minor.parse().map_err(|_| invalid())?,
    ))
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub(crate) enum LoopBacking {
    Image(u64, u64),
    Device(u64),
}

fn open_checked(path: &Path, expected: &Metadata, flags: i32) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK | flags)
        .open(path)?;
    let actual = file.metadata()?;
    if (
        actual.dev(),
        actual.ino(),
        actual.rdev(),
        actual.file_type(),
    ) != (
        expected.dev(),
        expected.ino(),
        expected.rdev(),
        expected.file_type(),
    ) {
        return Err(Error::Invalid("source changed during resolution".into()));
    }
    Ok(file)
}

/// Query the backing inode of a verified loop node. A detached loop has no inode.
pub(crate) fn loop_identity(path: &Path, dev: u64) -> Result<Option<LoopBacking>> {
    use linux_raw_sys::loop_device::{LOOP_GET_STATUS64, loop_info64};
    use std::os::fd::AsRawFd;
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.file_type().is_block_device() || meta.rdev() != dev || libc::major(dev) != 7 {
        return Err(Error::Invalid("expected the identified loop device".into()));
    }
    let file = open_checked(path, &meta, 0)?;
    let mut info = std::mem::MaybeUninit::<loop_info64>::zeroed();
    // SAFETY: the read-only ioctl writes one UAPI loop_info64 into aligned storage.
    let rc = unsafe {
        libc::ioctl(
            file.as_raw_fd(),
            request(LOOP_GET_STATUS64),
            info.as_mut_ptr(),
        )
    };
    if rc < 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ENXIO) {
            return Ok(None);
        }
        return Err(error.into());
    }
    // SAFETY: the buffer was zeroed and the successful ioctl filled integer fields.
    let info = unsafe { info.assume_init() };
    Ok(Some(if info.lo_rdevice != 0 {
        LoopBacking::Device(info.lo_rdevice)
    } else {
        LoopBacking::Image(info.lo_device, info.lo_inode)
    }))
}

/// Claim a block device read-only for preflight, including mounts in other namespaces.
pub(crate) fn exclusive_capacity(path: &Path, expected: &Metadata) -> Result<u64> {
    let mut file = open_checked(path, expected, libc::O_EXCL)
        .map_err(|e| Error::Output(format!("cannot claim block target for preflight: {e}")))?;
    Ok(file.seek(SeekFrom::End(0))?)
}

pub(crate) struct Input {
    file: File,
    sector: u32,
    device: bool,
}

impl ReadOnlyInput for Input {
    type Identity = Metadata;

    fn open(path: &Path, expected: &Metadata) -> Result<(Self, u64)> {
        use std::os::fd::AsRawFd;
        let mut file = open_checked(path, expected, 0)?;
        let length = file.seek(SeekFrom::End(0))?;
        let device = expected.file_type().is_block_device();
        let mut sector = 512;
        if device {
            let mut bytes: libc::c_int = 0;
            // SAFETY: BLKSSZGET writes one int, the logical sector size, into `bytes`.
            let rc = unsafe { libc::ioctl(file.as_raw_fd(), libc::BLKSSZGET, &mut bytes) };
            if rc == 0 && bytes > 0 {
                sector = bytes as u32;
            }
        }
        // The scan reads front to back in large pieces. Ask for more read-ahead and
        // do not fail if the kernel declines the hint.
        // SAFETY: the descriptor is open, and the call only sets an advisory flag.
        unsafe { libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_SEQUENTIAL) };
        Ok((
            Self {
                file,
                sector,
                device,
            },
            length,
        ))
    }
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        self.file.read_exact_at(buf, offset)
    }
    fn sector_size(&self) -> u32 {
        self.sector
    }
    fn fault(&self, error: &io::Error) -> Fault {
        match error.raw_os_error() {
            Some(libc::ENODEV | libc::ENXIO | libc::ENOMEDIUM) => Fault::Gone,
            // An unplugged USB disk also answers EIO at first. The reader asks `present`.
            Some(libc::EIO) => Fault::Media,
            _ => Fault::Other,
        }
    }
    fn is_device(&self) -> bool {
        self.device
    }
    fn present(&self) -> bool {
        use std::os::fd::AsRawFd;
        // A regular image file is always present.
        if !self.device {
            return true;
        }
        // The kernel removes a block device's sysfs entry when the device is unplugged.
        // Where sysfs is not available at all (some containers) only the size is asked.
        let listed = !Path::new("/sys/dev/block").is_dir()
            || self.file.metadata().is_ok_and(|meta| {
                let dev = meta.rdev();
                Path::new(&format!(
                    "/sys/dev/block/{}:{}",
                    libc::major(dev),
                    libc::minor(dev)
                ))
                .exists()
            });
        let mut bytes: u64 = 0;
        // SAFETY: BLKGETSIZE64 writes one u64, the device size in bytes, into `bytes`.
        let rc = unsafe {
            libc::ioctl(
                self.file.as_raw_fd(),
                request(linux_raw_sys::ioctl::BLKGETSIZE64),
                &mut bytes,
            )
        };
        // Gone when either sign says so: the entry is removed or the size is no longer reported.
        listed && rc == 0 && bytes > 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::fd::AsRawFd};

    #[test]
    fn image_handle_is_read_only_and_rejects_replacement() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("source.img");
        fs::write(&path, b"abcd").unwrap();
        let expected = path.metadata().unwrap();
        let (input, length) = Input::open(&path, &expected).unwrap();
        let fd = input.file.as_raw_fd();
        let info = fs::read_to_string(format!("/proc/self/fdinfo/{fd}")).unwrap();
        let flags = info.lines().find_map(|l| l.strip_prefix("flags:")).unwrap();
        let flags = i32::from_str_radix(flags.trim(), 8).unwrap();
        assert_eq!(flags & libc::O_ACCMODE, libc::O_RDONLY);
        assert_eq!(length, 4);
        let mut buf = [0; 2];
        input.read_exact_at(&mut buf, 1).unwrap();
        assert_eq!(&buf, b"bc");
        fs::rename(&path, tmp.path().join("original")).unwrap();
        fs::write(&path, b"abcd").unwrap();
        assert!(matches!(
            Input::open(&path, &expected),
            Err(Error::Invalid(_))
        ));
    }
}
