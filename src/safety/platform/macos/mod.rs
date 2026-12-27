//! macOS: raw disk devices, the I/O Registry and the mount table.
//!
//! A disk is read through its raw character device `/dev/rdiskN`, which bypasses the
//! buffer cache and accepts only whole-sector reads at sector offsets. `/dev/diskN`
//! and `/dev/rdiskN` are the same disk: either spelling is accepted and resolved to
//! the same medium by its device numbers, never by the shape of the name.
mod discovery;
pub(crate) mod guard;
mod iokit;
pub(crate) mod output;
use super::macos_rules as rules;
pub(crate) use super::no_image_export as image_export;
use super::{
    Fault, ReadOnlyInput,
    aligned::{self, Scratch},
};
use crate::error::{Error, Result};
pub(crate) use discovery::devices;
use std::{
    fs::{File, Metadata, OpenOptions},
    io::{self, Seek, SeekFrom},
    os::{
        fd::AsRawFd,
        unix::fs::{FileExt, FileTypeExt, MetadataExt, OpenOptionsExt},
    },
    path::Path,
    sync::Mutex,
};

// <sys/disk.h>: _IOR('d', 24, uint32_t) and _IOR('d', 25, uint64_t).
const DKIOCGETBLOCKSIZE: libc::c_ulong = 0x4004_6418;
const DKIOCGETBLOCKCOUNT: libc::c_ulong = 0x4008_6419;

/// Logical sector size and sector count of an open disk device.
fn geometry(file: &File) -> io::Result<(u32, u64)> {
    let mut size: u32 = 0;
    let mut count: u64 = 0;
    // SAFETY: DKIOCGETBLOCKSIZE writes one u32 and DKIOCGETBLOCKCOUNT one u64 into the
    // variables passed. The descriptor stays open for both calls.
    let ok = unsafe {
        libc::ioctl(file.as_raw_fd(), DKIOCGETBLOCKSIZE, &mut size) == 0
            && libc::ioctl(file.as_raw_fd(), DKIOCGETBLOCKCOUNT, &mut count) == 0
    };
    if !ok {
        return Err(io::Error::last_os_error());
    }
    if size == 0 {
        return Err(io::Error::other("the device reports a sector size of zero"));
    }
    Ok((size, count))
}

/// Explain a permission failure in terms of what the person can do about it.
pub(super) fn open_error(path: &Path, error: io::Error) -> Error {
    if error.kind() == io::ErrorKind::PermissionDenied {
        Error::Invalid(format!(
            "cannot open {} for reading: permission denied. Reading a disk device on macOS needs administrator rights: run the same command with sudo. If it is still refused, allow your terminal under System Settings, Privacy & Security, Full Disk Access.",
            path.display()
        ))
    } else {
        error.into()
    }
}

pub(crate) struct Input {
    file: File,
    sector: u32,
    size: u64,
    /// A disk device: whole-sector reads only.
    device: bool,
    scratch: Mutex<Scratch>,
}

impl ReadOnlyInput for Input {
    type Identity = Metadata;

    fn open(path: &Path, expected: &Metadata) -> Result<(Self, u64)> {
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|e| open_error(path, e))?;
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
        let kind = actual.file_type();
        let device = kind.is_char_device() || kind.is_block_device();
        let (sector, size) = if device {
            let (sector, count) = geometry(&file)?;
            let size = count
                .checked_mul(u64::from(sector))
                .ok_or_else(|| Error::Invalid("device size overflows".into()))?;
            (sector, size)
        } else {
            (512, file.seek(SeekFrom::End(0))?)
        };
        Ok((
            Self {
                file,
                sector,
                size,
                device,
                scratch: Mutex::new(Scratch::default()),
            },
            size,
        ))
    }

    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        if !self.device {
            return self.file.read_exact_at(buf, offset);
        }
        let mut scratch = self
            .scratch
            .lock()
            .map_err(|_| io::Error::other("read buffer lock poisoned"))?;
        aligned::read(
            self.sector,
            self.size,
            &mut scratch,
            offset,
            buf,
            |piece, at| self.file.read_exact_at(piece, at),
        )
    }

    fn sector_size(&self) -> u32 {
        self.sector
    }

    fn fault(&self, error: &io::Error) -> Fault {
        match error.raw_os_error() {
            // "Device not configured" is what a pulled disk answers.
            Some(libc::ENXIO | libc::ENODEV) => Fault::Gone,
            // A pulled disk can answer EIO as well. The reader asks `present`.
            Some(libc::EIO) => Fault::Media,
            // Observed on macOS 27: while a disk goes away, reads through an open
            // descriptor fail with EBUSY for about three milliseconds, then with ENXIO.
            // This is never the EBUSY of `open`, which means that someone else holds the
            // disk: that one is reported before there is an `Input`.
            Some(libc::EBUSY) => Fault::Unsettled,
            _ => Fault::Other,
        }
    }

    fn is_device(&self) -> bool {
        self.device
    }

    fn present(&self) -> bool {
        if !self.device {
            return true; // An image file always is.
        }
        // Only a read tells. For as long as this descriptor is open, macOS keeps
        // answering questions about the size of a disk that is gone, and keeps listing
        // it in the I/O Registry. A first sector that is merely unreadable is an answer
        // from a disk that is there.
        match self.read_exact_at(&mut [0u8; 1], 0) {
            Ok(()) => true,
            Err(e) => !matches!(self.fault(&e), Fault::Gone | Fault::Unsettled),
        }
    }
}
