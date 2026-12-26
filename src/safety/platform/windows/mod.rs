//! Windows: physical drives, volumes and the device manager.
//!
//! A disk is read through `\\.\PhysicalDriveN`, opened with read access only and
//! without the cache manager. Such a handle accepts only whole-sector reads at sector
//! offsets into sector-aligned memory. An Ext partition normally has no drive letter
//! and Windows does not know its filesystem, so the usual way in is the whole disk plus
//! a byte region. A drive letter or volume name is accepted too and is translated to
//! the disk it lies on and its offset there.
mod discovery;
pub(crate) mod guard;
pub(crate) mod output;
mod sys;
pub(crate) use super::no_image_export as image_export;
use super::{
    Fault, ReadOnlyInput,
    aligned::{self, Scratch},
};
use crate::error::{Error, Result};
pub(crate) use discovery::devices;
use std::{
    fs::{File, OpenOptions},
    io,
    os::windows::fs::{FileExt, OpenOptionsExt},
    path::Path,
    sync::Mutex,
};

/// What a resolved source must still be when it is opened for reading.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Identity {
    /// An image file: volume serial number and file index.
    File { volume: u32, index: u64 },
    /// A physical drive: its number and size in bytes.
    Disk { number: u32, size: u64 },
}

impl super::Identify for Identity {
    fn identify(&self, _path: &Path) -> Result<std::borrow::Cow<'_, Identity>> {
        Ok(std::borrow::Cow::Borrowed(self))
    }
}

/// File metadata alone does not identify a file on Windows, so the identity is read
/// from the file the path names now.
impl super::Identify for std::fs::Metadata {
    fn identify(&self, path: &Path) -> Result<std::borrow::Cow<'_, Identity>> {
        if !self.is_file() {
            return Err(Error::Invalid("expected a regular file".into()));
        }
        let (volume, index) = sys::file_identity(&File::open(path)?)?;
        Ok(std::borrow::Cow::Owned(Identity::File { volume, index }))
    }
}

/// Explain a permission failure in terms of what the person can do about it.
pub(super) fn open_error(path: &Path, error: io::Error) -> Error {
    if error.kind() == io::ErrorKind::PermissionDenied {
        Error::Invalid(format!(
            "cannot open {} for reading: access is denied. Reading a disk directly on Windows needs administrator rights: open the terminal with \"Run as administrator\" and run the same command again.",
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
    /// A physical drive: whole-sector reads only.
    device: bool,
    scratch: Mutex<Scratch>,
}

/// Read until the buffer is full. Windows may return fewer bytes than asked.
fn read_full(file: &File, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
    while !buf.is_empty() {
        let got = file.seek_read(buf, offset)?;
        if got == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the source ended early",
            ));
        }
        buf = buf.get_mut(got..).unwrap_or_default();
        offset += got as u64;
    }
    Ok(())
}

impl ReadOnlyInput for Input {
    type Identity = Identity;

    fn open(path: &Path, expected: &Identity) -> Result<(Self, u64)> {
        match expected {
            Identity::File { volume, index } => {
                let file = OpenOptions::new()
                    .read(true)
                    .share_mode(sys::SHARE_ALL)
                    .custom_flags(sys::FILE_FLAG_SEQUENTIAL_SCAN)
                    .open(path)
                    .map_err(|e| open_error(path, e))?;
                if sys::file_identity(&file)? != (*volume, *index) {
                    return Err(Error::Invalid("source changed during resolution".into()));
                }
                let size = file.metadata()?.len();
                Ok((
                    Self {
                        file,
                        sector: 512,
                        size,
                        device: false,
                        scratch: Mutex::new(Scratch::default()),
                    },
                    size,
                ))
            }
            Identity::Disk { number, size } => {
                // Read access only. Other handles may stay open: Windows itself keeps
                // the volumes of the disk open. Bypass the cache when the device allows.
                let open = |flags: u32| {
                    OpenOptions::new()
                        .read(true)
                        .share_mode(sys::SHARE_ALL)
                        .custom_flags(flags)
                        .open(path)
                };
                let file = open(sys::FILE_FLAG_NO_BUFFERING | sys::FILE_FLAG_SEQUENTIAL_SCAN)
                    .or_else(|first| {
                        if first.kind() == io::ErrorKind::InvalidInput {
                            open(0)
                        } else {
                            Err(first)
                        }
                    })
                    .map_err(|e| open_error(path, e))?;
                let (actual_size, sector) = sys::geometry(&file)?;
                if sys::device_number(&file)? != (*number, 0) || actual_size != *size {
                    return Err(Error::Invalid("source changed during resolution".into()));
                }
                Ok((
                    Self {
                        file,
                        sector,
                        size: actual_size,
                        device: true,
                        scratch: Mutex::new(Scratch::default()),
                    },
                    actual_size,
                ))
            }
        }
    }

    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        if !self.device {
            return read_full(&self.file, buf, offset);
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
            |piece, at| read_full(&self.file, piece, at),
        )
    }

    fn sector_size(&self) -> u32 {
        self.sector
    }

    fn fault(&self, error: &io::Error) -> Fault {
        classify(error.raw_os_error(), || {
            self.device && sys::geometry(&self.file).is_err()
        })
    }
}

/// Sort a Win32 error code into bad sector, device gone, or other. `absent` is asked
/// only for codes that both a bad sector and a pulled cable produce.
pub(super) fn classify(code: Option<i32>, absent: impl FnOnce() -> bool) -> Fault {
    match code {
        // ERROR_NOT_READY, ERROR_DEV_NOT_EXIST, ERROR_NO_SUCH_DEVICE, ERROR_MEDIA_CHANGED,
        // ERROR_NO_MEDIA_IN_DRIVE, ERROR_DEVICE_NOT_CONNECTED, ERROR_DEVICE_REMOVED.
        Some(21 | 55 | 433 | 1110 | 1112 | 1167 | 1617) => Fault::Gone,
        // ERROR_CRC, ERROR_SECTOR_NOT_FOUND, ERROR_READ_FAULT, ERROR_IO_DEVICE.
        Some(23 | 27 | 30 | 1117) => {
            if absent() {
                Fault::Gone
            } else {
                Fault::Media
            }
        }
        _ => Fault::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pulled_disk_and_a_bad_sector_are_different_faults() {
        for gone in [21, 55, 433, 1110, 1112, 1167, 1617] {
            assert_eq!(classify(Some(gone), || false), Fault::Gone, "{gone}");
        }
        for media in [23, 27, 30, 1117] {
            assert_eq!(classify(Some(media), || false), Fault::Media, "{media}");
            // The same code while the device no longer answers means it is gone.
            assert_eq!(classify(Some(media), || true), Fault::Gone, "{media}");
        }
        for other in [None, Some(5), Some(87)] {
            assert_eq!(classify(other, || true), Fault::Other);
        }
    }
}
