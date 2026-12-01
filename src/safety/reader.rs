use crate::error::{Error, Result};
use serde::Serialize;
use std::{
    fs::{File, Metadata, OpenOptions},
    io::{self, Seek, SeekFrom},
    os::unix::fs::{FileExt, FileTypeExt, MetadataExt, OpenOptionsExt},
    path::Path,
};

const CHUNK: usize = 1024 * 1024;
const SECTOR: usize = 512;

#[derive(Debug, Serialize)]
pub(crate) struct BadRange {
    pub offset: u64,
    pub length: u64,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub(crate) enum LoopBacking {
    Image(u64, u64),
    Device(u64),
}

pub(crate) struct BlockReader {
    file: File,
    pub(crate) length: u64,
    pub(crate) bad_ranges: Vec<BadRange>,
}

impl BlockReader {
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
        let file = Self::open_checked(path, &meta, 0)?;
        let mut info = std::mem::MaybeUninit::<loop_info64>::zeroed();
        // SAFETY: the read-only ioctl writes one UAPI loop_info64 into aligned storage.
        let rc = unsafe {
            libc::ioctl(
                file.as_raw_fd(),
                LOOP_GET_STATUS64.into(),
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
        let mut file = Self::open_checked(path, expected, libc::O_EXCL)
            .map_err(|e| Error::Output(format!("cannot claim block target for preflight: {e}")))?;
        Ok(file.seek(SeekFrom::End(0))?)
    }

    /// Open the previously identified evidence read-only and reject a changed identity.
    pub(crate) fn open(path: &Path, expected: &Metadata) -> Result<Self> {
        let mut file = Self::open_checked(path, expected, 0)?;
        let length = file.seek(SeekFrom::End(0))?;
        Ok(Self {
            file,
            length,
            bad_ranges: Vec::new(),
        })
    }

    /// Read bounded chunks. Recover readable sectors around EIO and record missing bytes.
    pub(crate) fn read(&mut self, offset: u64, out: &mut [u8]) -> Result<()> {
        let end = offset
            .checked_add(out.len() as u64)
            .ok_or_else(|| Error::Invalid("read offset overflow".into()))?;
        if end > self.length {
            return Err(Error::Invalid("read beyond source length".into()));
        }
        let mut pos = offset;
        for chunk in out.chunks_mut(CHUNK) {
            read_with_fallback(
                &mut |buf, at| self.file.read_exact_at(buf, at),
                pos,
                chunk,
                &mut self.bad_ranges,
            )?;
            pos += chunk.len() as u64; // Bounded by the checked end above.
        }
        Ok(())
    }
}

fn read_with_fallback(
    read: &mut impl FnMut(&mut [u8], u64) -> io::Result<()>,
    offset: u64,
    buf: &mut [u8],
    bad: &mut Vec<BadRange>,
) -> io::Result<()> {
    match read(buf, offset) {
        Err(e) if e.raw_os_error() == Some(libc::EIO) => {
            let mut pos = offset;
            let mut rest = buf;
            while !rest.is_empty() {
                let count = rest.len().min(SECTOR - (pos % SECTOR as u64) as usize);
                let (sector, next) = rest.split_at_mut(count);
                match read(sector, pos) {
                    Err(e) if e.raw_os_error() == Some(libc::EIO) => {
                        sector.fill(0);
                        bad.push(BadRange {
                            offset: pos,
                            length: count as u64,
                        });
                    }
                    result => result?,
                }
                pos += count as u64;
                rest = next;
            }
            Ok(())
        }
        result => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn isolates_unaligned_bad_sector_without_losing_neighbors() -> io::Result<()> {
        let mut buf = [0; 1024];
        let mut bad = Vec::new();
        read_with_fallback(
            &mut |bytes, off| {
                if off < 1024 && off + bytes.len() as u64 > 512 {
                    return Err(io::Error::from_raw_os_error(libc::EIO));
                }
                bytes.fill(7);
                Ok(())
            },
            128,
            &mut buf,
            &mut bad,
        )?;
        assert!(buf[..384].iter().all(|b| *b == 7));
        assert!(buf[384..896].iter().all(|b| *b == 0));
        assert!(buf[896..].iter().all(|b| *b == 7));
        assert_eq!((bad.len(), bad[0].offset, bad[0].length), (1, 512, 512));
        Ok(())
    }
}
