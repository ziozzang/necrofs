use super::platform::{Input, ReadOnlyInput, is_media_error};
use crate::error::{Error, Result};
use serde::Serialize;
use std::{io, path::Path};

const CHUNK: usize = 1024 * 1024;
const SECTOR: usize = 512;

#[derive(Debug, Serialize)]
pub(crate) struct BadRange {
    pub offset: u64,
    pub length: u64,
}

pub(crate) struct BlockReader {
    file: Input,
    pub(crate) length: u64,
    pub(crate) bad_ranges: Vec<BadRange>,
}

impl BlockReader {
    /// Open the previously identified evidence read-only and reject a changed identity.
    pub(crate) fn open(path: &Path, expected: &<Input as ReadOnlyInput>::Identity) -> Result<Self> {
        let (file, length) = Input::open(path, expected)?;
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
        Err(e) if is_media_error(&e) => {
            let mut pos = offset;
            let mut rest = buf;
            while !rest.is_empty() {
                let count = rest.len().min(SECTOR - (pos % SECTOR as u64) as usize);
                let (sector, next) = rest.split_at_mut(count);
                match read(sector, pos) {
                    Err(e) if is_media_error(&e) => {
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

impl BlockReader {
    /// Read through a shared reference without the bad-sector fallback of `read`.
    ///
    /// Used to look at partition tables and signatures, where an unreadable sector
    /// simply means "nothing recognized here". Fails on a range past the end or on
    /// any read error, and records nothing.
    pub(crate) fn read_shared(&self, offset: u64, out: &mut [u8]) -> Result<()> {
        let end = offset
            .checked_add(out.len() as u64)
            .ok_or_else(|| Error::Invalid("read offset overflow".into()))?;
        if end > self.length {
            return Err(Error::Invalid("read beyond source length".into()));
        }
        self.file.read_exact_at(out, offset)?;
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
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
