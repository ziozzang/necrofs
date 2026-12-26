use super::platform::{Fault, Identify, Input, ReadOnlyInput};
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
    /// First byte of the selected region within the opened source. Zero for the whole source.
    base: u64,
    pub(crate) length: u64,
    pub(crate) bad_ranges: Vec<BadRange>,
}

impl BlockReader {
    /// Open the previously identified evidence read-only and reject a changed identity.
    pub(crate) fn open(path: &Path, expected: &impl Identify) -> Result<Self> {
        let (file, length) = Input::open(path, expected.identify(path)?.as_ref())?;
        Ok(Self {
            file,
            base: 0,
            length,
            bad_ranges: Vec::new(),
        })
    }

    /// Logical sector size of the opened source in bytes.
    pub(crate) fn sector_size(&self) -> u32 {
        self.file.sector_size()
    }

    /// Restrict every later read to `len` bytes starting at `start` of the current view.
    ///
    /// Offsets passed to `read`, and offsets recorded in `bad_ranges`, are then counted
    /// from `start`. Fails when the range is empty or does not lie inside the source.
    pub(crate) fn narrow(&mut self, start: u64, len: u64) -> Result<()> {
        let end = start
            .checked_add(len)
            .ok_or_else(|| Error::Invalid("region end overflows".into()))?;
        if len == 0 || end > self.length {
            return Err(Error::Invalid(format!(
                "region of {len} bytes at byte {start} does not fit in the {}-byte source",
                self.length
            )));
        }
        // `end` fits in the source, so adding the previous base cannot leave the file.
        self.base = self
            .base
            .checked_add(start)
            .ok_or_else(|| Error::Invalid("region start overflows".into()))?;
        self.length = len;
        Ok(())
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
            // `end` was checked against the region, and the region against the source.
            let base = self.base;
            let file = &self.file;
            read_with_fallback(
                &mut |buf, at| file.read_exact_at(buf, base + at),
                &|e| file.fault(e),
                pos,
                chunk,
                &mut self.bad_ranges,
            )?;
            pos += chunk.len() as u64; // Bounded by the checked end above.
        }
        Ok(())
    }
}

/// A bad sector is zero-filled and recorded. A device that is gone is not: filling the
/// rest of the disk with zeros would turn an unplugged cable into fake file contents.
fn read_with_fallback(
    read: &mut impl FnMut(&mut [u8], u64) -> io::Result<()>,
    fault: &impl Fn(&io::Error) -> Fault,
    offset: u64,
    buf: &mut [u8],
    bad: &mut Vec<BadRange>,
) -> Result<()> {
    let gone = |e: io::Error| Error::Gone(e.to_string());
    match read(buf, offset) {
        Ok(()) => Ok(()),
        Err(e) => match fault(&e) {
            Fault::Other => Err(e.into()),
            Fault::Gone => Err(gone(e)),
            Fault::Media => {
                let mut pos = offset;
                let mut rest = buf;
                while !rest.is_empty() {
                    let count = rest.len().min(SECTOR - (pos % SECTOR as u64) as usize);
                    let (sector, next) = rest.split_at_mut(count);
                    if let Err(e) = read(sector, pos) {
                        match fault(&e) {
                            Fault::Media => {
                                sector.fill(0);
                                bad.push(BadRange {
                                    offset: pos,
                                    length: count as u64,
                                });
                            }
                            Fault::Gone => return Err(gone(e)),
                            Fault::Other => return Err(e.into()),
                        }
                    }
                    pos += count as u64;
                    rest = next;
                }
                Ok(())
            }
        },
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
        self.file
            .read_exact_at(out, self.base + offset)
            .map_err(|e| match self.file.fault(&e) {
                Fault::Gone => Error::Gone(e.to_string()),
                _ => e.into(),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failing(kind: Fault) -> impl Fn(&io::Error) -> Fault {
        move |_| kind
    }

    #[test]
    fn isolates_unaligned_bad_sector_without_losing_neighbors() -> Result<()> {
        let mut buf = [0; 1024];
        let mut bad = Vec::new();
        read_with_fallback(
            &mut |bytes, off| {
                if off < 1024 && off + bytes.len() as u64 > 512 {
                    return Err(io::Error::other("bad sector"));
                }
                bytes.fill(7);
                Ok(())
            },
            &failing(Fault::Media),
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

    #[test]
    fn an_unplugged_device_stops_the_read_instead_of_becoming_zeros() {
        let mut buf = [9u8; 2048];
        let mut bad = Vec::new();
        let result = read_with_fallback(
            &mut |_, _| Err(io::Error::other("no such device")),
            &failing(Fault::Gone),
            0,
            &mut buf,
            &mut bad,
        );
        assert!(matches!(result, Err(Error::Gone(_))));
        assert!(bad.is_empty());
        // Looks like a bad sector on the large read, turns out to be gone on the retry.
        let seen = std::cell::Cell::new(0);
        let mut buf = [9u8; 2048];
        let mut bad = Vec::new();
        let result = read_with_fallback(
            &mut |_, _| Err(io::Error::other("i/o error")),
            &|_| {
                seen.set(seen.get() + 1);
                if seen.get() == 1 {
                    Fault::Media
                } else {
                    Fault::Gone
                }
            },
            0,
            &mut buf,
            &mut bad,
        );
        assert!(matches!(result, Err(Error::Gone(_))));
        assert!(bad.is_empty(), "nothing may be recorded as a bad sector");
        // Any other error is passed on unchanged and nothing is zero-filled.
        let mut buf = [9u8; 16];
        let result = read_with_fallback(
            &mut |_, _| Err(io::Error::other("denied")),
            &failing(Fault::Other),
            0,
            &mut buf,
            &mut bad,
        );
        assert!(matches!(result, Err(Error::Io(_))));
        assert_eq!(buf, [9u8; 16]);
    }
}
