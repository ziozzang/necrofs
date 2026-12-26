//! Whole-sector reads for raw disk devices.
//!
//! macOS character devices (`/dev/rdiskN`) and Windows physical drives accept a read
//! only when its offset and length are multiples of the sector size, and unbuffered
//! Windows handles also want the memory aligned. The recovery code asks for arbitrary
//! byte ranges, so the range is widened to whole sectors, read into an aligned scratch
//! buffer and the wanted bytes are copied out.
// Linux block devices take any byte range, so nothing calls this there.
#![cfg_attr(target_os = "linux", allow(dead_code))]
use std::io;

/// Largest single raw read. A multiple of every supported sector size.
pub(crate) const PIECE: usize = 1 << 20;
/// Memory alignment that satisfies both 512-byte and 4096-byte sector devices.
const ALIGN: usize = 4096;

/// Scratch memory whose usable part starts on an `ALIGN` boundary.
#[derive(Default)]
pub(crate) struct Scratch(Vec<u8>);

impl Scratch {
    fn aligned(&mut self, len: usize) -> io::Result<&mut [u8]> {
        if self.0.len() < len + ALIGN {
            self.0.resize(len + ALIGN, 0);
        }
        let skew = self.0.as_ptr().align_offset(ALIGN);
        skew.checked_add(len)
            .and_then(|end| self.0.get_mut(skew..end))
            .ok_or_else(|| io::Error::other("cannot align the read buffer"))
    }
}

/// Fill `out` from byte `offset` using only sector-aligned calls to `raw`.
///
/// `raw(buffer, at)` must fill the whole buffer from device byte `at`. `size` is the
/// device length. Fails with `UnexpectedEof` when the range leaves the device and
/// passes on any error from `raw`.
pub(crate) fn read(
    sector: u32,
    size: u64,
    scratch: &mut Scratch,
    offset: u64,
    out: &mut [u8],
    mut raw: impl FnMut(&mut [u8], u64) -> io::Result<()>,
) -> io::Result<()> {
    let eof = || io::Error::new(io::ErrorKind::UnexpectedEof, "read beyond the device");
    let sector = u64::from(sector.max(1));
    let end = offset.checked_add(out.len() as u64).ok_or_else(eof)?;
    if end > size {
        return Err(eof());
    }
    let mut done = 0usize;
    while done < out.len() {
        let at = offset + done as u64;
        let first = at / sector * sector;
        // Whole sectors covering the rest of the request, capped at one piece.
        let last = end
            .checked_next_multiple_of(sector)
            .ok_or_else(eof)?
            .min(first + PIECE as u64);
        let len = (last - first) as usize;
        let piece = scratch.aligned(len)?;
        raw(piece, first)?;
        let skip = (at - first) as usize;
        let take = (len - skip).min(out.len() - done);
        let (Some(from), Some(to)) = (piece.get(skip..skip + take), out.get_mut(done..done + take))
        else {
            return Err(eof());
        };
        to.copy_from_slice(from);
        done += take;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 31 % 251) as u8).collect()
    }

    #[test]
    fn any_byte_range_is_served_by_whole_aligned_sectors() {
        for sector in [512u32, 4096] {
            let disk = device(3 * PIECE + 8192);
            let mut scratch = Scratch::default();
            for (offset, len) in [
                (0usize, 1usize),
                (1024, 1024),
                (511, 2),
                (4095, 4098),
                (PIECE - 7, 2 * PIECE + 19),
                (disk.len() - 5, 5),
                (0, disk.len()),
            ] {
                let mut out = vec![0u8; len];
                let mut calls = 0;
                read(
                    sector,
                    disk.len() as u64,
                    &mut scratch,
                    offset as u64,
                    &mut out,
                    |buffer, at| {
                        calls += 1;
                        let unit = sector as usize;
                        assert_eq!(at as usize % unit, 0, "offset is sector aligned");
                        assert_eq!(buffer.len() % unit, 0, "length is whole sectors");
                        assert!(buffer.len() <= PIECE);
                        assert_eq!(buffer.as_ptr().align_offset(ALIGN), 0, "memory is aligned");
                        buffer.copy_from_slice(&disk[at as usize..at as usize + buffer.len()]);
                        Ok(())
                    },
                )
                .unwrap();
                assert_eq!(out, disk[offset..offset + len], "{sector} {offset} {len}");
                assert!(calls <= len / PIECE + 2);
            }
        }
    }

    #[test]
    fn a_range_past_the_end_fails_before_reading() {
        let mut scratch = Scratch::default();
        let mut out = [0u8; 16];
        let error = read(512, 1024, &mut scratch, 1020, &mut out, |_, _| {
            panic!("must not read")
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        let error = read(
            512,
            u64::MAX,
            &mut scratch,
            u64::MAX - 3,
            &mut out,
            |_, _| Ok(()),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn a_device_error_is_passed_on() {
        let mut scratch = Scratch::default();
        let mut out = [0u8; 16];
        let error = read(512, 4096, &mut scratch, 0, &mut out, |_, _| {
            Err(io::Error::from(io::ErrorKind::NotConnected))
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotConnected);
    }
}
