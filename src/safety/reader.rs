use super::platform::{Fault, Identify, Input, ReadOnlyInput};
use crate::disk::remote::RemoteReader;
use crate::error::{Error, Result};
use serde::Serialize;
use std::{
    io,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
};

/// Underlying random-access read-only source: either a local OS handle or a remote HTTP/HTTPS range reader.
pub(crate) enum Backing {
    Local(Input),
    Remote(RemoteReader),
}

impl Backing {
    pub(crate) fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        match self {
            Self::Local(file) => file.read_exact_at(buf, offset),
            Self::Remote(remote) => remote.read_exact_at(buf, offset),
        }
    }

    pub(crate) fn sector_size(&self) -> u32 {
        match self {
            Self::Local(file) => file.sector_size(),
            Self::Remote(_) => SECTOR as u32,
        }
    }

    pub(crate) fn fault(&self, error: &io::Error) -> Fault {
        match self {
            Self::Local(file) => file.fault(error),
            Self::Remote(_) => Fault::Other,
        }
    }

    pub(crate) fn is_device(&self) -> bool {
        match self {
            Self::Local(file) => file.is_device(),
            Self::Remote(_) => false,
        }
    }

    pub(crate) fn is_remote(&self) -> bool {
        matches!(self, Self::Remote(_))
    }

    pub(crate) fn present(&self) -> bool {
        match self {
            Self::Local(file) => file.present(),
            Self::Remote(_) => true,
        }
    }
}

/// Largest single read. Callers choose their own size up to this.
pub(crate) const CHUNK: usize = 8 * 1024 * 1024;
const SECTOR: usize = 512;
/// Times one unreadable sector is read again before it is recorded.
const RETRIES: u32 = 2;

/// Unreadable sector interval recorded by [`BlockReader`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BadRange {
    pub offset: u64,
    pub length: u64,
}

/// Backing storage for [`BlockReader`]: raw/container source (local or remote) or transparent volume/decryption layer.
enum ReaderBacking {
    Raw {
        file: Backing,
        container: Option<Box<crate::disk::container::Container>>,
    },
    Volume(Box<crate::disk::volmgr::VolumeLayer>),
}

/// Reads one byte range of the source. Offsets are relative to the range and never leave it.
pub struct BlockReader {
    backing: ReaderBacking,
    overlay: Option<Arc<crate::overlay::OverlayReader>>,
    /// First byte of the selected region within the opened source. Zero for the whole source.
    base: u64,
    /// Size of the whole opened source (virtual size for containers/volumes), whatever part of it is selected.
    total: u64,
    /// Underlying un-overlaid total length (used to zero-fill reads past the base when an overlay grows an image).
    raw_total: u64,
    pub(crate) length: u64,
    pub(crate) bad_ranges: Vec<BadRange>,
    /// Optional shared byte counter incremented on reads for live throughput telemetry.
    read_counter: Option<Arc<AtomicU64>>,
    /// Optional shared byte offset updated on reads for live block-position telemetry.
    offset_counter: Option<Arc<AtomicU64>>,
}

impl BlockReader {
    /// Open a disk, partition, raw image, or supported container strictly read-only.
    pub fn open_path(path: impl AsRef<Path>) -> Result<Self> {
        crate::disk::Selection::open_all(path.as_ref()).map(|(_, reader)| reader)
    }

    /// Open a selected partition or byte slice of a disk/image strictly read-only.
    pub fn open_path_region(
        path: impl AsRef<Path>,
        partition: Option<u32>,
        offset: Option<u64>,
        length: Option<u64>,
    ) -> Result<Self> {
        crate::disk::Selection {
            partition,
            offset,
            length,
            overlay: None,
            unlock: Default::default(),
            http_headers: Vec::new(),
            http_token_file: None,
        }
        .open(path.as_ref())
        .map(|(_, reader)| reader)
    }

    /// Attach (or detach) an atomic byte counter updated as bytes are read from the source.
    pub(crate) fn set_read_counter(&mut self, counter: Option<Arc<AtomicU64>>) {
        self.read_counter = counter;
    }

    /// Attach (or detach) an atomic offset counter updated to the end of each read range.
    pub(crate) fn set_offset_counter(&mut self, counter: Option<Arc<AtomicU64>>) {
        self.offset_counter = counter;
    }

    #[inline]
    fn note_read(&self, end_offset: u64, bytes: usize) {
        if let Some(counter) = &self.read_counter {
            counter.fetch_add(bytes as u64, Relaxed);
        }
        if let Some(offset) = &self.offset_counter {
            offset.store(end_offset, Relaxed);
        }
    }

    /// Readable length in bytes of the current view.
    pub fn size(&self) -> u64 {
        self.length
    }

    /// Fill `out` starting at `offset` relative to the current view without mutating the source.
    pub fn read_at(&self, offset: u64, out: &mut [u8]) -> Result<()> {
        self.read_shared(offset, out)
    }

    /// Unreadable sector ranges recorded during reads.
    pub fn bad_ranges(&self) -> &[BadRange] {
        &self.bad_ranges
    }

    /// Report whether unreadable sectors reduce trust in everything that was read.
    pub fn impaired(&self) -> bool {
        !self.bad_ranges.is_empty()
    }

    /// Open the previously identified evidence read-only and reject a changed identity.
    /// Regular files whose magic bytes match a supported virtual disk container are exposed
    /// transparently as their linear virtual block stream.
    pub(crate) fn open(path: &Path, expected: &impl Identify) -> Result<Self> {
        let (local, raw_length) = Input::open(path, expected.identify(path)?.as_ref())?;
        let file = Backing::Local(local);
        let container = if !file.is_device() {
            crate::disk::container::detect(path, &file, raw_length)?.map(Box::new)
        } else {
            None
        };
        let total = container.as_ref().map_or(raw_length, |c| c.virtual_size());
        Ok(Self {
            backing: ReaderBacking::Raw { file, container },
            overlay: None,
            base: 0,
            total,
            raw_total: total,
            length: total,
            bad_ranges: Vec::new(),
            read_counter: None,
            offset_counter: None,
        })
    }

    /// Open a remote HTTP/HTTPS URL strictly read-only via byte-range requests and LRU caching.
    /// Supported virtual/forensic containers are detected transparently from magic bytes.
    pub(crate) fn open_remote_with_headers(
        url: &str,
        headers: &[crate::disk::remote::SecretHeader],
    ) -> Result<Self> {
        let remote = RemoteReader::open_with_headers(url, headers)?;
        let raw_length = remote.size();
        let file = Backing::Remote(remote);
        let container =
            crate::disk::container::detect(Path::new(url), &file, raw_length)?.map(Box::new);
        let total = container.as_ref().map_or(raw_length, |c| c.virtual_size());
        Ok(Self {
            backing: ReaderBacking::Raw { file, container },
            overlay: None,
            base: 0,
            total,
            raw_total: total,
            length: total,
            bad_ranges: Vec::new(),
            read_counter: None,
            offset_counter: None,
        })
    }

    /// Open a previously identified file or device strictly as raw bytes, without container
    /// detection or recursion (used for VMDK flat extents and post-write verification).
    pub(crate) fn open_raw(path: &Path, expected: &impl Identify) -> Result<Self> {
        let (local, length) = Input::open(path, expected.identify(path)?.as_ref())?;
        Ok(Self {
            backing: ReaderBacking::Raw {
                file: Backing::Local(local),
                container: None,
            },
            overlay: None,
            base: 0,
            total: length,
            raw_total: length,
            length,
            bad_ranges: Vec::new(),
            read_counter: None,
            offset_counter: None,
        })
    }

    /// Wrap a read-only volume assembly or decryption layer as a linear `BlockReader`.
    pub(crate) fn from_layer(layer: crate::disk::volmgr::VolumeLayer) -> Self {
        let total = layer.virtual_size();
        Self {
            backing: ReaderBacking::Volume(Box::new(layer)),
            overlay: None,
            base: 0,
            total,
            raw_total: total,
            length: total,
            bad_ranges: Vec::new(),
            read_counter: None,
            offset_counter: None,
        }
    }

    /// Attach a verified read-only `NFOVL001` overlay to this un-narrowed reader so all
    /// subsequent reads transparently observe the overlaid bytes without mutating the source.
    pub(crate) fn attach_overlay(&mut self, overlay_path: &Path) -> Result<()> {
        if self.base != 0 || self.length != self.total {
            return Err(Error::Invalid(
                "overlay must be attached before narrowing the reader to a region".into(),
            ));
        }
        let overlay = crate::overlay::OverlayReader::open(overlay_path)?;
        overlay.verify_source(self)?;
        let virt = overlay.virtual_size().max(self.raw_total);
        self.total = virt;
        self.length = virt;
        self.overlay = Some(Arc::new(overlay));
        Ok(())
    }

    /// True when this reader fetches byte ranges over HTTP/HTTPS.
    pub fn is_remote(&self) -> bool {
        match &self.backing {
            ReaderBacking::Raw { file, .. } => file.is_remote(),
            ReaderBacking::Volume(v) => v.primary_reader().is_remote(),
        }
    }

    /// Format name when the opened source is a virtual disk container (e.g. `"qcow2-v3"`).
    pub fn container_format(&self) -> Option<&'static str> {
        match &self.backing {
            ReaderBacking::Raw { container, .. } => container.as_ref().map(|c| c.format()),
            ReaderBacking::Volume(v) => v.primary_reader().container_format(),
        }
    }

    /// Format name when a volume-manager or decryption layer is active (e.g. `"luks2"`).
    pub fn volume_format(&self) -> Option<&'static str> {
        match &self.backing {
            ReaderBacking::Raw { .. } => None,
            ReaderBacking::Volume(v) => Some(v.format()),
        }
    }

    /// Non-fatal warnings recorded when parsing a virtual disk container or volume layer header.
    pub fn container_warnings(&self) -> &[String] {
        match &self.backing {
            ReaderBacking::Raw { container, .. } => {
                container.as_ref().map_or(&[], |c| c.warnings())
            }
            ReaderBacking::Volume(v) => {
                if !v.warnings().is_empty() {
                    v.warnings()
                } else {
                    v.primary_reader().container_warnings()
                }
            }
        }
    }

    /// Forensic acquisition metadata and stored digests for E01 and AFF4 containers.
    pub(crate) fn container_info(&self) -> Option<&crate::disk::container::ContainerInfo> {
        match &self.backing {
            ReaderBacking::Raw { container, .. } => container.as_ref().and_then(|c| c.info()),
            ReaderBacking::Volume(v) => v.primary_reader().container_info(),
        }
    }

    /// Logical sector size of the opened source in bytes.
    pub fn sector_size(&self) -> u32 {
        match &self.backing {
            ReaderBacking::Raw { file, .. } => file.sector_size(),
            ReaderBacking::Volume(v) => v.primary_reader().sector_size(),
        }
    }

    /// Size in bytes of the whole opened source, not of the selected part.
    pub(crate) fn source_length(&self) -> u64 {
        self.total
    }

    /// First byte of the current view within the opened source.
    pub(crate) fn base(&self) -> u64 {
        self.base
    }

    /// Restrict every later read to `len` bytes starting at `start` of the current view.
    ///
    /// Offsets passed to `read`, and offsets recorded in `bad_ranges`, are then counted
    /// from `start`. Bytes outside the range are never read. Fails when the range is
    /// empty or does not lie inside the source.
    pub fn narrow(&mut self, start: u64, len: u64) -> Result<()> {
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

    /// Read bounded chunks. A failed chunk is read again sector by sector, each sector a
    /// fixed number of times. Bytes that stay unreadable are zero-filled and recorded.
    /// If the device itself has gone away, nothing is recorded and the read fails with
    /// `Error::Gone` so the caller stops where it is.
    pub(crate) fn read(&mut self, offset: u64, out: &mut [u8]) -> Result<()> {
        let end = offset
            .checked_add(out.len() as u64)
            .ok_or_else(|| Error::Invalid("read offset overflow".into()))?;
        if end > self.length {
            return Err(Error::Invalid("read beyond source length".into()));
        }
        let mut pos = offset;
        // `end` was checked against the region, and the region against the source.
        let base = self.base;
        if let Some(overlay) = self.overlay.clone() {
            let raw_total = self.raw_total;
            for chunk in out.chunks_mut(CHUNK) {
                let mut bad_ranges = std::mem::take(&mut self.bad_ranges);
                let res = overlay.read_overlay_at(base + pos, raw_total, chunk, |at, buf| {
                    self.read_backing_at(at, buf, &mut bad_ranges)
                });
                self.bad_ranges = bad_ranges;
                res?;
                pos += chunk.len() as u64;
                self.note_read(pos, chunk.len());
            }
            return Ok(());
        }
        let mut bad_ranges = std::mem::take(&mut self.bad_ranges);
        let res = (|| -> Result<()> {
            for chunk in out.chunks_mut(CHUNK) {
                self.read_backing_at(base + pos, chunk, &mut bad_ranges)?;
                pos += chunk.len() as u64; // Bounded by the checked end above.
                self.note_read(pos, chunk.len());
            }
            Ok(())
        })();
        self.bad_ranges = bad_ranges;
        res
    }

    fn read_backing_at(
        &self,
        abs_offset: u64,
        out: &mut [u8],
        bad_ranges: &mut Vec<BadRange>,
    ) -> Result<()> {
        match &self.backing {
            ReaderBacking::Raw { file, container } => {
                let container = container.as_deref();
                if let Some(container) = container {
                    container.read_at(file, abs_offset, out).map_err(|e| {
                        if file.fault(&e) == Fault::Gone || !file.present() {
                            gone(abs_offset, &e)
                        } else {
                            e.into()
                        }
                    })
                } else {
                    read_with_fallback(
                        &mut |buf, at| file.read_exact_at(buf, at),
                        &|e| file.fault(e),
                        &|| file.present(),
                        abs_offset,
                        out,
                        bad_ranges,
                    )
                }
            }
            ReaderBacking::Volume(layer) => layer.read_at(abs_offset, out),
        }
    }

    /// Read through a shared reference without the bad-sector fallback of `read`.
    ///
    /// Used to look at partition tables and signatures, where an unreadable sector
    /// simply means "nothing recognized here". Fails on a range past the end or on
    /// any read error, and records nothing. A device that has gone away is reported
    /// as `Error::Gone`.
    pub(crate) fn read_shared(&self, offset: u64, out: &mut [u8]) -> Result<()> {
        let end = offset
            .checked_add(out.len() as u64)
            .ok_or_else(|| Error::Invalid("read offset overflow".into()))?;
        if end > self.length {
            return Err(Error::Invalid("read beyond source length".into()));
        }
        let abs = self.base + offset;
        let result = if let Some(overlay) = &self.overlay {
            overlay.read_overlay_at(abs, self.raw_total, out, |at, buf| {
                self.read_shared_raw(at, buf)
            })
        } else {
            self.read_shared_raw(abs, out)
        };
        if result.is_ok() {
            self.note_read(end, out.len());
        }
        result
    }

    /// Read directly from the un-overlaid backing source at whole-source byte `abs_offset`.
    pub(crate) fn read_shared_raw(&self, abs_offset: u64, out: &mut [u8]) -> Result<()> {
        let end = abs_offset
            .checked_add(out.len() as u64)
            .ok_or_else(|| Error::Invalid("read offset overflow".into()))?;
        if end > self.raw_total {
            return Err(Error::Invalid("read beyond source length".into()));
        }
        match &self.backing {
            ReaderBacking::Raw { file, container } => {
                let container = container.as_deref();
                settled(&|e: &io::Error| file.fault(e), || match container {
                    Some(c) => c.read_at(file, abs_offset, out),
                    None => file.read_exact_at(out, abs_offset),
                })
                .map_err(|e| {
                    if file.fault(&e) == Fault::Gone || !file.present() {
                        gone(abs_offset, &e)
                    } else {
                        e.into()
                    }
                })
            }
            ReaderBacking::Volume(layer) => layer.read_at(abs_offset, out),
        }
    }
}

fn gone(at: u64, error: &io::Error) -> Error {
    Error::Gone(format!("read at byte {at} failed: {error}"))
}

/// Chooses the size of sequential reads from the speed actually observed.
/// Sizes stay between `MIN` and `MAX`, so memory use is bounded whatever the device does.
pub(crate) struct Pace {
    size: usize,
    /// Bytes per second seen at the current size and at the size below it.
    current: (u64, u32),
    below: Option<u64>,
    settled: bool,
}

impl Default for Pace {
    fn default() -> Self {
        Self {
            size: 1 << 20,
            current: (0, 0),
            below: None,
            settled: false,
        }
    }
}

impl Pace {
    pub(crate) const MIN: usize = 256 << 10;
    pub(crate) const MAX: usize = 4 << 20;
    const SAMPLES: u32 = 4;

    /// Size of the next read in bytes.
    pub(crate) fn size(&self) -> usize {
        self.size
    }

    /// Record one read of `bytes` that took `elapsed`. `damaged` reads fall back to small steps.
    pub(crate) fn observe(&mut self, bytes: usize, elapsed: std::time::Duration, damaged: bool) {
        if damaged {
            *self = Self {
                size: Self::MIN,
                ..Self::default()
            };
            return;
        }
        if bytes != self.size || self.settled {
            return;
        }
        let micros = elapsed.as_micros().max(1) as u64;
        let rate = (bytes as u64).saturating_mul(1_000_000) / micros;
        self.current = (self.current.0.saturating_add(rate), self.current.1 + 1);
        if self.current.1 < Self::SAMPLES {
            return;
        }
        let average = self.current.0 / u64::from(Self::SAMPLES);
        match self.below {
            // Larger reads were no faster: go back and stay there.
            Some(below) if average.saturating_mul(100) < below.saturating_mul(105) => {
                self.size /= 2;
                self.settled = true;
            }
            _ if self.size < Self::MAX => {
                self.below = Some(average);
                self.size *= 2;
            }
            _ => self.settled = true,
        }
        self.current = (0, 0);
    }
}

/// How long an open device may keep refusing before its refusal is taken for the answer.
const SETTLE_STEP: std::time::Duration = std::time::Duration::from_millis(20);
const SETTLE_TRIES: u32 = 100;

/// Repeat a read while the device only says "not now", for two seconds at most. Whatever
/// it says after that is returned: the bytes, an error of another kind, or the refusal.
fn settled(
    fault: &impl Fn(&io::Error) -> Fault,
    mut read: impl FnMut() -> io::Result<()>,
) -> io::Result<()> {
    let mut tries = 0;
    loop {
        match read() {
            Err(e) if tries < SETTLE_TRIES && fault(&e) == Fault::Unsettled => {
                tries += 1;
                std::thread::sleep(SETTLE_STEP);
            }
            answer => return answer,
        }
    }
}

/// A bad sector is zero-filled and recorded. A device that is gone is not: filling the
/// rest of the disk with zeros would turn an unplugged cable into fake file contents.
/// `fault` sorts the error code. `present` asks the device itself, because an unplugged
/// disk can answer with the same code as a bad sector.
fn read_with_fallback(
    read: &mut impl FnMut(&mut [u8], u64) -> io::Result<()>,
    fault: &impl Fn(&io::Error) -> Fault,
    present: &impl Fn() -> bool,
    offset: u64,
    buf: &mut [u8],
    bad: &mut Vec<BadRange>,
) -> Result<()> {
    let mut read = |buf: &mut [u8], at: u64| settled(fault, || read(buf, at));
    // Absence wins over whatever the error code says.
    let judge = |e: &io::Error| match fault(e) {
        Fault::Gone => Fault::Gone,
        _ if !present() => Fault::Gone,
        kind => kind,
    };
    let first = match read(buf, offset) {
        Ok(()) => return Ok(()),
        Err(e) => e,
    };
    match judge(&first) {
        Fault::Gone => return Err(gone(offset, &first)),
        // Still refusing after two seconds, by a disk that is there: say what it said.
        Fault::Other | Fault::Unsettled => return Err(first.into()),
        Fault::Media => {}
    }
    let mut found = Vec::new();
    let mut pos = offset;
    let mut rest = buf;
    while !rest.is_empty() {
        let count = rest.len().min(SECTOR - (pos % SECTOR as u64) as usize);
        let (sector, next) = rest.split_at_mut(count);
        let mut attempts = 0;
        while let Err(e) = read(sector, pos) {
            match judge(&e) {
                // An unplugged device fails every read. Do not call that a bad sector.
                Fault::Gone => return Err(gone(pos, &e)),
                Fault::Other | Fault::Unsettled => return Err(e.into()),
                Fault::Media => {}
            }
            attempts += 1;
            if attempts > RETRIES {
                sector.fill(0);
                found.push(BadRange {
                    offset: pos,
                    length: count as u64,
                });
                break;
            }
        }
        pos += count as u64;
        rest = next;
    }
    if !found.is_empty() && !present() {
        return Err(gone(offset, &first));
    }
    // Neighbouring unreadable sectors are one range.
    for range in found {
        match bad.last_mut() {
            Some(last) if last.offset + last.length == range.offset => last.length += range.length,
            _ => bad.push(range),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failing(kind: Fault) -> impl Fn(&io::Error) -> Fault {
        move |_| kind
    }

    #[test]
    fn narrowed_reads_stay_inside_the_selected_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("disk.img");
        let mut bytes = vec![b'x'; 4096];
        bytes[1024..3072].fill(b'p');
        std::fs::write(&path, &bytes).unwrap();
        let meta = path.metadata().unwrap();
        let open = |start, len: Option<u64>| -> Result<BlockReader> {
            let mut reader = BlockReader::open(&path, &meta)?;
            let len = len.unwrap_or(reader.length.saturating_sub(start));
            reader.narrow(start, len)?;
            Ok(reader)
        };
        let mut reader = open(1024, Some(2048)).unwrap();
        assert_eq!((reader.base(), reader.length), (1024, 2048));
        let mut all = vec![0; 2048];
        reader.read(0, &mut all).unwrap();
        assert!(all.iter().all(|b| *b == b'p'));
        // One byte past the range is refused even though the disk continues.
        let mut one = [0];
        assert!(reader.read(2048, &mut one).is_err());
        assert!(reader.read(2047, &mut [0; 2]).is_err());
        assert!(reader.read(u64::MAX, &mut one).is_err());
        assert!(reader.read_shared(2048, &mut one).is_err());
        // Narrowing again counts from the current view and can only shrink it.
        reader.narrow(1024, 1024).unwrap();
        assert_eq!((reader.base(), reader.length), (2048, 1024));
        assert!(reader.narrow(0, 1025).is_err());
        assert_eq!(open(1024, None).unwrap().length, 3072);
        for (start, len) in [
            (4096, None),
            (0, Some(0)),
            (1024, Some(3073)),
            (5000, Some(1)),
            (u64::MAX, Some(2)),
        ] {
            assert!(open(start, len).is_err(), "{start} {len:?}");
        }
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
            &|| true,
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
            &|| true,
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
            &|| true,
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
            &|| true,
            0,
            &mut buf,
            &mut bad,
        );
        assert!(matches!(result, Err(Error::Io(_))));
        assert_eq!(buf, [9u8; 16]);
        // The error code says "other", but the device no longer answers: it is gone.
        let result = read_with_fallback(
            &mut |_, _| Err(io::Error::other("denied")),
            &failing(Fault::Other),
            &|| false,
            0,
            &mut buf,
            &mut bad,
        );
        assert!(matches!(result, Err(Error::Gone(_))));
    }

    /// A device that fails, recovers, stalls or disappears on request. Its error code
    /// always looks like a bad sector, so only asking the device tells the two apart.
    struct Flaky {
        bad: std::ops::Range<u64>,
        heals_after: u32,
        gone_after: Option<u32>,
        calls: std::cell::Cell<u32>,
        failures: std::cell::Cell<u32>,
        delay: std::time::Duration,
    }

    impl Flaky {
        fn read(&self, bytes: &mut [u8], off: u64) -> io::Result<()> {
            self.calls.set(self.calls.get() + 1);
            std::thread::sleep(self.delay);
            if self.gone() {
                return Err(io::Error::other("i/o error"));
            }
            if off < self.bad.end && off + bytes.len() as u64 > self.bad.start {
                self.failures.set(self.failures.get() + 1);
                if self.failures.get() <= self.heals_after {
                    return Err(io::Error::other("i/o error"));
                }
            }
            bytes.fill(9);
            Ok(())
        }
        fn gone(&self) -> bool {
            self.gone_after.is_some_and(|n| self.calls.get() > n)
        }
        fn run(&self, len: usize) -> (Result<()>, Vec<u8>, Vec<BadRange>) {
            let mut buf = vec![1; len];
            let mut bad = Vec::new();
            let result = read_with_fallback(
                &mut |bytes, off| self.read(bytes, off),
                &failing(Fault::Media),
                &|| !self.gone(),
                0,
                &mut buf,
                &mut bad,
            );
            (result, buf, bad)
        }
    }

    fn device(bad: std::ops::Range<u64>, heals_after: u32, gone_after: Option<u32>) -> Flaky {
        Flaky {
            bad,
            heals_after,
            gone_after,
            calls: Default::default(),
            failures: Default::default(),
            delay: std::time::Duration::ZERO,
        }
    }

    #[test]
    fn retries_a_bounded_number_of_times_and_merges_what_stays_unreadable() {
        // Two neighbouring sectors never read: one merged range, each tried RETRIES + 1 times.
        let dead = device(1024..2048, u32::MAX, None);
        let (result, buf, bad) = dead.run(4096);
        result.unwrap();
        assert_eq!(bad.len(), 1);
        assert_eq!((bad[0].offset, bad[0].length), (1024, 1024));
        assert!(buf[..1024].iter().all(|b| *b == 9) && buf[1024..2048].iter().all(|b| *b == 0));
        assert!(buf[2048..].iter().all(|b| *b == 9));
        assert_eq!(dead.calls.get(), 1 + 6 + 2 * (RETRIES + 1));
        // A sector that reads on the second try is not recorded at all.
        let weak = device(512..1024, 2, None);
        let (result, buf, bad) = weak.run(2048);
        result.unwrap();
        assert!(bad.is_empty() && buf.iter().all(|b| *b == 9));
        // A slow device changes nothing but the time taken.
        let mut slow = device(0..0, 0, None);
        slow.delay = std::time::Duration::from_millis(20);
        let (result, buf, bad) = slow.run(1024);
        result.unwrap();
        assert!(bad.is_empty() && buf.iter().all(|b| *b == 9));
    }

    #[test]
    fn an_unplugged_device_stops_the_read_and_is_not_a_bad_sector() {
        // The device disappears before, during and at the end of the sector-by-sector pass.
        for gone_after in [0, 1, 3, 6] {
            let unplugged = device(512..1024, u32::MAX, Some(gone_after));
            let (result, _, bad) = unplugged.run(2048);
            let error = result.unwrap_err();
            assert_eq!(error.key(), "SOURCE_GONE", "{gone_after}");
            assert_eq!(error.code(), 23);
            assert!(bad.is_empty(), "{gone_after}: {bad:?}");
            assert!(error.to_string().contains("Reconnect the same disk"));
        }
    }

    /// What macOS was seen to do: the open disk says "busy" for a moment while it goes away.
    #[test]
    fn a_device_that_refuses_for_a_moment_is_asked_again_until_it_answers() {
        // Error text stands in for the error number, so that this runs on every system.
        let sort = |e: &io::Error| match e.to_string().as_str() {
            "busy" => Fault::Unsettled,
            "no such device" => Fault::Gone,
            _ => Fault::Other,
        };
        let run = |answers: &[&'static str], there: bool| {
            let calls = std::cell::Cell::new(0);
            let mut buf = [1u8; 1024];
            let mut bad = Vec::new();
            let result = read_with_fallback(
                &mut |bytes, _| {
                    let answer = answers[calls.get().min(answers.len() - 1)];
                    calls.set(calls.get() + 1);
                    if answer == "ok" {
                        bytes.fill(9);
                        return Ok(());
                    }
                    Err(io::Error::other(answer))
                },
                &sort,
                &|| there,
                0,
                &mut buf,
                &mut bad,
            );
            assert!(bad.is_empty(), "a refusal is not a bad sector");
            (result, buf, calls.get())
        };
        // Busy, then gone: the disk was unplugged. Exit code 23, not a general failure.
        let (result, _, calls) = run(&["busy", "busy", "no such device"], true);
        assert_eq!(result.unwrap_err().code(), 23);
        assert_eq!(calls, 3);
        // Busy, then an answer: the bytes, as if nothing had happened.
        let (result, buf, _) = run(&["busy", "ok"], true);
        result.unwrap();
        assert!(buf.iter().all(|b| *b == 9));
        // Busy for good, by a disk that is there: the refusal itself, and not "unplugged".
        let (result, buf, calls) = run(&["busy"], true);
        let error = result.unwrap_err();
        assert_eq!((error.code(), error.to_string().as_str()), (1, "busy"));
        assert_eq!(calls as u32, SETTLE_TRIES + 1);
        assert!(buf.iter().all(|b| *b == 1), "nothing was filled in");
        // Busy for good, and the device itself is no longer there.
        assert_eq!(run(&["busy"], false).0.unwrap_err().code(), 23);
    }

    #[test]
    fn read_size_follows_the_measured_speed_within_its_limits() {
        let ms = std::time::Duration::from_millis;
        let mut pace = Pace::default();
        assert_eq!(pace.size(), 1 << 20);
        // Twice the bytes in less than twice the time: keep growing up to the limit.
        for _ in 0..40 {
            let size = pace.size();
            pace.observe(size, ms(10), false);
        }
        assert_eq!(pace.size(), Pace::MAX);
        // A bad sector drops to the smallest read; clean reads grow back.
        pace.observe(Pace::MAX, ms(500), true);
        assert_eq!(pace.size(), Pace::MIN);
        // A device that gets no faster with larger reads settles instead of growing.
        let mut flat = Pace::default();
        for _ in 0..40 {
            let size = flat.size();
            flat.observe(size, ms(if size > 1 << 20 { 400 } else { 10 }), false);
        }
        assert_eq!(flat.size(), 1 << 20);
        assert!((Pace::MIN..=Pace::MAX).contains(&flat.size()));
    }
}
