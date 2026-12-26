//! Decide on macOS whether a source is in use and whether an output path lies on it.
//!
//! macOS does not mount Ext filesystems itself, so a disk to recover is normally not
//! mounted at all. Other partitions of the same disk often are (an EFI or exFAT
//! partition, for example). The judgment is therefore made per byte range: a mounted
//! filesystem counts only when its partition overlaps the region being read. The
//! partition extents come from the I/O Registry and the mounts from `getfsstat`.
//! When a needed fact is missing, the answer is a refusal.
use super::iokit::{self, Media};
use crate::{
    error::{Error, Result},
    safety::platform::paths::{nearest_existing, overlaps, with_sidecars},
};
use std::{
    ffi::{CStr, CString, OsStr},
    fs::{self, Metadata},
    io,
    os::unix::{
        ffi::OsStrExt,
        fs::{FileTypeExt, MetadataExt},
    },
    path::{Path, PathBuf},
};

/// A mounted filesystem that lives on the source disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Mount {
    pub point: PathBuf,
    /// Bytes it occupies on the whole disk. `None` when the registry does not say.
    pub extent: Option<(u64, u64)>,
    pub writable: bool,
}

pub(crate) struct Source {
    pub(crate) kind: &'static str,
    pub(crate) path: PathBuf,
    pub(crate) metadata: Metadata,
    pub(crate) mounted_rw: bool,
    pub(crate) discard: Option<bool>,
    /// Device source: its disk number and its own extent on that disk.
    disk: Option<(i64, (u64, u64))>,
    mounts: Vec<Mount>,
    region: Option<(u64, u64)>,
}

/// Read the mount table: device name, mount point and whether it is read-only.
fn mount_table() -> io::Result<Vec<(String, PathBuf, bool)>> {
    // SAFETY: a null buffer of size zero only asks how many mounts exist.
    let count = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
    if count < 0 {
        return Err(io::Error::last_os_error());
    }
    let capacity = count as usize + 8;
    let mut table: Vec<libc::statfs> = Vec::with_capacity(capacity);
    let bytes = capacity
        .checked_mul(size_of::<libc::statfs>())
        .and_then(|n| libc::c_int::try_from(n).ok())
        .ok_or_else(|| io::Error::other("mount table too large"))?;
    // SAFETY: the buffer has room for `capacity` entries, as stated in `bytes`.
    let filled = unsafe { libc::getfsstat(table.as_mut_ptr(), bytes, libc::MNT_NOWAIT) };
    if filled < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the kernel initialized `filled` entries, never more than the capacity given.
    unsafe { table.set_len((filled as usize).min(capacity)) };
    Ok(table
        .iter()
        .map(|entry| {
            // SAFETY: both fields are NUL-terminated strings filled in by the kernel.
            let (from, on) = unsafe {
                (
                    CStr::from_ptr(entry.f_mntfromname.as_ptr()),
                    CStr::from_ptr(entry.f_mntonname.as_ptr()),
                )
            };
            (
                from.to_string_lossy().into_owned(),
                PathBuf::from(OsStr::from_bytes(on.to_bytes())),
                entry.f_flags & libc::MNT_RDONLY as u32 != 0,
            )
        })
        .collect())
}

/// The device a path's filesystem is mounted from.
fn mounted_from(path: &Path) -> io::Result<String> {
    let c = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::other("invalid pathname"))?;
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the path is NUL-terminated and statfs fills one structure on success.
    if unsafe { libc::statfs(c.as_ptr(), stat.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so the structure and its string are initialized.
    let stat = unsafe { stat.assume_init() };
    // SAFETY: NUL-terminated by the kernel.
    Ok(unsafe { CStr::from_ptr(stat.f_mntfromname.as_ptr()) }
        .to_string_lossy()
        .into_owned())
}

/// The medium a mount's device name refers to. A name that is not a registry medium
/// is not a partition of any disk listed there.
fn medium<'a>(all: &'a [Media], from: &str) -> Option<&'a Media> {
    let name = from.strip_prefix("/dev/")?;
    all.iter().find(|m| m.name == name)
}

/// Bytes a medium occupies on its whole disk.
fn extent(media: &Media) -> Option<(u64, u64)> {
    if media.whole {
        Some((0, media.size))
    } else {
        media.base.map(|base| (base, media.size))
    }
}

/// Mounts on disk `unit`, from the registry and the mount table.
pub(super) fn mounts_on(all: &[Media], table: &[(String, PathBuf, bool)], unit: i64) -> Vec<Mount> {
    table
        .iter()
        .filter_map(|(from, point, read_only)| {
            let media = medium(all, from).filter(|m| m.unit == unit)?;
            Some(Mount {
                point: point.clone(),
                extent: extent(media),
                writable: !read_only,
            })
        })
        .collect()
}

impl Source {
    /// Resolve an image file or a disk device. `/dev/diskN` and `/dev/rdiskN` resolve
    /// to the same raw device. Fails for anything else, for a device the registry does
    /// not know, and when the mount table cannot be read.
    pub(crate) fn resolve(path: &Path) -> Result<Self> {
        let path = fs::canonicalize(path)?;
        let metadata = fs::metadata(&path)?;
        let kind = metadata.file_type();
        if metadata.is_file() {
            return Ok(Self {
                kind: "ImageFile",
                path,
                metadata,
                mounted_rw: false,
                discard: None,
                disk: None,
                mounts: Vec::new(),
                region: None,
            });
        }
        if !(kind.is_char_device() || kind.is_block_device()) {
            return Err(Error::Invalid(
                "expected an image file or a disk device such as /dev/rdisk4. macOS does not mount Ext filesystems, so a folder cannot name one".into(),
            ));
        }
        let all = iokit::media();
        let rdev = metadata.rdev() as libc::dev_t;
        let (major, minor) = (i64::from(libc::major(rdev)), i64::from(libc::minor(rdev)));
        let media = all
            .iter()
            .find(|m| m.major == major && m.minor == minor)
            .ok_or_else(|| {
                Error::Invalid(format!(
                    "{} is not a disk known to the system's I/O Registry",
                    path.display()
                ))
            })?;
        let own = extent(media).ok_or_else(|| {
            Error::Invalid(format!(
                "the system does not say where {} lies on its disk",
                path.display()
            ))
        })?;
        // Read through the raw device, whichever spelling was given.
        let raw = PathBuf::from(format!("/dev/r{}", media.name));
        let (path, metadata) = match fs::metadata(&raw) {
            Ok(meta) if meta.file_type().is_char_device() => (raw, meta),
            _ => (path, metadata),
        };
        let mounts = mounts_on(&all, &mount_table()?, media.unit);
        let mut source = Self {
            kind: "BlockDevice",
            path,
            metadata,
            mounted_rw: false,
            discard: None,
            disk: Some((media.unit, own)),
            mounts,
            region: None,
        };
        let writable = source.in_use().any(|m| m.writable);
        source.mounted_rw = writable;
        Ok(source)
    }

    /// The bytes of the whole disk that this source, narrowed by `select`, covers.
    fn span(&self) -> Option<(u64, u64)> {
        let (_, own) = self.disk?;
        Some(match self.region {
            Some((start, len)) => (own.0.saturating_add(start), len),
            None => own,
        })
    }

    /// Mounted filesystems that share bytes with the source. One whose place on the
    /// disk is unknown is counted, because it cannot be ruled out.
    fn in_use(&self) -> impl Iterator<Item = &Mount> {
        let span = self.span();
        self.mounts
            .iter()
            .filter(move |mount| match (span, mount.extent) {
                (Some(span), Some(extent)) => overlaps(span, extent),
                _ => true,
            })
    }

    /// Narrow the in-use and output judgments to a byte range of this source.
    pub(crate) fn select(&mut self, start: u64, len: u64) -> Result<()> {
        self.region = Some((start, len));
        let writable = self.in_use().any(|m| m.writable);
        self.mounted_rw = writable;
        Ok(())
    }

    /// The byte range chosen with `select`, if any.
    pub(crate) fn region(&self) -> Option<(u64, u64)> {
        self.region
    }

    /// A partition device is opened as its own device, so its path implies no range.
    pub(crate) fn implied_region(&self) -> Option<(u64, u64)> {
        None
    }

    /// Whether a mounted filesystem shares bytes with what is being read.
    pub(crate) fn mounted(&self) -> bool {
        self.in_use().next().is_some()
    }

    pub(crate) fn require_unmounted(&self) -> Result<()> {
        if self.mounted() {
            Err(Error::Live)
        } else {
            Ok(())
        }
    }

    /// Check the existing output or its nearest existing ancestor, without creating anything.
    pub(crate) fn assert_not_on_source(&self, output: &Path) -> Result<()> {
        self.check_output(output, true)
    }

    /// Verify where the private staging directory will be created.
    pub(crate) fn guard_staging_parent(&self, parent: &Path) -> Result<()> {
        self.check_output(parent, false)
    }

    fn check_output(&self, output: &Path, guard_subtree: bool) -> Result<()> {
        let refused = || Error::Output(output.display().to_string());
        let found = nearest_existing(output)?;
        let meta = fs::metadata(&found.existing)?;
        match self.disk {
            None => {
                // An image file: the output must not be that file.
                if (meta.dev(), meta.ino()) == (self.metadata.dev(), self.metadata.ino()) {
                    return Err(refused());
                }
            }
            Some((unit, _)) => {
                let from = mounted_from(&found.existing)?;
                let all = iokit::media();
                if let Some(media) = medium(&all, &from).filter(|m| m.unit == unit) {
                    // The output is on a partition of the source disk. That is allowed
                    // only when the partition provably shares no byte with the source.
                    match (self.span(), extent(media)) {
                        (Some(span), Some(place)) if !overlaps(span, place) => eprintln!(
                            "Warning: {} is on another partition of the source disk. A separate disk is safer.",
                            output.display()
                        ),
                        _ => return Err(refused()),
                    }
                }
            }
        }
        if guard_subtree
            && self
                .in_use()
                .any(|mount| mount.point.starts_with(&found.resolved))
        {
            return Err(refused());
        }
        Ok(())
    }

    /// Check the filesystem that will hold a new image or working directory.
    pub(crate) fn guard_image_parent(&self, path: &Path) -> Result<()> {
        self.guard_staging_parent(path)
    }

    /// Validate the SQLite file and every companion SQLite can create beside it.
    pub(crate) fn guard_catalog(&self, catalog: &Path) -> Result<()> {
        for path in with_sidecars(catalog) {
            self.assert_not_on_source(&path)?;
        }
        Ok(())
    }

    /// Whether another resolution describes the same source in the same state.
    // Only image output, which exists on Linux, compares resolutions.
    #[allow(dead_code)]
    pub(crate) fn same_storage(&self, other: &Self) -> bool {
        self.metadata.dev() == other.metadata.dev()
            && self.metadata.ino() == other.metadata.ino()
            && self.metadata.rdev() == other.metadata.rdev()
            && self.disk == other.disk
            && self.mounts == other.mounts
    }

    /// Block-device output needs the Linux tools.
    pub(crate) fn guard_block(&self, _path: &Path) -> Result<Self> {
        Err(Error::Output(
            "block-device output is available only on Linux".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn media(name: &str, unit: i64, whole: bool, base: Option<u64>, size: u64) -> Media {
        Media {
            name: name.into(),
            unit,
            major: 1,
            minor: 0,
            whole,
            size,
            block: 512,
            base,
            removable: None,
            interconnect: None,
            location: None,
            model: None,
            serial: None,
            synthesized: false,
        }
    }

    fn source(mounts: Vec<Mount>, own: (u64, u64)) -> Source {
        let file = tempfile::NamedTempFile::new().unwrap();
        Source {
            kind: "BlockDevice",
            path: file.path().into(),
            metadata: file.path().metadata().unwrap(),
            mounted_rw: false,
            discard: None,
            disk: Some((4, own)),
            mounts,
            region: None,
        }
    }

    #[test]
    fn only_mounts_that_share_bytes_with_the_region_make_the_source_live() {
        let all = [
            media("disk4", 4, true, None, 1000),
            media("disk4s1", 4, false, Some(100), 200),
            media("disk4s2", 4, false, Some(300), 700),
            media("disk4s3", 4, false, None, 10),
            media("disk7s1", 7, false, Some(0), 1000),
        ];
        let table = vec![
            (
                "/dev/disk4s1".to_owned(),
                PathBuf::from("/Volumes/EFI"),
                false,
            ),
            (
                "/dev/disk7s1".to_owned(),
                PathBuf::from("/Volumes/Other"),
                false,
            ),
            (
                "//server/share".to_owned(),
                PathBuf::from("/Volumes/net"),
                false,
            ),
            (
                "/dev/disk9s9".to_owned(),
                PathBuf::from("/Volumes/unlisted"),
                false,
            ),
        ];
        let mounts = mounts_on(&all, &table, 4);
        assert_eq!(
            mounts,
            [Mount {
                point: "/Volumes/EFI".into(),
                extent: Some((100, 200)),
                writable: true
            }]
        );
        // The whole disk is in use while any of its partitions is mounted.
        let mut whole = source(mounts.clone(), (0, 1000));
        assert!(whole.mounted());
        assert!(matches!(whole.require_unmounted(), Err(Error::Live)));
        // The Ext partition next to the mounted one is not.
        whole.select(300, 700).unwrap();
        assert!(!whole.mounted());
        assert!(!whole.mounted_rw);
        whole.select(250, 100).unwrap();
        assert!(whole.mounted() && whole.mounted_rw);
        // A partition opened by its own device is judged by its own extent.
        assert!(!source(mounts.clone(), (300, 700)).mounted());
        assert!(source(mounts, (100, 200)).mounted());
        // A mount whose place on the disk is unknown cannot be ruled out.
        let table = vec![("/dev/disk4s3".to_owned(), PathBuf::from("/Volumes/x"), true)];
        let unknown = mounts_on(&all, &table, 4);
        let mut src = source(unknown, (0, 1000));
        src.select(300, 700).unwrap();
        assert!(src.mounted());
    }
}
