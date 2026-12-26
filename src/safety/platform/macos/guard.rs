//! Decide on macOS whether a source is in use and whether an output path lies on it.
//!
//! macOS does not mount Ext filesystems itself, so a disk to recover is normally not
//! mounted at all. Other partitions of the same disk often are (an EFI or exFAT
//! partition, for example). Every mounted filesystem on the source disk is therefore
//! listed as a `Use`, with whether its partition overlaps the bytes being read, and the
//! shared rule in `safety::access` decides. The partition extents come from the I/O
//! Registry and the mounts from `getfsstat`. When a needed fact is missing, the answer
//! is a refusal.
use super::{
    iokit,
    rules::{self, Mount, MountRow},
};
use crate::{
    error::{Error, Result},
    safety::{
        access::{self, Access, Use},
        platform::paths::{nearest_existing, overlaps, with_sidecars},
    },
};
use std::{
    cell::RefCell,
    ffi::{CStr, CString, OsStr},
    fs::{self, Metadata},
    io,
    os::unix::{
        ffi::OsStrExt,
        fs::{FileTypeExt, MetadataExt},
    },
    path::{Path, PathBuf},
};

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
    advisories: RefCell<Vec<String>>,
}

/// Read the mount table: device name, mount point, read-only flag and filesystem type.
fn mount_table() -> io::Result<Vec<MountRow>> {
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
            // SAFETY: the three fields are NUL-terminated strings filled in by the kernel.
            let (from, on, kind) = unsafe {
                (
                    CStr::from_ptr(entry.f_mntfromname.as_ptr()),
                    CStr::from_ptr(entry.f_mntonname.as_ptr()),
                    CStr::from_ptr(entry.f_fstypename.as_ptr()),
                )
            };
            MountRow {
                from: from.to_string_lossy().into_owned(),
                point: PathBuf::from(OsStr::from_bytes(on.to_bytes())),
                read_only: entry.f_flags & libc::MNT_RDONLY as u32 != 0,
                fs_type: kind.to_string_lossy().into_owned(),
            }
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

impl Source {
    /// Resolve an image file or a disk device. `/dev/diskN` and `/dev/rdiskN` resolve
    /// to the same raw device. Fails for anything else and for a device the registry
    /// does not know. Refuses (exit code 22) when the mount table cannot be read.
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
                advisories: RefCell::new(Vec::new()),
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
        let media = rules::numbered(&all, major, minor).ok_or_else(|| {
            Error::Invalid(format!(
                "{} is not a disk known to the system's I/O Registry",
                path.display()
            ))
        })?;
        let own = rules::extent(media).ok_or_else(|| {
            Error::Invalid(format!(
                "the system does not say where {} lies on its disk",
                path.display()
            ))
        })?;
        // Read through the raw device, whichever spelling was given.
        let raw = rules::raw_path(media);
        let (path, metadata) = match fs::metadata(&raw) {
            Ok(meta) if meta.file_type().is_char_device() => (raw, meta),
            _ => (path, metadata),
        };
        let table = mount_table().map_err(|e| {
            Error::Live(format!(
                "cannot determine whether the source is in use: the mount table is unreadable ({e})"
            ))
        })?;
        let mut source = Self {
            kind: "BlockDevice",
            path,
            metadata,
            mounted_rw: false,
            discard: None,
            disk: Some((media.unit, own)),
            mounts: rules::mounts_on(&all, &table, media.unit),
            region: None,
            advisories: RefCell::new(Vec::new()),
        };
        source.mounted_rw = source.writable_overlap();
        Ok(source)
    }

    /// The bytes of the whole disk that this source, narrowed by `select`, covers.
    fn span(&self) -> Option<(u64, u64)> {
        let (_, own) = self.disk?;
        Some(rules::span(own, self.region))
    }

    fn writable_overlap(&self) -> bool {
        self.uses()
            .iter()
            .any(|u| u.overlaps_selection && u.writable != access::Writable::No)
    }

    /// Every use of the source's storage, in the form shared by all operating systems.
    pub(crate) fn uses(&self) -> Vec<Use> {
        rules::uses(&self.mounts, self.span())
    }

    /// Decide whether the selected bytes can change while they are read: accepted when
    /// nothing overlapping is mounted or every overlapping filesystem is read-only.
    /// Anything writable is refused with exit code 22 and what the user can do.
    pub(crate) fn access(&self) -> Result<Access> {
        access::judge(&self.uses(), &[])
    }

    /// Warnings that describe how the accepted source is attached. Call after `access`.
    pub(crate) fn warnings(&self) -> Vec<String> {
        access::attached(&self.uses(), &self.advisories.borrow())
    }

    /// Describe the selected bytes and every use of the source's storage for a report.
    pub(crate) fn state(&self) -> serde_json::Value {
        access::state(&self.access(), self.region, &self.uses())
    }

    /// Look at the source again between read phases and at the end. A change of
    /// identity, size, image modification time or mount state stops the run.
    pub(crate) fn recheck(&self) -> Result<()> {
        let mut fresh = Self::resolve(&self.path)?;
        if let Some((start, len)) = self.region {
            fresh.select(start, len)?;
        }
        // A device node's times move when anything reads it, so only a file's count.
        let stamp = |m: &Metadata| {
            let file = m.is_file();
            (
                m.dev(),
                m.ino(),
                m.rdev(),
                file.then(|| (m.len(), m.mtime(), m.mtime_nsec())),
            )
        };
        if stamp(&fresh.metadata) != stamp(&self.metadata) || fresh.disk != self.disk {
            return Err(Error::Invalid(
                "source changed while it was being read; the results were discarded".into(),
            ));
        }
        access::recheck(&self.uses(), &fresh.uses(), &[])
    }

    /// Narrow the in-use and output judgments to a byte range of this source.
    pub(crate) fn select(&mut self, start: u64, len: u64) -> Result<()> {
        self.region = Some((start, len));
        self.mounted_rw = self.writable_overlap();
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
        self.uses().iter().any(|u| u.overlaps_selection)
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
                let place = rules::medium(&all, &from).and_then(|m| rules::place_on(&all, m, unit));
                if let Some(place) = place {
                    // The output is on the source disk. That is allowed only when its
                    // partition provably shares no byte with the source, and it is said.
                    match (self.span(), place) {
                        (Some(span), Some(place)) if !overlaps(span, place) => self
                            .advisories
                            .borrow_mut()
                            .push(access::same_disk_output(output)),
                        _ => return Err(refused()),
                    }
                }
            }
        }
        if guard_subtree
            && self
                .mounts
                .iter()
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

    /// Validate the SQLite file, its scan progress file and every companion SQLite can create.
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
            && self.region == other.region
            && self.mounts == other.mounts
    }

    /// Block-device output needs the Linux tools.
    pub(crate) fn guard_block(&self, _path: &Path) -> Result<Self> {
        Err(Error::Output(
            "block-device output is available only on Linux".into(),
        ))
    }
}
