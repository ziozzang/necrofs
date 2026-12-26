//! Decide on Windows whether a source is in use and whether an output path lies on it.
//!
//! The common case is a disk that also holds Windows volumes: `C:` and an Ext
//! partition side by side. Refusing the whole disk would make the tool useless, so the
//! judgment is made per byte range. Each volume reports the disk extents it occupies
//! (`IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`). Every volume on the source disk that a
//! filesystem driver has mounted is listed as a `Use`, with whether it overlaps the
//! bytes being read and whether it is read-only, and the shared rule in
//! `safety::access` decides. An Ext region is normally a volume no driver recognizes,
//! which is not a use. When a fact cannot be established, the answer is a refusal.
use super::{
    Identity,
    rules::{self, Unlisted, Volume},
    sys,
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
    fs,
    path::{Path, PathBuf},
    time::SystemTime,
};

pub(crate) struct Source {
    pub(crate) kind: &'static str,
    pub(crate) path: PathBuf,
    pub(crate) metadata: Identity,
    pub(crate) mounted_rw: bool,
    pub(crate) discard: Option<bool>,
    /// Device source: disk number and size.
    disk: Option<(u32, u64)>,
    /// Every volume with a piece on the source disk.
    volumes: Vec<Volume>,
    /// Volumes that could not be placed and may be on the source disk.
    undetermined: Vec<String>,
    /// Whether Windows has the disk offline. `None` when it does not say.
    offline: Option<bool>,
    /// Image file: its size and modification time when it was resolved.
    stamp: Option<(u64, Option<SystemTime>)>,
    implied: Option<(u64, u64)>,
    region: Option<(u64, u64)>,
    advisories: RefCell<Vec<String>>,
}

/// Volumes that lie on disk `number`, each with its pieces and its mount state, and the
/// reasons for volumes that could not be placed at all.
fn volumes_on(number: u32) -> Result<(Vec<Volume>, Vec<String>)> {
    let mut found = Vec::new();
    let mut undetermined = Vec::new();
    let names = sys::volumes().map_err(|e| {
        Error::Live(format!(
            "cannot determine whether the source is in use: the list of volumes is unavailable ({e})"
        ))
    })?;
    for name in names {
        // The device form of a volume name has no trailing backslash.
        let shown = name.to_string_lossy().into_owned();
        let device = shown.trim_end_matches('\\').to_owned();
        let extents = match sys::open_query(&device).and_then(|h| sys::volume_extents(&h)) {
            Ok(extents) => extents,
            Err(e) => {
                match rules::extent_failure(&shown, e.raw_os_error(), sys::drive_type(&name)) {
                    Unlisted::NotOnDisk => {}
                    Unlisted::Unknown(why) => undetermined.push(why),
                }
                continue;
            }
        };
        if !extents.iter().any(|piece| piece.0 == number) {
            continue;
        }
        let info = sys::filesystem(&name).ok();
        found.push(Volume {
            places: sys::volume_places(&name),
            name: shown,
            extents,
            read_only: info.as_ref().and_then(|i| i.as_ref().map(|(_, ro)| *ro)),
            filesystem: info.map(|i| i.map(|(fs, _)| fs)),
        });
    }
    Ok((found, undetermined))
}

fn stamp(path: &Path) -> Result<(u64, Option<SystemTime>)> {
    let meta = fs::metadata(path)?;
    Ok((meta.len(), meta.modified().ok()))
}

impl Source {
    /// Resolve an image file, a physical drive, or a drive letter or volume name.
    ///
    /// A drive letter (`E:`), `\\.\E:` and `\\?\Volume{GUID}\` are translated to the
    /// physical drive they lie on plus their byte range there. Fails for a volume that
    /// spans several disks and for anything that is neither a file nor a disk. Refuses
    /// (exit code 22) when the volumes of the disk cannot be listed.
    pub(crate) fn resolve(path: &Path) -> Result<Self> {
        if fs::metadata(path).is_ok_and(|m| m.is_file()) {
            let path = fs::canonicalize(path)?;
            let (volume, index) = sys::file_identity(&fs::File::open(&path)?)?;
            return Ok(Self {
                kind: "ImageFile",
                stamp: Some(stamp(&path)?),
                path,
                metadata: Identity::File { volume, index },
                mounted_rw: false,
                discard: None,
                disk: None,
                volumes: Vec::new(),
                undetermined: Vec::new(),
                offline: None,
                implied: None,
                region: None,
                advisories: RefCell::new(Vec::new()),
            });
        }
        let shown = path.display().to_string();
        let device = rules::device_path(&path.to_string_lossy());
        let handle = sys::open_query(&device).map_err(|e| {
            Error::Invalid(format!(
                "expected an image file, a disk such as \\\\.\\PhysicalDrive1, or a drive letter. {shown} cannot be opened as a device: {e}"
            ))
        })?;
        let number = sys::device_number(&handle).ok();
        let extents = match number {
            Some((_, 0)) => None,
            _ => sys::volume_extents(&handle).ok(),
        };
        let (number, implied) = rules::locate(&shown, number, extents.as_deref())?;
        let path = PathBuf::from(format!(r"\\.\PhysicalDrive{number}"));
        let disk = sys::open_query(&path)?;
        let (size, _) = sys::geometry(&disk)?;
        let (volumes, undetermined) = volumes_on(number)?;
        let mut source = Self {
            kind: "BlockDevice",
            path,
            metadata: Identity::Disk { number, size },
            mounted_rw: false,
            discard: None,
            disk: Some((number, size)),
            volumes,
            undetermined,
            offline: sys::disk_attributes(&disk).ok().map(|(offline, _)| offline),
            stamp: None,
            implied,
            region: None,
            advisories: RefCell::new(Vec::new()),
        };
        source.mounted_rw = source.writable_overlap();
        Ok(source)
    }

    /// The bytes of the disk that this source, narrowed by its path and `select`, covers.
    fn span(&self) -> Option<(u64, u64)> {
        let (_, size) = self.disk?;
        let (base, len) = self.implied.unwrap_or((0, size));
        Some(match self.region {
            Some((start, len)) => (base.saturating_add(start), len),
            None => (base, len),
        })
    }

    fn writable_overlap(&self) -> bool {
        self.uses()
            .iter()
            .any(|u| u.overlaps_selection && u.writable != access::Writable::No)
    }

    /// Every use of the source's storage, in the form shared by all operating systems.
    pub(crate) fn uses(&self) -> Vec<Use> {
        match self.disk {
            Some((number, _)) => rules::uses(&self.volumes, number, self.span()),
            None => Vec::new(),
        }
    }

    /// Decide whether the selected bytes can change while they are read: accepted when
    /// no mounted volume overlaps them or every overlapping volume is read-only.
    /// Anything writable or undeterminable is refused with exit code 22 and what the
    /// user can do.
    pub(crate) fn access(&self) -> Result<Access> {
        access::judge(&self.uses(), &self.undetermined)
    }

    /// Warnings that describe how the accepted source is attached. Call after `access`.
    pub(crate) fn warnings(&self) -> Vec<String> {
        access::attached(&self.uses(), &self.advisories.borrow())
    }

    /// Describe the selected bytes and every use of the source's storage for a report.
    pub(crate) fn state(&self) -> serde_json::Value {
        let mut state = access::state(&self.access(), self.region, &self.uses());
        if self.disk.is_some() {
            state["disk_offline"] = self.offline.into();
        }
        state
    }

    /// Look at the source again between read phases and at the end. A change of
    /// identity, size, image modification time or mount state stops the run.
    pub(crate) fn recheck(&self) -> Result<()> {
        let mut fresh = Self::resolve(&self.path)?;
        // The path was rewritten to the physical drive, so the range a drive letter
        // stood for is carried over.
        fresh.implied = self.implied;
        if let Some((start, len)) = self.region {
            fresh.select(start, len)?;
        }
        if fresh.metadata != self.metadata || fresh.stamp != self.stamp {
            return Err(Error::Invalid(
                "source changed while it was being read; the results were discarded".into(),
            ));
        }
        access::recheck(&self.uses(), &fresh.uses(), &fresh.undetermined)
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

    /// The byte range of the disk that a drive letter or volume name stands for.
    pub(crate) fn implied_region(&self) -> Option<(u64, u64)> {
        self.implied
    }

    /// Whether a volume that a filesystem driver has mounted, or whose state is
    /// unknown, shares bytes with what is being read.
    pub(crate) fn mounted(&self) -> bool {
        self.uses().iter().any(|u| u.overlaps_selection)
    }

    /// Check the existing output or its nearest existing ancestor, without creating anything.
    pub(crate) fn assert_not_on_source(&self, output: &Path) -> Result<()> {
        self.check_output(output)
    }

    /// Verify where the private staging directory will be created.
    pub(crate) fn guard_staging_parent(&self, parent: &Path) -> Result<()> {
        self.check_output(parent)
    }

    fn check_output(&self, output: &Path) -> Result<()> {
        let refused = || Error::Output(output.display().to_string());
        let found = nearest_existing(output)?;
        let Some((number, _)) = self.disk else {
            // An image file: the output must not be that file.
            if found.existing.is_file()
                && let Identity::File { volume, index } = self.metadata
                && sys::file_identity(&fs::File::open(&found.existing)?)? == (volume, index)
            {
                return Err(refused());
            }
            return Ok(());
        };
        let root = sys::volume_root(&found.existing)?;
        let name = match sys::volume_name(&root) {
            Ok(name) => name,
            // A network share is not on the source disk. Anything else is unknown.
            Err(_) if sys::is_remote(&root) => return Ok(()),
            Err(_) => return Err(refused()),
        };
        let device = name.to_string_lossy().trim_end_matches('\\').to_owned();
        let extents = sys::open_query(&device)
            .and_then(|h| sys::volume_extents(&h))
            .map_err(|_| refused())?;
        let on_source: Vec<_> = extents
            .iter()
            .filter(|(disk, _, _)| *disk == number)
            .map(|(_, start, len)| (*start, *len))
            .collect();
        if on_source.is_empty() {
            return Ok(());
        }
        // The output is on the source disk. That is allowed only when its volume
        // provably shares no byte with the source, and it is said.
        match self.span() {
            Some(span) if !on_source.iter().any(|e| overlaps(span, *e)) => {
                self.advisories
                    .borrow_mut()
                    .push(access::same_disk_output(output));
                Ok(())
            }
            _ => Err(refused()),
        }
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
        self.metadata == other.metadata
            && self.implied == other.implied
            && self.region == other.region
            && self.volumes == other.volumes
    }

    /// Block-device output needs the Linux tools.
    pub(crate) fn guard_block(&self, _path: &Path) -> Result<Self> {
        Err(Error::Output(
            "block-device output is available only on Linux".into(),
        ))
    }
}
