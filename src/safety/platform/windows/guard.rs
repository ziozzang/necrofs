//! Decide on Windows whether a source is in use and whether an output path lies on it.
//!
//! The common case is a disk that also holds Windows volumes: `C:` and an Ext
//! partition side by side. Refusing the whole disk would make the tool useless, so the
//! judgment is made per byte range. Each volume reports the disk extents it occupies
//! (`IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`). A volume counts as "in use" when it
//! overlaps the region being read and a filesystem driver has it mounted. An Ext
//! region is normally a volume no driver recognizes, which is not in use. When a fact
//! cannot be established, the answer is a refusal.
use super::{Identity, sys};
use crate::{
    error::{Error, Result},
    safety::platform::paths::{nearest_existing, overlaps, with_sidecars},
};
use std::{
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
};

/// A volume with at least one extent on the source disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Volume {
    pub name: OsString,
    /// Byte ranges on the source disk.
    pub extents: Vec<(u64, u64)>,
    /// `Some(true)`: a filesystem driver has it mounted. `Some(false)`: no driver
    /// recognizes it. `None`: could not be established.
    pub mounted: Option<bool>,
}

pub(crate) struct Source {
    pub(crate) kind: &'static str,
    pub(crate) path: PathBuf,
    pub(crate) metadata: Identity,
    pub(crate) mounted_rw: bool,
    pub(crate) discard: Option<bool>,
    /// Device source: disk number and size.
    disk: Option<(u32, u64)>,
    volumes: Vec<Volume>,
    implied: Option<(u64, u64)>,
    region: Option<(u64, u64)>,
}

/// Volumes that lie on disk `number`, each with its ranges there and its mount state.
fn volumes_on(number: u32) -> Result<Vec<Volume>> {
    let mut found = Vec::new();
    for name in sys::volumes()? {
        // The device form of a volume name has no trailing backslash.
        let device = name.to_string_lossy().trim_end_matches('\\').to_owned();
        let Ok(extents) = sys::open_query(&device).and_then(|h| sys::volume_extents(&h)) else {
            // Not on a disk at all: an optical drive, for example.
            continue;
        };
        let extents: Vec<_> = extents
            .into_iter()
            .filter(|(disk, _, _)| *disk == number)
            .map(|(_, start, len)| (start, len))
            .collect();
        if extents.is_empty() {
            continue;
        }
        let mounted = sys::filesystem(&name).ok().map(|fs| fs.is_some());
        found.push(Volume {
            name,
            extents,
            mounted,
        });
    }
    Ok(found)
}

/// Whether a volume that may be in use shares a byte with `span`.
pub(super) fn busy(volumes: &[Volume], span: (u64, u64)) -> bool {
    volumes
        .iter()
        .any(|v| v.mounted != Some(false) && v.extents.iter().any(|e| overlaps(span, *e)))
}

impl Source {
    /// Resolve an image file, a physical drive, or a drive letter or volume name.
    ///
    /// A drive letter (`E:`), `\\.\E:` and `\\?\Volume{GUID}\` are translated to the
    /// physical drive they lie on plus their byte range there. Fails for a volume that
    /// spans several disks and for anything that is neither a file nor a disk.
    pub(crate) fn resolve(path: &Path) -> Result<Self> {
        if fs::metadata(path).is_ok_and(|m| m.is_file()) {
            let path = fs::canonicalize(path)?;
            let (volume, index) = sys::file_identity(&fs::File::open(&path)?)?;
            return Ok(Self {
                kind: "ImageFile",
                path,
                metadata: Identity::File { volume, index },
                mounted_rw: false,
                discard: None,
                disk: None,
                volumes: Vec::new(),
                implied: None,
                region: None,
            });
        }
        let text = path.to_string_lossy();
        let trimmed = text.trim_end_matches('\\');
        // A bare drive letter names the volume, as its device path does.
        let device = match trimmed.as_bytes() {
            [letter, b':'] if letter.is_ascii_alphabetic() => format!(r"\\.\{trimmed}"),
            _ => trimmed.to_owned(),
        };
        let handle = sys::open_query(&device).map_err(|e| {
            Error::Invalid(format!(
                "expected an image file, a disk such as \\\\.\\PhysicalDrive1, or a drive letter. {} cannot be opened as a device: {e}",
                path.display()
            ))
        })?;
        let (number, implied) = match sys::device_number(&handle) {
            Ok((number, 0)) => (number, None),
            _ => match sys::volume_extents(&handle)?.as_slice() {
                [(number, start, len)] => (*number, Some((*start, *len))),
                [] => {
                    return Err(Error::Invalid(format!(
                        "{} is not on a disk",
                        path.display()
                    )));
                }
                _ => {
                    return Err(Error::Invalid(format!(
                        "{} spans several disks. Volumes that span disks cannot be read yet",
                        path.display()
                    )));
                }
            },
        };
        let path = PathBuf::from(format!(r"\\.\PhysicalDrive{number}"));
        let (size, _) = sys::geometry(&sys::open_query(&path)?)?;
        let mut source = Self {
            kind: "BlockDevice",
            path,
            metadata: Identity::Disk { number, size },
            mounted_rw: false,
            discard: None,
            disk: Some((number, size)),
            volumes: volumes_on(number)?,
            implied,
            region: None,
        };
        source.mounted_rw = source.mounted();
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

    /// Narrow the in-use and output judgments to a byte range of this source.
    pub(crate) fn select(&mut self, start: u64, len: u64) -> Result<()> {
        self.region = Some((start, len));
        self.mounted_rw = self.mounted();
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
        self.span().is_some_and(|span| busy(&self.volumes, span))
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
        match self.span() {
            Some(span) if !on_source.iter().any(|e| overlaps(span, *e)) => {
                eprintln!(
                    "Warning: {} is on another partition of the source disk. A separate disk is safer.",
                    output.display()
                );
                Ok(())
            }
            _ => Err(refused()),
        }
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
        self.metadata == other.metadata
            && self.implied == other.implied
            && self.volumes == other.volumes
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

    fn volume(extents: &[(u64, u64)], mounted: Option<bool>) -> Volume {
        Volume {
            name: OsString::from(r"\\?\Volume{0}\"),
            extents: extents.to_vec(),
            mounted,
        }
    }

    #[test]
    fn only_mounted_or_unknown_volumes_that_overlap_the_region_count_as_in_use() {
        // C: at 1 MiB, an Ext partition (a volume no driver recognizes) after it.
        let windows = volume(&[(1 << 20, 100 << 20)], Some(true));
        let ext = volume(&[(101 << 20, 50 << 20)], Some(false));
        let volumes = [windows.clone(), ext.clone()];
        assert!(busy(&volumes, (0, 200 << 20)), "the whole disk holds C:");
        assert!(
            !busy(&volumes, (101 << 20, 50 << 20)),
            "the Ext region alone is free"
        );
        assert!(
            busy(&volumes, (100 << 20, 2 << 20)),
            "one shared megabyte is enough"
        );
        // A third-party Ext driver that mounted the partition makes it live.
        let driven = volume(&[(101 << 20, 50 << 20)], Some(true));
        assert!(busy(&[windows.clone(), driven], (101 << 20, 50 << 20)));
        // A volume whose state could not be read cannot be ruled out.
        let unknown = volume(&[(101 << 20, 50 << 20)], None);
        assert!(busy(&[windows, unknown], (101 << 20, 50 << 20)));
        assert!(!busy(&[], (0, 1)));
    }
}
