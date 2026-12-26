mod devices;
mod mounts;

use crate::error::{Error, Result};
use devices::{Inventory, disk_of, inventory, sys_device};
use mounts::source_mounts;
use std::{
    fs::{self, Metadata},
    io::ErrorKind,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
};

pub(crate) struct Source {
    pub(crate) kind: &'static str,
    pub(crate) path: PathBuf,
    pub(crate) metadata: Metadata,
    inventory: Inventory,
    mount_points: Vec<PathBuf>,
    pub(crate) mounted_rw: bool,
    pub(crate) discard: Option<bool>,
    region: Option<(u64, u64)>,
}

impl Source {
    /// Resolve a regular image, block node or mounted directory and inventory active mounts.
    pub(crate) fn resolve(path: &Path) -> Result<Self> {
        let mut path = fs::canonicalize(path)?;
        let mut metadata = fs::metadata(&path)?;
        let kind = if metadata.is_dir() {
            let dev = metadata.dev();
            path = fs::canonicalize(format!(
                "/dev/block/{}:{}",
                libc::major(dev),
                libc::minor(dev)
            ))
            .map_err(|e| Error::Invalid(format!("mount has no accessible block device: {e}")))?;
            metadata = fs::metadata(&path)?;
            if !metadata.file_type().is_block_device() || metadata.rdev() != dev {
                return Err(Error::Invalid("mount device identity mismatch".into()));
            }
            "MountedPath"
        } else if metadata.is_file() {
            "ImageFile"
        } else if metadata.file_type().is_block_device() {
            "BlockDevice"
        } else {
            return Err(Error::Invalid(
                "expected a regular image, block device or mounted directory".into(),
            ));
        };

        let root = Path::new("/sys");
        let block = metadata
            .file_type()
            .is_block_device()
            .then(|| metadata.rdev());
        let mut discard = None;
        if let Some(dev) = block {
            let sys = fs::canonicalize(sys_device(root, dev))?;
            let disk = disk_of(&sys)?;
            discard = fs::read_to_string(disk.join("queue/discard_max_bytes"))
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .map(|n| n > 0);
        }
        let inventory = inventory(
            root,
            block,
            metadata.is_file().then(|| (metadata.dev(), metadata.ino())),
        )?;
        let (mounted_rw, mount_points) =
            source_mounts(&inventory.devices, &fs::read("/proc/self/mountinfo")?)?;
        Ok(Self {
            path,
            metadata,
            kind,
            inventory,
            mount_points,
            mounted_rw,
            discard,
            region: None,
        })
    }

    /// Narrow later judgments to one byte range of the source disk.
    ///
    /// On Linux the range is only remembered for reports. The in-use and output checks
    /// stay on the conservative side and keep judging the whole disk with everything
    /// stacked on it, which never allows more than a region-aware check would.
    pub(crate) fn select(&mut self, start: u64, len: u64) -> Result<()> {
        self.region = Some((start, len));
        Ok(())
    }

    /// The byte range chosen with `select`, if any.
    pub(crate) fn region(&self) -> Option<(u64, u64)> {
        self.region
    }

    /// A byte range the path itself implies. A Linux partition node is opened as its
    /// own device, so nothing is implied here.
    pub(crate) fn implied_region(&self) -> Option<(u64, u64)> {
        None
    }

    /// A read-only mount can replay the journal before userspace opens the device.
    pub(crate) fn mounted(&self) -> bool {
        self.kind == "MountedPath" || !self.mount_points.is_empty()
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

    /// Verify where the private staging directory will be created. Its siblings may be mounts.
    pub(crate) fn guard_staging_parent(&self, parent: &Path) -> Result<()> {
        self.check_output(parent, false)
    }

    fn check_output(&self, output: &Path, guard_subtree: bool) -> Result<()> {
        let refused = || Error::Output(output.display().to_string());
        let absolute: PathBuf = std::path::absolute(output)?.components().collect();
        let mut current = absolute.as_path();
        loop {
            match fs::symlink_metadata(current) {
                Ok(_) => break,
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    // Only peel ordinary missing names. A missing prefix before
                    // ".." cannot be resolved safely by lexical cancellation.
                    if current.file_name().is_none() {
                        return Err(refused());
                    }
                    current = current.parent().ok_or_else(refused)?;
                }
                Err(e) => return Err(e.into()),
            }
        }
        let existing = fs::canonicalize(current).map_err(|_| refused())?;
        let m = fs::metadata(&existing)?;
        if self.inventory.devices.contains(&m.dev())
            || self.inventory.images.contains(&(m.dev(), m.ino()))
            || !(m.is_file() || m.is_dir())
        {
            return Err(refused());
        }
        if guard_subtree {
            let tail = absolute.strip_prefix(current).map_err(|_| refused())?;
            let resolved = existing.join(tail);
            if self
                .mount_points
                .iter()
                .any(|mount| mount.starts_with(&resolved))
            {
                return Err(refused());
            }
        }
        Ok(())
    }

    /// Require the same resolved inode/device and all previously identified backing stores.
    pub(crate) fn same_storage(&self, other: &Self) -> bool {
        self.metadata.dev() == other.metadata.dev()
            && self.metadata.ino() == other.metadata.ino()
            && self.metadata.rdev() == other.metadata.rdev()
            && self.inventory == other.inventory
    }

    /// Guard both directions, including files hosted on a block target and nested loop backing stores.
    pub(crate) fn guard_block(&self, path: &Path) -> Result<Self> {
        if !fs::metadata(path)?.file_type().is_block_device() {
            return Err(Error::Output("expected a block device".into()));
        }
        let target = Self::resolve(path)?;
        if !target.mount_points.is_empty()
            || !self
                .inventory
                .devices
                .is_disjoint(&target.inventory.devices)
            || !self.inventory.images.is_disjoint(&target.inventory.images)
            || self.inventory.host_overlaps(&target.inventory)?
            || target.inventory.host_overlaps(&self.inventory)?
        {
            return Err(Error::Output(format!(
                "mounted or overlapping block target {}",
                path.display()
            )));
        }
        target
            .inventory
            .check_destructive_aliases(target.metadata.rdev())?;
        Ok(target)
    }

    /// Check the filesystem containing a new image or private working directory for nested backing stores.
    pub(crate) fn guard_image_parent(&self, path: &Path) -> Result<()> {
        self.guard_staging_parent(path)?;
        let host = fs::metadata(path)?.dev();
        if self.inventory.storage_overlaps(host)? {
            return Err(Error::Output(path.display().to_string()));
        }
        Ok(())
    }

    /// Validate the SQLite file and every companion SQLite can create beside it.
    pub(crate) fn guard_catalog(&self, catalog: &Path) -> Result<()> {
        for path in [
            catalog.to_path_buf(),
            fs::canonicalize(catalog).unwrap_or_else(|_| catalog.into()),
        ] {
            self.assert_not_on_source(&path)?;
            for suffix in ["-wal", "-shm", "-journal"] {
                let mut sidecar = path.as_os_str().to_owned();
                sidecar.push(suffix);
                self.assert_not_on_source(Path::new(&sidecar))?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn fixture_image(path: &Path) -> Source {
        let metadata = path.metadata().unwrap();
        let mut inventory = Inventory::default();
        inventory.images.insert((metadata.dev(), metadata.ino()));
        Source {
            kind: "ImageFile",
            path: path.into(),
            metadata,
            inventory,
            mount_points: Vec::new(),
            mounted_rw: false,
            discard: None,
            region: None,
        }
    }

    #[test]
    fn refuses_mounted_evidence_including_read_only() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut source = fixture_image(file.path());
        let devices = std::collections::HashSet::from([libc::makedev(7, 1)]);
        assert!(source.require_unmounted().is_ok());
        for mode in ["ro", "rw"] {
            let info = format!("7 1 7:1 / /fixture {mode} - ext4 loop1 {mode}\n");
            (source.mounted_rw, source.mount_points) =
                source_mounts(&devices, info.as_bytes()).unwrap();
            assert_eq!(source.mounted_rw, mode == "rw");
            let error = source.require_unmounted().unwrap_err();
            assert_eq!(error.code(), 22);
            assert!(error.to_string().contains("read-only mount"));
        }
    }

    #[test]
    fn dangling_directory_spelling_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file");
        fs::write(&path, []).unwrap();
        let src = fixture_image(&path);
        let link = dir.path().join("unresolved");
        symlink("missing", &link).unwrap();
        for output in [link.clone(), link.join(""), link.join("child")] {
            assert!(
                matches!(src.assert_not_on_source(&output), Err(Error::Output(_))),
                "{output:?}"
            );
        }
    }

    #[test]
    fn resolves_existing_parent_before_new_output() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file");
        fs::write(&path, []).unwrap();
        let src = fixture_image(&path);
        fs::create_dir(dir.path().join("sub")).unwrap();
        assert!(
            src.assert_not_on_source(&dir.path().join("sub/../new"))
                .is_ok()
        );
        assert!(
            src.assert_not_on_source(&dir.path().join("absent/../new"))
                .is_err()
        );
    }

    #[test]
    fn rejects_parent_of_source_mount() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file");
        fs::write(&path, []).unwrap();
        let mut src = fixture_image(&path);
        src.mount_points.push(dir.path().join("mount"));
        let alias = dir.path().join("same");
        symlink(dir.path(), &alias).unwrap();
        for output in [dir.path(), &alias] {
            assert!(matches!(
                src.assert_not_on_source(output),
                Err(Error::Output(_))
            ));
        }
        assert!(
            src.assert_not_on_source(&dir.path().join("sibling"))
                .is_ok()
        );
    }
}
