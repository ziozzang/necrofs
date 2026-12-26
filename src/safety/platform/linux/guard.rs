mod devices;
mod mounts;

use crate::error::{Error, Result};
use crate::safety::access::{self, Access, Use, Writable};
use crate::safety::platform::paths;
use devices::{Inventory, Root, disk_of, extent, inventory_at, sys_device, sys_name};
pub(crate) use mounts::Mount;
use mounts::{active_filesystems, source_mounts};
use std::{
    cell::RefCell,
    collections::HashSet,
    fs::{self, Metadata},
    io::ErrorKind,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
};

/// Where kernel facts about devices and mounts are read from.
#[derive(Clone)]
pub(crate) struct Probe {
    sys: PathBuf,
    dev: PathBuf,
    table: Table,
}

#[derive(Clone)]
enum Table {
    Proc,
    #[cfg(test)]
    Fixed(std::rc::Rc<RefCell<Vec<u8>>>),
}

impl Probe {
    fn host() -> Self {
        Self {
            sys: "/sys".into(),
            dev: "/dev".into(),
            table: Table::Proc,
        }
    }

    /// Fabricated sysfs tree and mount table for tests. No host device is consulted.
    #[cfg(test)]
    pub(crate) fn fixed(sys: &Path, table: std::rc::Rc<RefCell<Vec<u8>>>) -> Self {
        Self {
            sys: sys.into(),
            dev: sys.join("no-device-nodes"),
            table: Table::Fixed(table),
        }
    }

    fn mountinfo(&self) -> Result<Vec<u8>> {
        match &self.table {
            Table::Proc => fs::read("/proc/self/mountinfo").map_err(|e| {
                Error::Live(format!(
                    "cannot determine whether the source is in use: /proc/self/mountinfo is unreadable ({e})"
                ))
            }),
            #[cfg(test)]
            Table::Fixed(text) => Ok(text.borrow().clone()),
        }
    }
}

pub(crate) struct Source {
    pub(crate) kind: &'static str,
    pub(crate) path: PathBuf,
    pub(crate) metadata: Metadata,
    inventory: Inventory,
    root: Root,
    mount_points: Vec<PathBuf>,
    /// Mounts of any storage in the inventory, each with the bytes of the source it
    /// occupies when sysfs states them. `None` means the relation is unknown.
    mounts: Vec<(Mount, Option<(u64, u64)>)>,
    /// Devices a filesystem driver has active with no mount visible from this process.
    hidden: Vec<(String, Option<(u64, u64)>)>,
    pub(crate) mounted_rw: bool,
    pub(crate) discard: Option<bool>,
    /// Bytes of the source chosen with `select`. `None` is the whole source.
    region: Option<(u64, u64)>,
    probe: Probe,
    advisories: RefCell<Vec<String>>,
}

/// Whether storage occupying `extent` of the source can touch the selected `region`.
/// An unknown place and an unnarrowed source both count as an overlap.
fn overlaps(region: Option<(u64, u64)>, extent: Option<(u64, u64)>) -> bool {
    match (region, extent) {
        (Some(region), Some(extent)) => paths::overlaps(region, extent),
        _ => true,
    }
}

impl Source {
    /// Resolve a disk, partition, image or mounted directory. Reads kernel facts only;
    /// the source itself is not opened.
    pub(crate) fn resolve(path: &Path) -> Result<Self> {
        Self::resolve_with(path, Probe::host())
    }

    pub(crate) fn resolve_with(path: &Path, probe: Probe) -> Result<Self> {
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

        let sys = probe.sys.as_path();
        let block = metadata
            .file_type()
            .is_block_device()
            .then(|| metadata.rdev());
        let mut discard = None;
        if let Some(dev) = block {
            let node = fs::canonicalize(sys_device(sys, dev))?;
            let disk = disk_of(&node)?;
            discard = fs::read_to_string(disk.join("queue/discard_max_bytes"))
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .map(|n| n > 0);
        }
        let image = metadata.is_file().then(|| (metadata.dev(), metadata.ino()));
        let root = match (block, image) {
            (Some(dev), _) => Root::Block(dev),
            (None, Some(id)) => Root::Image(id),
            (None, None) => return Err(Error::Invalid("source has no identity".into())),
        };
        let inventory = inventory_at(sys, &probe.dev, block, image, false)?;
        // A mount of the disk that holds a source partition covers the same bytes.
        let mut watched: HashSet<u64> = inventory.devices.clone();
        for dev in &inventory.devices {
            let node = fs::canonicalize(sys_device(sys, *dev))?;
            let disk = disk_of(&node)?;
            if disk != node {
                watched.insert(super::device_id(&fs::read_to_string(disk.join("dev"))?)?);
            }
        }
        let place = |dev: u64| extent(sys, &probe.dev, root, dev);
        let mut mounts = Vec::new();
        for mount in source_mounts(&watched, &probe.mountinfo()?)? {
            let extent = place(mount.device)?;
            mounts.push((mount, extent));
        }
        let names: Vec<_> = watched
            .iter()
            .filter(|dev| !mounts.iter().any(|(m, _)| m.device == **dev))
            .filter_map(|dev| Some((*dev, sys_name(sys, *dev)?)))
            .collect();
        let mut hidden = Vec::new();
        for (dev, name) in active_filesystems(sys, &names)? {
            hidden.push((name, place(dev)?));
        }
        hidden.sort();
        let mut source = Self {
            mount_points: mounts.iter().map(|(m, _)| m.point.clone()).collect(),
            mounted_rw: false,
            path,
            metadata,
            kind,
            inventory,
            root,
            mounts,
            hidden,
            discard,
            region: None,
            probe,
            advisories: RefCell::new(Vec::new()),
        };
        source.mounted_rw = source.writable_overlap();
        Ok(source)
    }

    fn writable_overlap(&self) -> bool {
        self.mounts
            .iter()
            .any(|(m, extent)| overlaps(self.region, *extent) && !m.filesystem_read_only)
    }

    /// Narrow the in-use and output judgments to one byte range of the source.
    ///
    /// A mount or an active filesystem elsewhere on the same disk stops counting only
    /// when sysfs proves that it shares no byte with the range. Fails for a mounted
    /// directory, which names a filesystem and not a disk.
    pub(crate) fn select(&mut self, start: u64, len: u64) -> Result<()> {
        if self.kind == "MountedPath" {
            return Err(Error::Usage(
                "--partition, --offset and --length select bytes of a disk or image, not of a mounted directory"
                    .into(),
            ));
        }
        self.region = Some((start, len));
        self.mounted_rw = self.writable_overlap();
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

    /// Report whether any storage overlapping the selected bytes is mounted.
    pub(crate) fn mounted(&self) -> bool {
        self.kind == "MountedPath"
            || self
                .mounts
                .iter()
                .any(|(_, extent)| overlaps(self.region, *extent))
    }

    /// Every use of the source's storage, in the form shared by all operating systems.
    pub(crate) fn uses(&self) -> Vec<Use> {
        let mut uses = Vec::new();
        for (m, extent) in &self.mounts {
            let point = crate::agent::quoted(&m.point.to_string_lossy());
            uses.push(Use {
                place: m.point.display().to_string(),
                device: format!("{}:{}", libc::major(m.device), libc::minor(m.device)),
                fs_type: m.fs_type.clone(),
                writable: if m.filesystem_read_only {
                    Writable::No
                } else {
                    Writable::Yes
                },
                view_read_only: m.view_read_only,
                journal_replay_disabled: m.no_recovery,
                overlaps_selection: overlaps(self.region, *extent),
                release: vec![
                    format!("Stop programs that write to it, then unmount it yourself: umount {point}"),
                    format!(
                        "Or make the whole filesystem read-only yourself: mount -o remount,ro {point} (a read-only bind mount is not enough)"
                    ),
                ],
            });
        }
        for (name, extent) in &self.hidden {
            uses.push(Use {
                place: format!("device {name}"),
                device: name.clone(),
                fs_type: "no mount visible to this process".into(),
                writable: Writable::Unknown,
                view_read_only: false,
                journal_replay_disabled: false,
                overlaps_selection: overlaps(self.region, *extent),
                release: vec![
                    "Run necrofs where that mount is visible, or unmount it there first.".into(),
                ],
            });
        }
        uses
    }

    fn undetermined(&self) -> Vec<String> {
        if self.kind == "MountedPath" && self.mounts.is_empty() {
            vec![
                "the directory is on a mounted filesystem whose mount record was not found, so its mode cannot be determined."
                    .into(),
            ]
        } else {
            Vec::new()
        }
    }

    /// Decide whether the selected bytes can change while they are read.
    /// Accepts unmounted storage, and storage whose every overlapping filesystem is read-only
    /// in its super options. Anything writable or undeterminable is refused with exit code 22
    /// and a description of where, why and what the user can do. Nothing is ever remounted.
    pub(crate) fn access(&self) -> Result<Access> {
        access::judge(&self.uses(), &self.undetermined())
    }

    /// Warnings that describe how the accepted source is attached. Call after `access`.
    pub(crate) fn warnings(&self) -> Vec<String> {
        access::attached(&self.uses(), &self.advisories.borrow())
    }

    /// Describe the selected bytes and every use of the source's storage for a report.
    pub(crate) fn state(&self) -> serde_json::Value {
        let mut state = access::state(&self.access(), self.region, &self.uses());
        let mounts: Vec<_> = self
            .mounts
            .iter()
            .map(|(m, extent)| {
                serde_json::json!({
                    "mount_point": m.point.to_string_lossy(),
                    "device": format!("{}:{}", libc::major(m.device), libc::minor(m.device)),
                    "fs_type": m.fs_type,
                    "filesystem_read_only": m.filesystem_read_only,
                    "mount_read_only": m.view_read_only,
                    "journal_replay_disabled": m.no_recovery,
                    "overlaps_selection": overlaps(self.region, *extent),
                })
            })
            .collect();
        state["mounts"] = mounts.into();
        state["active_elsewhere"] = self
            .hidden
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>()
            .into();
        state
    }

    /// Look at the source again between read phases and at the end.
    /// Any change of identity, size, modification time or mount state stops the run:
    /// a mount made meanwhile may have replayed the journal, and a writable one changes bytes.
    pub(crate) fn recheck(&self) -> Result<()> {
        let mut fresh = Self::resolve_with(&self.path, self.probe.clone())?;
        if let Some((start, len)) = self.region {
            fresh.select(start, len)?;
        }
        let stamp = |m: &Metadata| {
            (
                m.dev(),
                m.ino(),
                m.rdev(),
                m.len(),
                m.mtime(),
                m.mtime_nsec(),
            )
        };
        if stamp(&fresh.metadata) != stamp(&self.metadata) {
            return Err(Error::Invalid(
                "source changed while it was being read; the results were discarded".into(),
            ));
        }
        access::recheck(&self.uses(), &fresh.uses(), &fresh.undetermined())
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
        if self.inventory.images.contains(&(m.dev(), m.ino())) || !(m.is_file() || m.is_dir()) {
            return Err(refused());
        }
        if self.inventory.devices.contains(&m.dev()) {
            // Another partition of the same disk is acceptable only when sysfs proves
            // that it cannot overlap the selected bytes. Say so even then.
            let known = extent(&self.probe.sys, &self.probe.dev, self.root, m.dev())?;
            if known.is_none() || overlaps(self.region, known) {
                return Err(refused());
            }
            self.advisories
                .borrow_mut()
                .push(access::same_disk_output(output));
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
            && self.region == other.region
            && self.inventory == other.inventory
    }

    /// Guard both directions, including files hosted on a block target and nested loop backing stores.
    pub(crate) fn guard_block(&self, path: &Path) -> Result<Self> {
        if !fs::metadata(path)?.file_type().is_block_device() {
            return Err(Error::Output("expected a block device".into()));
        }
        let target = Self::resolve_with(path, self.probe.clone())?;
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

    /// Validate the SQLite file, its scan progress file and every companion SQLite can create.
    pub(crate) fn guard_catalog(&self, catalog: &Path) -> Result<()> {
        for path in paths::with_sidecars(catalog) {
            self.assert_not_on_source(&path)?;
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
            root: Root::Image((metadata.dev(), metadata.ino())),
            metadata,
            inventory,
            mount_points: Vec::new(),
            mounts: Vec::new(),
            hidden: Vec::new(),
            mounted_rw: false,
            discard: None,
            region: None,
            probe: Probe::host(),
            advisories: RefCell::new(Vec::new()),
        }
    }

    /// A fabricated sysfs with one loop device (7:1) attached to `image`.
    fn loop_host(image: &Path, offset: u64, limit: u64) -> tempfile::TempDir {
        use std::os::unix::ffi::OsStrExt;
        let dir = tempfile::tempdir().unwrap();
        let node = dir.path().join("class/block/loop1");
        for part in ["holders", "slaves", "loop"] {
            fs::create_dir_all(node.join(part)).unwrap();
        }
        fs::write(node.join("dev"), "7:1").unwrap();
        fs::write(node.join("loop/backing_file"), image.as_os_str().as_bytes()).unwrap();
        fs::write(node.join("loop/offset"), offset.to_string()).unwrap();
        fs::write(node.join("loop/sizelimit"), limit.to_string()).unwrap();
        fs::create_dir_all(dir.path().join("dev/block")).unwrap();
        symlink(&node, dir.path().join("dev/block/7:1")).unwrap();
        dir
    }

    fn table(text: &str) -> std::rc::Rc<RefCell<Vec<u8>>> {
        std::rc::Rc::new(RefCell::new(text.as_bytes().to_vec()))
    }

    const RO: &str = "30 1 7:1 / /mnt/evidence ro,relatime - ext4 /dev/loop1 ro\n";
    const RW: &str = "30 1 7:1 / /mnt/evidence rw,relatime - ext4 /dev/loop1 rw\n";
    // A read-only bind: the view is read-only, the filesystem is not.
    const VIEW_ONLY: &str = "31 1 7:1 / /srv/ro ro,relatime - ext4 /dev/loop1 rw\n";

    #[test]
    fn accepts_unmounted_and_read_only_filesystems_only() {
        let image = tempfile::NamedTempFile::new().unwrap();
        let host = loop_host(image.path(), 0, 0);
        let resolve =
            |text: &str| Source::resolve_with(image.path(), Probe::fixed(host.path(), table(text)));
        let unmounted = resolve("").unwrap();
        assert_eq!(unmounted.access().unwrap(), Access::Unmounted);
        assert!(unmounted.warnings().is_empty() && !unmounted.mounted());
        let read_only = resolve(RO).unwrap();
        assert_eq!(read_only.access().unwrap(), Access::ReadOnlyMount);
        assert_eq!(read_only.warnings(), ["READ_ONLY_MOUNT"]);
        assert!(read_only.mounted() && !read_only.mounted_rw);
        assert_eq!(read_only.state()["access"], "read_only_mount");
        // Output inside a read-only mount of the source stays forbidden.
        assert_eq!(read_only.mount_points, [PathBuf::from("/mnt/evidence")]);
        for (text, place, why) in [
            (RW, "/mnt/evidence", "mounted read-write"),
            (VIEW_ONLY, "/srv/ro", "read-only view"),
        ] {
            let refused = resolve(text).unwrap();
            let error = refused.access().unwrap_err();
            let message = error.to_string();
            assert_eq!(error.code(), 22, "{message}");
            assert!(
                message.contains(place) && message.contains(why),
                "{message}"
            );
            assert!(message.contains("device 7:1"), "{message}");
            // The user is told what to do. The tool does not do it.
            assert!(message.contains(&format!("umount {place}")), "{message}");
            assert!(
                message.contains(&format!("mount -o remount,ro {place}")),
                "{message}"
            );
            assert!(message.contains("never unmounts or remounts"), "{message}");
            assert_eq!(refused.state()["access"], "refused");
        }
        // One read-only mount does not excuse a writable mount of the same storage.
        let both = [RO, VIEW_ONLY].concat();
        assert_eq!(resolve(&both).unwrap().access().unwrap_err().code(), 22);
        // An unreadable record is a refusal, not a guess.
        for broken in [
            "30 1 7:1 / /mnt ro - ext4 dev\n",
            "30 1 7:1 / /mnt nodev - ext4 dev defaults\n",
        ] {
            assert_eq!(resolve(broken).err().unwrap().code(), 22, "{broken}");
        }
    }

    #[test]
    fn refuses_a_filesystem_active_outside_this_namespace() {
        let image = tempfile::NamedTempFile::new().unwrap();
        let host = loop_host(image.path(), 0, 0);
        fs::create_dir_all(host.path().join("fs/ext4/loop1")).unwrap();
        let hidden =
            Source::resolve_with(image.path(), Probe::fixed(host.path(), table(""))).unwrap();
        let error = hidden.access().unwrap_err();
        assert_eq!(error.code(), 22);
        assert!(error.to_string().contains("loop1 (ext4)"), "{error}");
        assert!(
            error.to_string().contains("cannot be determined"),
            "{error}"
        );
        // The same device with a visible read-only mount is decided by that mount.
        let visible =
            Source::resolve_with(image.path(), Probe::fixed(host.path(), table(RO))).unwrap();
        assert_eq!(visible.access().unwrap(), Access::ReadOnlyMount);
    }

    #[test]
    fn recheck_stops_when_the_source_becomes_writable_or_gets_mounted() {
        let image = tempfile::NamedTempFile::new().unwrap();
        let host = loop_host(image.path(), 0, 0);
        let mounts = table(RO);
        let source =
            Source::resolve_with(image.path(), Probe::fixed(host.path(), mounts.clone())).unwrap();
        source.access().unwrap();
        source.recheck().unwrap();
        *mounts.borrow_mut() = RW.as_bytes().to_vec();
        let error = source.recheck().unwrap_err();
        assert_eq!(error.code(), 22);
        assert!(error.to_string().contains("became writable"), "{error}");
        // Unmounted at the start, mounted read-only meanwhile: that mount may have replayed the journal.
        let mounts = table("");
        let source =
            Source::resolve_with(image.path(), Probe::fixed(host.path(), mounts.clone())).unwrap();
        source.recheck().unwrap();
        *mounts.borrow_mut() = RO.as_bytes().to_vec();
        let error = source.recheck().unwrap_err();
        assert_eq!(error.code(), 22);
        assert!(error.to_string().contains("mount state"), "{error}");
        // Writing to the image itself is noticed as well.
        let source =
            Source::resolve_with(image.path(), Probe::fixed(host.path(), table(""))).unwrap();
        fs::write(image.path(), b"changed").unwrap();
        assert_eq!(source.recheck().unwrap_err().code(), 1);
    }

    #[test]
    fn a_writable_part_of_the_disk_matters_only_if_it_overlaps_the_selection() {
        const MIB: u64 = 1 << 20;
        let image = tempfile::NamedTempFile::new().unwrap();
        // The loop device covers bytes 1 MiB..2 MiB of the disk image and is mounted read-write.
        let host = loop_host(image.path(), MIB, MIB);
        let resolve = |start, len| {
            let mut source =
                Source::resolve_with(image.path(), Probe::fixed(host.path(), table(RW))).unwrap();
            source.select(start, len).unwrap();
            source
        };
        let apart = resolve(4 * MIB, MIB);
        assert_eq!(apart.access().unwrap(), Access::Unmounted);
        assert!(apart.warnings()[0].starts_with("SAME_DISK_IN_USE /mnt/evidence"));
        assert_eq!(apart.state()["mounts"][0]["overlaps_selection"], false);
        for (start, len) in [
            (MIB, MIB),
            (MIB + 4096, 4096),
            (0, MIB + 1),
            (2 * MIB - 1, MIB),
        ] {
            assert_eq!(
                resolve(start, len).access().unwrap_err().code(),
                22,
                "{start}+{len}"
            );
        }
        // Touching ranges do not overlap.
        assert!(resolve(0, MIB).access().is_ok() && resolve(2 * MIB, MIB).access().is_ok());
        // Without a stated range the relation is unknown and treated as an overlap.
        fs::remove_file(host.path().join("class/block/loop1/loop/offset")).unwrap();
        assert_eq!(resolve(4 * MIB, MIB).access().unwrap_err().code(), 22);
        // The whole image always overlaps.
        let whole =
            Source::resolve_with(image.path(), Probe::fixed(host.path(), table(RW))).unwrap();
        assert_eq!(whole.access().unwrap_err().code(), 22);
    }

    #[test]
    fn partition_extents_come_from_sysfs_sectors() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let disk = root.join("devices/sdz");
        let part = disk.join("sdz2");
        fs::create_dir_all(&part).unwrap();
        fs::write(disk.join("dev"), "8:0").unwrap();
        fs::write(part.join("dev"), "8:2").unwrap();
        fs::write(part.join("partition"), "2").unwrap();
        fs::write(part.join("start"), "4096\n").unwrap();
        fs::write(part.join("size"), "2048\n").unwrap();
        fs::create_dir_all(root.join("dev/block")).unwrap();
        symlink(&disk, root.join("dev/block/8:0")).unwrap();
        symlink(&part, root.join("dev/block/8:2")).unwrap();
        let whole = Root::Block(libc::makedev(8, 0));
        let at = |source, dev| extent(root, &root.join("nodes"), source, dev).unwrap();
        assert_eq!(
            at(whole, libc::makedev(8, 2)),
            Some((4096 * 512, 2048 * 512))
        );
        assert_eq!(at(whole, libc::makedev(8, 0)), Some((0, u64::MAX)));
        // Seen from the partition, the position of its disk or of a stranger is unknown.
        let partition = Root::Block(libc::makedev(8, 2));
        assert_eq!(at(partition, libc::makedev(8, 0)), None);
        assert_eq!(at(whole, libc::makedev(9, 9)), None);
        let region = Some((0, 4096 * 512));
        assert!(!overlaps(region, at(whole, libc::makedev(8, 2))));
        assert!(overlaps(region, None));
        assert!(overlaps(None, at(whole, libc::makedev(8, 2))));
    }

    #[test]
    fn an_alias_link_names_the_same_source_as_the_path_it_points_to() {
        // udev offers the same device under /dev/disk/by-id, by-uuid, by-path and
        // /dev/mapper. Such a link is followed before anything is judged. A link to an
        // image file stands in for it here: no device node can be made without root.
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("disk.img");
        fs::write(&image, [0u8; 4096]).unwrap();
        let by_id = dir.path().join("by-id");
        fs::create_dir(&by_id).unwrap();
        let alias = by_id.join("usb-Vendor_Model_0123456789-0:0");
        symlink("../disk.img", &alias).unwrap();
        // A link to the link, as by-uuid next to by-id would be.
        let second = dir.path().join("second-alias");
        symlink(&alias, &second).unwrap();
        // A made-up sysfs that lists no block device at all.
        let sys = tempfile::tempdir().unwrap();
        fs::create_dir_all(sys.path().join("class/block")).unwrap();
        let resolve =
            |path: &Path| Source::resolve_with(path, Probe::fixed(sys.path(), table(""))).unwrap();
        let direct = resolve(&image);
        for link in [&alias, &second] {
            let through = resolve(link);
            assert_eq!(through.path, direct.path, "{link:?}");
            assert_eq!(through.kind, "ImageFile");
            assert!(through.same_storage(&direct) && direct.same_storage(&through));
            assert_eq!(through.access().unwrap(), Access::Unmounted);
            // Output named through either spelling is the source itself.
            for output in [link.as_path(), image.as_path()] {
                assert!(
                    matches!(through.assert_not_on_source(output), Err(Error::Output(_))),
                    "{output:?}"
                );
            }
        }
        // A link that points nowhere is an error, not another source.
        let broken = by_id.join("gone");
        symlink("../missing.img", &broken).unwrap();
        assert!(Source::resolve_with(&broken, Probe::fixed(sys.path(), table(""))).is_err());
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
