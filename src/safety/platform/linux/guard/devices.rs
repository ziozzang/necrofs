use super::super::device_id;
use crate::{
    error::{Error, Result},
    safety::platform::linux::{LoopBacking, loop_identity},
};
use std::{
    collections::{HashMap, HashSet},
    fs,
    io::ErrorKind,
    os::unix::{
        ffi::OsStrExt,
        fs::{FileTypeExt, MetadataExt},
    },
    path::{Path, PathBuf},
};

/// Return the sysfs lookup path for a Linux device number.
pub(super) fn sys_device(root: &Path, dev: u64) -> PathBuf {
    root.join(format!(
        "dev/block/{}:{}",
        libc::major(dev),
        libc::minor(dev)
    ))
}

type Identity = (u64, u64);

fn sys_id(node: &Path) -> Result<u64> {
    device_id(&fs::read_to_string(node.join("dev"))?)
}

// A deleted or namespace-local backing pathname may be unavailable to stat.
// Query only the kernel identity, never data sectors, on a verified loop node.
fn loop_status(sys: &Path, dev_root: &Path) -> Result<Option<LoopBacking>> {
    let dev = sys_id(sys)?;
    if libc::major(dev) != 7 {
        return Err(Error::Invalid("expected a loop device".into()));
    }
    let node = dev_root.join(
        sys.file_name()
            .ok_or_else(|| Error::Invalid("missing loop name".into()))?,
    );
    loop_identity(&node, dev)
}

fn backing_identity(sys: &Path, dev_root: &Path, strict: bool) -> Result<Option<LoopBacking>> {
    let backing = sys.join("loop/backing_file");
    let name = match fs::read(&backing) {
        Ok(name) => name,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(Error::Invalid(format!(
                "cannot read {}: {e}",
                backing.display()
            )));
        }
    };
    identify_active_backing(sys, strict, &name, || loop_status(sys, dev_root))
}

fn identify_active_backing(
    sys: &Path,
    strict: bool,
    name: &[u8],
    status: impl FnOnce() -> Result<Option<LoopBacking>>,
) -> Result<Option<LoopBacking>> {
    // In another mount namespace the same spelling may name a different inode.
    let error = match status() {
        Ok(identity) => return Ok(identity),
        Err(_) if !sys.join("loop/backing_file").try_exists()? => return Ok(None),
        Err(Error::Io(e))
            if !strict && matches!(e.kind(), ErrorKind::PermissionDenied | ErrorKind::NotFound) =>
        {
            e
        }
        Err(e) => {
            return Err(Error::Invalid(format!(
                "cannot identify active loop {}: {e}",
                sys.display()
            )));
        }
    };
    let name = name.strip_suffix(b"\n").unwrap_or(name);
    let path = Path::new(std::ffi::OsStr::from_bytes(name));
    if path.is_absolute()
        && !name.ends_with(b" (deleted)")
        && let Ok(meta) = fs::metadata(path)
    {
        return Ok(Some(if meta.file_type().is_block_device() {
            LoopBacking::Device(meta.rdev())
        } else {
            LoopBacking::Image(meta.dev(), meta.ino())
        }));
    }
    Err(Error::Invalid(format!(
        "cannot identify active loop backing file for {}: {error}",
        sys.display()
    )))
}

fn loop_aliases(
    root: &Path,
    dev_root: &Path,
    strict: bool,
) -> Result<HashMap<LoopBacking, Vec<u64>>> {
    let mut aliases = HashMap::<_, Vec<_>>::new();
    for entry in fs::read_dir(root.join("class/block"))? {
        let entry = entry?;
        let name = entry.file_name();
        if !name
            .as_encoded_bytes()
            .strip_prefix(b"loop")
            .is_some_and(|n| !n.is_empty() && n.iter().all(u8::is_ascii_digit))
        {
            continue;
        }
        let node = entry.path();
        if let Some(image) = backing_identity(&node, dev_root, strict)? {
            match sys_id(&node) {
                Ok(dev) => aliases.entry(image).or_default().push(dev),
                Err(Error::Io(e)) if e.kind() == ErrorKind::NotFound && !node.try_exists()? => {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
    }
    Ok(aliases)
}

/// Find the disk owning a sysfs partition, propagating metadata errors.
pub(super) fn disk_of(node: &Path) -> Result<&Path> {
    if node.join("partition").try_exists()? {
        node.parent()
            .ok_or_else(|| Error::Invalid("missing partition parent".into()))
    } else {
        Ok(node)
    }
}

#[derive(Default, PartialEq, Eq)]
pub(super) struct Inventory {
    pub(super) devices: HashSet<u64>,
    pub(super) images: HashSet<Identity>,
}

/// What the caller named as the source, for comparing byte ranges on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Root {
    Block(u64),
    Image(Identity),
}

fn sys_number(path: PathBuf) -> Result<Option<u64>> {
    match fs::read_to_string(&path) {
        Ok(text) => Ok(text.trim().parse().ok()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Kernel name of a block device, as used under /sys/fs/<driver>/.
pub(super) fn sys_name(root: &Path, dev: u64) -> Option<String> {
    let node = fs::canonicalize(sys_device(root, dev)).ok()?;
    Some(node.file_name()?.to_str()?.to_owned())
}

/// Byte range `dev` occupies inside the source, when sysfs states it exactly:
/// the source itself, one of its partitions, or a loop device (and its partitions) on the image.
/// `None` means the relation cannot be established and callers must assume an overlap.
pub(super) fn extent(
    root: &Path,
    dev_root: &Path,
    source: Root,
    dev: u64,
) -> Result<Option<(u64, u64)>> {
    if source == Root::Block(dev) {
        return Ok(Some((0, u64::MAX)));
    }
    let node = match fs::canonicalize(sys_device(root, dev)) {
        Ok(node) => node,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let disk = disk_of(&node)?;
    let inner = if disk == node {
        Some((0, u64::MAX))
    } else {
        // Partition start and size are in 512-byte sectors whatever the logical block size.
        match (
            sys_number(node.join("start"))?,
            sys_number(node.join("size"))?,
        ) {
            (Some(start), Some(size)) => start.checked_mul(512).zip(size.checked_mul(512)),
            _ => None,
        }
    };
    let Some((start, len)) = inner else {
        return Ok(None);
    };
    let disk_dev = sys_id(disk)?;
    match source {
        Root::Block(id) if id == disk_dev && disk != node => Ok(Some((start, len))),
        Root::Image((image_dev, ino))
            if libc::major(disk_dev) == 7
                && backing_identity(disk, dev_root, false)?
                    == Some(LoopBacking::Image(image_dev, ino)) =>
        {
            let (Some(offset), Some(limit)) = (
                sys_number(disk.join("loop/offset"))?,
                sys_number(disk.join("loop/sizelimit"))?,
            ) else {
                return Ok(None);
            };
            let len = if disk == node && limit != 0 {
                limit
            } else {
                len
            };
            Ok(offset.checked_add(start).map(|start| (start, len)))
        }
        _ => Ok(None),
    }
}

pub(super) fn inventory_at(
    root: &Path,
    dev_root: &Path,
    block: Option<u64>,
    image: Option<Identity>,
    strict_host: bool,
) -> Result<Inventory> {
    let mut found = Inventory::default();
    let aliases = loop_aliases(root, dev_root, false)?;
    let mut work = Vec::new();
    if let Some(dev) = block {
        work.push(LoopBacking::Device(dev));
    }
    if let Some((dev, ino)) = image {
        work.push(LoopBacking::Image(dev, ino));
    }
    while let Some(id) = work.pop() {
        let fresh = match id {
            LoopBacking::Image(dev, ino) => found.images.insert((dev, ino)),
            LoopBacking::Device(dev) => found.devices.insert(dev),
        };
        if !fresh {
            continue;
        }
        if let Some(loops) = aliases.get(&id) {
            work.extend(loops.iter().copied().map(LoopBacking::Device));
        }
        let LoopBacking::Device(dev) = id else {
            continue;
        };
        let node = fs::canonicalize(sys_device(root, dev))?;
        let disk = disk_of(&node)?;
        // A loop partition may have an extended device number. Query its
        // parent loop directly. Also require kernel identity for any loop
        // hosting an output path, while collecting the identities we compare.
        let identity = if (strict_host || disk != node) && libc::major(sys_id(disk)?) == 7 {
            let backing = loop_status(disk, dev_root)
                .map_err(|e| {
                    Error::Output(format!(
                        "cannot verify backing store of {}: {e}",
                        disk.display()
                    ))
                })?
                .ok_or_else(|| Error::Output(format!("detached loop {}", disk.display())))?;
            Some(backing)
        } else {
            backing_identity(disk, dev_root, false)?
        };
        if let Some(backing) = identity {
            work.push(backing);
        }
        // A partition can inherit a stack from its disk. Follow the disk's
        // underlying devices without expanding its independent partitions.
        let parent_holders = (disk != node).then(|| disk.join("holders"));
        for edges in [node.join("holders"), disk.join("slaves")]
            .into_iter()
            .chain(parent_holders)
        {
            for entry in fs::read_dir(edges)? {
                work.push(LoopBacking::Device(sys_id(&entry?.path())?));
            }
        }
        for entry in fs::read_dir(&node)? {
            let entry = entry?;
            let child = entry.path();
            if entry.file_type()?.is_dir() && child.join("partition").try_exists()? {
                work.push(LoopBacking::Device(sys_id(&child)?));
            }
        }
    }
    Ok(found)
}

impl Inventory {
    // Follow the storage containing a file, without declaring distinct files
    // on the same host filesystem to be the same extent.
    pub(super) fn storage_overlaps(&self, host: u64) -> Result<bool> {
        self.storage_overlaps_at(host, Path::new("/sys"), Path::new("/dev"))
    }

    fn storage_overlaps_at(&self, host: u64, root: &Path, dev_root: &Path) -> Result<bool> {
        if self.devices.is_empty() && self.images.is_empty() {
            return Ok(false);
        }
        let mut pending = vec![host];
        let mut seen = HashSet::new();
        while let Some(dev) = pending.pop() {
            if !seen.insert(dev) {
                continue;
            }
            if self.devices.contains(&dev) {
                return Ok(true);
            }
            if !sys_device(root, dev).try_exists()? {
                if !self.devices.is_empty() {
                    return Err(Error::Output(
                        "cannot establish the host filesystem's backing device".into(),
                    ));
                }
                continue;
            }
            let host = inventory_at(root, dev_root, Some(dev), None, true)?;
            if !self.devices.is_disjoint(&host.devices) || !self.images.is_disjoint(&host.images) {
                return Ok(true);
            }
            pending.extend(host.images.iter().map(|id| id.0));
        }
        Ok(false)
    }

    pub(super) fn host_overlaps(&self, other: &Self) -> Result<bool> {
        for &(dev, _) in &self.images {
            if other.storage_overlaps(dev)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    // Kernel exclusive opens serialize access to one device, but not to a
    // second loop node separately attached to the same bytes.
    pub(super) fn check_destructive_aliases(&self, target: u64) -> Result<()> {
        let root = Path::new("/sys");
        let visible = loop_aliases(root, Path::new("/dev"), false)?;
        if visible != loop_aliases(root, Path::new("/dev"), true)? {
            return Err(Error::Output(
                "loop backing identities changed or differ across namespaces".into(),
            ));
        }
        self.check_aliases_at(root, target, visible, &fs::read("/proc/self/mountinfo")?)
    }

    fn check_aliases_at(
        &self,
        root: &Path,
        target: u64,
        visible: HashMap<LoopBacking, Vec<u64>>,
        mountinfo: &[u8],
    ) -> Result<()> {
        // Only holders in the selected device's own stack participate in its
        // exclusive claim. Another mapping can cover the same underlying sectors.
        let mut stack = HashSet::new();
        let mut pending = vec![target];
        while let Some(dev) = pending.pop() {
            if stack.insert(dev) {
                let node = fs::canonicalize(sys_device(root, dev))?;
                for e in fs::read_dir(disk_of(&node)?.join("slaves"))? {
                    pending.push(sys_id(&e?.path())?);
                }
            }
        }
        let mut overlapping = self.devices.clone();
        for dev in &self.devices {
            let node = fs::canonicalize(sys_device(root, *dev))?;
            let disk = disk_of(&node)?;
            if disk != node {
                overlapping.insert(sys_id(disk)?);
            }
        }
        if !super::mounts::source_mounts(&overlapping, mountinfo)?.is_empty() {
            return Err(Error::Output("target storage is mounted".into()));
        }
        for dev in &overlapping {
            for holder in fs::read_dir(sys_device(root, *dev).join("holders"))? {
                if !stack.contains(&sys_id(&holder?.path())?) {
                    return Err(Error::Output(
                        "another active mapping uses the target storage".into(),
                    ));
                }
            }
        }
        for (backing, nodes) in visible {
            let related = match backing {
                LoopBacking::Image(dev, ino) => self.images.contains(&(dev, ino)),
                LoopBacking::Device(dev) => overlapping.contains(&dev),
            };
            if related && (nodes.len() != 1 || matches!(backing, LoopBacking::Device(_))) {
                return Err(Error::Output("shared loop backing store".into()));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    #[test]
    fn inventory_includes_stacked_members() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("class/block")).unwrap();
        for id in ["9:0", "8:3", "8:4"] {
            let node = root.join("dev/block").join(id);
            for rel in ["holders", "slaves"] {
                fs::create_dir_all(node.join(rel)).unwrap();
            }
            fs::write(node.join("dev"), id).unwrap();
        }
        let devices = root.join("dev/block");
        let disk = root.join("disk");
        fs::create_dir(&disk).unwrap();
        fs::write(disk.join("dev"), "8:0").unwrap();
        fs::create_dir(disk.join("slaves")).unwrap();
        fs::create_dir(disk.join("holders")).unwrap();
        for id in ["8:3", "8:4"] {
            fs::rename(devices.join(id), disk.join(id)).unwrap();
            fs::write(disk.join(id).join("partition"), "1").unwrap();
            symlink(disk.join(id), devices.join(id)).unwrap();
        }
        symlink("../../8:3", root.join("dev/block/9:0/slaves/member")).unwrap();
        symlink(
            root.join("dev/block/9:0"),
            root.join("dev/block/8:3/holders/array"),
        )
        .unwrap();
        // A mapping may hold the whole disk even when the source is a partition.
        symlink(devices.join("9:0"), disk.join("holders/whole")).unwrap();
        let part = inventory_at(
            root,
            &root.join("nodes"),
            Some(libc::makedev(8, 4)),
            None,
            false,
        )
        .unwrap();
        assert!(part.devices.contains(&libc::makedev(9, 0)));
        let ids = inventory_at(
            root,
            &root.join("nodes"),
            Some(libc::makedev(9, 0)),
            None,
            false,
        )
        .unwrap()
        .devices;
        assert!(ids.contains(&libc::makedev(8, 3)));
        assert!(!ids.contains(&libc::makedev(8, 4)));
    }

    #[test]
    fn partition_rejects_parent_holder_and_loop() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let disk = root.join("disk");
        let part = disk.join("part");
        let dev = libc::makedev(8, 1);
        for node in [&disk, &part] {
            fs::create_dir_all(node.join("holders")).unwrap();
            fs::create_dir(node.join("slaves")).unwrap();
        }
        fs::write(disk.join("dev"), "8:0").unwrap();
        fs::write(part.join("dev"), "8:1").unwrap();
        fs::write(part.join("partition"), "1").unwrap();
        fs::create_dir_all(root.join("dev/block")).unwrap();
        symlink(&part, root.join("dev/block/8:1")).unwrap();
        symlink(&disk, root.join("dev/block/8:0")).unwrap();
        let inventory = Inventory {
            devices: HashSet::from([dev]),
            ..Default::default()
        };
        let sibling = b"1 0 8:2 / /sibling rw - ext4 /dev/mock rw";
        inventory
            .check_aliases_at(root, dev, HashMap::new(), sibling)
            .unwrap();
        let whole = b"1 0 8:0 / /whole rw - ext4 /dev/mock rw";
        assert!(matches!(
            inventory.check_aliases_at(root, dev, HashMap::new(), whole),
            Err(Error::Output(_))
        ));
        let alias = HashMap::from([(
            LoopBacking::Device(libc::makedev(8, 0)),
            vec![libc::makedev(7, 1)],
        )]);
        let loop_result = inventory.check_aliases_at(root, dev, alias, b"");
        let holder = disk.join("holders/mapper");
        fs::create_dir(&holder).unwrap();
        fs::write(holder.join("dev"), "253:0").unwrap();
        let holder_result = inventory.check_aliases_at(root, dev, HashMap::new(), b"");
        assert!(
            matches!(holder_result, Err(Error::Output(_)))
                && matches!(loop_result, Err(Error::Output(_))),
            "holder={holder_result:?} loop={loop_result:?}"
        );
    }

    #[test]
    fn extended_loop_partition_requires_kernel_identity() {
        let work = tempfile::tempdir().unwrap();
        let root = work.path();
        // The class listing need not supply an alias (e.g. a loop attached
        // between enumeration and following the partition's dev/block link).
        fs::create_dir_all(root.join("class/block")).unwrap();
        let disk = root.join("devices/virtual/block/loop42");
        let part = disk.join("loop42p1");
        for node in [&disk, &part] {
            fs::create_dir_all(node.join("holders")).unwrap();
            fs::create_dir(node.join("slaves")).unwrap();
        }
        fs::create_dir(disk.join("loop")).unwrap();
        let backing = root.join("image");
        fs::write(&backing, []).unwrap();
        fs::write(
            disk.join("loop/backing_file"),
            backing.as_os_str().as_bytes(),
        )
        .unwrap();
        fs::write(disk.join("dev"), "7:42").unwrap();
        fs::write(part.join("dev"), "259:5").unwrap();
        fs::write(part.join("partition"), "1").unwrap();
        fs::create_dir_all(root.join("dev/block")).unwrap();
        symlink(&part, root.join("dev/block/259:5")).unwrap();
        symlink(&disk, root.join("dev/block/7:42")).unwrap();
        let source = Inventory {
            images: HashSet::from([(1, 2)]),
            ..Default::default()
        };
        for missing_sysfs_name in [false, true] {
            if missing_sysfs_name {
                fs::remove_file(disk.join("loop/backing_file")).unwrap();
            }
            let partition_source = inventory_at(
                root,
                &root.join("nodes"),
                Some(libc::makedev(259, 5)),
                None,
                false,
            );
            assert!(
                matches!(partition_source, Err(Error::Output(_))),
                "source accepted a pathname without ioctl"
            );
            let err = source
                .storage_overlaps_at(libc::makedev(259, 5), root, &root.join("nodes"))
                .unwrap_err();
            assert!(
                err.to_string().contains("cannot verify backing store"),
                "{err}"
            );
        }
    }

    #[test]
    fn active_loop_uses_the_kernel_identity() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("visible");
        fs::write(&path, []).unwrap();
        let kernel = Some(LoopBacking::Image(11, 29));
        assert_eq!(
            identify_active_backing(dir.path(), false, path.as_os_str().as_bytes(), || Ok(
                kernel
            ))
            .unwrap(),
            kernel
        );
    }

    #[test]
    fn unresolved_active_loop_names_the_device() {
        let dir = tempfile::tempdir().unwrap();
        let node = dir.path().join("loop73");
        fs::create_dir_all(node.join("loop")).unwrap();
        fs::write(node.join("dev"), "7:73").unwrap();
        fs::write(
            node.join("loop/backing_file"),
            dir.path().join("gone").as_os_str().as_encoded_bytes(),
        )
        .unwrap();
        assert!(
            backing_identity(&node, &dir.path().join("nodes"), false)
                .unwrap_err()
                .to_string()
                .contains("loop73")
        );
    }

    #[test]
    fn detached_loop_entry_has_no_backing_identity() {
        let dir = tempfile::tempdir().unwrap();
        let node = dir.path().join("class/block/loop73");
        fs::create_dir_all(node.parent().unwrap()).unwrap();
        symlink("vanished", &node).unwrap();
        assert!(
            loop_aliases(dir.path(), dir.path(), false)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn stacked_loops_collect_all_images_and_aliases() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("class/block")).unwrap();
        fs::create_dir_all(root.join("dev/block")).unwrap();
        let first = root.join("first");
        let second = root.join("second");
        fs::write(&first, []).unwrap();
        fs::write(&second, []).unwrap();
        for (name, id, file) in [
            ("md0", "9:0", None),
            ("loop4000001", "7:1", Some(&first)),
            ("loop4000002", "7:2", Some(&second)),
            ("loop4000003", "7:3", Some(&first)),
        ] {
            let node = root.join("class/block").join(name);
            fs::create_dir_all(node.join("holders")).unwrap();
            fs::create_dir(node.join("slaves")).unwrap();
            fs::write(node.join("dev"), id).unwrap();
            symlink(&node, root.join("dev/block").join(id)).unwrap();
            if let Some(file) = file {
                fs::create_dir(node.join("loop")).unwrap();
                fs::write(node.join("loop/backing_file"), file.as_os_str().as_bytes()).unwrap();
            }
        }
        for member in ["loop4000001", "loop4000002"] {
            symlink(
                root.join("class/block").join(member),
                root.join("class/block/md0/slaves").join(member),
            )
            .unwrap();
        }
        let found = inventory_at(
            root,
            &root.join("nodes"),
            Some(libc::makedev(9, 0)),
            None,
            false,
        )
        .unwrap();
        assert_eq!(
            found.devices,
            HashSet::from([
                libc::makedev(9, 0),
                libc::makedev(7, 1),
                libc::makedev(7, 2),
                libc::makedev(7, 3)
            ])
        );
        for file in [first, second] {
            let meta = file.metadata().unwrap();
            assert!(found.images.contains(&(meta.dev(), meta.ino())));
        }
    }
}
