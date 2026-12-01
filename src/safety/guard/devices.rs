use crate::{
    error::{Error, Result},
    safety::reader::BlockReader,
};
use std::{
    collections::{HashMap, HashSet},
    fs,
    io::ErrorKind,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
};

/// Decode a kernel major:minor pair or report an invalid field.
pub(super) fn device_id(s: &str) -> Result<u64> {
    let invalid = || Error::Invalid("invalid kernel major:minor device number".into());
    let (major, minor) = s.trim().split_once(':').ok_or_else(invalid)?;
    Ok(libc::makedev(
        major.parse().map_err(|_| invalid())?,
        minor.parse().map_err(|_| invalid())?,
    ))
}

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
fn loop_status(sys: &Path) -> Result<Option<Identity>> {
    let dev = sys_id(sys)?;
    if libc::major(dev) != 7 {
        return Err(Error::Invalid("expected a loop device".into()));
    }
    let node = Path::new("/dev").join(
        sys.file_name()
            .ok_or_else(|| Error::Invalid("missing loop name".into()))?,
    );
    BlockReader::loop_identity(&node, dev)
}

fn backing_identity(sys: &Path) -> Result<Option<Identity>> {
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
    let name = name.strip_suffix(b"\n").unwrap_or(&name);
    let path = Path::new(std::ffi::OsStr::from_bytes(name));
    // A deleted or unreachable pathname can coincide with a different local name.
    // Only the kernel can identify that backing inode.
    let reason = if path.is_absolute() && !name.ends_with(b" (deleted)") {
        match fs::metadata(path) {
            Ok(meta) => return Ok(Some((meta.dev(), meta.ino()))),
            Err(e) => e.to_string(),
        }
    } else {
        "backing path is detached or unreachable".into()
    };
    match loop_status(sys) {
        Ok(id) => Ok(id),
        Err(_) if matches!(fs::metadata(&backing),Err(e) if e.kind() == ErrorKind::NotFound) => {
            Ok(None)
        }
        Err(status) => Err(Error::Invalid(format!(
            "cannot identify active loop backing file for {}: {reason} (loop status: {status})",
            sys.display()
        ))),
    }
}

fn loop_aliases(root: &Path) -> Result<HashMap<Identity, Vec<u64>>> {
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
        if let Some(image) = backing_identity(&node)? {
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

#[derive(Default)]
pub(super) struct Inventory {
    pub(super) devices: HashSet<u64>,
    pub(super) images: HashSet<Identity>,
}

/// Collect source devices and backing inodes, failing if an active identity is ambiguous.
pub(super) fn inventory(
    root: &Path,
    block: Option<u64>,
    image: Option<Identity>,
) -> Result<Inventory> {
    let mut found = Inventory::default();
    let mut work = Vec::from_iter(block);
    let mut aliases = None;
    let mut add_image = |id, work: &mut Vec<u64>| -> Result<()> {
        if found.images.insert(id) {
            if aliases.is_none() {
                aliases = Some(loop_aliases(root)?);
            }
            if let Some(devs) = aliases.as_ref().and_then(|all| all.get(&id)) {
                work.extend(devs);
            }
        }
        Ok(())
    };
    if let Some(id) = image {
        add_image(id, &mut work)?;
    }
    while let Some(dev) = work.pop() {
        if !found.devices.insert(dev) {
            continue;
        }
        let node = fs::canonicalize(sys_device(root, dev))?;
        let disk = disk_of(&node)?;
        if let Some(id) = backing_identity(disk)? {
            add_image(id, &mut work)?;
        }
        // A partition can inherit a stack from its disk. Follow the disk's
        // underlying devices without expanding its independent partitions.
        for edges in [node.join("holders"), disk.join("slaves")] {
            for entry in fs::read_dir(edges)? {
                work.push(sys_id(&entry?.path())?);
            }
        }
        for entry in fs::read_dir(&node)? {
            let entry = entry?;
            let child = entry.path();
            if entry.file_type()?.is_dir() && child.join("partition").try_exists()? {
                work.push(sys_id(&child)?);
            }
        }
    }
    Ok(found)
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
        fs::create_dir(disk.join("slaves")).unwrap();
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
        let ids = inventory(root, Some(libc::makedev(9, 0)), None)
            .unwrap()
            .devices;
        assert!(ids.contains(&libc::makedev(8, 3)));
        assert!(!ids.contains(&libc::makedev(8, 4)));
    }

    #[test]
    fn unresolved_active_loop_names_the_device() {
        let dir = tempfile::tempdir().unwrap();
        let node = dir.path().join("loop73");
        fs::create_dir_all(node.join("loop")).unwrap();
        fs::write(
            node.join("loop/backing_file"),
            dir.path().join("gone").as_os_str().as_encoded_bytes(),
        )
        .unwrap();
        assert!(
            backing_identity(&node)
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
        assert!(loop_aliases(dir.path()).unwrap().is_empty());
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
            ("loop1", "7:1", Some(&first)),
            ("loop2", "7:2", Some(&second)),
            ("loop3", "7:3", Some(&first)),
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
        for member in ["loop1", "loop2"] {
            symlink(
                root.join("class/block").join(member),
                root.join("class/block/md0/slaves").join(member),
            )
            .unwrap();
        }
        let found = inventory(root, Some(libc::makedev(9, 0)), None).unwrap();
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
