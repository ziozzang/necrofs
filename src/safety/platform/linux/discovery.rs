//! Enumerate sysfs metadata without opening a block node.
use crate::{
    error::{Error, Result},
    safety::platform::Device,
};
use std::{
    fs, io,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Component, Path},
};

/// Return visible block nodes, optionally restricted to disks on the USB bus and their partitions.
pub(crate) fn devices(usb_only: bool) -> Result<Vec<Device>> {
    list_at(Path::new("/sys/class/block"), Path::new("/dev"), usb_only)
}

fn list_at(class: &Path, dev: &Path, usb_only: bool) -> Result<Vec<Device>> {
    let mut rows = Vec::new();
    for entry in fs::read_dir(class)? {
        let entry = entry?;
        match describe(&entry.path(), dev, usb_only) {
            Ok(Some(row)) => rows.push(row),
            Ok(None) => {}
            // The device may have been unplugged, or its node hidden in a container.
            Err(Error::Io(e)) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    rows.sort_by(|a, b| a.source.cmp(&b.source));
    Ok(rows)
}

fn on_usb_bus(node: &Path) -> io::Result<bool> {
    for ancestor in node.ancestors() {
        match fs::read_link(ancestor.join("subsystem")) {
            Ok(subsystem) if subsystem.file_name().is_some_and(|name| name == "usb") => {
                return Ok(true);
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(false)
}

fn describe(entry: &Path, dev: &Path, usb_only: bool) -> Result<Option<Device>> {
    describe_with(entry, dev, usb_only, |path| {
        let meta = fs::symlink_metadata(path)?;
        Ok(meta.file_type().is_block_device().then(|| meta.rdev()))
    })
}

fn describe_with(
    entry: &Path,
    dev: &Path,
    usb_only: bool,
    block_id: impl FnOnce(&Path) -> io::Result<Option<u64>>,
) -> Result<Option<Device>> {
    let node = fs::canonicalize(entry)?;
    let usb = on_usb_bus(&node)?;
    if usb_only && !usb {
        return Ok(None);
    }
    let event = fs::read_to_string(node.join("uevent"))?;
    let name = event
        .lines()
        .find_map(|line| line.strip_prefix("DEVNAME="))
        .map(Path::new)
        .filter(|p| {
            !p.as_os_str().is_empty() && p.components().all(|c| matches!(c, Component::Normal(_)))
        })
        .ok_or_else(|| Error::Invalid("invalid kernel block node name".into()))?;
    let source = dev.join(name);
    if block_id(&source)? != Some(super::device_id(&fs::read_to_string(node.join("dev"))?)?) {
        return Ok(None);
    }
    let size_bytes = fs::read_to_string(node.join("size"))?
        .trim()
        .parse::<u64>()
        .ok()
        .and_then(|sectors| sectors.checked_mul(512))
        .ok_or_else(|| Error::Invalid("invalid kernel block device size".into()))?;
    if size_bytes == 0 {
        return Ok(None);
    }
    Ok(Some(Device {
        source,
        usb,
        size_bytes,
        kind: if node.join("partition").try_exists()? {
            "partition"
        } else {
            "disk"
        },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn usb_partitions_inherit_the_bus_and_require_the_matching_block_node() {
        let tmp = tempfile::tempdir().unwrap();
        let usb = tmp.path().join("devices/controller/port");
        let part = usb.join("block/sdx/sdx1");
        fs::create_dir_all(&part).unwrap();
        fs::write(part.join("partition"), "1\n").unwrap();
        fs::write(part.join("size"), "8\n").unwrap();
        fs::write(part.join("dev"), "8:1\n").unwrap();
        fs::write(part.join("uevent"), "DEVNAME=sdx1\n").unwrap();
        let dev = tmp.path().join("dev");
        let id = libc::makedev(8, 1);
        assert!(
            describe_with(&part, &dev, true, |_| panic!("non-USB device"))
                .unwrap()
                .is_none()
        );
        symlink("../../../../bus/usb", usb.join("subsystem")).unwrap();
        let class = tmp.path().join("class-block-entry");
        symlink(&part, &class).unwrap();
        let row = describe_with(&class, &dev, true, |path| {
            assert_eq!(path, dev.join("sdx1"));
            Ok(Some(id))
        })
        .unwrap()
        .unwrap();
        assert_eq!(
            (row.kind, row.size_bytes, row.usb),
            ("partition", 4096, true)
        );
        assert_eq!(row.source, dev.join("sdx1"));
        for stale in [Some(libc::makedev(8, 2)), None] {
            assert!(
                describe_with(&class, &dev, false, |_| Ok(stale))
                    .unwrap()
                    .is_none()
            );
        }
        fs::create_dir(&dev).unwrap();
        fs::write(dev.join("sdx1"), []).unwrap();
        assert!(describe(&class, &dev, false).unwrap().is_none());
    }
}
