//! Enumerate sysfs metadata without opening a block node.
//!
//! What a disk is (USB, SATA, NVMe, a loop file, a RAID set) is decided from what the
//! kernel publishes about it: the chain of parent devices in sysfs with their
//! subsystems, and the driver name registered for its major number in /proc/devices.
//! The shape of the name is never used: `sdX` is the name of USB, SATA and SAS disks
//! alike, and an NVMe drive in a USB enclosure is an `sdX` on the USB bus.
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
///
/// One unreadable entry does not fail the listing: it is returned with `problem` set.
/// Fails only when the kernel's list of block devices itself cannot be read.
pub(crate) fn devices(usb_only: bool) -> Result<Vec<Device>> {
    let majors = fs::read_to_string("/proc/devices").unwrap_or_default();
    list_at(
        Path::new("/sys/class/block"),
        Path::new("/dev"),
        usb_only,
        &majors,
    )
}

fn list_at(class: &Path, dev: &Path, usb_only: bool, majors: &str) -> Result<Vec<Device>> {
    list_with(class, dev, usb_only, majors, |path| {
        let meta = fs::symlink_metadata(path)?;
        Ok(meta.file_type().is_block_device().then(|| meta.rdev()))
    })
}

fn list_with(
    class: &Path,
    dev: &Path,
    usb_only: bool,
    majors: &str,
    block_id: impl Fn(&Path) -> io::Result<Option<u64>>,
) -> Result<Vec<Device>> {
    let entries = fs::read_dir(class).map_err(|e| {
        Error::Invalid(format!(
            "cannot list block devices: {} is not readable ({e}). Inside a container sysfs may be hidden. Pass the device or image path with --source instead.",
            class.display()
        ))
    })?;
    let mut rows = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else { continue };
        match describe_full(&entry.path(), dev, usb_only, &block_id, majors) {
            Ok(Some(row)) => rows.push(row),
            Ok(None) => {}
            // The device may have been unplugged, or its node hidden in a container.
            Err(Error::Io(e)) if e.kind() == io::ErrorKind::NotFound => {}
            // Anything else concerns this one device. Show it, and keep the rest of the list.
            Err(e) if !usb_only => {
                let name = entry.file_name().to_string_lossy().replace('!', "/");
                rows.push(Device {
                    source: dev.join(name),
                    kind: "disk",
                    usb: false,
                    size_bytes: 0,
                    bus: "unknown",
                    class: "unknown",
                    external: None,
                    removable: None,
                    model: None,
                    serial: None,
                    sector_size: None,
                    problem: Some(format!("could not be described: {e}")),
                });
            }
            Err(_) => {}
        }
    }
    rows.sort_by(|a, b| a.source.cmp(&b.source));
    Ok(rows)
}

/// Name and subsystem of the sysfs device directory and each of its parents.
fn ancestry(node: &Path) -> io::Result<Vec<(String, Option<String>)>> {
    let mut chain = Vec::new();
    for ancestor in node.ancestors() {
        let subsystem = match fs::read_link(ancestor.join("subsystem")) {
            Ok(link) => link.file_name().map(|n| n.to_string_lossy().into_owned()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        let name = ancestor
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        chain.push((name, subsystem));
    }
    Ok(chain)
}

/// Driver name the kernel registered for a block major number, from /proc/devices.
fn major_name(majors: &str, major: u32) -> Option<&str> {
    majors
        .lines()
        .skip_while(|line| !line.starts_with("Block devices"))
        .skip(1)
        .filter_map(|line| line.trim().split_once(' '))
        .find(|(number, _)| number.trim().parse() == Ok(major))
        .map(|(_, name)| name.trim())
}

/// Decide (bus, class, external) for a whole disk from kernel-published facts only.
fn classify(
    disk: &Path,
    chain: &[(String, Option<String>)],
    driver: Option<&str>,
) -> (&'static str, &'static str, Option<bool>) {
    let within = |subsystem: &str| chain.iter().any(|(_, s)| s.as_deref() == Some(subsystem));
    let named = |test: fn(&str) -> bool| chain.iter().any(|(name, _)| test(name));
    if within("usb") {
        return ("usb", "disk", Some(true));
    }
    // Thunderbolt and USB4 enclosures show an ordinary NVMe or SATA disk behind a
    // thunderbolt device. That is external, but it is not USB.
    let external = within("thunderbolt").then_some(true);
    let by_driver = match driver {
        Some("loop") => Some(("loop", "image")),
        Some("md" | "mdp") => Some(("md", "stacked")),
        Some("device-mapper") => Some(("dm", "stacked")),
        Some("zram") => Some(("zram", "memory")),
        Some("ramdisk") => Some(("ram", "memory")),
        Some("nbd") => Some(("nbd", "network")),
        Some("sr") => Some(("optical", "optical")),
        Some("virtblk") => Some(("virtio", "disk")),
        Some("xvd") => Some(("xen", "disk")),
        Some("mmc") => Some(("mmc", "disk")),
        _ => None,
    };
    if let Some((bus, class)) = by_driver {
        return (bus, class, external);
    }
    let bus = if within("nvme") || within("nvme-subsystem") {
        "nvme"
    } else if within("mmc") {
        "mmc"
    } else if within("virtio") {
        "virtio"
    } else if within("xen") {
        "xen"
    } else if within("scsi") {
        if named(|n| {
            n.strip_prefix("ata")
                .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
        }) {
            "sata"
        } else if named(|n| n.starts_with("end_device-")) {
            "sas"
        } else {
            "scsi"
        }
    } else if disk.join("loop").is_dir() {
        return ("loop", "image", external);
    } else if disk.join("md").is_dir() {
        return ("md", "stacked", external);
    } else if disk.join("dm").is_dir() {
        return ("dm", "stacked", external);
    } else {
        return ("unknown", "unknown", external);
    };
    (bus, "disk", external)
}

fn text(path: &Path) -> Option<String> {
    let value = fs::read_to_string(path).ok()?;
    let value = value.trim();
    (!value.is_empty()).then(|| value.to_owned())
}

/// Serial number from the device itself, the SCSI "unit serial number" page, or the
/// USB device the disk hangs off.
fn serial(disk: &Path) -> Option<String> {
    if let Some(serial) = text(&disk.join("device/serial")) {
        return Some(serial);
    }
    if let Ok(page) = fs::read(disk.join("device/vpd_pg80"))
        && let Some(length) = page.get(3).copied()
        && let Some(raw) = page.get(4..4 + usize::from(length))
    {
        let serial = String::from_utf8_lossy(raw).trim().to_owned();
        if !serial.is_empty() {
            return Some(serial);
        }
    }
    disk.ancestors()
        .filter(|a| {
            fs::read_link(a.join("subsystem"))
                .is_ok_and(|link| link.file_name().is_some_and(|name| name == "usb"))
        })
        .find_map(|a| text(&a.join("serial")))
}

fn describe_full(
    entry: &Path,
    dev: &Path,
    usb_only: bool,
    block_id: impl FnOnce(&Path) -> io::Result<Option<u64>>,
    majors: &str,
) -> Result<Option<Device>> {
    let node = fs::canonicalize(entry)?;
    let partition = node.join("partition").try_exists()?;
    let disk = if partition {
        node.parent()
            .ok_or_else(|| Error::Invalid("missing partition parent".into()))?
    } else {
        node.as_path()
    };
    let chain = ancestry(disk)?;
    let usb = chain.iter().any(|(_, s)| s.as_deref() == Some("usb"));
    if usb_only && !usb {
        return Ok(None);
    }
    // NVMe multipath keeps per-path devices that have no device node of their own.
    if text(&node.join("hidden")).as_deref() == Some("1") {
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
    let driver = text(&disk.join("dev"))
        .and_then(|id| id.split_once(':').and_then(|(major, _)| major.parse().ok()))
        .and_then(|major| major_name(majors, major));
    let (bus, class, external) = classify(disk, &chain, driver);
    let mut problem = None;
    if size_bytes == 0 {
        // A detached loop or an unconnected network device is not a disk at all.
        // A card reader or optical drive without media is one, and is shown as empty.
        if matches!(class, "image" | "network" | "memory" | "stacked") {
            return Ok(None);
        }
        problem = Some("no media, or the device reports a size of zero".to_owned());
    }
    let model = match (
        text(&disk.join("device/vendor")),
        text(&disk.join("device/model")),
    ) {
        (Some(vendor), Some(model)) => Some(format!("{vendor} {model}")),
        (None, Some(model)) => Some(model),
        (vendor, None) => text(&disk.join("device/name")).or(vendor),
    };
    Ok(Some(Device {
        source,
        usb,
        size_bytes,
        bus,
        class,
        external,
        removable: text(&disk.join("removable")).map(|flag| flag == "1"),
        model,
        serial: serial(disk),
        sector_size: text(&disk.join("queue/logical_block_size")).and_then(|s| s.parse().ok()),
        problem,
        kind: if partition { "partition" } else { "disk" },
    }))
}

#[cfg(test)]
fn describe_with(
    entry: &Path,
    dev: &Path,
    usb_only: bool,
    block_id: impl FnOnce(&Path) -> io::Result<Option<u64>>,
) -> Result<Option<Device>> {
    describe_full(entry, dev, usb_only, block_id, "")
}

#[cfg(test)]
fn describe(entry: &Path, dev: &Path, usb_only: bool) -> Result<Option<Device>> {
    describe_with(entry, dev, usb_only, |path| {
        let meta = fs::symlink_metadata(path)?;
        Ok(meta.file_type().is_block_device().then(|| meta.rdev()))
    })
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

    const MAJORS: &str = "Character devices:\n  1 mem\n  8 not-a-disk\n\nBlock devices:\n  7 loop\n  8 sd\n  9 md\n 11 sr\n 43 nbd\n 65 sd\n179 mmc\n202 xvd\n252 zram\n253 device-mapper\n254 virtblk\n259 blkext\n";

    /// A made-up sysfs: device folders with `subsystem` links, and class/block links.
    struct Sys {
        root: tempfile::TempDir,
    }

    impl Sys {
        fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            fs::create_dir_all(root.path().join("class/block")).unwrap();
            Self { root }
        }

        /// Create a disk below `chain`, a list of (folder, subsystem) from the top down.
        fn disk(
            &self,
            chain: &[(&str, Option<&str>)],
            name: &str,
            id: &str,
            sectors: u64,
        ) -> std::path::PathBuf {
            let mut dir = self.root.path().join("devices");
            for (folder, subsystem) in chain {
                dir = dir.join(folder);
                fs::create_dir_all(&dir).unwrap();
                if let Some(subsystem) = subsystem {
                    let bus = self.root.path().join("bus").join(subsystem);
                    fs::create_dir_all(&bus).unwrap();
                    if !dir.join("subsystem").exists() {
                        symlink(&bus, dir.join("subsystem")).unwrap();
                    }
                }
            }
            let node = dir.join("block").join(name);
            fs::create_dir_all(node.join("queue")).unwrap();
            fs::write(node.join("dev"), format!("{id}\n")).unwrap();
            fs::write(node.join("size"), format!("{sectors}\n")).unwrap();
            fs::write(node.join("uevent"), format!("DEVNAME={name}\n")).unwrap();
            fs::write(node.join("queue/logical_block_size"), "512\n").unwrap();
            symlink(&node, self.root.path().join("class/block").join(name)).unwrap();
            node
        }

        /// Create a partition of `disk`. What makes it one is its `partition` file.
        fn partition(&self, disk: &Path, name: &str, id: &str, sectors: u64) {
            let part = disk.join(name);
            fs::create_dir(&part).unwrap();
            for (file, value) in [
                ("partition", "1".to_owned()),
                ("dev", id.to_owned()),
                ("size", sectors.to_string()),
                ("uevent", format!("DEVNAME={name}")),
            ] {
                fs::write(part.join(file), value).unwrap();
            }
            symlink(&part, self.root.path().join("class/block").join(name)).unwrap();
        }

        fn list(&self, usb_only: bool) -> Vec<Device> {
            let class = self.root.path().join("class/block");
            // Every listed name has a matching node: answer with the number sysfs gives.
            list_with(&class, Path::new("/dev"), usb_only, MAJORS, |path| {
                let name = path.file_name().unwrap();
                let id = fs::read_to_string(class.join(name).join("dev"))?;
                Ok(crate::safety::platform::linux::device_id(&id).ok())
            })
            .unwrap()
        }
    }

    const PCI: (&str, Option<&str>) = ("pci0000:00", None);
    const USB_CHAIN: [(&str, Option<&str>); 6] = [
        PCI,
        ("0000:00:14.0", Some("pci")),
        ("usb2", Some("usb")),
        ("2-1", Some("usb")),
        ("host6", Some("scsi")),
        ("6:0:0:0", Some("scsi")),
    ];

    fn find<'a>(rows: &'a [Device], name: &str) -> &'a Device {
        rows.iter()
            .find(|r| r.source == Path::new("/dev").join(name))
            .unwrap_or_else(|| panic!("{name} is not listed"))
    }

    #[test]
    fn the_bus_comes_from_the_kernel_not_from_the_name() {
        let sys = Sys::new();
        // Three disks that are all called sd-something.
        sys.disk(&USB_CHAIN, "sda", "8:0", 1000);
        sys.disk(
            &[
                PCI,
                ("0000:00:17.0", Some("pci")),
                ("ata1", None),
                ("host0", Some("scsi")),
                ("0:0:0:0", Some("scsi")),
            ],
            "sdb",
            "8:16",
            1000,
        );
        sys.disk(
            &[
                PCI,
                ("host1", Some("scsi")),
                ("port-1:0", None),
                ("end_device-1:0", None),
                ("1:0:0:0", Some("scsi")),
            ],
            "sdaa",
            "65:160",
            1000,
        );
        sys.disk(
            &[PCI, ("0000:01:00.0", Some("pci")), ("nvme0", Some("nvme"))],
            "nvme0n1",
            "259:0",
            1000,
        );
        // An NVMe drive in a Thunderbolt enclosure: external, and not USB.
        sys.disk(
            &[
                PCI,
                ("domain0", Some("thunderbolt")),
                ("0000:05:00.0", Some("pci")),
                ("nvme1", Some("nvme")),
            ],
            "nvme1n1",
            "259:4",
            1000,
        );
        sys.disk(
            &[
                ("platform", None),
                ("mmc0", Some("mmc_host")),
                ("mmc0:0001", Some("mmc")),
            ],
            "mmcblk0",
            "179:0",
            1000,
        );
        sys.disk(&[PCI, ("virtio1", Some("virtio"))], "vda", "254:0", 1000);
        sys.disk(&[("vbd-768", Some("xen"))], "xvda", "202:0", 1000);
        sys.disk(&[("virtual", None)], "loop0", "7:0", 1000);
        sys.disk(&[("virtual", None)], "md127", "9:127", 1000);
        sys.disk(&[("virtual", None)], "dm-0", "253:0", 1000);
        sys.disk(&[("virtual", None)], "zram0", "252:0", 1000);
        sys.disk(&[("virtual", None)], "nbd0", "43:0", 1000);
        sys.disk(
            &[
                PCI,
                ("ata2", None),
                ("host1b", Some("scsi")),
                ("1:0:0:0b", Some("scsi")),
            ],
            "sr0",
            "11:0",
            1000,
        );
        // A driver this program has never heard of.
        sys.disk(&[("virtual", None)], "newdev0", "240:0", 1000);
        let rows = sys.list(false);
        for (name, bus, class, external, usb) in [
            ("sda", "usb", "disk", Some(true), true),
            ("sdb", "sata", "disk", None, false),
            ("sdaa", "sas", "disk", None, false),
            ("nvme0n1", "nvme", "disk", None, false),
            ("nvme1n1", "nvme", "disk", Some(true), false),
            ("mmcblk0", "mmc", "disk", None, false),
            ("vda", "virtio", "disk", None, false),
            ("xvda", "xen", "disk", None, false),
            ("loop0", "loop", "image", None, false),
            ("md127", "md", "stacked", None, false),
            ("dm-0", "dm", "stacked", None, false),
            ("zram0", "zram", "memory", None, false),
            ("nbd0", "nbd", "network", None, false),
            ("sr0", "optical", "optical", None, false),
            ("newdev0", "unknown", "unknown", None, false),
        ] {
            let row = find(&rows, name);
            assert_eq!(
                (row.bus, row.class, row.external, row.usb),
                (bus, class, external, usb),
                "{name}"
            );
            assert_eq!(row.sector_size, Some(512), "{name}");
            assert_eq!(row.size_bytes, 512_000, "{name}");
        }
        // Only the USB disk passes the USB filter.
        let usb: Vec<_> = sys.list(true).into_iter().map(|r| r.source).collect();
        assert_eq!(usb, [Path::new("/dev/sda")]);
    }

    #[test]
    fn usb_disks_of_every_kind_are_usb_whatever_they_are_called() {
        let sys = Sys::new();
        // A USB disk whose "removable" flag is 0, as real USB hard disks report.
        let disk = sys.disk(&USB_CHAIN, "sdc", "8:32", 2000);
        fs::write(disk.join("removable"), "0\n").unwrap();
        fs::create_dir(disk.join("device")).unwrap();
        fs::write(disk.join("device/vendor"), "ASMT    \n").unwrap();
        fs::write(disk.join("device/model"), "2115            \n").unwrap();
        // Unit serial number page: 4 header bytes, then the serial.
        let mut page = vec![0u8, 0x80, 0, 8];
        page.extend_from_slice(b"ZL2B9XYZ");
        fs::write(disk.join("device/vpd_pg80"), page).unwrap();
        // Its partition takes everything from the disk.
        let part = disk.join("sdc1");
        fs::create_dir(&part).unwrap();
        for (file, value) in [
            ("partition", "1"),
            ("dev", "8:33"),
            ("size", "1000"),
            ("uevent", "DEVNAME=sdc1"),
        ] {
            fs::write(part.join(file), value).unwrap();
        }
        symlink(&part, sys.root.path().join("class/block/sdc1")).unwrap();
        // A USB stick whose serial is only on the USB device above it.
        let stick = sys.disk(&USB_CHAIN, "sdd", "8:48", 3000);
        fs::write(stick.join("removable"), "1\n").unwrap();
        fs::write(
            sys.root
                .path()
                .join("devices/pci0000:00/0000:00:14.0/usb2/2-1/serial"),
            "070A1B2C\n",
        )
        .unwrap();
        let rows = sys.list(true);
        let hdd = find(&rows, "sdc");
        assert_eq!((hdd.bus, hdd.usb, hdd.external), ("usb", true, Some(true)));
        assert_eq!(
            hdd.removable,
            Some(false),
            "reported, but it decides nothing"
        );
        assert_eq!(hdd.model.as_deref(), Some("ASMT 2115"));
        assert_eq!(hdd.serial.as_deref(), Some("ZL2B9XYZ"));
        let part = find(&rows, "sdc1");
        assert_eq!(
            (part.kind, part.bus, part.size_bytes),
            ("partition", "usb", 512_000)
        );
        assert_eq!(part.serial.as_deref(), Some("ZL2B9XYZ"));
        let stick = find(&rows, "sdd");
        assert_eq!(stick.removable, Some(true));
        assert_eq!(stick.serial.as_deref(), Some("070A1B2C"));
    }

    #[test]
    fn a_partition_is_told_by_the_kernel_not_by_the_shape_of_its_name() {
        let sys = Sys::new();
        let nvme = sys.disk(
            &[PCI, ("0000:01:00.0", Some("pci")), ("nvme0", Some("nvme"))],
            "nvme0n1",
            "259:0",
            4000,
        );
        sys.partition(&nvme, "nvme0n1p1", "259:1", 1000);
        let card = [
            ("platform", None),
            ("mmc0", Some("mmc_host")),
            ("mmc0:0001", Some("mmc")),
        ];
        let mmc = sys.disk(&card, "mmcblk0", "179:0", 4000);
        sys.partition(&mmc, "mmcblk0p1", "179:1", 1000);
        // The eMMC boot area ends in a digit like a partition, and is a disk of its own.
        sys.disk(&card, "mmcblk0boot0", "179:8", 64);
        // A network block device and a loop device, each with a partition.
        let nbd = sys.disk(&[("virtual", None)], "nbd0", "43:0", 4000);
        sys.partition(&nbd, "nbd0p1", "43:1", 1000);
        let image = sys.disk(&[("virtual", None)], "loop0", "7:0", 4000);
        sys.partition(&image, "loop0p1", "259:7", 1000);
        // A SCSI disk and its partition, the only pair whose names differ by a digit alone.
        let scsi = sys.disk(&USB_CHAIN, "sdb", "8:16", 4000);
        sys.partition(&scsi, "sdb1", "8:17", 1000);
        let rows = sys.list(false);
        for (name, kind, bus) in [
            ("nvme0n1", "disk", "nvme"),
            ("nvme0n1p1", "partition", "nvme"),
            ("mmcblk0", "disk", "mmc"),
            ("mmcblk0p1", "partition", "mmc"),
            ("mmcblk0boot0", "disk", "mmc"),
            ("nbd0", "disk", "nbd"),
            ("nbd0p1", "partition", "nbd"),
            ("loop0", "disk", "loop"),
            ("loop0p1", "partition", "loop"),
            ("sdb", "disk", "usb"),
            ("sdb1", "partition", "usb"),
        ] {
            let row = find(&rows, name);
            assert_eq!((row.kind, row.bus), (kind, bus), "{name}");
        }
        assert_eq!(rows.len(), 11, "{rows:?}");
        // A partition is as large as its own size file says, not as its disk.
        assert_eq!(find(&rows, "nvme0n1p1").size_bytes, 512_000);
        assert_eq!(find(&rows, "nvme0n1").size_bytes, 2_048_000);
    }

    #[test]
    fn hidden_and_empty_devices_are_handled_one_by_one() {
        let sys = Sys::new();
        // A card reader without a card is a disk with no media.
        sys.disk(&USB_CHAIN, "sde", "8:64", 0);
        // A detached loop device is not a disk at all.
        sys.disk(&[("virtual", None)], "loop7", "7:7", 0);
        // The per-path device of NVMe multipath has no node of its own.
        let hidden = sys.disk(&[PCI, ("nvme0", Some("nvme"))], "nvme0c0n1", "259:9", 1000);
        fs::write(hidden.join("hidden"), "1\n").unwrap();
        let rows = sys.list(false);
        assert_eq!(rows.len(), 1, "{rows:?}");
        let reader = find(&rows, "sde");
        assert_eq!(reader.size_bytes, 0);
        assert!(reader.problem.as_deref().unwrap().contains("no media"));
    }

    #[test]
    fn one_broken_device_does_not_fail_the_list() {
        let sys = Sys::new();
        sys.disk(&USB_CHAIN, "sdf", "8:80", 1000);
        let broken = sys.disk(&[PCI, ("nvme0", Some("nvme"))], "nvme9n1", "259:20", 1000);
        fs::write(broken.join("uevent"), "MAJOR=259\n").unwrap();
        let odd = sys.disk(&[PCI, ("nvme0", Some("nvme"))], "nvme8n1", "259:21", 1000);
        fs::write(odd.join("size"), "not a number\n").unwrap();
        let rows = sys.list(false);
        assert_eq!(rows.len(), 3, "{rows:?}");
        assert!(find(&rows, "sdf").problem.is_none());
        for name in ["nvme9n1", "nvme8n1"] {
            let row = find(&rows, name);
            assert!(
                row.problem
                    .as_deref()
                    .unwrap()
                    .contains("could not be described")
            );
            assert_eq!(row.bus, "unknown");
        }
    }

    #[test]
    fn a_missing_sysfs_is_explained() {
        let dir = tempfile::tempdir().unwrap();
        let error = list_at(
            &dir.path().join("class/block"),
            Path::new("/dev"),
            false,
            "",
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("--source"), "{error}");
        assert!(error.contains("container"), "{error}");
    }

    #[test]
    fn driver_names_are_read_from_the_block_section_only() {
        assert_eq!(major_name(MAJORS, 8), Some("sd"));
        assert_eq!(major_name(MAJORS, 253), Some("device-mapper"));
        assert_eq!(major_name(MAJORS, 1), None, "1 is a character device here");
        assert_eq!(major_name("", 8), None);
    }
}
