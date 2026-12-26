//! Decisions about macOS disks that need no system call.
//!
//! The registry and the mount table are read elsewhere (`iokit`, `guard`). What those
//! facts mean is decided here, from plain values, so the same rules are tested on every
//! development machine with fabricated facts and on a real Mac with real ones.
// Built on other systems only for its tests.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]
use crate::safety::{
    access::{Use, Writable},
    platform::{Device, paths::overlaps},
};
use std::path::PathBuf;

/// One storage medium: a whole disk or a partition of one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Media {
    /// For example `disk4` or `disk4s1`. Opaque: only used to build `/dev` paths.
    pub name: String,
    /// The number shared by a whole disk and all of its partitions.
    pub unit: i64,
    pub major: i64,
    pub minor: i64,
    pub whole: bool,
    pub size: u64,
    pub block: u32,
    /// Byte offset inside the whole disk, for a partition.
    pub base: Option<u64>,
    pub removable: Option<bool>,
    /// "USB", "SATA", "PCI-Express", "Apple Fabric", "Secure Digital", "Virtual Interface", ...
    pub interconnect: Option<String>,
    /// "Internal", "External" or "File".
    pub location: Option<String>,
    pub model: Option<String>,
    pub serial: Option<String>,
    /// A disk that APFS builds on top of a partition of another disk.
    pub synthesized: bool,
    /// For a synthesized disk or one of its volumes: the name of the partition that
    /// physically holds the container, for example `disk0s2`. `None` when the registry
    /// does not say.
    pub store: Option<String>,
}

/// One row of the mount table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MountRow {
    /// Device name as mounted, for example `/dev/disk4s1`.
    pub from: String,
    pub point: PathBuf,
    pub read_only: bool,
    pub fs_type: String,
}

/// A mounted filesystem that lives on the source disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Mount {
    pub point: PathBuf,
    pub device: String,
    pub fs_type: String,
    /// Bytes it occupies on the whole disk. `None` when the registry does not say.
    pub extent: Option<(u64, u64)>,
    pub writable: bool,
}

/// The medium a device name refers to. `/dev/disk4s1` and `/dev/rdisk4s1` are the same
/// medium. A name that is not a registry medium is not a partition of any disk listed.
pub(crate) fn medium<'a>(all: &'a [Media], from: &str) -> Option<&'a Media> {
    let name = from.strip_prefix("/dev/")?;
    all.iter().find(|m| m.name == name).or_else(|| {
        let buffered = name.strip_prefix('r')?;
        all.iter().find(|m| m.name == buffered)
    })
}

/// The medium with these device numbers. Both `/dev/diskN` and `/dev/rdiskN` carry them.
pub(crate) fn numbered(all: &[Media], major: i64, minor: i64) -> Option<&Media> {
    all.iter().find(|m| m.major == major && m.minor == minor)
}

/// The raw device path necrofs reads a medium through.
pub(crate) fn raw_path(media: &Media) -> PathBuf {
    PathBuf::from(format!("/dev/r{}", media.name))
}

/// Bytes a medium occupies on its whole disk.
pub(crate) fn extent(media: &Media) -> Option<(u64, u64)> {
    if media.whole {
        Some((0, media.size))
    } else {
        media.base.map(|base| (base, media.size))
    }
}

/// Where a mounted medium lies on disk `unit`: directly, or through the partition that
/// physically holds a synthesized (APFS) disk. `None` when it is not on that disk.
/// `Some(None)` when it is, but the bytes it occupies are unknown.
pub(crate) fn place_on(all: &[Media], media: &Media, unit: i64) -> Option<Option<(u64, u64)>> {
    if media.unit == unit {
        return Some(extent(media));
    }
    // An APFS volume is mounted from a synthesized disk. Its bytes are the bytes of the
    // partition that holds the container.
    let whole = all.iter().find(|m| m.whole && m.unit == media.unit);
    let name = media
        .store
        .as_ref()
        .or_else(|| whole.and_then(|w| w.store.as_ref()))?;
    let store = all.iter().find(|m| &m.name == name)?;
    (store.unit == unit).then(|| extent(store))
}

/// Mounts on disk `unit`, from the registry and the mount table.
pub(crate) fn mounts_on(all: &[Media], table: &[MountRow], unit: i64) -> Vec<Mount> {
    table
        .iter()
        .filter_map(|row| {
            let media = medium(all, &row.from)?;
            let extent = place_on(all, media, unit)?;
            Some(Mount {
                point: row.point.clone(),
                device: row.from.clone(),
                fs_type: row.fs_type.clone(),
                extent,
                writable: !row.read_only,
            })
        })
        .collect()
}

/// The bytes of the whole disk that a source covers: its own extent, narrowed by the
/// region chosen inside it.
pub(crate) fn span(own: (u64, u64), region: Option<(u64, u64)>) -> (u64, u64) {
    match region {
        Some((start, len)) => (own.0.saturating_add(start), len),
        None => own,
    }
}

fn quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\"'\"'"))
}

/// Every use of the source disk in the form shared by all operating systems. A mount
/// whose place on the disk is unknown counts as overlapping, because it cannot be ruled
/// out. macOS has no read-only view of a writable filesystem, so the mount flag decides.
pub(crate) fn uses(mounts: &[Mount], span: Option<(u64, u64)>) -> Vec<Use> {
    mounts
        .iter()
        .map(|mount| Use {
            place: mount.point.display().to_string(),
            device: mount.device.clone(),
            fs_type: mount.fs_type.clone(),
            writable: if mount.writable {
                Writable::Yes
            } else {
                Writable::No
            },
            view_read_only: false,
            journal_replay_disabled: false,
            overlaps_selection: match (span, mount.extent) {
                (Some(span), Some(extent)) => overlaps(span, extent),
                _ => true,
            },
            release: vec![format!(
                "Stop programs that use it, then unmount it yourself: diskutil unmount {}",
                quoted(&mount.point.to_string_lossy())
            )],
        })
        .collect()
}

/// Translate what the registry says about a medium and the device under it.
pub(crate) fn describe(media: &Media, disk: &Media) -> Device {
    let interconnect = disk.interconnect.as_deref().unwrap_or("");
    let location = disk.location.as_deref().unwrap_or("");
    let (bus, class) = if disk.synthesized {
        ("apfs", "stacked")
    } else if interconnect == "Virtual Interface" || location == "File" {
        ("image", "image")
    } else {
        let bus = match interconnect {
            "USB" => "usb",
            "SATA" => "sata",
            "SAS" => "sas",
            "ATA" | "ATAPI" => "ata",
            "PCI-Express" => "nvme",
            "Apple Fabric" => "apple-fabric",
            "Secure Digital" => "mmc",
            "Thunderbolt" => "thunderbolt",
            "FireWire" => "firewire",
            "Fibre Channel Interface" => "fibre-channel",
            "SCSI Parallel Interface" => "scsi",
            _ => "unknown",
        };
        (bus, if bus == "unknown" { "unknown" } else { "disk" })
    };
    Device {
        // The raw device is the one necrofs reads. `/dev/diskN` names the same disk.
        source: raw_path(media),
        kind: if media.whole { "disk" } else { "partition" },
        usb: bus == "usb",
        size_bytes: media.size,
        bus,
        class,
        external: match location {
            "External" => Some(true),
            "Internal" => Some(false),
            _ => None,
        },
        removable: disk.removable,
        model: disk.model.clone(),
        serial: disk.serial.clone(),
        sector_size: Some(disk.block),
        problem: (media.size == 0).then(|| "no media, or the device reports a size of zero".into()),
    }
}

/// Every disk and partition once, each described with the disk it is on.
pub(crate) fn list(all: &[Media], usb_only: bool) -> Vec<Device> {
    let mut rows: Vec<Device> = all
        .iter()
        .map(|media| {
            let disk = all
                .iter()
                .find(|d| d.whole && d.unit == media.unit)
                .unwrap_or(media);
            describe(media, disk)
        })
        .filter(|row| !usb_only || row.usb)
        .collect();
    rows.sort_by(|a, b| a.source.cmp(&b.source));
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safety::access::{Access, judge, warnings};

    fn media(name: &str, unit: i64, whole: bool, base: Option<u64>, size: u64) -> Media {
        Media {
            name: name.into(),
            unit,
            major: 1,
            minor: unit * 16 + if whole { 0 } else { 1 },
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
            store: None,
        }
    }

    fn attached(name: &str, unit: i64, whole: bool, interconnect: &str, location: &str) -> Media {
        Media {
            base: (!whole).then_some(1 << 20),
            removable: Some(false),
            interconnect: Some(interconnect.into()),
            location: Some(location.into()),
            model: Some("Model".into()),
            serial: Some("SERIAL01".into()),
            ..media(name, unit, whole, None, 1 << 30)
        }
    }

    fn row(from: &str, point: &str, read_only: bool) -> MountRow {
        MountRow {
            from: from.into(),
            point: point.into(),
            read_only,
            fs_type: "msdos".into(),
        }
    }

    #[test]
    fn disk4_rdisk4_and_disk4s2_name_media_by_the_registry_not_by_their_shape() {
        let all = [
            media("disk4", 4, true, None, 1000),
            media("disk4s2", 4, false, Some(300), 700),
            // A disk whose name looks like a raw device of another must not be confused.
            media("rdisk9", 9, true, None, 50),
        ];
        // The buffered and the raw spelling are the same medium, read through the raw one.
        for spelling in ["/dev/disk4", "/dev/rdisk4"] {
            let found = medium(&all, spelling).unwrap();
            assert_eq!(found.name, "disk4");
            assert_eq!(raw_path(found), PathBuf::from("/dev/rdisk4"));
        }
        let part = medium(&all, "/dev/rdisk4s2").unwrap();
        assert_eq!(
            (part.name.as_str(), extent(part)),
            ("disk4s2", Some((300, 700)))
        );
        assert_eq!(raw_path(part), PathBuf::from("/dev/rdisk4s2"));
        // An exact registry name wins over stripping the leading r.
        assert_eq!(medium(&all, "/dev/rdisk9").unwrap().unit, 9);
        // Not under /dev, or unknown to the registry: nothing.
        for unknown in ["disk4", "/dev/disk7", "//server/share", "/dev/"] {
            assert!(medium(&all, unknown).is_none(), "{unknown}");
        }
        // Device numbers identify the medium whichever spelling the user typed.
        assert_eq!(numbered(&all, 1, 4 * 16 + 1).unwrap().name, "disk4s2");
        assert!(numbered(&all, 1, 999).is_none());
        // The same disk gets another number after it is plugged in again: the unit is
        // read from the registry each time, never parsed out of an earlier name.
        let replugged = [media("disk6", 6, true, None, 1000)];
        assert!(medium(&replugged, "/dev/disk4").is_none());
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
            row("/dev/disk4s1", "/Volumes/EFI", false),
            row("/dev/disk7s1", "/Volumes/Other", false),
            row("//server/share", "/Volumes/net", false),
            row("/dev/disk9s9", "/Volumes/unlisted", false),
        ];
        let mounts = mounts_on(&all, &table, 4);
        assert_eq!(
            mounts,
            [Mount {
                point: "/Volumes/EFI".into(),
                device: "/dev/disk4s1".into(),
                fs_type: "msdos".into(),
                extent: Some((100, 200)),
                writable: true
            }]
        );
        let decide = |own, region| judge(&uses(&mounts, Some(span(own, region))), &[]);
        // The whole disk is in use while any of its partitions is mounted read-write.
        let error = decide((0, 1000), None).unwrap_err();
        assert_eq!(error.code(), 22);
        assert!(
            error
                .to_string()
                .contains("/Volumes/EFI (device /dev/disk4s1, msdos)")
        );
        assert!(
            error
                .to_string()
                .contains("diskutil unmount '/Volumes/EFI'")
        );
        // The Ext partition next to the mounted one is not, and says who its neighbour is.
        assert_eq!(
            decide((0, 1000), Some((300, 700))).unwrap(),
            Access::Unmounted
        );
        let apart = uses(&mounts, Some(span((0, 1000), Some((300, 700)))));
        assert!(warnings(&apart)[0].starts_with("SAME_DISK_IN_USE /Volumes/EFI"));
        assert_eq!(decide((0, 1000), Some((250, 100))).unwrap_err().code(), 22);
        // A partition opened by its own device is judged by its own extent.
        assert_eq!(decide((300, 700), None).unwrap(), Access::Unmounted);
        assert_eq!(decide((100, 200), None).unwrap_err().code(), 22);
        // A region inside a partition device is counted from that partition's start.
        assert_eq!(span((300, 700), Some((10, 20))), (310, 20));
        // A mount whose place on the disk is unknown cannot be ruled out.
        let table = vec![row("/dev/disk4s3", "/Volumes/x", false)];
        let unknown = mounts_on(&all, &table, 4);
        let around = uses(&unknown, Some(span((0, 1000), Some((300, 700)))));
        assert_eq!(judge(&around, &[]).unwrap_err().code(), 22);
        // Without knowing what the source covers, every mount on the disk counts.
        assert!(uses(&mounts, None)[0].overlaps_selection);
    }

    #[test]
    fn a_read_only_mount_is_accepted_with_a_warning_as_on_every_system() {
        let all = [
            media("disk4", 4, true, None, 1000),
            media("disk4s1", 4, false, Some(100), 200),
        ];
        let table = vec![row("/dev/disk4s1", "/Volumes/RO", true)];
        let seen = uses(&mounts_on(&all, &table, 4), Some((0, 1000)));
        assert_eq!(judge(&seen, &[]).unwrap(), Access::ReadOnlyMount);
        assert_eq!(warnings(&seen), ["READ_ONLY_MOUNT"]);
    }

    #[test]
    fn an_apfs_volume_counts_against_the_disk_that_physically_holds_it() {
        let mut container = media("disk3", 3, true, None, 900);
        container.synthesized = true;
        container.store = Some("disk0s2".into());
        let mut lost = media("disk5", 5, true, None, 900);
        lost.synthesized = true;
        let all = [
            media("disk0", 0, true, None, 1000),
            media("disk0s1", 0, false, Some(0), 100),
            media("disk0s2", 0, false, Some(100), 900),
            container,
            media("disk3s1", 3, false, None, 900),
            lost,
            media("disk5s1", 5, false, None, 900),
        ];
        let table = vec![
            row("/dev/disk3s1", "/", false),
            row("/dev/disk5s1", "/Volumes/elsewhere", false),
        ];
        // Seen from the internal disk, the system volume occupies the container's partition.
        let mounts = mounts_on(&all, &table, 0);
        assert_eq!(mounts.len(), 1);
        assert_eq!(
            (mounts[0].point.as_path(), mounts[0].extent),
            ("/".as_ref(), Some((100, 900)))
        );
        assert!(
            uses(&mounts, Some((0, 100)))
                .iter()
                .all(|u| !u.overlaps_selection)
        );
        assert!(uses(&mounts, Some((0, 1000)))[0].overlaps_selection);
        // Seen from the synthesized disk itself, it is that disk's own partition.
        assert_eq!(mounts_on(&all, &table, 3).len(), 1);
        // A container whose physical partition is unknown is attributed to no other disk.
        assert!(mounts_on(&all, &table, 4).is_empty());
    }

    #[test]
    fn the_bus_comes_from_the_registry_not_from_the_name() {
        // Every one of these is called diskN. Only the registry tells them apart.
        for (interconnect, location, bus, class, external) in [
            ("USB", "External", "usb", "disk", Some(true)),
            ("SATA", "Internal", "sata", "disk", Some(false)),
            ("PCI-Express", "Internal", "nvme", "disk", Some(false)),
            ("PCI-Express", "External", "nvme", "disk", Some(true)),
            (
                "Apple Fabric",
                "Internal",
                "apple-fabric",
                "disk",
                Some(false),
            ),
            ("Secure Digital", "Internal", "mmc", "disk", Some(false)),
            ("Virtual Interface", "File", "image", "image", None),
            ("Something New", "", "unknown", "unknown", None),
        ] {
            let disk = attached("disk4", 4, true, interconnect, location);
            let row = describe(&disk, &disk);
            assert_eq!((row.bus, row.class, row.external), (bus, class, external));
            assert_eq!(row.usb, bus == "usb");
            assert_eq!(row.source, PathBuf::from("/dev/rdisk4"));
            assert_eq!(row.kind, "disk");
        }
        let mut container = attached("disk5", 5, true, "PCI-Express", "Internal");
        container.synthesized = true;
        let row = describe(&container, &container);
        assert_eq!((row.bus, row.class), ("apfs", "stacked"));
        // A partition takes its bus and identity from the disk it is on.
        let disk = attached("disk4", 4, true, "USB", "External");
        let part = attached("disk4s1", 4, false, "", "");
        let row = describe(&part, &disk);
        assert_eq!((row.kind, row.bus, row.usb), ("partition", "usb", true));
        assert_eq!(row.source, PathBuf::from("/dev/rdisk4s1"));
        assert_eq!(row.serial.as_deref(), Some("SERIAL01"));
    }

    #[test]
    fn the_list_shows_each_disk_once_and_marks_a_reader_without_media() {
        let mut empty = attached("disk8", 8, true, "USB", "External");
        empty.size = 0;
        let all = [
            attached("disk4s1", 4, false, "", ""),
            attached("disk4", 4, true, "USB", "External"),
            attached("disk0", 0, true, "Apple Fabric", "Internal"),
            empty,
        ];
        let rows = list(&all, false);
        let names: Vec<_> = rows
            .iter()
            .map(|r| r.source.display().to_string())
            .collect();
        // One row per medium, under its raw name only: /dev/disk4 is not listed again.
        assert_eq!(
            names,
            ["/dev/rdisk0", "/dev/rdisk4", "/dev/rdisk4s1", "/dev/rdisk8"]
        );
        assert!(rows[3].problem.as_deref().unwrap().contains("no media"));
        assert!(rows[..3].iter().all(|r| r.problem.is_none()));
        let usb = list(&all, true);
        assert_eq!(usb.len(), 3);
        assert!(usb.iter().all(|r| r.usb));
    }
}
