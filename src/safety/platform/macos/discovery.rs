//! List disks from the I/O Registry without opening any of them.
use super::iokit::{self, Media};
use crate::{error::Result, safety::platform::Device};
use std::path::PathBuf;

/// Translate what the registry says about a medium and the device under it.
pub(super) fn describe(media: &Media, disk: &Media) -> Device {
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
        source: PathBuf::from(format!("/dev/r{}", media.name)),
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

/// Return every disk and partition once, optionally only those attached through USB.
pub(crate) fn devices(usb_only: bool) -> Result<Vec<Device>> {
    let all = iokit::media();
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
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn media(name: &str, unit: i64, whole: bool, interconnect: &str, location: &str) -> Media {
        Media {
            name: name.into(),
            unit,
            major: 1,
            minor: unit * 4,
            whole,
            size: 1 << 30,
            block: 512,
            base: (!whole).then_some(1 << 20),
            removable: Some(false),
            interconnect: Some(interconnect.into()),
            location: Some(location.into()),
            model: Some("Model".into()),
            serial: Some("SERIAL01".into()),
            synthesized: false,
        }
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
            let disk = media("disk4", 4, true, interconnect, location);
            let row = describe(&disk, &disk);
            assert_eq!((row.bus, row.class, row.external), (bus, class, external));
            assert_eq!(row.usb, bus == "usb");
            assert_eq!(row.source, PathBuf::from("/dev/rdisk4"));
            assert_eq!(row.kind, "disk");
        }
        let mut container = media("disk5", 5, true, "PCI-Express", "Internal");
        container.synthesized = true;
        let row = describe(&container, &container);
        assert_eq!((row.bus, row.class), ("apfs", "stacked"));
        // A partition takes its bus and identity from the disk it is on.
        let disk = media("disk4", 4, true, "USB", "External");
        let part = media("disk4s1", 4, false, "", "");
        let row = describe(&part, &disk);
        assert_eq!((row.kind, row.bus, row.usb), ("partition", "usb", true));
        assert_eq!(row.source, PathBuf::from("/dev/rdisk4s1"));
        assert_eq!(row.serial.as_deref(), Some("SERIAL01"));
    }
}
