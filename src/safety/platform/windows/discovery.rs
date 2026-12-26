//! List physical drives through the device manager, without reading any of them.
//!
//! Every disk is `\\.\PhysicalDriveN` whatever it is, numbers can have gaps and change
//! when a disk is plugged in again. So the disks are enumerated as device interfaces,
//! and the bus comes from the storage driver's own descriptor. A USB enclosure that
//! speaks UAS reports itself as SCSI, so the device's parents are consulted as well.
use super::sys;
use crate::{error::Result, safety::platform::Device};
use std::path::PathBuf;
use windows_sys::Win32::Storage::FileSystem::{
    BusType1394, BusTypeAta, BusTypeAtapi, BusTypeFileBackedVirtual, BusTypeMmc, BusTypeNvme,
    BusTypeRAID, BusTypeSas, BusTypeSata, BusTypeScsi, BusTypeSd, BusTypeSpaces, BusTypeUsb,
    BusTypeVirtual, BusTypeiScsi,
};

/// Decide (bus, class, external) from the driver's bus type and the device's parents.
pub(super) fn classify(bus: i32, parents: &[String]) -> (&'static str, &'static str, Option<bool>) {
    let on_usb = parents.iter().any(|id| {
        id.split('\\').next().is_some_and(|driver| {
            driver.eq_ignore_ascii_case("USB") || driver.eq_ignore_ascii_case("USBSTOR")
        })
    });
    if bus == BusTypeUsb || on_usb {
        return ("usb", "disk", Some(true));
    }
    let (bus, class) = match bus {
        b if b == BusTypeSata => ("sata", "disk"),
        b if b == BusTypeNvme => ("nvme", "disk"),
        b if b == BusTypeSas => ("sas", "disk"),
        b if b == BusTypeScsi => ("scsi", "disk"),
        b if b == BusTypeAta || b == BusTypeAtapi => ("ata", "disk"),
        b if b == BusTypeSd || b == BusTypeMmc => ("mmc", "disk"),
        b if b == BusType1394 => ("firewire", "disk"),
        b if b == BusTypeRAID => ("raid", "stacked"),
        b if b == BusTypeSpaces => ("spaces", "stacked"),
        b if b == BusTypeFileBackedVirtual => ("image", "image"),
        b if b == BusTypeVirtual => ("virtual", "disk"),
        b if b == BusTypeiScsi => ("iscsi", "network"),
        _ => ("unknown", "unknown"),
    };
    (bus, class, None)
}

/// Return every physical drive once, optionally only those attached through USB.
/// A drive that cannot be described is still listed, with `problem` set.
pub(crate) fn devices(usb_only: bool) -> Result<Vec<Device>> {
    let mut rows = Vec::new();
    for interface in sys::disk_interfaces()? {
        let Ok(handle) = sys::open_query(&interface) else {
            continue;
        };
        let source = match sys::device_number(&handle) {
            Ok((number, _)) => PathBuf::from(format!(r"\\.\PhysicalDrive{number}")),
            // Without a disk number the interface path itself still opens the disk.
            Err(_) => PathBuf::from(&interface),
        };
        let described = sys::descriptor(&handle);
        let parents = sys::instance_chain(&interface);
        let (bus, class, external) = classify(described.as_ref().map_or(0, |d| d.bus), &parents);
        if usb_only && bus != "usb" {
            continue;
        }
        let geometry = sys::geometry(&handle);
        let model =
            described
                .as_ref()
                .ok()
                .and_then(|d| match (d.vendor.clone(), d.product.clone()) {
                    (Some(vendor), Some(product)) => Some(format!("{vendor} {product}")),
                    (None, product) => product,
                    (vendor, None) => vendor,
                });
        rows.push(Device {
            source,
            kind: "disk",
            usb: bus == "usb",
            size_bytes: geometry.as_ref().map_or(0, |g| g.0),
            bus,
            class,
            external,
            removable: described.as_ref().ok().map(|d| d.removable),
            model,
            serial: described.ok().and_then(|d| d.serial),
            sector_size: geometry.as_ref().ok().map(|g| g.1),
            problem: geometry
                .err()
                .map(|e| format!("no media, or the size could not be read: {e}")),
        });
    }
    rows.sort_by(|a, b| a.source.cmp(&b.source));
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bus_comes_from_the_driver_and_the_device_parents() {
        let none: [String; 0] = [];
        assert_eq!(classify(BusTypeUsb, &none), ("usb", "disk", Some(true)));
        assert_eq!(classify(BusTypeSata, &none), ("sata", "disk", None));
        assert_eq!(classify(BusTypeNvme, &none), ("nvme", "disk", None));
        assert_eq!(
            classify(BusTypeFileBackedVirtual, &none),
            ("image", "image", None)
        );
        assert_eq!(classify(BusTypeSpaces, &none), ("spaces", "stacked", None));
        assert_eq!(classify(BusTypeRAID, &none), ("raid", "stacked", None));
        assert_eq!(classify(99, &none), ("unknown", "unknown", None));
        // A UAS enclosure: the disk says SCSI, its parent is a USB device.
        let uas = [
            r"SCSI\Disk&Ven_Samsung&Prod_SSD\6&1a2b&0&000000".to_owned(),
            r"USB\VID_174C&PID_55AA\MSFT30123456789ABC".to_owned(),
        ];
        assert_eq!(classify(BusTypeScsi, &uas), ("usb", "disk", Some(true)));
        // A classic USB stick driver.
        let bot = [r"USBSTOR\Disk&Ven_Kingston\0123".to_owned()];
        assert_eq!(classify(0, &bot), ("usb", "disk", Some(true)));
        // An internal SCSI disk stays SCSI.
        let internal = [
            r"SCSI\Disk&Ven_HP\5&0".to_owned(),
            r"PCI\VEN_1000&DEV_0097\4&0".to_owned(),
        ];
        assert_eq!(classify(BusTypeScsi, &internal), ("scsi", "disk", None));
    }
}
