//! List physical drives through the device manager, without reading any of them.
//!
//! Every disk is `\\.\PhysicalDriveN` whatever it is, numbers can have gaps and change
//! when a disk is plugged in again. So the disks are enumerated as device interfaces,
//! and the bus comes from the storage driver's own descriptor. A USB enclosure that
//! speaks UAS reports itself as SCSI, so the device's parents are consulted as well.
use super::{
    rules::{self, DiskFacts},
    sys,
};
use crate::{error::Result, safety::platform::Device};
use windows_sys::Win32::Storage::FileSystem::{
    BusType1394, BusTypeAta, BusTypeAtapi, BusTypeFileBackedVirtual, BusTypeMmc, BusTypeNvme,
    BusTypeRAID, BusTypeSas, BusTypeSata, BusTypeScsi, BusTypeSd, BusTypeSpaces, BusTypeUsb,
    BusTypeVirtual, BusTypeiScsi,
};

// The rules name bus types by number so that they can be tested on any system. Check
// those numbers against the system headers whenever this is built for Windows.
const _: () = assert!(
    BusTypeScsi == rules::BUS_SCSI
        && BusTypeAtapi == rules::BUS_ATAPI
        && BusTypeAta == rules::BUS_ATA
        && BusType1394 == rules::BUS_1394
        && BusTypeUsb == rules::BUS_USB
        && BusTypeRAID == rules::BUS_RAID
        && BusTypeiScsi == rules::BUS_ISCSI
        && BusTypeSas == rules::BUS_SAS
        && BusTypeSata == rules::BUS_SATA
        && BusTypeSd == rules::BUS_SD
        && BusTypeMmc == rules::BUS_MMC
        && BusTypeVirtual == rules::BUS_VIRTUAL
        && BusTypeFileBackedVirtual == rules::BUS_FILE_BACKED_VIRTUAL
        && BusTypeSpaces == rules::BUS_SPACES
        && BusTypeNvme == rules::BUS_NVME
);

/// Return every physical drive once, optionally only those attached through USB.
/// A drive that cannot be described is still listed, with `problem` set.
pub(crate) fn devices(usb_only: bool) -> Result<Vec<Device>> {
    let mut rows = Vec::new();
    for interface in sys::disk_interfaces()? {
        let mut facts = DiskFacts {
            interface: interface.to_string_lossy().into_owned(),
            parents: sys::instance_chain(&interface),
            ..DiskFacts::default()
        };
        if let Ok(handle) = sys::open_query(&interface) {
            facts.number = sys::device_number(&handle).ok().map(|(number, _)| number);
            facts.descriptor = sys::descriptor(&handle).ok();
            facts.geometry = Some(sys::geometry(&handle).map_err(|e| e.to_string()));
        }
        let row = rules::describe(facts);
        if !usb_only || row.usb {
            rows.push(row);
        }
    }
    rules::sort(&mut rows);
    Ok(rows)
}
