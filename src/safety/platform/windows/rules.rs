//! Decisions about Windows disks that need no system call.
//!
//! The Win32 calls live in `sys`. What their answers mean is decided here, from plain
//! values, so the same rules are tested on every development machine with fabricated
//! answers and on a real Windows machine with real ones.
// Built on other systems only for its tests.
#![cfg_attr(not(windows), allow(dead_code))]
use crate::{
    error::{Error, Result},
    safety::{
        access::{Use, Writable},
        platform::{Device, Fault, paths::overlaps},
    },
};
use std::path::PathBuf;

/// A piece of a volume: disk number, first byte on that disk, length in bytes.
pub(crate) type Extent = (u32, u64, u64);

// STORAGE_BUS_TYPE values (winioctl.h). The Windows build checks them against the
// system headers at compile time.
pub(crate) const BUS_SCSI: i32 = 1;
pub(crate) const BUS_ATAPI: i32 = 2;
pub(crate) const BUS_ATA: i32 = 3;
pub(crate) const BUS_1394: i32 = 4;
pub(crate) const BUS_USB: i32 = 7;
pub(crate) const BUS_RAID: i32 = 8;
pub(crate) const BUS_ISCSI: i32 = 9;
pub(crate) const BUS_SAS: i32 = 10;
pub(crate) const BUS_SATA: i32 = 11;
pub(crate) const BUS_SD: i32 = 12;
pub(crate) const BUS_MMC: i32 = 13;
pub(crate) const BUS_VIRTUAL: i32 = 14;
pub(crate) const BUS_FILE_BACKED_VIRTUAL: i32 = 15;
pub(crate) const BUS_SPACES: i32 = 16;
pub(crate) const BUS_NVME: i32 = 17;

// GetDriveTypeW answers.
pub(crate) const DRIVE_REMOTE: u32 = 4;
pub(crate) const DRIVE_CDROM: u32 = 5;
pub(crate) const DRIVE_RAMDISK: u32 = 6;

/// The device path to open for a `--source` spelling that is not an image file.
///
/// A bare drive letter (`E:` or `E:\`) names the volume, as `\\.\E:` does. A volume
/// name `\\?\Volume{GUID}\` is opened without its trailing backslash, which would name
/// the root folder instead of the volume. Anything else, such as
/// `\\.\PhysicalDrive1`, is opened as typed.
pub(crate) fn device_path(text: &str) -> String {
    let trimmed = text.trim_end_matches('\\');
    match trimmed.as_bytes() {
        [letter, b':'] if letter.is_ascii_alphabetic() => format!(r"\\.\{trimmed}"),
        _ => trimmed.to_owned(),
    }
}

/// Which disk, and which bytes of it, an opened device stands for.
///
/// `number` is the answer of `IOCTL_STORAGE_GET_DEVICE_NUMBER` (disk number and
/// partition number, 0 for the whole disk), `extents` that of
/// `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`; each is `None` when the call failed. A whole
/// disk implies no range. A volume is translated to its disk and its byte range there.
/// Refuses a volume in several pieces or on several disks, one that is not on a disk,
/// and one whose place cannot be established.
pub(crate) fn locate(
    shown: &str,
    number: Option<(u32, u32)>,
    extents: Option<&[Extent]>,
) -> Result<(u32, Option<(u64, u64)>)> {
    if let Some((disk, 0)) = number {
        return Ok((disk, None));
    }
    match extents {
        Some([(disk, start, len)]) => Ok((*disk, Some((*start, *len)))),
        Some([]) => Err(Error::Invalid(format!("{shown} is not on a disk"))),
        Some(pieces) => {
            let first = pieces.first().map(|piece| piece.0);
            let what = if pieces.iter().all(|piece| Some(piece.0) == first) {
                "lies in several separate pieces of its disk"
            } else {
                "spans several disks"
            };
            Err(Error::Invalid(format!(
                "{shown} {what}. Such a volume cannot be read as one filesystem. Name the physical disk (\\\\.\\PhysicalDriveN) and choose the part with --partition or --offset"
            )))
        }
        None => Err(Error::Invalid(format!(
            "the system does not say which disk {shown} lies on"
        ))),
    }
}

/// Parse a VOLUME_DISK_EXTENTS buffer: a count, then 24-byte records from offset 8.
pub(crate) fn parse_extents(out: &[u8]) -> Option<Vec<Extent>> {
    let count = u32_at(out, 0)? as usize;
    let mut extents = Vec::new();
    for i in 0..count {
        let at = 8usize.checked_add(i.checked_mul(24)?)?;
        extents.push((
            u32_at(out, at)?,
            i64_at(out, at.checked_add(8)?)?,
            i64_at(out, at.checked_add(16)?)?,
        ));
    }
    Some(extents)
}

/// Parse a GET_DISK_ATTRIBUTES buffer: version, reserved, then the attribute bits.
/// Returns (offline, read-only).
pub(crate) fn parse_attributes(out: &[u8]) -> Option<(bool, bool)> {
    let bits = u64::from_le_bytes(*out.get(8..)?.first_chunk()?);
    Some((bits & 1 != 0, bits & 2 != 0))
}

pub(crate) fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*b.get(at..)?.first_chunk()?))
}

pub(crate) fn i64_at(b: &[u8], at: usize) -> Option<u64> {
    u64::try_from(i64::from_le_bytes(*b.get(at..)?.first_chunk()?)).ok()
}

/// A volume as Windows lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Volume {
    /// `\\?\Volume{GUID}\`.
    pub name: String,
    /// Drive letters and mounted folders, for example `E:\`. Often empty for Ext.
    pub places: Vec<String>,
    /// Every piece of the volume, on any disk.
    pub extents: Vec<Extent>,
    /// `Some(Some(name))`: a filesystem driver has it mounted. `Some(None)`: no driver
    /// recognizes it, the normal state of an Ext partition. `None`: not established.
    pub filesystem: Option<Option<String>>,
    /// The volume's read-only flag. `None` when it could not be read.
    pub read_only: Option<bool>,
}

/// Why a volume's place on disks could not be listed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Unlisted {
    /// Not a volume on a disk at all: an optical drive, a network or RAM drive, or a
    /// card reader with no card.
    NotOnDisk,
    /// It may be on the source disk and nothing proves otherwise.
    Unknown(String),
}

/// Sort a failed extent query. `code` is the Win32 error, `drive_type` what
/// `GetDriveTypeW` says about the volume.
pub(crate) fn extent_failure(name: &str, code: Option<i32>, drive_type: u32) -> Unlisted {
    match (drive_type, code) {
        (DRIVE_CDROM | DRIVE_REMOTE | DRIVE_RAMDISK, _) => Unlisted::NotOnDisk,
        // ERROR_INVALID_FUNCTION: the device has no disk extents. ERROR_NOT_READY and
        // ERROR_NO_MEDIA_IN_DRIVE: a reader without a card.
        (_, Some(1 | 21 | 1112)) => Unlisted::NotOnDisk,
        (_, code) => Unlisted::Unknown(format!(
            "the system does not say which disk volume {name} lies on (error {})",
            code.map_or_else(|| "unknown".into(), |code| code.to_string())
        )),
    }
}

/// Every use of disk `disk` in the form shared by all operating systems.
///
/// A volume counts when a piece of it lies on the disk and a filesystem driver has it
/// mounted, or its state is unknown. A volume no driver recognizes is not a use. It
/// overlaps the selection when one of its pieces on this disk shares a byte with
/// `span`; without a known span every such volume overlaps.
pub(crate) fn uses(volumes: &[Volume], disk: u32, span: Option<(u64, u64)>) -> Vec<Use> {
    let mut all = Vec::new();
    for volume in volumes {
        let here: Vec<_> = volume
            .extents
            .iter()
            .filter(|piece| piece.0 == disk)
            .map(|piece| (piece.1, piece.2))
            .collect();
        if here.is_empty() || volume.filesystem == Some(None) {
            continue;
        }
        let place = if volume.places.is_empty() {
            volume.name.clone()
        } else {
            volume.places.join(", ")
        };
        let writable = match (&volume.filesystem, volume.read_only) {
            (Some(Some(_)), Some(true)) => Writable::No,
            (Some(Some(_)), Some(false)) => Writable::Yes,
            _ => Writable::Unknown,
        };
        let target = volume.places.first().unwrap_or(&volume.name);
        all.push(Use {
            place,
            device: format!("PhysicalDrive{disk}"),
            fs_type: match &volume.filesystem {
                Some(Some(name)) => name.clone(),
                _ => "unknown".into(),
            },
            writable,
            view_read_only: false,
            journal_replay_disabled: false,
            overlaps_selection: span.is_none_or(|span| here.iter().any(|e| overlaps(span, *e))),
            release: vec![
                format!(
                    "Close programs that use it, then dismount it yourself: mountvol {target} /P (this removes its drive letter)"
                ),
                "Or, when nothing else on the disk is needed, set the disk Offline in Disk Management."
                    .into(),
            ],
        });
    }
    all
}

/// Sort a Win32 read error into bad sector, device gone, or other. The reader then asks
/// the device itself, because a pulled cable can answer with a bad-sector code.
pub(crate) fn fault(code: Option<i32>) -> Fault {
    match code {
        // ERROR_NOT_READY, ERROR_DEV_NOT_EXIST, ERROR_NO_SUCH_DEVICE, ERROR_MEDIA_CHANGED,
        // ERROR_NO_MEDIA_IN_DRIVE, ERROR_DEVICE_NOT_CONNECTED, ERROR_DEVICE_REMOVED.
        Some(21 | 55 | 433 | 1110 | 1112 | 1167 | 1617) => Fault::Gone,
        // ERROR_CRC, ERROR_SECTOR_NOT_FOUND, ERROR_READ_FAULT, ERROR_IO_DEVICE.
        Some(23 | 27 | 30 | 1117) => Fault::Media,
        _ => Fault::Other,
    }
}

/// Decide (bus, class, external) from the driver's bus type and the device's parents.
/// A USB enclosure that speaks UAS reports SCSI, so a USB parent decides.
pub(crate) fn classify(bus: i32, parents: &[String]) -> (&'static str, &'static str, Option<bool>) {
    let on_usb = parents.iter().any(|id| {
        id.split('\\').next().is_some_and(|driver| {
            driver.eq_ignore_ascii_case("USB") || driver.eq_ignore_ascii_case("USBSTOR")
        })
    });
    if bus == BUS_USB || on_usb {
        return ("usb", "disk", Some(true));
    }
    let (bus, class) = match bus {
        BUS_SATA => ("sata", "disk"),
        BUS_NVME => ("nvme", "disk"),
        BUS_SAS => ("sas", "disk"),
        BUS_SCSI => ("scsi", "disk"),
        BUS_ATA | BUS_ATAPI => ("ata", "disk"),
        BUS_SD | BUS_MMC => ("mmc", "disk"),
        BUS_1394 => ("firewire", "disk"),
        BUS_RAID => ("raid", "stacked"),
        BUS_SPACES => ("spaces", "stacked"),
        BUS_FILE_BACKED_VIRTUAL => ("image", "image"),
        BUS_VIRTUAL => ("virtual", "disk"),
        BUS_ISCSI => ("iscsi", "network"),
        _ => ("unknown", "unknown"),
    };
    (bus, class, None)
}

/// The storage descriptor of a disk: bus type, removable flag, names and serial.
#[derive(Clone, Debug, Default)]
pub(crate) struct Descriptor {
    pub bus: i32,
    pub removable: bool,
    pub vendor: Option<String>,
    pub product: Option<String>,
    pub serial: Option<String>,
}

/// What the system says about one disk interface. A failed query leaves its part empty.
#[derive(Clone, Debug, Default)]
pub(crate) struct DiskFacts {
    /// The interface path the device manager listed. It opens the disk by itself.
    pub interface: String,
    /// The disk number, when the driver reports one.
    pub number: Option<u32>,
    /// What the storage driver's descriptor says, when it could be read.
    pub descriptor: Option<Descriptor>,
    /// Device instance IDs of the disk and its parents, nearest first.
    pub parents: Vec<String>,
    /// Size in bytes and logical sector size, or why they could not be read.
    pub geometry: Option<std::result::Result<(u64, u32), String>>,
}

/// One row of the disk list. A disk that cannot be described is still listed, with
/// `problem` set, so one unreadable disk never hides the others.
pub(crate) fn describe(facts: DiskFacts) -> Device {
    let source = match facts.number {
        Some(number) => PathBuf::from(format!(r"\\.\PhysicalDrive{number}")),
        // Without a disk number the interface path itself still opens the disk.
        None => PathBuf::from(&facts.interface),
    };
    let code = facts.descriptor.as_ref().map_or(0, |d| d.bus);
    let (bus, class, external) = classify(code, &facts.parents);
    let (removable, model, serial) = match facts.descriptor {
        Some(d) => (
            Some(d.removable),
            match (d.vendor, d.product) {
                (Some(vendor), Some(product)) => Some(format!("{vendor} {product}")),
                (None, product) => product,
                (vendor, None) => vendor,
            },
            d.serial,
        ),
        None => (None, None, None),
    };
    let (size_bytes, sector_size, problem) = match facts.geometry {
        Some(Ok((size, sector))) => (size, Some(sector), None),
        Some(Err(why)) => (
            0,
            None,
            Some(format!("no media, or the size could not be read: {why}")),
        ),
        None => (
            0,
            None,
            Some("the disk could not be opened to ask its size".into()),
        ),
    };
    Device {
        source,
        kind: "disk",
        usb: bus == "usb",
        size_bytes,
        bus,
        class,
        external,
        removable,
        model,
        serial,
        sector_size,
        problem,
    }
}

/// Order rows by disk number, then by path. `PhysicalDrive10` follows `PhysicalDrive2`.
pub(crate) fn sort(rows: &mut [Device]) {
    rows.sort_by_cached_key(|row| {
        let text = row.source.to_string_lossy().into_owned();
        let digits = text.len() - text.trim_end_matches(|c: char| c.is_ascii_digit()).len();
        let number = text
            .get(text.len() - digits..)
            .and_then(|tail| tail.parse::<u64>().ok());
        (number.is_none(), number, text)
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safety::access::{Access, judge, warnings};

    const MIB: u64 = 1 << 20;
    const DRIVE_REMOVABLE: u32 = 2;
    const DRIVE_FIXED: u32 = 3;
    const GUID: &str = r"\\?\Volume{3f2504e0-4f89-11d3-9a0c-0305e82c3301}\";

    fn volume(
        extents: &[Extent],
        filesystem: Option<Option<&str>>,
        read_only: Option<bool>,
    ) -> Volume {
        Volume {
            name: GUID.into(),
            places: Vec::new(),
            extents: extents.to_vec(),
            filesystem: filesystem.map(|fs| fs.map(str::to_owned)),
            read_only,
        }
    }

    #[test]
    fn every_spelling_of_a_source_opens_the_right_device() {
        for (typed, opened) in [
            ("E:", r"\\.\E:"),
            ("e:", r"\\.\e:"),
            (r"E:\", r"\\.\E:"),
            (r"\\.\E:", r"\\.\E:"),
            (r"\\.\PhysicalDrive1", r"\\.\PhysicalDrive1"),
            (r"\\.\PHYSICALDRIVE12", r"\\.\PHYSICALDRIVE12"),
            (GUID, GUID.trim_end_matches('\\')),
            // Not a drive letter: left for the open call to accept or refuse.
            ("1:", "1:"),
            ("EE:", "EE:"),
            (r"\\server\share\disk.img", r"\\server\share\disk.img"),
        ] {
            assert_eq!(device_path(typed), opened, "{typed}");
        }
    }

    #[test]
    fn a_drive_letter_becomes_its_disk_and_byte_range() {
        // \\.\PhysicalDrive2 answers "disk 2, partition 0": the whole disk, no range.
        assert_eq!(
            locate("PhysicalDrive2", Some((2, 0)), None).unwrap(),
            (2, None)
        );
        // E: answers "disk 2, partition 3" and one extent: disk 2 from 101 MiB for 50 MiB.
        let one = [(2, 101 * MIB, 50 * MIB)];
        assert_eq!(
            locate("E:", Some((2, 3)), Some(&one)).unwrap(),
            (2, Some((101 * MIB, 50 * MIB)))
        );
        // A volume name on a dynamic disk has no device number but still one extent.
        assert_eq!(
            locate(GUID, None, Some(&one)).unwrap(),
            (2, Some((101 * MIB, 50 * MIB)))
        );
    }

    #[test]
    fn a_volume_on_several_disks_or_in_pieces_is_refused() {
        let spanned = [(1, MIB, 10 * MIB), (2, MIB, 10 * MIB)];
        let error = locate("F:", None, Some(&spanned)).unwrap_err();
        assert_eq!(error.code(), 1);
        assert!(
            error.to_string().contains("F: spans several disks"),
            "{error}"
        );
        assert!(error.to_string().contains("PhysicalDriveN"), "{error}");
        // Two pieces of one disk are not one contiguous filesystem either.
        let pieces = [(1, MIB, 10 * MIB), (1, 50 * MIB, 10 * MIB)];
        let error = locate("G:", Some((1, 2)), Some(&pieces)).unwrap_err();
        assert!(
            error.to_string().contains("several separate pieces"),
            "{error}"
        );
        // An optical drive or a network drive has no extents at all.
        let error = locate("D:", None, Some(&[])).unwrap_err();
        assert!(error.to_string().contains("D: is not on a disk"), "{error}");
        // Neither question answered: refused, never guessed.
        let error = locate("X:", None, None).unwrap_err();
        assert!(
            error.to_string().contains("does not say which disk"),
            "{error}"
        );
        // A partition number without extents is not a whole disk.
        assert!(locate("E:", Some((2, 3)), None).is_err());
    }

    #[test]
    fn only_mounted_or_unknown_volumes_that_overlap_the_region_count_as_in_use() {
        // C: at 1 MiB, an Ext partition (a volume no driver recognizes) after it.
        let mut windows = volume(&[(0, MIB, 100 * MIB)], Some(Some("NTFS")), Some(false));
        windows.places = vec![r"C:\".into()];
        let ext = volume(&[(0, 101 * MIB, 50 * MIB)], Some(None), None);
        let volumes = [windows.clone(), ext];
        let decide = |volumes: &[Volume], span| judge(&uses(volumes, 0, Some(span)), &[]);
        let error = decide(&volumes, (0, 200 * MIB)).unwrap_err();
        assert_eq!(error.code(), 22, "the whole disk holds C:");
        assert!(
            error
                .to_string()
                .contains(r"C:\ (device PhysicalDrive0, NTFS)"),
            "{error}"
        );
        assert!(error.to_string().contains(r"mountvol C:\ /P"), "{error}");
        // The Ext region alone is free, and the report names its neighbour.
        assert_eq!(
            decide(&volumes, (101 * MIB, 50 * MIB)).unwrap(),
            Access::Unmounted
        );
        let apart = uses(&volumes, 0, Some((101 * MIB, 50 * MIB)));
        assert_eq!(apart.len(), 1, "the unrecognized volume is not a use");
        assert!(warnings(&apart)[0].starts_with(r"SAME_DISK_IN_USE C:\"));
        // One shared megabyte is enough.
        assert_eq!(
            decide(&volumes, (100 * MIB, 2 * MIB)).unwrap_err().code(),
            22
        );
        // A third-party Ext driver that mounted the partition makes it live.
        let driven = volume(&[(0, 101 * MIB, 50 * MIB)], Some(Some("EXT4")), Some(false));
        let both = [windows.clone(), driven.clone()];
        assert_eq!(decide(&both, (101 * MIB, 50 * MIB)).unwrap_err().code(), 22);
        // The same driver mounting it read-only is accepted with the usual warning.
        let read_only = Volume {
            read_only: Some(true),
            ..driven.clone()
        };
        let seen = uses(&[read_only], 0, Some((101 * MIB, 50 * MIB)));
        assert_eq!(judge(&seen, &[]).unwrap(), Access::ReadOnlyMount);
        assert_eq!(warnings(&seen), ["READ_ONLY_MOUNT"]);
        // A mounted volume whose read-only flag could not be read is refused.
        let unsure = Volume {
            read_only: None,
            ..driven
        };
        assert_eq!(
            decide(&[unsure], (101 * MIB, 50 * MIB)).unwrap_err().code(),
            22
        );
        // A volume whose state could not be read cannot be ruled out.
        let unknown = volume(&[(0, 101 * MIB, 50 * MIB)], None, None);
        let error = decide(&[windows.clone(), unknown], (101 * MIB, 50 * MIB)).unwrap_err();
        assert!(
            error.to_string().contains("cannot be determined"),
            "{error}"
        );
        // Volumes of other disks never count, and without a known span all of this disk's do.
        assert!(uses(&volumes, 7, Some((0, MIB))).is_empty());
        assert!(uses(&[windows], 0, None)[0].overlaps_selection);
        assert_eq!(decide(&[], (0, 1)).unwrap(), Access::Unmounted);
    }

    #[test]
    fn a_volume_spanning_disks_counts_on_each_disk_by_its_piece_there() {
        let mut spanned = volume(
            &[(1, MIB, 10 * MIB), (2, 20 * MIB, 10 * MIB)],
            Some(Some("NTFS")),
            Some(false),
        );
        spanned.places = vec![r"S:\".into()];
        let on = |disk, span| uses(std::slice::from_ref(&spanned), disk, Some(span));
        assert!(on(1, (0, 5 * MIB))[0].overlaps_selection);
        assert!(!on(1, (20 * MIB, 10 * MIB))[0].overlaps_selection);
        assert!(on(2, (20 * MIB, 10 * MIB))[0].overlaps_selection);
        assert!(on(3, (0, u64::MAX)).is_empty());
    }

    #[test]
    fn an_offline_disk_has_no_volumes_and_is_read_as_unmounted() {
        // GET_DISK_ATTRIBUTES: version, reserved, attributes. Bit 0 offline, bit 1 read-only.
        let mut out = [0u8; 16];
        out[0] = 16;
        assert_eq!(parse_attributes(&out), Some((false, false)));
        out[8] = 1;
        assert_eq!(parse_attributes(&out), Some((true, false)));
        out[8] = 3;
        assert_eq!(parse_attributes(&out), Some((true, true)));
        assert_eq!(parse_attributes(&out[..12]), None);
        // Windows exposes no volume of an offline disk, so nothing can be in use on it.
        assert_eq!(
            judge(&uses(&[], 2, Some((0, 100 * MIB))), &[]).unwrap(),
            Access::Unmounted
        );
        // Its former drive letter no longer opens, and nothing else is assumed for it.
        assert!(locate("E:", None, None).is_err());
    }

    #[test]
    fn a_volume_that_cannot_be_placed_is_skipped_only_when_it_cannot_be_on_a_disk() {
        // Optical, network and RAM drives are never on the source disk.
        for kind in [DRIVE_CDROM, DRIVE_REMOTE, DRIVE_RAMDISK] {
            assert_eq!(extent_failure(GUID, Some(5), kind), Unlisted::NotOnDisk);
        }
        // A card reader without a card, or a device without disk extents.
        for code in [1, 21, 1112] {
            assert_eq!(
                extent_failure(GUID, Some(code), DRIVE_REMOVABLE),
                Unlisted::NotOnDisk
            );
        }
        // Access denied on a fixed disk volume: it may be on the source disk.
        for (code, kind) in [(Some(5), DRIVE_FIXED), (None, DRIVE_FIXED), (Some(5), 0)] {
            let Unlisted::Unknown(why) = extent_failure(GUID, code, kind) else {
                panic!("{code:?} {kind} was skipped");
            };
            assert!(why.contains("Volume{3f2504e0"), "{why}");
            // The reason is a refusal when handed to the shared decision.
            assert_eq!(judge(&[], &[why]).unwrap_err().code(), 22);
        }
    }

    #[test]
    fn volume_extent_records_are_parsed_and_short_buffers_refused() {
        let mut out = vec![0u8; 8 + 48];
        out[0] = 2;
        out[8] = 1;
        out[16..24].copy_from_slice(&1_048_576i64.to_le_bytes());
        out[24..32].copy_from_slice(&2_000_000i64.to_le_bytes());
        out[32] = 3;
        out[40..48].copy_from_slice(&0i64.to_le_bytes());
        out[48..56].copy_from_slice(&512i64.to_le_bytes());
        assert_eq!(
            parse_extents(&out),
            Some(vec![(1, 1_048_576, 2_000_000), (3, 0, 512)])
        );
        assert_eq!(parse_extents(&out[..40]), None);
        out[16..24].copy_from_slice(&(-1i64).to_le_bytes());
        assert_eq!(parse_extents(&out), None);
        assert_eq!(parse_extents(&[0u8; 8]), Some(Vec::new()));
    }

    #[test]
    fn a_pulled_disk_and_a_bad_sector_are_different_faults() {
        for gone in [21, 55, 433, 1110, 1112, 1167, 1617] {
            assert_eq!(fault(Some(gone)), Fault::Gone, "{gone}");
        }
        for media in [23, 27, 30, 1117] {
            assert_eq!(fault(Some(media)), Fault::Media, "{media}");
        }
        for other in [None, Some(5), Some(87)] {
            assert_eq!(fault(other), Fault::Other);
        }
    }

    #[test]
    fn the_bus_comes_from_the_driver_and_the_device_parents() {
        let none: [String; 0] = [];
        assert_eq!(classify(BUS_USB, &none), ("usb", "disk", Some(true)));
        assert_eq!(classify(BUS_SATA, &none), ("sata", "disk", None));
        assert_eq!(classify(BUS_NVME, &none), ("nvme", "disk", None));
        assert_eq!(
            classify(BUS_FILE_BACKED_VIRTUAL, &none),
            ("image", "image", None)
        );
        assert_eq!(classify(BUS_SPACES, &none), ("spaces", "stacked", None));
        assert_eq!(classify(BUS_RAID, &none), ("raid", "stacked", None));
        assert_eq!(classify(99, &none), ("unknown", "unknown", None));
        // A UAS enclosure: the disk says SCSI, its parent is a USB device.
        let uas = [
            r"SCSI\Disk&Ven_Samsung&Prod_SSD\6&1a2b&0&000000".to_owned(),
            r"USB\VID_174C&PID_55AA\MSFT30123456789ABC".to_owned(),
        ];
        assert_eq!(classify(BUS_SCSI, &uas), ("usb", "disk", Some(true)));
        // A classic USB stick driver.
        let bot = [r"USBSTOR\Disk&Ven_Kingston\0123".to_owned()];
        assert_eq!(classify(0, &bot), ("usb", "disk", Some(true)));
        // An internal SCSI disk stays SCSI.
        let internal = [
            r"SCSI\Disk&Ven_HP\5&0".to_owned(),
            r"PCI\VEN_1000&DEV_0097\4&0".to_owned(),
        ];
        assert_eq!(classify(BUS_SCSI, &internal), ("scsi", "disk", None));
    }

    #[test]
    fn disks_are_listed_by_number_with_gaps_and_a_reader_without_media_stays_listed() {
        let disk = |number, bus, geometry| DiskFacts {
            interface: format!(
                r"\\?\scsi#disk&ven_x#{number:?}#{{53f56307-b6bf-11d0-94f2-00a0c91efb8b}}"
            ),
            number,
            descriptor: Some(Descriptor {
                bus,
                removable: false,
                vendor: Some("Vendor".into()),
                product: Some("Model".into()),
                serial: Some("S1".into()),
            }),
            parents: Vec::new(),
            geometry: Some(geometry),
        };
        // Numbers 0, 2 and 10 exist; 1 does not. Nothing counts upward and stops at the gap.
        let mut rows = vec![
            describe(disk(Some(10), BUS_USB, Ok((64 << 30, 512)))),
            describe(disk(Some(2), BUS_SATA, Ok((1 << 40, 4096)))),
            describe(disk(Some(0), BUS_NVME, Ok((1 << 39, 512)))),
            // A card reader with no card: listed, with the reason, and the rest unaffected.
            describe(disk(
                Some(3),
                BUS_USB,
                Err("The device is not ready.".into()),
            )),
            // No disk number: the interface path itself is the source.
            describe(disk(None, BUS_SCSI, Ok((1 << 30, 512)))),
            // Nothing could be asked at all: still one row.
            describe(DiskFacts {
                interface: r"\\?\usbstor#disk#locked".into(),
                ..DiskFacts::default()
            }),
        ];
        sort(&mut rows);
        let names: Vec<_> = rows
            .iter()
            .map(|r| r.source.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            &names[..4],
            [
                r"\\.\PhysicalDrive0",
                r"\\.\PhysicalDrive2",
                r"\\.\PhysicalDrive3",
                r"\\.\PhysicalDrive10"
            ]
        );
        assert!(names[4].starts_with(r"\\?\scsi#disk") && names[5].starts_with(r"\\?\usbstor"));
        assert_eq!((rows[1].bus, rows[1].sector_size), ("sata", Some(4096)));
        assert_eq!(rows[1].model.as_deref(), Some("Vendor Model"));
        let empty = &rows[2];
        assert_eq!((empty.size_bytes, empty.sector_size), (0, None));
        assert!(empty.problem.as_deref().unwrap().contains("not ready"));
        let locked = &rows[5];
        assert_eq!((locked.bus, locked.removable), ("unknown", None));
        assert!(locked.problem.is_some());
        assert!(rows.iter().filter(|r| r.problem.is_none()).count() == 4);
    }
}
