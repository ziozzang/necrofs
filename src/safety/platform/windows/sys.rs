//! Thin, checked wrappers over the Win32 calls this platform layer needs.
//!
//! Sources (Microsoft Learn): `DeviceIoControl`, `IOCTL_STORAGE_GET_DEVICE_NUMBER`,
//! `IOCTL_STORAGE_QUERY_PROPERTY` (`STORAGE_DEVICE_DESCRIPTOR`),
//! `IOCTL_DISK_GET_DRIVE_GEOMETRY_EX`, `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`,
//! `FindFirstVolumeW`, `GetVolumeInformationW`, `GetVolumePathNameW`,
//! `GetVolumeNameForVolumeMountPointW`, `GetDriveTypeW`, `GetDiskFreeSpaceExW`,
//! `GetFileInformationByHandle`, `CM_Get_Device_Interface_ListW`.
//! Handles are owned by `std::fs::File`, so they are always closed.
use std::{
    ffi::{OsStr, OsString},
    fs::{File, OpenOptions},
    io,
    mem::offset_of,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::OpenOptionsExt,
        io::AsRawHandle,
    },
    path::Path,
};
use windows_sys::Win32::{
    Devices::{
        DeviceAndDriverInstallation::{
            CM_GET_DEVICE_INTERFACE_LIST_PRESENT, CM_Get_Device_IDW,
            CM_Get_Device_Interface_List_SizeW, CM_Get_Device_Interface_ListW,
            CM_Get_Device_Interface_PropertyW, CM_Get_Parent, CM_LOCATE_DEVNODE_NORMAL,
            CM_Locate_DevNodeW, CR_SUCCESS,
        },
        Properties::DEVPKEY_Device_InstanceId,
    },
    Foundation::INVALID_HANDLE_VALUE,
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FindFirstVolumeW, FindNextVolumeW, FindVolumeClose,
        GetDiskFreeSpaceExW, GetDriveTypeW, GetFileInformationByHandle, GetVolumeInformationW,
        GetVolumeNameForVolumeMountPointW, GetVolumePathNameW,
        IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
    },
    System::{
        IO::DeviceIoControl,
        Ioctl::{
            DISK_GEOMETRY, DISK_GEOMETRY_EX, GUID_DEVINTERFACE_DISK,
            IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, IOCTL_STORAGE_GET_DEVICE_NUMBER,
            IOCTL_STORAGE_QUERY_PROPERTY, STORAGE_DEVICE_DESCRIPTOR,
        },
    },
};

pub(super) const SHARE_ALL: u32 = 7; // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
pub(super) const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
pub(super) const FILE_FLAG_NO_BUFFERING: u32 = 0x2000_0000;
pub(super) const FILE_FLAG_SEQUENTIAL_SCAN: u32 = 0x0800_0000;
pub(super) const ERROR_UNRECOGNIZED_VOLUME: i32 = 1005;
pub(super) const DRIVE_REMOTE: u32 = 4;
const FILE_DEVICE_DISK: u32 = 7;
const MAX_PATH_UNITS: usize = 1024;

/// NUL-terminated UTF-16 for a Win32 call.
pub(super) fn wide(text: impl AsRef<OsStr>) -> Vec<u16> {
    text.as_ref()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn from_wide(units: &[u16]) -> OsString {
    let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    OsString::from_wide(units.get(..end).unwrap_or(units))
}

/// Open a device or volume only to ask about it. No read access is requested, so no
/// administrator rights are needed and nothing on the device can be changed.
pub(super) fn open_query(path: impl AsRef<OsStr>) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(0)
        .share_mode(SHARE_ALL)
        .open(Path::new(path.as_ref()))
}

/// One `DeviceIoControl` call with byte buffers. Returns the number of bytes written.
pub(super) fn control(file: &File, code: u32, input: &[u8], out: &mut [u8]) -> io::Result<usize> {
    let mut returned = 0u32;
    let in_len = u32::try_from(input.len()).map_err(io::Error::other)?;
    let out_len = u32::try_from(out.len()).map_err(io::Error::other)?;
    // SAFETY: the handle is open for the duration of the call, both buffers are valid
    // for the lengths given, and no overlapped structure is used.
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            code,
            input.as_ptr().cast(),
            in_len,
            out.as_mut_ptr().cast(),
            out_len,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(returned as usize)
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*b.get(at..)?.first_chunk()?))
}

fn i64_at(b: &[u8], at: usize) -> Option<u64> {
    u64::try_from(i64::from_le_bytes(*b.get(at..)?.first_chunk()?)).ok()
}

/// Which disk a handle refers to, and which partition of it (0 for the whole disk).
pub(super) fn device_number(file: &File) -> io::Result<(u32, u32)> {
    let mut out = [0u8; 12];
    control(file, IOCTL_STORAGE_GET_DEVICE_NUMBER, &[], &mut out)?;
    match (u32_at(&out, 0), u32_at(&out, 4), u32_at(&out, 8)) {
        (Some(FILE_DEVICE_DISK), Some(number), Some(partition)) => Ok((number, partition)),
        _ => Err(io::Error::other("not a disk device")),
    }
}

/// Size in bytes and logical sector size of a disk. Fails when there is no media.
pub(super) fn geometry(file: &File) -> io::Result<(u64, u32)> {
    let mut out = [0u8; 256];
    control(file, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, &[], &mut out)?;
    let sector = u32_at(&out, offset_of!(DISK_GEOMETRY, BytesPerSector));
    let size = i64_at(&out, offset_of!(DISK_GEOMETRY_EX, DiskSize));
    match (size, sector) {
        (Some(size), Some(sector)) if sector > 0 => Ok((size, sector)),
        _ => Err(io::Error::other("the disk reports no usable geometry")),
    }
}

pub(super) struct Descriptor {
    pub bus: i32,
    pub removable: bool,
    pub vendor: Option<String>,
    pub product: Option<String>,
    pub serial: Option<String>,
}

/// What the storage driver says about a disk: bus type, removable flag, names, serial.
pub(super) fn descriptor(file: &File) -> io::Result<Descriptor> {
    let mut out = [0u8; 1024];
    // STORAGE_PROPERTY_QUERY { StorageDeviceProperty = 0, PropertyStandardQuery = 0 }.
    let got = control(file, IOCTL_STORAGE_QUERY_PROPERTY, &[0u8; 12], &mut out)?;
    let out = out.get(..got).unwrap_or(&out);
    let text = |field: usize| {
        let at = u32_at(out, field)? as usize;
        if at == 0 {
            return None;
        }
        let raw = out.get(at..)?;
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        let text = String::from_utf8_lossy(raw.get(..end)?).trim().to_owned();
        (!text.is_empty()).then_some(text)
    };
    Ok(Descriptor {
        bus: u32_at(out, offset_of!(STORAGE_DEVICE_DESCRIPTOR, BusType))
            .map_or(0, |bus| bus as i32),
        removable: out
            .get(offset_of!(STORAGE_DEVICE_DESCRIPTOR, RemovableMedia))
            .is_some_and(|&flag| flag != 0),
        vendor: text(offset_of!(STORAGE_DEVICE_DESCRIPTOR, VendorIdOffset)),
        product: text(offset_of!(STORAGE_DEVICE_DESCRIPTOR, ProductIdOffset)),
        serial: text(offset_of!(STORAGE_DEVICE_DESCRIPTOR, SerialNumberOffset)),
    })
}

/// A piece of a volume: disk number, first byte on that disk, length in bytes.
pub(super) type Extent = (u32, u64, u64);

/// Parse a VOLUME_DISK_EXTENTS buffer: a count, then 24-byte records from offset 8.
pub(super) fn parse_extents(out: &[u8]) -> Option<Vec<Extent>> {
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

/// Where a volume lies on physical disks. Fails for volumes that are not on a disk.
pub(super) fn volume_extents(file: &File) -> io::Result<Vec<Extent>> {
    let mut out = [0u8; 4096];
    let got = control(file, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, &[], &mut out)?;
    parse_extents(out.get(..got).unwrap_or(&out))
        .ok_or_else(|| io::Error::other("unreadable volume extent list"))
}

/// Every volume name, in the form `\\?\Volume{GUID}\`.
pub(super) fn volumes() -> io::Result<Vec<OsString>> {
    let mut name = [0u16; MAX_PATH_UNITS];
    // SAFETY: the buffer is valid for the length given.
    let find = unsafe { FindFirstVolumeW(name.as_mut_ptr(), name.len() as u32) };
    if find == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let mut all = Vec::new();
    loop {
        all.push(from_wide(&name));
        // SAFETY: `find` is the live search handle and the buffer is valid.
        if unsafe { FindNextVolumeW(find, name.as_mut_ptr(), name.len() as u32) } == 0 {
            break;
        }
    }
    // SAFETY: `find` came from FindFirstVolumeW and is closed exactly once.
    unsafe { FindVolumeClose(find) };
    Ok(all)
}

/// Name of the filesystem mounted on a volume root (`\\?\Volume{GUID}\` or `X:\`).
/// `Ok(None)` means no filesystem driver recognizes the volume, as with Ext.
pub(super) fn filesystem(root: &OsStr) -> io::Result<Option<String>> {
    let root = wide(root);
    let mut name = [0u16; 64];
    // SAFETY: the root is NUL-terminated, the name buffer is valid for its length and
    // the optional outputs are null.
    let ok = unsafe {
        GetVolumeInformationW(
            root.as_ptr(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            name.as_mut_ptr(),
            name.len() as u32,
        )
    };
    if ok == 0 {
        let error = io::Error::last_os_error();
        return if error.raw_os_error() == Some(ERROR_UNRECOGNIZED_VOLUME) {
            Ok(None)
        } else {
            Err(error)
        };
    }
    let name = from_wide(&name).to_string_lossy().into_owned();
    Ok((!name.eq_ignore_ascii_case("RAW") && !name.is_empty()).then_some(name))
}

/// Remove the `\\?\` prefix that path resolution adds, so that volume calls see the
/// ordinary `C:\dir` or `\\server\share\dir` form they are documented with.
pub(super) fn plain(path: &Path) -> OsString {
    let text = path.to_string_lossy();
    if let Some(share) = text.strip_prefix(r"\\?\UNC\") {
        return OsString::from(format!(r"\\{share}"));
    }
    match text.strip_prefix(r"\\?\") {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => OsString::from(rest),
        _ => path.as_os_str().to_owned(),
    }
}

/// The mount point (`X:\` or a mounted folder) of the volume that holds a path.
pub(super) fn volume_root(path: &Path) -> io::Result<OsString> {
    let path = wide(plain(path));
    let mut root = [0u16; MAX_PATH_UNITS];
    // SAFETY: the path is NUL-terminated and the buffer is valid for its length.
    if unsafe { GetVolumePathNameW(path.as_ptr(), root.as_mut_ptr(), root.len() as u32) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(from_wide(&root))
}

/// The `\\?\Volume{GUID}\` name of the volume mounted at `root`.
pub(super) fn volume_name(root: &OsStr) -> io::Result<OsString> {
    let root = wide(root);
    let mut name = [0u16; MAX_PATH_UNITS];
    // SAFETY: the root is NUL-terminated and the buffer is valid for its length.
    let ok = unsafe {
        GetVolumeNameForVolumeMountPointW(root.as_ptr(), name.as_mut_ptr(), name.len() as u32)
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(from_wide(&name))
}

/// Whether the drive at `root` is a network share.
pub(super) fn is_remote(root: &OsStr) -> bool {
    let root = wide(root);
    // SAFETY: the root is NUL-terminated.
    unsafe { GetDriveTypeW(root.as_ptr()) == DRIVE_REMOTE }
}

/// Bytes available to this user on the volume holding `dir`.
pub(super) fn free_bytes(dir: &Path) -> io::Result<u64> {
    let dir = wide(plain(dir));
    let mut available = 0u64;
    // SAFETY: the path is NUL-terminated and one u64 is written. Other outputs are null.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            dir.as_ptr(),
            &mut available,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(available)
}

/// Volume serial number and file index: the identity of an open file or directory.
pub(super) fn file_identity(file: &File) -> io::Result<(u32, u64)> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is open and one structure is written.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((
        info.dwVolumeSerialNumber,
        (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
    ))
}

/// Device interface paths of every disk present, as the device manager lists them.
/// Disk numbers can have gaps, so they are not counted upward.
pub(super) fn disk_interfaces() -> io::Result<Vec<OsString>> {
    for _ in 0..4 {
        let mut len = 0u32;
        // SAFETY: one u32 is written. The GUID is a constant and the filter is null.
        let status = unsafe {
            CM_Get_Device_Interface_List_SizeW(
                &mut len,
                &GUID_DEVINTERFACE_DISK,
                std::ptr::null(),
                CM_GET_DEVICE_INTERFACE_LIST_PRESENT,
            )
        };
        if status != CR_SUCCESS {
            return Err(io::Error::other(format!("device manager error {status}")));
        }
        let mut list = vec![0u16; len as usize + 1];
        // SAFETY: the buffer is valid for `len` units, as passed.
        let status = unsafe {
            CM_Get_Device_Interface_ListW(
                &GUID_DEVINTERFACE_DISK,
                std::ptr::null(),
                list.as_mut_ptr(),
                len,
                CM_GET_DEVICE_INTERFACE_LIST_PRESENT,
            )
        };
        if status == CR_SUCCESS {
            return Ok(list
                .split(|&u| u == 0)
                .filter(|s| !s.is_empty())
                .map(OsString::from_wide)
                .collect());
        }
        // The list grew between the two calls: ask again.
    }
    Err(io::Error::other("the list of disks keeps changing"))
}

/// Device instance IDs of a disk interface and of its parents, nearest first. The
/// part before the first backslash names the bus driver, for example `USB`.
pub(super) fn instance_chain(interface: &OsStr) -> Vec<String> {
    let interface = wide(interface);
    let mut id = [0u16; 512];
    let mut size = (id.len() * 2) as u32;
    let mut kind = 0u32;
    // SAFETY: the interface path is NUL-terminated, the buffer is valid for `size`
    // bytes and the property key is a constant.
    let status = unsafe {
        CM_Get_Device_Interface_PropertyW(
            interface.as_ptr(),
            &DEVPKEY_Device_InstanceId,
            &mut kind,
            id.as_mut_ptr().cast(),
            &mut size,
            0,
        )
    };
    if status != CR_SUCCESS {
        return Vec::new();
    }
    let mut chain = vec![from_wide(&id).to_string_lossy().into_owned()];
    let mut node = 0u32;
    // SAFETY: `id` is NUL-terminated (filled above) and one u32 is written.
    if unsafe { CM_Locate_DevNodeW(&mut node, id.as_ptr(), CM_LOCATE_DEVNODE_NORMAL) } != CR_SUCCESS
    {
        return chain;
    }
    for _ in 0..8 {
        let mut parent = 0u32;
        // SAFETY: `node` is a device node handle obtained above. One u32 is written.
        if unsafe { CM_Get_Parent(&mut parent, node, 0) } != CR_SUCCESS {
            break;
        }
        let mut name = [0u16; 512];
        // SAFETY: the buffer is valid for the length given.
        if unsafe { CM_Get_Device_IDW(parent, name.as_mut_ptr(), name.len() as u32, 0) }
            != CR_SUCCESS
        {
            break;
        }
        chain.push(from_wide(&name).to_string_lossy().into_owned());
        node = parent;
    }
    chain
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_resolution_prefix_is_removed_only_from_drive_and_share_paths() {
        assert_eq!(
            plain(Path::new(r"\\?\C:\Users\x")),
            OsString::from(r"C:\Users\x")
        );
        assert_eq!(
            plain(Path::new(r"\\?\UNC\nas\share\x")),
            OsString::from(r"\\nas\share\x")
        );
        assert_eq!(plain(Path::new(r"D:\x")), OsString::from(r"D:\x"));
        let volume = r"\\?\Volume{3f2504e0-4f89-11d3-9a0c-0305e82c3301}\";
        assert_eq!(plain(Path::new(volume)), OsString::from(volume));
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
}
