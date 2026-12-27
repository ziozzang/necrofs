//! Platform-specific read-only S.M.A.R.T. and hardware metadata queries.
//!
//! Strictly gated per operating system (`linux`, `windows`, `macos`) so every target compiles
//! cleanly with zero warnings and zero external tool invocations (no `smartctl`).

use super::health::SmartReport;
use std::path::Path;

/// Query hardware identity and S.M.A.R.T. telemetry for `path` without modifying device state.
pub(crate) fn inspect(path: &Path) -> SmartReport {
    #[cfg(target_os = "linux")]
    {
        linux_impl::inspect(path)
    }
    #[cfg(windows)]
    {
        windows_impl::inspect(path)
    }
    #[cfg(target_os = "macos")]
    {
        macos_impl::inspect(path)
    }
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        SmartReport::unsupported(
            path.display().to_string(),
            "none",
            "SMART_UNSUPPORTED_BY_BRIDGE",
            "S.M.A.R.T. inspection is not supported on this operating system.",
            super::health::HardwareInfo::default(),
        )
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use crate::smart::{
        ata,
        health::{HardwareInfo, SmartReport},
        nvme,
    };
    use std::{
        fs::{self, File, OpenOptions},
        io,
        os::{
            fd::AsRawFd,
            unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
        },
        path::{Component, Path, PathBuf},
    };

    /// `_IOWR('N', 0x41, 72)` — Linux UAPI `NVME_IOCTL_ADMIN_CMD`.
    const NVME_IOCTL_ADMIN_CMD: u32 = 0xC048_4E41;
    /// Linux UAPI `SG_IO`.
    const SG_IO: u32 = 0x2285;
    const SG_DXFER_FROM_DEV: libc::c_int = -3;

    const NVME_ADMIN_GET_LOG_PAGE: u8 = 0x02;
    const NVME_ADMIN_IDENTIFY: u8 = 0x06;
    const NVME_NSID_ALL: u32 = 0xFFFF_FFFF;

    const ATA_CMD_IDENTIFY_DEVICE: u8 = 0xEC;
    const ATA_CMD_SMART: u8 = 0xB0;
    const ATA_SMART_READ_DATA: u8 = 0xD0;
    const ATA_SMART_READ_THRESHOLDS: u8 = 0xD1;
    const ATA_SMART_LBA_MID: u8 = 0x4F;
    const ATA_SMART_LBA_HIGH: u8 = 0xC2;

    fn ioctl_request(code: u32) -> libc::Ioctl {
        code as libc::Ioctl
    }

    #[repr(C)]
    struct NvmeAdminCmd {
        opcode: u8,
        flags: u8,
        rsvd1: u16,
        nsid: u32,
        cdw2: u32,
        cdw3: u32,
        metadata: u64,
        addr: u64,
        metadata_len: u32,
        data_len: u32,
        cdw10: u32,
        cdw11: u32,
        cdw12: u32,
        cdw13: u32,
        cdw14: u32,
        cdw15: u32,
        timeout_ms: u32,
        result: u32,
    }

    const _: () = assert!(std::mem::size_of::<NvmeAdminCmd>() == 72);

    #[repr(C)]
    struct SgIoHdr {
        interface_id: libc::c_int,
        dxfer_direction: libc::c_int,
        cmd_len: libc::c_uchar,
        mx_sb_len: libc::c_uchar,
        iovec_count: libc::c_ushort,
        dxfer_len: libc::c_uint,
        dxferp: *mut libc::c_void,
        cmdp: *mut libc::c_uchar,
        sbp: *mut libc::c_uchar,
        timeout: libc::c_uint,
        flags: libc::c_uint,
        pack_id: libc::c_int,
        usr_ptr: *mut libc::c_void,
        status: libc::c_uchar,
        masked_status: libc::c_uchar,
        msg_status: libc::c_uchar,
        sb_len_wr: libc::c_uchar,
        host_status: libc::c_ushort,
        driver_status: libc::c_ushort,
        resid: libc::c_int,
        duration: libc::c_uint,
        info: libc::c_uint,
    }

    #[cfg(target_pointer_width = "64")]
    const _: () = assert!(std::mem::size_of::<SgIoHdr>() == 88);

    enum QueryError {
        PermissionDenied(String),
        Unsupported(String),
        Failed(String),
    }

    impl QueryError {
        fn into_report(self, source: String, protocol: &str, hw: HardwareInfo) -> SmartReport {
            match self {
                Self::PermissionDenied(msg) => {
                    SmartReport::unsupported(source, protocol, "PERMISSION_DENIED", msg, hw)
                }
                Self::Unsupported(msg) => SmartReport::unsupported(
                    source,
                    protocol,
                    "SMART_UNSUPPORTED_BY_BRIDGE",
                    msg,
                    hw,
                ),
                Self::Failed(msg) => {
                    SmartReport::unsupported(source, protocol, "DEVICE_ERROR", msg, hw)
                }
            }
        }
    }

    fn read_trimmed(path: &Path) -> Option<String> {
        let s = fs::read_to_string(path).ok()?;
        let t = s.trim();
        (!t.is_empty()).then(|| t.to_owned())
    }

    fn read_serial(disk: &Path) -> Option<String> {
        if let Some(s) = read_trimmed(&disk.join("device/serial")) {
            return Some(s);
        }
        if let Ok(page) = fs::read(disk.join("device/vpd_pg80"))
            && let Some(length) = page.get(3).copied()
            && let Some(raw) = page.get(4..4 + usize::from(length))
        {
            let s = String::from_utf8_lossy(raw).trim().to_owned();
            if !s.is_empty() {
                return Some(s);
            }
        }
        disk.ancestors()
            .filter(|a| {
                fs::read_link(a.join("subsystem"))
                    .is_ok_and(|link| link.file_name().is_some_and(|n| n == "usb"))
            })
            .find_map(|a| read_trimmed(&a.join("serial")))
    }

    fn ancestry(node: &Path) -> Vec<(String, Option<String>)> {
        let mut chain = Vec::new();
        for ancestor in node.ancestors() {
            let subsystem = fs::read_link(ancestor.join("subsystem"))
                .ok()
                .and_then(|l| l.file_name().map(|n| n.to_string_lossy().into_owned()));
            let name = ancestor
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            chain.push((name, subsystem));
        }
        chain
    }

    fn classify_bus(disk: &Path, chain: &[(String, Option<String>)]) -> &'static str {
        let within = |sub: &str| chain.iter().any(|(_, s)| s.as_deref() == Some(sub));
        let named = |test: fn(&str) -> bool| chain.iter().any(|(n, _)| test(n));
        if within("usb") {
            "usb"
        } else if within("nvme") || within("nvme-subsystem") {
            "nvme"
        } else if disk.join("loop").is_dir() {
            "loop"
        } else if disk.join("md").is_dir() {
            "md"
        } else if disk.join("dm").is_dir() {
            "dm"
        } else if within("mmc") {
            "mmc"
        } else if within("virtio") {
            "virtio"
        } else if within("xen") {
            "xen"
        } else if within("scsi") {
            if named(|n| {
                n.strip_prefix("ata")
                    .is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()))
            }) {
                "sata"
            } else if named(|n| n.starts_with("end_device-")) {
                "sas"
            } else {
                "scsi"
            }
        } else {
            "unknown"
        }
    }

    pub(super) fn read_sysfs_hardware(disk: &Path, bus: &str) -> HardwareInfo {
        let model = match (
            read_trimmed(&disk.join("device/vendor")),
            read_trimmed(&disk.join("device/model")),
        ) {
            (Some(v), Some(m)) => Some(format!("{v} {m}")),
            (None, Some(m)) => Some(m),
            (v, None) => read_trimmed(&disk.join("device/name")).or(v),
        };
        let media_type = match read_trimmed(&disk.join("queue/rotational")).as_deref() {
            Some("0") => Some("ssd".into()),
            Some("1") => Some("hdd".into()),
            _ => None,
        };
        let trim_supported = read_trimmed(&disk.join("queue/discard_max_bytes"))
            .and_then(|s| s.parse::<u64>().ok())
            .map(|n| n > 0);
        let logical_sector_size = read_trimmed(&disk.join("queue/logical_block_size"))
            .and_then(|s| s.parse::<u32>().ok());
        let physical_sector_size = read_trimmed(&disk.join("queue/physical_block_size"))
            .and_then(|s| s.parse::<u32>().ok());
        let capacity_bytes = read_trimmed(&disk.join("size"))
            .and_then(|s| s.parse::<u64>().ok())
            .and_then(|sectors| sectors.checked_mul(512));

        HardwareInfo {
            model,
            serial: read_serial(disk),
            firmware: read_trimmed(&disk.join("device/rev")),
            bus: Some(bus.into()),
            media_type,
            rotation_rate_rpm: None,
            trim_supported,
            wwn: read_trimmed(&disk.join("device/wwid")),
            ieee_oui: None,
            eui64: None,
            nguid: None,
            logical_sector_size,
            physical_sector_size,
            capacity_bytes,
        }
    }

    fn is_virtual_bus(bus: &str, dev_name: &str) -> bool {
        matches!(bus, "loop" | "md" | "dm" | "virtio" | "xen")
            || dev_name.starts_with("loop")
            || dev_name.starts_with("zram")
            || dev_name.starts_with("nbd")
            || dev_name.starts_with("ram")
            || dev_name.starts_with("dm-")
            || dev_name.starts_with("md")
    }

    fn parent_dev_path(disk: &Path) -> Option<PathBuf> {
        let uevent = fs::read_to_string(disk.join("uevent")).ok()?;
        let name = uevent
            .lines()
            .find_map(|line| line.strip_prefix("DEVNAME="))
            .map(Path::new)
            .filter(|p| {
                !p.as_os_str().is_empty()
                    && p.components().all(|c| matches!(c, Component::Normal(_)))
            })?;
        Some(Path::new("/dev").join(name))
    }

    fn nvme_admin(
        file: &File,
        opcode: u8,
        nsid: u32,
        cdw10: u32,
        buf: &mut [u8],
    ) -> Result<(), QueryError> {
        let mut cmd = NvmeAdminCmd {
            opcode,
            flags: 0,
            rsvd1: 0,
            nsid,
            cdw2: 0,
            cdw3: 0,
            metadata: 0,
            addr: buf.as_mut_ptr() as u64,
            metadata_len: 0,
            data_len: u32::try_from(buf.len())
                .map_err(|_| QueryError::Failed("NVMe buffer length overflow".into()))?,
            cdw10,
            cdw11: 0,
            cdw12: 0,
            cdw13: 0,
            cdw14: 0,
            cdw15: 0,
            timeout_ms: 10_000,
            result: 0,
        };
        // SAFETY: `file` is an open device descriptor, `cmd` matches the Linux UAPI layout,
        // and `buf` remains valid and uniquely borrowed for the duration of the ioctl.
        let rc = unsafe {
            libc::ioctl(
                file.as_raw_fd(),
                ioctl_request(NVME_IOCTL_ADMIN_CMD),
                &mut cmd,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            return Err(match err.raw_os_error() {
                Some(libc::EPERM | libc::EACCES) => QueryError::PermissionDenied(format!(
                    "NVMe admin ioctl denied ({err}); run with root or CAP_SYS_RAWIO"
                )),
                Some(libc::ENOTTY | libc::EINVAL | libc::EOPNOTSUPP) => QueryError::Unsupported(
                    format!("NVMe admin ioctl unsupported on this device ({err})"),
                ),
                _ => QueryError::Failed(format!("NVMe admin ioctl failed: {err}")),
            });
        }
        if rc > 0 {
            return Err(QueryError::Failed(format!(
                "NVMe admin command completed with status 0x{rc:X}"
            )));
        }
        Ok(())
    }

    fn query_nvme(source: String, file: &File, disk: &Path, hw: HardwareInfo) -> SmartReport {
        let mut ctrl_buf = [0u8; nvme::IDENTIFY_LEN];
        let ctrl = match nvme_admin(file, NVME_ADMIN_IDENTIFY, 0, 1, &mut ctrl_buf) {
            Ok(()) => nvme::parse_identify_controller(&ctrl_buf).ok(),
            Err(err @ QueryError::PermissionDenied(_)) => {
                return err.into_report(source, "nvme", hw);
            }
            Err(_) => None,
        };

        let nsid = read_trimmed(&disk.join("nsid"))
            .and_then(|s| s.parse::<u32>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(1);
        let mut ns_buf = [0u8; nvme::IDENTIFY_LEN];
        let ns = nvme_admin(file, NVME_ADMIN_IDENTIFY, nsid, 0, &mut ns_buf)
            .ok()
            .and_then(|()| nvme::parse_identify_namespace(&ns_buf).ok());

        let mut log_buf = [0u8; nvme::SMART_LOG_LEN];
        // NUMDL (bits 31:16) = (512 / 4) - 1 = 127; RAE (bit 15) = 1; LID (bits 7:0) = 0x02.
        let cdw10 = (127u32 << 16) | (1u32 << 15) | u32::from(NVME_ADMIN_GET_LOG_PAGE);
        if let Err(err) = nvme_admin(
            file,
            NVME_ADMIN_GET_LOG_PAGE,
            NVME_NSID_ALL,
            cdw10,
            &mut log_buf,
        ) {
            return err.into_report(source, "nvme", hw);
        }
        match nvme::parse_smart_log(&log_buf) {
            Ok(log) => SmartReport::from_nvme(source, hw, ctrl.as_ref(), ns.as_ref(), log),
            Err(e) => SmartReport::unsupported(
                source,
                "nvme",
                "DEVICE_ERROR",
                format!("Failed to decode NVMe SMART log page 0x02: {e}"),
                hw,
            ),
        }
    }

    fn sense_is_unsupported(sense: &[u8]) -> bool {
        if sense.len() < 14 {
            return false;
        }
        let (key, asc) = match sense[0] & 0x7F {
            // Fixed format sense data.
            0x70 | 0x71 => (sense[2] & 0x0F, sense[12]),
            // Descriptor format sense data.
            0x72 | 0x73 => (sense[1] & 0x0F, sense[2]),
            _ => return false,
        };
        // Sense key 0x05 = Illegal Request; ASC 0x20 = Invalid opcode, 0x24 = Invalid CDB field.
        key == 0x05 && matches!(asc, 0x20 | 0x24)
    }

    fn sg_io_ata_pass_through_16(
        file: &File,
        features: u8,
        lba_mid: u8,
        lba_high: u8,
        command: u8,
        out: &mut [u8; ata::SECTOR_LEN],
    ) -> Result<(), QueryError> {
        // SAT-4 ATA PASS-THROUGH (16), PIO Data-In, 1x 512-byte block, T_DIR=1, BYTE_BLOCK=1, T_LENGTH=2.
        let mut cdb = [0u8; 16];
        cdb[0] = 0x85;
        cdb[1] = 0x08; // PROTOCOL = 4 (PIO Data-In)
        cdb[2] = 0x0E; // T_DIR=1, BYTE_BLOCK=1, T_LENGTH=2 (sector count)
        cdb[4] = features;
        cdb[6] = 1; // SECTOR_COUNT = 1
        cdb[10] = lba_mid;
        cdb[12] = lba_high;
        cdb[13] = 0x40;
        cdb[14] = command;

        let mut sense = [0u8; 32];
        let mut hdr = SgIoHdr {
            interface_id: i32::from(b'S'),
            dxfer_direction: SG_DXFER_FROM_DEV,
            cmd_len: 16,
            mx_sb_len: sense.len() as u8,
            iovec_count: 0,
            dxfer_len: out.len() as u32,
            dxferp: out.as_mut_ptr().cast(),
            cmdp: cdb.as_mut_ptr(),
            sbp: sense.as_mut_ptr(),
            timeout: 10_000,
            flags: 0,
            pack_id: 0,
            usr_ptr: std::ptr::null_mut(),
            status: 0,
            masked_status: 0,
            msg_status: 0,
            sb_len_wr: 0,
            host_status: 0,
            driver_status: 0,
            resid: 0,
            duration: 0,
            info: 0,
        };

        // SAFETY: `file` is open, `hdr` matches `sg_io_hdr_t`, and `out`, `cdb`, `sense`
        // stay valid for the duration of the synchronous SG_IO ioctl.
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), ioctl_request(SG_IO), &mut hdr) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            return Err(match err.raw_os_error() {
                Some(libc::EPERM | libc::EACCES) => QueryError::PermissionDenied(format!(
                    "SG_IO ioctl denied ({err}); run with root or CAP_SYS_RAWIO"
                )),
                Some(libc::ENOTTY | libc::EINVAL | libc::EOPNOTSUPP) => QueryError::Unsupported(
                    format!("SG_IO ATA pass-through unsupported by device/bridge ({err})"),
                ),
                _ => QueryError::Failed(format!("SG_IO ioctl failed: {err}")),
            });
        }
        if hdr.host_status != 0 {
            return Err(QueryError::Unsupported(format!(
                "SG_IO host_status=0x{:04X}: bridge rejected ATA pass-through",
                hdr.host_status
            )));
        }
        if hdr.status != 0 {
            let sb = &sense[..usize::from(hdr.sb_len_wr).min(sense.len())];
            if sense_is_unsupported(sb) {
                return Err(QueryError::Unsupported(
                    "Storage bridge does not support SAT-4 ATA PASS-THROUGH (16)".into(),
                ));
            }
            return Err(QueryError::Unsupported(format!(
                "ATA pass-through returned SCSI status 0x{:02X} (driver_status=0x{:04X})",
                hdr.status, hdr.driver_status
            )));
        }
        Ok(())
    }

    fn query_ata(source: String, file: &File, bus: &str, hw: HardwareInfo) -> SmartReport {
        let protocol = if bus == "usb" { "sat" } else { "ata" };
        let mut ident_buf = [0u8; ata::SECTOR_LEN];
        let ident =
            match sg_io_ata_pass_through_16(file, 0, 0, 0, ATA_CMD_IDENTIFY_DEVICE, &mut ident_buf)
            {
                Ok(()) => ata::parse_identify(&ident_buf).ok(),
                Err(err @ QueryError::PermissionDenied(_)) => {
                    return err.into_report(source, protocol, hw);
                }
                Err(_) => None,
            };

        let mut data_buf = [0u8; ata::SECTOR_LEN];
        if let Err(err) = sg_io_ata_pass_through_16(
            file,
            ATA_SMART_READ_DATA,
            ATA_SMART_LBA_MID,
            ATA_SMART_LBA_HIGH,
            ATA_CMD_SMART,
            &mut data_buf,
        ) {
            return err.into_report(source, protocol, hw);
        }

        let mut thresh_buf = [0u8; ata::SECTOR_LEN];
        let thresh = sg_io_ata_pass_through_16(
            file,
            ATA_SMART_READ_THRESHOLDS,
            ATA_SMART_LBA_MID,
            ATA_SMART_LBA_HIGH,
            ATA_CMD_SMART,
            &mut thresh_buf,
        )
        .ok()
        .map(|()| &thresh_buf[..]);

        let sector_size = ident
            .as_ref()
            .map(|id| id.logical_sector_size)
            .or(hw.logical_sector_size);
        match ata::parse_smart_data(&data_buf, thresh, sector_size) {
            Ok(report) => SmartReport::from_ata(source, protocol, hw, ident.as_ref(), report),
            Err(e) => SmartReport::unsupported(
                source,
                protocol,
                "DEVICE_ERROR",
                format!("Failed to decode ATA SMART data: {e}"),
                hw,
            ),
        }
    }

    pub(super) fn inspect(path: &Path) -> SmartReport {
        let display = path.display().to_string();
        let canonical = match fs::canonicalize(path) {
            Ok(p) => p,
            Err(e) => {
                return SmartReport::unsupported(
                    display,
                    "none",
                    "NOT_FOUND",
                    format!("Cannot resolve path: {e}"),
                    HardwareInfo::default(),
                );
            }
        };
        let meta = match fs::metadata(&canonical) {
            Ok(m) => m,
            Err(e) => {
                return SmartReport::unsupported(
                    display,
                    "none",
                    "NOT_FOUND",
                    format!("Cannot stat path: {e}"),
                    HardwareInfo::default(),
                );
            }
        };
        if !meta.file_type().is_block_device() {
            return SmartReport::unsupported(
                display,
                "none",
                "NOT_A_PHYSICAL_DISK",
                "Regular image files and directories do not carry physical disk S.M.A.R.T. telemetry.",
                HardwareInfo {
                    capacity_bytes: meta.is_file().then_some(meta.len()),
                    ..Default::default()
                },
            );
        }

        let rdev = meta.rdev();
        let sys_link = PathBuf::from(format!(
            "/sys/dev/block/{}:{}",
            libc::major(rdev),
            libc::minor(rdev)
        ));
        let node = match fs::canonicalize(&sys_link) {
            Ok(n) => n,
            Err(e) => {
                return SmartReport::unsupported(
                    display,
                    "sysfs",
                    "SMART_UNSUPPORTED_BY_BRIDGE",
                    format!("sysfs entry {} unavailable: {e}", sys_link.display()),
                    HardwareInfo::default(),
                );
            }
        };
        let disk = if node.join("partition").exists() {
            node.parent().unwrap_or(node.as_path())
        } else {
            node.as_path()
        };
        let dev_name = disk
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let chain = ancestry(disk);
        let bus = classify_bus(disk, &chain);
        let hw = read_sysfs_hardware(disk, bus);

        if is_virtual_bus(bus, &dev_name) {
            return SmartReport::unsupported(
                display,
                "sysfs",
                "NOT_A_PHYSICAL_DISK",
                format!(
                    "Virtual block device ({bus}) does not have physical disk S.M.A.R.T. telemetry."
                ),
                hw,
            );
        }

        let open_path = parent_dev_path(disk).unwrap_or_else(|| canonical.clone());
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&open_path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                return SmartReport::unsupported(
                    display,
                    bus,
                    "PERMISSION_DENIED",
                    format!(
                        "Cannot open {} for S.M.A.R.T. inspection ({e}). Root or CAP_SYS_RAWIO is required.",
                        open_path.display()
                    ),
                    hw,
                );
            }
            Err(e) => {
                return SmartReport::unsupported(
                    display,
                    bus,
                    "DEVICE_ERROR",
                    format!("Cannot open {}: {e}", open_path.display()),
                    hw,
                );
            }
        };

        match bus {
            "nvme" => query_nvme(display, &file, disk, hw),
            "sata" | "usb" | "scsi" | "sas" => query_ata(display, &file, bus, hw),
            _ => SmartReport::unsupported(
                display,
                bus,
                "SMART_UNSUPPORTED_BY_BRIDGE",
                format!("S.M.A.R.T. pass-through is not implemented for bus '{bus}'."),
                hw,
            ),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn parses_fabricated_sysfs_hardware_metadata() {
            let tmp = tempfile::tempdir().unwrap();
            let disk = tmp.path().join("sda");
            fs::create_dir_all(disk.join("device")).unwrap();
            fs::create_dir_all(disk.join("queue")).unwrap();
            fs::write(disk.join("device/vendor"), "Samsung \n").unwrap();
            fs::write(disk.join("device/model"), "SSD 870 EVO 1TB\n").unwrap();
            fs::write(disk.join("device/rev"), "SVT02B6Q\n").unwrap();
            fs::write(disk.join("device/wwid"), "naa.5002538f41234567\n").unwrap();
            fs::write(disk.join("device/serial"), "S625NJ0R123456\n").unwrap();
            fs::write(disk.join("queue/rotational"), "0\n").unwrap();
            fs::write(disk.join("queue/discard_max_bytes"), "2147450880\n").unwrap();
            fs::write(disk.join("queue/logical_block_size"), "512\n").unwrap();
            fs::write(disk.join("queue/physical_block_size"), "4096\n").unwrap();
            fs::write(disk.join("size"), "1953525168\n").unwrap();

            let hw = read_sysfs_hardware(&disk, "sata");
            assert_eq!(hw.model.as_deref(), Some("Samsung SSD 870 EVO 1TB"));
            assert_eq!(hw.firmware.as_deref(), Some("SVT02B6Q"));
            assert_eq!(hw.wwn.as_deref(), Some("naa.5002538f41234567"));
            assert_eq!(hw.serial.as_deref(), Some("S625NJ0R123456"));
            assert_eq!(hw.bus.as_deref(), Some("sata"));
            assert_eq!(hw.media_type.as_deref(), Some("ssd"));
            assert_eq!(hw.trim_supported, Some(true));
            assert_eq!(hw.logical_sector_size, Some(512));
            assert_eq!(hw.physical_sector_size, Some(4096));
            assert_eq!(hw.capacity_bytes, Some(1953525168 * 512));
        }

        #[test]
        fn detects_illegal_request_sense_as_unsupported_bridge() {
            let mut fixed = [0u8; 32];
            fixed[0] = 0x70;
            fixed[2] = 0x05;
            fixed[12] = 0x20;
            assert!(sense_is_unsupported(&fixed));

            let mut desc = [0u8; 32];
            desc[0] = 0x72;
            desc[1] = 0x05;
            desc[2] = 0x24;
            assert!(sense_is_unsupported(&desc));

            fixed[12] = 0x11; // unrecovered read error, not unsupported bridge
            assert!(!sense_is_unsupported(&fixed));
        }
    }
}

#[cfg(windows)]
mod windows_impl {
    use crate::smart::{
        ata,
        health::{CRITICAL_IMAGING_ADVICE, HardwareInfo, HealthStatus, SmartReport},
        nvme,
    };
    use std::{
        fs::{self, File, OpenOptions},
        io,
        mem::offset_of,
        os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
        path::Path,
    };
    use windows_sys::Win32::{
        Storage::FileSystem::{
            BusTypeAta, BusTypeAtapi, BusTypeNvme, BusTypeSas, BusTypeSata, BusTypeScsi, BusTypeUsb,
        },
        System::{
            IO::DeviceIoControl,
            Ioctl::{
                DEVICE_SEEK_PENALTY_DESCRIPTOR, DEVICE_TRIM_DESCRIPTOR,
                IOCTL_STORAGE_PREDICT_FAILURE, IOCTL_STORAGE_QUERY_PROPERTY, NVMeDataTypeIdentify,
                NVMeDataTypeLogPage, PropertyStandardQuery, ProtocolTypeNvme,
                STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROTOCOL_SPECIFIC_DATA,
                StorageAdapterProtocolSpecificProperty, StorageDeviceProperty,
                StorageDeviceProtocolSpecificProperty, StorageDeviceSeekPenaltyProperty,
                StorageDeviceTrimProperty,
            },
        },
    };

    const SHARE_ALL: u32 = 7;
    const ERROR_ACCESS_DENIED: i32 = 5;

    fn u32_at(buf: &[u8], off: usize) -> Option<u32> {
        let bytes = buf.get(off..off + 4)?;
        Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn ioctl(file: &File, code: u32, input: &[u8], out: &mut [u8]) -> io::Result<usize> {
        let mut returned = 0u32;
        let in_len = u32::try_from(input.len()).map_err(io::Error::other)?;
        let out_len = u32::try_from(out.len()).map_err(io::Error::other)?;
        // SAFETY: `file` is open for the duration of the call, `input` and `out` are distinct
        // valid buffers for their lengths, and no overlapped I/O is used.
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

    fn cstr_at(buf: &[u8], offset_field: usize) -> Option<String> {
        let at = u32_at(buf, offset_field)? as usize;
        if at == 0 {
            return None;
        }
        let raw = buf.get(at..)?;
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        let s = String::from_utf8_lossy(raw.get(..end)?).trim().to_owned();
        (!s.is_empty()).then_some(s)
    }

    fn bus_name(code: i32) -> &'static str {
        if code == BusTypeNvme {
            "nvme"
        } else if code == BusTypeSata || code == BusTypeAta || code == BusTypeAtapi {
            "sata"
        } else if code == BusTypeUsb {
            "usb"
        } else if code == BusTypeSas {
            "sas"
        } else if code == BusTypeScsi {
            "scsi"
        } else {
            "unknown"
        }
    }

    fn is_device_like_path(path: &Path) -> bool {
        let s = path.to_string_lossy();
        if s.starts_with(r"\\.\") || s.starts_with(r"\\?\PhysicalDrive") {
            return true;
        }
        let b = s.as_bytes();
        (b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
            || (b.len() == 3
                && b[0].is_ascii_alphabetic()
                && b[1] == b':'
                && (b[2] == b'\\' || b[2] == b'/'))
    }

    fn open_device_path(path: &Path) -> String {
        let s = path.to_string_lossy();
        let b = s.as_bytes();
        if b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            format!(r"\\.\{s}")
        } else if b.len() == 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && (b[2] == b'\\' || b[2] == b'/')
        {
            format!(r"\\.\{}:", b[0] as char)
        } else {
            s.into_owned()
        }
    }

    fn query_descriptor(file: &File) -> io::Result<(i32, HardwareInfo)> {
        let mut query = [0u8; 12];
        query[0..4].copy_from_slice(&StorageDeviceProperty.to_le_bytes());
        query[4..8].copy_from_slice(&PropertyStandardQuery.to_le_bytes());
        let mut out = [0u8; 1024];
        let got = ioctl(file, IOCTL_STORAGE_QUERY_PROPERTY, &query, &mut out)?;
        let out = out.get(..got).unwrap_or(&out);
        let bus_code =
            u32_at(out, offset_of!(STORAGE_DEVICE_DESCRIPTOR, BusType)).map_or(0, |b| b as i32);
        let vendor = cstr_at(out, offset_of!(STORAGE_DEVICE_DESCRIPTOR, VendorIdOffset));
        let product = cstr_at(out, offset_of!(STORAGE_DEVICE_DESCRIPTOR, ProductIdOffset));
        let model = match (vendor, product) {
            (Some(v), Some(p)) => Some(format!("{v} {p}")),
            (None, p) => p,
            (v, None) => v,
        };
        let hw = HardwareInfo {
            model,
            serial: cstr_at(
                out,
                offset_of!(STORAGE_DEVICE_DESCRIPTOR, SerialNumberOffset),
            ),
            firmware: cstr_at(
                out,
                offset_of!(STORAGE_DEVICE_DESCRIPTOR, ProductRevisionOffset),
            ),
            bus: Some(bus_name(bus_code).into()),
            ..Default::default()
        };
        Ok((bus_code, hw))
    }

    fn enrich_os_properties(file: &File, hw: &mut HardwareInfo) {
        let mut query = [0u8; 12];
        query[0..4].copy_from_slice(&StorageDeviceSeekPenaltyProperty.to_le_bytes());
        query[4..8].copy_from_slice(&PropertyStandardQuery.to_le_bytes());
        let mut out = [0u8; 64];
        if ioctl(file, IOCTL_STORAGE_QUERY_PROPERTY, &query, &mut out).is_ok()
            && let Some(&penalty) = out.get(offset_of!(
                DEVICE_SEEK_PENALTY_DESCRIPTOR,
                IncursSeekPenalty
            ))
        {
            hw.media_type = Some(if penalty == 0 { "ssd" } else { "hdd" }.into());
        }

        query[0..4].copy_from_slice(&StorageDeviceTrimProperty.to_le_bytes());
        let mut trim_out = [0u8; 64];
        if ioctl(file, IOCTL_STORAGE_QUERY_PROPERTY, &query, &mut trim_out).is_ok()
            && let Some(&enabled) = trim_out.get(offset_of!(DEVICE_TRIM_DESCRIPTOR, TrimEnabled))
        {
            hw.trim_supported = Some(enabled != 0);
        }
    }

    fn nvme_protocol_query(
        file: &File,
        property_id: i32,
        data_type: i32,
        req_value: u32,
        req_sub_value: u32,
        data_len: usize,
    ) -> io::Result<Vec<u8>> {
        let spec_size = std::mem::size_of::<STORAGE_PROTOCOL_SPECIFIC_DATA>();
        let header_size = 8 + spec_size;
        let mut input = vec![0u8; header_size];
        input[0..4].copy_from_slice(&property_id.to_le_bytes());
        input[4..8].copy_from_slice(&PropertyStandardQuery.to_le_bytes());
        let s = 8;
        input[s..s + 4].copy_from_slice(&ProtocolTypeNvme.to_le_bytes());
        input[s + 4..s + 8].copy_from_slice(&(data_type as u32).to_le_bytes());
        input[s + 8..s + 12].copy_from_slice(&req_value.to_le_bytes());
        input[s + 12..s + 16].copy_from_slice(&req_sub_value.to_le_bytes());
        input[s + 16..s + 20].copy_from_slice(&(spec_size as u32).to_le_bytes());
        input[s + 20..s + 24].copy_from_slice(&(data_len as u32).to_le_bytes());

        let mut output = vec![0u8; header_size + data_len];
        output[..header_size].copy_from_slice(&input);
        let got = ioctl(file, IOCTL_STORAGE_QUERY_PROPERTY, &input, &mut output)?;
        if got < header_size + data_len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated NVMe protocol query response",
            ));
        }
        Ok(output[header_size..header_size + data_len].to_vec())
    }

    fn query_nvme(source: String, file: &File, hw: HardwareInfo) -> SmartReport {
        let ctrl = nvme_protocol_query(
            file,
            StorageAdapterProtocolSpecificProperty,
            NVMeDataTypeIdentify,
            1,
            0,
            nvme::IDENTIFY_LEN,
        )
        .ok()
        .and_then(|buf| nvme::parse_identify_controller(&buf).ok());

        let ns = nvme_protocol_query(
            file,
            StorageDeviceProtocolSpecificProperty,
            NVMeDataTypeIdentify,
            0,
            1,
            nvme::IDENTIFY_LEN,
        )
        .ok()
        .and_then(|buf| nvme::parse_identify_namespace(&buf).ok());

        let log_res = nvme_protocol_query(
            file,
            StorageAdapterProtocolSpecificProperty,
            NVMeDataTypeLogPage,
            2,
            0xFFFF_FFFF,
            nvme::SMART_LOG_LEN,
        )
        .or_else(|_| {
            nvme_protocol_query(
                file,
                StorageDeviceProtocolSpecificProperty,
                NVMeDataTypeLogPage,
                2,
                0,
                nvme::SMART_LOG_LEN,
            )
        });

        match log_res {
            Ok(log_buf) => match nvme::parse_smart_log(&log_buf) {
                Ok(log) => SmartReport::from_nvme(source, hw, ctrl.as_ref(), ns.as_ref(), log),
                Err(e) => SmartReport::unsupported(
                    source,
                    "nvme",
                    "DEVICE_ERROR",
                    format!("Failed to decode NVMe SMART log page 0x02: {e}"),
                    hw,
                ),
            },
            Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED) => SmartReport::unsupported(
                source,
                "nvme",
                "PERMISSION_DENIED",
                format!("NVMe S.M.A.R.T. query denied ({e}); run as Administrator."),
                hw,
            ),
            Err(e) => SmartReport::unsupported(
                source,
                "nvme",
                "SMART_UNSUPPORTED_BY_BRIDGE",
                format!("NVMe S.M.A.R.T. query unsupported by Windows storage driver: {e}"),
                hw,
            ),
        }
    }

    fn query_ata_predict_failure(source: String, dev_path: &str, hw: HardwareInfo) -> SmartReport {
        let file = match OpenOptions::new()
            .read(true)
            .share_mode(SHARE_ALL)
            .open(dev_path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                return SmartReport::unsupported(
                    source,
                    "ata",
                    "PERMISSION_DENIED",
                    format!(
                        "Opening {dev_path} for S.M.A.R.T. requires Administrator privileges ({e})."
                    ),
                    hw,
                );
            }
            Err(e) => {
                return SmartReport::unsupported(
                    source,
                    "ata",
                    "SMART_UNSUPPORTED_BY_BRIDGE",
                    format!("Cannot open {dev_path} for read-only S.M.A.R.T. query: {e}"),
                    hw,
                );
            }
        };

        let mut out = [0u8; 4 + ata::SECTOR_LEN];
        match ioctl(&file, IOCTL_STORAGE_PREDICT_FAILURE, &[], &mut out) {
            Ok(got) if got >= 4 + ata::SECTOR_LEN => {
                let predict = u32_at(&out, 0).unwrap_or(0) != 0;
                match ata::parse_smart_data(
                    &out[4..4 + ata::SECTOR_LEN],
                    None,
                    hw.logical_sector_size,
                ) {
                    Ok(parsed) => {
                        let mut report = SmartReport::from_ata(source, "ata", hw, None, parsed);
                        if predict {
                            report.status = HealthStatus::CriticalImagingRecommended;
                            report.advice = Some(CRITICAL_IMAGING_ADVICE.to_owned());
                            report
                                .reasons
                                .insert(0, "Windows IOCTL_STORAGE_PREDICT_FAILURE reported imminent drive failure".into());
                            if !report
                                .warnings
                                .iter()
                                .any(|w| w == "CRITICAL_IMAGING_RECOMMENDED")
                            {
                                report.warnings.push("CRITICAL_IMAGING_RECOMMENDED".into());
                            }
                        }
                        report
                    }
                    Err(e) => SmartReport::unsupported(
                        source,
                        "ata",
                        "DEVICE_ERROR",
                        format!("Failed to decode ATA SMART buffer from Windows: {e}"),
                        hw,
                    ),
                }
            }
            Ok(_) => SmartReport::unsupported(
                source,
                "ata",
                "SMART_UNSUPPORTED_BY_BRIDGE",
                "Windows returned an incomplete SMART predict-failure buffer.",
                hw,
            ),
            Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED) => SmartReport::unsupported(
                source,
                "ata",
                "PERMISSION_DENIED",
                format!("S.M.A.R.T. query denied ({e}); run as Administrator."),
                hw,
            ),
            Err(e) => SmartReport::unsupported(
                source,
                "ata",
                "SMART_UNSUPPORTED_BY_BRIDGE",
                format!("Drive or storage bridge does not support read-only S.M.A.R.T. query: {e}"),
                hw,
            ),
        }
    }

    pub(super) fn inspect(path: &Path) -> SmartReport {
        let display = path.display().to_string();
        if !is_device_like_path(path) {
            if let Ok(meta) = fs::metadata(path) {
                return SmartReport::unsupported(
                    display,
                    "none",
                    "NOT_A_PHYSICAL_DISK",
                    "Regular image files and directories do not carry physical disk S.M.A.R.T. telemetry.",
                    HardwareInfo {
                        capacity_bytes: meta.is_file().then_some(meta.len()),
                        ..Default::default()
                    },
                );
            }
            return SmartReport::unsupported(
                display,
                "none",
                "NOT_FOUND",
                "Path does not exist or is not a physical disk device.",
                HardwareInfo::default(),
            );
        }

        let dev_path = open_device_path(path);
        let file = match OpenOptions::new()
            .access_mode(0)
            .share_mode(SHARE_ALL)
            .open(&dev_path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                return SmartReport::unsupported(
                    display,
                    "windows",
                    "PERMISSION_DENIED",
                    format!("Cannot query {dev_path} ({e}); run as Administrator."),
                    HardwareInfo::default(),
                );
            }
            Err(e) => {
                return SmartReport::unsupported(
                    display,
                    "windows",
                    "DEVICE_ERROR",
                    format!("Cannot query {dev_path}: {e}"),
                    HardwareInfo::default(),
                );
            }
        };

        let (bus_code, mut hw) = match query_descriptor(&file) {
            Ok(pair) => pair,
            Err(e) => {
                return SmartReport::unsupported(
                    display,
                    "windows",
                    "SMART_UNSUPPORTED_BY_BRIDGE",
                    format!("IOCTL_STORAGE_QUERY_PROPERTY failed: {e}"),
                    HardwareInfo::default(),
                );
            }
        };
        enrich_os_properties(&file, &mut hw);

        if bus_code == BusTypeNvme {
            query_nvme(display, &file, hw)
        } else if bus_code == BusTypeSata
            || bus_code == BusTypeAta
            || bus_code == BusTypeAtapi
            || bus_code == BusTypeUsb
        {
            query_ata_predict_failure(display, &dev_path, hw)
        } else {
            SmartReport::unsupported(
                display,
                "windows",
                "SMART_UNSUPPORTED_BY_BRIDGE",
                format!(
                    "Read-only S.M.A.R.T. query is not supported for bus '{}'.",
                    hw.bus.as_deref().unwrap_or("unknown")
                ),
                hw,
            )
        }
    }
}

#[cfg(target_os = "macos")]
mod macos_impl {
    use crate::smart::health::{HardwareInfo, SmartReport};
    use std::{fs, os::unix::fs::FileTypeExt, path::Path};

    pub(super) fn inspect(path: &Path) -> SmartReport {
        let display = path.display().to_string();
        let meta = match fs::metadata(path) {
            Ok(m) => m,
            Err(e) => {
                return SmartReport::unsupported(
                    display,
                    "none",
                    "NOT_FOUND",
                    format!("Cannot stat path: {e}"),
                    HardwareInfo::default(),
                );
            }
        };
        let ft = meta.file_type();
        if !ft.is_block_device() && !ft.is_char_device() {
            return SmartReport::unsupported(
                display,
                "none",
                "NOT_A_PHYSICAL_DISK",
                "Regular image files and directories do not carry physical disk S.M.A.R.T. telemetry.",
                HardwareInfo {
                    capacity_bytes: meta.is_file().then_some(meta.len()),
                    ..Default::default()
                },
            );
        }

        let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let listed = crate::safety::platform::devices(false)
            .ok()
            .and_then(|all| {
                all.into_iter()
                    .find(|d| d.source == path || d.source == canonical)
            });
        let hw = match listed {
            Some(d) => HardwareInfo {
                model: d.model,
                serial: d.serial,
                bus: Some(d.bus.into()),
                logical_sector_size: d.sector_size,
                capacity_bytes: (d.size_bytes > 0).then_some(d.size_bytes),
                ..Default::default()
            },
            None => HardwareInfo::default(),
        };

        SmartReport::unsupported(
            display,
            "macos",
            "SMART_UNSUPPORTED_BY_BRIDGE",
            "Direct NVMe/ATA S.M.A.R.T. pass-through without external tools is not available on macOS in this build; I/O Registry hardware metadata is reported where available.",
            hw,
        )
    }
}
