//! UEFI / EFI System Partition (ESP) inspection and PE/COFF bootloader validation.

use super::{BootIssue, BootPartitionInfo, BootloaderEntry, SubReader, silent_progress};
use crate::fs_fat::{Kind as FatKind, Volume as FatVolume, walk};
use crate::part::gpt;
use crate::safety::reader::BlockReader;

/// Maximum EFI binary or config file size read into memory during boot inspection.
pub(crate) const MAX_BOOT_FILE_BYTES: u64 = 16 << 20;
const MAX_TEXT_CONFIG_BYTES: u64 = 2 << 20;
const MAX_BCD_BYTES: u64 = 16 << 20;

const STANDARD_BOOTLOADERS: &[&str] = &[
    r"\EFI\BOOT\BOOTX64.EFI",
    r"\EFI\BOOT\BOOTAA64.EFI",
    r"\EFI\Microsoft\Boot\bootmgfw.efi",
    r"\EFI\ubuntu\grubx64.efi",
    r"\EFI\debian\grubx64.efi",
    r"\EFI\fedora\grubx64.efi",
    r"\EFI\systemd\systemd-bootx64.efi",
    r"\EFI\arch\grubx64.efi",
];

const PE_MACHINE_IA32: u16 = 0x014C;
const PE_MACHINE_X64: u16 = 0x8664;
const PE_MACHINE_ARM64: u16 = 0xAA64;
const PE_MAGIC_PE32: u16 = 0x010B;
const PE_MAGIC_PE32_PLUS: u16 = 0x020B;
const PE_SUBSYSTEM_EFI_APP: u16 = 10;

/// One text or binary file read from the ESP, retaining the exact on-disk path casing.
#[derive(Clone, Debug)]
pub(crate) struct EspFile {
    pub path: String,
    pub bytes: Vec<u8>,
}

/// Complete read-only ESP inspection result shared with `bcd` and `linux` diagnostics.
#[derive(Clone, Debug, Default)]
pub(crate) struct EspInspection {
    pub esp_partition: Option<u32>,
    pub esp_start: u64,
    pub esp_len: u64,
    pub esp_found: bool,
    pub has_bootmgfw: bool,
    pub bootloaders: Vec<BootloaderEntry>,
    pub bcd_file: Option<EspFile>,
    pub loader_entries: Vec<EspFile>,
    pub grub_cfgs: Vec<EspFile>,
    pub issues: Vec<BootIssue>,
    pub warnings: Vec<String>,
}

/// Validate a PE/COFF EFI application header strictly read-only.
pub(crate) fn validate_pe_efi(bytes: &[u8]) -> (bool, Option<String>, Option<u16>, String) {
    if bytes.len() < 64 {
        return (
            false,
            None,
            None,
            format!("file truncated ({} bytes; need at least 64)", bytes.len()),
        );
    }
    if &bytes[0..2] != b"MZ" {
        return (false, None, None, "missing MZ DOS header signature".into());
    }
    let e_lfanew =
        u32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]) as usize;
    let Some(coff_end) = e_lfanew.checked_add(24) else {
        return (false, None, None, "e_lfanew offset overflow".into());
    };
    if coff_end > bytes.len() {
        return (
            false,
            None,
            None,
            format!(
                "e_lfanew ({e_lfanew:#x}) points past end of file ({} bytes)",
                bytes.len()
            ),
        );
    }
    if &bytes[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return (false, None, None, "missing PE\\0\\0 signature".into());
    }
    let coff = &bytes[e_lfanew + 4..coff_end];
    let machine_raw = u16::from_le_bytes([coff[0], coff[1]]);
    let machine_label = match machine_raw {
        PE_MACHINE_X64 => "x64",
        PE_MACHINE_ARM64 => "arm64",
        PE_MACHINE_IA32 => "ia32",
        other => {
            return (
                false,
                Some(format!("0x{other:04X}")),
                None,
                format!("unsupported PE machine type 0x{other:04X}"),
            );
        }
    };
    let opt_size = u16::from_le_bytes([coff[16], coff[17]]) as usize;
    let Some(opt_end) = coff_end.checked_add(opt_size) else {
        return (
            false,
            Some(machine_label.to_owned()),
            None,
            "PE optional header size overflow".into(),
        );
    };
    if opt_size < 70 || opt_end > bytes.len() {
        return (
            false,
            Some(machine_label.to_owned()),
            None,
            format!("PE optional header truncated ({opt_size} bytes)"),
        );
    }
    let opt = &bytes[coff_end..opt_end];
    let opt_magic = u16::from_le_bytes([opt[0], opt[1]]);
    if opt_magic != PE_MAGIC_PE32 && opt_magic != PE_MAGIC_PE32_PLUS {
        return (
            false,
            Some(machine_label.to_owned()),
            None,
            format!("invalid PE optional header magic 0x{opt_magic:04X}"),
        );
    }
    let subsystem = u16::from_le_bytes([opt[68], opt[69]]);
    if subsystem != PE_SUBSYSTEM_EFI_APP {
        return (
            false,
            Some(machine_label.to_owned()),
            Some(subsystem),
            format!("unexpected PE subsystem {subsystem} (expected 10 EFI_APPLICATION)"),
        );
    }
    (
        true,
        Some(machine_label.to_owned()),
        Some(subsystem),
        format!("valid EFI_APPLICATION PE ({machine_label})"),
    )
}

pub(crate) fn is_esp_partition(table_kind: &str, p: &BootPartitionInfo) -> bool {
    match table_kind {
        "gpt" => p
            .gpt_type
            .as_deref()
            .is_some_and(|g| g.eq_ignore_ascii_case(gpt::GUID_EFI_SYSTEM)),
        "mbr" => p.mbr_type == Some(0xEF),
        _ => false,
    }
}

pub(crate) fn read_fat_live_file(
    vol: &FatVolume,
    media: &mut impl crate::fs_fat::Media,
    node: &walk::Node,
    max_bytes: u64,
) -> Option<Vec<u8>> {
    if node.directory || node.size > max_bytes {
        return None;
    }
    if node.size == 0 {
        return Some(Vec::new());
    }
    let (runs, stop, _) = vol.live_runs(node);
    if stop.is_some() {
        return None;
    }
    let cap = node
        .size
        .next_multiple_of(u64::from(vol.geometry.cluster_bytes));
    let (mut bytes, _, truncated) = walk::read_clusters(media, &vol.geometry, &runs, cap).ok()?;
    if truncated || (bytes.len() as u64) < node.size {
        return None;
    }
    bytes.truncate(node.size as usize);
    Some(bytes)
}

fn norm_slash(path: &str) -> String {
    let s = path.replace('\\', "/").to_ascii_lowercase();
    if s.starts_with('/') {
        s
    } else {
        format!("/{s}")
    }
}

/// Inspect the EFI System Partition (if present or required by GPT).
pub(crate) fn inspect_esp(
    reader: &BlockReader,
    table_kind: &str,
    partitions: &[BootPartitionInfo],
) -> EspInspection {
    let mut out = EspInspection::default();
    let esp_candidates: Vec<&BootPartitionInfo> = partitions
        .iter()
        .filter(|p| is_esp_partition(table_kind, p))
        .collect();

    let Some(esp) = esp_candidates.first().copied() else {
        if table_kind == "gpt" {
            out.issues.push(BootIssue::error(
                "ESP_MISSING",
                "uefi",
                "disk",
                "GPT disk has no EFI System Partition (type C12A7328-F81F-11D2-BA4B-00A0C93EC93B).",
                false,
            ));
        }
        return out;
    };

    out.esp_partition = Some(esp.number);
    out.esp_start = esp.start_byte;
    out.esp_len = esp.len_bytes;

    let mut sub = SubReader::new(reader, esp.start_byte, esp.len_bytes);
    let progress = silent_progress();
    let vol = match FatVolume::open(&mut sub, &progress) {
        Ok(v)
            if matches!(
                v.geometry.kind,
                FatKind::Fat12 | FatKind::Fat16 | FatKind::Fat32
            ) =>
        {
            v
        }
        Ok(v) => {
            out.issues.push(BootIssue::error(
                "ESP_MISSING",
                "uefi",
                format!("partition:{}", esp.number),
                format!(
                    "EFI System Partition {} uses {} instead of FAT12/FAT16/FAT32.",
                    esp.number,
                    v.geometry.kind.name()
                ),
                false,
            ));
            return out;
        }
        Err(e) => {
            out.issues.push(BootIssue::error(
                "ESP_MISSING",
                "uefi",
                format!("partition:{}", esp.number),
                format!(
                    "EFI System Partition {} does not contain a readable FAT filesystem: {e}",
                    esp.number
                ),
                false,
            ));
            return out;
        }
    };

    out.esp_found = true;
    out.warnings.extend(vol.warnings.iter().cloned());

    let standard_lower: Vec<String> = STANDARD_BOOTLOADERS.iter().map(|p| norm_slash(p)).collect();

    for node in vol.live.iter().filter(|n| !n.directory) {
        let lower = norm_slash(&node.path);

        if standard_lower.contains(&lower) {
            let display_path = node.path.replace('/', "\\");
            let is_bootmgfw = lower == "/efi/microsoft/boot/bootmgfw.efi";
            match read_fat_live_file(&vol, &mut sub, node, MAX_BOOT_FILE_BYTES) {
                Some(bytes) => {
                    let (pe_valid, machine, subsystem, detail) = validate_pe_efi(&bytes);
                    if is_bootmgfw {
                        out.has_bootmgfw = true;
                    }
                    if !pe_valid {
                        out.issues.push(BootIssue::error(
                            "ESP_BOOTLOADER_CORRUPT",
                            "uefi",
                            format!("partition:{}:{display_path}", esp.number),
                            format!(
                                "EFI bootloader {display_path} failed PE/COFF validation: {detail}"
                            ),
                            false,
                        ));
                    }
                    out.bootloaders.push(BootloaderEntry {
                        path: display_path,
                        partition: esp.number,
                        size: node.size,
                        machine,
                        subsystem,
                        pe_valid,
                        detail,
                    });
                }
                None => {
                    out.issues.push(BootIssue::error(
                        "ESP_BOOTLOADER_CORRUPT",
                        "uefi",
                        format!("partition:{}:{display_path}", esp.number),
                        format!(
                            "EFI bootloader {display_path} could not be read cleanly from FAT."
                        ),
                        false,
                    ));
                    out.bootloaders.push(BootloaderEntry {
                        path: display_path,
                        partition: esp.number,
                        size: node.size,
                        machine: None,
                        subsystem: None,
                        pe_valid: false,
                        detail: "unreadable or oversized EFI binary".into(),
                    });
                }
            }
            continue;
        }

        if lower == "/efi/microsoft/boot/bcd" {
            if let Some(bytes) = read_fat_live_file(&vol, &mut sub, node, MAX_BCD_BYTES) {
                out.bcd_file = Some(EspFile {
                    path: node.path.clone(),
                    bytes,
                });
            } else {
                out.warnings.push(format!(
                    "Could not read Windows BCD hive {} on partition {}.",
                    node.path, esp.number
                ));
            }
            continue;
        }

        if lower.starts_with("/loader/entries/") && lower.ends_with(".conf") {
            if let Some(bytes) = read_fat_live_file(&vol, &mut sub, node, MAX_TEXT_CONFIG_BYTES) {
                out.loader_entries.push(EspFile {
                    path: node.path.clone(),
                    bytes,
                });
            }
            continue;
        }

        if lower.starts_with("/efi/")
            && lower.ends_with("/grub.cfg")
            && let Some(bytes) = read_fat_live_file(&vol, &mut sub, node, MAX_TEXT_CONFIG_BYTES)
        {
            out.grub_cfgs.push(EspFile {
                path: node.path.clone(),
                bytes,
            });
        }
    }

    if out.bootloaders.is_empty() {
        out.issues.push(BootIssue::error(
            "ESP_BOOTLOADER_MISSING",
            "uefi",
            format!("partition:{}", esp.number),
            "EFI System Partition contains none of the standard UEFI bootloaders (BOOTX64.EFI, BOOTAA64.EFI, bootmgfw.efi, grubx64.efi, systemd-bootx64.efi).",
            false,
        ));
    }

    out
}
