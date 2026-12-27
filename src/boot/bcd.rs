//! Windows BCD (`regf` hive) diagnostics and safe offline repair.
//!
//! Reuses `crate::artifacts::registry` to traverse `Objects\<GUID>\Elements\*` values,
//! cross-checks GPT Disk/Partition GUIDs (or MBR signature/offset) against the actual disk
//! partition table, and recomputes the 512-byte `regf` base-block XOR-32 header checksum
//! at offset `0x1FC` (ensuring `sequence1 == sequence2`).

use super::esp::EspInspection;
use super::{BootIssue, BootPartitionInfo, FilePatch, SubReader, silent_progress};
use crate::artifacts::registry;
use crate::fs_ntfs::Volume as NtfsVolume;
use crate::part::gpt;
use crate::safety::reader::BlockReader;
use std::collections::BTreeMap;

const MAX_BCD_BYTES: u64 = 16 << 20;

const ELEM_DEVICE: &str = "11000001";
const ELEM_OSDEVICE: &str = "21000001";
const ELEM_PATH: &str = "12000002";
const ELEM_DESCRIPTION: &str = "12000004";

const BCD_DEVICE_TYPE_PARTITION: u32 = 2;
const BCD_STYLE_GPT: u32 = 0;
const BCD_STYLE_MBR: u32 = 1;

#[derive(Clone, Debug, Default)]
pub(crate) struct BcdInspection {
    pub issues: Vec<BootIssue>,
    pub file_patches: Vec<FilePatch>,
    pub warnings: Vec<String>,
}

struct BcdLocation {
    partition: u32,
    part_start: u64,
    part_len: u64,
    file_path: String,
    bytes: Vec<u8>,
}

#[derive(Default)]
struct BcdObject {
    guid: String,
    description: Option<String>,
    path: Option<String>,
    devices: Vec<(String, registry::RawRegistryValue)>,
}

#[derive(Clone, Copy, Debug)]
enum DeviceId {
    Gpt {
        part_guid: [u8; 16],
        disk_guid: [u8; 16],
    },
    Mbr {
        part_offset: u64,
        mbr_sig: u32,
    },
}

/// Decoded BCD Partition Device blob plus offset relative to the value payload start.
#[derive(Clone, Copy, Debug)]
struct DecodedDevice {
    base: usize,
    id: DeviceId,
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*b.get(at..)?.first_chunk()?))
}

fn le64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(*b.get(at..)?.first_chunk()?))
}

fn decode_utf16le_nul(b: &[u8]) -> Option<String> {
    let mut units = Vec::new();
    for pair in b.as_chunks::<2>().0 {
        let u = u16::from_le_bytes(*pair);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    let s = String::from_utf16_lossy(&units);
    (!s.is_empty()).then_some(s)
}

/// Decode a Windows BCD Partition Device binary blob (`REG_BINARY`).
///
/// Supports both the direct `DeviceType == 2` layout (`base = 0`: `0x10..0x20` partition GUID or
/// MBR byte offset, `0x24` style `0`=GPT / `1`=MBR, `0x28..0x38` disk GUID or MBR 4-byte signature)
/// and the 16-byte-prefixed BCD element wrapper (`0x00..0x10` zero GUID, `base = 0x10`).
fn decode_bcd_device(blob: &[u8]) -> Option<DecodedDevice> {
    let base = if blob.len() >= 0x38 && le32(blob, 0) == Some(BCD_DEVICE_TYPE_PARTITION) {
        0usize
    } else if blob.len() >= 0x48
        && blob[0..16].iter().all(|&b| b == 0)
        && le32(blob, 0x10) == Some(BCD_DEVICE_TYPE_PARTITION)
    {
        0x10usize
    } else {
        return None;
    };
    let style = le32(blob, base + 0x24)?;
    match style {
        BCD_STYLE_GPT => {
            let mut part_guid = [0u8; 16];
            let mut disk_guid = [0u8; 16];
            part_guid.copy_from_slice(blob.get(base + 0x10..base + 0x20)?);
            disk_guid.copy_from_slice(blob.get(base + 0x28..base + 0x38)?);
            Some(DecodedDevice {
                base,
                id: DeviceId::Gpt {
                    part_guid,
                    disk_guid,
                },
            })
        }
        BCD_STYLE_MBR => {
            let part_offset = le64(blob, base + 0x10)?;
            let mbr_sig = le32(blob, base + 0x28)?;
            Some(DecodedDevice {
                base,
                id: DeviceId::Mbr {
                    part_offset,
                    mbr_sig,
                },
            })
        }
        _ => None,
    }
}

fn extract_object_element(key_path: &str) -> Option<(String, String)> {
    let lower = key_path.to_ascii_lowercase();
    let idx = lower.find("objects\\")?;
    let rest = &key_path[idx + "objects\\".len()..];
    let mut parts = rest.split('\\');
    let guid = parts.next()?;
    let elements_lit = parts.next()?;
    let code = parts.next()?;
    if parts.next().is_some() || !elements_lit.eq_ignore_ascii_case("elements") {
        return None;
    }
    Some((guid.to_owned(), code.to_ascii_lowercase()))
}

fn locate_bcd(
    reader: &BlockReader,
    esp: &EspInspection,
    partitions: &[BootPartitionInfo],
) -> Option<BcdLocation> {
    if let (Some(part_num), Some(file)) = (esp.esp_partition, esp.bcd_file.as_ref()) {
        return Some(BcdLocation {
            partition: part_num,
            part_start: esp.esp_start,
            part_len: esp.esp_len,
            file_path: file.path.clone(),
            bytes: file.bytes.clone(),
        });
    }
    // Fallback: inspect active/Windows NTFS partitions for \Boot\BCD.
    let progress = silent_progress();
    for p in partitions.iter().filter(|p| p.fs == "ntfs") {
        let mut sub = SubReader::new(reader, p.start_byte, p.len_bytes);
        let Ok(vol) = NtfsVolume::open(&mut sub, &progress) else {
            continue;
        };
        let patterns = vec!["/Boot/BCD".to_owned(), "/boot/bcd".to_owned()];
        let Ok(rows) = vol.candidates_filtered(&mut sub, &progress, &patterns) else {
            continue;
        };
        for cand in rows.into_iter().filter(|c| c.event.is_live()) {
            let norm = cand.event.path.replace('\\', "/").to_ascii_lowercase();
            if norm == "/boot/bcd" && cand.event.size > 0 && cand.event.size <= MAX_BCD_BYTES {
                let mut buf = Vec::with_capacity(cand.event.size.min(1 << 20) as usize);
                if vol.stream(&mut sub, cand.event.clone(), &mut buf).is_ok() {
                    return Some(BcdLocation {
                        partition: p.number,
                        part_start: p.start_byte,
                        part_len: p.len_bytes,
                        file_path: cand.event.path.replace('\\', "/"),
                        bytes: buf,
                    });
                }
            }
        }
    }
    None
}

fn choose_target_partition<'a>(
    elem_code: &str,
    obj_path: Option<&str>,
    current_part_match: Option<&'a BootPartitionInfo>,
    esp_parts: &[&'a BootPartitionInfo],
    ntfs_parts: &[&'a BootPartitionInfo],
) -> Option<&'a BootPartitionInfo> {
    let lower_path = obj_path.map(|s| s.to_ascii_lowercase());
    let points_to_efi = lower_path.as_deref().is_some_and(|p| {
        p.contains("bootmgfw.efi") || p.starts_with("\\efi\\") || p.starts_with("/efi/")
    });
    let points_to_win = lower_path.as_deref().is_some_and(|p| {
        p.contains("\\windows\\") || p.contains("/windows/") || p.contains("winload")
    });

    if points_to_efi {
        return match esp_parts {
            [only] => Some(*only),
            _ => None,
        };
    }
    if elem_code == ELEM_OSDEVICE || points_to_win {
        return match ntfs_parts {
            [only] => Some(*only),
            _ => None,
        };
    }
    if let Some(m) = current_part_match {
        return Some(m);
    }
    if let [only] = ntfs_parts {
        return Some(*only);
    }
    match esp_parts {
        [only] => Some(*only),
        _ => None,
    }
}

/// Inspect Windows BCD (`regf` hive) on ESP or NTFS boot partition and plan safe patches.
pub(crate) fn inspect_bcd(
    reader: &BlockReader,
    table_kind: &str,
    disk_guid_raw: Option<[u8; 16]>,
    mbr_sig: Option<u32>,
    esp: &EspInspection,
    partitions: &[BootPartitionInfo],
) -> BcdInspection {
    let mut out = BcdInspection::default();
    let Some(bcd) = locate_bcd(reader, esp, partitions) else {
        return out;
    };

    let Some((seq1, seq2, values)) = registry::collect_values(&bcd.bytes) else {
        out.issues.push(BootIssue::warn(
            "BCD_HIVE_CORRUPT",
            "windows",
            format!("partition:{}:{}", bcd.partition, bcd.file_path),
            "Located Windows BCD file, but it is not a valid regf registry hive.",
            false,
        ));
        return out;
    };

    if seq1 != seq2 || !registry::base_block_checksum_valid(&bcd.bytes) {
        out.warnings.push(format!(
            "BCD hive {} has sequence1={seq1}, sequence2={seq2} or an invalid header checksum; any repair will recompute it.",
            bcd.file_path
        ));
    }

    let mut objects: BTreeMap<String, BcdObject> = BTreeMap::new();
    for val in values {
        if !val.name.eq_ignore_ascii_case("element") {
            continue;
        }
        let Some((guid, code)) = extract_object_element(&val.key_path) else {
            continue;
        };
        let entry = objects
            .entry(guid.to_ascii_lowercase())
            .or_insert_with(|| BcdObject {
                guid: guid.clone(),
                ..Default::default()
            });
        match code.as_str() {
            ELEM_PATH if matches!(val.data_type, 1 | 2) => {
                entry.path = decode_utf16le_nul(&val.data);
            }
            ELEM_DESCRIPTION if matches!(val.data_type, 1 | 2) => {
                entry.description = decode_utf16le_nul(&val.data);
            }
            ELEM_DEVICE | ELEM_OSDEVICE if val.data_type == 3 => {
                entry.devices.push((code, val));
            }
            _ => {}
        }
    }

    let esp_parts: Vec<&BootPartitionInfo> = partitions
        .iter()
        .filter(|p| super::esp::is_esp_partition(table_kind, p))
        .collect();
    let ntfs_parts: Vec<&BootPartitionInfo> =
        partitions.iter().filter(|p| p.fs == "ntfs").collect();

    let mut patched = bcd.bytes.clone();
    let mut modified = false;
    let mut patch_details: Vec<String> = Vec::new();
    let mut patch_codes: Vec<String> = Vec::new();

    for obj in objects.values() {
        let obj_label = match &obj.description {
            Some(desc) => format!("{} ({desc})", obj.guid),
            None => obj.guid.clone(),
        };

        if let Some(ref p) = obj.path
            && p.to_ascii_lowercase().ends_with("bootmgfw.efi")
            && esp.esp_found
            && !esp.has_bootmgfw
        {
            out.issues.push(BootIssue::error(
                "BCD_MISSING_BOOTMGFW",
                "windows",
                format!(
                    "partition:{}:{}:{}",
                    bcd.partition, bcd.file_path, obj_label
                ),
                format!("BCD references '{p}', which is missing from the EFI System Partition."),
                false,
            ));
        }

        for (code, raw_val) in &obj.devices {
            let elem_name = if code == ELEM_DEVICE {
                "device"
            } else {
                "osdevice"
            };
            let loc = format!(
                "partition:{}:{}:{}:{elem_name}",
                bcd.partition, bcd.file_path, obj_label
            );
            let Some(dev) = decode_bcd_device(&raw_val.data) else {
                continue;
            };
            let Some(val_off) = raw_val.data_offset.filter(|_| !raw_val.inline) else {
                continue;
            };

            match dev.id {
                DeviceId::Gpt {
                    part_guid,
                    disk_guid,
                } => {
                    if table_kind != "gpt" {
                        continue;
                    }
                    let actual_disk_guid = disk_guid_raw.unwrap_or([0; 16]);
                    let disk_mismatch = disk_guid != actual_disk_guid;
                    let matched_part = partitions.iter().find(|p| {
                        p.part_guid
                            .as_deref()
                            .and_then(|s| gpt::parse_guid(s).ok())
                            .is_some_and(|g| g == part_guid)
                    });
                    let part_mismatch = matched_part.is_none();

                    if !disk_mismatch && !part_mismatch {
                        continue;
                    }

                    let target = choose_target_partition(
                        code,
                        obj.path.as_deref(),
                        matched_part,
                        &esp_parts,
                        &ntfs_parts,
                    );
                    let target_guid = target
                        .and_then(|p| p.part_guid.as_deref())
                        .and_then(|s| gpt::parse_guid(s).ok());
                    let can_patch = target_guid.is_some()
                        && val_off
                            .checked_add(dev.base + 0x38)
                            .is_some_and(|end| end <= patched.len());

                    if disk_mismatch {
                        out.issues.push(BootIssue::error(
                            "BCD_DISK_GUID_MISMATCH",
                            "windows",
                            &loc,
                            format!(
                                "BCD Disk GUID {} does not match GPT Disk GUID {}.",
                                gpt::format_guid(&disk_guid),
                                gpt::format_guid(&actual_disk_guid)
                            ),
                            can_patch,
                        ));
                    }
                    if part_mismatch {
                        out.issues.push(BootIssue::error(
                            "BCD_PARTITION_GUID_MISMATCH",
                            "windows",
                            &loc,
                            match target {
                                Some(tp) => format!(
                                    "BCD Partition GUID {} does not exist on disk; unambiguous target is partition {} ({}).",
                                    gpt::format_guid(&part_guid),
                                    tp.number,
                                    tp.part_guid.as_deref().unwrap_or("-")
                                ),
                                None => format!(
                                    "BCD Partition GUID {} does not exist on disk and no unambiguous target partition was found.",
                                    gpt::format_guid(&part_guid)
                                ),
                            },
                            can_patch,
                        ));
                    }
                    if can_patch && let (Some(tp), Some(new_pg)) = (target, target_guid) {
                        if disk_mismatch {
                            let d_off = val_off + dev.base + 0x28;
                            patched[d_off..d_off + 16].copy_from_slice(&actual_disk_guid);
                            patch_codes.push("BCD_DISK_GUID_MISMATCH".into());
                            patch_details.push(format!(
                                "{obj_label}/{elem_name}: Disk GUID -> {}",
                                gpt::format_guid(&actual_disk_guid)
                            ));
                        }
                        if part_mismatch {
                            let p_off = val_off + dev.base + 0x10;
                            patched[p_off..p_off + 16].copy_from_slice(&new_pg);
                            patch_codes.push("BCD_PARTITION_GUID_MISMATCH".into());
                            patch_details.push(format!(
                                "{obj_label}/{elem_name}: Partition GUID -> {} (partition {})",
                                gpt::format_guid(&new_pg),
                                tp.number
                            ));
                        }
                        modified = true;
                    }
                }
                DeviceId::Mbr {
                    part_offset,
                    mbr_sig: bcd_sig,
                } => {
                    if table_kind != "mbr" {
                        continue;
                    }
                    let actual_sig = mbr_sig.unwrap_or(0);
                    let sig_mismatch = bcd_sig != actual_sig;
                    let matched_part = partitions.iter().find(|p| p.start_byte == part_offset);
                    let off_mismatch = matched_part.is_none();

                    if !sig_mismatch && !off_mismatch {
                        continue;
                    }

                    let target = choose_target_partition(
                        code,
                        obj.path.as_deref(),
                        matched_part,
                        &esp_parts,
                        &ntfs_parts,
                    );
                    let can_patch = target.is_some()
                        && val_off
                            .checked_add(dev.base + 0x2C)
                            .is_some_and(|end| end <= patched.len());

                    if sig_mismatch {
                        out.issues.push(BootIssue::error(
                            "BCD_MBR_SIGNATURE_MISMATCH",
                            "windows",
                            &loc,
                            format!(
                                "BCD MBR disk signature 0x{bcd_sig:08X} does not match actual MBR signature 0x{actual_sig:08X}."
                            ),
                            can_patch,
                        ));
                    }
                    if off_mismatch {
                        out.issues.push(BootIssue::error(
                            "BCD_PARTITION_GUID_MISMATCH",
                            "windows",
                            &loc,
                            match target {
                                Some(tp) => format!(
                                    "BCD MBR partition offset {part_offset} does not exist on disk; unambiguous target is partition {} (offset {}).",
                                    tp.number, tp.start_byte
                                ),
                                None => format!(
                                    "BCD MBR partition offset {part_offset} does not exist on disk and no unambiguous target partition was found."
                                ),
                            },
                            can_patch,
                        ));
                    }
                    if can_patch && let Some(tp) = target {
                        if sig_mismatch {
                            let s_off = val_off + dev.base + 0x28;
                            patched[s_off..s_off + 4].copy_from_slice(&actual_sig.to_le_bytes());
                            patch_codes.push("BCD_MBR_SIGNATURE_MISMATCH".into());
                            patch_details.push(format!(
                                "{obj_label}/{elem_name}: MBR signature -> 0x{actual_sig:08X}"
                            ));
                        }
                        if off_mismatch {
                            let o_off = val_off + dev.base + 0x10;
                            patched[o_off..o_off + 8].copy_from_slice(&tp.start_byte.to_le_bytes());
                            patch_codes.push("BCD_PARTITION_GUID_MISMATCH".into());
                            patch_details.push(format!(
                                "{obj_label}/{elem_name}: MBR offset -> {} (partition {})",
                                tp.start_byte, tp.number
                            ));
                        }
                        modified = true;
                    }
                }
            }
        }
    }

    if modified {
        let _ = registry::update_base_block_checksum(&mut patched);
        patch_codes.sort();
        patch_codes.dedup();
        out.file_patches.push(FilePatch {
            partition: bcd.partition,
            part_start: bcd.part_start,
            part_len: bcd.part_len,
            path: bcd.file_path.clone(),
            new_bytes: patched,
            codes: patch_codes,
            os: "windows".into(),
            detail: format!(
                "Update BCD hive {} ({}) and recompute regf base-block checksum.",
                bcd.file_path,
                patch_details.join("; ")
            ),
        });
    }

    out
}
