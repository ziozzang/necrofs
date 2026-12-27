//! GPT and MBR partition-table metadata inspection and safe mount-free editing.
//!
//! Reuses `crate::part::gpt` and `crate::part::mbr` so primary and backup GPT headers and entry
//! arrays always receive fresh IEEE 802.3 CRC-32 checksums, while LBA 0 boot code and unrelated
//! fields are strictly preserved.

use super::{
    EditPlan, FieldEdit, PartitionMeta, Patch, format_serial32, parse_hex_u32, random_u32,
};
use crate::error::{Error, Result};
use crate::part::{gpt, mbr};

const MBR_DISK_SIG_OFF: usize = 0x1B8;

pub(crate) struct DiskTableMeta {
    pub scheme: String,
    pub sector_size: u32,
    pub disk_guid: Option<String>,
    pub mbr_signature: Option<String>,
    pub partitions: Vec<PartitionMeta>,
    pub gpt_state: Option<gpt::GptState>,
}

fn read_mbr_sig(read_at: &impl Fn(u64, &mut [u8]) -> Result<()>) -> Option<u32> {
    let mut sector = [0u8; 512];
    read_at(0, &mut sector).ok()?;
    Some(u32::from_le_bytes([
        sector[MBR_DISK_SIG_OFF],
        sector[MBR_DISK_SIG_OFF + 1],
        sector[MBR_DISK_SIG_OFF + 2],
        sector[MBR_DISK_SIG_OFF + 3],
    ]))
}

pub(crate) fn inspect_table(
    disk_size: u64,
    read_at: &impl Fn(u64, &mut [u8]) -> Result<()>,
) -> Option<DiskTableMeta> {
    if let Ok(Some((g, _damaged))) = gpt::read(read_at, disk_size, &[512, 4096]) {
        let sector_size = g.sector_size;
        let mbr_sig = read_mbr_sig(read_at).map(format_serial32);
        let partitions = g
            .entries
            .iter()
            .map(|e| PartitionMeta {
                number: e.number,
                name: e.name.clone(),
                type_guid: Some(gpt::format_guid(&e.type_guid)),
                type_label: gpt::type_label(&e.type_guid),
                unique_guid: Some(gpt::format_guid(&e.unique_guid)),
                attributes: Some(e.attributes),
                mbr_type: None,
                bootable: None,
                start_lba: e.start_lba,
                end_lba: e.end_lba,
            })
            .collect();
        return Some(DiskTableMeta {
            scheme: "gpt".into(),
            sector_size,
            disk_guid: Some(gpt::format_guid(&g.disk_guid)),
            mbr_signature: mbr_sig,
            partitions,
            gpt_state: Some(g),
        });
    }
    for sector_size in [512u32, 4096u32] {
        if let Ok(Some(m)) = mbr::read(read_at, disk_size, sector_size) {
            let mbr_sig = read_mbr_sig(read_at).map(format_serial32);
            let partitions = m
                .entries
                .iter()
                .map(|e| PartitionMeta {
                    number: e.number,
                    name: None,
                    type_guid: None,
                    type_label: mbr::type_label(e.mbr_type),
                    unique_guid: None,
                    attributes: None,
                    mbr_type: Some(format!("0x{:02X}", e.mbr_type)),
                    bootable: Some(e.bootable),
                    start_lba: e.start_lba,
                    end_lba: e.end_lba,
                })
                .collect();
            return Some(DiskTableMeta {
                scheme: "mbr".into(),
                sector_size,
                disk_guid: None,
                mbr_signature: mbr_sig,
                partitions,
                gpt_state: None,
            });
        }
    }
    None
}

#[derive(Clone, Debug, Default)]
pub(crate) struct TableEditRequest<'a> {
    pub partition: Option<u32>,
    pub part_name: Option<&'a str>,
    pub disk_guid: Option<&'a str>,
    pub part_guid: Option<&'a str>,
    pub mbr_id: Option<&'a str>,
}

impl TableEditRequest<'_> {
    pub(crate) fn is_empty(&self) -> bool {
        self.part_name.is_none()
            && self.disk_guid.is_none()
            && self.part_guid.is_none()
            && self.mbr_id.is_none()
    }
}

pub(crate) fn plan_table_edit(
    disk_size: u64,
    read_at: &impl Fn(u64, &mut [u8]) -> Result<()>,
    req: &TableEditRequest<'_>,
) -> Result<EditPlan> {
    let table = inspect_table(disk_size, read_at).ok_or_else(|| {
        Error::Output("NO_PARTITION_TABLE: no GPT or MBR partition table found on source".into())
    })?;
    let mut edits = Vec::new();
    let mut patches = Vec::new();
    let warnings = Vec::new();

    if req.mbr_id.is_some() {
        let mut lba0 = [0u8; 512];
        read_at(0, &mut lba0)?;
        let old_sig = u32::from_le_bytes([
            lba0[MBR_DISK_SIG_OFF],
            lba0[MBR_DISK_SIG_OFF + 1],
            lba0[MBR_DISK_SIG_OFF + 2],
            lba0[MBR_DISK_SIG_OFF + 3],
        ]);
        let raw = req.mbr_id.unwrap_or("");
        let new_sig = if raw.eq_ignore_ascii_case("random") {
            random_u32()
        } else {
            parse_hex_u32(raw)?
        };
        lba0[MBR_DISK_SIG_OFF..MBR_DISK_SIG_OFF + 4].copy_from_slice(&new_sig.to_le_bytes());
        let lbl = "MBR 4-byte disk signature (0x1B8)".to_owned();
        patches.push(Patch {
            offset: 0,
            bytes: lba0.to_vec(),
            label: lbl.clone(),
        });
        edits.push(FieldEdit {
            field: "mbr_signature".into(),
            before: Some(format_serial32(old_sig)),
            after: Some(format_serial32(new_sig)),
            ranges: vec![(0, 512, lbl)],
        });
    }

    let wants_gpt = req.disk_guid.is_some() || req.part_name.is_some() || req.part_guid.is_some();
    if wants_gpt {
        let Some(mut gpt_state) = table.gpt_state else {
            return Err(Error::Output(
                "UNSUPPORTED_FEATURE: --disk-guid, --part-name, and --part-guid require a GPT partition table".into(),
            ));
        };
        let mut pending_edits = Vec::new();

        if let Some(raw_dg) = req.disk_guid {
            let old_dg = gpt::format_guid(&gpt_state.disk_guid);
            let new_dg = if raw_dg.eq_ignore_ascii_case("random") {
                gpt::random_v4_guid()
            } else {
                gpt::parse_guid(raw_dg)?
            };
            let new_dg_text = gpt::format_guid(&new_dg);
            gpt_state.disk_guid = new_dg;
            pending_edits.push(("disk_guid".to_owned(), Some(old_dg), Some(new_dg_text)));
        }

        if req.part_name.is_some() || req.part_guid.is_some() {
            let pnum = req.partition.ok_or_else(|| {
                Error::Usage("--part-name and --part-guid require --partition <NUMBER>".into())
            })?;
            let entry = gpt_state
                .entries
                .iter_mut()
                .find(|e| e.number == pnum)
                .ok_or_else(|| Error::Region(format!("GPT partition {pnum} does not exist")))?;

            if let Some(name) = req.part_name {
                if name.chars().any(char::is_control) {
                    return Err(Error::Usage(
                        "GPT partition name must not contain control characters".into(),
                    ));
                }
                let units = name.encode_utf16().count();
                if units > 36 {
                    return Err(Error::Usage(format!(
                        "GPT partition name '{name}' is {units} UTF-16 code units (maximum is 36)"
                    )));
                }
                let old_name = entry.name.clone();
                entry.name = (!name.is_empty()).then(|| name.to_owned());
                pending_edits.push(("part_name".to_owned(), old_name, entry.name.clone()));
            }
            if let Some(raw_pg) = req.part_guid {
                let old_pg = gpt::format_guid(&entry.unique_guid);
                let new_pg = if raw_pg.eq_ignore_ascii_case("random") {
                    gpt::random_v4_guid()
                } else {
                    gpt::parse_guid(raw_pg)?
                };
                let new_pg_text = gpt::format_guid(&new_pg);
                entry.unique_guid = new_pg;
                pending_edits.push(("part_guid".to_owned(), Some(old_pg), Some(new_pg_text)));
            }
        }

        let writes = gpt::encode_writes(&gpt_state)?;
        let mut gpt_ranges = Vec::new();
        for w in writes {
            // Preserve the original LBA 0 (protective MBR, boot code, and 0x1B8 disk signature).
            if w.offset == 0 {
                continue;
            }
            gpt_ranges.push((w.offset, w.bytes.len() as u64, w.label.clone()));
            patches.push(Patch {
                offset: w.offset,
                bytes: w.bytes,
                label: w.label,
            });
        }
        for (field, before, after) in pending_edits {
            edits.push(FieldEdit {
                field,
                before,
                after,
                ranges: gpt_ranges.clone(),
            });
        }
    }

    Ok((table.scheme, edits, patches, warnings))
}
