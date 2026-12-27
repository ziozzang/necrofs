//! JSON reports for choosing a recovery target: the regions of one disk, and disk arrivals.
use super::{Layout, Options, Origin, Region, Selection, layout};
use crate::{
    agent::Output,
    error::{Error, Result},
    safety::platform::{
        identity::{self, DiskIdentity},
        watch::{DiskEvent, DiskWatch, INTERVAL},
    },
};
use serde_json::{Value, json};
use std::path::Path;

fn region_row(region: &Region) -> Value {
    let (origin, number) = match region.origin {
        Origin::Whole => ("whole", None),
        Origin::Mbr(n) => ("mbr", Some(n)),
        Origin::Gpt(n) => ("gpt", Some(n)),
        Origin::Found => ("found", None),
    };
    // The exact arguments that select this region, so a caller never computes them.
    let select: Vec<String> = match (region.origin, number) {
        (Origin::Whole, _) => Vec::new(),
        (_, Some(n)) => vec!["--partition".into(), n.to_string()],
        _ => vec![
            "--offset".into(),
            region.start.to_string(),
            "--length".into(),
            region.len.to_string(),
        ],
    };
    json!({
        "origin": origin, "partition": number, "start": region.start, "length": region.len,
        "fs": region.fs.name(), "readable": region.fs.readable(), "label": region.label,
        "select": select,
    })
}

/// Turn a layout into the report shown for one disk or image.
pub(crate) fn layout_report(found: &Layout) -> Value {
    json!({
        "sector_size": found.sector_size,
        "table": found.table.name(),
        "regions": found.regions.iter().map(region_row).collect::<Vec<_>>(),
        "warnings": found.notes,
    })
}

/// Open one disk or image read-only and list the regions found in its own bytes.
///
/// A source that is in use is still listed: only its tables and signatures are read,
/// and `mounted` says so. Fails when the source cannot be resolved or opened.
pub(crate) fn regions(path: &Path, deep: bool, earlier: Option<&Path>) -> Result<Value> {
    let (source, reader) = Selection::open_all(path)?;
    let options = Options {
        sector_size: (source.kind != "ImageFile").then_some(reader.sector_size()),
        search_bytes: if deep {
            u64::MAX
        } else {
            super::QUICK_SEARCH_BYTES
        },
        always_search: deep,
    };
    let found = layout(&reader, &options, &mut |_, _| Ok(()))?;
    let first = found
        .regions
        .iter()
        .find(|r| r.fs.readable())
        .map(|r| r.start);
    let disk = identity::describe(
        &source.path,
        reader.source_length(),
        reader.sector_size(),
        identity::content(&reader, first).ok(),
    );
    let mut report = layout_report(&found);
    report["source"] = json!(source.path.to_string_lossy());
    report["kind"] = json!(source.kind);
    report["size_bytes"] = json!(reader.length);
    report["mounted"] = json!(source.mounted());
    if let Some(earlier) = earlier {
        // Decide whether this is the disk an earlier report described, whatever it is called now.
        let saved: Value = serde_json::from_reader(std::fs::File::open(earlier)?)?;
        let saved = saved.get("summary").unwrap_or(&saved);
        let before: DiskIdentity = serde_json::from_value(saved["identity"].clone())
            .map_err(|_| Error::Invalid("the earlier report has no disk identity".into()))?;
        report["same_disk"] = json!(identity::same_disk(&before, &disk));
    }
    report["identity"] = json!(disk);
    if let Some(format) = reader.container_format() {
        report["container"] = json!(format);
        if let Some(info) = reader.container_info() {
            report["container_info"] = json!(info);
        }
        if let Some(arr) = report["warnings"].as_array_mut() {
            for w in reader.container_warnings() {
                arr.push(json!(w));
            }
        }
    }
    Ok(report)
}

/// List disks from operating system metadata, optionally enriching whole physical disks with
/// read-only S.M.A.R.T. health and hardware identity details.
pub(crate) fn devices(usb_only: bool, smart: bool) -> Result<Value> {
    let listed = crate::safety::platform::devices(usb_only)?;
    if !smart {
        return Ok(json!({"devices": listed}));
    }
    let enriched: Vec<Value> = listed
        .into_iter()
        .map(|dev| {
            let mut row = serde_json::to_value(&dev).unwrap_or_else(|_| json!({}));
            if dev.kind == "disk"
                && let Some(obj) = row.as_object_mut()
            {
                let smart_report = if dev.class == "disk" {
                    crate::smart::inspect_source(&dev.source)
                } else {
                    crate::smart::health::SmartReport::unsupported(
                        dev.source.to_string_lossy().into_owned(),
                        "none",
                        "NOT_A_PHYSICAL_DISK",
                        format!(
                            "{} device ({}) does not support physical disk S.M.A.R.T.",
                            dev.bus, dev.class
                        ),
                        crate::smart::health::HardwareInfo {
                            model: dev.model.clone(),
                            serial: dev.serial.clone(),
                            bus: Some(dev.bus.into()),
                            logical_sector_size: dev.sector_size,
                            capacity_bytes: (dev.size_bytes > 0).then_some(dev.size_bytes),
                            ..Default::default()
                        },
                    )
                };
                if obj.get("model").is_some_and(Value::is_null)
                    && let Some(model) = &smart_report.hardware.model
                {
                    obj.insert("model".into(), json!(model));
                }
                if obj.get("serial").is_some_and(Value::is_null)
                    && let Some(serial) = &smart_report.hardware.serial
                {
                    obj.insert("serial".into(), json!(serial));
                }
                if let Some(media) = &smart_report.hardware.media_type {
                    obj.insert("media_type".into(), json!(media));
                }
                obj.insert("health".into(), json!(smart_report.status.as_str()));
                if let Ok(val) = serde_json::to_value(&smart_report) {
                    obj.insert("smart".into(), val);
                }
            }
            row
        })
        .collect();
    Ok(json!({"devices": enriched}))
}

/// Print the disks present, then one line for each disk that arrives or leaves, until
/// the output is closed. Listing never reads disk contents.
pub(crate) fn watch(usb_only: bool, output: Output) -> Result<()> {
    let mut watcher = DiskWatch::start(usb_only)?;
    crate::json(&json!({"event":"devices","devices":watcher.current()}))?;
    loop {
        std::thread::sleep(INTERVAL);
        for event in watcher.poll()? {
            let (kind, device) = match event {
                DiskEvent::Arrived(device) => ("device_arrived", device),
                DiskEvent::Left(device) => ("device_left", device),
            };
            crate::json(&json!({"event":kind,"device":device}))?;
        }
        if !output.agent {
            use std::io::Write;
            std::io::stdout().flush()?;
        }
    }
}
