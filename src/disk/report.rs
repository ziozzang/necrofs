//! JSON reports for choosing a recovery target: the regions of one disk, and disk arrivals.
use super::{Layout, Options, Origin, Region, layout};
use crate::{
    agent::Output,
    error::{Error, Result},
    safety::{
        guard::Source,
        platform::{
            identity::{self, DiskIdentity},
            watch::{DiskEvent, DiskWatch, INTERVAL},
        },
        reader::BlockReader,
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
    let source = Source::resolve(path)?;
    let reader = BlockReader::open(&source.path, &source.metadata)?;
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
    // Model and serial come from the system's own listing, when it lists this device.
    let listed = crate::safety::platform::devices(false)
        .ok()
        .and_then(|all| all.into_iter().find(|d| d.source == source.path));
    let disk = DiskIdentity {
        model: listed.as_ref().and_then(|d| d.model.clone()),
        serial: listed.as_ref().and_then(|d| d.serial.clone()),
        size_bytes: reader.length,
        sector_size: reader.sector_size(),
        content: identity::content(&reader, first).ok(),
    };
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
    Ok(report)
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
