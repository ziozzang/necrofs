mod cli;
mod error;
mod fs_ext;
mod safety;

use clap::Parser;
use cli::{Cli, Cmd, Inspect};
use error::{Error, Result};
use fs_ext::superblock::Superblock;
use safety::{guard::Source, reader::BlockReader};
use serde::Serialize;
use std::{
    io::{self, Write},
    process::ExitCode,
};

#[derive(Serialize)]
struct Report<'a> {
    source_kind: &'a str,
    mounted_rw: bool,
    discard_supported: Option<bool>,
    #[serde(flatten)]
    filesystem: &'a Superblock,
    #[serde(skip_serializing_if = "Option::is_none")]
    live_tree: Option<Vec<fs_ext::live::Entry>>,
    warnings: Vec<&'a str>,
    bad_ranges: &'a [safety::reader::BadRange],
}

fn inspect(opts: Inspect) -> Result<()> {
    let src = Source::resolve(&opts.source)?;
    for path in [&opts.target, &opts.log, &opts.plugin_work_dir]
        .into_iter()
        .flatten()
    {
        src.assert_not_on_source(path)?;
    }
    if let Some(path) = &opts.catalog {
        src.guard_catalog(path)?;
    }
    if src.mounted_rw && !opts.force_live {
        return Err(Error::Live);
    }
    let mut reader = BlockReader::open(&src.path, &src.metadata)?;
    let fs = Superblock::read(&mut reader)?;
    let live_tree = opts
        .live_tree
        .then(|| fs_ext::live::walk(&mut reader, &fs))
        .transpose()?;
    let mut warnings = fs.warnings();
    if src.mounted_rw {
        warnings.push("LIVE_SOURCE");
    }
    if src.discard == Some(true) {
        warnings.push("DISCARD_SUPPORTED");
    }
    if !reader.bad_ranges.is_empty() {
        warnings.push("BAD_RANGES");
    }
    let report = Report {
        source_kind: src.kind,
        mounted_rw: src.mounted_rw,
        discard_supported: src.discard,
        filesystem: &fs,
        live_tree,
        warnings,
        bad_ranges: &reader.bad_ranges,
    };
    let mut out = io::stdout().lock();
    if opts.json {
        serde_json::to_writer(&mut out, &report).map_err(io::Error::other)?;
        writeln!(out)?;
    } else {
        writeln!(
            out,
            "{}: {} blocks of {} bytes, {} groups, {}-byte descriptors",
            src.kind, fs.block_count, fs.block_size, fs.groups, fs.descriptor_size
        )?;
        writeln!(out, "Features: {}", fs.features.join(" "))?;
        writeln!(
            out,
            "Read-write mount: {}. Discard support: {}.",
            src.mounted_rw,
            match src.discard {
                Some(true) => "yes",
                Some(false) => "no",
                None => "unknown",
            }
        )?;
        if let Some(rows) = report.live_tree {
            for row in rows {
                writeln!(
                    out,
                    "{}  {}  {}  {}",
                    row.kind,
                    row.size,
                    row.sha256.as_deref().unwrap_or("-"),
                    row.path
                )?;
            }
        }
        for warning in report.warnings {
            writeln!(out, "Warning: {warning}")?;
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let result = match Cli::parse().command {
        Cmd::Inspect(opts) => inspect(opts),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("necrofs: {e}");
            ExitCode::from(e.code())
        }
    }
}
