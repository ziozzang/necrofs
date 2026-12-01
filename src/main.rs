mod catalog;
mod cli;
mod error;
mod export;
mod fs_ext;
mod recover;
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

fn history(path: &std::path::Path, check_survival: bool) -> Result<fs_ext::history::History> {
    let src = Source::resolve(path)?;
    if src.mounted_rw {
        return Err(Error::Live);
    }
    let mut reader = BlockReader::open(&src.path, &src.metadata)?;
    let fs = Superblock::read(&mut reader)?;
    let mut history = fs_ext::history::read(&mut reader, &fs)?;
    if check_survival {
        let mut recovery = fs_ext::recovery::Recovery::new(&mut reader, &fs, &history.journal)?;
        for event in &mut history.events {
            event.status = recovery
                .stream(event.clone(), &mut io::sink())?
                .event
                .status;
        }
    }
    if !reader.bad_ranges.is_empty() {
        history.journal.note_read_error();
        for event in &mut history.events {
            event.mark_read_error();
        }
    }
    Ok(history)
}
fn json(value: &impl Serialize) -> Result<()> {
    let mut out = io::stdout().lock();
    serde_json::to_writer(&mut out, value).map_err(io::Error::other)?;
    writeln!(out)?;
    Ok(())
}
fn journal(opts: cli::JournalArgs) -> Result<()> {
    let h = history(&opts.source, false)?;
    if opts.json {
        return json(&h.journal);
    }
    let mut out = io::stdout().lock();
    for w in &h.journal.warnings {
        writeln!(out, "Warning: {w}")?
    }
    for t in h.journal.transactions {
        writeln!(
            out,
            "Sequence {} committed={} time={:?}",
            t.seq, t.committed, t.commit_time
        )?;
        for c in t.copies {
            writeln!(
                out,
                "  journal {} -> block {} {} checksum={:?}",
                c.jblk, c.fs_block, c.class, c.csum_ok
            )?
        }
    }
    writeln!(
        out,
        "{} inode versions, {} directory entries",
        h.versions.len(),
        h.names.len()
    )?;
    Ok(())
}
fn timeline(opts: cli::Timeline) -> Result<()> {
    let h = history(&opts.input.source, true)?;
    for w in &h.journal.warnings {
        eprintln!("Warning: {w}")
    }
    if !opts.csv {
        return json(&h.events);
    }
    let mut out = io::stdout().lock();
    writeln!(out, "commit_time,seq,inode,name,path,uid,size,status")?;
    for e in h.events {
        writeln!(
            out,
            "{},{},{},\"{}\",\"{}\",{},{},{}",
            e.commit_time.map(|n| n.to_string()).unwrap_or_default(),
            e.deleted_seq.map(|n| n.to_string()).unwrap_or_default(),
            e.ino.map(|n| n.to_string()).unwrap_or_default(),
            e.name.replace('"', "\"\""),
            e.path.replace('"', "\"\""),
            e.uid.map(|n| n.to_string()).unwrap_or_default(),
            e.size,
            e.status
        )?;
    }
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        _ if cli.agent && !matches!(cli.command, Cmd::Dump(_)) => Err(Error::Invalid(
            "--agent is currently supported by dump".into(),
        )),
        Cmd::Inspect(opts) => inspect(opts),
        Cmd::Journal(o) => journal(o),
        Cmd::Timeline(o) => timeline(o),
        Cmd::Scan(o) => recover::scan(o),
        Cmd::Dump(mut o) => {
            o.scan.json |= cli.agent;
            recover::dump(o)
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("necrofs: {e}");
            ExitCode::from(e.code())
        }
    }
}
