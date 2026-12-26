use crate::agent::Output;
use crate::cli::{Cli, Cmd, Inspect};
use crate::error::{Error, Result};
use crate::fs_ext::superblock::Superblock;
use crate::{agent, cli, disk, fs_ext, recover, safety, schema};
use clap::{CommandFactory, FromArgMatches};
use serde::Serialize;
use std::{
    io::{self, Write},
    process::ExitCode,
};

#[derive(Serialize)]
struct Report<'a> {
    source_kind: &'a str,
    mounted: bool,
    mounted_rw: bool,
    discard_supported: Option<bool>,
    #[serde(flatten)]
    filesystem: &'a Superblock,
    #[serde(skip_serializing_if = "Option::is_none")]
    live_tree: Option<Vec<fs_ext::live::Entry>>,
    /// Byte range of the source that was read, when a part of a disk was chosen.
    #[serde(skip_serializing_if = "Option::is_none")]
    region: Option<RegionReport>,
    warnings: Vec<&'a str>,
    bad_ranges: &'a [safety::reader::BadRange],
}

#[derive(Serialize)]
struct RegionReport {
    start: u64,
    length: u64,
}

fn inspect(opts: Inspect, output: Output) -> Result<()> {
    let (src, mut reader) = opts.region.open(&opts.source)?;
    for path in [&opts.target, &opts.log, &opts.plugin_work_dir]
        .into_iter()
        .flatten()
    {
        src.assert_not_on_source(path)?;
    }
    if let Some(path) = &opts.catalog {
        src.guard_catalog(path)?;
    }
    src.require_unmounted()?;
    let fs = Superblock::read(&mut reader)?;
    let live_tree = opts
        .live_tree
        .then(|| fs_ext::live::walk(&mut reader, &fs))
        .transpose()?;
    let mut warnings = fs.warnings();
    if src.discard == Some(true) {
        warnings.push("DISCARD_SUPPORTED");
    }
    if !reader.bad_ranges.is_empty() {
        warnings.push("BAD_RANGES");
    }
    let report = Report {
        source_kind: src.kind,
        mounted: src.mounted(),
        mounted_rw: src.mounted_rw,
        discard_supported: src.discard,
        filesystem: &fs,
        live_tree,
        region: src
            .region()
            .map(|(start, length)| RegionReport { start, length }),
        warnings,
        bad_ranges: &reader.bad_ranges,
    };
    if opts.json || output.agent {
        return output.report(&report);
    }
    {
        let mut out = io::stdout().lock();
        writeln!(
            out,
            "{}: {} blocks of {} bytes, {} groups, {}-byte descriptors",
            src.kind, fs.block_count, fs.block_size, fs.groups, fs.descriptor_size
        )?;
        writeln!(out, "Features: {}", fs.features.join(" "))?;
        writeln!(
            out,
            "Mounted: {}. Discard support: {}.",
            src.mounted(),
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

fn history(
    input: &cli::JournalArgs,
    check_survival: bool,
    progress: &crate::progress::Progress,
) -> Result<fs_ext::history::History> {
    let (src, mut reader) = input.region.open(&input.source)?;
    src.require_unmounted()?;
    let fs = Superblock::read(&mut reader)?;
    let mut history = fs_ext::history::read(&mut reader, &fs, progress)?;
    if check_survival {
        let mut recovery = fs_ext::recovery::Recovery::new(
            &mut reader,
            &fs,
            &history.journal,
            crate::fs_ext::MetadataView::AfterReplay,
        )?;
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
pub(crate) fn json(value: &impl Serialize) -> Result<()> {
    let mut out = io::stdout().lock();
    serde_json::to_writer(&mut out, value).map_err(io::Error::other)?;
    writeln!(out)?;
    Ok(())
}
fn journal(opts: cli::JournalArgs, output: Output) -> Result<()> {
    let h = history(&opts, false, &crate::progress::Progress::new(output.agent))?;
    if opts.json || output.agent {
        return output.report(&h.journal);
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
fn timeline(opts: cli::Timeline, output: Output) -> Result<()> {
    let mut h = history(
        &opts.input,
        true,
        &crate::progress::Progress::new(output.agent),
    )?;
    h.events
        .retain(|e| e.deleted_seq.is_some() && e.kind == "DELETED");
    let order: std::collections::HashMap<_, _> = h
        .journal
        .transactions
        .iter()
        .enumerate()
        .map(|(index, t)| (t.seq, index))
        .collect();
    h.events.sort_by_key(|e| {
        (
            e.deleted_seq.and_then(|seq| order.get(&seq)),
            e.ino,
            e.generation,
        )
    });
    for w in &h.journal.warnings {
        output.warning(w)?;
    }
    if !opts.csv || output.agent {
        return output.report(&h.events);
    }
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "commit_time,seq,inode,name,path,uid,size,status,name_status"
    )?;
    for e in h.events {
        writeln!(
            out,
            "{},{},{},\"{}\",\"{}\",{},{},{},{}",
            e.commit_time.map(|n| n.to_string()).unwrap_or_default(),
            e.deleted_seq.map(|n| n.to_string()).unwrap_or_default(),
            e.ino.map(|n| n.to_string()).unwrap_or_default(),
            e.name.replace('"', "\"\""),
            e.path.replace('"', "\"\""),
            e.uid.map(|n| n.to_string()).unwrap_or_default(),
            e.size,
            e.status,
            e.evidence.name_status.as_str()
        )?;
    }
    Ok(())
}

fn execute(cmd: Cmd, output: Output) -> Result<()> {
    match cmd {
        Cmd::Devices {
            source: Some(source),
            deep_search,
            same_as,
            ..
        } => output.report(&disk::report::regions(
            &source,
            deep_search,
            same_as.as_deref(),
        )?),
        Cmd::Devices {
            usb, watch: true, ..
        } => disk::report::watch(usb, output),
        Cmd::Devices { usb, .. } => {
            output.report(&serde_json::json!({"devices": safety::platform::devices(usb)?}))
        }
        Cmd::Inspect(o) => inspect(o, output),
        Cmd::Journal(o) => journal(o, output),
        Cmd::Timeline(o) => timeline(o, output),
        Cmd::Scan {
            options,
            quick: true,
        } => recover::quick_scan(options, output),
        Cmd::Scan {
            options,
            quick: false,
        } => recover::scan(options, output, false),
        Cmd::Filter(o) => recover::scan(o, output, true),
        Cmd::Dump(o) => recover::dump(o, output),
        Cmd::Plan {
            source,
            region,
            target,
        } => output.report(&agent::plan(&source, &region, target.as_deref())?),
        Cmd::Doctor {
            source,
            region,
            target,
        } => output.report(&agent::doctor(
            source.as_deref(),
            &region,
            target.as_deref(),
        )?),
        Cmd::AgentGuide { topic, all, ko } => {
            output.text(&agent::guide(topic.as_deref(), all, ko)?)
        }
        Cmd::Explain { key } => output.text(
            agent::explanation(&key)
                .ok_or_else(|| Error::Usage(format!("unknown explanation key {key}")))?,
        ),
        Cmd::Schema { name } => output.report(&schema::get(&name)?),
    }
}

pub(crate) fn run() -> ExitCode {
    let args: Vec<_> = std::env::args_os().collect();
    let options = || args.iter().skip(1).take_while(|a| *a != "--");
    let agent = options().any(|a| a == "--agent");
    let command = cli::with_help(Cli::command()).color(clap::ColorChoice::Never);
    let mut output = Output {
        agent,
        command: "necrofs",
    };
    // Identify the command even if clap refuses its options.
    if let Some(name) = options()
        .filter_map(|a| a.to_str())
        .find_map(cli::command_name)
    {
        output.command = name;
    }
    let parsed = command.try_get_matches_from(args.iter());
    if let Ok(matches) = &parsed
        && let Some(name) = matches.subcommand_name().and_then(cli::command_name)
    {
        output.command = name;
    }
    let result = output.start().and_then(|()| {
        if agent
            && options().any(|a| {
                matches!(
                    a.as_encoded_bytes().split(|&b| b == b'=').next(),
                    Some(
                        b"--force-live"
                            | b"--allow-same-device"
                            | b"--no-verify-hash"
                            | b"--i-understand-this-erases"
                    )
                )
            })
        {
            return Err(Error::AgentOverride);
        }
        match parsed {
            Ok(matches) => {
                let cli =
                    Cli::from_arg_matches(&matches).map_err(|e| Error::Usage(e.to_string()))?;
                execute(cli.command, output)
            }
            Err(e) if e.exit_code() == 0 => output.text(&e.to_string()),
            Err(e) if args.len() == 1 => Err(Error::Usage(format!(
                "{e}\nStart with necrofs agent-guide."
            ))),
            Err(e) => Err(Error::Usage(e.to_string())),
        }
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            if agent {
                if output.failure(e.code(), e.key(), &e.to_string()).is_err() {
                    return ExitCode::FAILURE;
                }
            } else {
                eprintln!("necrofs: {e}");
            }
            ExitCode::from(e.code())
        }
    }
}
