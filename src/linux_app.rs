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
    source_access: &'a str,
    source_state: serde_json::Value,
    discard_supported: Option<bool>,
    #[serde(flatten)]
    filesystem: &'a Superblock,
    #[serde(skip_serializing_if = "Option::is_none")]
    live_tree: Option<Vec<fs_ext::live::Entry>>,
    /// Byte range of the source that was read, when a part of a disk was chosen.
    #[serde(skip_serializing_if = "Option::is_none")]
    region: Option<RegionReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    container: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    container_info: Option<&'a crate::disk::container::ContainerInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    volume: Option<&'a str>,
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
    if crate::fs_fat::app::is_fat(&reader) {
        return crate::fs_fat::app::inspect(&opts, output, (src, reader));
    }
    if crate::fs_mac::app::is_mac(&reader) {
        return crate::fs_mac::app::inspect(&opts, output, (src, reader));
    }
    if crate::fs_ntfs::app::is_ntfs(&reader) {
        return crate::fs_ntfs::app::inspect(&opts, output, (src, reader));
    }
    if crate::fs_xfs::app::is_xfs(&reader) {
        return crate::fs_xfs::app::inspect(&opts, output, (src, reader));
    }
    if crate::fs_btrfs::app::is_btrfs(&reader) {
        return crate::fs_btrfs::app::inspect(&opts, output, (src, reader));
    }
    if crate::fs_f2fs::app::is_f2fs(&reader) {
        return crate::fs_f2fs::app::inspect(&opts, output, (src, reader));
    }
    if crate::disk::probe::is_ext_primary(&reader) {
        // Skip optical and ZFS deep-offset probes on Ext2/3/4 volumes.
    } else if crate::fs_squashfs::app::is_squashfs(&reader) {
        return crate::fs_squashfs::app::inspect(&opts, output, (src, reader));
    } else if let Some(k) = crate::fs_iso::app::kind(&reader) {
        return crate::fs_iso::app::inspect(k, &opts, output, (src, reader));
    } else if crate::fs_zfs::app::is_zfs(&reader) {
        return crate::fs_zfs::app::inspect(&opts, output, (src, reader));
    }
    let access = src.access()?;
    let fs = Superblock::read(&mut reader)?;
    let live_tree = opts
        .live_tree
        .then(|| fs_ext::live::walk(&mut reader, &fs))
        .transpose()?;
    let attached = src.warnings();
    let mut warnings = fs.warnings();
    warnings.extend(reader.container_warnings().iter().map(String::as_str));
    warnings.extend(attached.iter().map(String::as_str));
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
        source_access: access.as_str(),
        source_state: src.state(),
        discard_supported: src.discard,
        filesystem: &fs,
        live_tree,
        region: src
            .region()
            .map(|(start, length)| RegionReport { start, length }),
        container: reader.container_format(),
        container_info: reader.container_info(),
        volume: reader.volume_format(),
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
            "Source access: {}, offset {}. Discard support: {}.",
            access.as_str(),
            src.region().map_or(0, |(start, _)| start),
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
        if let Some(fmt) = report.container {
            writeln!(out, "Container: {fmt}")?;
        }
        if let Some(info) = report.container_info {
            if let Some(v) = &info.case_number {
                writeln!(out, "Case: {v}")?;
            }
            if let Some(v) = &info.evidence_number {
                writeln!(out, "Evidence: {v}")?;
            }
            if let Some(v) = &info.examiner {
                writeln!(out, "Examiner: {v}")?;
            }
            if let Some(v) = &info.urn {
                writeln!(out, "URN: {v}")?;
            }
            if let Some(v) = &info.md5 {
                writeln!(out, "Stored MD5: {v}")?;
            }
            if let Some(v) = &info.sha1 {
                writeln!(out, "Stored SHA-1: {v}")?;
            }
            if let Some(v) = &info.sha256 {
                writeln!(out, "Stored SHA-256: {v}")?;
            }
        }
        for warning in report.warnings {
            writeln!(out, "Warning: {warning}")?;
        }
    }
    Ok(())
}

fn history_with_md5(
    input: &cli::JournalArgs,
    check_survival: bool,
    progress: &crate::progress::Progress,
) -> Result<(fs_ext::history::History, Vec<Option<String>>)> {
    let (src, mut reader) = input.region.open(&input.source)?;
    src.access()?;
    let fs = Superblock::read(&mut reader)?;
    let sentinel = recover::Sentinel::new(&src, &mut reader)?;
    let mut history = fs_ext::history::read(&mut reader, &fs, progress)?;
    sentinel.check(&mut reader)?;
    let mut md5s = vec![None; history.events.len()];
    if check_survival {
        let mut recovery = fs_ext::recovery::Recovery::new(&mut reader, &fs, &history.journal)?;
        for (idx, event) in history.events.iter_mut().enumerate() {
            let cand = recovery.stream(event.clone(), &mut io::sink())?;
            event.status = cand.event.status;
            md5s[idx] = cand.content_md5;
        }
    }
    if reader.impaired() {
        if !reader.bad_ranges.is_empty() {
            history.journal.note_read_error();
        }
        for event in &mut history.events {
            event.mark_read_error();
        }
    }
    sentinel.check(&mut reader)?;
    history.journal.warnings.extend(src.warnings());
    Ok((history, md5s))
}

fn history(
    input: &cli::JournalArgs,
    check_survival: bool,
    progress: &crate::progress::Progress,
) -> Result<fs_ext::history::History> {
    Ok(history_with_md5(input, check_survival, progress)?.0)
}
/// FAT and exFAT have no journal: `journal` and `timeline` say so instead of failing.
fn fat_kind(input: &cli::JournalArgs) -> Result<Option<crate::fs_fat::Kind>> {
    let (src, reader) = input.region.open(&input.source)?;
    src.access()?;
    Ok(crate::fs_fat::app::kind(&reader))
}
fn mac_opened(
    input: &cli::JournalArgs,
) -> Result<Option<(safety::guard::Source, safety::reader::BlockReader)>> {
    let (src, reader) = input.region.open(&input.source)?;
    src.access()?;
    Ok(crate::fs_mac::app::is_mac(&reader).then_some((src, reader)))
}
fn ntfs_source(
    input: &cli::JournalArgs,
) -> Result<Option<(safety::guard::Source, safety::reader::BlockReader)>> {
    let (src, reader) = input.region.open(&input.source)?;
    src.access()?;
    Ok(crate::fs_ntfs::app::is_ntfs(&reader).then_some((src, reader)))
}
fn xfs_source(
    input: &cli::JournalArgs,
) -> Result<Option<(safety::guard::Source, safety::reader::BlockReader)>> {
    let (src, reader) = input.region.open(&input.source)?;
    src.access()?;
    Ok(crate::fs_xfs::app::is_xfs(&reader).then_some((src, reader)))
}
fn btrfs_source(
    input: &cli::JournalArgs,
) -> Result<Option<(safety::guard::Source, safety::reader::BlockReader)>> {
    let (src, reader) = input.region.open(&input.source)?;
    src.access()?;
    Ok(crate::fs_btrfs::app::is_btrfs(&reader).then_some((src, reader)))
}
fn f2fs_source(
    input: &cli::JournalArgs,
) -> Result<Option<(safety::guard::Source, safety::reader::BlockReader)>> {
    let (src, reader) = input.region.open(&input.source)?;
    src.access()?;
    Ok(crate::fs_f2fs::app::is_f2fs(&reader).then_some((src, reader)))
}
fn squashfs_source(
    input: &cli::JournalArgs,
) -> Result<Option<(safety::guard::Source, safety::reader::BlockReader)>> {
    let (src, reader) = input.region.open(&input.source)?;
    src.access()?;
    Ok((!crate::disk::probe::is_ext_primary(&reader)
        && crate::fs_squashfs::app::is_squashfs(&reader))
    .then_some((src, reader)))
}
fn optical_kind(input: &cli::JournalArgs) -> Result<Option<crate::fs_iso::app::OpticalKind>> {
    let (src, reader) = input.region.open(&input.source)?;
    src.access()?;
    if crate::disk::probe::is_ext_primary(&reader) {
        return Ok(None);
    }
    Ok(crate::fs_iso::app::kind(&reader))
}
fn zfs_source(
    input: &cli::JournalArgs,
) -> Result<Option<(safety::guard::Source, safety::reader::BlockReader)>> {
    let (src, reader) = input.region.open(&input.source)?;
    src.access()?;
    Ok(
        (!crate::disk::probe::is_ext_primary(&reader) && crate::fs_zfs::app::is_zfs(&reader))
            .then_some((src, reader)),
    )
}
fn journal(opts: cli::JournalArgs, output: Output) -> Result<()> {
    if let Some(kind) = fat_kind(&opts)? {
        return crate::fs_fat::app::no_journal(output, kind, false);
    }
    if let Some(opened) = mac_opened(&opts)? {
        return crate::fs_mac::app::journal(output, opts.json, opened);
    }
    if let Some(opened) = ntfs_source(&opts)? {
        return crate::fs_ntfs::app::journal(output, opts.json, opened);
    }
    if let Some(opened) = xfs_source(&opts)? {
        return crate::fs_xfs::app::journal(output, opts.json, opened);
    }
    if let Some(opened) = btrfs_source(&opts)? {
        return crate::fs_btrfs::app::journal(output, opts.json, opened);
    }
    if let Some(opened) = f2fs_source(&opts)? {
        return crate::fs_f2fs::app::journal(output, opts.json, opened);
    }
    if squashfs_source(&opts)?.is_some() {
        return crate::fs_squashfs::app::no_journal(output, false);
    }
    if let Some(k) = optical_kind(&opts)? {
        return crate::fs_iso::app::no_journal(k, output, false);
    }
    if let Some(opened) = zfs_source(&opts)? {
        return crate::fs_zfs::app::journal(output, opts.json, opened);
    }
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
    let fmt = opts.output_format();
    if let Some(kind) = fat_kind(&opts.input)? {
        if !output.agent && fmt != cli::TimelineFormat::Json {
            output.warning(crate::fs_fat::app::NO_JOURNAL)?;
            let mut out = io::stdout().lock();
            return match fmt {
                cli::TimelineFormat::Csv => crate::forensics::bodyfile::write_csv(&mut out, &[]),
                cli::TimelineFormat::Bodyfile => {
                    crate::forensics::bodyfile::write_bodyfile(&mut out, &[])
                }
                cli::TimelineFormat::Text => Ok(()),
                cli::TimelineFormat::Json => unreachable!(),
            }
            .map_err(Into::into);
        }
        return crate::fs_fat::app::no_journal(output, kind, true);
    }
    if let Some(opened) = mac_opened(&opts.input)? {
        return crate::fs_mac::app::timeline(output, fmt, opened);
    }
    if let Some(opened) = ntfs_source(&opts.input)? {
        return crate::fs_ntfs::app::timeline(output, fmt, opened);
    }
    if let Some(opened) = xfs_source(&opts.input)? {
        return crate::fs_xfs::app::timeline(output, fmt, opened);
    }
    if let Some(opened) = btrfs_source(&opts.input)? {
        return crate::fs_btrfs::app::timeline(output, fmt, opened);
    }
    if let Some(opened) = f2fs_source(&opts.input)? {
        return crate::fs_f2fs::app::timeline(output, fmt, opened);
    }
    if squashfs_source(&opts.input)?.is_some() {
        if !output.agent && fmt != cli::TimelineFormat::Json {
            let mut out = io::stdout().lock();
            let _ = match fmt {
                cli::TimelineFormat::Csv => crate::forensics::bodyfile::write_csv(&mut out, &[]),
                cli::TimelineFormat::Bodyfile => {
                    crate::forensics::bodyfile::write_bodyfile(&mut out, &[])
                }
                cli::TimelineFormat::Text => Ok(()),
                cli::TimelineFormat::Json => unreachable!(),
            };
        }
        return crate::fs_squashfs::app::no_journal(output, true);
    }
    if let Some(k) = optical_kind(&opts.input)? {
        if !output.agent && fmt != cli::TimelineFormat::Json {
            let mut out = io::stdout().lock();
            let _ = match fmt {
                cli::TimelineFormat::Csv => crate::forensics::bodyfile::write_csv(&mut out, &[]),
                cli::TimelineFormat::Bodyfile => {
                    crate::forensics::bodyfile::write_bodyfile(&mut out, &[])
                }
                cli::TimelineFormat::Text => Ok(()),
                cli::TimelineFormat::Json => unreachable!(),
            };
        }
        return crate::fs_iso::app::no_journal(k, output, true);
    }
    if let Some(opened) = zfs_source(&opts.input)? {
        return crate::fs_zfs::app::timeline(output, fmt, opened);
    }
    let (h, md5s) = history_with_md5(
        &opts.input,
        true,
        &crate::progress::Progress::new(output.agent),
    )?;
    let order: std::collections::HashMap<_, _> = h
        .journal
        .transactions
        .iter()
        .enumerate()
        .map(|(index, t)| (t.seq, index))
        .collect();
    let mut items: Vec<(fs_ext::history::Event, Option<String>)> = h
        .events
        .into_iter()
        .zip(md5s)
        .filter(|(e, _)| e.deleted_seq.is_some() && e.kind == "DELETED")
        .collect();
    items.sort_by_key(|(e, _)| {
        (
            e.deleted_seq.and_then(|seq| order.get(&seq)),
            e.ino,
            e.generation,
        )
    });
    for w in &h.journal.warnings {
        output.warning(w)?;
    }
    if output.agent || fmt == cli::TimelineFormat::Json {
        let events: Vec<_> = items.into_iter().map(|(e, _)| e).collect();
        return output.report(&events);
    }
    let mut out = io::stdout().lock();
    match fmt {
        cli::TimelineFormat::Csv => {
            let events: Vec<_> = items.into_iter().map(|(e, _)| e).collect();
            crate::forensics::bodyfile::write_csv(&mut out, &events)?;
        }
        cli::TimelineFormat::Bodyfile => {
            let rows: Vec<_> = items
                .iter()
                .map(|(e, m)| (e.clone(), m.as_deref()))
                .collect();
            crate::forensics::bodyfile::write_bodyfile(&mut out, &rows)?;
        }
        cli::TimelineFormat::Text => {
            let events: Vec<_> = items.into_iter().map(|(e, _)| e).collect();
            crate::forensics::bodyfile::write_text(&mut out, &events)?;
        }
        cli::TimelineFormat::Json => unreachable!(),
    }
    Ok(())
}

fn execute(cmd: Cmd, #[cfg(feature = "tui")] lang: &str, output: Output) -> Result<()> {
    match cmd {
        #[cfg(feature = "tui")]
        Cmd::Tui { .. } if output.agent => Err(Error::Usage(
            "the screen needs a person at a terminal. Use scan, filter and dump with --agent"
                .into(),
        )),
        #[cfg(feature = "tui")]
        Cmd::Tui { source, .. } => crate::tui::run(source, lang),
        Cmd::Devices {
            source: Some(source),
            deep_search,
            same_as,
            members,
            http_headers,
            http_token_file,
            overlay,
            ..
        } => output.report(&disk::report::regions(
            &source,
            deep_search,
            same_as.as_deref(),
            &members,
            &http_headers,
            http_token_file.as_deref(),
            overlay.as_deref(),
        )?),
        Cmd::Devices {
            usb, watch: true, ..
        } => disk::report::watch(usb, output),
        Cmd::Devices { usb, smart, .. } => output.report(&disk::report::devices(usb, smart)?),
        Cmd::Inspect(o) => inspect(o, output),
        Cmd::Journal(o) => journal(o, output),
        Cmd::Timeline(o) => timeline(o, output),
        Cmd::Scan {
            options,
            quick: true,
            stream,
            stop_after,
            ..
        } if !options.is_targeted() => {
            if stop_after == Some(0) {
                return Err(Error::Usage("--stop-after must be at least 1".into()));
            }
            let mut output = output;
            output.stream = stream;
            output.stop_after = stop_after;
            recover::quick_scan(options, output)
        }
        Cmd::Scan {
            options,
            full: true,
            ..
        } if options.is_targeted() => Err(Error::Usage(
            "--only cannot be combined with --full; omit --full for targeted scan".into(),
        )),
        // --full names the default and is rejected together with --quick by the parser.
        Cmd::Scan {
            options,
            stream,
            stop_after,
            ..
        } => {
            if stop_after == Some(0) {
                return Err(Error::Usage("--stop-after must be at least 1".into()));
            }
            let mut output = output;
            output.stream = stream;
            output.stop_after = stop_after;
            recover::scan(options, output, false)
        }
        Cmd::Filter(o) => recover::scan(o, output, true),
        Cmd::Dump(o) => recover::dump(o, output),
        Cmd::Plan {
            source,
            region,
            target,
            only,
        } => output.report(&agent::plan(&source, &region, target.as_deref(), &only)?),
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
        #[cfg(feature = "update")]
        Cmd::Update(args) => crate::update::run(args, output),
        Cmd::Wipe(args) => crate::wipe::run(args, output),
        Cmd::Image(args) => crate::image::run(args, output),
        Cmd::Part(args) => crate::part::run(args, output),
        Cmd::Check(args) => crate::check::run(args, output),
        Cmd::Fs(args) => crate::fs_write::run(args, output),
        Cmd::Smart(args) => crate::smart::run(args, output),
        Cmd::Clone(args) => crate::clone::run(args, output),
        Cmd::Diff(args) => crate::diff::run(args, output),
        Cmd::Artifacts(args) => crate::artifacts::run(args, output),
        Cmd::Carve(args) => crate::forensics::carve_uni::run(args, output),
        Cmd::Report(args) => crate::report::run(args, output),
        Cmd::Serve(args) => crate::serve::run(args, output),
        Cmd::Boot(args) => crate::boot::run(args, output),
        Cmd::Overlay(args) => crate::overlay::run(args, output),
        Cmd::Map(args) => crate::sectormap::run(args, output),
        Cmd::Meta(args) => crate::meta::run(args, output),
    }
}

/// Language chosen when invoked as `necrofs` or `necrofs --lang <CODE>` without a subcommand.
#[cfg(feature = "tui")]
fn standalone_tui_lang(args: &[std::ffi::OsString]) -> Option<String> {
    let valid = |code: &str| {
        crate::tui::languages()
            .contains(&code)
            .then(|| code.to_owned())
    };
    match args {
        [_] => Some("auto".to_owned()),
        [_, flag] => flag
            .to_str()
            .and_then(|s| s.strip_prefix("--lang="))
            .and_then(valid),
        [_, flag, value] if flag == "--lang" => value.to_str().and_then(valid),
        _ => None,
    }
}

pub(crate) fn run() -> ExitCode {
    let args: Vec<_> = std::env::args_os().collect();
    ExitCode::from(run_args(&args, true))
}

/// Run the command line given in `args` (program name first) and return its exit status.
///
/// `check_updates` is false for in-process callers (the robustness harness), which must not
/// start the background release check or print an update notice.
pub(crate) fn run_args(args: &[std::ffi::OsString], check_updates: bool) -> u8 {
    let options = || args.iter().skip(1).take_while(|a| *a != "--");
    let agent = options().any(|a| a == "--agent");
    #[cfg(feature = "update")]
    if check_updates {
        crate::update::start_background_check(args, agent);
    }
    #[cfg(not(feature = "update"))]
    let _ = check_updates;
    let command = cli::with_help(Cli::command()).color(clap::ColorChoice::Never);
    let mut output = Output {
        agent,
        stream: false,
        stop_after: None,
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
                            | b"--allow-write"
                            | b"--allow-scope-mismatch"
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
                #[cfg(feature = "tui")]
                let lang = {
                    let sub = matches.subcommand_matches("tui");
                    let from_sub = sub.is_some_and(|m| {
                        m.value_source("lang") == Some(clap::parser::ValueSource::CommandLine)
                    });
                    if from_sub && let Cmd::Tui { lang, .. } = &cli.command {
                        lang.clone()
                    } else {
                        cli.lang.clone()
                    }
                };
                execute(
                    cli.command,
                    #[cfg(feature = "tui")]
                    &lang,
                    output,
                )
            }
            Err(e) if e.exit_code() == 0 => output.text(&e.to_string()),
            #[cfg(feature = "tui")]
            Err(_)
                if crate::tui::available()
                    && let Some(lang) = standalone_tui_lang(args) =>
            {
                crate::tui::run(None, &lang)
            }
            Err(e) if args.len() == 1 => Err(Error::Usage(format!(
                "{e}\nStart with necrofs agent-guide."
            ))),
            Err(e) => Err(Error::Usage(e.to_string())),
        }
    });
    let exit = match result {
        Ok(()) => 0,
        Err(e) => {
            if agent {
                if output.failure(e.code(), e.key(), &e.to_string()).is_err() {
                    return 1;
                }
            } else {
                eprintln!("necrofs: {e}");
            }
            e.code()
        }
    };
    #[cfg(feature = "update")]
    if check_updates {
        crate::update::maybe_notify(args, agent);
    }
    exit
}
