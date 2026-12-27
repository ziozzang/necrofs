//! Dispatch door from CLI commands, `--agent`, and the TUI screen into F2FS.

use super::{Volume, layout::F2FS_HEAD_PROBE_LEN, probe_head};
use crate::{
    agent::Output,
    catalog::{self, Coverage, Region, Snapshot},
    cli::{Dump, Inspect, Scan, TargetKind},
    error::{Error, Result},
    export::{self, Destination},
    fs_ext::{
        history::{Event, History},
        jbd2::Journal,
        recovery::Candidate,
    },
    progress::Progress,
    recover::{self, Exported, Files, Pick, Sentinel, Written},
    safety::{guard::Source, reader::BlockReader},
};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    io::{self, Write},
};

/// Bytes watched for mutations while reading an F2FS volume (covers SB0 + SB1).
const WATCHED: u64 = F2FS_HEAD_PROBE_LEN as u64;

/// True when the selected range contains a valid F2FS superblock at +1024 B or +5120 B.
pub(crate) fn is_f2fs(reader: &BlockReader) -> bool {
    let take = (reader.length.min(WATCHED)) as usize;
    let mut head = vec![0u8; take];
    reader.read_shared(0, &mut head).is_ok() && probe_head(&head).is_some()
}

fn watch<'a>(source: &'a Source, reader: &mut BlockReader) -> Result<Sentinel<'a>> {
    let len = usize::try_from(WATCHED.min(reader.length)).unwrap_or(0);
    Sentinel::watch(source, reader, 0, len)
}

fn region(reader: &BlockReader) -> Region {
    Region {
        start: reader.base(),
        len: reader.length,
    }
}

fn mark_read_errors(reader: &BlockReader, rows: &mut [Candidate], warnings: &mut Vec<String>) {
    if reader.impaired() {
        for row in rows {
            row.event.mark_read_error();
        }
        if !reader.bad_ranges.is_empty() && !warnings.iter().any(|w| w.starts_with("BAD_RANGES")) {
            warnings.push(
                "BAD_RANGES some sectors could not be read and were replaced by zeros.".into(),
            );
        }
    }
}

fn empty_history(warnings: &[String]) -> History {
    let mut journal = Journal::default();
    journal.warnings = warnings.to_vec();
    History {
        replayed_blocks: 0,
        journal,
        versions: Vec::new(),
        names: Vec::new(),
        events: Vec::new(),
        clues: Default::default(),
    }
}

#[derive(serde::Serialize, Default)]
struct Summary {
    count: usize,
    named: usize,
    total_bytes: u64,
    suspected_damage_count: usize,
    by_status: std::collections::BTreeMap<String, usize>,
}

fn summary(rows: &[Candidate]) -> Result<Summary> {
    let mut s = Summary::default();
    for c in rows {
        s.count += 1;
        s.named += usize::from(c.event.evidence.name_status == crate::fs_ext::NameStatus::Verified);
        s.total_bytes = s
            .total_bytes
            .checked_add(c.event.size)
            .ok_or_else(|| Error::Invalid("sum of candidate sizes exceeds u64".into()))?;
        s.suspected_damage_count +=
            usize::from(!c.damaged_ranges.is_empty() || c.event.status == "TRIMMED_SUSPECT");
        *s.by_status.entry(c.event.status.clone()).or_default() += 1;
    }
    Ok(s)
}

fn full_command(opts: &Scan) -> String {
    format!(
        "necrofs scan --full --source {}{} --catalog {}",
        crate::agent::quoted(&opts.source.to_string_lossy()),
        opts.region
            .args()
            .iter()
            .map(|a| format!(" {a}"))
            .collect::<String>(),
        crate::agent::quoted(&opts.catalog.to_string_lossy())
    )
}

struct F2fsFiles<'a> {
    volume: &'a Volume,
    reader: &'a mut BlockReader,
}

impl Files for F2fsFiles<'_> {
    fn stream(&mut self, event: Event, out: &mut dyn Write) -> Result<Candidate> {
        self.volume.stream(self.reader, event, out)
    }
}

/// Read dual checkpoints, live tree, and SSA-corroborated orphan nodes without hashing the source.
pub(crate) fn quick_rows(
    source: &Source,
    reader: &mut BlockReader,
    progress: &Progress,
) -> Result<(Vec<Candidate>, Vec<String>)> {
    source.access()?;
    let sentinel = watch(source, reader)?;
    let volume = Volume::open(reader, progress)?;
    sentinel.check(reader)?;
    let mut rows = volume.candidates(reader, progress)?;
    sentinel.check(reader)?;
    let mut warnings = volume.warnings.clone();
    warnings.extend(source.warnings());
    mark_read_errors(reader, &mut rows, &mut warnings);
    Ok((rows, warnings))
}

/// Read only live/checkpoint files matching `only` (skips full-source hash and orphan node scan).
pub(crate) fn targeted_rows(
    source: &Source,
    reader: &mut BlockReader,
    only: &[String],
    progress: &Progress,
) -> Result<(Vec<Candidate>, Vec<String>)> {
    source.access()?;
    let sentinel = watch(source, reader)?;
    let volume = Volume::open_with_options(reader, progress, false)?;
    sentinel.check(reader)?;
    let mut rows = volume.candidates_filtered(reader, progress, only)?;
    sentinel.check(reader)?;
    let mut warnings = volume.warnings.clone();
    warnings.extend(source.warnings());
    mark_read_errors(reader, &mut rows, &mut warnings);
    recover::push_no_match(&rows, &mut warnings);
    Ok((rows, warnings))
}

/// `scan --quick` on an F2FS volume.
pub(crate) fn quick_scan(
    opts: &Scan,
    output: Output,
    (source, mut reader): (Source, BlockReader),
) -> Result<()> {
    let selectors = crate::forensics::validate_scan_options(opts)?;
    let access = source.access()?;
    let progress = Progress::new(output.agent);
    let (mut rows, warnings) = quick_rows(&source, &mut reader, &progress)?;
    rows.retain(|c| catalog::selected(opts, c));
    crate::forensics::apply_post_selectors(opts, &selectors, &mut rows);
    if crate::forensics::needs_content_scan(opts) || crate::forensics::needs_yara_filter(opts) {
        let volume = Volume::open(&mut reader, &progress)?;
        crate::forensics::apply_content_selectors(
            opts,
            &selectors,
            &mut rows,
            &mut F2fsFiles {
                volume: &volume,
                reader: &mut reader,
            },
        )?;
    }
    rows.sort_by(|a, b| {
        b.event
            .size
            .cmp(&a.event.size)
            .then_with(|| a.event.path.cmp(&b.event.path))
    });
    let (live_rows, rest): (Vec<_>, Vec<_>) = rows.iter().partition(|c| c.event.kind == "LIVE");
    let (prev_rows, del_rows): (Vec<_>, Vec<_>) = rest
        .into_iter()
        .partition(|c| c.event.kind == "PREV_VERSION");
    let live = summary(&live_rows.into_iter().cloned().collect::<Vec<_>>())?;
    let deleted = summary(&del_rows.into_iter().cloned().collect::<Vec<_>>())?;
    let previous = summary(&prev_rows.into_iter().cloned().collect::<Vec<_>>())?;
    let conclusion = if deleted.count > 0 || previous.count > 0 {
        "DELETED_ENTRIES_FOUND"
    } else if live.count > 0 {
        "LIVE_FILES_ONLY"
    } else {
        "NO_DELETED_ENTRIES"
    };
    let advice = "A quick scan of F2FS reads both checkpoints, NAT/SIT/SSA tables, and uncollected node blocks without hashing the source or writing a catalog. Run a full scan before recovering.";
    let full = full_command(opts);
    if opts.json || output.agent {
        let largest: Vec<_> = rows
            .iter()
            .take(5)
            .map(|c| {
                json!({
                    "path": c.event.path,
                    "size_bytes": c.event.size,
                    "status": c.event.status,
                    "kind": c.event.kind,
                    "engine": c.event.evidence.engine,
                    "confidence": c.event.evidence.confidence,
                })
            })
            .collect();
        return output.report(&json!({
            "scan_kind": "quick",
            "estimate": true,
            "filesystem": "f2fs",
            "journal": true,
            "examined": ["checkpoints", "nat", "sit", "ssa", "orphan_nodes"],
            "not_examined": ["source_hash"],
            "skipped": ["source_hash"],
            "conclusion": conclusion,
            "advice": advice,
            "next_actions": [{"why": "Hash the source and build the catalog.", "command": full}],
            "metadata_view": "clean",
            "source_access": access.as_str(),
            "source_state": source.state(),
            "needs_recovery": warnings.iter().any(|w| w.starts_with("F2FS_VOLUME_DIRTY")),
            "replayed_blocks": 0,
            "candidates": rows.len(),
            "named": live.named + deleted.named + previous.named,
            "total_bytes": live.total_bytes + deleted.total_bytes + previous.total_bytes,
            "live_files": live,
            "deleted_files": deleted,
            "previous_versions": previous,
            "latest_deleted_at": null,
            "largest_files": largest,
            "warnings": warnings,
        }));
    }
    for w in &warnings {
        output.warning(w)?;
    }
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "Quick scan of an f2fs volume. Not examined: source_hash. (live: {}, deleted: {}, previous: {})",
        live.count, deleted.count, previous.count
    )?;
    for c in rows.iter().take(5) {
        writeln!(
            out,
            "{}  {} bytes  {}  {}  {}",
            recover::kind_tag(&c.event.kind),
            c.event.size,
            c.event.status,
            c.event.evidence.confidence,
            c.event.path
        )?;
    }
    writeln!(out, "{advice}\nNext: {full}")?;
    Ok(())
}

/// A hashed, cataloged inventory of an F2FS region.
pub(crate) struct Full {
    pub source: Source,
    pub reader: BlockReader,
    pub access: &'static str,
    pub digest: String,
    pub view: Snapshot,
    pub superblock_source: &'static str,
    pub limited: bool,
}

/// Hash the source, reuse a matching catalog or scan F2FS, and publish a catalog unless `list`.
pub(crate) fn inventory(
    opts: &Scan,
    list: bool,
    progress: &Progress,
    (source, mut reader): (Source, BlockReader),
) -> Result<Full> {
    source.guard_catalog(&opts.catalog)?;
    let access = source.access()?.as_str();
    let reg = region(&reader);
    let sentinel = watch(&source, &mut reader)?;
    let digest_before = recover::digest(&mut reader, progress, None)?;
    sentinel.check(&mut reader)?;

    let existing = opts.catalog.try_exists()?;
    if existing
        && !reader.impaired()
        && let Some(mut view) = catalog::load(opts, &digest_before, reg)?
    {
        drop(sentinel);
        view.warnings.extend(source.warnings());
        return Ok(Full {
            source,
            reader,
            access,
            digest: digest_before,
            view,
            superblock_source: "catalog",
            limited: false,
        });
    }

    let volume = Volume::open(&mut reader, progress)?;
    sentinel.check(&mut reader)?;
    let mut rows = volume.candidates(&mut reader, progress)?;
    let mut warnings = volume.warnings.clone();
    if volume.orphan_scan_limited {
        warnings.push("Inference incomplete: F2FS orphan scan limit".into());
    }
    if recover::digest(&mut reader, progress, None)? != digest_before {
        return Err(Error::Invalid("source changed during scan".into()));
    }
    sentinel.check(&mut reader)?;
    mark_read_errors(&reader, &mut rows, &mut warnings);
    let limits = opts.limits(None);
    let groups = u64::from(volume.sb.segment_count_main);
    let mut view = None;
    if !existing && !list {
        source.guard_catalog(&opts.catalog)?;
        let published = catalog::save(
            &opts.catalog,
            &digest_before,
            warnings.iter().any(|w| w.starts_with("F2FS_VOLUME_DIRTY")),
            &empty_history(&warnings),
            &rows,
            reg,
            Coverage {
                groups_total: groups,
                groups_done: groups,
                resumed: false,
                limits,
            },
        )?;
        if !published && !reader.impaired() {
            view = catalog::load(opts, &digest_before, reg)?;
        }
    }
    let mut view = match view {
        Some(v) => v,
        None => {
            rows.retain(|c| catalog::selected(opts, c));
            Snapshot {
                rows,
                replayed: 0,
                dirty: warnings.iter().any(|w| w.starts_with("F2FS_VOLUME_DIRTY")),
                warnings,
                limits,
            }
        }
    };
    drop(sentinel);
    view.warnings.extend(source.warnings());
    Ok(Full {
        source,
        reader,
        access,
        digest: digest_before,
        view,
        superblock_source: volume.sb.superblock_source,
        limited: volume.orphan_scan_limited,
    })
}

fn coverage(found: &Full) -> Value {
    let not_examined: Vec<&str> = if found.limited {
        vec!["segments_beyond_orphan_scan_limit"]
    } else {
        Vec::new()
    };
    json!({
        "scan_kind": "full",
        "filesystem": "f2fs",
        "journal": true,
        "examined": ["source_hash", "checkpoints", "nat", "sit", "ssa", "orphan_nodes"],
        "not_examined": not_examined,
        "complete": !found.limited,
        "resumed": false,
        "limits": found.view.limits,
        "limits_reached": [],
        "source_access": found.access,
        "source_state": found.source.state(),
        "superblock_source": found.superblock_source,
    })
}

/// Targeted fast `scan --only` / `filter --only` on F2FS (skips source hash and orphan sweep).
pub(crate) fn targeted_scan(
    opts: &Scan,
    output: Output,
    list: bool,
    (source, mut reader): (Source, BlockReader),
) -> Result<()> {
    let selectors = crate::forensics::validate_scan_options(opts)?;
    let access = source.access()?;
    let progress = Progress::new(output.agent);
    let sentinel = watch(&source, &mut reader)?;
    let volume = Volume::open_with_options(&mut reader, &progress, false)?;
    sentinel.check(&mut reader)?;
    let mut rows = volume.candidates_filtered(&mut reader, &progress, &opts.only)?;
    sentinel.check(&mut reader)?;
    let mut warnings = volume.warnings.clone();
    warnings.extend(source.warnings());
    mark_read_errors(&reader, &mut rows, &mut warnings);
    rows.retain(|c| catalog::selected(opts, c));
    crate::forensics::apply_post_selectors(opts, &selectors, &mut rows);
    crate::forensics::apply_content_selectors(
        opts,
        &selectors,
        &mut rows,
        &mut F2fsFiles {
            volume: &volume,
            reader: &mut reader,
        },
    )?;
    recover::push_no_match(&rows, &mut warnings);
    let dirty = warnings.iter().any(|w| w.starts_with("F2FS_VOLUME_DIRTY"));
    recover::report_targeted(
        opts,
        output,
        list,
        "f2fs",
        dirty,
        0,
        access.as_str(),
        source.state(),
        volume.sb.superblock_source,
        &["checkpoints", "nat", "sit"],
        rows,
        warnings,
    )
}

/// `scan --full` and `filter` on an F2FS volume.
pub(crate) fn scan(
    opts: &Scan,
    output: Output,
    list: bool,
    opened: (Source, BlockReader),
) -> Result<()> {
    let selectors = crate::forensics::validate_scan_options(opts)?;
    let progress = Progress::new(output.agent);
    let mut found = inventory(opts, list, &progress, opened)?;
    crate::forensics::apply_post_selectors(opts, &selectors, &mut found.view.rows);
    if crate::forensics::needs_content_scan(opts) || crate::forensics::needs_yara_filter(opts) {
        let volume = Volume::open(&mut found.reader, &progress)?;
        crate::forensics::apply_content_selectors(
            opts,
            &selectors,
            &mut found.view.rows,
            &mut F2fsFiles {
                volume: &volume,
                reader: &mut found.reader,
            },
        )?;
    }
    let count = |status: &str| {
        found
            .view
            .rows
            .iter()
            .filter(|c| c.event.status == status)
            .count()
    };
    let verified = count("VERIFIED");
    let partial = count("PARTIAL");
    let (live_count, deleted, prev) = recover::split_kinds(&found.view.rows);
    let cover = coverage(&found);
    let merge = |report: &mut Value| {
        if let (Some(r), Value::Object(extra)) = (report.as_object_mut(), cover.clone()) {
            r.extend(extra);
        }
    };
    if list {
        found.view.rows.sort_by(|a, b| {
            (&a.event.path, &a.content_sha256).cmp(&(&b.event.path, &b.content_sha256))
        });
        let mut report = json!({
            "metadata_view": if found.view.dirty { "dirty" } else { "clean" },
            "live_files": live_count,
            "deleted_files": deleted,
            "previous_versions": prev,
            "files": found.view.rows,
            "warnings": found.view.warnings,
            "source_sha256": found.digest,
        });
        merge(&mut report);
        crate::forensics::attach_yara_summary(opts, &mut report, &found.view.rows);
        return output.report(&report);
    }
    if opts.json || output.agent {
        let mut report = json!({
            "metadata_view": if found.view.dirty { "dirty" } else { "clean" },
            "source_sha256": found.digest,
            "candidates": found.view.rows.len(),
            "verified": verified,
            "partial": partial,
            "live_files": live_count,
            "deleted_files": deleted,
            "previous_versions": prev,
            "inferred_from_free_space": found.view.rows.iter().filter(|c| c.event.evidence.engine == crate::fs_ext::history::Engine::Orphan).count(),
            "needs_recovery": found.view.dirty,
            "replayed_blocks": 0,
            "warnings": found.view.warnings,
        });
        merge(&mut report);
        crate::forensics::attach_yara_summary(opts, &mut report, &found.view.rows);
        return output.report(&report);
    }
    for w in &found.view.warnings {
        eprintln!("Warning: {w}");
    }
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "Full scan of an f2fs volume: {} candidates (live: {live_count}, deleted: {deleted}, previous: {prev}; {verified} verified, {partial} partial), in {}",
        found.view.rows.len(),
        opts.catalog.display()
    )?;
    if found.limited {
        writeln!(out, "Not examined: segments_beyond_orphan_scan_limit")?;
    }
    Ok(())
}

/// `dump` on an F2FS volume using the shared staging/publish pipeline.
pub(crate) fn export(
    opts: &Dump,
    picked: Option<&BTreeSet<Pick>>,
    progress: &Progress,
    planned: impl FnOnce(&export::Plan<'_>) -> Result<()>,
    opened: (Source, BlockReader),
    destination: Destination,
) -> Result<Option<Exported>> {
    let wanted = |c: &Candidate| picked.is_none_or(|p| p.contains(&Pick::of(c)));
    let selectors = crate::forensics::validate_scan_options(&opts.scan)?;
    if opts.scan.is_targeted() {
        let (source, mut reader) = opened;
        source.access()?;
        let sentinel = watch(&source, &mut reader)?;
        let volume = Volume::open_with_options(&mut reader, progress, false)?;
        sentinel.check(&mut reader)?;
        let mut rows = volume.candidates_filtered(&mut reader, progress, &opts.scan.only)?;
        let mut warnings = volume.warnings.clone();
        warnings.extend(source.warnings());
        mark_read_errors(&reader, &mut rows, &mut warnings);
        rows.retain(|c| catalog::selected(&opts.scan, c) && wanted(c));
        crate::forensics::apply_post_selectors(&opts.scan, &selectors, &mut rows);
        crate::forensics::apply_content_selectors(
            &opts.scan,
            &selectors,
            &mut rows,
            &mut F2fsFiles {
                volume: &volume,
                reader: &mut reader,
            },
        )?;
        recover::push_no_match(&rows, &mut warnings);
        let plan = destination.plan(opts, &mut rows.iter(), &warnings, 0)?;
        if opts.dry_run {
            return planned(&plan).map(|()| None);
        }
        if let Some(picked) = picked {
            let present: BTreeSet<_> = rows.iter().map(Pick::of).collect();
            if present != *picked {
                return Err(Error::Invalid(
                    "a marked file is missing from the targeted scan. Scan the source again".into(),
                ));
            }
        }
        let size_bytes = plan.size_bytes;
        let dirty = warnings.iter().any(|w| w.starts_with("F2FS_VOLUME_DIRTY"));
        let view = Snapshot {
            rows,
            replayed: 0,
            dirty,
            warnings,
            limits: opts.scan.limits(None),
        };
        let staged = recover::stage(
            opts,
            &destination,
            &source,
            Written {
                digest: None,
                view,
                size_bytes,
                limits_reached: Vec::new(),
            },
            progress,
            &mut F2fsFiles {
                volume: &volume,
                reader: &mut reader,
            },
        )?;
        return recover::publish_with_check(
            staged,
            &destination,
            &source,
            &mut reader,
            Some(&sentinel),
            progress,
        );
    }
    let catalog_existed = opts.scan.catalog.try_exists()?;
    let found = inventory(&opts.scan, opts.dry_run, progress, opened)?;
    let Full {
        source,
        mut reader,
        digest,
        mut view,
        ..
    } = found;
    crate::forensics::apply_post_selectors(&opts.scan, &selectors, &mut view.rows);
    let volume = if crate::forensics::needs_content_scan(&opts.scan) || !opts.dry_run {
        Some(Volume::open(&mut reader, progress)?)
    } else {
        None
    };
    if let Some(ref vol) = volume {
        crate::forensics::apply_content_selectors(
            &opts.scan,
            &selectors,
            &mut view.rows,
            &mut F2fsFiles {
                volume: vol,
                reader: &mut reader,
            },
        )?;
    }
    let catalog_bytes = if opts.dry_run && !catalog_existed {
        catalog::estimated_bytes(&empty_history(&view.warnings), &view.rows)?
    } else {
        0
    };
    let plan = destination.plan(
        opts,
        &mut view.rows.iter().filter(|c| wanted(c)),
        &view.warnings,
        catalog_bytes,
    )?;
    let limits_reached = view.announce_limits();
    if opts.dry_run {
        return planned(&plan).map(|()| None);
    }
    let size_bytes = plan.size_bytes;
    let files = plan.files;
    if let Some(picked) = picked {
        view.rows.retain(wanted);
        let present: BTreeSet<_> = view.rows.iter().map(Pick::of).collect();
        if present != *picked {
            return Err(Error::Invalid(
                "a marked file is missing from the catalog. Scan the source again".into(),
            ));
        }
    }
    if opts.target_kind != TargetKind::Directory && opts.archive.is_none() {
        eprintln!(
            "Writing {files} files to {} in a {size_bytes}-byte filesystem",
            destination.path.display()
        );
    }
    let volume = volume.expect("opened when not dry_run");
    let staged = recover::stage(
        opts,
        &destination,
        &source,
        Written {
            digest: Some(digest),
            view,
            size_bytes,
            limits_reached,
        },
        progress,
        &mut F2fsFiles {
            volume: &volume,
            reader: &mut reader,
        },
    )?;
    recover::publish(staged, &destination, &source, &mut reader, progress)
}

/// `inspect` on an F2FS volume (including `--live-tree` with MACB timestamps and SHA-256).
pub(crate) fn inspect(
    opts: &Inspect,
    output: Output,
    (src, mut reader): (Source, BlockReader),
) -> Result<()> {
    let access = src.access()?;
    let progress = Progress::new(output.agent);
    let volume = Volume::open(&mut reader, &progress)?;
    let mut warnings = volume.warnings.clone();
    warnings.extend(reader.container_warnings().iter().cloned());
    warnings.extend(src.warnings());
    if src.discard == Some(true) {
        warnings.push("DISCARD_SUPPORTED".into());
    }
    if !reader.bad_ranges.is_empty() {
        warnings.push("BAD_RANGES".into());
    }
    let mut report = json!({
        "source_kind": src.kind,
        "mounted": src.mounted(),
        "mounted_rw": src.mounted_rw,
        "source_access": access.as_str(),
        "source_state": src.state(),
        "discard_supported": src.discard,
        "region": src.region().map(|(start, length)| json!({"start": start, "length": length})),
        "warnings": warnings,
        "bad_ranges": reader.bad_ranges,
    });
    if let (Some(r), Value::Object(map)) = (report.as_object_mut(), volume.report()) {
        r.extend(map);
    }
    if opts.live_tree {
        report["live_tree"] = json!(volume.live_tree(&mut reader)?);
    }
    if let Some(fmt) = reader.container_format() {
        report["container"] = json!(fmt);
    }
    if let Some(info) = reader.container_info() {
        report["container_info"] = json!(info);
    }
    if opts.json || output.agent {
        return output.report(&report);
    }
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "{}: f2fs {} volume, {} blocks of {} bytes, cp_ver={} (prev={:?}, sb={})",
        src.kind,
        volume.sb.label.as_deref().unwrap_or("(no label)"),
        volume.sb.block_count,
        volume.sb.block_size,
        volume.cps.current.checkpoint_ver,
        volume.cps.previous.as_ref().map(|c| c.checkpoint_ver),
        volume.sb.superblock_source,
    )?;
    if let Some(entries) = report.get("live_tree").and_then(Value::as_array) {
        for e in entries {
            writeln!(
                out,
                "{}  {}  {}  {}",
                e["kind"].as_str().unwrap_or("-"),
                e["size"].as_u64().unwrap_or(0),
                e["sha256"]
                    .as_str()
                    .or_else(|| e["problem"].as_str())
                    .unwrap_or("-"),
                e["path"].as_str().unwrap_or("-")
            )?;
        }
    }
    for w in &warnings {
        writeln!(out, "Warning: {w}")?;
    }
    Ok(())
}

/// `journal` on an F2FS volume reports dual checkpoint packs and NAT/SIT journal counts.
pub(crate) fn journal(
    output: Output,
    json_out: bool,
    (src, mut reader): (Source, BlockReader),
) -> Result<()> {
    src.access()?;
    let progress = Progress::new(output.agent);
    let volume = Volume::open(&mut reader, &progress)?;
    let mut warnings = volume.warnings.clone();
    warnings.extend(src.warnings());
    let mut transactions = vec![volume.cps.current.summary()];
    if let Some(prev) = &volume.cps.previous {
        transactions.push(prev.summary());
    }
    if json_out || output.agent {
        return output.report(&json!({
            "filesystem": "f2fs",
            "journal": true,
            "checkpoints": transactions.len(),
            "transactions": transactions,
            "warnings": warnings,
        }));
    }
    let mut out = io::stdout().lock();
    for w in &warnings {
        writeln!(out, "Warning: {w}")?;
    }
    for cp in &transactions {
        writeln!(
            out,
            "Checkpoint pack {} blk={} ver={} nat_journal={} sit_journal={} footer_ok={}",
            cp.pack,
            cp.start_blkaddr,
            cp.checkpoint_ver,
            cp.nat_journal_entries,
            cp.sit_journal_entries,
            cp.footer_ok
        )?;
    }
    Ok(())
}

/// `timeline` on an F2FS volume emits deleted/previous-version checkpoint and orphan entries.
pub(crate) fn timeline(
    output: Output,
    fmt: crate::cli::TimelineFormat,
    (src, mut reader): (Source, BlockReader),
) -> Result<()> {
    src.access()?;
    let progress = Progress::new(output.agent);
    let volume = Volume::open(&mut reader, &progress)?;
    let mut rows = volume.candidates(&mut reader, &progress)?;
    rows.retain(|c| !c.event.is_live());
    rows.sort_by_key(|c| (c.event.mtime, c.event.ctime, c.event.path.clone()));
    for w in &volume.warnings {
        output.warning(w)?;
    }
    if output.agent || fmt == crate::cli::TimelineFormat::Json {
        let events: Vec<Event> = rows.into_iter().map(|c| c.event).collect();
        return output.report(&events);
    }
    let mut out = io::stdout().lock();
    match fmt {
        crate::cli::TimelineFormat::Csv => {
            let events: Vec<Event> = rows.into_iter().map(|c| c.event).collect();
            crate::forensics::bodyfile::write_csv(&mut out, &events)?;
        }
        crate::cli::TimelineFormat::Bodyfile => {
            let bf: Vec<_> = rows
                .iter()
                .map(|c| (c.event.clone(), c.content_md5.as_deref()))
                .collect();
            crate::forensics::bodyfile::write_bodyfile(&mut out, &bf)?;
        }
        crate::cli::TimelineFormat::Text => {
            let events: Vec<Event> = rows.into_iter().map(|c| c.event).collect();
            crate::forensics::bodyfile::write_text(&mut out, &events)?;
        }
        crate::cli::TimelineFormat::Json => unreachable!(),
    }
    Ok(())
}

/// Opened metadata returned to the TUI target screen.
pub(crate) fn opened(source: &Source, reader: &mut BlockReader) -> Result<(u32, Vec<String>)> {
    source.access()?;
    let silent = Progress::monitored(std::sync::Arc::default());
    let volume = Volume::open(reader, &silent)?;
    Ok((volume.sb.block_size, volume.warnings))
}

/// Stream one recovered F2FS file for TUI preview.
pub(crate) fn stream(
    reader: &mut BlockReader,
    event: Event,
    out: &mut dyn Write,
    progress: &Progress,
) -> Result<String> {
    let volume = Volume::open(reader, progress)?;
    Ok(volume.stream(reader, event, out)?.content_sha256)
}
