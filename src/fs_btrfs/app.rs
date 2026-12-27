//! Single dispatch door from CLI commands, `--agent`, and the TUI screen into Btrfs.

use super::{SharedReader, layout as L, superblock, volume::Volume};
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

/// True when the selected range contains a Btrfs primary or mirror superblock signature.
pub(crate) fn is_btrfs(reader: &BlockReader) -> bool {
    let mut media = SharedReader(reader);
    superblock::has_any_superblock(&mut media)
}

/// True when offset 64 KiB carries the `_BHRfS_M` magic signature.
pub(crate) fn has_primary_magic(reader: &BlockReader) -> bool {
    let mut media = SharedReader(reader);
    superblock::has_primary_magic(&mut media)
}

fn watch<'a>(source: &'a Source, reader: &mut BlockReader) -> Result<Sentinel<'a>> {
    let off = if reader.length >= L::SB_PRIMARY_OFF + L::SB_SIZE as u64 {
        L::SB_PRIMARY_OFF
    } else {
        0
    };
    let len =
        usize::try_from((L::SB_SIZE as u64).min(reader.length.saturating_sub(off))).unwrap_or(0);
    Sentinel::watch(source, reader, off, len)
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

/// Read Btrfs subvolumes, snapshots, and orphan leaves without hashing the whole image.
pub(crate) fn quick_rows(
    source: &Source,
    reader: &mut BlockReader,
    progress: &Progress,
) -> Result<(Vec<Candidate>, Vec<String>)> {
    source.access()?;
    let sentinel = watch(source, reader)?;
    let vol = Volume::open(reader, progress)?;
    sentinel.check(reader)?;
    let mut rows = vol.candidates_filtered(reader, progress, &[])?;
    sentinel.check(reader)?;
    let mut warnings = vol.warnings.clone();
    warnings.extend(source.warnings());
    mark_read_errors(reader, &mut rows, &mut warnings);
    Ok((rows, warnings))
}

/// Read only live/snapshot files matching `only`, skipping source hash and orphan leaf sweep.
pub(crate) fn targeted_rows(
    source: &Source,
    reader: &mut BlockReader,
    only: &[String],
    progress: &Progress,
) -> Result<(Vec<Candidate>, Vec<String>)> {
    source.access()?;
    let sentinel = watch(source, reader)?;
    let vol = Volume::open_with_options(reader, progress, false)?;
    sentinel.check(reader)?;
    let mut rows = vol.candidates_filtered(reader, progress, only)?;
    sentinel.check(reader)?;
    let mut warnings = vol.warnings.clone();
    warnings.extend(source.warnings());
    mark_read_errors(reader, &mut rows, &mut warnings);
    recover::push_no_match(&rows, &mut warnings);
    Ok((rows, warnings))
}

/// `scan --quick` on a Btrfs volume.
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
        let vol = Volume::open(&mut reader, &progress)?;
        crate::forensics::apply_content_selectors(
            opts,
            &selectors,
            &mut rows,
            &mut BtrfsFiles {
                volume: &vol,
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
    let advice = "A quick scan of Btrfs reads subvolumes, snapshots, and leftover CoW leaf nodes without hashing the source or writing a catalog. Run a full scan before recovering.";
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
                    "confidence": c.event.evidence.confidence
                })
            })
            .collect();
        return output.report(&json!({
            "scan_kind": "quick",
            "estimate": true,
            "filesystem": "btrfs",
            "journal": false,
            "examined": ["chunk_tree", "root_tree", "snapshots", "orphan_leaves"],
            "not_examined": ["source_hash"],
            "skipped": ["source_hash"],
            "conclusion": conclusion,
            "advice": advice,
            "next_actions": [{"why": "Hash the source and build the catalog.", "command": full}],
            "metadata_view": "clean",
            "source_access": access.as_str(),
            "source_state": source.state(),
            "needs_recovery": false,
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
        "Quick scan of a btrfs volume. Not examined: source_hash. (live: {}, deleted: {}, previous: {})",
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

/// A hashed, cataloged inventory of a Btrfs range.
pub(crate) struct Full {
    pub source: Source,
    pub reader: BlockReader,
    pub access: &'static str,
    pub digest: String,
    pub view: Snapshot,
    pub superblock_source: &'static str,
    pub limited: bool,
}

/// Hash the source, reuse a matching catalog or scan Btrfs, and publish a catalog unless `list`.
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
    let vol = Volume::open(&mut reader, progress)?;
    let sb_source = vol.sb.source_name;
    let limited = vol.orphan_scan_limited;
    let groups = vol.subvolumes.len() as u64;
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

    let mut rows = vol.candidates_filtered(&mut reader, progress, &[])?;
    let mut warnings = vol.warnings.clone();
    if limited {
        warnings.push("Inference incomplete: Btrfs orphan scan limit".into());
    }
    if recover::digest(&mut reader, progress, None)? != digest_before {
        return Err(Error::Invalid("source changed during scan".into()));
    }
    sentinel.check(&mut reader)?;
    mark_read_errors(&reader, &mut rows, &mut warnings);
    let limits = opts.limits(None);
    let mut view = None;
    if !existing && !list {
        source.guard_catalog(&opts.catalog)?;
        let published = catalog::save(
            &opts.catalog,
            &digest_before,
            false,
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
                dirty: false,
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
        superblock_source: sb_source,
        limited,
    })
}

fn coverage(found: &Full) -> Value {
    let not_examined: Vec<&str> = if found.limited {
        vec!["nodes_beyond_scan_limit"]
    } else {
        Vec::new()
    };
    json!({
        "scan_kind": "full",
        "filesystem": "btrfs",
        "journal": false,
        "examined": ["source_hash", "chunk_tree", "root_tree", "snapshots", "orphan_leaves"],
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

/// Targeted fast `scan --only` / `filter --only` on Btrfs (skips source hash and orphan sweep).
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
    let vol = Volume::open_with_options(&mut reader, &progress, false)?;
    sentinel.check(&mut reader)?;
    let mut rows = vol.candidates_filtered(&mut reader, &progress, &opts.only)?;
    sentinel.check(&mut reader)?;
    let mut warnings = vol.warnings.clone();
    warnings.extend(source.warnings());
    mark_read_errors(&reader, &mut rows, &mut warnings);
    rows.retain(|c| catalog::selected(opts, c));
    crate::forensics::apply_post_selectors(opts, &selectors, &mut rows);
    crate::forensics::apply_content_selectors(
        opts,
        &selectors,
        &mut rows,
        &mut BtrfsFiles {
            volume: &vol,
            reader: &mut reader,
        },
    )?;
    recover::push_no_match(&rows, &mut warnings);
    recover::report_targeted(
        opts,
        output,
        list,
        "btrfs",
        false,
        0,
        access.as_str(),
        source.state(),
        vol.sb.source_name,
        &["chunk_tree", "root_tree", "snapshots"],
        rows,
        warnings,
    )
}

/// `scan --full` and `filter` on a Btrfs volume.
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
        let vol = Volume::open(&mut found.reader, &progress)?;
        crate::forensics::apply_content_selectors(
            opts,
            &selectors,
            &mut found.view.rows,
            &mut BtrfsFiles {
                volume: &vol,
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
            "metadata_view": "clean",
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
            "metadata_view": "clean",
            "source_sha256": found.digest,
            "candidates": found.view.rows.len(),
            "verified": verified,
            "partial": partial,
            "live_files": live_count,
            "deleted_files": deleted,
            "previous_versions": prev,
            "inferred_from_free_space": found.view.rows.iter().filter(|c| c.event.evidence.engine == crate::fs_ext::history::Engine::Orphan).count(),
            "needs_recovery": false,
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
        "Full scan of a btrfs volume: {} candidates (live: {live_count}, deleted: {deleted}, previous: {prev}; {verified} verified, {partial} partial), in {}",
        found.view.rows.len(),
        opts.catalog.display()
    )?;
    if found.limited {
        writeln!(out, "Not examined: nodes_beyond_scan_limit")?;
    }
    Ok(())
}

struct BtrfsFiles<'a> {
    volume: &'a Volume,
    reader: &'a mut BlockReader,
}

impl Files for BtrfsFiles<'_> {
    fn stream(&mut self, event: Event, out: &mut dyn Write) -> Result<Candidate> {
        self.volume.stream(self.reader, event, out)
    }
}

/// `dump` on a Btrfs volume using the shared staging/publish pipeline.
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
        let vol = Volume::open_with_options(&mut reader, progress, false)?;
        sentinel.check(&mut reader)?;
        let mut rows = vol.candidates_filtered(&mut reader, progress, &opts.scan.only)?;
        let mut warnings = vol.warnings.clone();
        warnings.extend(source.warnings());
        mark_read_errors(&reader, &mut rows, &mut warnings);
        rows.retain(|c| catalog::selected(&opts.scan, c) && wanted(c));
        crate::forensics::apply_post_selectors(&opts.scan, &selectors, &mut rows);
        crate::forensics::apply_content_selectors(
            &opts.scan,
            &selectors,
            &mut rows,
            &mut BtrfsFiles {
                volume: &vol,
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
        let view = Snapshot {
            rows,
            replayed: 0,
            dirty: false,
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
            &mut BtrfsFiles {
                volume: &vol,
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
    let vol = if crate::forensics::needs_content_scan(&opts.scan) || !opts.dry_run {
        Some(Volume::open(&mut reader, progress)?)
    } else {
        None
    };
    if let Some(ref opened_vol) = vol {
        crate::forensics::apply_content_selectors(
            &opts.scan,
            &selectors,
            &mut view.rows,
            &mut BtrfsFiles {
                volume: opened_vol,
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
    let vol = vol.expect("opened when not dry_run");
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
        &mut BtrfsFiles {
            volume: &vol,
            reader: &mut reader,
        },
    )?;
    recover::publish(staged, &destination, &source, &mut reader, progress)
}

/// `inspect` on a Btrfs volume (including `--live-tree`).
pub(crate) fn inspect(
    opts: &Inspect,
    output: Output,
    (src, mut reader): (Source, BlockReader),
) -> Result<()> {
    let access = src.access()?;
    let progress = Progress::new(output.agent);
    let vol = Volume::open(&mut reader, &progress)?;
    let mut warnings = vol.warnings.clone();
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
    if let (Some(r), Value::Object(map)) = (report.as_object_mut(), vol.report()) {
        r.extend(map);
    }
    if opts.live_tree {
        report["live_tree"] = json!(vol.live_tree(&mut reader)?);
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
        "{}: btrfs {} ({}, gen {}, sector {} B, node {} B, csum {}, {} subvolume(s))",
        src.kind,
        vol.sb.label.as_deref().unwrap_or("(no label)"),
        vol.sb.uuid,
        vol.sb.generation,
        vol.sb.sectorsize,
        vol.sb.nodesize,
        vol.sb.csum_algo,
        vol.subvolumes.len(),
    )?;
    for sv in &vol.subvolumes {
        writeln!(
            out,
            "  subvolume '{}' (id {}) snapshot={} readonly={} live_files={}",
            sv.name, sv.id, sv.is_snapshot, sv.is_readonly, sv.live_files
        )?;
    }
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

/// `journal` on Btrfs honestly explains that Btrfs uses copy-on-write generations and snapshots.
pub(crate) fn journal(
    output: Output,
    json_mode: bool,
    (src, mut reader): (Source, BlockReader),
) -> Result<()> {
    src.access()?;
    let progress = Progress::new(output.agent);
    let vol = Volume::open(&mut reader, &progress)?;
    let mut warnings = vec![
        "NO_JOURNAL Btrfs has no Ext/HFS+-style journal; it records history via copy-on-write generations and snapshots."
            .to_owned(),
    ];
    warnings.extend(vol.warnings.iter().cloned());
    let transactions: Vec<Value> = vol
        .subvolumes
        .iter()
        .map(|sv| {
            json!({
                "seq": sv.generation,
                "subvolume_id": sv.id,
                "name": sv.name,
                "committed": true,
                "kind": if sv.is_snapshot { "snapshot" } else { "subvolume" },
            })
        })
        .collect();
    if json_mode || output.agent {
        return output.report(&json!({
            "filesystem": "btrfs",
            "journal": false,
            "generation": vol.sb.generation,
            "subvolumes": vol.subvolumes.len(),
            "transactions": transactions,
            "warnings": warnings,
        }));
    }
    let mut out = io::stdout().lock();
    for w in &warnings {
        writeln!(out, "Warning: {w}")?;
    }
    for sv in &vol.subvolumes {
        writeln!(
            out,
            "{} '{}' id={} gen={}",
            if sv.is_snapshot {
                "Snapshot"
            } else {
                "Subvolume"
            },
            sv.name,
            sv.id,
            sv.generation
        )?;
    }
    Ok(())
}

/// `timeline` on Btrfs emits snapshot and orphan-leaf deleted candidates with full MACB timestamps.
pub(crate) fn timeline(
    output: Output,
    fmt: crate::cli::TimelineFormat,
    (src, mut reader): (Source, BlockReader),
) -> Result<()> {
    src.access()?;
    let progress = Progress::new(output.agent);
    let vol = Volume::open(&mut reader, &progress)?;
    let mut rows = vol.candidates_filtered(&mut reader, &progress, &[])?;
    rows.retain(|c| !c.event.is_live());
    for w in &vol.warnings {
        output.warning(w)?;
    }
    if output.agent || fmt == crate::cli::TimelineFormat::Json {
        let events: Vec<_> = rows.into_iter().map(|c| c.event).collect();
        return output.report(&events);
    }
    let mut out = io::stdout().lock();
    match fmt {
        crate::cli::TimelineFormat::Csv => {
            let events: Vec<_> = rows.into_iter().map(|c| c.event).collect();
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
            let events: Vec<_> = rows.into_iter().map(|c| c.event).collect();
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
    let vol = Volume::open(reader, &silent)?;
    Ok((vol.sb.sectorsize, vol.warnings))
}

/// Stream one recovered file for the TUI preview pane.
pub(crate) fn stream(
    reader: &mut BlockReader,
    event: Event,
    out: &mut dyn Write,
    progress: &Progress,
) -> Result<String> {
    let vol = Volume::open(reader, progress)?;
    Ok(vol.stream(reader, event, out)?.content_sha256)
}
