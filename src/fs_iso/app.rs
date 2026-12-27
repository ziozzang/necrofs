//! Shared CLI/API/TUI dispatch door for ISO 9660 and UDF optical volumes.

use super::{LiveEntry, iso9660::IsoVolume, probe_iso_at, probe_udf_at, udf::UdfVolume};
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OpticalKind {
    Iso9660,
    Udf,
}

impl OpticalKind {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Iso9660 => "iso9660",
            Self::Udf => "udf",
        }
    }
}

/// Detect UDF (checked first for hybrid ISO/UDF discs) or ISO 9660.
pub(crate) fn kind(reader: &BlockReader) -> Option<OpticalKind> {
    if probe_udf_at(reader.length, |at, buf| reader.read_shared(at, buf).ok()).is_some() {
        return Some(OpticalKind::Udf);
    }
    if probe_iso_at(reader.length, |at, buf| reader.read_shared(at, buf).ok()).is_some() {
        return Some(OpticalKind::Iso9660);
    }
    None
}

enum OpticalVol {
    Iso(IsoVolume),
    Udf(UdfVolume),
}

impl OpticalVol {
    fn open(kind: OpticalKind, reader: &mut BlockReader, progress: &Progress) -> Result<Self> {
        match kind {
            OpticalKind::Iso9660 => Ok(Self::Iso(IsoVolume::open(reader, progress)?)),
            OpticalKind::Udf => Ok(Self::Udf(UdfVolume::open(reader, progress)?)),
        }
    }

    fn block_size(&self) -> u32 {
        match self {
            Self::Iso(v) => v.block_size,
            Self::Udf(v) => v.block_size,
        }
    }

    fn warnings(&self) -> &[String] {
        match self {
            Self::Iso(v) => &v.warnings,
            Self::Udf(v) => &v.warnings,
        }
    }

    fn report(&self) -> Value {
        match self {
            Self::Iso(v) => v.report(),
            Self::Udf(v) => v.report(),
        }
    }

    fn candidates_filtered(
        &self,
        reader: &mut BlockReader,
        progress: &Progress,
        only: &[String],
    ) -> Result<Vec<Candidate>> {
        match self {
            Self::Iso(v) => v.candidates_filtered(reader, progress, only),
            Self::Udf(v) => v.candidates_filtered(reader, progress, only),
        }
    }

    fn stream(
        &self,
        reader: &mut BlockReader,
        event: Event,
        out: &mut dyn Write,
    ) -> Result<Candidate> {
        match self {
            Self::Iso(v) => v.stream(reader, event, out),
            Self::Udf(v) => v.stream(reader, event, out),
        }
    }

    fn live_tree(&self, reader: &mut BlockReader) -> Result<Vec<LiveEntry>> {
        match self {
            Self::Iso(v) => v.live_tree(reader),
            Self::Udf(v) => v.live_tree(reader),
        }
    }
}

struct OpticalFiles<'a> {
    vol: &'a OpticalVol,
    reader: &'a mut BlockReader,
}

impl Files for OpticalFiles<'_> {
    fn stream(&mut self, event: Event, out: &mut dyn Write) -> Result<Candidate> {
        self.vol.stream(self.reader, event, out)
    }
}

fn watch<'a>(source: &'a Source, reader: &mut BlockReader) -> Result<Sentinel<'a>> {
    let off = 32768u64.min(reader.length);
    let len = usize::try_from(2048u64.min(reader.length.saturating_sub(off))).unwrap_or(0);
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

pub(crate) fn quick_rows(
    k: OpticalKind,
    source: &Source,
    reader: &mut BlockReader,
    progress: &Progress,
) -> Result<(Vec<Candidate>, Vec<String>)> {
    source.access()?;
    let sentinel = watch(source, reader)?;
    let vol = OpticalVol::open(k, reader, progress)?;
    sentinel.check(reader)?;
    let mut rows = vol.candidates_filtered(reader, progress, &[])?;
    sentinel.check(reader)?;
    let mut warnings = vol.warnings().to_vec();
    warnings.extend(source.warnings());
    mark_read_errors(reader, &mut rows, &mut warnings);
    Ok((rows, warnings))
}

pub(crate) fn targeted_rows(
    k: OpticalKind,
    source: &Source,
    reader: &mut BlockReader,
    only: &[String],
    progress: &Progress,
) -> Result<(Vec<Candidate>, Vec<String>)> {
    source.access()?;
    let sentinel = watch(source, reader)?;
    let vol = OpticalVol::open(k, reader, progress)?;
    sentinel.check(reader)?;
    let mut rows = vol.candidates_filtered(reader, progress, only)?;
    sentinel.check(reader)?;
    let mut warnings = vol.warnings().to_vec();
    warnings.extend(source.warnings());
    mark_read_errors(reader, &mut rows, &mut warnings);
    recover::push_no_match(&rows, &mut warnings);
    Ok((rows, warnings))
}

pub(crate) fn quick_scan(
    k: OpticalKind,
    opts: &Scan,
    output: Output,
    (source, mut reader): (Source, BlockReader),
) -> Result<()> {
    let selectors = crate::forensics::validate_scan_options(opts)?;
    let access = source.access()?;
    let progress = Progress::new(output.agent);
    let (mut rows, warnings) = quick_rows(k, &source, &mut reader, &progress)?;
    rows.retain(|c| catalog::selected(opts, c));
    crate::forensics::apply_post_selectors(opts, &selectors, &mut rows);
    if crate::forensics::needs_content_scan(opts) || crate::forensics::needs_yara_filter(opts) {
        let vol = OpticalVol::open(k, &mut reader, &progress)?;
        crate::forensics::apply_content_selectors(
            opts,
            &selectors,
            &mut rows,
            &mut OpticalFiles {
                vol: &vol,
                reader: &mut reader,
            },
        )?;
    }
    let total_bytes: u64 = rows.iter().map(|c| c.event.size).sum();
    let full = full_command(opts);
    let conclusion = if rows.is_empty() {
        "NO_DELETED_ENTRIES"
    } else {
        "LIVE_FILES_ONLY"
    };
    let advice =
        "Read-only optical volume contains live files only (no journal or deleted entries).";
    if opts.json || output.agent {
        return output.report(&json!({
            "scan_kind": "quick",
            "estimate": true,
            "filesystem": k.name(),
            "journal": false,
            "examined": ["volume_descriptors", "directory_tree"],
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
            "named": rows.len(),
            "total_bytes": total_bytes,
            "live_files": {"count": rows.len(), "named": rows.len(), "total_bytes": total_bytes},
            "deleted_files": {"count": 0, "named": 0, "total_bytes": 0},
            "previous_versions": {"count": 0, "named": 0, "total_bytes": 0},
            "latest_deleted_at": null,
            "largest_files": [],
            "warnings": warnings,
        }));
    }
    for w in &warnings {
        output.warning(w)?;
    }
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "Quick scan of a {} volume: {} live file(s).",
        k.name(),
        rows.len()
    )?;
    Ok(())
}

pub(crate) struct Full {
    pub source: Source,
    pub reader: BlockReader,
    pub access: &'static str,
    pub digest: String,
    pub view: Snapshot,
}

pub(crate) fn inventory(
    k: OpticalKind,
    opts: &Scan,
    list: bool,
    progress: &Progress,
    (source, mut reader): (Source, BlockReader),
) -> Result<Full> {
    source.guard_catalog(&opts.catalog)?;
    let access = source.access()?.as_str();
    let reg = region(&reader);
    let sentinel = watch(&source, &mut reader)?;
    let vol = OpticalVol::open(k, &mut reader, progress)?;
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
        });
    }

    let mut rows = vol.candidates_filtered(&mut reader, progress, &[])?;
    let mut warnings = vol.warnings().to_vec();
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
                groups_total: 1,
                groups_done: 1,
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
    })
}

pub(crate) fn targeted_scan(
    k: OpticalKind,
    opts: &Scan,
    output: Output,
    list: bool,
    (source, mut reader): (Source, BlockReader),
) -> Result<()> {
    let selectors = crate::forensics::validate_scan_options(opts)?;
    let access = source.access()?;
    let progress = Progress::new(output.agent);
    let sentinel = watch(&source, &mut reader)?;
    let vol = OpticalVol::open(k, &mut reader, &progress)?;
    sentinel.check(&mut reader)?;
    let mut rows = vol.candidates_filtered(&mut reader, &progress, &opts.only)?;
    sentinel.check(&mut reader)?;
    let mut warnings = vol.warnings().to_vec();
    warnings.extend(source.warnings());
    mark_read_errors(&reader, &mut rows, &mut warnings);
    rows.retain(|c| catalog::selected(opts, c));
    crate::forensics::apply_post_selectors(opts, &selectors, &mut rows);
    crate::forensics::apply_content_selectors(
        opts,
        &selectors,
        &mut rows,
        &mut OpticalFiles {
            vol: &vol,
            reader: &mut reader,
        },
    )?;
    recover::push_no_match(&rows, &mut warnings);
    recover::report_targeted(
        opts,
        output,
        list,
        k.name(),
        false,
        0,
        access.as_str(),
        source.state(),
        "volume_descriptor",
        &["volume_descriptors", "directory_tree"],
        rows,
        warnings,
    )
}

pub(crate) fn scan(
    k: OpticalKind,
    opts: &Scan,
    output: Output,
    list: bool,
    opened: (Source, BlockReader),
) -> Result<()> {
    let selectors = crate::forensics::validate_scan_options(opts)?;
    let progress = Progress::new(output.agent);
    let mut found = inventory(k, opts, list, &progress, opened)?;
    crate::forensics::apply_post_selectors(opts, &selectors, &mut found.view.rows);
    if crate::forensics::needs_content_scan(opts) || crate::forensics::needs_yara_filter(opts) {
        let vol = OpticalVol::open(k, &mut found.reader, &progress)?;
        crate::forensics::apply_content_selectors(
            opts,
            &selectors,
            &mut found.view.rows,
            &mut OpticalFiles {
                vol: &vol,
                reader: &mut found.reader,
            },
        )?;
    }
    let (live_count, deleted, prev) = recover::split_kinds(&found.view.rows);
    let cover = json!({
        "scan_kind": "full",
        "filesystem": k.name(),
        "journal": false,
        "examined": ["source_hash", "volume_descriptors", "directory_tree"],
        "not_examined": [],
        "complete": true,
        "resumed": false,
        "limits": found.view.limits,
        "limits_reached": [],
        "source_access": found.access,
        "source_state": found.source.state(),
        "superblock_source": "volume_descriptor",
    });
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
            "verified": 0,
            "partial": found.view.rows.iter().filter(|c| c.event.status == "PARTIAL").count(),
            "live_files": live_count,
            "deleted_files": deleted,
            "previous_versions": prev,
            "inferred_from_free_space": 0,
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
        "Full scan of a {} volume: {} live file(s), in {}",
        k.name(),
        live_count,
        opts.catalog.display()
    )?;
    Ok(())
}

pub(crate) fn export(
    k: OpticalKind,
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
        let vol = OpticalVol::open(k, &mut reader, progress)?;
        sentinel.check(&mut reader)?;
        let mut rows = vol.candidates_filtered(&mut reader, progress, &opts.scan.only)?;
        let mut warnings = vol.warnings().to_vec();
        warnings.extend(source.warnings());
        mark_read_errors(&reader, &mut rows, &mut warnings);
        rows.retain(|c| catalog::selected(&opts.scan, c) && wanted(c));
        crate::forensics::apply_post_selectors(&opts.scan, &selectors, &mut rows);
        crate::forensics::apply_content_selectors(
            &opts.scan,
            &selectors,
            &mut rows,
            &mut OpticalFiles {
                vol: &vol,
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
            &mut OpticalFiles {
                vol: &vol,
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
    let found = inventory(k, &opts.scan, opts.dry_run, progress, opened)?;
    let Full {
        source,
        mut reader,
        digest,
        mut view,
        ..
    } = found;
    crate::forensics::apply_post_selectors(&opts.scan, &selectors, &mut view.rows);
    let vol = if crate::forensics::needs_content_scan(&opts.scan) || !opts.dry_run {
        Some(OpticalVol::open(k, &mut reader, progress)?)
    } else {
        None
    };
    if let Some(ref opened_vol) = vol {
        crate::forensics::apply_content_selectors(
            &opts.scan,
            &selectors,
            &mut view.rows,
            &mut OpticalFiles {
                vol: opened_vol,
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
        &mut OpticalFiles {
            vol: &vol,
            reader: &mut reader,
        },
    )?;
    recover::publish(staged, &destination, &source, &mut reader, progress)
}

pub(crate) fn inspect(
    k: OpticalKind,
    opts: &Inspect,
    output: Output,
    (src, mut reader): (Source, BlockReader),
) -> Result<()> {
    let access = src.access()?;
    let progress = Progress::new(output.agent);
    let vol = OpticalVol::open(k, &mut reader, &progress)?;
    let mut warnings = vol.warnings().to_vec();
    warnings.extend(reader.container_warnings().iter().cloned());
    warnings.extend(src.warnings());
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
        "{}: {} volume (block {} B)",
        src.kind,
        k.name(),
        vol.block_size()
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

pub(crate) fn no_journal(k: OpticalKind, output: Output, is_timeline: bool) -> Result<()> {
    let msg = format!(
        "NO_JOURNAL {} is a read-only optical filesystem with no journal or deletion history.",
        k.name()
    );
    if output.agent {
        return output.report(&json!({
            "filesystem": k.name(),
            "journal": false,
            "transactions": [],
            "events": if is_timeline { json!([]) } else { Value::Null },
            "warnings": [msg],
        }));
    }
    output.warning(&msg)?;
    Ok(())
}

pub(crate) fn opened(
    k: OpticalKind,
    source: &Source,
    reader: &mut BlockReader,
) -> Result<(u32, Vec<String>)> {
    source.access()?;
    let silent = Progress::monitored(std::sync::Arc::default());
    let vol = OpticalVol::open(k, reader, &silent)?;
    Ok((vol.block_size(), vol.warnings().to_vec()))
}

pub(crate) fn stream(
    k: OpticalKind,
    reader: &mut BlockReader,
    event: Event,
    out: &mut dyn Write,
    progress: &Progress,
) -> Result<String> {
    let vol = OpticalVol::open(k, reader, progress)?;
    Ok(vol.stream(reader, event, out)?.content_sha256)
}
