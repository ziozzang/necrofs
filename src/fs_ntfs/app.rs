//! Commands, AI agent output, and TUI reach NTFS volumes through here.
//!
//! Mirrors `fs_fat::app`: reuses the exact same JSON report keys, catalog version 15,
//! `recover::stage`, and `recover::publish`, while reporting NTFS-specific evidence (`$MFT`,
//! `$Bitmap`, `$UsnJrnl:$J`, `$LogFile`, resident vs non-resident, ADS, compression, sparse,
//! BitLocker, EFS) honestly.

use super::{ProbeKind, Volume, probe_backup_at, probe_kind};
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

/// Bytes watched for changes while reading an NTFS volume (boot sector + initial metadata).
const WATCHED: u64 = 64 << 10;

/// Note emitted when NTFS metadata lacks full JBD2-equivalent verified transaction history.
pub(crate) const NTFS_NOTICE: &str = "NTFS_EVIDENCE NTFS recovery reads $MFT, $Bitmap, $UsnJrnl:$J, and $LogFile read-only without mounting. Resident MFT records (MFT_RESIDENT) hold bytes inline; corroborated non-resident runs use RECORDED_RUN; uncorroborated runs use HEURISTIC. No NTFS candidate is reported as Ext-style VERIFIED.";

/// True when the selected range starts with a valid NTFS boot sector, a BitLocker header
/// (so we can refuse it explicitly), or a valid NTFS backup boot sector at the volume end.
pub(crate) fn is_ntfs(reader: &BlockReader) -> bool {
    let mut first = [0u8; 512];
    if reader.read_shared(0, &mut first).is_ok()
        && matches!(
            probe_kind(&first),
            Some(ProbeKind::Ntfs | ProbeKind::BitLocker)
        )
    {
        return true;
    }
    probe_backup_at(reader.length, |at, buf| reader.read_shared(at, buf).ok()).is_some()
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

/// Read `$MFT`, `$Bitmap`, `$UsnJrnl:$J`, and `$LogFile` once without hashing the whole volume.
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
    let mut warnings = vec![NTFS_NOTICE.to_owned()];
    warnings.extend(volume.warnings.iter().cloned());
    warnings.extend(source.warnings());
    mark_read_errors(reader, &mut rows, &mut warnings);
    Ok((rows, warnings))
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

/// `scan --quick` on an NTFS volume.
pub(crate) fn quick_scan(
    opts: &Scan,
    output: Output,
    (source, mut reader): (Source, BlockReader),
) -> Result<()> {
    let selectors = crate::forensics::validate_scan_options(opts)?;
    let access = source.access()?;
    let progress = recover::scan_progress(opts, output);
    let (mut rows, warnings) = quick_rows(&source, &mut reader, &progress)?;
    rows.retain(|c| catalog::selected(opts, c));
    crate::forensics::apply_post_selectors(opts, &selectors, &mut rows);
    if crate::forensics::needs_content_scan(opts) || crate::forensics::needs_yara_filter(opts) {
        let volume = Volume::open(&mut reader, &progress)?;
        crate::forensics::apply_content_selectors(
            opts,
            &selectors,
            &mut rows,
            &mut NtfsFiles {
                volume: &volume,
                reader: &mut reader,
            },
        )?;
    }
    let stopped_early =
        progress.stopped_early() || output.stop_after.is_some_and(|n| rows.len() >= n);
    if let Some(n) = output.stop_after {
        rows.truncate(n);
    }
    rows.sort_by(|a, b| {
        b.event
            .size
            .cmp(&a.event.size)
            .then_with(|| a.event.path.cmp(&b.event.path))
    });
    let (live_rows, del_rows): (Vec<_>, Vec<_>) = rows.iter().partition(|c| c.event.kind == "LIVE");
    let live = summary(&live_rows.into_iter().cloned().collect::<Vec<_>>())?;
    let deleted = summary(&del_rows.into_iter().cloned().collect::<Vec<_>>())?;
    let latest = rows
        .iter()
        .filter(|c| c.event.kind != "LIVE")
        .filter_map(|c| c.event.deleted_at.map(u64::from).or(c.event.commit_time))
        .max();
    let conclusion = if deleted.count > 0 {
        "DELETED_ENTRIES_FOUND"
    } else if live.count > 0 {
        "LIVE_FILES_ONLY"
    } else {
        "NO_DELETED_ENTRIES"
    };
    let advice = "A quick scan of NTFS reads $MFT, $Bitmap, $UsnJrnl:$J, and $LogFile without hashing the source or building a catalog. Run a full scan before recovering.";
    let full = full_command(opts);
    if opts.json || output.agent || output.stream {
        let largest: Vec<_> = rows
            .iter()
            .take(5)
            .map(|c| json!({"path":c.event.path, "size_bytes":c.event.size, "status":c.event.status, "kind":c.event.kind, "engine":c.event.evidence.engine, "confidence":c.event.evidence.confidence}))
            .collect();
        let mut report = json!({
            "scan_kind":"quick", "estimate":true, "filesystem":"ntfs", "journal":true,
            "examined":["mft","bitmap","usn_journal","logfile"], "not_examined":["source_hash"], "skipped":["source_hash"],
            "conclusion":conclusion, "advice":advice,
            "next_actions":[{"why":"Hash the source and build the catalog.","command":full}],
            "metadata_view":"clean",
            "source_access":access.as_str(), "source_state":source.state(),
            "needs_recovery":false, "replayed_blocks":0,
            "candidates":rows.len(), "named":live.named + deleted.named, "total_bytes":live.total_bytes + deleted.total_bytes,
            "live_files":live, "deleted_files":deleted, "previous_versions":Summary::default(),
            "latest_deleted_at":latest, "largest_files":largest,
            "warnings":warnings
        });
        if stopped_early || output.stop_after.is_some() {
            report["stopped_early"] = json!(stopped_early);
        }
        return output.report(&report);
    }
    for w in &warnings {
        output.warning(w)?;
    }
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "Quick scan of an ntfs volume: $MFT, $Bitmap, $UsnJrnl:$J, and $LogFile. Not examined: source_hash. (live: {}, deleted: {})",
        live.count, deleted.count
    )?;
    let statuses = deleted
        .by_status
        .iter()
        .map(|(s, n)| format!("{n} {s}"))
        .collect::<Vec<_>>()
        .join(", ");
    writeln!(
        out,
        "Deleted files: {} ({} with reconstructed names, {} bytes{}{statuses})",
        deleted.count,
        deleted.named,
        deleted.total_bytes,
        if statuses.is_empty() { "" } else { "; " }
    )?;
    if !rows.is_empty() {
        writeln!(out, "Largest candidates (up to five):")?;
    }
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

/// A hashed, cataloged inventory of an NTFS range.
pub(crate) struct Full {
    pub source: Source,
    pub reader: BlockReader,
    pub access: &'static str,
    pub digest: String,
    pub view: Snapshot,
    pub boot_source: &'static str,
    pub limited: bool,
    pub has_journal: bool,
}

/// Hash the source, reuse a matching catalog or scan NTFS, and publish the catalog unless `list`.
pub(crate) fn inventory(
    opts: &Scan,
    list: bool,
    progress: &Progress,
    (source, mut reader): (Source, BlockReader),
) -> Result<Full> {
    source.guard_catalog(&opts.catalog)?;
    let access = source.access()?.as_str();
    let region = region(&reader);
    let sentinel = watch(&source, &mut reader)?;
    let digest_before = recover::digest(&mut reader, progress, None)?;
    sentinel.check(&mut reader)?;
    let existing = opts.catalog.try_exists()?;
    if existing
        && !reader.impaired()
        && let Some(mut view) = catalog::load(opts, &digest_before, region)?
    {
        drop(sentinel);
        view.warnings.extend(source.warnings());
        return Ok(Full {
            source,
            reader,
            access,
            digest: digest_before,
            view,
            boot_source: "catalog",
            limited: false,
            has_journal: true,
        });
    }
    let volume = Volume::open(&mut reader, progress)?;
    sentinel.check(&mut reader)?;
    let mut rows = volume.candidates(&mut reader, progress)?;
    let mut warnings = vec![NTFS_NOTICE.to_owned()];
    warnings.extend(volume.warnings.iter().cloned());
    if volume.limited {
        warnings.push("Inference incomplete: NTFS scan limit".into());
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
            region,
            Coverage {
                groups_total: volume.mft_records_total,
                groups_done: volume.mft_records_read,
                resumed: false,
                limits,
            },
        )?;
        if !published && !reader.impaired() {
            view = catalog::load(opts, &digest_before, region)?;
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
        boot_source: volume.geometry.boot_source,
        limited: volume.limited,
        has_journal: volume.logfile.present || volume.usn.present,
    })
}

fn coverage(found: &Full) -> Value {
    let not_examined: Vec<&str> = if found.limited {
        vec!["entries_beyond_scan_limit"]
    } else {
        Vec::new()
    };
    json!({"scan_kind":"full","filesystem":"ntfs","journal":found.has_journal,
        "examined":["source_hash","mft","bitmap","usn_journal","logfile"],
        "not_examined":not_examined,"complete":!found.limited,"resumed":false,
        "limits":found.view.limits,"limits_reached":[],
        "source_access":found.access,"source_state":found.source.state(),
        "superblock_source":found.boot_source})
}

/// Targeted fast `scan --only` / `filter --only` on NTFS (reads `$MFT` + `$UsnJrnl` + `$LogFile`,
/// skips full-source hash).
pub(crate) fn targeted_scan(
    opts: &Scan,
    output: Output,
    list: bool,
    (source, mut reader): (Source, BlockReader),
) -> Result<()> {
    let selectors = crate::forensics::validate_scan_options(opts)?;
    let access = source.access()?;
    let progress = recover::scan_progress(opts, output);
    let sentinel = watch(&source, &mut reader)?;
    let volume = Volume::open(&mut reader, &progress)?;
    sentinel.check(&mut reader)?;
    let mut rows = volume.candidates_filtered(&mut reader, &progress, &opts.only)?;
    sentinel.check(&mut reader)?;
    let mut warnings = vec![NTFS_NOTICE.to_owned()];
    warnings.extend(volume.warnings.iter().cloned());
    warnings.extend(source.warnings());
    mark_read_errors(&reader, &mut rows, &mut warnings);
    rows.retain(|c| catalog::selected(opts, c));
    crate::forensics::apply_post_selectors(opts, &selectors, &mut rows);
    crate::forensics::apply_content_selectors(
        opts,
        &selectors,
        &mut rows,
        &mut NtfsFiles {
            volume: &volume,
            reader: &mut reader,
        },
    )?;
    recover::push_no_match(&rows, &mut warnings);
    recover::report_targeted(
        opts,
        output,
        list,
        "ntfs",
        volume.dirty,
        0,
        access.as_str(),
        source.state(),
        volume.geometry.boot_source,
        &["mft", "usn_journal", "logfile"],
        rows,
        warnings,
    )
}

/// `scan --full` and `filter` on an NTFS volume.
pub(crate) fn scan(
    opts: &Scan,
    output: Output,
    list: bool,
    opened: (Source, BlockReader),
) -> Result<()> {
    let selectors = crate::forensics::validate_scan_options(opts)?;
    let progress = recover::scan_progress(opts, output);
    let mut found = inventory(opts, list, &progress, opened)?;
    crate::forensics::apply_post_selectors(opts, &selectors, &mut found.view.rows);
    if crate::forensics::needs_content_scan(opts) || crate::forensics::needs_yara_filter(opts) {
        let volume = Volume::open(&mut found.reader, &progress)?;
        crate::forensics::apply_content_selectors(
            opts,
            &selectors,
            &mut found.view.rows,
            &mut NtfsFiles {
                volume: &volume,
                reader: &mut found.reader,
            },
        )?;
    }
    let stopped_early = progress.stopped_early()
        || output
            .stop_after
            .is_some_and(|n| found.view.rows.len() >= n);
    if let Some(n) = output.stop_after {
        found.view.rows.truncate(n);
    }
    let count = |status: &str| {
        found
            .view
            .rows
            .iter()
            .filter(|c| c.event.status == status)
            .count()
    };
    let (live_count, deleted_count, prev_count) = recover::split_kinds(&found.view.rows);
    let partial = count("PARTIAL");
    let mut cover = coverage(&found);
    if stopped_early || output.stop_after.is_some() {
        cover["stopped_early"] = json!(stopped_early);
        if stopped_early {
            cover["complete"] = json!(false);
        }
    }
    let merge = |report: &mut Value| {
        if let (Some(r), Value::Object(extra)) = (report.as_object_mut(), cover.clone()) {
            r.extend(extra);
        }
    };
    if list {
        found.view.rows.sort_by(|a, b| {
            (&a.event.path, &a.content_sha256).cmp(&(&b.event.path, &b.content_sha256))
        });
        let mut report = json!({"metadata_view":"clean","live_files":live_count,"deleted_files":deleted_count,"previous_versions":prev_count,"files":found.view.rows,"warnings":found.view.warnings,"source_sha256":found.digest});
        merge(&mut report);
        crate::forensics::attach_yara_summary(opts, &mut report, &found.view.rows);
        return output.report(&report);
    }
    if opts.json || output.agent || output.stream {
        let mut report = json!({"metadata_view":"clean","source_sha256":found.digest,
            "candidates":found.view.rows.len(),"verified":0,"partial":partial,
            "live_files":live_count,"deleted_files":deleted_count,"previous_versions":prev_count,
            "inferred_from_free_space":0,"needs_recovery":false,"replayed_blocks":0,
            "warnings":found.view.warnings});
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
        "Full scan of an ntfs volume: {} candidates (live: {live_count}, deleted: {deleted_count}), {partial} partial, in {}",
        found.view.rows.len(),
        opts.catalog.display()
    )?;
    if found.limited {
        writeln!(out, "Not examined: entries_beyond_scan_limit")?;
    }
    Ok(())
}

struct NtfsFiles<'a> {
    volume: &'a Volume,
    reader: &'a mut BlockReader,
}

impl Files for NtfsFiles<'_> {
    fn stream(&mut self, event: Event, out: &mut dyn Write) -> Result<Candidate> {
        self.volume.stream(self.reader, event, out)
    }
}

/// `dump` on an NTFS volume, reusing `recover::stage` and `recover::publish`.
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
        let volume = Volume::open(&mut reader, progress)?;
        sentinel.check(&mut reader)?;
        let mut rows = volume.candidates_filtered(&mut reader, progress, &opts.scan.only)?;
        let mut warnings = vec![NTFS_NOTICE.to_owned()];
        warnings.extend(volume.warnings.iter().cloned());
        warnings.extend(source.warnings());
        mark_read_errors(&reader, &mut rows, &mut warnings);
        rows.retain(|c| catalog::selected(&opts.scan, c) && wanted(c));
        crate::forensics::apply_post_selectors(&opts.scan, &selectors, &mut rows);
        crate::forensics::apply_content_selectors(
            &opts.scan,
            &selectors,
            &mut rows,
            &mut NtfsFiles {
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
        let view = Snapshot {
            rows,
            replayed: 0,
            dirty: volume.dirty,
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
            &mut NtfsFiles {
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
            &mut NtfsFiles {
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
        &mut NtfsFiles {
            volume: &volume,
            reader: &mut reader,
        },
    )?;
    recover::publish(staged, &destination, &source, &mut reader, progress)
}

#[derive(serde::Serialize)]
struct LiveEntry {
    path: String,
    kind: &'static str,
    size: u64,
    mtime: Option<i64>,
    sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stream: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    compressed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sparse: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    problem: Option<String>,
}

/// `inspect` on an NTFS volume (including `--live-tree` with SHA-256 and ADS support).
pub(crate) fn inspect(
    opts: &Inspect,
    output: Output,
    (src, mut reader): (Source, BlockReader),
) -> Result<()> {
    let access = src.access()?;
    let progress = Progress::new(output.agent);
    let volume = Volume::open(&mut reader, &progress)?;
    let live_tree = if opts.live_tree {
        let mut rows = Vec::new();
        for n in &volume.live {
            let (sha256, problem) = if n.directory {
                if n.encrypted {
                    (None, Some("EFS_ENCRYPTED".to_owned()))
                } else {
                    (None, None)
                }
            } else {
                match volume.live_sha256(&mut reader, n)? {
                    Ok(h) => (Some(h), None),
                    Err(code) => (None, Some(code.to_owned())),
                }
            };
            rows.push(LiveEntry {
                path: n.path.clone(),
                kind: if n.directory {
                    "directory"
                } else if !n.stream_name.is_empty() {
                    "stream"
                } else {
                    "file"
                },
                size: n.size,
                mtime: n.mtime,
                sha256,
                stream: (!n.stream_name.is_empty()).then(|| n.stream_name.clone()),
                compressed: n.compressed.then_some(true),
                sparse: n.sparse.then_some(true),
                problem,
            });
        }
        Some(rows)
    } else {
        None
    };
    let mut warnings = vec![NTFS_NOTICE.to_owned()];
    warnings.extend(volume.warnings.iter().cloned());
    warnings.extend(reader.container_warnings().iter().cloned());
    warnings.extend(src.warnings());
    if src.discard == Some(true) {
        warnings.push("DISCARD_SUPPORTED".into());
    }
    if !reader.bad_ranges.is_empty() {
        warnings.push("BAD_RANGES".into());
    }
    let g = &volume.geometry;
    let mut report = json!({
        "source_kind": src.kind, "mounted": src.mounted(), "mounted_rw": src.mounted_rw,
        "source_access": access.as_str(), "source_state": src.state(),
        "discard_supported": src.discard,
        "region": src.region().map(|(start, length)| json!({"start":start,"length":length})),
        "warnings": warnings, "bad_ranges": reader.bad_ranges,
    });
    if let (Some(r), Value::Object(extra)) = (report.as_object_mut(), volume.report()) {
        r.extend(extra);
    }
    if let Some(rows) = &live_tree {
        report["live_tree"] = json!(rows);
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
        "{}: ntfs {} volume, {} clusters of {} bytes, {} MFT records (boot: {}, mft: {})",
        src.kind,
        volume.label.as_deref().unwrap_or("(no label)"),
        g.total_clusters,
        g.cluster_bytes,
        volume.mft_records_read,
        g.boot_source,
        volume.mft_source,
    )?;
    writeln!(
        out,
        "Source access: {}, offset {}. $LogFile: {}, $UsnJrnl:$J: {} ({} deletes).",
        access.as_str(),
        src.region().map_or(0, |(start, _)| start),
        if volume.logfile.readable {
            "readable"
        } else if volume.logfile.present {
            "present (unreadable)"
        } else {
            "absent"
        },
        if volume.usn.present {
            "present"
        } else {
            "absent"
        },
        volume.usn.delete_records
    )?;
    for row in live_tree.iter().flatten() {
        writeln!(
            out,
            "{}  {}  {}  {}",
            row.kind,
            row.size,
            row.sha256
                .as_deref()
                .or(row.problem.as_deref())
                .unwrap_or("-"),
            row.path
        )?;
    }
    if let Some(Value::Array(ws)) = report.get("warnings") {
        for w in ws {
            writeln!(out, "Warning: {}", w.as_str().unwrap_or_default())?;
        }
    }
    Ok(())
}

/// `journal` on an NTFS volume reports `$LogFile` and `$UsnJrnl:$J` metadata and warnings.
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
    if json_out || output.agent {
        return output.report(&json!({
            "filesystem": "ntfs",
            "logfile": volume.logfile,
            "usn_journal": volume.usn,
            "transactions": [],
            "warnings": warnings,
        }));
    }
    let mut out = io::stdout().lock();
    for w in &warnings {
        writeln!(out, "Warning: {w}")?;
    }
    writeln!(
        out,
        "$LogFile: present={}, restart_pages={}, record_pages={}, fixup_errors={}, current_lsn={:?}, oldest_lsn={:?}, wrapped={}, delete_ops={}",
        volume.logfile.present,
        volume.logfile.restart_pages,
        volume.logfile.record_pages,
        volume.logfile.fixup_errors,
        volume.logfile.current_lsn,
        volume.logfile.oldest_lsn,
        volume.logfile.wrapped,
        volume.logfile.delete_ops,
    )?;
    writeln!(
        out,
        "$UsnJrnl:$J: present={}, records={}, deletes={}, sparse_skipped_bytes={}, truncated={}",
        volume.usn.present,
        volume.usn.records_parsed,
        volume.usn.delete_records,
        volume.usn.sparse_skipped_bytes,
        volume.usn.truncated,
    )?;
    Ok(())
}

/// `timeline` on an NTFS volume emits deletion events corroborated by `$UsnJrnl:$J`.
pub(crate) fn timeline(
    output: Output,
    fmt: crate::cli::TimelineFormat,
    (src, mut reader): (Source, BlockReader),
) -> Result<()> {
    src.access()?;
    let progress = Progress::new(output.agent);
    let volume = Volume::open(&mut reader, &progress)?;
    let mut rows = volume.candidates(&mut reader, &progress)?;
    // Keep only non-live entries with USN deletion timestamps, sorted chronologically.
    rows.retain(|c| !c.event.is_live() && c.event.deleted_at.is_some());
    rows.sort_by_key(|c| (c.event.deleted_at, c.event.path.clone()));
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

/// What the TUI shows when an NTFS range is opened: cluster size and warnings.
pub(crate) fn opened(source: &Source, reader: &mut BlockReader) -> Result<(u32, Vec<String>)> {
    source.access()?;
    let silent = Progress::monitored(std::sync::Arc::default());
    let volume = Volume::open(reader, &silent)?;
    let mut warnings = vec![NTFS_NOTICE.to_owned()];
    warnings.extend(volume.warnings.iter().cloned());
    Ok((volume.geometry.cluster_bytes, warnings))
}

/// Stream one NTFS candidate for TUI preview.
pub(crate) fn stream(
    reader: &mut BlockReader,
    event: Event,
    out: &mut dyn Write,
    progress: &Progress,
) -> Result<String> {
    let volume = Volume::open(reader, progress)?;
    Ok(volume.stream(reader, event, out)?.content_sha256)
}
