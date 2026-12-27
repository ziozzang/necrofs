//! The commands, the screen and the agent reach FAT and exFAT volumes through here.
//!
//! The shapes of the reports follow the Ext ones key for key, so a reader of the JSON or
//! of the catalog needs no second format. What differs is said in the report itself:
//! `filesystem` names the format, `journal` is false, and nothing is ever VERIFIED.
use super::{Kind, Media, Volume, probe};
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

/// Bytes watched for changes while a volume is read: the boot sector, FSInfo, the first
/// FAT entries of FAT12/16/32 and the volume flags of exFAT all lie in the first 64 KiB.
const WATCHED: u64 = 64 << 10;

/// What FAT and exFAT cannot tell, for every report.
pub(crate) const NO_JOURNAL: &str = "NO_JOURNAL FAT and exFAT keep no journal. Deleted files come from surviving directory entries; where their clusters were is recorded only for files of one cluster and for exFAT files stored in one piece, and assumed otherwise. No file is reported as VERIFIED.";

/// Whether the selected range starts with a FAT or exFAT boot sector, or a backup of one.
pub(crate) fn kind(reader: &BlockReader) -> Option<Kind> {
    let mut first = [0u8; 512];
    if reader.read_shared(0, &mut first).is_ok()
        && let Some((kind, _)) = probe(&first)
    {
        return Some(kind);
    }
    // Prefer checksum-verified exFAT backup boot regions and valid FAT32 backup boot sectors.
    if let Some((kind, _)) =
        super::probe_backup_at(reader.length, |at, buf| reader.read_shared(at, buf).ok())
    {
        return Some(kind);
    }
    // Fall back to a syntactically valid exFAT backup boot sector so boot::open can report
    // EXFAT_BOOT_CHECKSUM_BAD honestly when both regions fail their checksum.
    for shift in 9..=12u32 {
        let at = 12u64 << shift;
        if reader.read_shared(at, &mut first).is_ok()
            && let Some((Kind::Exfat, _)) = probe(&first)
        {
            return Some(Kind::Exfat);
        }
    }
    None
}

/// Whether the commands should read this range with the FAT engine.
pub(crate) fn is_fat(reader: &BlockReader) -> bool {
    kind(reader).is_some()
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

/// Unreadable sectors lower every row, as on Ext.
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

/// The catalog stores journal tables as well; a FAT catalog leaves them empty.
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

/// Read the directories and check every deleted file once, without hashing the source.
pub(crate) fn quick_rows(
    source: &Source,
    reader: &mut BlockReader,
    progress: &Progress,
) -> Result<(Vec<Candidate>, Vec<String>, Kind)> {
    source.access()?;
    progress.attach_reader(reader);
    let sentinel = watch(source, reader)?;
    let volume = Volume::open(reader, progress)?;
    sentinel.check(reader)?;
    let mut rows = volume.candidates(reader, progress)?;
    sentinel.check(reader)?;
    let mut warnings = vec![NO_JOURNAL.to_owned()];
    warnings.extend(volume.warnings.iter().cloned());
    warnings.extend(source.warnings());
    mark_read_errors(reader, &mut rows, &mut warnings);
    Ok((rows, warnings, volume.geometry.kind))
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

/// `scan --quick` on a FAT or exFAT volume.
pub(crate) fn quick_scan(
    opts: &Scan,
    output: Output,
    (source, mut reader): (Source, BlockReader),
) -> Result<()> {
    let selectors = crate::forensics::validate_scan_options(opts)?;
    let access = source.access()?;
    let progress = recover::scan_progress(opts, output);
    let (mut rows, warnings, kind) = quick_rows(&source, &mut reader, &progress)?;
    rows.retain(|c| catalog::selected(opts, c));
    crate::forensics::apply_post_selectors(opts, &selectors, &mut rows);
    if crate::forensics::needs_content_scan(opts) || crate::forensics::needs_yara_filter(opts) {
        let volume = Volume::open(&mut reader, &progress)?;
        crate::forensics::apply_content_selectors(
            opts,
            &selectors,
            &mut rows,
            &mut FatFiles {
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
    let (live_rows, deleted_rows): (Vec<_>, Vec<_>) =
        rows.iter().partition(|c| c.event.kind == "LIVE");
    let live = summary(&live_rows.into_iter().cloned().collect::<Vec<_>>())?;
    let deleted = summary(&deleted_rows.into_iter().cloned().collect::<Vec<_>>())?;
    let conclusion = if deleted.count > 0 {
        "DELETED_ENTRIES_FOUND"
    } else if live.count > 0 {
        "LIVE_FILES_ONLY"
    } else {
        "NO_DELETED_ENTRIES"
    };
    let advice = "A quick scan of FAT or exFAT reads the folders and live/deleted entries without hashing the source or building a catalog. Run a full scan before recovering.";
    let full = full_command(opts);
    if opts.json || output.agent || output.stream {
        let largest: Vec<_> = rows
            .iter()
            .take(5)
            .map(|c| json!({"path":c.event.path, "size_bytes":c.event.size, "status":c.event.status, "kind":c.event.kind, "engine":c.event.evidence.engine, "confidence":c.event.evidence.confidence}))
            .collect();
        let mut report = json!({
            "scan_kind":"quick", "estimate":true, "filesystem":kind.name(), "journal":false,
            "examined":["directory_entries"], "not_examined":["source_hash"], "skipped":["source_hash"],
            "conclusion":conclusion, "advice":advice,
            "next_actions":[{"why":"Hash the source and build the catalog.","command":full}],
            "metadata_view":"clean",
            "source_access":access.as_str(), "source_state":source.state(),
            "needs_recovery":false, "replayed_blocks":0,
            "candidates":rows.len(), "named":live.named + deleted.named, "total_bytes":live.total_bytes + deleted.total_bytes,
            "live_files":live, "deleted_files":deleted, "previous_versions":Summary::default(),
            "latest_deleted_at":null, "largest_files":largest,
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
        "Quick scan of a {} volume: folders and live/deleted entries. Not examined: source_hash. (live: {}, deleted: {})",
        kind.name(),
        live.count,
        deleted.count
    )?;
    let statuses = deleted
        .by_status
        .iter()
        .map(|(s, n)| format!("{n} {s}"))
        .collect::<Vec<_>>()
        .join(", ");
    writeln!(
        out,
        "Deleted files: {} ({} with whole names, {} bytes{}{statuses})",
        deleted.count,
        deleted.named,
        deleted.total_bytes,
        if statuses.is_empty() { "" } else { "; " }
    )?;
    writeln!(out, "No deletion times: FAT and exFAT do not record them.")?;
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

/// A hashed, cataloged inventory of a FAT or exFAT range.
pub(crate) struct Full {
    pub source: Source,
    pub reader: BlockReader,
    pub access: &'static str,
    pub digest: String,
    pub view: Snapshot,
    pub kind: Kind,
    pub boot_source: &'static str,
    /// Whether the folder walk stopped at a bound.
    pub limited: bool,
}

/// Hash the range, reuse a matching catalog or read the volume, and publish a catalog
/// unless `list`. The source must not change between the hashes.
pub(crate) fn inventory(
    opts: &Scan,
    list: bool,
    progress: &Progress,
    (source, mut reader): (Source, BlockReader),
) -> Result<Full> {
    source.guard_catalog(&opts.catalog)?;
    let access = source.access()?.as_str();
    progress.attach_reader(&mut reader);
    let region = region(&reader);
    let sentinel = watch(&source, &mut reader)?;
    let digest_before = recover::digest(&mut reader, progress, None)?;
    sentinel.check(&mut reader)?;
    let kind = self::kind(&reader).ok_or_else(|| Error::Invalid("not a FAT volume".into()))?;
    let existing = opts.catalog.try_exists()?;
    if existing
        && !reader.impaired()
        && let Some(mut view) = catalog::load(opts, &digest_before, region)?
    {
        if progress.is_streaming() || progress.stop_after().is_some() {
            for row in &view.rows {
                progress.emit_candidate(row);
                if progress.should_stop() {
                    break;
                }
            }
            progress.flush_candidates();
        }
        drop(sentinel);
        view.warnings.extend(source.warnings());
        return Ok(Full {
            source,
            reader,
            access,
            digest: digest_before,
            view,
            kind,
            boot_source: "catalog",
            limited: false,
        });
    }
    let volume = Volume::open(&mut reader, progress)?;
    progress.set_block_size(volume.geometry.cluster_bytes);
    sentinel.check(&mut reader)?;
    let mut rows = volume.candidates(&mut reader, progress)?;
    let mut warnings = vec![NO_JOURNAL.to_owned()];
    warnings.extend(volume.warnings.iter().cloned());
    if volume.limited {
        warnings.push("Inference incomplete: folder walk limit".into());
    }
    if !progress.stopped_early() && recover::digest(&mut reader, progress, None)? != digest_before {
        return Err(Error::Invalid("source changed during scan".into()));
    }
    sentinel.check(&mut reader)?;
    mark_read_errors(&reader, &mut rows, &mut warnings);
    let limits = opts.limits(None);
    let mut view = None;
    if !existing && !list {
        source.guard_catalog(&opts.catalog)?;
        let groups = volume.directories as u64;
        let published = catalog::save(
            &opts.catalog,
            &digest_before,
            false,
            &empty_history(&warnings),
            &rows,
            region,
            Coverage {
                groups_total: groups,
                groups_done: groups,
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
        kind,
        boot_source: volume.geometry.boot_source,
        limited: volume.limited,
    })
}

fn coverage(found: &Full) -> Value {
    let not_examined: Vec<&str> = if found.limited {
        vec!["folders_beyond_walk_limit"]
    } else {
        Vec::new()
    };
    json!({"scan_kind":"full","filesystem":found.kind.name(),"journal":false,
        "examined":["source_hash","directory_entries"],
        "not_examined":not_examined,"complete":!found.limited,"resumed":false,
        "limits":found.view.limits,"limits_reached":[],
        "source_access":found.access,"source_state":found.source.state(),
        "superblock_source":found.boot_source})
}

/// Targeted fast `scan --only` / `filter --only` on FAT or exFAT (no full-source hash).
pub(crate) fn targeted_scan(
    opts: &Scan,
    output: Output,
    list: bool,
    (source, mut reader): (Source, BlockReader),
) -> Result<()> {
    let selectors = crate::forensics::validate_scan_options(opts)?;
    let access = source.access()?;
    let progress = recover::scan_progress(opts, output);
    progress.attach_reader(&mut reader);
    let sentinel = watch(&source, &mut reader)?;
    let volume = Volume::open(&mut reader, &progress)?;
    sentinel.check(&mut reader)?;
    let mut rows = volume.candidates_filtered(&mut reader, &progress, &opts.only)?;
    sentinel.check(&mut reader)?;
    let mut warnings = vec![NO_JOURNAL.to_owned()];
    warnings.extend(volume.warnings.iter().cloned());
    warnings.extend(source.warnings());
    mark_read_errors(&reader, &mut rows, &mut warnings);
    rows.retain(|c| catalog::selected(opts, c));
    crate::forensics::apply_post_selectors(opts, &selectors, &mut rows);
    crate::forensics::apply_content_selectors(
        opts,
        &selectors,
        &mut rows,
        &mut FatFiles {
            volume: &volume,
            reader: &mut reader,
        },
    )?;
    recover::push_no_match(&rows, &mut warnings);
    recover::report_targeted(
        opts,
        output,
        list,
        volume.geometry.kind.name(),
        false,
        0,
        access.as_str(),
        source.state(),
        volume.geometry.boot_source,
        &["directory_entries"],
        rows,
        warnings,
    )
}

/// `scan --full` and `filter` on a FAT or exFAT volume.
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
            &mut FatFiles {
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
        "Full scan of a {} volume (no journal): {} candidates (live: {live_count}, deleted: {deleted_count}), {partial} partial, in {}",
        found.kind.name(),
        found.view.rows.len(),
        opts.catalog.display()
    )?;
    if found.limited {
        writeln!(out, "Not examined: folders_beyond_walk_limit")?;
    }
    Ok(())
}

/// Streams rows of a FAT catalog from the volume, for `recover::stage`.
struct FatFiles<'a> {
    volume: &'a Volume,
    reader: &'a mut BlockReader,
}

impl Files for FatFiles<'_> {
    fn stream(&mut self, event: Event, out: &mut dyn Write) -> Result<Candidate> {
        self.volume.stream(self.reader, event, out)
    }
}

/// `dump` on a FAT or exFAT volume: the same staging, checks and manifest as Ext.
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
        let mut warnings = vec![NO_JOURNAL.to_owned()];
        warnings.extend(volume.warnings.iter().cloned());
        warnings.extend(source.warnings());
        mark_read_errors(&reader, &mut rows, &mut warnings);
        rows.retain(|c| catalog::selected(&opts.scan, c) && wanted(c));
        crate::forensics::apply_post_selectors(&opts.scan, &selectors, &mut rows);
        crate::forensics::apply_content_selectors(
            &opts.scan,
            &selectors,
            &mut rows,
            &mut FatFiles {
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
            &mut FatFiles {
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
    let mut reader = found.reader;
    let source = found.source;
    let digest = found.digest;
    let mut view = found.view;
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
            &mut FatFiles {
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
        &mut FatFiles {
            volume: &volume,
            reader: &mut reader,
        },
    )?;
    recover::publish(staged, &destination, &source, &mut reader, progress)
}

/// One live file or folder for `inspect --live-tree`.
#[derive(serde::Serialize)]
struct LiveEntry {
    path: String,
    kind: &'static str,
    size: u64,
    sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    problem: Option<String>,
}

/// `inspect` on a FAT or exFAT volume.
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
                (None, None)
            } else {
                match volume.live_sha256(&mut reader, n)? {
                    Ok(h) => (Some(h), None),
                    Err(code) => (None, Some(code.to_owned())),
                }
            };
            rows.push(LiveEntry {
                path: n.path.clone(),
                kind: if n.directory { "directory" } else { "file" },
                size: n.size,
                sha256,
                problem,
            });
        }
        Some(rows)
    } else {
        None
    };
    let mut warnings = vec![NO_JOURNAL.to_owned()];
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
        "{}: {} {} volume, {} clusters of {} bytes, {} FAT copies ({} entries differ), boot sector: {}",
        src.kind,
        g.kind.name(),
        g.label.as_deref().unwrap_or("(no label)"),
        g.clusters,
        g.cluster_bytes,
        g.fat_copies,
        report["fat_copies_differing_entries"],
        g.boot_source
    )?;
    writeln!(
        out,
        "Source access: {}, offset {}. No journal.",
        access.as_str(),
        src.region().map_or(0, |(start, _)| start)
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

/// `journal` and `timeline` have nothing to show on FAT and exFAT; they say so.
pub(crate) fn no_journal(output: Output, kind: Kind, events: bool) -> Result<()> {
    output.warning(NO_JOURNAL)?;
    if events {
        return output.report(&json!([]));
    }
    output.report(&json!({"filesystem":kind.name(),"transactions":[],"warnings":[NO_JOURNAL]}))
}

/// What the screen shows when a FAT or exFAT range is chosen: cluster size and warnings.
pub(crate) fn opened(source: &Source, reader: &mut BlockReader) -> Result<(u32, Vec<String>)> {
    source.access()?;
    // The screen is drawn on this terminal: nothing may be printed.
    let silent = Progress::monitored(std::sync::Arc::default());
    let volume = Volume::open(reader, &silent)?;
    let mut warnings = vec![NO_JOURNAL.to_owned()];
    warnings.extend(volume.warnings.iter().cloned());
    Ok((volume.geometry.cluster_bytes, warnings))
}

/// Stream one file of a FAT or exFAT range for the screen's preview.
pub(crate) fn stream(
    reader: &mut BlockReader,
    event: Event,
    out: &mut dyn Write,
    progress: &Progress,
) -> Result<String> {
    let volume = Volume::open(reader, progress)?;
    Ok(volume.stream(reader, event, out)?.content_sha256)
}

impl Volume {
    /// SHA-256 of a live file read through its cluster chain, or the code of the problem
    /// that stopped the chain.
    fn live_sha256(
        &self,
        media: &mut impl Media,
        n: &super::walk::Node,
    ) -> Result<std::result::Result<String, &'static str>> {
        use sha2::{Digest, Sha256};
        let (runs, stop, _) = self.live_runs(n);
        if let Some(stop) = stop {
            return Ok(Err(stop.code()));
        }
        let mut left = n.size;
        let mut hash = Sha256::new();
        let cluster = u64::from(self.geometry.cluster_bytes);
        for (first, count) in runs {
            let Some(at) = self.geometry.cluster_offset(first) else {
                return Ok(Err("FAT_CHAIN_OUT_OF_RANGE"));
            };
            let mut len = (u64::from(count) * cluster).min(left);
            let mut pos = at;
            while len > 0 {
                let step = len.min(4 << 20);
                let bytes = super::read_vec(media, pos, step, 4 << 20)?;
                hash.update(&bytes);
                pos += step;
                len -= step;
                left -= step;
            }
        }
        if left > 0 {
            return Ok(Err("FAT_CHAIN_CUT"));
        }
        Ok(Ok(format!("{:x}", hash.finalize())))
    }
}
