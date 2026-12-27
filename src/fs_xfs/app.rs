//! CLI, agent JSON, and TUI dispatch door for Linux XFS volumes (`src/fs_xfs`).

use super::{Volume, probe};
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

/// Bytes watched for concurrent source mutation during XFS reads (primary superblock sector).
const WATCHED: u64 = 64 << 10;

/// Notice emitted honestly describing XFS read-only recovery semantics.
pub(crate) const XFS_NOTICE: &str = "XFS_EVIDENCE XFS recovery reads v4/v5 superblocks, AG headers, B+trees, the circular journal log, and unlinked inode chunks read-only without mounting. Committed journal records passing CRC32C are marked VERIFIED; unlinked inodes without journal records are marked UNVERIFIED (MAPPED_ORPHAN).";

/// True when the selected range starts with a valid XFS superblock (`"XFSB"`) or has a
/// valid secondary AG1 backup superblock.
pub(crate) fn is_xfs(reader: &BlockReader) -> bool {
    let take = usize::try_from(reader.length.min(512)).unwrap_or(0);
    if take < super::layout::SB_MIN_SIZE_V4 {
        return false;
    }
    let mut head = vec![0u8; take];
    if reader.read_shared(0, &mut head).is_ok() && probe(&head).is_some() {
        return true;
    }
    if reader.is_remote() {
        return false;
    }
    super::Superblock::find_backup_at(reader.length, |at, buf| reader.read_shared(at, buf).ok())
        .is_some()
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

/// Read XFS live files, circular journal, and unlinked inodes once without hashing the whole source.
pub(crate) fn quick_rows(
    source: &Source,
    reader: &mut BlockReader,
    _progress: &Progress,
) -> Result<(Vec<Candidate>, Vec<String>)> {
    source.access()?;
    let sentinel = watch(source, reader)?;
    let volume = Volume::open(reader)?;
    sentinel.check(reader)?;
    let mut rows = volume.candidates(reader)?;
    sentinel.check(reader)?;
    let mut warnings = vec![XFS_NOTICE.to_owned()];
    warnings.extend(volume.warnings.iter().cloned());
    warnings.extend(source.warnings());
    mark_read_errors(reader, &mut rows, &mut warnings);
    Ok((rows, warnings))
}

/// Read XFS candidates matching `only` globs/paths without hashing the whole source.
pub(crate) fn targeted_rows(
    source: &Source,
    reader: &mut BlockReader,
    only: &[String],
    _progress: &Progress,
) -> Result<(Vec<Candidate>, Vec<String>)> {
    source.access()?;
    let sentinel = watch(source, reader)?;
    let volume = Volume::open(reader)?;
    sentinel.check(reader)?;
    let mut rows = volume.candidates_filtered(reader, only)?;
    sentinel.check(reader)?;
    let mut warnings = vec![XFS_NOTICE.to_owned()];
    warnings.extend(volume.warnings.iter().cloned());
    warnings.extend(source.warnings());
    mark_read_errors(reader, &mut rows, &mut warnings);
    recover::push_no_match(&rows, &mut warnings);
    Ok((rows, warnings))
}

/// `scan --quick` on an XFS volume.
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
        let volume = Volume::open(&mut reader)?;
        crate::forensics::apply_content_selectors(
            opts,
            &selectors,
            &mut rows,
            &mut XfsFiles {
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
    let advice = "A quick scan of XFS reads AG headers, live directories, the circular journal log, and unlinked inode chunks without hashing the source or building a catalog. Run a full scan before recovering.";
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
            "filesystem": "xfs",
            "journal": true,
            "examined": ["live_tree", "xfs_journal", "unlinked_inodes"],
            "not_examined": ["source_hash"],
            "skipped": ["source_hash"],
            "conclusion": conclusion,
            "advice": advice,
            "next_actions": [{"why": "Hash the source and build the catalog.", "command": full}],
            "metadata_view": "clean",
            "source_access": access.as_str(),
            "source_state": source.state(),
            "needs_recovery": warnings.iter().any(|w| w.starts_with("NEEDS_RECOVERY")),
            "replayed_blocks": 0,
            "candidates": rows.len(),
            "named": live.named + deleted.named,
            "total_bytes": live.total_bytes + deleted.total_bytes,
            "live_files": live,
            "deleted_files": deleted,
            "previous_versions": Summary::default(),
            "latest_deleted_at": latest,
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
        "Quick scan of an xfs volume: live tree, circular journal, and unlinked inodes. Not examined: source_hash. (live: {}, deleted: {})",
        live.count, deleted.count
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

/// A hashed, cataloged inventory of an XFS volume.
pub(crate) struct Full {
    pub source: Source,
    pub reader: BlockReader,
    pub access: &'static str,
    pub digest: String,
    pub view: Snapshot,
    pub superblock_source: &'static str,
    pub has_journal: bool,
}

/// Hash the source, reuse a matching catalog or scan XFS, and publish the catalog unless `list`.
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
            has_journal: true,
        });
    }
    let volume = Volume::open(&mut reader)?;
    sentinel.check(&mut reader)?;
    let mut rows = volume.candidates(&mut reader)?;
    let mut warnings = vec![XFS_NOTICE.to_owned()];
    warnings.extend(volume.warnings.iter().cloned());
    if recover::digest(&mut reader, progress, None)? != digest_before {
        return Err(Error::Invalid("source changed during scan".into()));
    }
    sentinel.check(&mut reader)?;
    mark_read_errors(&reader, &mut rows, &mut warnings);
    let limits = opts.limits(None);
    let dirty = volume.sb.needs_repair();
    let mut view = None;
    if !existing && !list {
        source.guard_catalog(&opts.catalog)?;
        let published = catalog::save(
            &opts.catalog,
            &digest_before,
            dirty,
            &empty_history(&warnings),
            &rows,
            reg,
            Coverage {
                groups_total: u64::from(volume.sb.agcount),
                groups_done: u64::from(volume.sb.agcount),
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
                dirty,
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
        has_journal: volume.journal.summary.present,
    })
}

fn coverage(found: &Full) -> Value {
    json!({
        "scan_kind": "full",
        "filesystem": "xfs",
        "journal": found.has_journal,
        "examined": ["source_hash", "live_tree", "xfs_journal", "unlinked_inodes"],
        "not_examined": [],
        "complete": true,
        "resumed": false,
        "limits": found.view.limits,
        "limits_reached": [],
        "source_access": found.access,
        "source_state": found.source.state(),
        "superblock_source": found.superblock_source,
    })
}

/// Fast targeted `scan --only` / `filter --only` on XFS (skips full-source hash).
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
    let volume = Volume::open(&mut reader)?;
    sentinel.check(&mut reader)?;
    let mut rows = volume.candidates_filtered(&mut reader, &opts.only)?;
    sentinel.check(&mut reader)?;
    let mut warnings = vec![XFS_NOTICE.to_owned()];
    warnings.extend(volume.warnings.iter().cloned());
    warnings.extend(source.warnings());
    mark_read_errors(&reader, &mut rows, &mut warnings);
    rows.retain(|c| catalog::selected(opts, c));
    crate::forensics::apply_post_selectors(opts, &selectors, &mut rows);
    if crate::forensics::needs_content_scan(opts) || crate::forensics::needs_yara_filter(opts) {
        let _ = &progress;
        crate::forensics::apply_content_selectors(
            opts,
            &selectors,
            &mut rows,
            &mut XfsFiles {
                volume: &volume,
                reader: &mut reader,
            },
        )?;
    }
    recover::push_no_match(&rows, &mut warnings);
    recover::report_targeted(
        opts,
        output,
        list,
        "xfs",
        volume.sb.needs_repair(),
        0,
        access.as_str(),
        source.state(),
        volume.sb.superblock_source,
        &["live_tree", "xfs_journal", "unlinked_inodes"],
        rows,
        warnings,
    )
}

/// `scan --full` and `filter` on an XFS volume.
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
        let volume = Volume::open(&mut found.reader)?;
        crate::forensics::apply_content_selectors(
            opts,
            &selectors,
            &mut found.view.rows,
            &mut XfsFiles {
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
    let (live_count, deleted_count, prev_count) = recover::split_kinds(&found.view.rows);
    let verified = count("VERIFIED");
    let partial = count("PARTIAL");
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
            "deleted_files": deleted_count,
            "previous_versions": prev_count,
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
            "deleted_files": deleted_count,
            "previous_versions": prev_count,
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
        "Full scan of an xfs volume: {} candidates (live: {live_count}, deleted: {deleted_count}; {verified} verified, {partial} partial), in {}",
        found.view.rows.len(),
        opts.catalog.display()
    )?;
    Ok(())
}

struct XfsFiles<'a> {
    volume: &'a Volume,
    reader: &'a mut BlockReader,
}

impl Files for XfsFiles<'_> {
    fn stream(&mut self, event: Event, out: &mut dyn Write) -> Result<Candidate> {
        self.volume.stream(self.reader, event, out)
    }
}

/// `dump` on an XFS volume using the shared staging and publish pipeline.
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
        let volume = Volume::open(&mut reader)?;
        sentinel.check(&mut reader)?;
        let mut rows = volume.candidates_filtered(&mut reader, &opts.scan.only)?;
        let mut warnings = vec![XFS_NOTICE.to_owned()];
        warnings.extend(volume.warnings.iter().cloned());
        warnings.extend(source.warnings());
        mark_read_errors(&reader, &mut rows, &mut warnings);
        rows.retain(|c| catalog::selected(&opts.scan, c) && wanted(c));
        crate::forensics::apply_post_selectors(&opts.scan, &selectors, &mut rows);
        if crate::forensics::needs_content_scan(&opts.scan)
            || crate::forensics::needs_yara_filter(&opts.scan)
        {
            crate::forensics::apply_content_selectors(
                &opts.scan,
                &selectors,
                &mut rows,
                &mut XfsFiles {
                    volume: &volume,
                    reader: &mut reader,
                },
            )?;
        }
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
            dirty: volume.sb.needs_repair(),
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
            &mut XfsFiles {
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
        Some(Volume::open(&mut reader)?)
    } else {
        None
    };
    if let Some(ref vol) = volume
        && (crate::forensics::needs_content_scan(&opts.scan)
            || crate::forensics::needs_yara_filter(&opts.scan))
    {
        crate::forensics::apply_content_selectors(
            &opts.scan,
            &selectors,
            &mut view.rows,
            &mut XfsFiles {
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
        &mut XfsFiles {
            volume: &volume,
            reader: &mut reader,
        },
    )?;
    recover::publish(staged, &destination, &source, &mut reader, progress)
}

#[derive(serde::Serialize)]
struct LiveEntry {
    path: String,
    inode: u64,
    kind: &'static str,
    size: u64,
    mode: u16,
    uid: u32,
    gid: u32,
    nlink: u32,
    atime: Option<i64>,
    mtime: Option<i64>,
    ctime: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    crtime: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    xattrs: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    symlink_target: Option<String>,
}

/// `inspect` on an XFS volume (with optional `--live-tree` SHA-256 listing).
pub(crate) fn inspect(
    opts: &Inspect,
    output: Output,
    (src, mut reader): (Source, BlockReader),
) -> Result<()> {
    let access = src.access()?;
    let volume = Volume::open(&mut reader)?;
    let live_tree = if opts.live_tree {
        let mut rows = Vec::with_capacity(volume.live.len());
        for n in &volume.live {
            let sha256 = volume.live_sha256(&mut reader, n);
            rows.push(LiveEntry {
                path: n.path.clone(),
                inode: n.ino,
                kind: n.kind,
                size: n.size,
                mode: n.mode,
                uid: n.uid,
                gid: n.gid,
                nlink: n.nlink,
                atime: n.atime,
                mtime: n.mtime,
                ctime: n.ctime,
                crtime: n.crtime,
                sha256,
                xattrs: n.xattrs.clone(),
                symlink_target: n.symlink_target.clone(),
            });
        }
        Some(rows)
    } else {
        None
    };
    let mut warnings = vec![XFS_NOTICE.to_owned()];
    warnings.extend(volume.warnings.iter().cloned());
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
        "{}: xfs v{} {} volume, {} blocks of {} bytes, {} AGs, {}-byte inodes",
        src.kind,
        volume.sb.version,
        volume.sb.label.as_deref().unwrap_or("(no label)"),
        volume.sb.dblocks,
        volume.sb.blocksize,
        volume.sb.agcount,
        volume.sb.inodesize,
    )?;
    writeln!(
        out,
        "UUID: {}. Root inode: {}. Log: start={}, blocks={} ({} records, {} inode copies, {} dir entries).",
        volume.sb.uuid_text,
        volume.sb.rootino,
        volume.sb.logstart,
        volume.sb.logblocks,
        volume.journal.summary.records,
        volume.journal.summary.inode_copies,
        volume.journal.summary.dir_entries,
    )?;
    for row in live_tree.iter().flatten() {
        writeln!(
            out,
            "{}  {}  {}  {}",
            row.kind,
            row.size,
            row.sha256.as_deref().unwrap_or("-"),
            row.path
        )?;
    }
    for w in &warnings {
        writeln!(out, "Warning: {w}")?;
    }
    Ok(())
}

/// `journal` on an XFS volume reports circular log records and extracted item counts.
pub(crate) fn journal(
    output: Output,
    json_out: bool,
    (src, mut reader): (Source, BlockReader),
) -> Result<()> {
    src.access()?;
    let volume = Volume::open(&mut reader)?;
    let mut warnings = volume.warnings.clone();
    warnings.extend(src.warnings());
    if json_out || output.agent {
        return output.report(&json!({
            "filesystem": "xfs",
            "journal": volume.journal.summary,
            "transactions": volume.log_records,
            "warnings": warnings,
        }));
    }
    let mut out = io::stdout().lock();
    for w in &warnings {
        writeln!(out, "Warning: {w}")?;
    }
    for rec in &volume.log_records {
        writeln!(
            out,
            "Log offset {} cycle={} lsn={} len={} ops={} committed={} crc_ok={:?}",
            rec.log_offset, rec.cycle, rec.lsn, rec.len, rec.num_logops, rec.committed, rec.crc_ok,
        )?;
    }
    writeln!(
        out,
        "{} records, {} inode copies, {} directory entries",
        volume.journal.summary.records,
        volume.journal.summary.inode_copies,
        volume.journal.summary.dir_entries,
    )?;
    Ok(())
}

/// `timeline` on an XFS volume emits deleted entries recovered from journal and unlinked inodes.
pub(crate) fn timeline(
    output: Output,
    fmt: crate::cli::TimelineFormat,
    (src, mut reader): (Source, BlockReader),
) -> Result<()> {
    src.access()?;
    let volume = Volume::open(&mut reader)?;
    let mut rows = volume.candidates(&mut reader)?;
    rows.retain(|c| !c.event.is_live());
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

/// Opened metadata returned to the TUI target screen.
pub(crate) fn opened(source: &Source, reader: &mut BlockReader) -> Result<(u32, Vec<String>)> {
    source.access()?;
    let volume = Volume::open(reader)?;
    let mut warnings = vec![XFS_NOTICE.to_owned()];
    warnings.extend(volume.warnings.iter().cloned());
    Ok((volume.sb.blocksize, warnings))
}

/// Stream one XFS candidate for TUI preview.
pub(crate) fn stream(
    reader: &mut BlockReader,
    event: Event,
    out: &mut dyn Write,
    _progress: &Progress,
) -> Result<String> {
    let volume = Volume::open(reader)?;
    Ok(volume.stream(reader, event, out)?.content_sha256)
}
