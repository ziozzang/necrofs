//! Single dispatch door from CLI commands, `--agent`, and the TUI screen into HFS+, HFSX and APFS.
use super::{MacKind, apfs, hfs, probe_reader};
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

/// Watch the first 64 KiB for source mutations (HFS+ volume header / APFS NXSB block 0).
const WATCHED: u64 = 64 << 10;

/// Whether the selected range holds an HFS+, HFSX or APFS volume/container.
pub(crate) fn kind(reader: &BlockReader) -> Option<MacKind> {
    probe_reader(reader)
}

/// True when the range should be dispatched to `fs_mac::app`.
pub(crate) fn is_mac(reader: &BlockReader) -> bool {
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

enum OpenedMac {
    Hfs(Box<hfs::volume::Volume>),
    Apfs(Box<apfs::volume::Container>),
}

impl OpenedMac {
    fn open(kind: MacKind, reader: &mut BlockReader, progress: &Progress) -> Result<Self> {
        Self::open_with_options(kind, reader, progress, true)
    }

    fn open_with_options(
        kind: MacKind,
        reader: &mut BlockReader,
        progress: &Progress,
        scan_orphans: bool,
    ) -> Result<Self> {
        match kind {
            MacKind::HfsPlus | MacKind::HfsX => Ok(Self::Hfs(Box::new(hfs::volume::Volume::open(
                reader, progress,
            )?))),
            MacKind::Apfs => Ok(Self::Apfs(Box::new(
                apfs::volume::Container::open_with_options(reader, progress, scan_orphans)?,
            ))),
        }
    }

    fn all_encrypted(&self) -> bool {
        matches!(self, Self::Apfs(c) if c.all_encrypted)
    }

    fn warnings(&self) -> &[String] {
        match self {
            Self::Hfs(v) => &v.warnings,
            Self::Apfs(c) => &c.warnings,
        }
    }

    fn has_journal(&self) -> bool {
        matches!(self, Self::Hfs(v) if v.journal.present)
    }

    fn candidates(&self, reader: &mut BlockReader, progress: &Progress) -> Result<Vec<Candidate>> {
        self.candidates_filtered(reader, progress, &[])
    }

    fn candidates_filtered(
        &self,
        reader: &mut BlockReader,
        progress: &Progress,
        only: &[String],
    ) -> Result<Vec<Candidate>> {
        match self {
            Self::Hfs(v) => v.candidates_filtered(reader, progress, only),
            Self::Apfs(c) => c.candidates_filtered(reader, progress, only),
        }
    }

    fn stream(
        &self,
        reader: &mut BlockReader,
        event: Event,
        out: &mut dyn Write,
    ) -> Result<Candidate> {
        match self {
            Self::Hfs(v) => v.stream(reader, event, out),
            Self::Apfs(c) => c.stream(reader, event, out),
        }
    }

    fn block_size(&self) -> u32 {
        match self {
            Self::Hfs(v) => v.header.block_size,
            Self::Apfs(c) => c.latest.block_size,
        }
    }

    fn limited(&self) -> bool {
        match self {
            Self::Hfs(v) => v.catalog.limited,
            Self::Apfs(c) => c.orphan_scan_limited,
        }
    }

    fn superblock_source(&self) -> &'static str {
        match self {
            Self::Hfs(v) => v.header.header_source,
            Self::Apfs(_) => "primary",
        }
    }

    fn groups_count(&self) -> u64 {
        match self {
            Self::Hfs(v) => v.journal.batches.len() as u64,
            Self::Apfs(c) => c.checkpoints.len() as u64,
        }
    }
}

/// Read HFS+/HFSX journal or APFS snapshots/checkpoints/orphans without hashing the source.
pub(crate) fn quick_rows(
    source: &Source,
    reader: &mut BlockReader,
    progress: &Progress,
) -> Result<(Vec<Candidate>, Vec<String>, MacKind)> {
    source.access()?;
    let mac_kind = kind(reader).ok_or_else(|| Error::Invalid("not a macOS volume".into()))?;
    let sentinel = watch(source, reader)?;
    let opened = OpenedMac::open(mac_kind, reader, progress)?;
    if opened.all_encrypted() {
        return Err(Error::Invalid(apfs::volume::ENCRYPTED_APFS_MSG.into()));
    }
    sentinel.check(reader)?;
    let mut rows = opened.candidates(reader, progress)?;
    sentinel.check(reader)?;
    let mut warnings = opened.warnings().to_vec();
    warnings.extend(source.warnings());
    mark_read_errors(reader, &mut rows, &mut warnings);
    Ok((rows, warnings, mac_kind))
}

/// Read only live/deleted macOS files matching `only`, skipping source hash and APFS orphan sweep.
pub(crate) fn targeted_rows(
    source: &Source,
    reader: &mut BlockReader,
    only: &[String],
    progress: &Progress,
) -> Result<(Vec<Candidate>, Vec<String>)> {
    source.access()?;
    let mac_kind = kind(reader).ok_or_else(|| Error::Invalid("not a macOS volume".into()))?;
    let sentinel = watch(source, reader)?;
    let opened = OpenedMac::open_with_options(mac_kind, reader, progress, false)?;
    if opened.all_encrypted() {
        return Err(Error::Invalid(apfs::volume::ENCRYPTED_APFS_MSG.into()));
    }
    sentinel.check(reader)?;
    let mut rows = opened.candidates_filtered(reader, progress, only)?;
    sentinel.check(reader)?;
    let mut warnings = opened.warnings().to_vec();
    warnings.extend(source.warnings());
    mark_read_errors(reader, &mut rows, &mut warnings);
    recover::push_no_match(&rows, &mut warnings);
    Ok((rows, warnings))
}

/// `scan --quick` on an HFS+, HFSX or APFS volume.
pub(crate) fn quick_scan(
    opts: &Scan,
    output: Output,
    (source, mut reader): (Source, BlockReader),
) -> Result<()> {
    let selectors = crate::forensics::validate_scan_options(opts)?;
    let access = source.access()?;
    let progress = Progress::new(output.agent);
    let (mut rows, warnings, mac_kind) = quick_rows(&source, &mut reader, &progress)?;
    rows.retain(|c| catalog::selected(opts, c));
    crate::forensics::apply_post_selectors(opts, &selectors, &mut rows);
    if crate::forensics::needs_content_scan(opts) || crate::forensics::needs_yara_filter(opts) {
        let mac = OpenedMac::open(mac_kind, &mut reader, &progress)?;
        crate::forensics::apply_content_selectors(
            opts,
            &selectors,
            &mut rows,
            &mut MacFiles {
                opened: &mac,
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
    let advice = match mac_kind {
        MacKind::Apfs => {
            "A quick scan of APFS reads live files, snapshots, prior checkpoints, and leftover B-tree nodes without hashing the source or writing a catalog. Run a full scan before recovering."
        }
        _ => {
            "A quick scan of HFS+/HFSX reads the catalog (live files) and journal without hashing the source or writing a catalog. Run a full scan before recovering."
        }
    };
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
            "filesystem": mac_kind.name(),
            "journal": mac_kind != MacKind::Apfs,
            "examined": if mac_kind == MacKind::Apfs {
                json!(["fs_tree", "snapshots", "checkpoints", "orphan_btree_nodes"])
            } else {
                json!(["catalog", "journal"])
            },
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
        "Quick scan of a {} volume. Not examined: source_hash. (live: {}, deleted: {}, previous: {})",
        mac_kind.name(),
        live.count,
        deleted.count,
        previous.count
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

/// A hashed, cataloged inventory of an HFS+, HFSX or APFS region.
pub(crate) struct Full {
    pub source: Source,
    pub reader: BlockReader,
    pub access: &'static str,
    pub digest: String,
    pub view: Snapshot,
    pub kind: MacKind,
    pub has_journal: bool,
    pub superblock_source: &'static str,
    pub limited: bool,
}

/// Hash the range, reuse a matching catalog or scan the macOS volume, and publish a catalog
/// unless `list` is true.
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
    let mac_kind = kind(&reader).ok_or_else(|| Error::Invalid("not a macOS volume".into()))?;
    let opened = OpenedMac::open(mac_kind, &mut reader, progress)?;
    if opened.all_encrypted() {
        return Err(Error::Invalid(apfs::volume::ENCRYPTED_APFS_MSG.into()));
    }
    let has_journal = opened.has_journal();
    let sb_source = opened.superblock_source();
    let limited = opened.limited();
    let groups = opened.groups_count();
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
            kind: mac_kind,
            has_journal,
            superblock_source: "catalog",
            limited: false,
        });
    }

    let mut rows = opened.candidates(&mut reader, progress)?;
    let mut warnings = opened.warnings().to_vec();
    if limited {
        warnings.push("Inference incomplete: macOS scan limit".into());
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
            warnings.iter().any(|w| w.starts_with("NEEDS_RECOVERY")),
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
                dirty: warnings.iter().any(|w| w.starts_with("NEEDS_RECOVERY")),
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
        kind: mac_kind,
        has_journal,
        superblock_source: sb_source,
        limited,
    })
}

fn coverage(found: &Full) -> Value {
    let examined = match found.kind {
        MacKind::Apfs => json!([
            "source_hash",
            "snapshots",
            "checkpoints",
            "orphan_btree_nodes"
        ]),
        _ => json!(["source_hash", "catalog", "journal"]),
    };
    let not_examined: Vec<&str> = if found.limited {
        vec!["nodes_beyond_scan_limit"]
    } else {
        Vec::new()
    };
    json!({
        "scan_kind": "full",
        "filesystem": found.kind.name(),
        "journal": found.has_journal,
        "examined": examined,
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

/// Targeted fast `scan --only` / `filter --only` on HFS+/HFSX/APFS (no full-source hash,
/// skips APFS orphan B-tree leaf node sweep).
pub(crate) fn targeted_scan(
    opts: &Scan,
    output: Output,
    list: bool,
    (source, mut reader): (Source, BlockReader),
) -> Result<()> {
    let selectors = crate::forensics::validate_scan_options(opts)?;
    let access = source.access()?;
    let progress = Progress::new(output.agent);
    let mac_kind = kind(&reader).ok_or_else(|| Error::Invalid("not a macOS volume".into()))?;
    let sentinel = watch(&source, &mut reader)?;
    let opened = OpenedMac::open_with_options(mac_kind, &mut reader, &progress, false)?;
    if opened.all_encrypted() {
        return Err(Error::Invalid(apfs::volume::ENCRYPTED_APFS_MSG.into()));
    }
    sentinel.check(&mut reader)?;
    let mut rows = opened.candidates_filtered(&mut reader, &progress, &opts.only)?;
    sentinel.check(&mut reader)?;
    let mut warnings = opened.warnings().to_vec();
    warnings.extend(source.warnings());
    mark_read_errors(&reader, &mut rows, &mut warnings);
    rows.retain(|c| catalog::selected(opts, c));
    crate::forensics::apply_post_selectors(opts, &selectors, &mut rows);
    crate::forensics::apply_content_selectors(
        opts,
        &selectors,
        &mut rows,
        &mut MacFiles {
            opened: &opened,
            reader: &mut reader,
        },
    )?;
    recover::push_no_match(&rows, &mut warnings);
    let examined: &[&str] = match mac_kind {
        MacKind::Apfs => &["fs_tree", "snapshots", "checkpoints"],
        _ => &["catalog", "journal"],
    };
    let dirty = warnings.iter().any(|w| w.starts_with("NEEDS_RECOVERY"));
    recover::report_targeted(
        opts,
        output,
        list,
        mac_kind.name(),
        dirty,
        0,
        access.as_str(),
        source.state(),
        opened.superblock_source(),
        examined,
        rows,
        warnings,
    )
}

/// `scan --full` and `filter` on an HFS+, HFSX or APFS volume.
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
        let mac = OpenedMac::open(found.kind, &mut found.reader, &progress)?;
        crate::forensics::apply_content_selectors(
            opts,
            &selectors,
            &mut found.view.rows,
            &mut MacFiles {
                opened: &mac,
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
        "Full scan of a {} volume: {} candidates (live: {live_count}, deleted: {deleted}, previous: {prev}; {verified} verified, {partial} partial), in {}",
        found.kind.name(),
        found.view.rows.len(),
        opts.catalog.display()
    )?;
    if found.limited {
        writeln!(out, "Not examined: nodes_beyond_scan_limit")?;
    }
    Ok(())
}

struct MacFiles<'a> {
    opened: &'a OpenedMac,
    reader: &'a mut BlockReader,
}

impl Files for MacFiles<'_> {
    fn stream(&mut self, event: Event, out: &mut dyn Write) -> Result<Candidate> {
        self.opened.stream(self.reader, event, out)
    }
}

/// `dump` on an HFS+, HFSX or APFS volume using the shared staging/publish pipeline.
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
        let mac_kind = kind(&reader).ok_or_else(|| Error::Invalid("not a macOS volume".into()))?;
        let sentinel = watch(&source, &mut reader)?;
        let mac = OpenedMac::open_with_options(mac_kind, &mut reader, progress, false)?;
        if mac.all_encrypted() {
            return Err(Error::Invalid(apfs::volume::ENCRYPTED_APFS_MSG.into()));
        }
        sentinel.check(&mut reader)?;
        let mut rows = mac.candidates_filtered(&mut reader, progress, &opts.scan.only)?;
        let mut warnings = mac.warnings().to_vec();
        warnings.extend(source.warnings());
        mark_read_errors(&reader, &mut rows, &mut warnings);
        rows.retain(|c| catalog::selected(&opts.scan, c) && wanted(c));
        crate::forensics::apply_post_selectors(&opts.scan, &selectors, &mut rows);
        crate::forensics::apply_content_selectors(
            &opts.scan,
            &selectors,
            &mut rows,
            &mut MacFiles {
                opened: &mac,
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
        let dirty = warnings.iter().any(|w| w.starts_with("NEEDS_RECOVERY"));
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
            &mut MacFiles {
                opened: &mac,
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
        kind: mac_kind,
        ..
    } = found;
    crate::forensics::apply_post_selectors(&opts.scan, &selectors, &mut view.rows);
    let mac = if crate::forensics::needs_content_scan(&opts.scan) || !opts.dry_run {
        Some(OpenedMac::open(mac_kind, &mut reader, progress)?)
    } else {
        None
    };
    if let Some(ref opened_mac) = mac {
        crate::forensics::apply_content_selectors(
            &opts.scan,
            &selectors,
            &mut view.rows,
            &mut MacFiles {
                opened: opened_mac,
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
    let mac = mac.expect("opened when not dry_run");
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
        &mut MacFiles {
            opened: &mac,
            reader: &mut reader,
        },
    )?;
    recover::publish(staged, &destination, &source, &mut reader, progress)
}

/// `inspect` on an HFS+, HFSX or APFS volume.
///
/// For encrypted APFS containers, `inspect` succeeds and reports `encrypted: true` along with
/// the `ENCRYPTED_APFS` warning so users can see *why* recovery cannot proceed.
pub(crate) fn inspect(
    opts: &Inspect,
    output: Output,
    (src, mut reader): (Source, BlockReader),
) -> Result<()> {
    let access = src.access()?;
    let progress = Progress::new(output.agent);
    let mac_kind = kind(&reader).ok_or_else(|| Error::Invalid("not a macOS volume".into()))?;
    let opened = OpenedMac::open(mac_kind, &mut reader, &progress)?;
    let mut warnings = opened.warnings().to_vec();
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
    let extra = match &opened {
        OpenedMac::Hfs(v) => v.report(),
        OpenedMac::Apfs(c) => c.report(),
    };
    if let (Some(r), Value::Object(map)) = (report.as_object_mut(), extra) {
        r.extend(map);
    }
    if opts.live_tree {
        match &opened {
            OpenedMac::Hfs(v) => {
                report["live_tree"] = json!(v.live_tree(&mut reader)?);
            }
            OpenedMac::Apfs(c) => {
                if !c.all_encrypted {
                    report["live_tree"] = json!(c.live_tree(&mut reader)?);
                } else {
                    report["live_tree"] = json!([]);
                }
            }
        }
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
    match &opened {
        OpenedMac::Hfs(v) => {
            writeln!(
                out,
                "{}: {} volume, {} blocks of {} bytes, journal={}, wrapped={}, header={}",
                src.kind,
                v.header.kind.name(),
                v.header.total_blocks,
                v.header.block_size,
                v.journal.present,
                v.journal.wrapped,
                v.header.header_source
            )?;
        }
        OpenedMac::Apfs(c) => {
            writeln!(
                out,
                "{}: apfs container ({} blocks of {} bytes), {} checkpoint(s), {} volume(s), encrypted={}",
                src.kind,
                c.latest.block_count,
                c.latest.block_size,
                c.checkpoints.len(),
                c.volumes.len(),
                c.all_encrypted
            )?;
            for v in &c.volumes {
                writeln!(
                    out,
                    "  volume '{}' ({}) encrypted={} snapshots={} live_files={}",
                    v.name, v.uuid, v.encrypted, v.snapshots, v.live_files
                )?;
            }
        }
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

/// `journal` on HFS+, HFSX or APFS.
pub(crate) fn journal(
    output: Output,
    json_mode: bool,
    (src, mut reader): (Source, BlockReader),
) -> Result<()> {
    src.access()?;
    let progress = Progress::new(output.agent);
    let mac_kind = kind(&reader).ok_or_else(|| Error::Invalid("not a macOS volume".into()))?;
    match mac_kind {
        MacKind::HfsPlus | MacKind::HfsX => {
            let vol = hfs::volume::Volume::open(&mut reader, &progress)?;
            let mut warnings = vol.warnings.clone();
            warnings.extend(src.warnings());
            let transactions: Vec<Value> = vol
                .journal
                .batches
                .iter()
                .map(|b| {
                    json!({
                        "seq": b.index,
                        "journal_offset": b.journal_offset,
                        "bytes_used": b.bytes_used,
                        "committed": !b.active,
                        "checksum_ok": b.checksum_ok,
                        "next_offset": b.next_offset,
                        "copies": b.copies,
                    })
                })
                .collect();
            if json_mode || output.agent {
                return output.report(&json!({
                    "filesystem": mac_kind.name(),
                    "journal": vol.journal.present,
                    "dirty": vol.journal.dirty,
                    "wrapped": vol.journal.wrapped,
                    "damaged": vol.journal.damaged,
                    "sequence_num": vol.journal.sequence_num,
                    "transactions": transactions,
                    "warnings": warnings,
                }));
            }
            let mut out = io::stdout().lock();
            for w in &warnings {
                writeln!(out, "Warning: {w}")?;
            }
            for b in &vol.journal.batches {
                writeln!(
                    out,
                    "Batch {} offset={} bytes={} checksum_ok={} active={} ({} block copies)",
                    b.index,
                    b.journal_offset,
                    b.bytes_used,
                    b.checksum_ok,
                    b.active,
                    b.copies.len()
                )?;
            }
            Ok(())
        }
        MacKind::Apfs => {
            let container = apfs::volume::Container::open(&mut reader, &progress)?;
            if container.all_encrypted {
                return Err(Error::Invalid(apfs::volume::ENCRYPTED_APFS_MSG.into()));
            }
            let mut warnings = vec![
                "NO_JOURNAL APFS has no HFS+/Ext-style journal; it records history via copy-on-write checkpoints and snapshots."
                    .to_owned(),
            ];
            warnings.extend(container.warnings.iter().cloned());
            let transactions: Vec<Value> = container
                .checkpoints
                .iter()
                .map(|cp| {
                    json!({
                        "seq": cp.xid,
                        "paddr": cp.paddr,
                        "committed": true,
                        "checksum_ok": true,
                        "kind": "checkpoint",
                    })
                })
                .collect();
            if json_mode || output.agent {
                return output.report(&json!({
                    "filesystem": "apfs",
                    "journal": false,
                    "checkpoints": container.checkpoints.len(),
                    "transactions": transactions,
                    "warnings": warnings,
                }));
            }
            let mut out = io::stdout().lock();
            for w in &warnings {
                writeln!(out, "Warning: {w}")?;
            }
            for cp in &container.checkpoints {
                writeln!(out, "Checkpoint xid={} paddr={}", cp.xid, cp.paddr)?;
            }
            Ok(())
        }
    }
}

/// `timeline` on HFS+, HFSX or APFS (shows journal/checkpoint/snapshot candidates).
pub(crate) fn timeline(
    output: Output,
    fmt: crate::cli::TimelineFormat,
    (src, mut reader): (Source, BlockReader),
) -> Result<()> {
    src.access()?;
    let progress = Progress::new(output.agent);
    let mac_kind = kind(&reader).ok_or_else(|| Error::Invalid("not a macOS volume".into()))?;
    let opened = OpenedMac::open(mac_kind, &mut reader, &progress)?;
    if opened.all_encrypted() {
        return Err(Error::Invalid(apfs::volume::ENCRYPTED_APFS_MSG.into()));
    }
    let mut rows = opened.candidates(&mut reader, &progress)?;
    rows.retain(|c| !c.event.is_live());
    for w in opened.warnings() {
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
    let mac_kind = kind(reader).ok_or_else(|| Error::Invalid("not a macOS volume".into()))?;
    let mac = OpenedMac::open(mac_kind, reader, &silent)?;
    if mac.all_encrypted() {
        return Err(Error::Invalid(apfs::volume::ENCRYPTED_APFS_MSG.into()));
    }
    Ok((mac.block_size(), mac.warnings().to_vec()))
}

/// Stream one recovered file for the TUI preview pane.
pub(crate) fn stream(
    reader: &mut BlockReader,
    event: Event,
    out: &mut dyn Write,
    progress: &Progress,
) -> Result<String> {
    let mac_kind = kind(reader).ok_or_else(|| Error::Invalid("not a macOS volume".into()))?;
    let mac = OpenedMac::open(mac_kind, reader, progress)?;
    if mac.all_encrypted() {
        return Err(Error::Invalid(apfs::volume::ENCRYPTED_APFS_MSG.into()));
    }
    Ok(mac.stream(reader, event, out)?.content_sha256)
}
