//! SQLite snapshots are built privately, then published without clobbering another scan.
use crate::safety::platform::{identity::DiskIdentity, output};
use crate::{
    cli::Scan,
    error::{Error, Result},
    fs_ext::{Limits, history::History, recovery::Candidate},
};
use rusqlite::{Connection, OpenFlags, params};
use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

/// Catalog format. 16 separates live, deleted and previous versions by `kind`.
const VERSION: u32 = 16;
const WAL_FLUSH_ROWS: usize = 256;
const WAL_FLUSH_INTERVAL: Duration = Duration::from_secs(2);

/// The bytes of the disk or image that a catalog describes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Region {
    pub start: u64,
    pub len: u64,
}

/// How much of the source a full scan covered.
#[derive(Clone, Copy)]
pub(crate) struct Coverage {
    pub groups_total: u64,
    pub groups_done: u64,
    pub resumed: bool,
    /// The bounds the free-space search ran with.
    pub limits: Limits,
}

const SCHEMA: &str = r#"
CREATE TABLE source(schema_version INTEGER, sha256 TEXT, needs_recovery INTEGER, replayed_blocks INTEGER, warnings TEXT, region_start INTEGER, region_len INTEGER);
CREATE TABLE scan_progress(scan_kind TEXT, groups_total INTEGER, groups_done INTEGER, complete INTEGER, resumed INTEGER);
CREATE TABLE scan_limits(max_inferred_files INTEGER, max_inferred_bytes INTEGER);
CREATE TABLE journal_tx(seq INTEGER, first_jblk INTEGER, commit_time INTEGER, n_blocks INTEGER, csum_ok INTEGER);
CREATE TABLE journal_inode_versions(ino INTEGER, seq INTEGER, jblk INTEGER, generation INTEGER, mode INTEGER, uid INTEGER, size INTEGER, mtime INTEGER, ctime INTEGER, dtime INTEGER, links INTEGER, flags INTEGER, extents_json TEXT, csum_ok INTEGER);
CREATE TABLE journal_dirents(dir_fs_block INTEGER, dir_ino INTEGER, seq INTEGER, ino INTEGER, name TEXT, file_type INTEGER, csum_ok INTEGER);
CREATE TABLE io_edges(source TEXT,operation TEXT,target_name TEXT,PRIMARY KEY(source,operation,target_name));
CREATE TABLE candidates(kind TEXT,ino INTEGER,generation INTEGER,path TEXT,engine TEXT,status TEXT,uid INTEGER,mtime INTEGER,deleted_at INTEGER,deleted_seq INTEGER,size_exact INTEGER,free_block_ratio REAL,damaged_ranges_json TEXT,content_sha256 TEXT,record_json TEXT,PRIMARY KEY(kind,ino,generation));
"#;

fn parent(p: &Path) -> &Path {
    p.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// Estimate space for a new catalog, including unselected evidence, indexes and SQLite pages.
pub(crate) fn estimated_bytes(h: &History, rows: &[Candidate]) -> Result<u64> {
    let overflow = || Error::Output("catalog capacity estimate overflow".into());
    let mut total = 64 * 1024u64;
    // Allow for duplicated candidate columns, page splits and overflow pages.
    let mut reserve = |bytes: usize| -> Result<()> {
        let n = (bytes as u64)
            .checked_add(256)
            .and_then(|n| n.checked_mul(4))
            .ok_or_else(overflow)?;
        total = total.checked_add(n).ok_or_else(overflow)?;
        Ok(())
    };
    reserve(serde_json::to_vec(&h.journal.warnings)?.len())?;
    for _ in &h.journal.transactions {
        reserve(128)?;
    }
    for version in &h.versions {
        reserve(serde_json::to_vec(version)?.len())?;
    }
    for name in &h.names {
        reserve(name.name.len())?;
    }
    for (source, operation, target) in &h.clues.edges {
        reserve(source.len() + operation.len() + target.len())?;
    }
    for row in rows {
        reserve(serde_json::to_vec(row)?.len())?;
    }
    Ok(total)
}

fn engine_name(engine: crate::fs_ext::history::Engine) -> &'static str {
    match engine {
        crate::fs_ext::history::Engine::Journal => "journal",
        crate::fs_ext::history::Engine::Orphan => "orphan",
        crate::fs_ext::history::Engine::Carve => "carve",
        crate::fs_ext::history::Engine::Auxiliary => "auxiliary",
        crate::fs_ext::history::Engine::Directory => "directory",
        crate::fs_ext::history::Engine::Snapshot => "snapshot",
        crate::fs_ext::history::Engine::Checkpoint => "checkpoint",
        crate::fs_ext::history::Engine::Mft => "mft",
        crate::fs_ext::history::Engine::Live => "live",
    }
}

fn insert_candidate(q: &mut rusqlite::Statement<'_>, r: &Candidate) -> Result<()> {
    let e = &r.event;
    q.execute(params![
        e.kind,
        e.ino,
        e.generation,
        e.path,
        engine_name(e.evidence.engine),
        e.status,
        e.uid,
        e.mtime,
        e.deleted_at,
        e.deleted_seq,
        e.evidence.size_exact,
        r.free_block_ratio,
        serde_json::to_string(&r.damaged_ranges)?,
        r.content_sha256,
        serde_json::to_string(r)?
    ])?;
    Ok(())
}

fn wal_sidecar_exists(path: &Path) -> bool {
    let mut wal = path.as_os_str().to_owned();
    wal.push("-wal");
    Path::new(&wal).try_exists().unwrap_or(false)
}

fn open_read_only(path: &Path) -> Result<Connection> {
    let db = if wal_sidecar_exists(path) {
        Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?
    } else {
        Connection::open_with_flags(
            format!("{}?immutable=1", output::sqlite_uri(path)?),
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
        )?
    };
    db.execute_batch(
        "PRAGMA busy_timeout=5000; PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; PRAGMA temp_store=MEMORY",
    )?;
    Ok(db)
}

/// Return true when `path` is an unfinished WAL-mode catalog (`complete = 0`) for the same source bytes and region.
pub(crate) fn is_incomplete(path: &Path, digest: &str, region: Region) -> Result<bool> {
    let Ok(canonical) = path.canonicalize() else {
        return Ok(false);
    };
    let db = open_read_only(&canonical)?;
    let source = db.query_row(
        "SELECT schema_version,sha256,region_start,region_len FROM source",
        [],
        |r| {
            Ok((
                r.get::<_, u32>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
            ))
        },
    );
    let Ok((version, hash, start, len)) = source else {
        return Ok(false);
    };
    if version != VERSION
        || hash != digest
        || (start, len) != (region.start as i64, region.len as i64)
    {
        return Ok(false);
    }
    let in_progress: bool = db
        .query_row(
            "SELECT scan_kind = 'streaming' FROM scan_progress LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap_or(false);
    Ok(in_progress)
}

/// Incremental WAL-mode catalog writer that commits discovered candidates in batches
/// so concurrent read-only `filter`/`dump` commands can inspect files mid-scan.
pub(crate) struct IncrementalWriter {
    db: Option<Connection>,
    path: PathBuf,
    pending: Vec<Candidate>,
    last_flush: Instant,
    finished: bool,
}

impl Drop for IncrementalWriter {
    fn drop(&mut self) {
        if !self.finished {
            self.db.take();
            remove_wal_files(&self.path);
        }
    }
}

fn remove_wal_files(path: &Path) {
    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.as_os_str().to_owned();
        p.push(suffix);
        let _ = std::fs::remove_file(p);
    }
}

impl IncrementalWriter {
    pub(crate) fn open(
        path: &Path,
        digest: &str,
        dirty: bool,
        region: Region,
        limits: Limits,
    ) -> Result<Self> {
        let db = Connection::open(path)?;
        db.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000; PRAGMA temp_store=MEMORY;",
        )?;
        let if_not_exists = SCHEMA.replace("CREATE TABLE ", "CREATE TABLE IF NOT EXISTS ");
        db.execute_batch(&if_not_exists)?;
        let signed =
            |n: u64| i64::try_from(n).map_err(|_| Error::Invalid("byte range out of range".into()));
        let existing = db
            .query_row(
                "SELECT schema_version,sha256,region_start,region_len FROM source LIMIT 1",
                [],
                |r| {
                    Ok((
                        r.get::<_, u32>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3)?,
                    ))
                },
            )
            .map(Some)
            .or_else(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                e => Err(e),
            })?;
        match existing {
            Some((version, hash, start, len)) => {
                if version != VERSION
                    || hash != digest
                    || (start, len) != (region.start as i64, region.len as i64)
                {
                    return Err(Error::Invalid(
                        "catalog belongs to different source bytes".into(),
                    ));
                }
            }
            None => {
                let tx = db.unchecked_transaction()?;
                tx.execute(
                    "INSERT INTO source VALUES(?,?,?,?,?,?,?)",
                    params![
                        VERSION,
                        digest,
                        dirty,
                        0i64,
                        "[]",
                        signed(region.start)?,
                        signed(region.len)?
                    ],
                )?;
                tx.execute("INSERT INTO scan_progress VALUES('streaming',0,0,0,0)", [])?;
                tx.execute(
                    "INSERT INTO scan_limits VALUES(?,?)",
                    params![signed(limits.files as u64)?, signed(limits.bytes)?],
                )?;
                tx.commit()?;
            }
        }
        Ok(Self {
            db: Some(db),
            path: path.to_path_buf(),
            pending: Vec::with_capacity(WAL_FLUSH_ROWS),
            last_flush: Instant::now(),
            finished: false,
        })
    }

    pub(crate) fn push(&mut self, row: &Candidate) -> Result<()> {
        self.pending.push(row.clone());
        if self.pending.len() >= WAL_FLUSH_ROWS || self.last_flush.elapsed() >= WAL_FLUSH_INTERVAL {
            self.flush()?;
        }
        Ok(())
    }

    pub(crate) fn flush(&mut self) -> Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let db = self.db.as_mut().expect("active incremental writer");
        let tx = db.transaction()?;
        {
            let mut q = tx.prepare(
                "INSERT OR REPLACE INTO candidates VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            )?;
            for row in &self.pending {
                insert_candidate(&mut q, row)?;
            }
        }
        tx.commit()?;
        self.pending.clear();
        self.last_flush = Instant::now();
        Ok(())
    }

    pub(crate) fn finalize(
        mut self,
        digest: &str,
        dirty: bool,
        h: &History,
        rows: &[Candidate],
        region: Region,
        coverage: Coverage,
    ) -> Result<()> {
        self.flush()?;
        let signed =
            |n: u64| i64::try_from(n).map_err(|_| Error::Invalid("byte range out of range".into()));
        let db = self.db.as_mut().expect("active incremental writer");
        let tx = db.transaction()?;
        for table in [
            "source",
            "scan_progress",
            "scan_limits",
            "journal_tx",
            "journal_inode_versions",
            "journal_dirents",
            "io_edges",
            "candidates",
        ] {
            tx.execute(&format!("DELETE FROM {table}"), [])?;
        }
        tx.execute(
            "INSERT INTO source VALUES(?,?,?,?,?,?,?)",
            params![
                VERSION,
                digest,
                dirty,
                h.replayed_blocks as i64,
                serde_json::to_string(&h.journal.warnings)?,
                signed(region.start)?,
                signed(region.len)?
            ],
        )?;
        let complete = !h
            .journal
            .warnings
            .iter()
            .any(|w| w.starts_with("Inference incomplete"));
        tx.execute(
            "INSERT INTO scan_progress VALUES('full',?,?,?,?)",
            params![
                signed(coverage.groups_total)?,
                signed(coverage.groups_done)?,
                complete,
                coverage.resumed
            ],
        )?;
        tx.execute(
            "INSERT INTO scan_limits VALUES(?,?)",
            params![
                signed(coverage.limits.files as u64)?,
                signed(coverage.limits.bytes)?
            ],
        )?;
        write_history_and_rows(&tx, h, rows)?;
        tx.commit()?;
        let _ = db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        self.finished = true;
        if let Some(db) = self.db.take() {
            db.close().map_err(|(_, e)| e)?;
        }
        Ok(())
    }

    pub(crate) fn abort_remove(mut self) {
        self.finished = true;
        if let Some(db) = self.db.take() {
            let _ = db.close();
        }
        remove_wal_files(&self.path);
    }
}

fn write_history_and_rows(
    tx: &rusqlite::Transaction<'_>,
    h: &History,
    rows: &[Candidate],
) -> Result<()> {
    let mut q = tx.prepare("INSERT INTO journal_tx VALUES(?,?,?,?,?)")?;
    for t in &h.journal.transactions {
        let checked = t.copies.iter().any(|c| c.csum_ok.is_some());
        q.execute(params![
            t.seq,
            t.first_jblk,
            t.commit_time
                .map(i64::try_from)
                .transpose()
                .map_err(|_| Error::Invalid("commit time out of range".into()))?,
            t.copies.len() as i64,
            checked.then(|| t.committed && t.copies.iter().all(|c| c.csum_ok == Some(true)))
        ])?;
    }
    let mut q =
        tx.prepare("INSERT INTO journal_inode_versions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)")?;
    for v in &h.versions {
        q.execute(params![
            v.ino,
            v.seq,
            v.jblk,
            v.generation,
            v.mode,
            v.uid,
            i64::try_from(v.size).map_err(|_| Error::Invalid("inode size out of range".into()))?,
            v.mtime,
            v.ctime,
            v.dtime,
            v.links,
            v.flags,
            serde_json::to_string(&v.runs)?,
            v.csum_ok
        ])?;
    }
    let mut q = tx.prepare("INSERT INTO journal_dirents VALUES(?,?,?,?,?,?,?)")?;
    for n in &h.names {
        q.execute(params![
            n.dir_fs_block as i64,
            n.dir_ino,
            n.seq,
            n.ino,
            n.name,
            n.file_type,
            n.csum_ok
        ])?;
    }
    let mut edge = tx.prepare("INSERT INTO io_edges VALUES(?,?,?)")?;
    for (source, operation, target) in &h.clues.edges {
        edge.execute(params![source, operation, target])?;
    }
    let mut q =
        tx.prepare("INSERT OR REPLACE INTO candidates VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")?;
    for r in rows {
        insert_candidate(&mut q, r)?;
    }
    Ok(())
}

/// Store the complete candidate inventory and journal evidence in a transaction.
pub(crate) fn save(
    path: &Path,
    digest: &str,
    dirty: bool,
    h: &History,
    rows: &[Candidate],
    region: Region,
    coverage: Coverage,
) -> Result<bool> {
    let staging = output::private_dir(parent(path), ".necrofs-db-")?;
    let temp = tempfile::NamedTempFile::new_in(staging.path())?;
    let mut db = Connection::open(temp.path())?;
    db.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000; PRAGMA temp_store=MEMORY",
    )?;
    let tx = db.transaction()?;
    tx.execute_batch(SCHEMA)?;
    let signed =
        |n: u64| i64::try_from(n).map_err(|_| Error::Invalid("byte range out of range".into()));
    tx.execute(
        "INSERT INTO source VALUES(?,?,?,?,?,?,?)",
        params![
            VERSION,
            digest,
            dirty,
            h.replayed_blocks as i64,
            serde_json::to_string(&h.journal.warnings)?,
            signed(region.start)?,
            signed(region.len)?
        ],
    )?;
    let complete = !h
        .journal
        .warnings
        .iter()
        .any(|w| w.starts_with("Inference incomplete"));
    tx.execute(
        "INSERT INTO scan_progress VALUES('full',?,?,?,?)",
        params![
            signed(coverage.groups_total)?,
            signed(coverage.groups_done)?,
            complete,
            coverage.resumed
        ],
    )?;
    tx.execute(
        "INSERT INTO scan_limits VALUES(?,?)",
        params![
            signed(coverage.limits.files as u64)?,
            signed(coverage.limits.bytes)?
        ],
    )?;
    write_history_and_rows(&tx, h, rows)?;
    tx.commit()?;
    let _ = db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    db.close().map_err(|(_, e)| e)?;
    match temp.persist_noclobber(path) {
        Ok(_) => Ok(true),
        Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(e.error.into()),
    }
}
pub(crate) struct Snapshot {
    pub rows: Vec<Candidate>,
    pub replayed: i64,
    pub dirty: bool,
    pub warnings: Vec<String>,
    /// The bounds the free-space search ran with.
    pub limits: Limits,
}

impl Snapshot {
    /// Announce every bound the free-space search reached, once, in the warnings that
    /// go to each report, log and manifest. Returns what was reached.
    pub(crate) fn announce_limits(&mut self) -> Vec<ReachedLimit> {
        let reached = reached_limits(&self.warnings, self.limits);
        for limit in &reached {
            let warning = limit_warning(limit);
            if !self.warnings.contains(&warning) {
                self.warnings.push(warning);
            }
        }
        reached
    }
}

/// Open a catalog read-only (using immutable mode when no `-wal` sidecar is active,
/// or live WAL reading with busy timeout when a scan is still committing batches).
pub(crate) fn load(opts: &Scan, digest: &str, region: Region) -> Result<Option<Snapshot>> {
    let path = opts.catalog.canonicalize()?;
    let db = open_read_only(&path)?;
    let (version, hash, replayed, dirty, warnings): (u32, String, i64, bool, String) = db
        .query_row(
            "SELECT schema_version,sha256,replayed_blocks,needs_recovery,warnings FROM source",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )?;
    if hash != digest {
        return Err(Error::Invalid(
            "catalog belongs to different source bytes".into(),
        ));
    }
    match version {
        1..=15 => return Ok(None), // Recompute with live files and v16 primary key.
        VERSION => (),
        _ => return Err(Error::Invalid("unsupported catalog version".into())),
    }
    let (start, len): (i64, i64) =
        db.query_row("SELECT region_start,region_len FROM source", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
    if (start, len) != (region.start as i64, region.len as i64) {
        return Err(Error::Invalid(format!(
            "catalog describes bytes {start}+{len} of its source, but bytes {}+{} are selected now. Use the same --offset and --length, or another catalog.",
            region.start, region.len
        )));
    }
    // The bounds the catalog's free-space search ran with. A catalog written before they
    // were recorded used the defaults.
    let limits = db
        .query_row(
            "SELECT max_inferred_files,max_inferred_bytes FROM scan_limits",
            [],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
        )
        .ok()
        .and_then(|(files, bytes)| {
            Some(Limits {
                files: usize::try_from(files).ok()?,
                bytes: u64::try_from(bytes).ok()?,
            })
        })
        .unwrap_or_default();
    let warnings: Vec<String> = serde_json::from_str(&warnings)?;
    // A catalog whose search stopped at a bound does not answer a request for a higher
    // one. Reusing it silently would hide files, and replacing it would lose the user's
    // catalog, so the choice is handed back.
    let asked = opts.limits(Some(limits));
    for reached in reached_limits(&warnings, limits) {
        let higher = match reached.option {
            "--max-inferred-files" => asked.files > limits.files,
            _ => asked.bytes > limits.bytes,
        };
        if higher {
            return Err(Error::Invalid(format!(
                "{} was built with {} {} and its free-space search stopped there. It is kept as it is. To search further with the higher limit, scan again with another --catalog.",
                opts.catalog.display(),
                reached.option,
                reached.value
            )));
        }
    }
    let mut q =
        db.prepare("SELECT record_json FROM candidates ORDER BY ino,generation,kind,path")?;
    let mut rows = Vec::new();
    for item in q.query_map([], |r| r.get::<_, String>(0))? {
        let c: Candidate = serde_json::from_str(&item?)?;
        if c.event.status == "VERIFIED" && !c.event.has_verified_provenance() {
            return Ok(None); // Rebuild a contradictory confidence record from the source.
        }
        if selected(opts, &c) {
            rows.push(c)
        }
    }
    Ok(Some(Snapshot {
        rows,
        replayed,
        dirty,
        warnings,
        limits,
    }))
}

/// One bound of the free-space search that was reached.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub(crate) struct ReachedLimit {
    /// The command-line option that raises it.
    pub option: &'static str,
    /// The value the search ran with.
    pub value: u64,
    /// What stopped.
    pub effect: &'static str,
}

/// The bounds a full scan reached, read from its inference warnings.
pub(crate) fn reached_limits(warnings: &[String], limits: Limits) -> Vec<ReachedLimit> {
    let hit = |reason: &str| {
        warnings
            .iter()
            .any(|w| w.strip_prefix("Inference incomplete: ") == Some(reason))
    };
    let mut reached = Vec::new();
    if hit("candidate count limit") {
        reached.push(ReachedLimit {
            option: "--max-inferred-files",
            value: limits.files as u64,
            effect: "the free-space search stopped after this many inferred files",
        });
    }
    if hit("inferred output size limit") || hit("format read limit") {
        reached.push(ReachedLimit {
            option: "--max-inferred-bytes",
            value: limits.bytes,
            effect: "files inferred from free space beyond this many bytes in total were left out",
        });
    }
    reached
}

/// The warning that announces a reached bound in every report, log and manifest.
pub(crate) fn limit_warning(reached: &ReachedLimit) -> String {
    format!(
        "FREE_SPACE_LIMIT_REACHED LIMIT REACHED: {} ({} {}). More deleted files may exist than are listed. Scan again with a higher {} and another --catalog.",
        reached.effect, reached.option, reached.value, reached.option
    )
}

pub(crate) fn selected(opts: &Scan, c: &Candidate) -> bool {
    let e = &c.event;
    let time = e
        .deleted_at
        .map(i64::from)
        .or_else(|| e.commit_time.and_then(|n| i64::try_from(n).ok()));
    use crate::cli::Predicate;
    opts.predicates.iter().all(|p| match p {
        Predicate::After(lo) => time.is_some_and(|t| t >= *lo),
        Predicate::Before(hi) => time.is_some_and(|t| t < *hi),
        Predicate::Uid(uid) => e.uid == Some(*uid),
        Predicate::Prefix(prefix) => e.path.starts_with(prefix),
        Predicate::Status(status) => &e.status == status,
        Predicate::Engine(engine) => &e.evidence.engine == engine,
        Predicate::Kind(kind) => &e.kind == kind,
        Predicate::Flag(flag)
            if flag.eq_ignore_ascii_case(crate::forensics::FLAG_HASHSET_MATCH)
                || flag.eq_ignore_ascii_case(crate::forensics::FLAG_YARA_MATCH) =>
        {
            // Evaluated after dynamic hashset/YARA matching in forensics::apply_post_selectors / apply_content_selectors.
            true
        }
        other => crate::forensics::matches_predicate(other, c),
    }) && (opts.only.is_empty()
        || crate::match_path::only_matches(
            &opts.only,
            &e.path,
            matches!(
                e.evidence.engine,
                crate::fs_ext::history::Engine::Directory | crate::fs_ext::history::Engine::Mft
            ),
        ))
        && opts.uid.is_none_or(|uid| Some(uid) == e.uid)
        && opts
            .path_prefix
            .as_ref()
            .is_none_or(|p| e.path.starts_with(p))
        && opts
            .deleted_after
            .is_none_or(|lo| time.is_some_and(|t| t >= lo))
        && opts
            .deleted_before
            .is_none_or(|hi| time.is_some_and(|t| t < hi))
}

/// Format of the progress file. A different value is never continued.
/// 2 adds the identity of the disk the scan was reading.
const PROGRESS_FORMAT: u32 = 2;

/// Path of the progress file kept beside a catalog while its full scan is unfinished.
pub(crate) fn progress_path(catalog: &Path) -> std::path::PathBuf {
    let mut name = catalog.as_os_str().to_owned();
    name.push(".progress");
    name.into()
}

/// The disk an unfinished scan beside this catalog was reading, as it was remembered
/// when the scan began. `None` when there is no progress file or it does not say.
/// Opens the file for reading only and never changes it.
pub(crate) fn remembered_disk(catalog: &Path) -> Option<DiskIdentity> {
    let path = progress_path(catalog);
    if !path.try_exists().ok()? {
        return None;
    }
    let db = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).ok()?;
    let text: Option<String> = db
        .query_row("SELECT identity FROM scan_progress", [], |r| r.get(0))
        .ok()?;
    serde_json::from_str(&text?).ok()
}

/// What an interrupted full scan left behind.
#[derive(Default)]
pub(crate) struct Saved {
    /// Journal candidates, once that phase had finished.
    pub journal_rows: Option<Vec<Candidate>>,
    /// Candidates inferred before the last checkpoint, in discovery order.
    pub inferred: Vec<Candidate>,
    /// Serialized search state at the last block-group checkpoint.
    pub state: Option<String>,
}

/// Block-group checkpoints of one unfinished full scan (`scan_progress`, SPEC 6.8).
/// Each checkpoint is one SQLite transaction, so a killed scan leaves the previous one intact.
pub(crate) struct Resume {
    db: Connection,
    path: std::path::PathBuf,
    stored: usize,
}

impl Resume {
    /// Open or create the progress file for this source. Progress recorded for other bytes,
    /// another byte range or another format is never continued: the call fails and names the file.
    /// `disk` is remembered in a new file so that a later run can tell a different disk
    /// apart before it reads the whole source again.
    pub(crate) fn open(
        catalog: &Path,
        digest: &str,
        region: Region,
        disk: &DiskIdentity,
    ) -> Result<(Self, Saved)> {
        let path = progress_path(catalog);
        let existed = path.try_exists()?;
        let stale = |why: &str| {
            Error::Invalid(format!(
                "{} holds progress of an interrupted scan that cannot be continued ({why}). Delete that file to start over, or use another --catalog.",
                path.display()
            ))
        };
        let db = Connection::open(&path).map_err(|_| stale("it cannot be opened"))?;
        db.execute_batch(
            "PRAGMA locking_mode=EXCLUSIVE; PRAGMA journal_mode=DELETE; PRAGMA temp_store=MEMORY;
             BEGIN IMMEDIATE;
             CREATE TABLE IF NOT EXISTS scan_progress(id INTEGER PRIMARY KEY CHECK(id=1), format INTEGER, tool TEXT, sha256 TEXT, region_start INTEGER, region_len INTEGER, journal_done INTEGER, groups_done INTEGER, groups_total INTEGER, state TEXT, identity TEXT);
             CREATE TABLE IF NOT EXISTS progress_rows(seq INTEGER PRIMARY KEY, inferred INTEGER, record_json TEXT);
             COMMIT;",
        )
        .map_err(|_| stale("it is in use by another scan or is not a necrofs progress file"))?;
        let mut saved = Saved::default();
        let header = db
            .query_row(
                "SELECT format,tool,sha256,region_start,region_len,journal_done,state FROM scan_progress",
                [],
                |r| {
                    Ok((
                        r.get::<_, u32>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, bool>(5)?,
                        r.get::<_, Option<String>>(6)?,
                    ))
                },
            )
            .map(Some)
            .or_else(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                e => Err(e),
            })
            .map_err(|_| stale("its contents are unreadable"))?;
        let mut stored = 0;
        match header {
            None if existed
                && db.query_row("SELECT count(*) FROM progress_rows", [], |r| {
                    r.get::<_, i64>(0)
                })? != 0 =>
            {
                return Err(stale("its header is missing"));
            }
            None => {
                db.execute(
                    "INSERT INTO scan_progress VALUES(1,?,?,?,?,?,0,0,0,NULL,?)",
                    params![
                        PROGRESS_FORMAT,
                        env!("CARGO_PKG_VERSION"),
                        digest,
                        region.start as i64,
                        region.len as i64,
                        serde_json::to_string(disk)?
                    ],
                )?;
            }
            Some((format, tool, sha256, start, len, journal_done, state)) => {
                if format != PROGRESS_FORMAT || tool != env!("CARGO_PKG_VERSION") {
                    return Err(stale("it was written by another necrofs version"));
                }
                if sha256 != digest {
                    return Err(stale("the source bytes are different now"));
                }
                if (start, len) != (region.start as i64, region.len as i64) {
                    return Err(stale("another byte range is selected now"));
                }
                let mut journal = Vec::new();
                let mut q =
                    db.prepare("SELECT inferred,record_json FROM progress_rows ORDER BY seq")?;
                for item in
                    q.query_map([], |r| Ok((r.get::<_, bool>(0)?, r.get::<_, String>(1)?)))?
                {
                    let (inferred, record) = item?;
                    let candidate: Candidate = serde_json::from_str(&record)?;
                    if inferred {
                        saved.inferred.push(candidate);
                    } else {
                        journal.push(candidate);
                    }
                }
                stored = saved.inferred.len();
                if journal_done {
                    saved.journal_rows = Some(journal);
                    saved.state = state;
                } else {
                    saved.inferred.clear();
                    stored = 0;
                }
            }
        }
        Ok((Self { db, path, stored }, saved))
    }

    /// Record the finished journal phase so that a later run need not read candidate data again.
    pub(crate) fn journal_done(&mut self, rows: &[Candidate]) -> Result<()> {
        let tx = self.db.transaction()?;
        tx.execute("DELETE FROM progress_rows", [])?;
        {
            let mut q = tx.prepare("INSERT INTO progress_rows VALUES(NULL,0,?)")?;
            for row in rows {
                q.execute([serde_json::to_string(row)?])?;
            }
        }
        tx.execute("UPDATE scan_progress SET journal_done=1,state=NULL", [])?;
        tx.commit()?;
        self.stored = 0;
        Ok(())
    }

    /// Record one block-group boundary: the search state and the candidates inferred since
    /// the previous checkpoint. `inferred` holds every inferred candidate so far.
    pub(crate) fn checkpoint(
        &mut self,
        state: &str,
        inferred: &[Candidate],
        groups_done: u64,
        groups_total: u64,
    ) -> Result<()> {
        let tx = self.db.transaction()?;
        {
            let mut q = tx.prepare("INSERT INTO progress_rows VALUES(NULL,1,?)")?;
            for row in inferred.get(self.stored..).unwrap_or_default() {
                q.execute([serde_json::to_string(row)?])?;
            }
        }
        tx.execute(
            "UPDATE scan_progress SET state=?,groups_done=?,groups_total=?",
            params![state, groups_done as i64, groups_total as i64],
        )?;
        tx.commit()?;
        self.stored = inferred.len();
        Ok(())
    }

    /// Remove the progress file once the catalog it led to has been published.
    pub(crate) fn finish(self) -> Result<()> {
        let path = self.path.clone();
        self.db.close().map_err(|(_, e)| e)?;
        match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }
}
