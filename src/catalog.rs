//! SQLite snapshots are built privately, then published without clobbering another scan.
use crate::{
    cli::Scan,
    error::{Error, Result},
    fs_ext::{history::History, recovery::Candidate},
};
use rusqlite::{Connection, OpenFlags, params};
use std::{
    fs::Permissions,
    os::unix::{ffi::OsStrExt, fs::PermissionsExt},
    path::Path,
};

const SCHEMA: &str = r#"
CREATE TABLE source(schema_version INTEGER, sha256 TEXT, needs_recovery INTEGER, replayed_blocks INTEGER, warnings TEXT);
CREATE TABLE journal_tx(seq INTEGER, first_jblk INTEGER, commit_time INTEGER, n_blocks INTEGER, csum_ok INTEGER);
CREATE TABLE journal_inode_versions(ino INTEGER, seq INTEGER, jblk INTEGER, generation INTEGER, mode INTEGER, uid INTEGER, size INTEGER, mtime INTEGER, ctime INTEGER, dtime INTEGER, links INTEGER, flags INTEGER, extents_json TEXT, csum_ok INTEGER);
CREATE TABLE journal_dirents(dir_fs_block INTEGER, dir_ino INTEGER, seq INTEGER, ino INTEGER, name TEXT, file_type INTEGER, csum_ok INTEGER);
CREATE TABLE io_edges(source TEXT,operation TEXT,target_name TEXT,PRIMARY KEY(source,operation,target_name));
CREATE TABLE candidates(ino INTEGER,generation INTEGER,path TEXT,engine TEXT,status TEXT,uid INTEGER,mtime INTEGER,deleted_at INTEGER,deleted_seq INTEGER,size_exact INTEGER,free_block_ratio REAL,damaged_ranges_json TEXT,content_sha256 TEXT,record_json TEXT,PRIMARY KEY(ino,generation));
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

/// Store the complete candidate inventory and journal evidence in a transaction.
pub(crate) fn save(
    path: &Path,
    digest: &str,
    dirty: bool,
    h: &History,
    rows: &[Candidate],
) -> Result<bool> {
    let staging = tempfile::Builder::new()
        .prefix(".necrofs-db-")
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(parent(path))?;
    let temp = tempfile::NamedTempFile::new_in(staging.path())?;
    let mut db = Connection::open(temp.path())?;
    db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA temp_store=MEMORY")?;
    let tx = db.transaction()?;
    tx.execute_batch(SCHEMA)?;
    tx.execute(
        "INSERT INTO source VALUES(11,?,?,?,?)",
        params![
            digest,
            dirty,
            h.replayed_blocks as i64,
            serde_json::to_string(&h.journal.warnings)?
        ],
    )?;
    {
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
                i64::try_from(v.size)
                    .map_err(|_| Error::Invalid("inode size out of range".into()))?,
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
        let mut q = tx.prepare("INSERT INTO candidates VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)")?;
        for r in rows {
            let e = &r.event;
            q.execute(params![
                e.ino,
                e.generation,
                e.path,
                match e.evidence.engine {
                    crate::fs_ext::history::Engine::Journal => "journal",
                    crate::fs_ext::history::Engine::Orphan => "orphan",
                    crate::fs_ext::history::Engine::Carve => "carve",
                    crate::fs_ext::history::Engine::Auxiliary => "auxiliary",
                },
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
        }
    }
    tx.commit()?;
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
}

/// Open an immutable catalog without SQLite sidecar I/O and require the exact source digest.
pub(crate) fn load(opts: &Scan, digest: &str) -> Result<Option<Snapshot>> {
    let path = opts.catalog.canonicalize()?;
    let encoded: String = path
        .as_os_str()
        .as_bytes()
        .iter()
        .map(|b| format!("%{b:02X}"))
        .collect();
    let db = Connection::open_with_flags(
        format!("file:{encoded}?immutable=1"),
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; PRAGMA temp_store=MEMORY")?;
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
        1..=10 => return Ok(None), // Recompute confidence from the digest-matched source.
        11 => (),
        _ => return Err(Error::Invalid("unsupported catalog version".into())),
    }
    let mut q = db.prepare("SELECT record_json FROM candidates ORDER BY ino,generation,path")?;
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
        warnings: serde_json::from_str(&warnings)?,
    }))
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
    }) && opts.uid.is_none_or(|uid| Some(uid) == e.uid)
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
