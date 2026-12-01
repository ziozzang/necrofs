use crate::{
    catalog::{self, Snapshot},
    cli::{Dump, Scan},
    error::{Error, Result},
    fs_ext::{
        history,
        recovery::{Candidate, Recovery},
        superblock::Superblock,
    },
    safety::{guard::Source, reader::BlockReader},
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    ffi::OsString,
    fs::{self, File, FileTimes},
    io::{self, Write},
    os::unix::{
        ffi::{OsStrExt, OsStringExt},
        fs::PermissionsExt,
    },
    path::{Path, PathBuf},
    time::{Duration, UNIX_EPOCH},
};

struct Evidence {
    source: Source,
    reader: BlockReader,
    fs: Superblock,
}
impl Evidence {
    fn open(opts: &Scan, target: Option<&Path>) -> Result<Self> {
        let source = Source::resolve(&opts.source)?;
        source.guard_catalog(&opts.catalog)?;
        if let Some(p) = target {
            source.assert_not_on_source(p)?
        }
        if source.mounted_rw {
            return Err(Error::Live);
        }
        let mut reader = BlockReader::open(&source.path, &source.metadata)?;
        let fs = Superblock::read(&mut reader)?;
        Ok(Self { source, reader, fs })
    }
    fn digest(&mut self) -> Result<String> {
        let mut scratch = vec![0; 1024 * 1024];
        let mut hash = Sha256::new();
        let mut pos = 0;
        while pos < self.reader.length {
            let n = (self.reader.length - pos).min(scratch.len() as u64) as usize;
            self.reader.read(pos, &mut scratch[..n])?;
            hash.update(&scratch[..n]);
            pos += n as u64;
        }
        Ok(format!("{:x}", hash.finalize()))
    }
    fn inventory(&mut self, opts: &Scan) -> Result<(String, Snapshot)> {
        let digest = self.digest()?;
        if !opts.catalog.try_exists()? {
            let mut h = history::read(&mut self.reader, &self.fs)?;
            let mut r = Recovery::new(&mut self.reader, &self.fs, &h.journal)?;
            let rows = std::mem::take(&mut h.events)
                .into_iter()
                .map(|e| r.stream(e, &mut io::sink()))
                .collect::<Result<Vec<_>>>()?;
            if self.digest()? != digest {
                return Err(Error::Invalid("source changed during scan".into()));
            }
            if !self.reader.bad_ranges.is_empty() {
                h.journal.warnings.push("BAD_RANGES".into());
            }
            self.source.guard_catalog(&opts.catalog)?;
            catalog::save(&opts.catalog, &digest, self.fs.needs_recovery, &h, &rows)?;
        }
        Ok((digest.clone(), catalog::load(opts, &digest)?))
    }
}

/// Build or reopen a source-bound catalog and summarize the selected candidates.
pub(crate) fn scan(opts: Scan) -> Result<()> {
    let mut input = Evidence::open(&opts, None)?;
    let (digest, view) = input.inventory(&opts)?;
    let verified = view
        .rows
        .iter()
        .filter(|c| c.event.status == "VERIFIED")
        .count();
    if opts.json {
        crate::json(
            &json!({"source_sha256":digest,"candidates":view.rows.len(),"verified":verified,"needs_recovery":view.dirty,"replayed_blocks":view.replayed,"warnings":view.warnings}),
        )
    } else {
        for w in view.warnings {
            eprintln!("Warning: {w}")
        }
        writeln!(
            io::stdout().lock(),
            "{} candidates, {} verified in {}",
            view.rows.len(),
            verified,
            opts.catalog.display()
        )?;
        Ok(())
    }
}
fn relative_path(c: &Candidate, flat: bool, used: &mut BTreeSet<PathBuf>) -> Result<PathBuf> {
    let raw = c
        .event
        .path
        .strip_prefix('/')
        .ok_or_else(|| Error::Invalid("catalog path is not absolute".into()))?;
    let mut decoded = PathBuf::new();
    for component in raw.split('/') {
        let mut bytes = Vec::new();
        let mut it = component.bytes();
        while let Some(b) = it.next() {
            if b == b'%' {
                let mut hex = || {
                    it.next()
                        .and_then(|v| char::from(v).to_digit(16))
                        .ok_or_else(|| Error::Invalid("invalid escaped filename".into()))
                };
                bytes.push((hex()? * 16 + hex()?) as u8);
            } else {
                bytes.push(b)
            }
        }
        if bytes.is_empty()
            || bytes == b"."
            || bytes == b".."
            || bytes.contains(&0)
            || bytes.contains(&b'/')
        {
            return Err(Error::Invalid("invalid recovered path component".into()));
        }
        decoded.push(OsString::from_vec(bytes));
    }
    let name = decoded
        .file_name()
        .ok_or_else(|| Error::Invalid("missing name".into()))?;
    let mut p = Path::new(if c.event.status == "VERIFIED" {
        "files"
    } else {
        "files_partial"
    })
    .join(if flat { Path::new(name) } else { &decoded });
    if !used.insert(p.clone()) {
        let mut suffix = name.to_owned();
        suffix.push(format!(".inode-{}-{}", c.event.ino, c.event.generation));
        p.set_file_name(suffix);
        if !used.insert(p.clone()) {
            return Err(Error::Invalid("recovered output name collision".into()));
        }
    }
    Ok(p)
}

/// Stage a complete dump privately and publish only after checking all output and source bytes.
pub(crate) fn dump(opts: Dump) -> Result<()> {
    let mut input = Evidence::open(&opts.scan, Some(&opts.target))?;
    let target = std::path::absolute(&opts.target)?;
    if let Ok(m) = fs::symlink_metadata(&target)
        && (!m.is_dir() || fs::read_dir(&target)?.next().is_some())
    {
        return Err(Error::Output(
            "dump requires a new or empty directory".into(),
        ));
    }
    let parent = target
        .parent()
        .ok_or_else(|| Error::Output("invalid target directory".into()))?;
    input.source.assert_not_on_source(parent)?;
    let (digest, view) = input.inventory(&opts.scan)?;
    let staging = tempfile::Builder::new()
        .prefix(".necrofs-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(parent)?;
    input.source.assert_not_on_source(staging.path())?;
    let mut recovery = Recovery::for_dump(&mut input.reader, &input.fs)?;
    let mut manifest = Vec::new();
    let mut used = BTreeSet::new();
    for c in view.rows {
        let relative = relative_path(&c, opts.no_preserve_tree, &mut used)?;
        let path = staging.path().join(&relative);
        let directory = path
            .parent()
            .ok_or_else(|| Error::Invalid("missing output parent".into()))?;
        fs::create_dir_all(directory)?;
        let mut file = File::create_new(&path)?;
        let computed = recovery.stream(c.event.clone(), &mut file)?;
        if computed.content_sha256 != c.content_sha256
            || computed.event.status != c.event.status
            || computed.damaged_ranges != c.damaged_ranges
        {
            return Err(Error::Invalid(
                "dump bytes or allocation differ from catalog".into(),
            ));
        }
        file.flush()?;
        if !opts.no_verify_hash {
            let mut check = Sha256::new();
            io::copy(&mut File::open(&path)?, &mut check)?;
            if format!("{:x}", check.finalize()) != c.content_sha256 {
                return Err(Error::Invalid("recovered output hash mismatch".into()));
            }
        }
        let seconds = Duration::from_secs(c.event.mtime.unsigned_abs());
        let mtime = if c.event.mtime < 0 {
            UNIX_EPOCH.checked_sub(seconds)
        } else {
            UNIX_EPOCH.checked_add(seconds)
        }
        .ok_or_else(|| Error::Invalid("mtime out of range".into()))?;
        file.set_times(FileTimes::new().set_modified(mtime))?;
        let mut row = serde_json::to_value(&c)?;
        row["ok"] = json!(c.event.status == "VERIFIED" && !opts.no_verify_hash);
        if let Some(s) = relative.to_str() {
            row["output"] = json!(s);
        } else {
            let encoded: String = relative
                .as_os_str()
                .as_bytes()
                .iter()
                .map(|&b| {
                    if (0x20..0x7f).contains(&b) && b != b'%' {
                        char::from(b).to_string()
                    } else {
                        format!("%{b:02X}")
                    }
                })
                .collect();
            row["output"] = json!(encoded);
            row["output_encoding"] = json!("percent-bytes");
        }
        manifest.push(row);
    }
    let mut log = File::create_new(staging.path().join("recovery.log"))?;
    writeln!(
        log,
        "necrofs {}\nSource SHA-256: {digest}\nCandidates written: {}\nMetadata blocks replayed: {}",
        env!("CARGO_PKG_VERSION"),
        manifest.len(),
        view.replayed
    )?;
    for w in &view.warnings {
        writeln!(log, "Warning: {w}")?;
    }
    let result = json!({"source_sha256":digest,"warnings":view.warnings,"replayed_blocks":view.replayed,"files":manifest});
    let mut file = File::create_new(staging.path().join("manifest.json"))?;
    serde_json::to_writer_pretty(&mut file, &result)?;
    writeln!(file)?;
    if input.digest()? != digest {
        return Err(Error::Invalid("source changed during dump".into()));
    }
    input.source.assert_not_on_source(&target)?;
    fs::rename(staging.path(), &target)?;
    let _published = staging.keep();
    if opts.scan.json {
        crate::json(&result)
    } else {
        writeln!(
            io::stdout().lock(),
            "{} candidates written to {}",
            manifest.len(),
            target.display()
        )?;
        Ok(())
    }
}
