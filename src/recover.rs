use crate::{
    catalog::{self, Snapshot},
    cli::{Dump, Scan, TargetKind},
    error::{Error, Result},
    export::{self, Destination, ExpectedFile},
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
    fn open(source: Source) -> Result<Self> {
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
    fn inventory<T>(
        &mut self,
        opts: &Scan,
        dry_run: bool,
        output: crate::agent::Output,
        prepare: impl Fn(
            &mut dyn Iterator<Item = &Candidate>,
            &[String],
            Option<(&history::History, &[Candidate])>,
        ) -> Result<T>,
    ) -> Result<(String, Snapshot, T)> {
        output.progress("source_hash_bytes", 0, self.reader.length)?;
        let digest = self.digest()?;
        output.progress("source_hash_bytes", self.reader.length, self.reader.length)?;
        let existing = opts.catalog.try_exists()?;
        if existing
            && self.reader.bad_ranges.is_empty()
            && let Some(view) = catalog::load(opts, &digest)?
        {
            let plan = prepare(&mut view.rows.iter(), &view.warnings, None)?;
            return Ok((digest, view, plan));
        }
        let mut h = history::read_with_names(&mut self.reader, &self.fs, true)?;
        let mut r = Recovery::new(&mut self.reader, &self.fs, &h.journal)?;
        let mut rows = std::mem::take(&mut h.events)
            .into_iter()
            .map(|e| r.stream(e, &mut io::sink()))
            .collect::<Result<Vec<_>>>()?;
        // A damaged descriptor can point across groups (flex_bg). Stop inference
        // when we cannot exclude all metadata, retaining already collected evidence.
        let warnings = match r.discover(&h.journal, &mut rows, &mut h.clues) {
            Ok(warnings) => warnings,
            Err(Error::Invalid(reason)) => vec![format!("Inference incomplete: {reason}")],
            Err(e) => return Err(e),
        };
        h.journal.warnings.extend(warnings);
        r.infer_names(&mut h.clues, &mut rows)?;
        if self.digest()? != digest {
            return Err(Error::Invalid("source changed during scan".into()));
        }
        if !self.reader.bad_ranges.is_empty() {
            h.journal.note_read_error();
            for row in &mut rows {
                row.event.mark_read_error();
            }
        }
        let plan = prepare(
            &mut rows.iter().filter(|c| catalog::selected(opts, c)),
            &h.journal.warnings,
            (!existing).then_some((&h, rows.as_slice())),
        )?;
        self.source.guard_catalog(&opts.catalog)?;
        if !existing
            && !dry_run
            && !catalog::save(&opts.catalog, &digest, self.fs.needs_recovery, &h, &rows)?
            && self.reader.bad_ranges.is_empty()
            && let Some(view) = catalog::load(opts, &digest)?
        {
            let plan = prepare(&mut view.rows.iter(), &view.warnings, None)?;
            return Ok((digest, view, plan));
        }
        rows.retain(|c| catalog::selected(opts, c));
        Ok((
            digest,
            Snapshot {
                rows,
                dirty: self.fs.needs_recovery,
                replayed: h.replayed_blocks as i64,
                warnings: h.journal.warnings,
            },
            plan,
        ))
    }
}

/// Build or reopen a source-bound catalog and summarize the selected candidates.
pub(crate) fn scan(opts: Scan, output: crate::agent::Output, list: bool) -> Result<()> {
    let source = Source::resolve(&opts.source)?;
    source.guard_catalog(&opts.catalog)?;
    let mut input = Evidence::open(source)?;
    let (digest, mut view, ()) = input.inventory(&opts, list, output, |_, _, _| Ok(()))?;
    let verified = view
        .rows
        .iter()
        .filter(|c| c.event.status == "VERIFIED")
        .count();
    if list {
        view.rows.sort_by(|a, b| {
            (
                a.event.ino,
                a.event.generation,
                &a.event.path,
                &a.content_sha256,
            )
                .cmp(&(
                    b.event.ino,
                    b.event.generation,
                    &b.event.path,
                    &b.content_sha256,
                ))
        });
        return output
            .report(&json!({"files":view.rows,"warnings":view.warnings,"source_sha256":digest}));
    }
    if opts.json || output.agent {
        output.report(
            &json!({"source_sha256":digest,"candidates":view.rows.len(),"verified":verified,"partial":view.rows.iter().filter(|c| c.event.status == "PARTIAL").count(),"needs_recovery":view.dirty,"replayed_blocks":view.replayed,"warnings":view.warnings}),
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
        let suffix = if let (Some(ino), Some(generation)) = (c.event.ino, c.event.generation) {
            format!(".inode-{ino}-{generation}")
        } else if let Some(run) = c.event.runs.first() {
            format!(".block-{}", run.physical)
        } else {
            ".inferred".into()
        };
        let mut ending = suffix.clone();
        for number in 2u64.. {
            let bytes = name.as_bytes();
            let limit = bytes.len().min(255 - ending.len());
            // Preserve arbitrary Ext filename bytes and avoid splitting a UTF-8 character.
            let mut keep = 0;
            for chunk in bytes.utf8_chunks() {
                let text = chunk.valid();
                if limit - keep <= text.len() {
                    keep += text.floor_char_boundary(limit - keep);
                    break;
                }
                keep += text.len() + chunk.invalid().len().min(limit - keep - text.len());
                if keep == limit {
                    break;
                }
            }
            let mut component = OsString::from_vec(bytes[..keep].to_vec());
            component.push(&ending);
            p.set_file_name(component);
            if used.insert(p.clone()) {
                break;
            }
            ending = format!("{suffix}-{number}");
        }
    }
    Ok(p)
}

/// Stage a complete dump privately and publish only after checking all output and source bytes.
pub(crate) fn dump(opts: Dump, output: crate::agent::Output) -> Result<()> {
    let disk = opts.target_kind != TargetKind::Directory;
    let source = Source::resolve(&opts.scan.source)?;
    source.guard_catalog(&opts.scan.catalog)?;
    let destination = Destination::check(&opts, &source)?;
    let mut input = Evidence::open(source)?;
    let (digest, mut view, plan) = input.inventory(
        &opts.scan,
        opts.dry_run,
        output,
        |rows, warnings, pending| {
            let catalog_bytes = pending
                .map(|(h, all)| catalog::estimated_bytes(h, all))
                .transpose()?
                .unwrap_or(0);
            destination.plan(&opts, rows, warnings, catalog_bytes)
        },
    )?;
    if opts.dry_run {
        return if opts.scan.json || output.agent {
            output.report(&plan)
        } else {
            writeln!(
                io::stdout().lock(),
                "{} files, {} estimated bytes, target {} ({} bytes)",
                plan.files,
                plan.required_bytes,
                plan.target.display(),
                plan.size_bytes
            )?;
            Ok(())
        };
    }
    if disk {
        eprintln!(
            "Writing {} files to {} in a {}-byte filesystem",
            plan.files,
            plan.target.display(),
            plan.size_bytes
        );
        // Catalogs written by earlier versions lack exact inode attributes.
        // Recover them from the same source-bound journal version.
        if view
            .rows
            .iter()
            .any(|c| c.event.ino.is_some() && c.event.attributes.is_none())
        {
            let history = history::read(&mut input.reader, &input.fs)?;
            let mut attrs: std::collections::BTreeMap<_, _> = history
                .events
                .into_iter()
                .map(|e| ((e.ino, e.generation), e.attributes))
                .collect();
            for c in &mut view.rows {
                if c.event.ino.is_some() && c.event.attributes.is_none() {
                    c.event.attributes = attrs.remove(&(c.event.ino, c.event.generation)).flatten();
                }
            }
        }
    }
    let target = &destination.path;
    let parent = &destination.parent;
    let staging = tempfile::Builder::new()
        .prefix(".necrofs-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(parent)?;
    input.source.assert_not_on_source(staging.path())?;
    let mut formatter = disk
        .then(|| export::Formatter::start(&destination, &opts, staging.path(), plan.size_bytes))
        .transpose()?;
    let mut recovery = Recovery::for_dump(&mut input.reader, &input.fs)?;
    let mut manifest = Vec::new();
    let mut used = BTreeSet::new();
    for c in view.rows {
        let relative = relative_path(&c, opts.no_preserve_tree, &mut used)?;
        let path = staging.path().join(&relative);
        let computed = if let Some(formatter) = &mut formatter {
            formatter.file(&relative, c.event.size, |out| {
                recovery.stream(c.event.clone(), out)
            })?
        } else {
            write_directory_file(&mut recovery, &c, &path, !opts.no_verify_hash)?
        };
        if computed.content_sha256 != c.content_sha256
            || computed.event.status != c.event.status
            || computed.damaged_ranges != c.damaged_ranges
        {
            return Err(Error::Invalid(
                "dump bytes or allocation differ from catalog".into(),
            ));
        }
        let mut row = serde_json::to_value(&c)?;
        row["ok"] = json!(c.event.status == "VERIFIED" && !opts.no_verify_hash);
        if let Some(s) = relative.to_str() {
            row["output"] = json!(s);
        } else {
            row["output"] = json!(crate::fs_ext::escaped(relative.as_os_str().as_bytes()));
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
    if !input.reader.bad_ranges.is_empty() && manifest.iter().any(|row| row["ok"] == true) {
        return Err(Error::Invalid(
            "read errors during dump invalidate verified files".into(),
        ));
    }
    if let Some(formatter) = formatter {
        let mut expected = export::manifest_files(&manifest)?;
        let mut manifest_hash = Sha256::new();
        serde_json::to_writer_pretty(&mut manifest_hash, &result)?;
        manifest_hash.update(b"\n");
        expected.insert(
            "/manifest.json".into(),
            ExpectedFile {
                size: file.metadata()?.len(),
                hash: format!("{:x}", manifest_hash.finalize()),
                attributes: None,
            },
        );
        let mut log_hash = Sha256::new();
        let size = io::copy(
            &mut File::open(staging.path().join("recovery.log"))?,
            &mut log_hash,
        )?;
        expected.insert(
            "/recovery.log".into(),
            ExpectedFile {
                size,
                hash: format!("{:x}", log_hash.finalize()),
                attributes: None,
            },
        );
        let image = formatter.finish(staging.path())?;
        destination.publish(&input.source, image, &expected)?;
    } else {
        input.source.assert_not_on_source(target)?;
        fs::rename(staging.path(), target)?;
        let _published = staging.keep();
    }
    if opts.scan.json || output.agent {
        output.report(&result)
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

fn write_directory_file(
    recovery: &mut Recovery<'_>,
    c: &Candidate,
    path: &Path,
    verify: bool,
) -> Result<Candidate> {
    let directory = path
        .parent()
        .ok_or_else(|| Error::Invalid("missing output parent".into()))?;
    fs::create_dir_all(directory)?;
    let mut file = File::create_new(path)?;
    let computed = recovery.stream(c.event.clone(), &mut file)?;
    file.flush()?;
    if verify {
        let mut hash = Sha256::new();
        io::copy(&mut File::open(path)?, &mut hash)?;
        if format!("{:x}", hash.finalize()) != c.content_sha256 {
            return Err(Error::Invalid("recovered output hash mismatch".into()));
        }
    }
    let Some(mtime) = c.event.mtime else {
        return Ok(computed);
    };
    let seconds = Duration::from_secs(mtime.unsigned_abs());
    let mtime = if mtime < 0 {
        UNIX_EPOCH.checked_sub(seconds)
    } else {
        UNIX_EPOCH.checked_add(seconds)
    }
    .ok_or_else(|| Error::Invalid("mtime out of range".into()))?;
    // Ext stores the fractional part after the signed whole second, even before 1970.
    let nanos = c
        .event
        .attributes
        .as_ref()
        .map_or(0, |a| a.mtime.extra >> 2);
    if nanos >= 1_000_000_000 {
        return Err(Error::Invalid("invalid inode mtime nanoseconds".into()));
    }
    let mtime = mtime
        .checked_add(Duration::from_nanos(u64::from(nanos)))
        .ok_or_else(|| Error::Invalid("mtime out of range".into()))?;
    file.set_times(FileTimes::new().set_modified(mtime))?;
    Ok(computed)
}
