//! Build an unmounted Ext filesystem privately, verify it, then publish to the chosen target.
mod archive;
use crate::{
    cli::{Dump, TargetKind},
    error::{Error, Result},
    fs_ext::{attributes::Attributes, live, recovery::Candidate, superblock::Superblock},
    safety::{guard::Source, reader::BlockReader},
};
pub(crate) use archive::Formatter;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Seek, SeekFrom, Write},
    os::fd::AsRawFd,
    os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use tempfile::NamedTempFile;

const MIB: u64 = 1 << 20;

pub(crate) struct Destination {
    pub path: PathBuf,
    pub parent: PathBuf,
    parent_handle: File,
    block: Option<Source>,
    mkfs_args: Vec<String>,
}

#[derive(Serialize)]
pub(crate) struct Plan<'a> {
    pub target: &'a Path,
    pub files: usize,
    pub required_bytes: u64,
    pub size_bytes: u64,
}

/// Check the final directory entry without following a symlink at the destination.
pub(crate) fn check_file_destination(path: &Path, kind: TargetKind) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m)
            if kind == TargetKind::Directory
                && m.is_dir()
                && fs::read_dir(path)?.next().is_none() =>
        {
            Ok(())
        }
        Ok(_) => Err(Error::Output(
            "dump requires a new image or a new or empty directory".into(),
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

impl Destination {
    /// Resolve and check all user-selected write paths before opening the catalog.
    pub fn check(opts: &Dump, src: &Source) -> Result<Self> {
        let path = std::path::absolute(&opts.target)?;
        let kind = opts.target_kind;
        if kind == TargetKind::Directory
            && (opts.size.is_some() || !opts.mkfs_option.is_empty() || opts.fs_type.is_some())
            || kind != TargetKind::Block && opts.i_understand_this_erases.is_some()
            || kind != TargetKind::Directory && opts.no_verify_hash
        {
            return Err(Error::Output("incompatible destination options".into()));
        }
        let mut block = None;
        let catalog = std::path::absolute(&opts.scan.catalog)?;
        let parent = if kind == TargetKind::Block {
            let confirmation = opts
                .i_understand_this_erases
                .as_deref()
                .map(Path::as_os_str);
            if (!opts.dry_run || confirmation.is_some())
                && confirmation != Some(opts.target.as_os_str())
            {
                return Err(Error::Output(
                    "repeat the exact target path with --i-understand-this-erases".into(),
                ));
            }
            let target = src.guard_block(&path)?;
            target.guard_catalog(&catalog)?;
            block = Some(target);
            catalog.parent()
        } else {
            src.assert_not_on_source(&path)?;
            check_file_destination(&path, kind)?;
            path.parent()
        }
        .ok_or_else(|| Error::Output("missing staging parent".into()))?
        .canonicalize()?;
        let parent_handle = File::open(&parent)?;
        // Use this open directory for staging and publication, even if a
        // symlink in the supplied path is retargeted during a long recovery.
        let anchored = PathBuf::from(format!("/proc/self/fd/{}", parent_handle.as_raw_fd()));
        if kind != TargetKind::Directory {
            src.guard_image_parent(&anchored)?;
            if let Some(target) = &block {
                target.guard_image_parent(&anchored)?;
            }
            let catalog_parent = catalog
                .parent()
                .ok_or_else(|| Error::Output("missing catalog parent".into()))?
                .canonicalize()?;
            src.guard_image_parent(&catalog_parent)?;
            if kind == TargetKind::Image
                && path.file_name() == catalog.file_name()
                && parent == catalog_parent
            {
                return Err(Error::Output("catalog and image paths coincide".into()));
            }
        } else {
            src.guard_staging_parent(&anchored)?;
        }
        let mut mkfs_args = Vec::new();
        for option in &opts.mkfs_option {
            let (key, value) = option
                .split_once('=')
                .ok_or_else(|| Error::Output("expected mkfs key=value".into()))?;
            let flag = match key {
                "label" if value.len() <= 16 && !value.chars().any(char::is_control) => "-L",
                "block-size" if matches!(value, "1024" | "2048" | "4096") => "-b",
                "reserved-percent" if value.parse::<u8>().is_ok_and(|n| n <= 10) => "-m",
                _ => return Err(Error::Output(format!("unsupported mkfs option {key}"))),
            };
            mkfs_args.extend([flag.to_owned(), value.to_owned()]);
        }
        Ok(Self {
            path,
            parent: anchored,
            parent_handle,
            block,
            mkfs_args,
        })
    }

    /// Estimate from selected file sizes, paths and serialized catalog metadata, with checked arithmetic.
    pub fn plan(
        &self,
        opts: &Dump,
        rows: &mut dyn Iterator<Item = &Candidate>,
        warnings: &[String],
        catalog_bytes: u64,
    ) -> Result<Plan<'_>> {
        let mut shared_catalog = catalog_bytes;
        if catalog_bytes != 0 {
            let catalog = std::path::absolute(&opts.scan.catalog)?;
            let parent = catalog
                .parent()
                .ok_or_else(|| Error::Output("missing catalog parent".into()))?;
            if fs::metadata(parent)?.dev() != self.parent_handle.metadata()?.dev() {
                ensure_space(available_bytes(parent)?, catalog_bytes)?;
                shared_catalog = 0;
            }
        }
        self.plan_with_space(
            opts,
            rows,
            warnings,
            shared_catalog,
            available_bytes(&self.parent)?,
        )
    }

    fn plan_with_space(
        &self,
        opts: &Dump,
        rows: &mut dyn Iterator<Item = &Candidate>,
        warnings: &[String],
        catalog_bytes: u64,
        available: u64,
    ) -> Result<Plan<'_>> {
        let overflow = || Error::Output("capacity estimate overflow".into());
        let disk = opts.target_kind != TargetKind::Directory;
        if !disk && opts.size.is_some() {
            return Err(Error::Output(
                "--size requires an image or block target".into(),
            ));
        }
        // Fixed files, their containing directory, log and pretty-printed warnings.
        let mut sidecars = (serde_json::to_vec_pretty(warnings)?.len() as u64)
            .checked_mul(3)
            .and_then(|n| n.checked_add(16_384))
            .ok_or_else(overflow)?;
        let mut data = 0u64;
        let mut files = 0;
        for c in rows {
            files += 1;
            let levels = c.event.path.split('/').count() as u64;
            let record = serde_json::to_vec_pretty(c)?.len() as u64;
            sidecars = record
                .checked_mul(3)
                .and_then(|n| n.checked_add(4096))
                .and_then(|n| n.checked_add(sidecars))
                .ok_or_else(overflow)?;
            data = levels
                .checked_mul(16_384)
                .and_then(|n| n.checked_add(c.event.size))
                .and_then(|n| n.checked_add(data))
                .ok_or_else(overflow)?;
        }
        let tree = data.checked_add(sidecars).ok_or_else(overflow)?;
        let required = if disk {
            let total = tree.checked_add(16 * MIB).ok_or_else(overflow)?;
            total
                .checked_add(total / 4)
                .and_then(|n| n.checked_next_multiple_of(MIB))
                .ok_or_else(overflow)?
        } else {
            tree
        };
        let size = opts.size.unwrap_or(required);
        if disk && (size < required || !size.is_multiple_of(4096)) {
            return Err(Error::Output(format!(
                "need at least {required} bytes and a multiple of 4096"
            )));
        }
        if let Some(t) = &self.block {
            let capacity =
                crate::safety::platform::linux::exclusive_capacity(&t.path, &t.metadata)?;
            if capacity < size {
                return Err(Error::Output(format!(
                    "target has {capacity} bytes, need {size}"
                )));
            }
        }
        let staging = size
            .checked_add(if disk { tree } else { 0 })
            .and_then(|n| n.checked_add(catalog_bytes))
            .ok_or_else(overflow)?;
        ensure_space(available, staging)?;
        Ok(Plan {
            target: &self.path,
            files,
            required_bytes: required,
            size_bytes: size,
        })
    }

    /// Format only a private file. An exclusive device handle is acquired only after the image passes verification.
    pub fn publish(
        &self,
        src: &Source,
        mut image: NamedTempFile,
        files: &Expected,
        progress: &crate::progress::Progress,
    ) -> Result<()> {
        let size = image.as_file().metadata()?.len();
        let entries = read_tree(image.path(), &image.as_file().metadata()?, false, None)?;
        let mut script = tempfile::tempfile_in(&self.parent)?;
        for e in entries {
            if let Some(ExpectedFile {
                attributes: Some(a),
                ..
            }) = files.get(&e.path)
            {
                let ino = e.inode;
                for (key, value) in [("mode", u32::from(a.mode)), ("uid", a.uid), ("gid", a.gid)] {
                    writeln!(script, "sif <{ino}> {key} {value}")?;
                }
                for (key, stamp) in [
                    ("atime", Some(&a.atime)),
                    ("mtime", Some(&a.mtime)),
                    ("ctime", Some(&a.ctime)),
                    ("crtime", a.crtime.as_ref()),
                ] {
                    if let Some(t) = stamp {
                        writeln!(script, "sif <{ino}> {key} @{}", t.seconds_low)?;
                        writeln!(script, "sif <{ino}> {key}_extra {}", t.extra)?;
                    }
                }
            }
        }
        script.rewind()?;
        let (mut debugfs, pinned) = archive::image_tool("/usr/sbin/debugfs", image.as_file());
        let output = debugfs
            .args(["-w", "-f", "-"])
            .arg(pinned)
            .stdin(script)
            .stdout(Stdio::null())
            .output()?;
        if !output.status.success() {
            return Err(Error::Invalid(format!(
                "debugfs: {}",
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        image.as_file().sync_all()?;
        verify(image.path(), &image.as_file().metadata()?, files, progress)?;
        let fresh = Source::resolve(&src.path)?;
        fresh.require_unmounted()?;
        if !src.same_storage(&fresh) {
            return Err(Error::Output(
                "source identity or mount state changed during dump".into(),
            ));
        }
        if let Some(planned) = &self.block {
            let current = fresh.guard_block(&self.path)?;
            if !current.same_storage(planned) || current.path != planned.path {
                return Err(Error::Output("block target changed".into()));
            }
            let mut device = OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_EXCL | libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&current.path)
                .map_err(|e| Error::Output(format!("cannot claim exclusive block target: {e}")))?;
            let meta = device.metadata()?;
            if !meta.file_type().is_block_device()
                || meta.rdev() != planned.metadata.rdev()
                || meta.ino() != planned.metadata.ino()
                || device.seek(SeekFrom::End(0))? < size
            {
                return Err(Error::Output("block identity or capacity changed".into()));
            }
            if !fresh.guard_block(&self.path)?.same_storage(planned) {
                return Err(Error::Output(
                    "block backing store changed before writing".into(),
                ));
            }
            device.rewind()?;
            image.as_file_mut().rewind()?;
            if io::copy(image.as_file_mut(), &mut device)? != size {
                return Err(Error::Invalid("incomplete filesystem transfer".into()));
            }
            device.sync_all()?;
            // SAFETY: BLKFLSBUF has no pointer argument. This exclusive descriptor
            // still identifies the checked output device, never the source.
            if unsafe {
                libc::ioctl(
                    device.as_raw_fd(),
                    linux_raw_sys::ioctl::BLKFLSBUF.into(),
                    0,
                )
            } < 0
            {
                return Err(Error::Invalid(format!(
                    "cannot invalidate block target cache before readback: {}",
                    io::Error::last_os_error()
                )));
            }
            verify(&current.path, &meta, files, progress)?;
        } else {
            src.assert_not_on_source(&self.path)?;
            src.guard_image_parent(&self.parent)?;
            let parent = self
                .path
                .parent()
                .ok_or_else(|| Error::Output("missing image parent".into()))?
                .metadata()?;
            let anchor = self.parent_handle.metadata()?;
            if (parent.dev(), parent.ino()) != (anchor.dev(), anchor.ino()) {
                return Err(Error::Output("image parent changed".into()));
            }
            let name = self
                .path
                .file_name()
                .ok_or_else(|| Error::Output("missing image filename".into()))?;
            let published = image
                .persist_noclobber(self.parent.join(name))
                .map_err(|e| Error::Output(e.error.to_string()))?;
            BlockReader::open(&self.path, &published.metadata()?)?;
            self.parent_handle.sync_all()?;
        }
        Ok(())
    }
}

#[derive(Deserialize)]
pub(crate) struct ExpectedFile {
    #[serde(rename = "content_sha256")]
    pub hash: String,
    pub size: u64,
    pub attributes: Option<Attributes>,
}
pub(crate) type Expected = BTreeMap<String, ExpectedFile>;

/// Read the path, size, attributes and content hash from each serialized manifest row.
pub(crate) fn manifest_files(rows: &[serde_json::Value]) -> Result<Expected> {
    let mut files = Expected::new();
    for row in rows {
        let output = row["output"]
            .as_str()
            .ok_or_else(|| Error::Invalid("missing manifest output path".into()))?;
        let path = match row["output_encoding"].as_str() {
            None => crate::fs_ext::escaped(output.as_bytes()),
            Some("percent-bytes") => output.to_owned(),
            Some(_) => return Err(Error::Invalid("unknown manifest path encoding".into())),
        };
        let file = ExpectedFile::deserialize(row)?;
        let inferred = matches!(
            row["engine"].as_str(),
            Some("orphan" | "carve" | "auxiliary")
        ) && row["ok"] == false
            && row["status"] != "VERIFIED"
            && file.attributes.is_none();
        if !inferred
            && !file
                .attributes
                .as_ref()
                .is_some_and(|a| a.mode & 0xf000 == 0x8000)
        {
            return Err(Error::Invalid(
                "missing historical regular-file attributes".into(),
            ));
        }
        if files.insert(format!("/{path}"), file).is_some() {
            return Err(Error::Invalid("duplicate manifest output path".into()));
        }
    }
    Ok(files)
}

fn read_tree(
    path: &Path,
    meta: &fs::Metadata,
    hashes: bool,
    phase: Option<&mut crate::progress::Phase<'_>>,
) -> Result<Vec<live::Entry>> {
    let mut reader = BlockReader::open(path, meta)?;
    let fs = Superblock::read(&mut reader)?;
    let entries = live::walk_entries(&mut reader, &fs, hashes, phase)?;
    if !reader.bad_ranges.is_empty() {
        return Err(Error::Invalid("read errors on new filesystem".into()));
    }
    Ok(entries)
}

fn verify(
    path: &Path,
    meta: &fs::Metadata,
    files: &Expected,
    progress: &crate::progress::Progress,
) -> Result<()> {
    let mut seen = std::collections::BTreeSet::new();
    let mut phase = progress.phase(
        "verify_files",
        "Verifying exported files",
        files.len() as u64,
    )?;
    for entry in read_tree(path, meta, true, Some(&mut phase))? {
        if entry.kind == "directory" {
            continue;
        }
        let ok = files.get(&entry.path).is_some_and(|f| {
            let mut actual = entry.attributes;
            if f.attributes.as_ref().is_some_and(|a| a.crtime.is_none()) {
                actual.crtime = None;
            }
            entry.sha256.as_ref() == Some(&f.hash)
                && entry.size == f.size
                && f.attributes.as_ref().is_none_or(|a| *a == actual)
        });
        if !ok || !seen.insert(entry.path.clone()) {
            return Err(Error::Invalid(format!(
                "output hash or metadata mismatch: {}",
                entry.path
            )));
        }
    }
    if seen.len() != files.len() {
        return Err(Error::Invalid("files missing from new filesystem".into()));
    }
    Ok(())
}

fn ensure_space(available: u64, required: u64) -> Result<()> {
    if required > available {
        return Err(Error::Output(format!(
            "staging filesystem has {available} bytes available, need {required}"
        )));
    }
    Ok(())
}

pub(crate) fn available_bytes(parent: &Path) -> Result<u64> {
    let directory = File::open(parent)?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: fd remains open; fstatvfs initializes one aligned statvfs on success.
    let status = unsafe { libc::fstatvfs(directory.as_raw_fd(), stat.as_mut_ptr()) };
    if status < 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: the call succeeded and initialized the structure.
    let stat = unsafe { stat.assume_init() };
    Ok(stat.f_bavail.saturating_mul(stat.f_frsize))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::FileExt;

    fn plan_empty(kind: &str, available: u64, catalog_bytes: u64) -> Result<u64> {
        plan_case(kind, available, catalog_bytes, None, &[])
    }

    fn plan_case(
        kind: &str,
        available: u64,
        catalog_bytes: u64,
        size: Option<u64>,
        rows: &[Candidate],
    ) -> Result<u64> {
        use crate::cli::{Cli, Cmd};
        use clap::Parser;
        let dir = tempfile::tempdir().unwrap();
        let dest = Destination {
            path: dir.path().join("out"),
            parent: dir.path().into(),
            parent_handle: File::open(dir.path()).unwrap(),
            block: None,
            mkfs_args: Vec::new(),
        };
        let Cmd::Dump(mut opts) = Cli::parse_from([
            "necrofs",
            "dump",
            "--source",
            "input",
            "--catalog",
            "db",
            "--target",
            "out",
            "--target-kind",
            kind,
        ])
        .command
        else {
            unreachable!()
        };
        opts.size = size;
        dest.plan_with_space(&opts, &mut rows.iter(), &[], catalog_bytes, available)
            .map(|p| p.size_bytes)
    }
    #[test]
    fn image_needs_room_for_staging_files() {
        let image = plan_empty("image", u64::MAX, 0).unwrap();
        assert!(plan_empty("image", image + MIB, 0).is_ok());
        assert!(matches!(
            plan_empty("image", image + MIB, MIB),
            Err(Error::Output(_))
        ));
        assert!(matches!(
            plan_empty("image", image, 0),
            Err(Error::Output(_))
        ));
    }
    #[test]
    fn disk_staging_reserves_nonempty_tree() {
        let row: Candidate = serde_json::from_value(serde_json::json!({
            "ino":12, "generation":1, "size":8*MIB, "mtime":0, "uid":0,
            "name":"file", "path":"/dir/file", "name_evidence":[], "runs":[],
            "kind":"DELETED", "status":"UNVERIFIED", "trusted":false,
            "engine":"journal", "free_block_ratio":1.0, "damaged_ranges":[], "content_sha256":""
        }))
        .unwrap();
        let rows = [row];
        let tree = plan_case("directory", u64::MAX, 0, None, &rows).unwrap();
        for kind in ["image", "block"] {
            let size = 64 * MIB;
            let catalog = MIB;
            let needed = size + tree + catalog;
            assert!(
                matches!(
                    plan_case(kind, needed - 1, catalog, Some(size), &rows),
                    Err(Error::Output(_))
                ),
                "{kind}"
            );
            assert_eq!(
                plan_case(kind, needed, catalog, Some(size), &rows).unwrap(),
                size
            );
        }
    }

    #[test]
    fn directory_size_cannot_override_space_plan() {
        assert!(matches!(
            plan_case("directory", 0, 0, Some(0), &[]),
            Err(Error::Output(_))
        ));
    }

    #[test]
    fn directory_needs_no_minimum_image() {
        assert!(plan_empty("directory", MIB, 0).is_ok());
    }

    #[test]
    fn readback_detects_a_changed_byte_after_formatting() {
        let work = tempfile::tempdir_in(".").unwrap();
        let fixture = Path::new("tests/fixtures/images/F1");
        let image = work.path().join("disposable.img");
        let decompressed = Command::new("zstd")
            .args(["-qd"])
            .arg(fixture.join("before.img.zst"))
            .arg("-o")
            .arg(&image)
            .status()
            .unwrap();
        assert!(decompressed.success());
        let meta = image.metadata().unwrap();
        let oracle: serde_json::Value =
            serde_json::from_reader(File::open(fixture.join("expected.json")).unwrap()).unwrap();
        let mut expected = Expected::new();
        for f in oracle["files"].as_array().unwrap() {
            expected.insert(
                f["path"].as_str().unwrap().into(),
                ExpectedFile {
                    hash: f["sha256"].as_str().unwrap().into(),
                    size: f["size"].as_u64().unwrap(),
                    attributes: None,
                },
            );
        }
        verify(
            &image,
            &meta,
            &expected,
            &crate::progress::Progress::new(false),
        )
        .unwrap();
        let row = &oracle["files"][0];
        let offset = row["runs"][0]["physical"].as_u64().unwrap() * 4096;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&image)
            .unwrap();
        let mut byte = [0; 1];
        file.read_exact_at(&mut byte, offset).unwrap();
        file.write_all_at(&[byte[0] ^ 1], offset).unwrap();
        file.sync_all().unwrap();
        let error = verify(
            &image,
            &meta,
            &expected,
            &crate::progress::Progress::new(false),
        )
        .unwrap_err();
        assert_eq!(error.code(), 1);
        assert!(error.to_string().contains(row["path"].as_str().unwrap()));
    }
}
