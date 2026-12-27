//! Plan where recovered files go, and check what was written before calling it done.
//!
//! Directory output needs nothing but this program. Writing a new Ext image or an Ext
//! block device also needs the Linux tools mke2fs and debugfs, and lives behind
//! `safety::platform::image_export`. Other systems refuse those two target kinds by name.
pub(crate) mod disk_image;
pub(crate) mod names;
use crate::{
    cli::{Dump, TargetKind},
    error::{Error, Result},
    fs_ext::{attributes::Attributes, live, recovery::Candidate, superblock::Superblock},
    safety::{
        guard::Source,
        platform::{Identify, image_export, output},
        reader::BlockReader,
    },
};
pub(crate) use image_export::Formatter;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

const MIB: u64 = 1 << 20;

// The anchor and the mkfs arguments are consumed by image output, which exists only on Linux.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) struct Destination {
    pub path: PathBuf,
    /// Path of the staging parent that keeps naming the directory checked here.
    pub parent: PathBuf,
    pub(crate) anchor: output::Anchor,
    pub(crate) block: Option<Source>,
    pub(crate) mkfs_args: Vec<String>,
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
        if let Some(archive) = &opts.archive {
            if opts.target_kind != TargetKind::Directory
                || opts.size.is_some()
                || !opts.mkfs_option.is_empty()
                || opts.fs_type.is_some()
                || opts.i_understand_this_erases.is_some()
            {
                return Err(Error::Output(
                    "--archive cannot be combined with disk/image target options".into(),
                ));
            }
            if crate::forensics::archive::ArchiveKind::from_path(archive).is_none() {
                return Err(Error::Usage(format!(
                    "unsupported archive extension for {}: expected .tar.zst, .tar.gz, .tgz, .tzst, or .tar",
                    archive.display()
                )));
            }
            let path = std::path::absolute(archive)?;
            src.assert_not_on_source(&path)?;
            if fs::symlink_metadata(&path).is_ok() {
                return Err(Error::Output(format!(
                    "archive destination {} already exists",
                    path.display()
                )));
            }
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .ok_or_else(|| Error::Output("missing archive parent directory".into()))?
                .canonicalize()?;
            let anchor = output::Anchor::open(&parent)?;
            let anchored = anchor.path().to_path_buf();
            src.guard_image_parent(&anchored)?;
            return Ok(Self {
                path,
                parent: anchored,
                anchor,
                block: None,
                mkfs_args: Vec::new(),
            });
        }
        let target_arg = opts
            .target
            .as_deref()
            .ok_or_else(|| Error::Usage("dump requires either --target or --archive".into()))?;
        let path = std::path::absolute(target_arg)?;
        let kind = opts.target_kind;
        if kind == TargetKind::Directory
            && (opts.size.is_some() || !opts.mkfs_option.is_empty() || opts.fs_type.is_some())
            || kind != TargetKind::Block && opts.i_understand_this_erases.is_some()
            || kind != TargetKind::Directory && opts.no_verify_hash
        {
            return Err(Error::Output("incompatible destination options".into()));
        }
        image_export::supported(kind)?;
        let mut block = None;
        let catalog = std::path::absolute(&opts.scan.catalog)?;
        let parent = if kind == TargetKind::Block {
            let confirmation = opts
                .i_understand_this_erases
                .as_deref()
                .map(Path::as_os_str);
            if (!opts.dry_run || confirmation.is_some())
                && confirmation != Some(target_arg.as_os_str())
            {
                return Err(Error::Output(
                    "repeat the exact target path with --i-understand-this-erases".into(),
                ));
            }
            let target = src.guard_block(&path)?;
            if !opts.scan.is_targeted() {
                target.guard_catalog(&catalog)?;
            }
            block = Some(target);
            catalog.parent()
        } else {
            src.assert_not_on_source(&path)?;
            check_file_destination(&path, kind)?;
            path.parent()
        }
        .ok_or_else(|| Error::Output("missing staging parent".into()))?
        .canonicalize()?;
        // Use this open directory for staging and publication, even if a
        // symlink in the supplied path is retargeted during a long recovery.
        let anchor = output::Anchor::open(&parent)?;
        let anchored = anchor.path().to_path_buf();
        if kind != TargetKind::Directory {
            src.guard_image_parent(&anchored)?;
            if let Some(target) = &block {
                target.guard_image_parent(&anchored)?;
            }
            if !opts.scan.is_targeted() {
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
            anchor,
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
            if !output::same_filesystem(parent, &self.parent)? {
                ensure_space(output::available_bytes(parent)?, catalog_bytes)?;
                shared_catalog = 0;
            }
        }
        self.plan_with_space(
            opts,
            rows,
            warnings,
            shared_catalog,
            output::available_bytes(&self.parent)?,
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
            let capacity = image_export::exclusive_capacity(t)?;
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

    /// Verify a formatted image and publish it to the image path or block device.
    pub fn publish(
        &self,
        src: &Source,
        image: NamedTempFile,
        files: &Expected,
        progress: &crate::progress::Progress,
    ) -> Result<()> {
        image_export::publish(self, src, image, files, progress)
    }
}

#[derive(Deserialize)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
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

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn read_tree(
    path: &Path,
    meta: &impl Identify,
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

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn verify(
    path: &Path,
    meta: &impl Identify,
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

/// Free bytes for an unprivileged writer on the filesystem holding `parent`.
pub(crate) fn available_bytes(parent: &Path) -> Result<u64> {
    output::available_bytes(parent)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::{
        fs::{File, OpenOptions},
        os::unix::fs::FileExt,
        process::Command,
    };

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
            anchor: output::Anchor::open(dir.path()).unwrap(),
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
