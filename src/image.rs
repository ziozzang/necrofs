//! Read-only imaging (`image create`) and explicitly authorized restoration (`image write`).
//!
//! Supports both `whole_disk` (with MBR/GPT partition tables) and `partition` (single
//! filesystem) scopes. Container images (VHD, VHDX, QCOW/QCOW2, VMDK, VDI, DMG, E01,
//! AFF4) are transparently unpacked on the fly through `BlockReader`.
//! `image create --format e01|aff4` also writes forensic EWF v1 and AFF4 v1.0 images.
//!
//! `image write` defaults to `--dry-run`, enforces scope compatibility (`SCOPE_MISMATCH`),
//! refuses mounted/system/source-overlapping targets, requires BOTH `--allow-write` and
//! `--i-understand-this-erases` to write, unconditionally refuses `--agent` mode (exit 22),
//! and verifies written bytes with a read-back SHA-256 by default.

pub use crate::api::image::{ImageOptions, ImageReport, create_image, create_raw_image};

use crate::{
    agent::Output,
    disk::{
        self, FsKind, Origin, Selection, TableKind,
        container::{ForensicWriteMeta, aff4, e01},
    },
    error::{Error, Result},
    progress::{Phase, Progress},
    safety::{
        guard::Source,
        platform::{self, output},
        reader::{BadRange, BlockReader},
    },
};
#[cfg(feature = "cli")]
use clap::{Args, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const COPY_CHUNK: usize = 1024 * 1024;
const CHECKPOINT_INTERVAL: Duration = Duration::from_secs(2);
const SAMPLE_HEAD: u64 = 1024 * 1024;
const SAMPLE_TAIL: u64 = 64 * 1024;
const MAX_SIDECAR_BYTES: u64 = 16 * 1024 * 1024;

#[cfg_attr(feature = "cli", derive(Args))]
pub(crate) struct ImageArgs {
    #[cfg_attr(feature = "cli", command(subcommand))]
    pub command: ImageCmd,
}

#[cfg_attr(feature = "cli", derive(Subcommand))]
pub(crate) enum ImageCmd {
    /// Copy a whole disk, partition, or container image read-only into raw, E01 (EWF v1), or AFF4 v1.0 format with SHA-256 metadata.
    Create(Box<CreateArgs>),
    /// Multi-pass bad-sector imaging with filesystem-aware priority rescue and atomic mapfile resume (read-only on --source; allowed in --agent).
    Rescue(Box<crate::rescue::RescueArgs>),
    /// Restore a raw or container image to an unmounted target device or file (defaults to --dry-run; refuses --agent).
    Write(WriteArgs),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "cli", derive(ValueEnum))]
#[serde(rename_all = "snake_case")]
pub(crate) enum ImageFormat {
    #[default]
    Raw,
    E01,
    Aff4,
}

impl ImageFormat {
    fn as_str(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::E01 => "e01",
            Self::Aff4 => "aff4",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "cli", derive(ValueEnum))]
pub(crate) enum CompressionChoice {
    Stored,
    #[default]
    Deflate,
    Snappy,
    Lz4,
}

impl CompressionChoice {
    fn to_aff4(self) -> aff4::Aff4Codec {
        match self {
            Self::Stored => aff4::Aff4Codec::Stored,
            Self::Deflate => aff4::Aff4Codec::Deflate,
            Self::Snappy => aff4::Aff4Codec::Snappy,
            Self::Lz4 => aff4::Aff4Codec::Lz4,
        }
    }
}

#[cfg_attr(feature = "cli", derive(Args))]
pub(crate) struct CreateArgs {
    /// Source disk, partition, raw image, or supported container image. Opened read-only.
    #[cfg_attr(feature = "cli", arg(long))]
    pub source: PathBuf,
    #[cfg_attr(feature = "cli", command(flatten))]
    pub region: Selection,
    /// Output image format: raw (default), e01 (EWF v1), or aff4 (AFF4 v1.0 ZIP64).
    #[cfg_attr(feature = "cli", arg(long, value_enum, default_value_t = ImageFormat::Raw))]
    pub format: ImageFormat,
    /// Destination path for the new image file, or `-` to stream raw/zst/gzip bytes to stdout.
    #[cfg_attr(feature = "cli", arg(long))]
    pub out: PathBuf,
    /// Explicit path for sidecar JSON metadata (defaults to <OUT>.json; optional with --out -).
    #[cfg_attr(feature = "cli", arg(long, value_name = "PATH"))]
    pub meta: Option<PathBuf>,
    /// Path for the bad-sector / checkpoint progress JSON map (defaults to <OUT>.map.json; raw only).
    #[cfg_attr(feature = "cli", arg(long))]
    pub map: Option<PathBuf>,
    /// Resume an interrupted raw copy from its checkpoint map after verifying source identity.
    #[cfg_attr(feature = "cli", arg(long))]
    pub resume: bool,
    /// Real-time streaming compression applied to --format raw: none, zst, or gzip.
    #[cfg_attr(feature = "cli", arg(long, value_enum, default_value = "none"))]
    pub compress: CompressArg,
    /// Split raw output into <OUT>.part001... or E01 output into .E01/.E02... of at most BYTES (accepts KiB, MiB, GiB, TiB).
    #[cfg_attr(feature = "cli", arg(long, alias = "segment-size", value_parser = parse_split_bytes, value_name = "BYTES"))]
    pub split: Option<u64>,
    /// Optional case number embedded in E01/AFF4 forensic metadata.
    #[cfg_attr(feature = "cli", arg(long))]
    pub case_number: Option<String>,
    /// Optional evidence number embedded in E01/AFF4 forensic metadata.
    #[cfg_attr(feature = "cli", arg(long))]
    pub evidence_number: Option<String>,
    /// Optional examiner name embedded in E01/AFF4 forensic metadata.
    #[cfg_attr(feature = "cli", arg(long))]
    pub examiner: Option<String>,
    /// Optional acquisition description embedded in E01/AFF4 forensic metadata.
    #[cfg_attr(feature = "cli", arg(long))]
    pub description: Option<String>,
    /// Chunk compression codec for --format aff4 (default: deflate).
    #[cfg_attr(feature = "cli", arg(long, value_enum))]
    pub compression: Option<CompressionChoice>,
    /// Smart imaging: skip unallocated free space on clean Ext2/3/4, FAT12/16/32, exFAT, NTFS, and HFS+/HFSX volumes (zero-filled in stream / sparse on plain raw output).
    #[cfg_attr(feature = "cli", arg(long))]
    pub used_only: bool,
    /// Emit machine-readable JSON.
    #[cfg_attr(feature = "cli", arg(long))]
    pub json: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "cli", derive(ValueEnum))]
#[serde(rename_all = "lowercase")]
pub(crate) enum CompressArg {
    #[default]
    None,
    Zst,
    Gzip,
}

impl CompressArg {
    fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Zst => "zst",
            Self::Gzip => "gzip",
        }
    }

    fn mode(self) -> crate::forensics::archive::CompressMode {
        match self {
            Self::None => crate::forensics::archive::CompressMode::None,
            Self::Zst => crate::forensics::archive::CompressMode::Zst,
            Self::Gzip => crate::forensics::archive::CompressMode::Gzip,
        }
    }
}

pub(crate) fn parse_split_bytes(value: &str) -> std::result::Result<u64, String> {
    for (suffix, factor) in [
        ("TiB", 1u64 << 40),
        ("GiB", 1 << 30),
        ("MiB", 1 << 20),
        ("KiB", 1 << 10),
        ("", 1),
    ] {
        if let Some(number) = value.strip_suffix(suffix) {
            return number
                .parse::<u64>()
                .ok()
                .and_then(|n| n.checked_mul(factor))
                .filter(|&n| n > 0)
                .ok_or_else(|| {
                    "expected a positive byte count, optionally followed by KiB, MiB, GiB or TiB"
                        .into()
                });
        }
    }
    Err("invalid split size".into())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "cli", derive(ValueEnum))]
#[serde(rename_all = "snake_case")]
pub(crate) enum Scope {
    #[cfg_attr(feature = "cli", value(name = "whole_disk"))]
    WholeDisk,
    #[cfg_attr(feature = "cli", value(name = "partition"))]
    Partition,
}

impl Scope {
    fn as_str(self) -> &'static str {
        match self {
            Self::WholeDisk => "whole_disk",
            Self::Partition => "partition",
        }
    }
}

#[cfg_attr(feature = "cli", derive(Args))]
pub(crate) struct WriteArgs {
    /// Raw .img or supported container image (.vhd/.vhdx/.qcow2/.vmdk/.vdi/.dmg/.E01/.aff4) to restore.
    #[cfg_attr(feature = "cli", arg(long))]
    pub source: PathBuf,
    /// Unmounted destination block device or pre-sized regular file.
    #[cfg_attr(feature = "cli", arg(long))]
    pub target: PathBuf,
    /// Explicit destination scope (whole_disk or partition). Auto-detected when omitted.
    #[cfg_attr(feature = "cli", arg(long, value_enum))]
    pub target_scope: Option<Scope>,
    /// Allow writing even when the image scope and target scope disagree.
    #[cfg_attr(feature = "cli", arg(long))]
    pub allow_scope_mismatch: bool,
    /// Print plan, scopes, sizes, and source SHA-256 without writing any bytes (default without write flags).
    #[cfg_attr(feature = "cli", arg(long))]
    pub dry_run: bool,
    /// Authorize writing bytes to --target (must be combined with --i-understand-this-erases).
    #[cfg_attr(feature = "cli", arg(long))]
    pub allow_write: bool,
    /// Confirm that existing contents on --target will be erased (must be combined with --allow-write).
    #[cfg_attr(feature = "cli", arg(long))]
    pub i_understand_this_erases: bool,
    /// Skip post-write read-back SHA-256 verification.
    #[cfg_attr(feature = "cli", arg(long))]
    pub no_verify: bool,
    /// Emit machine-readable JSON.
    #[cfg_attr(feature = "cli", arg(long))]
    pub json: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct RecordedRange {
    offset: u64,
    length: u64,
}

impl From<&BadRange> for RecordedRange {
    fn from(r: &BadRange) -> Self {
        Self {
            offset: r.offset,
            length: r.length,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct CopyCheckpoint {
    version: u32,
    scope: Scope,
    source_offset: u64,
    source_size: u64,
    source_sample_sha256: Option<String>,
    copied_bytes: u64,
    bad_ranges: Vec<RecordedRange>,
    complete: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct SidecarMeta {
    schema: u32,
    scope: Scope,
    source_kind: String,
    source_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    partition: Option<u32>,
    source_offset: u64,
    size_bytes: u64,
    sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    compression: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    raw_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    compressed_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    compressed_size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    parts: Vec<crate::forensics::archive::PartMeta>,
    table_kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    filesystem: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    container_format: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    format: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    md5: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha1: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    urn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    segments: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    case_number: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    evidence_number: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    examiner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    used_only: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    logical_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    allocated_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    skipped_free_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    savings_ratio: Option<f64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    partitions: Vec<crate::clone::PartitionMapInfo>,
    bad_ranges: Vec<RecordedRange>,
    created_at: String,
    resumed: bool,
    complete: bool,
}

/// Dispatch `necrofs image <create|rescue|write>`.
pub(crate) fn run(args: ImageArgs, output: Output) -> Result<()> {
    match args.command {
        ImageCmd::Create(create_args) => create(*create_args, output),
        ImageCmd::Rescue(rescue_args) => crate::rescue::run(*rescue_args, output),
        ImageCmd::Write(write_args) => write(write_args, output),
    }
}

fn sidecar_path(image: &Path) -> PathBuf {
    let mut name = image.as_os_str().to_os_string();
    name.push(".json");
    PathBuf::from(name)
}

fn default_map_path(image: &Path) -> PathBuf {
    let mut name = image.as_os_str().to_os_string();
    name.push(".map.json");
    PathBuf::from(name)
}

fn write_json_atomic(path: &Path, value: &impl Serialize) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    serde_json::to_writer_pretty(&mut tmp, value)?;
    writeln!(tmp)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| Error::Io(e.error))?;
    Ok(())
}

fn read_json_bounded<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    let meta = fs::metadata(path)?;
    if meta.len() > MAX_SIDECAR_BYTES {
        return Err(Error::Invalid(format!(
            "metadata file {} exceeds {MAX_SIDECAR_BYTES}-byte limit",
            path.display()
        )));
    }
    let bytes = fs::read(path)?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn sample_digest(reader: &BlockReader) -> Option<String> {
    let total = reader.length;
    if total == 0 {
        return None;
    }
    let mut hasher = Sha256::new();
    let head_len = total.min(SAMPLE_HEAD) as usize;
    let mut buf = vec![0u8; head_len];
    reader.read_shared(0, &mut buf).ok()?;
    hasher.update(&buf);
    if total > SAMPLE_HEAD {
        let tail_len = total.saturating_sub(SAMPLE_HEAD).min(SAMPLE_TAIL) as usize;
        let tail_off = total - tail_len as u64;
        let mut tail = vec![0u8; tail_len];
        reader.read_shared(tail_off, &mut tail).ok()?;
        hasher.update(&tail);
    }
    Some(format!("{:x}", hasher.finalize()))
}

fn detect_byte_scope(reader: &BlockReader) -> (Option<Scope>, TableKind, Option<String>) {
    let opts = disk::Options {
        search_bytes: 0,
        ..disk::Options::default()
    };
    let Ok(found) = disk::layout(reader, &opts, &mut |_, _| Ok(())) else {
        return (None, TableKind::None, None);
    };
    if found.table != TableKind::None {
        return (Some(Scope::WholeDisk), found.table, None);
    }
    if let Some(whole) = found.regions.iter().find(|r| r.origin == Origin::Whole)
        && whole.fs != FsKind::Unknown
    {
        return (
            Some(Scope::Partition),
            TableKind::None,
            Some(whole.fs.name().to_owned()),
        );
    }
    (None, TableKind::None, None)
}

fn os_device_scope(path: &Path) -> Option<Scope> {
    let listed = platform::devices(false).ok()?;
    let canon = fs::canonicalize(path).ok()?;
    listed
        .into_iter()
        .find(|d| fs::canonicalize(&d.source).ok().as_ref() == Some(&canon))
        .and_then(|d| match d.kind {
            "disk" => Some(Scope::WholeDisk),
            "partition" => Some(Scope::Partition),
            _ => None,
        })
}

fn merge_ranges(
    ranges: &mut Vec<RecordedRange>,
    incoming: impl IntoIterator<Item = RecordedRange>,
) {
    for r in incoming {
        if r.length == 0 {
            continue;
        }
        ranges.push(r);
    }
    ranges.sort_by_key(|r| (r.offset, r.length));
    let mut merged: Vec<RecordedRange> = Vec::with_capacity(ranges.len());
    for r in ranges.drain(..) {
        if let Some(last) = merged.last_mut() {
            let last_end = last.offset.saturating_add(last.length);
            let r_end = r.offset.saturating_add(r.length);
            if r.offset <= last_end {
                last.length = last_end.max(r_end).saturating_sub(last.offset);
                continue;
            }
        }
        merged.push(r);
    }
    *ranges = merged;
}

pub(crate) fn assert_separate_file(src: &Source, path: &Path) -> Result<()> {
    src.assert_not_on_source(path)?;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        src.guard_image_parent(parent)?;
    }
    Ok(())
}

/// A finished `image create` or `clone`: its JSON report and the lines printed for a person.
pub(crate) struct Created {
    pub report: serde_json::Value,
    pub lines: Vec<String>,
}

impl Created {
    /// Print the report as JSON, or the lines as plain text.
    pub(crate) fn emit(self, json: bool, output: Output) -> Result<()> {
        if json {
            return output.report(&self.report);
        }
        let mut stdout = io::stdout().lock();
        for line in &self.lines {
            writeln!(stdout, "{line}")?;
        }
        Ok(())
    }
}

/// Tell the screen how far the copy has come. Fails once the screen asked to stop.
fn step(phase: &mut Option<Phase<'_>>, done: u64) -> Result<()> {
    phase.as_mut().map_or(Ok(()), |p| p.set(done))
}

fn create(opts: CreateArgs, output: Output) -> Result<()> {
    let json = opts.json || output.agent;
    let progress = (!json).then(|| Progress::new(output.agent));
    if let Some(created) = create_inner(opts, progress.as_ref(), json)? {
        created.emit(json, output)?;
    }
    Ok(())
}

/// Make the image and return what `image create` reports, without printing anything.
/// `progress` follows the copied bytes for the terminal screen.
pub(crate) fn create_report(opts: CreateArgs, progress: Option<&Progress>) -> Result<Created> {
    if opts.out == Path::new("-") {
        return Err(Error::Usage(
            "--out - streaming stdout imaging is not supported in interactive mode".into(),
        ));
    }
    create_inner(opts, progress, false)?
        .ok_or_else(|| Error::Invalid("image create returned no report".into()))
}

fn create_inner(
    opts: CreateArgs,
    progress: Option<&Progress>,
    json: bool,
) -> Result<Option<Created>> {
    let to_stdout = opts.out == Path::new("-");
    if to_stdout {
        if opts.format != ImageFormat::Raw {
            return Err(Error::Usage(
                "--out - streaming stdout imaging is supported only with --format raw".into(),
            ));
        }
        if opts.split.is_some() {
            return Err(Error::Usage(
                "--split cannot be combined with --out -".into(),
            ));
        }
        if opts.resume {
            return Err(Error::Usage(
                "--resume cannot be combined with --out -".into(),
            ));
        }
        if opts.map.is_some() {
            return Err(Error::Usage("--map cannot be combined with --out -".into()));
        }
        if opts.compression.is_some() {
            return Err(Error::Usage(
                "--compression is supported only with --format aff4".into(),
            ));
        }
        if json {
            return Err(Error::Usage(
                "--json and --agent cannot be combined with --out - (stdout carries image bytes); pass --meta <PATH> for JSON metadata"
                    .into(),
            ));
        }
    }
    let (src, mut reader) = if opts.region.is_set() {
        opts.region.open(&opts.source)?
    } else {
        Selection::open_all(&opts.source)?
    };
    src.access()?;
    if let Some(p) = progress {
        p.attach_reader(&mut reader);
    }

    let (out_path, meta_path_opt, map_path_opt, explicit_map) = if to_stdout {
        let meta_path = if let Some(ref mp) = opts.meta {
            let abs = std::path::absolute(mp)?;
            let parent = abs
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .ok_or_else(|| Error::Output("missing --meta parent directory".into()))?;
            if !parent.is_dir() {
                return Err(Error::Output(format!(
                    "--meta parent directory {} does not exist",
                    parent.display()
                )));
            }
            assert_separate_file(&src, &abs)?;
            Some(abs)
        } else {
            None
        };
        (PathBuf::from("-"), meta_path, None, false)
    } else {
        let out_path = std::path::absolute(&opts.out)?;
        let parent = out_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| Error::Output("missing output parent directory".into()))?;
        if !parent.is_dir() {
            return Err(Error::Output(format!(
                "output parent directory {} does not exist",
                parent.display()
            )));
        }
        assert_separate_file(&src, &out_path)?;
        let meta_path = if let Some(ref mp) = opts.meta {
            let abs = std::path::absolute(mp)?;
            let mp_parent = abs
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .ok_or_else(|| Error::Output("missing --meta parent directory".into()))?;
            if !mp_parent.is_dir() {
                return Err(Error::Output(format!(
                    "--meta parent directory {} does not exist",
                    mp_parent.display()
                )));
            }
            abs
        } else {
            sidecar_path(&out_path)
        };
        assert_separate_file(&src, &meta_path)?;
        let explicit_map = opts.map.is_some();
        let map_path =
            std::path::absolute(opts.map.unwrap_or_else(|| default_map_path(&out_path)))?;
        assert_separate_file(&src, &map_path)?;
        if out_path == meta_path || out_path == map_path || meta_path == map_path {
            return Err(Error::Usage(
                "--out, --map, and sidecar JSON must be distinct paths".into(),
            ));
        }
        (out_path, Some(meta_path), Some(map_path), explicit_map)
    };

    let (byte_scope, table_kind, fs_name) = detect_byte_scope(&reader);
    let scope = if opts.region.is_set() {
        Scope::Partition
    } else if let Some(s) = byte_scope {
        s
    } else if src.kind == "BlockDevice" {
        os_device_scope(&src.path).unwrap_or(Scope::WholeDisk)
    } else {
        Scope::WholeDisk
    };
    let total = reader.length;
    let source_offset = reader.base();
    let sample = sample_digest(&reader);
    let container_format = reader.container_format();
    let mut warnings: Vec<String> = reader.container_warnings().to_vec();
    warnings.extend(src.warnings());

    let smart_map = if opts.used_only {
        if opts.resume {
            return Err(Error::Usage(
                "--resume cannot be combined with --used-only".into(),
            ));
        }
        let m = crate::clone::allocated_ranges_for_disk(&reader, scope == Scope::WholeDisk);
        warnings.extend(m.warnings.iter().cloned());
        Some(m)
    } else {
        None
    };

    let forensic_meta = ForensicWriteMeta {
        case_number: opts.case_number.clone(),
        evidence_number: opts.evidence_number.clone(),
        examiner: opts.examiner.clone(),
        description: opts.description.clone(),
    };

    if to_stdout {
        create_to_stdout(
            &src,
            &mut reader,
            meta_path_opt.as_deref(),
            scope,
            opts.region.partition,
            opts.compress,
            table_kind,
            fs_name,
            container_format,
            smart_map,
            warnings,
        )?;
        return Ok(None);
    }

    let meta_path = meta_path_opt.expect("non-stdout always has sidecar path");
    let map_path = map_path_opt.expect("non-stdout always has map path");
    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| Error::Output("missing output parent directory".into()))?;
    let mut phase = progress
        .map(|p| p.phase("image_bytes", "", total))
        .transpose()?;

    if opts.format != ImageFormat::Raw {
        if opts.resume {
            return Err(Error::Usage(
                "--resume is supported only with --format raw".into(),
            ));
        }
        if explicit_map {
            return Err(Error::Usage(
                "--map is supported only with --format raw".into(),
            ));
        }
        if opts.compress != CompressArg::None {
            return Err(Error::Usage(
                "--compress is supported only with --format raw (use --compression for --format aff4)".into(),
            ));
        }
        if opts.format == ImageFormat::Aff4 && opts.split.is_some() {
            return Err(Error::Usage(
                "--split/--segment-size is supported only with --format raw or --format e01".into(),
            ));
        }
        if opts.format == ImageFormat::E01 && opts.compression.is_some() {
            return Err(Error::Usage(
                "--compression is supported only with --format aff4".into(),
            ));
        }
        if out_path.exists() {
            return Err(Error::Output(format!(
                "output image {} already exists; pick a new path",
                out_path.display()
            )));
        }

        let (sha256, md5, sha1, urn, compression, segments) = match opts.format {
            ImageFormat::Raw => unreachable!(),
            ImageFormat::E01 => {
                let res = e01::write_e01_from(
                    total,
                    &out_path,
                    &forensic_meta,
                    opts.split,
                    |p| assert_separate_file(&src, p),
                    |off, buf| {
                        step(&mut phase, off)?;
                        match &smart_map {
                            Some(m) => {
                                crate::clone::read_smart_chunk(&mut reader, &m.ranges, off, buf)
                            }
                            None => reader.read(off, buf),
                        }
                    },
                )?;
                let segs: Vec<String> = res
                    .segments
                    .iter()
                    .map(|p| p.to_string_lossy().into_owned())
                    .collect();
                (
                    res.sha256,
                    Some(res.md5),
                    Some(res.sha1),
                    None,
                    Some("deflate".to_owned()),
                    Some(segs),
                )
            }
            ImageFormat::Aff4 => {
                let codec = opts.compression.unwrap_or_default().to_aff4();
                let res =
                    aff4::write_aff4_from(total, &out_path, &forensic_meta, codec, |off, buf| {
                        step(&mut phase, off)?;
                        match &smart_map {
                            Some(m) => {
                                crate::clone::read_smart_chunk(&mut reader, &m.ranges, off, buf)
                            }
                            None => reader.read(off, buf),
                        }
                    })?;
                (
                    res.sha256,
                    Some(res.md5),
                    None,
                    Some(res.urn),
                    Some(res.compression.to_owned()),
                    None,
                )
            }
        };

        let bad_ranges: Vec<RecordedRange> =
            reader.bad_ranges.iter().map(RecordedRange::from).collect();
        if !bad_ranges.is_empty() {
            warnings.push("BAD_RANGES".to_owned());
        }
        let sidecar = SidecarMeta {
            schema: 1,
            scope,
            source_kind: src.kind.to_owned(),
            source_path: src.path.to_string_lossy().into_owned(),
            partition: opts.region.partition,
            source_offset,
            size_bytes: total,
            sha256: sha256.clone(),
            compression,
            raw_sha256: Some(sha256.clone()),
            compressed_sha256: None,
            compressed_size_bytes: None,
            parts: Vec::new(),
            table_kind: table_kind.name().to_owned(),
            filesystem: fs_name,
            container_format: container_format.map(str::to_owned),
            format: Some(opts.format.as_str().to_owned()),
            md5: md5.clone(),
            sha1: sha1.clone(),
            urn: urn.clone(),
            segments: segments.clone(),
            case_number: forensic_meta.case_number,
            evidence_number: forensic_meta.evidence_number,
            examiner: forensic_meta.examiner,
            description: forensic_meta.description,
            used_only: smart_map.as_ref().map(|_| true),
            logical_bytes: smart_map.as_ref().map(|m| m.logical_bytes),
            allocated_bytes: smart_map.as_ref().map(|m| m.allocated_bytes),
            skipped_free_bytes: smart_map.as_ref().map(|m| m.skipped_free_bytes),
            savings_ratio: smart_map.as_ref().map(|m| m.savings_ratio),
            partitions: smart_map
                .as_ref()
                .map_or_else(Vec::new, |m| m.partitions.clone()),
            bad_ranges,
            created_at: chrono::Utc::now().to_rfc3339(),
            resumed: false,
            complete: true,
        };
        write_json_atomic(&meta_path, &sidecar)?;

        let mut report = serde_json::to_value(&sidecar)?;
        report["output_path"] = serde_json::json!(out_path.to_string_lossy());
        report["metadata_path"] = serde_json::json!(meta_path.to_string_lossy());
        report["warnings"] = serde_json::json!(warnings);
        let mut lines = vec![format!(
            "Created {} ({}, {}, {} bytes, SHA-256 {})",
            out_path.display(),
            opts.format.as_str(),
            scope.as_str(),
            total,
            sha256
        )];
        if let Some(m) = md5 {
            lines.push(format!("MD5: {m}"));
        }
        if let Some(s) = sha1 {
            lines.push(format!("SHA-1: {s}"));
        }
        if let Some(u) = urn {
            lines.push(format!("URN: {u}"));
        }
        if let Some(segs) = segments
            && segs.len() > 1
        {
            lines.push(format!("Segments: {}", segs.len()));
        }
        lines.push(format!("Metadata: {}", meta_path.display()));
        return Ok(Some(Created { report, lines }));
    }
    if opts.compression.is_some() {
        return Err(Error::Usage(
            "--compression is supported only with --format aff4".into(),
        ));
    }
    if opts.compress != CompressArg::None || opts.split.is_some() {
        if opts.resume {
            return Err(Error::Usage(
                "--resume is only supported for uncompressed unsplit images".into(),
            ));
        }
        return create_streaming(
            &src,
            &mut reader,
            &out_path,
            &meta_path,
            scope,
            opts.region.partition,
            opts.compress,
            opts.split,
            table_kind,
            fs_name,
            container_format,
            smart_map,
            warnings,
            &mut phase,
        )
        .map(Some);
    }

    if let Some(m) = smart_map {
        if out_path.exists() {
            return Err(Error::Output(format!(
                "output image {} already exists; pick a new path",
                out_path.display()
            )));
        }
        let mut out_file = open_create_new_nofollow(&out_path)?;
        out_file.set_len(total)?;
        let mut hasher = Sha256::new();
        let mut bad_ranges: Vec<RecordedRange> = Vec::new();
        let mut buf = vec![0u8; COPY_CHUNK];
        let mut pos = 0u64;
        while pos < total {
            let take = (total - pos).min(buf.len() as u64) as usize;
            let slice = &mut buf[..take];
            let before = reader.bad_ranges.len();
            if let Err(err) = step(&mut phase, pos)
                .and_then(|()| crate::clone::read_smart_chunk(&mut reader, &m.ranges, pos, slice))
            {
                let _ = fs::remove_file(&out_path);
                return Err(err);
            }
            if slice.iter().any(|&b| b != 0)
                && let Err(err) = out_file
                    .seek(SeekFrom::Start(pos))
                    .and_then(|_| out_file.write_all(slice))
            {
                let _ = fs::remove_file(&out_path);
                return Err(err.into());
            }
            hasher.update(&*slice);
            let new_bad = reader
                .bad_ranges
                .get(before..)
                .unwrap_or(&[])
                .iter()
                .map(RecordedRange::from);
            merge_ranges(&mut bad_ranges, new_bad);
            pos += take as u64;
        }
        out_file.sync_all()?;
        let sha256 = format!("{:x}", hasher.finalize());
        if !bad_ranges.is_empty() {
            warnings.push("BAD_RANGES".to_owned());
        }
        let sidecar = SidecarMeta {
            schema: 1,
            scope,
            source_kind: src.kind.to_owned(),
            source_path: src.path.to_string_lossy().into_owned(),
            partition: opts.region.partition,
            source_offset,
            size_bytes: total,
            sha256: sha256.clone(),
            compression: Some("none".into()),
            raw_sha256: Some(sha256.clone()),
            compressed_sha256: None,
            compressed_size_bytes: None,
            parts: Vec::new(),
            table_kind: table_kind.name().to_owned(),
            filesystem: fs_name,
            container_format: container_format.map(str::to_owned),
            format: Some("raw".to_owned()),
            md5: None,
            sha1: None,
            urn: None,
            segments: None,
            case_number: None,
            evidence_number: None,
            examiner: None,
            description: None,
            used_only: Some(true),
            logical_bytes: Some(m.logical_bytes),
            allocated_bytes: Some(m.allocated_bytes),
            skipped_free_bytes: Some(m.skipped_free_bytes),
            savings_ratio: Some(m.savings_ratio),
            partitions: m.partitions,
            bad_ranges,
            created_at: chrono::Utc::now().to_rfc3339(),
            resumed: false,
            complete: true,
        };
        write_json_atomic(&meta_path, &sidecar)?;
        let mut report = serde_json::to_value(&sidecar)?;
        report["output_path"] = serde_json::json!(out_path.to_string_lossy());
        report["metadata_path"] = serde_json::json!(meta_path.to_string_lossy());
        report["warnings"] = serde_json::json!(warnings);
        let lines = vec![
            format!(
                "Created {} ({}, used-only sparse, logical {} bytes, allocated {} bytes, skipped {} bytes, SHA-256 {})",
                out_path.display(),
                scope.as_str(),
                m.logical_bytes,
                m.allocated_bytes,
                m.skipped_free_bytes,
                sha256
            ),
            format!("Metadata: {}", meta_path.display()),
        ];
        return Ok(Some(Created { report, lines }));
    }

    let (mut start_offset, mut bad_ranges, resumed) = if opts.resume {
        if !map_path.is_file() {
            return Err(Error::Invalid(format!(
                "cannot resume: checkpoint map {} not found",
                map_path.display()
            )));
        }
        let cp: CopyCheckpoint = read_json_bounded(&map_path)?;
        if cp.version != 1 {
            return Err(Error::Invalid("unsupported checkpoint map version".into()));
        }
        if cp.source_size != total || cp.source_offset != source_offset || cp.scope != scope {
            return Err(Error::Invalid(
                "checkpoint map does not match this source size, offset, or scope".into(),
            ));
        }
        if let (Some(a), Some(b)) = (&cp.source_sample_sha256, &sample)
            && a != b
        {
            return Err(Error::Invalid(
                "checkpoint map sample hash does not match this source".into(),
            ));
        }
        if cp.copied_bytes > total {
            return Err(Error::Invalid(
                "checkpoint copied_bytes exceeds source size".into(),
            ));
        }
        if !out_path.is_file() {
            return Err(Error::Invalid(format!(
                "cannot resume: partial image {} not found",
                out_path.display()
            )));
        }
        let out_len = fs::metadata(&out_path)?.len();
        if out_len < cp.copied_bytes {
            return Err(Error::Invalid(format!(
                "partial image {} ({out_len} bytes) is shorter than checkpoint ({} bytes)",
                out_path.display(),
                cp.copied_bytes
            )));
        }
        (cp.copied_bytes, cp.bad_ranges, true)
    } else {
        if out_path.exists() {
            return Err(Error::Output(format!(
                "output image {} already exists; pass --resume to continue or pick a new path",
                out_path.display()
            )));
        }
        (0, Vec::new(), false)
    };

    let remaining = total.saturating_sub(start_offset);
    if output::available_bytes(parent)? < remaining {
        return Err(Error::Output(format!(
            "insufficient free space in {} for {remaining} bytes",
            parent.display()
        )));
    }

    let mut out_file = if opts.resume {
        open_rw_nofollow(&out_path)?
    } else {
        open_create_new_nofollow(&out_path)?
    };
    let mut hasher = Sha256::new();
    if start_offset > 0 {
        hash_prefix(&mut out_file, start_offset, &mut hasher)?;
    }

    let mut checkpoint = CopyCheckpoint {
        version: 1,
        scope,
        source_offset,
        source_size: total,
        source_sample_sha256: sample.clone(),
        copied_bytes: start_offset,
        bad_ranges: bad_ranges.clone(),
        complete: false,
    };

    let copy_res = copy_loop(
        &mut start_offset,
        total,
        COPY_CHUNK,
        |pos, buf| {
            step(&mut phase, pos)?;
            let before = reader.bad_ranges.len();
            reader.read(pos, buf)?;
            let new_bad = reader
                .bad_ranges
                .get(before..)
                .unwrap_or(&[])
                .iter()
                .map(RecordedRange::from)
                .collect();
            Ok(new_bad)
        },
        &mut out_file,
        &mut hasher,
        &mut bad_ranges,
        &mut checkpoint,
        &map_path,
    );
    if let Err(err) = copy_res {
        // Persist progress so a subsequent --resume can pick up right where we stopped.
        let _ = out_file.sync_all();
        checkpoint.copied_bytes = start_offset;
        checkpoint.bad_ranges = bad_ranges;
        checkpoint.complete = false;
        let _ = write_json_atomic(&map_path, &checkpoint);
        return Err(err);
    }

    out_file.sync_all()?;
    if start_offset == total && out_file.metadata()?.len() != total {
        out_file.set_len(total)?;
        out_file.sync_all()?;
    }
    let sha256 = format!("{:x}", hasher.finalize());
    if !bad_ranges.is_empty() {
        warnings.push("BAD_RANGES".to_owned());
    }

    checkpoint.copied_bytes = total;
    checkpoint.bad_ranges = bad_ranges.clone();
    checkpoint.complete = true;
    if explicit_map {
        write_json_atomic(&map_path, &checkpoint)?;
    } else {
        let _ = fs::remove_file(&map_path);
    }

    let sidecar = SidecarMeta {
        schema: 1,
        scope,
        source_kind: src.kind.to_owned(),
        source_path: src.path.to_string_lossy().into_owned(),
        partition: opts.region.partition,
        source_offset,
        size_bytes: total,
        sha256: sha256.clone(),
        compression: Some("none".into()),
        raw_sha256: Some(sha256.clone()),
        compressed_sha256: None,
        compressed_size_bytes: None,
        parts: Vec::new(),
        table_kind: table_kind.name().to_owned(),
        filesystem: fs_name,
        container_format: container_format.map(str::to_owned),
        format: None,
        md5: None,
        sha1: None,
        urn: None,
        segments: None,
        case_number: None,
        evidence_number: None,
        examiner: None,
        description: None,
        used_only: None,
        logical_bytes: None,
        allocated_bytes: None,
        skipped_free_bytes: None,
        savings_ratio: None,
        partitions: Vec::new(),
        bad_ranges,
        created_at: chrono::Utc::now().to_rfc3339(),
        resumed,
        complete: true,
    };
    write_json_atomic(&meta_path, &sidecar)?;

    let mut report = serde_json::to_value(&sidecar)?;
    report["output_path"] = serde_json::json!(out_path.to_string_lossy());
    report["metadata_path"] = serde_json::json!(meta_path.to_string_lossy());
    if explicit_map {
        report["map_path"] = serde_json::json!(map_path.to_string_lossy());
    }
    report["warnings"] = serde_json::json!(warnings);
    let lines = vec![
        format!(
            "Created {} ({}, {} bytes, SHA-256 {})",
            out_path.display(),
            scope.as_str(),
            total,
            sha256
        ),
        format!(
            "Metadata: {} (bad ranges: {})",
            meta_path.display(),
            sidecar.bad_ranges.len()
        ),
    ];
    Ok(Some(Created { report, lines }))
}

#[allow(clippy::too_many_arguments)]
fn create_to_stdout(
    src: &Source,
    reader: &mut BlockReader,
    meta_path: Option<&Path>,
    scope: Scope,
    partition: Option<u32>,
    compress: CompressArg,
    table_kind: TableKind,
    fs_name: Option<String>,
    container_format: Option<&str>,
    smart_map: Option<crate::clone::DiskSmartMap>,
    mut warnings: Vec<String>,
) -> Result<()> {
    use crate::forensics::archive::{HashingWriter, StreamEncoder};

    let total = reader.length;
    let source_offset = reader.base();
    let mut raw_hasher = Sha256::new();
    let mut bad_ranges: Vec<RecordedRange> = Vec::new();
    let mut buf = vec![0u8; COPY_CHUNK];

    let (compressed_size_bytes, compressed_sha256) = {
        let stdout = io::stdout().lock();
        let hashing = HashingWriter::new(stdout);
        let mut encoder = StreamEncoder::new(hashing, compress.mode())?;
        let mut pos = 0u64;
        while pos < total {
            let take = (total - pos).min(buf.len() as u64) as usize;
            let before = reader.bad_ranges.len();
            match &smart_map {
                Some(m) => {
                    crate::clone::read_smart_chunk(reader, &m.ranges, pos, &mut buf[..take])?
                }
                None => reader.read(pos, &mut buf[..take])?,
            }
            let slice = &buf[..take];
            raw_hasher.update(slice);
            encoder.write_all(slice)?;
            let new_bad = reader
                .bad_ranges
                .get(before..)
                .unwrap_or(&[])
                .iter()
                .map(RecordedRange::from);
            merge_ranges(&mut bad_ranges, new_bad);
            pos += take as u64;
        }
        let hashing = encoder.finish()?;
        let (_stdout, written, stream_sha) = hashing.finish_stream()?;
        (written, stream_sha)
    };

    let raw_sha256 = format!("{:x}", raw_hasher.finalize());
    if !bad_ranges.is_empty() {
        warnings.push("BAD_RANGES".to_owned());
    }
    let sidecar = SidecarMeta {
        schema: 1,
        scope,
        source_kind: src.kind.to_owned(),
        source_path: src.path.to_string_lossy().into_owned(),
        partition,
        source_offset,
        size_bytes: total,
        sha256: raw_sha256.clone(),
        compression: Some(compress.as_str().to_owned()),
        raw_sha256: Some(raw_sha256),
        compressed_sha256: Some(compressed_sha256),
        compressed_size_bytes: Some(compressed_size_bytes),
        parts: Vec::new(),
        table_kind: table_kind.name().to_owned(),
        filesystem: fs_name,
        container_format: container_format.map(str::to_owned),
        format: Some("raw".to_owned()),
        md5: None,
        sha1: None,
        urn: None,
        segments: None,
        case_number: None,
        evidence_number: None,
        examiner: None,
        description: None,
        used_only: smart_map.as_ref().map(|_| true),
        logical_bytes: smart_map.as_ref().map(|m| m.logical_bytes),
        allocated_bytes: smart_map.as_ref().map(|m| m.allocated_bytes),
        skipped_free_bytes: smart_map.as_ref().map(|m| m.skipped_free_bytes),
        savings_ratio: smart_map.as_ref().map(|m| m.savings_ratio),
        partitions: smart_map
            .as_ref()
            .map_or_else(Vec::new, |m| m.partitions.clone()),
        bad_ranges,
        created_at: chrono::Utc::now().to_rfc3339(),
        resumed: false,
        complete: true,
    };
    if let Some(path) = meta_path {
        write_json_atomic(path, &sidecar)?;
    } else {
        let mut stderr = io::stderr().lock();
        serde_json::to_writer(&mut stderr, &sidecar)?;
        writeln!(stderr)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn create_streaming(
    src: &Source,
    reader: &mut BlockReader,
    out_path: &Path,
    meta_path: &Path,
    scope: Scope,
    partition: Option<u32>,
    compress: CompressArg,
    split: Option<u64>,
    table_kind: TableKind,
    fs_name: Option<String>,
    container_format: Option<&str>,
    smart_map: Option<crate::clone::DiskSmartMap>,
    mut warnings: Vec<String>,
    phase: &mut Option<Phase<'_>>,
) -> Result<Created> {
    use crate::forensics::archive::{HashingFileWriter, SplitWriter, StreamEncoder, part_path};
    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| Error::Output("missing output parent directory".into()))?;
    if split.is_none() && out_path.exists() {
        return Err(Error::Output(format!(
            "output image {} already exists; pick a new path",
            out_path.display()
        )));
    }
    let total = reader.length;
    let source_offset = reader.base();
    if compress == CompressArg::None && output::available_bytes(parent)? < total {
        return Err(Error::Output(format!(
            "insufficient free space in {} for {total} bytes",
            parent.display()
        )));
    }
    let mut raw_hasher = Sha256::new();
    let mut bad_ranges: Vec<RecordedRange> = Vec::new();
    let mut buf = vec![0u8; COPY_CHUNK];

    let (compressed_size_bytes, compressed_sha256, parts, first_out_label) = if let Some(limit) =
        split
    {
        let first = part_path(out_path, 1);
        assert_separate_file(src, &first)?;
        let splitter = SplitWriter::new(out_path.to_path_buf(), limit)?;
        let mut encoder = StreamEncoder::new(splitter, compress.mode())?;
        let mut pos = 0u64;
        while pos < total {
            let take = (total - pos).min(buf.len() as u64) as usize;
            let before = reader.bad_ranges.len();
            let read_res = step(phase, pos).and_then(|()| match &smart_map {
                Some(m) => crate::clone::read_smart_chunk(reader, &m.ranges, pos, &mut buf[..take]),
                None => reader.read(pos, &mut buf[..take]),
            });
            if let Err(err) = read_res {
                if let Ok(mut s) = encoder.finish() {
                    s.cleanup_on_error();
                }
                return Err(err);
            }
            let slice = &buf[..take];
            raw_hasher.update(slice);
            if let Err(err) = encoder.write_all(slice) {
                if let Ok(mut s) = encoder.finish() {
                    s.cleanup_on_error();
                }
                return Err(err.into());
            }
            let new_bad = reader
                .bad_ranges
                .get(before..)
                .unwrap_or(&[])
                .iter()
                .map(RecordedRange::from);
            merge_ranges(&mut bad_ranges, new_bad);
            pos += take as u64;
        }
        let splitter = encoder.finish()?;
        let (written, stream_sha, parts) = splitter.finish()?;
        (written, stream_sha, parts, first)
    } else {
        let out_file = open_create_new_nofollow(out_path)?;
        let hashing = HashingFileWriter::new(out_file);
        let mut encoder = StreamEncoder::new(hashing, compress.mode())?;
        let mut pos = 0u64;
        while pos < total {
            let take = (total - pos).min(buf.len() as u64) as usize;
            let before = reader.bad_ranges.len();
            let read_res = step(phase, pos).and_then(|()| match &smart_map {
                Some(m) => crate::clone::read_smart_chunk(reader, &m.ranges, pos, &mut buf[..take]),
                None => reader.read(pos, &mut buf[..take]),
            });
            if let Err(err) = read_res {
                let _ = fs::remove_file(out_path);
                return Err(err);
            }
            let slice = &buf[..take];
            raw_hasher.update(slice);
            if let Err(err) = encoder.write_all(slice) {
                let _ = fs::remove_file(out_path);
                return Err(err.into());
            }
            let new_bad = reader
                .bad_ranges
                .get(before..)
                .unwrap_or(&[])
                .iter()
                .map(RecordedRange::from);
            merge_ranges(&mut bad_ranges, new_bad);
            pos += take as u64;
        }
        let hashing = encoder.finish()?;
        let (_file, written, stream_sha) = hashing.finish()?;
        (written, stream_sha, Vec::new(), out_path.to_path_buf())
    };

    let raw_sha256 = format!("{:x}", raw_hasher.finalize());
    if !bad_ranges.is_empty() {
        warnings.push("BAD_RANGES".to_owned());
    }
    let sidecar = SidecarMeta {
        schema: 1,
        scope,
        source_kind: src.kind.to_owned(),
        source_path: src.path.to_string_lossy().into_owned(),
        partition,
        source_offset,
        size_bytes: total,
        sha256: raw_sha256.clone(),
        compression: Some(compress.as_str().to_owned()),
        raw_sha256: Some(raw_sha256.clone()),
        compressed_sha256: Some(compressed_sha256.clone()),
        compressed_size_bytes: Some(compressed_size_bytes),
        parts,
        table_kind: table_kind.name().to_owned(),
        filesystem: fs_name,
        container_format: container_format.map(str::to_owned),
        format: Some("raw".to_owned()),
        md5: None,
        sha1: None,
        urn: None,
        segments: None,
        case_number: None,
        evidence_number: None,
        examiner: None,
        description: None,
        used_only: smart_map.as_ref().map(|_| true),
        logical_bytes: smart_map.as_ref().map(|m| m.logical_bytes),
        allocated_bytes: smart_map.as_ref().map(|m| m.allocated_bytes),
        skipped_free_bytes: smart_map.as_ref().map(|m| m.skipped_free_bytes),
        savings_ratio: smart_map.as_ref().map(|m| m.savings_ratio),
        partitions: smart_map
            .as_ref()
            .map_or_else(Vec::new, |m| m.partitions.clone()),
        bad_ranges,
        created_at: chrono::Utc::now().to_rfc3339(),
        resumed: false,
        complete: true,
    };
    write_json_atomic(meta_path, &sidecar)?;

    let mut report = serde_json::to_value(&sidecar)?;
    report["output_path"] = serde_json::json!(first_out_label.to_string_lossy());
    report["metadata_path"] = serde_json::json!(meta_path.to_string_lossy());
    report["warnings"] = serde_json::json!(warnings);
    let lines = vec![
        format!(
            "Created {} ({}, compress={}, raw {} bytes SHA-256 {}, stream {} bytes SHA-256 {}, parts: {})",
            first_out_label.display(),
            scope.as_str(),
            compress.as_str(),
            total,
            raw_sha256,
            compressed_size_bytes,
            compressed_sha256,
            sidecar.parts.len().max(1)
        ),
        format!(
            "Metadata: {} (bad ranges: {})",
            meta_path.display(),
            sidecar.bad_ranges.len()
        ),
    ];
    Ok(Created { report, lines })
}

#[allow(clippy::too_many_arguments)]
fn copy_loop(
    pos: &mut u64,
    total: u64,
    chunk_size: usize,
    mut read_chunk: impl FnMut(u64, &mut [u8]) -> Result<Vec<RecordedRange>>,
    out_file: &mut File,
    hasher: &mut Sha256,
    bad_ranges: &mut Vec<RecordedRange>,
    checkpoint: &mut CopyCheckpoint,
    map_path: &Path,
) -> Result<()> {
    out_file.seek(SeekFrom::Start(*pos))?;
    let mut buf = vec![0u8; chunk_size.max(512)];
    let mut last_cp = Instant::now();
    while *pos < total {
        let take = (total - *pos).min(buf.len() as u64) as usize;
        let slice = &mut buf[..take];
        let new_bad = read_chunk(*pos, slice)?;
        out_file.write_all(slice)?;
        hasher.update(&*slice);
        merge_ranges(bad_ranges, new_bad);
        *pos += take as u64;
        if last_cp.elapsed() >= CHECKPOINT_INTERVAL || *pos == total {
            out_file.flush()?;
            checkpoint.copied_bytes = *pos;
            checkpoint.bad_ranges = bad_ranges.clone();
            write_json_atomic(map_path, checkpoint)?;
            last_cp = Instant::now();
        }
    }
    Ok(())
}

fn hash_prefix(file: &mut File, len: u64, hasher: &mut Sha256) -> Result<()> {
    file.seek(SeekFrom::Start(0))?;
    let mut buf = vec![0u8; COPY_CHUNK];
    let mut rem = len;
    while rem > 0 {
        let take = rem.min(buf.len() as u64) as usize;
        file.read_exact(&mut buf[..take])?;
        hasher.update(&buf[..take]);
        rem -= take as u64;
    }
    Ok(())
}

fn write(opts: WriteArgs, output: Output) -> Result<()> {
    // Unconditionally refuse image write in --agent mode (exit 22, HUMAN_REQUIRED).
    if output.agent {
        return Err(Error::AgentOverride);
    }
    let write_requested = !opts.dry_run && (opts.allow_write || opts.i_understand_this_erases);
    if write_requested && !(opts.allow_write && opts.i_understand_this_erases) {
        return Err(Error::Live(
            "writing an image requires BOTH --allow-write and --i-understand-this-erases. Run without them for a --dry-run."
                .into(),
        ));
    }
    let do_write = !opts.dry_run && opts.allow_write && opts.i_understand_this_erases;

    let (src, mut reader) = Selection::open_all(&opts.source)?;
    src.access()?;
    let image_size = reader.length;
    if image_size == 0 {
        return Err(Error::Invalid("source image is empty".into()));
    }
    let container_format = reader.container_format().map(str::to_owned);
    let mut warnings: Vec<String> = reader.container_warnings().to_vec();
    warnings.extend(src.warnings());

    // Load sidecar metadata when present alongside raw images.
    let meta_path = sidecar_path(&src.path);
    let sidecar: Option<SidecarMeta> = if meta_path.is_file() {
        Some(read_json_bounded(&meta_path)?)
    } else {
        None
    };
    if let Some(sc) = &sidecar
        && (matches!(sc.compression.as_deref(), Some("zst" | "gzip")) || !sc.parts.is_empty())
    {
        return Err(Error::Invalid(
            "compressed or split images must be decompressed and reassembled before image write"
                .into(),
        ));
    }

    let (byte_scope, img_table, img_fs) = detect_byte_scope(&reader);
    let image_scope = match (sidecar.as_ref().map(|s| s.scope), byte_scope) {
        (Some(meta_s), Some(byte_s)) if meta_s != byte_s => {
            warnings.push("SCOPE_METADATA_DIFFERS".to_owned());
            if !opts.allow_scope_mismatch {
                return Err(Error::Output(format!(
                    "SCOPE_MISMATCH: sidecar metadata says {}, but image bytes look like {}. Pass --allow-scope-mismatch to override.",
                    meta_s.as_str(),
                    byte_s.as_str()
                )));
            }
            Some(byte_s)
        }
        (Some(meta_s), _) => Some(meta_s),
        (None, byte_s) => byte_s,
    }
    .unwrap_or(Scope::WholeDisk);

    // Resolve and safety-check the destination target.
    if crate::disk::remote::is_remote_url(&opts.target) {
        return Err(Error::RemoteReadOnly(format!(
            "REMOTE_SOURCE_READONLY: image write --target {} is a remote HTTP/HTTPS URL; remote sources are strictly read-only",
            opts.target.display()
        )));
    }
    let target_meta = fs::symlink_metadata(&opts.target)
        .map_err(|e| Error::Output(format!("target {} unavailable: {e}", opts.target.display())))?;
    if target_meta.file_type().is_symlink() {
        return Err(Error::Output(format!(
            "target {} must not be a symlink",
            opts.target.display()
        )));
    }
    let is_block = is_block_device(&target_meta);
    if !is_block && !target_meta.is_file() {
        return Err(Error::Output(format!(
            "target {} must be an existing block device or regular file",
            opts.target.display()
        )));
    }

    let (target_src, target_size) = if is_block {
        let tgt = src.guard_block(&opts.target)?;
        refuse_system_disk(&tgt.path)?;
        let cap = block_capacity(&tgt)?;
        (tgt, cap)
    } else {
        let tgt = Source::resolve(&opts.target)?;
        if src.same_storage(&tgt) {
            return Err(Error::Output(
                "target cannot be the same file as the source image".into(),
            ));
        }
        src.assert_not_on_source(&opts.target)?;
        if tgt.mounted() {
            return Err(Error::Live(format!(
                "target {} is currently mounted or loop-attached and cannot be overwritten",
                opts.target.display()
            )));
        }
        let len = target_meta.len();
        (tgt, len)
    };

    let target_scope = if let Some(explicit) = opts.target_scope {
        explicit
    } else if is_block {
        os_device_scope(&target_src.path).unwrap_or(Scope::WholeDisk)
    } else {
        let raw_tgt = BlockReader::open_raw(&target_src.path, target_src.local_metadata()?)?;
        detect_byte_scope(&raw_tgt).0.unwrap_or(image_scope)
    };

    if image_scope != target_scope && !opts.allow_scope_mismatch {
        return Err(Error::Output(format!(
            "SCOPE_MISMATCH: image scope is {} but target scope is {}. Pass --allow-scope-mismatch to override.",
            image_scope.as_str(),
            target_scope.as_str()
        )));
    }

    if image_size > target_size {
        return Err(Error::Output(format!(
            "image size ({image_size} bytes) exceeds target capacity ({target_size} bytes)"
        )));
    }

    let verify = !opts.no_verify;

    if !do_write {
        let source_sha256 = hash_reader(&mut reader)?;
        if let Some(sc) = &sidecar
            && container_format.is_none()
            && sc.sha256 != source_sha256
        {
            return Err(Error::Invalid(format!(
                "source image SHA-256 ({source_sha256}) disagrees with sidecar ({})",
                sc.sha256
            )));
        }
        let report = serde_json::json!({
            "mode": "dry_run",
            "written": false,
            "bytes_written": 0u64,
            "source": src.path.to_string_lossy(),
            "container_format": container_format,
            "image_scope": image_scope.as_str(),
            "table_kind": img_table.name(),
            "filesystem": img_fs,
            "target": target_src.path.to_string_lossy(),
            "target_kind": target_src.kind,
            "target_scope": target_scope.as_str(),
            "image_size_bytes": image_size,
            "target_size_bytes": target_size,
            "source_sha256": source_sha256,
            "verify": verify,
            "warnings": warnings,
        });
        if opts.json {
            return output.report(&report);
        }
        let mut stdout = io::stdout().lock();
        writeln!(
            stdout,
            "Dry run: would write {image_size} bytes ({}) from {} to {} ({}, {target_size} bytes)",
            image_scope.as_str(),
            src.path.display(),
            target_src.path.display(),
            target_scope.as_str(),
        )?;
        writeln!(stdout, "Source SHA-256: {source_sha256}")?;
        writeln!(
            stdout,
            "No bytes were written. Pass --allow-write --i-understand-this-erases to write."
        )?;
        return Ok(());
    }

    // Re-check source right before opening destination for writing.
    src.recheck()?;
    src.access()?;
    if is_block {
        let fresh_tgt = src.guard_block(&opts.target)?;
        if !fresh_tgt.same_storage(&target_src) || fresh_tgt.path != target_src.path {
            return Err(Error::Output(
                "target block device changed before write".into(),
            ));
        }
        refuse_system_disk(&fresh_tgt.path)?;
    }

    let mut dst_file = open_target_write(&target_src.path, is_block)?;
    let opened_meta = dst_file.metadata()?;
    verify_target_identity(&target_src, &opened_meta, is_block)?;
    let opened_size = if is_block {
        dst_file.seek(SeekFrom::End(0))?
    } else {
        opened_meta.len()
    };
    if opened_size < image_size {
        return Err(Error::Output(
            "target capacity shrank before writing".into(),
        ));
    }

    dst_file.rewind()?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; COPY_CHUNK];
    let mut pos = 0u64;
    while pos < image_size {
        let take = (image_size - pos).min(buf.len() as u64) as usize;
        reader.read(pos, &mut buf[..take])?;
        dst_file.write_all(&buf[..take])?;
        hasher.update(&buf[..take]);
        pos += take as u64;
    }
    dst_file.sync_all()?;
    flush_block_cache(&dst_file, is_block)?;
    drop(dst_file);

    let source_sha256 = format!("{:x}", hasher.finalize());
    if let Some(sc) = &sidecar
        && container_format.is_none()
        && sc.sha256 != source_sha256
    {
        return Err(Error::Invalid(format!(
            "written source SHA-256 ({source_sha256}) disagrees with sidecar ({})",
            sc.sha256
        )));
    }
    src.recheck()?;

    let verified_sha256 = if verify {
        let mut check_reader = BlockReader::open_raw(&target_src.path, &opened_meta)?;
        let digest = hash_reader_prefix(&mut check_reader, image_size)?;
        if digest != source_sha256 {
            return Err(Error::Invalid(format!(
                "post-write SHA-256 verification failed: wrote {source_sha256}, read back {digest}"
            )));
        }
        Some(digest)
    } else {
        None
    };

    let report = serde_json::json!({
        "mode": "written",
        "written": true,
        "bytes_written": image_size,
        "source": src.path.to_string_lossy(),
        "container_format": container_format,
        "image_scope": image_scope.as_str(),
        "table_kind": img_table.name(),
        "filesystem": img_fs,
        "target": target_src.path.to_string_lossy(),
        "target_kind": target_src.kind,
        "target_scope": target_scope.as_str(),
        "image_size_bytes": image_size,
        "target_size_bytes": target_size,
        "source_sha256": source_sha256,
        "verified": verify,
        "verified_sha256": verified_sha256,
        "warnings": warnings,
    });
    if opts.json {
        return output.report(&report);
    }
    let mut stdout = io::stdout().lock();
    writeln!(
        stdout,
        "Wrote {image_size} bytes ({}) to {} ({})",
        image_scope.as_str(),
        target_src.path.display(),
        target_scope.as_str()
    )?;
    writeln!(
        stdout,
        "SHA-256: {source_sha256} (verified: {})",
        if verify { "yes" } else { "skipped" }
    )?;
    Ok(())
}

fn hash_reader(reader: &mut BlockReader) -> Result<String> {
    hash_reader_prefix(reader, reader.length)
}

fn hash_reader_prefix(reader: &mut BlockReader, len: u64) -> Result<String> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; COPY_CHUNK];
    let mut pos = 0u64;
    while pos < len {
        let take = (len - pos).min(buf.len() as u64) as usize;
        reader.read(pos, &mut buf[..take])?;
        hasher.update(&buf[..take]);
        pos += take as u64;
    }
    Ok(format!("{:x}", hasher.finalize()))
}

pub(crate) fn open_create_new_nofollow(path: &Path) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    }
    Ok(opts.open(path)?)
}

pub(crate) fn open_rw_nofollow(path: &Path) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    }
    Ok(opts.open(path)?)
}

pub(crate) fn open_target_write(path: &Path, is_block: bool) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut flags = libc::O_CLOEXEC | libc::O_NOFOLLOW;
        if is_block {
            flags |= libc::O_EXCL | libc::O_NONBLOCK;
        }
        opts.custom_flags(flags);
    }
    #[cfg(not(unix))]
    let _ = is_block;
    opts.open(path).map_err(|e| {
        Error::Output(format!(
            "cannot open target {} for writing: {e}",
            path.display()
        ))
    })
}

#[cfg(unix)]
pub(crate) fn is_block_device(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::FileTypeExt;
    meta.file_type().is_block_device()
}

#[cfg(not(unix))]
pub(crate) fn is_block_device(_meta: &fs::Metadata) -> bool {
    false
}

#[cfg(target_os = "linux")]
pub(crate) fn block_capacity(target: &Source) -> Result<u64> {
    platform::image_export::exclusive_capacity(target)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn block_capacity(_target: &Source) -> Result<u64> {
    Err(Error::Output(
        "block-device writing is supported only on Linux".into(),
    ))
}

#[cfg(unix)]
pub(crate) fn verify_target_identity(
    expected: &Source,
    actual: &fs::Metadata,
    is_block: bool,
) -> Result<()> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    if is_block && !actual.file_type().is_block_device() {
        return Err(Error::Output("target is no longer a block device".into()));
    }
    if (actual.dev(), actual.ino(), actual.rdev())
        != (
            expected.local_metadata()?.dev(),
            expected.local_metadata()?.ino(),
            expected.local_metadata()?.rdev(),
        )
    {
        return Err(Error::Output(
            "target identity changed before writing".into(),
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn verify_target_identity(
    _expected: &Source,
    _actual: &fs::Metadata,
    _is_block: bool,
) -> Result<()> {
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn flush_block_cache(file: &File, is_block: bool) -> Result<()> {
    use std::os::fd::AsRawFd;
    if !is_block {
        return Ok(());
    }
    // SAFETY: BLKFLSBUF takes no pointer argument and acts only on the checked writable target fd.
    if unsafe {
        libc::ioctl(
            file.as_raw_fd(),
            linux_raw_sys::ioctl::BLKFLSBUF as libc::Ioctl,
            0,
        )
    } < 0
    {
        return Err(Error::Invalid(format!(
            "cannot invalidate block target cache before readback: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn flush_block_cache(_file: &File, _is_block: bool) -> Result<()> {
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn refuse_system_disk(target_path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let target_rdev = fs::metadata(target_path)?.rdev();
    let target_disk = parent_disk_rdev(target_rdev);
    let mountinfo = fs::read_to_string("/proc/self/mountinfo")
        .map_err(|e| Error::Live(format!("cannot check system mounts before write: {e}")))?;
    for line in mountinfo.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 5 {
            continue;
        }
        let mount_point = fields[4];
        if !matches!(
            mount_point,
            "/" | "/boot" | "/boot/efi" | "/usr" | "/var" | "/home"
        ) {
            continue;
        }
        if let Some((maj, min)) = fields[2].split_once(':')
            && let (Ok(maj), Ok(min)) = (maj.parse::<u32>(), min.parse::<u32>())
        {
            let dev = libc::makedev(maj, min);
            if dev == target_rdev || parent_disk_rdev(dev) == target_disk && target_disk.is_some() {
                return Err(Error::Output(format!(
                    "target {} belongs to a system disk hosting {mount_point}",
                    target_path.display()
                )));
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn parent_disk_rdev(dev: u64) -> Option<u64> {
    let link = PathBuf::from(format!(
        "/sys/dev/block/{}:{}",
        libc::major(dev),
        libc::minor(dev)
    ));
    let node = fs::canonicalize(link).ok()?;
    let disk = if node.join("partition").try_exists().ok()? {
        node.parent()?
    } else {
        node.as_path()
    };
    let text = fs::read_to_string(disk.join("dev")).ok()?;
    let (maj, min) = text.trim().split_once(':')?;
    Some(libc::makedev(maj.parse().ok()?, min.parse().ok()?))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn refuse_system_disk(_target_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copy_loop_handles_bad_sectors_unplug_and_resume() {
        let dir = tempfile::tempdir().unwrap();
        let out_path = dir.path().join("copy.img");
        let map_path = dir.path().join("copy.map.json");
        let source_bytes: Vec<u8> = (0..16 * 1024)
            .map(|i| ((i * 31 + 7) & 0xFF) as u8)
            .collect();
        let bad_start = 4096u64;
        let bad_len = 512u64;
        let total = source_bytes.len() as u64;

        // First attempt: records a bad sector at 4096..4608, then unplugs at 8192.
        let mut out_file = open_create_new_nofollow(&out_path).unwrap();
        let mut pos = 0u64;
        let mut bad_ranges = Vec::new();
        let mut hasher = Sha256::new();
        let mut cp = CopyCheckpoint {
            version: 1,
            scope: Scope::WholeDisk,
            source_offset: 0,
            source_size: total,
            source_sample_sha256: Some("abc".into()),
            copied_bytes: 0,
            bad_ranges: Vec::new(),
            complete: false,
        };
        let err = copy_loop(
            &mut pos,
            total,
            4096,
            |off, buf| {
                if off == 8192 {
                    return Err(Error::Gone("usb unplugged".into()));
                }
                buf.copy_from_slice(&source_bytes[off as usize..off as usize + buf.len()]);
                let mut found = Vec::new();
                if off == bad_start {
                    buf[..bad_len as usize].fill(0);
                    found.push(RecordedRange {
                        offset: bad_start,
                        length: bad_len,
                    });
                }
                Ok(found)
            },
            &mut out_file,
            &mut hasher,
            &mut bad_ranges,
            &mut cp,
            &map_path,
        )
        .unwrap_err();
        assert_eq!(err.code(), 23);
        cp.copied_bytes = pos;
        cp.bad_ranges = bad_ranges.clone();
        write_json_atomic(&map_path, &cp).unwrap();
        assert_eq!(pos, 8192);
        assert_eq!(bad_ranges.len(), 1);

        // Resume from checkpoint map without unplugging.
        let loaded: CopyCheckpoint = read_json_bounded(&map_path).unwrap();
        assert_eq!(loaded.copied_bytes, 8192);
        assert!(!loaded.complete);
        let mut out_file = open_rw_nofollow(&out_path).unwrap();
        let mut hasher = Sha256::new();
        hash_prefix(&mut out_file, loaded.copied_bytes, &mut hasher).unwrap();
        let mut pos = loaded.copied_bytes;
        let mut bad_ranges = loaded.bad_ranges.clone();
        let mut cp = loaded;
        copy_loop(
            &mut pos,
            total,
            4096,
            |off, buf| {
                buf.copy_from_slice(&source_bytes[off as usize..off as usize + buf.len()]);
                Ok(Vec::new())
            },
            &mut out_file,
            &mut hasher,
            &mut bad_ranges,
            &mut cp,
            &map_path,
        )
        .unwrap();
        let got_sha = format!("{:x}", hasher.finalize());

        let mut expected = source_bytes;
        expected[bad_start as usize..(bad_start + bad_len) as usize].fill(0);
        let expected_sha = format!("{:x}", Sha256::digest(&expected));
        assert_eq!(got_sha, expected_sha);
        assert_eq!(fs::read(&out_path).unwrap(), expected);
        assert_eq!(bad_ranges.len(), 1);
        assert_eq!(bad_ranges[0].offset, bad_start);
        assert_eq!(bad_ranges[0].length, bad_len);
    }

    #[test]
    fn merge_ranges_coalesces_adjacent_and_overlapping_bad_sectors() {
        let mut ranges = Vec::new();
        merge_ranges(
            &mut ranges,
            [
                RecordedRange {
                    offset: 1024,
                    length: 512,
                },
                RecordedRange {
                    offset: 512,
                    length: 512,
                },
                RecordedRange {
                    offset: 1280,
                    length: 512,
                },
                RecordedRange {
                    offset: 4096,
                    length: 512,
                },
                RecordedRange {
                    offset: 8192,
                    length: 0,
                },
            ],
        );
        assert_eq!(
            ranges,
            vec![
                RecordedRange {
                    offset: 512,
                    length: 1280,
                },
                RecordedRange {
                    offset: 4096,
                    length: 512,
                },
            ]
        );
    }
}
