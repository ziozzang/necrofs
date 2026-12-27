//! Mount-free filesystem write operations (`necrofs fs put / mkdir / rm`) for FAT16, FAT32,
//! exFAT, Ext2/Ext3/Ext4, NTFS, and HFS+/HFSX, plus honest refusal for APFS and FAT12.
//!
//! Recovery commands (`scan`, `filter`, `dump`, `plan`) remain strictly `O_RDONLY`.
//! Every mutating operation enforces hard safety gates before opening any target read-write:
//! - Default mode is read-only `--dry-run` (computes exact plan; writes 0 bytes).
//! - In-place write requires BOTH `--allow-write` AND `--i-understand-this-erases <EXACT_SOURCE>`.
//! - `--out-image <NEW_FILE>` keeps `--source` strictly `O_RDONLY` and writes to a new image.
//! - `--agent` mode unconditionally refuses writes (`HUMAN_REQUIRED`, exit 22; `--dry-run` allowed).
//! - Mounted sources (even read-only) are refused for in-place writes (`LIVE_SOURCE`, exit 22).
//! - Running OS system/boot disks are refused (`SYSTEM_DISK`, exit 22).
//! - Read-only virtual disk containers are refused (`READONLY_CONTAINER`, exit 20).
//! - Dirty/unrecovered filesystems are refused (`DIRTY_FILESYSTEM`, exit 20).
//! - Writes go strictly to disk/image bytes followed by `sync_all()` (NO OS kernel reload).

pub(crate) mod exfat;
pub(crate) mod ext;
pub(crate) mod fat;
pub(crate) mod hfs;
pub(crate) mod ntfs;

use crate::agent::Output;
use crate::disk::Selection;
use crate::error::{Error, Result};
use crate::safety::access::Access;
use crate::safety::guard::Source;
#[cfg(feature = "cli")]
use clap::{Args, Subcommand};
use serde::Serialize;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

const MIB: usize = 1 << 20;

/// Clear user notice emitted after every filesystem write (English).
pub(crate) const DISK_ONLY_NOTICE: &str = "Filesystem written to disk only. The OS kernel was not notified; re-plug the disk or remount if you want the OS to see the change.";

const REFUSAL_PREFIXES: &[&str] = &[
    "READONLY_CONTAINER",
    "DIRTY_FILESYSTEM",
    "INSUFFICIENT_SPACE",
    "FS_WRITE_UNSUPPORTED",
    "UNSUPPORTED_FEATURE",
    "BITLOCKER_ENCRYPTED",
    "NTFS_MFT_FULL",
    "NTFS_INDEX_SPLIT_UNSUPPORTED",
    "HFS_BTREE_SPLIT_UNSUPPORTED",
    "HFS_EXTENTS_OVERFLOW_UNSUPPORTED",
];

/// Map known filesystem-write refusal errors to `Error::Output` (exit code 20).
pub(crate) fn map_refusal(err: Error) -> Error {
    match err {
        Error::Invalid(msg) if REFUSAL_PREFIXES.iter().any(|p| msg.starts_with(p)) => {
            Error::Output(msg)
        }
        other => other,
    }
}

/// CLI wrapper for `necrofs fs put | mkdir | rm`.
#[cfg_attr(feature = "cli", derive(Args))]
pub(crate) struct FsArgs {
    #[cfg_attr(feature = "cli", command(subcommand))]
    pub command: FsCmd,
}

#[cfg_attr(feature = "cli", derive(Subcommand))]
pub(crate) enum FsCmd {
    /// Inject a local file into a FAT16/FAT32, exFAT, Ext2/3/4, NTFS, or HFS+/HFSX volume (dry-run by default).
    Put(PutArgs),
    /// Create a directory inside a FAT16/FAT32, exFAT, Ext2/3/4, NTFS, or HFS+/HFSX volume (dry-run by default).
    Mkdir(PathArgs),
    /// Remove a file or empty directory from a FAT16/FAT32, exFAT, Ext2/3/4, NTFS, or HFS+/HFSX volume (dry-run by default).
    Rm(PathArgs),
}

#[cfg_attr(feature = "cli", derive(Args))]
pub(crate) struct CommonFsArgs {
    /// Unmounted raw disk, partition, or raw `.img` file (virtual disk containers are refused).
    #[cfg_attr(feature = "cli", arg(long))]
    pub source: PathBuf,
    #[cfg_attr(feature = "cli", command(flatten))]
    pub region: Selection,
    /// Copy --source strictly read-only to a brand-new image file and apply the change to the copy.
    #[cfg_attr(feature = "cli", arg(long, value_name = "NEW_FILE"))]
    pub out_image: Option<PathBuf>,
    /// Keep --source strictly O_RDONLY and write all changes into a disposable NFOVL001 shadow overlay file.
    #[cfg_attr(feature = "cli", arg(long, value_name = "PATH"))]
    pub shadow_overlay: Option<PathBuf>,
    /// Compute the exact allocation plan without writing any bytes (default).
    #[cfg_attr(feature = "cli", arg(long))]
    pub dry_run: bool,
    /// Human mode only: authorize writing directly to --source. Requires --i-understand-this-erases.
    #[cfg_attr(feature = "cli", arg(long, hide_short_help = true))]
    pub allow_write: bool,
    /// Human mode only: exact spelling of --source confirming the in-place write.
    #[cfg_attr(
        feature = "cli",
        arg(long, value_name = "EXACT_SOURCE", hide_short_help = true)
    )]
    pub i_understand_this_erases: Option<PathBuf>,
    /// Emit machine-readable JSON.
    #[cfg_attr(feature = "cli", arg(long))]
    pub json: bool,
}

#[cfg_attr(feature = "cli", derive(Args))]
pub(crate) struct PutArgs {
    #[cfg_attr(feature = "cli", command(flatten))]
    pub common: CommonFsArgs,
    /// Local source file to copy into the filesystem image.
    #[cfg_attr(feature = "cli", arg(long = "file"))]
    pub file: PathBuf,
    /// Target path inside the filesystem (e.g. /dir/report.txt).
    #[cfg_attr(feature = "cli", arg(long = "dest", alias = "path"))]
    pub dest: String,
    /// Replace an existing regular file at --dest, freeing its old clusters/blocks.
    #[cfg_attr(feature = "cli", arg(long))]
    pub overwrite: bool,
}

#[cfg_attr(feature = "cli", derive(Args))]
pub(crate) struct PathArgs {
    #[cfg_attr(feature = "cli", command(flatten))]
    pub common: CommonFsArgs,
    /// Target path inside the filesystem (e.g. /dir/sub or /dir/old.txt).
    #[cfg_attr(feature = "cli", arg(long = "path", alias = "dest"))]
    pub path: String,
}

/// Operating mode selected by CLI flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    DryRun,
    OutImage,
    ShadowOverlay,
    InPlace,
}

impl Mode {
    fn as_str(self) -> &'static str {
        match self {
            Self::DryRun => "dry_run",
            Self::OutImage => "out_image",
            Self::ShadowOverlay => "shadow_overlay",
            Self::InPlace => "in_place",
        }
    }
}

/// Supported mount-free write operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum FsOp {
    Put,
    Mkdir,
    Rm,
}

/// Unified dry-run plan or applied result for `put`, `mkdir`, and `rm`.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct FsWritePlan {
    pub mode: &'static str,
    pub applied: bool,
    pub operation: FsOp,
    pub filesystem: &'static str,
    pub target_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_file: Option<String>,
    pub size_bytes: u64,
    pub overwritten: bool,
    pub allocated_units: u64,
    pub freed_units: u64,
    pub unit_kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allocated_inode: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub freed_inode: Option<u32>,
    pub dir_expanded: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub out_image: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shadow_overlay: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_modified: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_written_to_source: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_written_to_overlay: Option<u64>,
    pub kernel_notified: bool,
    pub notice: String,
    pub warnings: Vec<String>,
}

impl FsWritePlan {
    pub(crate) fn blank(op: FsOp, filesystem: &'static str, target_path: String) -> Self {
        Self {
            mode: "dry_run",
            applied: false,
            operation: op,
            filesystem,
            target_path,
            local_file: None,
            size_bytes: 0,
            overwritten: false,
            allocated_units: 0,
            freed_units: 0,
            unit_kind: "cluster",
            allocated_inode: None,
            freed_inode: None,
            dir_expanded: false,
            out_image: None,
            shadow_overlay: None,
            source_modified: None,
            bytes_written_to_source: None,
            bytes_written_to_overlay: None,
            kernel_notified: false,
            notice: DISK_ONLY_NOTICE.into(),
            warnings: Vec::new(),
        }
    }
}

/// Split and validate an absolute or relative path inside a target filesystem.
/// Rejects empty paths, root `/`, `.`, `..`, and NUL bytes.
pub(crate) fn normalize_fs_path(raw: &str) -> Result<Vec<String>> {
    if raw.contains('\0') {
        return Err(Error::Usage("target path contains a NUL byte".into()));
    }
    let parts: Vec<String> = raw
        .split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    if parts.is_empty() {
        return Err(Error::Usage(
            "target path must name a file or directory beneath '/'".into(),
        ));
    }
    for p in &parts {
        if p == "." || p == ".." {
            return Err(Error::Usage(format!(
                "target path component '{p}' is not allowed"
            )));
        }
    }
    Ok(parts)
}

pub(crate) fn format_fs_path(parts: &[String]) -> String {
    format!("/{}", parts.join("/"))
}

/// Check whether `[offset, offset + len)` on `path` holds a raw writable filesystem (not a container).
pub(crate) fn probe_writable_fs(path: &Path, offset: u64, len: u64) -> Option<&'static str> {
    if crate::part::refuse_readonly_container(path).is_err() {
        return None;
    }
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() {
        return None;
    }
    let detected = crate::part_resize::detect_fs_at(path, offset, len).ok()??;
    match detected.as_str() {
        "fat16" => Some("fat16"),
        "fat32" => Some("fat32"),
        "exfat" => Some("exfat"),
        "ext2" => Some("ext2"),
        "ext3" => Some("ext3"),
        "ext4" => Some("ext4"),
        "ntfs" => Some("ntfs"),
        "hfs+" => Some("hfs+"),
        "hfsx" => Some("hfsx"),
        _ => None,
    }
}

/// Resolve CLI flags into a strict execution mode.
pub(crate) fn resolve_write_mode(common: &CommonFsArgs, agent: bool) -> Result<Mode> {
    if agent && (common.allow_write || common.i_understand_this_erases.is_some()) {
        return Err(Error::AgentOverride);
    }
    if agent && common.out_image.is_some() && !common.dry_run {
        return Err(Error::AgentOverride);
    }
    if common.region.overlay.is_some()
        && (common.shadow_overlay.is_some()
            || common.out_image.is_some()
            || common.allow_write
            || common.i_understand_this_erases.is_some())
    {
        return Err(Error::Usage(
            "cannot combine --overlay with write flags (--shadow-overlay / --out-image / --allow-write / --i-understand-this-erases)".into(),
        ));
    }
    if common.shadow_overlay.is_some()
        && (common.out_image.is_some()
            || common.allow_write
            || common.i_understand_this_erases.is_some())
    {
        return Err(Error::Usage(
            "cannot combine --shadow-overlay with --out-image or in-place write flags (--allow-write / --i-understand-this-erases)".into(),
        ));
    }
    if common.out_image.is_some()
        && (common.allow_write || common.i_understand_this_erases.is_some())
    {
        return Err(Error::Usage(
            "cannot combine --out-image with in-place write flags (--allow-write / --i-understand-this-erases)".into(),
        ));
    }
    if common.dry_run {
        return Ok(Mode::DryRun);
    }
    if common.shadow_overlay.is_some() {
        return Ok(Mode::ShadowOverlay);
    }
    if common.out_image.is_some() {
        return Ok(Mode::OutImage);
    }
    match (common.allow_write, common.i_understand_this_erases.as_deref()) {
        (false, None) => Ok(Mode::DryRun),
        (true, None) | (false, Some(_)) => Err(Error::Live(
            "in-place filesystem write requires BOTH --allow-write and --i-understand-this-erases <EXACT_SOURCE>. Omit both for a --dry-run."
                .into(),
        )),
        (true, Some(given)) => {
            if given.as_os_str() != common.source.as_os_str() {
                return Err(Error::Live(format!(
                    "--i-understand-this-erases must match the exact spelling of --source ({})",
                    common.source.display()
                )));
            }
            Ok(Mode::InPlace)
        }
    }
}

/// Refuse unsupported filesystems honestly with `FS_WRITE_UNSUPPORTED` (exit 20).
fn unsupported_fs(fs_name: &str) -> Error {
    Error::Output(format!(
        "FS_WRITE_UNSUPPORTED: mount-free write is not supported for '{fs_name}' (read-only recovery remains available). Supported write targets: FAT16, FAT32, exFAT, Ext2/Ext3/Ext4, NTFS, HFS+/HFSX."
    ))
}

#[cfg(unix)]
fn is_block_device(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::FileTypeExt;
    meta.file_type().is_block_device()
}

#[cfg(not(unix))]
fn is_block_device(_meta: &fs::Metadata) -> bool {
    false
}

fn is_bitlocker_selection(path: &Path, region: &Selection) -> bool {
    let offset = if let Some(off) = region.offset {
        off
    } else if let Some(part_num) = region.partition {
        let Ok(meta) = fs::metadata(path) else {
            return false;
        };
        let Ok(reader) = crate::safety::reader::BlockReader::open_raw(path, &meta) else {
            return false;
        };
        let tables_only = crate::disk::Options {
            search_bytes: 0,
            ..crate::disk::Options::default()
        };
        let Ok(found) = crate::disk::layout(&reader, &tables_only, &mut |_, _| Ok(())) else {
            return false;
        };
        let Some(r) = found.partition(part_num) else {
            return false;
        };
        r.start
    } else {
        0
    };
    let Ok(mut ro) = crate::part_resize::SliceIo::open_ro(path, offset, 512) else {
        return false;
    };
    ro.read_vec(0, 512)
        .is_ok_and(|head| crate::fs_ntfs::layout::is_bitlocker(&head))
}

/// Enforce container, symlink, system-disk, and mount checks before any write.
fn check_source_gates(common: &CommonFsArgs, mode: Mode) -> Result<(Source, u64, u64, u64)> {
    crate::part::refuse_readonly_container(&common.source)?;
    let (src, reader) = match common.region.open(&common.source) {
        Ok(pair) => pair,
        Err(e @ (Error::Region(_) | Error::Unlock(_))) => {
            if is_bitlocker_selection(&common.source, &common.region) {
                return Err(Error::Output(
                    "BITLOCKER_ENCRYPTED: volume is BitLocker-encrypted (-FVE-FS-); mount-free writes are refused"
                        .into(),
                ));
            }
            return Err(e);
        }
        Err(e) => return Err(e),
    };
    if reader.volume_format() == Some("bitlocker") {
        return Err(Error::Output(
            "BITLOCKER_ENCRYPTED: volume is BitLocker-encrypted (-FVE-FS-); mount-free writes are refused"
                .into(),
        ));
    }
    if mode == Mode::InPlace && reader.volume_format().is_some() {
        return Err(Error::Output(
            "READONLY_CONTAINER: cannot modify an encrypted, LVM2, or mdadm RAID volume in place"
                .into(),
        ));
    }
    let region_base = reader.base();
    let region_len = reader.length;
    let total_len = reader.source_length();
    drop(reader);

    match mode {
        Mode::InPlace => {
            let meta = fs::symlink_metadata(&src.path)?;
            if meta.file_type().is_symlink() {
                return Err(Error::Output(format!(
                    "refusing to write through symlink {}",
                    src.path.display()
                )));
            }
            if is_block_device(&meta) {
                crate::part::refuse_system_disk(&src.path)?;
            }
            if src.mounted() || src.access()? != Access::Unmounted {
                return Err(Error::Live(format!(
                    "LIVE_SOURCE: refusing to write to mounted source {} (even read-only). Unmount it first or use --out-image.",
                    src.path.display()
                )));
            }
        }
        Mode::OutImage => {
            let _ = src.access()?;
            let out_path = common
                .out_image
                .as_deref()
                .ok_or_else(|| Error::Usage("missing --out-image path".into()))?;
            let abs_out = std::path::absolute(out_path)?;
            src.assert_not_on_source(&abs_out)?;
            let parent = abs_out
                .parent()
                .ok_or_else(|| Error::Output("missing parent directory for --out-image".into()))?;
            if !parent.is_dir() {
                return Err(Error::Output(
                    "parent directory for --out-image must already exist".into(),
                ));
            }
            src.guard_staging_parent(parent)?;
            if abs_out.try_exists()? {
                return Err(Error::Output(format!(
                    "--out-image target already exists and will not be overwritten: {}",
                    abs_out.display()
                )));
            }
            let avail = crate::export::available_bytes(parent)?;
            if avail < total_len {
                return Err(Error::Output(format!(
                    "INSUFFICIENT_SPACE: --out-image needs {total_len} bytes, only {avail} available"
                )));
            }
        }
        Mode::ShadowOverlay => {
            let _ = src.access()?;
            let ov_path = common
                .shadow_overlay
                .as_deref()
                .ok_or_else(|| Error::Usage("missing --shadow-overlay path".into()))?;
            crate::overlay::guard_overlay_output(&src, ov_path)?;
        }
        Mode::DryRun => {
            let _ = src.access()?;
        }
    }

    Ok((src, region_base, region_len, total_len))
}

fn verify_rw_openable(path: &Path, is_block: bool) -> Result<()> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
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
    let _f = opts.open(path).map_err(|e| {
        Error::Output(format!(
            "cannot open {} for filesystem writing: {e}",
            path.display()
        ))
    })?;
    Ok(())
}

#[derive(Clone, Copy)]
struct FsRequest<'a> {
    op: FsOp,
    parts: &'a [String],
    data: Option<&'a [u8]>,
    overwrite: bool,
}

#[derive(Clone, Copy)]
struct SliceSpan {
    offset: u64,
    len: u64,
}

/// Dispatch `put`, `mkdir`, or `rm` to the detected filesystem writer (dry-run or apply).
fn execute_on_slice(
    target_path: &Path,
    span: SliceSpan,
    req: FsRequest<'_>,
    apply: bool,
) -> Result<FsWritePlan> {
    let fs_name = match crate::part_resize::detect_fs_at(target_path, span.offset, span.len)? {
        Some(name) => name,
        None => {
            if span.len >= 512 {
                let mut ro = crate::part_resize::SliceIo::open_ro(target_path, span.offset, 512)?;
                let head = ro.read_vec(0, 512)?;
                if crate::fs_ntfs::layout::is_bitlocker(&head) {
                    return Err(Error::Output(
                        "BITLOCKER_ENCRYPTED: volume is BitLocker-encrypted (-FVE-FS-); mount-free writes are refused"
                            .into(),
                    ));
                }
            }
            return Err(Error::Output(
                "FS_WRITE_UNSUPPORTED: no supported filesystem signature found in target slice"
                    .into(),
            ));
        }
    };
    let res = match fs_name.as_str() {
        "fat16" | "fat32" => fat::execute(
            target_path,
            span.offset,
            span.len,
            req.op,
            req.parts,
            req.data,
            req.overwrite,
            apply,
        ),
        "exfat" => exfat::execute(
            target_path,
            span.offset,
            span.len,
            req.op,
            req.parts,
            req.data,
            req.overwrite,
            apply,
        ),
        "ext2" | "ext3" | "ext4" => ext::execute(
            target_path,
            span.offset,
            span.len,
            req.op,
            req.parts,
            req.data,
            req.overwrite,
            apply,
        ),
        "ntfs" => ntfs::execute(
            target_path,
            span.offset,
            span.len,
            req.op,
            req.parts,
            req.data,
            req.overwrite,
            apply,
        ),
        "hfs+" | "hfsx" => hfs::execute(
            target_path,
            span.offset,
            span.len,
            req.op,
            req.parts,
            req.data,
            req.overwrite,
            apply,
        ),
        other => return Err(unsupported_fs(other)),
    };
    res.map_err(map_refusal)
}

/// Put raw bytes at `dest_path` inside `[offset, offset + len)` on a validated raw disk/image.
///
/// Reuses the exact same filesystem writer dispatch and refusal mapping as `necrofs fs put`.
pub(crate) fn put_bytes_on_slice(
    target_path: &Path,
    offset: u64,
    len: u64,
    dest_path: &str,
    data: &[u8],
    overwrite: bool,
    apply: bool,
) -> Result<FsWritePlan> {
    let parts = normalize_fs_path(dest_path)?;
    execute_on_slice(
        target_path,
        SliceSpan { offset, len },
        FsRequest {
            op: FsOp::Put,
            parts: &parts,
            data: Some(data),
            overwrite,
        },
        apply,
    )
}

/// Create directory `dir_path` inside `[offset, offset + len)` on a validated raw disk/image.
pub(crate) fn mkdir_on_slice(
    target_path: &Path,
    offset: u64,
    len: u64,
    dir_path: &str,
) -> Result<FsWritePlan> {
    let parts = normalize_fs_path(dir_path)?;
    execute_on_slice(
        target_path,
        SliceSpan { offset, len },
        FsRequest {
            op: FsOp::Mkdir,
            parts: &parts,
            data: None,
            overwrite: false,
        },
        true,
    )
}

/// Read-only dry-run plan for injecting a local file into `[offset, offset + len)` (used by TUI).
pub(crate) fn dry_run_put_file(
    source_path: &Path,
    offset: u64,
    len: u64,
    local_file: &Path,
    dest_path: &str,
    overwrite: bool,
) -> Result<FsWritePlan> {
    crate::part::refuse_readonly_container(source_path)?;
    let parts = normalize_fs_path(dest_path)?;
    let data = fs::read(local_file)?;
    let mut plan = execute_on_slice(
        source_path,
        SliceSpan { offset, len },
        FsRequest {
            op: FsOp::Put,
            parts: &parts,
            data: Some(&data),
            overwrite,
        },
        false,
    )?;
    plan.local_file = Some(local_file.to_string_lossy().into_owned());
    Ok(plan)
}

/// Safety-gated in-place file injection used by the TUI after mandatory typed confirmation.
pub(crate) fn put_file_direct(
    source_path: &Path,
    offset: u64,
    len: u64,
    local_file: &Path,
    dest_path: &str,
    overwrite: bool,
) -> Result<FsWritePlan> {
    crate::part::refuse_readonly_container(source_path)?;
    if crate::disk::remote::is_remote_url(source_path) {
        return Err(Error::RemoteReadOnly(format!(
            "REMOTE_SOURCE_READONLY: fs write operations cannot modify remote HTTP/HTTPS source {}",
            source_path.display()
        )));
    }
    let meta = fs::symlink_metadata(source_path)?;
    if meta.file_type().is_symlink() {
        return Err(Error::Output(format!(
            "refusing to write through symlink {}",
            source_path.display()
        )));
    }
    let is_block = is_block_device(&meta);
    if is_block {
        crate::part::refuse_system_disk(source_path)?;
    }
    let mut src = Source::resolve(source_path)?;
    if offset != 0 || len != meta.len() {
        let _ = src.select(offset, len);
    }
    if src.mounted() || src.access()? != Access::Unmounted {
        return Err(Error::Live(format!(
            "LIVE_SOURCE: refusing to write to mounted source {} (even read-only). Unmount it first.",
            src.path.display()
        )));
    }
    let parts = normalize_fs_path(dest_path)?;
    let data = fs::read(local_file)?;
    let span = SliceSpan { offset, len };
    let req = FsRequest {
        op: FsOp::Put,
        parts: &parts,
        data: Some(&data),
        overwrite,
    };
    // Run full dry-run validation before opening read-write.
    let _ = execute_on_slice(&src.path, span, req, false)?;
    src.recheck()?;
    verify_rw_openable(&src.path, is_block)?;
    let mut plan = execute_on_slice(&src.path, span, req, true)?;
    plan.mode = "in_place";
    plan.applied = true;
    plan.local_file = Some(local_file.to_string_lossy().into_owned());
    Ok(plan)
}

fn copy_source_and_apply(
    src: &Source,
    out_path: &Path,
    span: SliceSpan,
    total_len: u64,
    req: FsRequest<'_>,
) -> Result<FsWritePlan> {
    let abs_out = std::path::absolute(out_path)?;
    let parent = abs_out
        .parent()
        .ok_or_else(|| Error::Output("missing parent directory for --out-image".into()))?;
    let mut reader = File::open(&src.path)?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    let mut buf = vec![0u8; MIB];
    let mut copied = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        temp.write_all(&buf[..n])?;
        copied = copied.saturating_add(n as u64);
    }
    if copied != total_len {
        return Err(Error::Invalid(format!(
            "source length changed while copying ({copied} != {total_len})"
        )));
    }
    temp.as_file_mut().sync_all()?;
    let temp_path = temp.path().to_path_buf();
    let mut plan = execute_on_slice(&temp_path, span, req, true)?;
    temp.as_file_mut().sync_all()?;
    temp.persist_noclobber(&abs_out).map_err(|e| {
        if e.error.kind() == io::ErrorKind::AlreadyExists {
            Error::Output(format!(
                "--out-image target already exists and will not be overwritten: {}",
                abs_out.display()
            ))
        } else {
            Error::Io(e.error)
        }
    })?;
    plan.mode = "out_image";
    plan.applied = true;
    plan.out_image = Some(out_path.to_string_lossy().into_owned());
    Ok(plan)
}

fn emit_plan(plan: &FsWritePlan, json_flag: bool, output: Output) -> Result<()> {
    if json_flag || output.agent {
        return output.report(plan);
    }
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "fs {:?} ({}, applied={}): {} on {} (size={} B, alloc={} {}(s), freed={} {}(s), overwritten={}, dir_expanded={})",
        plan.operation,
        plan.mode,
        plan.applied,
        plan.target_path,
        plan.filesystem,
        plan.size_bytes,
        plan.allocated_units,
        plan.unit_kind,
        plan.freed_units,
        plan.unit_kind,
        plan.overwritten,
        plan.dir_expanded
    )?;
    if let Some(ino) = plan.allocated_inode {
        writeln!(out, "  allocated inode: {ino}")?;
    }
    if let Some(ino) = plan.freed_inode {
        writeln!(out, "  freed inode: {ino}")?;
    }
    if let Some(ref dest) = plan.out_image {
        writeln!(out, "  copied image written to: {dest}")?;
    }
    if let Some(ref ov) = plan.shadow_overlay {
        writeln!(
            out,
            "  shadow overlay written to: {ov} (source_modified=false, bytes_written_to_source=0, bytes_written_to_overlay={}, kernel_notified=false)",
            plan.bytes_written_to_overlay.unwrap_or(0)
        )?;
    }
    for w in &plan.warnings {
        writeln!(out, "Warning: {w}")?;
    }
    if plan.applied || plan.shadow_overlay.is_some() {
        writeln!(out, "{}", plan.notice)?;
    } else {
        writeln!(
            out,
            "Dry run: 0 bytes written. Pass --allow-write --i-understand-this-erases <SOURCE> or --out-image <NEW_FILE> to apply."
        )?;
    }
    Ok(())
}

/// Entry point for `necrofs fs put | mkdir | rm`.
pub(crate) fn run(args: FsArgs, output: Output) -> Result<()> {
    let (common, op, parts, local_file, data, overwrite) = match args.command {
        FsCmd::Put(p) => {
            let parts = normalize_fs_path(&p.dest)?;
            let meta = fs::metadata(&p.file)?;
            if !meta.is_file() {
                return Err(Error::Usage(format!(
                    "--file {} is not a regular file",
                    p.file.display()
                )));
            }
            let bytes = fs::read(&p.file)?;
            (
                p.common,
                FsOp::Put,
                parts,
                Some(p.file),
                Some(bytes),
                p.overwrite,
            )
        }
        FsCmd::Mkdir(m) => {
            let parts = normalize_fs_path(&m.path)?;
            (m.common, FsOp::Mkdir, parts, None, None, false)
        }
        FsCmd::Rm(r) => {
            let parts = normalize_fs_path(&r.path)?;
            (r.common, FsOp::Rm, parts, None, None, false)
        }
    };

    let mode = resolve_write_mode(&common, output.agent)?;
    let (src, region_base, region_len, total_len) = check_source_gates(&common, mode)?;

    let span = SliceSpan {
        offset: region_base,
        len: region_len,
    };
    let req = FsRequest {
        op,
        parts: &parts,
        data: data.as_deref(),
        overwrite,
    };

    // Always validate and build the exact plan read-only first.
    let mut plan = execute_on_slice(&src.path, span, req, false)?;
    plan.local_file = local_file
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned());
    plan.mode = mode.as_str();
    plan.warnings.extend(src.warnings());

    match mode {
        Mode::DryRun => {}
        Mode::ShadowOverlay => {
            let ov_path = common
                .shadow_overlay
                .as_deref()
                .ok_or_else(|| Error::Usage("missing --shadow-overlay path".into()))?;
            let abs_ov = crate::overlay::guard_overlay_output(&src, ov_path)?;
            let op_name = format!("fs_{op:?}").to_ascii_lowercase();
            let writer = std::rc::Rc::new(std::cell::RefCell::new(
                crate::overlay::OverlayWriter::open_source(&src.path, &op_name)?,
            ));
            let warnings = plan.warnings;
            plan = crate::overlay::with_active_overlay(writer.clone(), || {
                execute_on_slice(&src.path, span, req, true)
            })?;
            let stats = writer.borrow().finish(&abs_ov)?;
            plan.local_file = local_file
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned());
            plan.mode = "shadow_overlay";
            plan.applied = false;
            plan.shadow_overlay = Some(stats.path);
            plan.source_modified = Some(false);
            plan.bytes_written_to_source = Some(0);
            plan.bytes_written_to_overlay = Some(stats.file_bytes);
            plan.kernel_notified = false;
            plan.notice = "Filesystem changes recorded in shadow overlay only; --source was not modified and the OS kernel was not notified.".into();
            plan.warnings.extend(warnings);
        }
        Mode::OutImage => {
            let out_path = common
                .out_image
                .as_deref()
                .ok_or_else(|| Error::Usage("missing --out-image path".into()))?;
            let warnings = plan.warnings;
            plan = copy_source_and_apply(&src, out_path, span, total_len, req)?;
            plan.local_file = local_file
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned());
            plan.warnings.extend(warnings);
        }
        Mode::InPlace => {
            let meta = fs::symlink_metadata(&src.path)?;
            let is_block = is_block_device(&meta);
            src.recheck()?;
            verify_rw_openable(&src.path, is_block)?;
            let warnings = plan.warnings;
            plan = execute_on_slice(&src.path, span, req, true)?;
            plan.local_file = local_file
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned());
            plan.mode = "in_place";
            plan.applied = true;
            plan.warnings.extend(warnings);
        }
    }

    emit_plan(&plan, common.json, output)
}
