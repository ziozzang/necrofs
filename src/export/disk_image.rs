//! Pure-Rust, mount-free export of recovered files directly into a freshly partitioned and
//! formatted `.img` disk image (GPT + `part_format` + `fs_write::mkdir` / `fs_write::put`).
//!
//! No external `mkfs`, `mount`, `losetup`, or `sudo` tools are used, and the destination image
//! is strictly validated via `assert_not_on_source` and published atomically with `persist_noclobber`.

use crate::{
    disk::Selection,
    error::{Error, Result},
    export::{available_bytes, names},
    fs_ext::{
        history::Event,
        recovery::{Candidate, Recovery},
        superblock::Superblock,
    },
    fs_write,
    part::{PartEntry, gpt},
    part_format::{self, FsType},
    progress::Progress,
    safety::guard::Source,
};
use std::{
    collections::BTreeSet,
    io::{self, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

const MIB: u64 = 1 << 20;
const SECTOR_SIZE: u32 = 512;
const PART_START: u64 = MIB;
const TAIL_RESERVE: u64 = MIB;

/// Minimum disk image size per filesystem (1 MiB aligned, leaving 2 MiB for GPT headers).
pub(crate) fn min_image_bytes(fs: FsType) -> u64 {
    match fs {
        FsType::Exfat => 16 * MIB,
        FsType::Fat16 | FsType::Fat32 | FsType::Ext4 | FsType::Ntfs => 40 * MIB,
    }
}

/// Summary returned after publishing a newly created disk image containing recovered files.
#[derive(Clone, Debug)]
pub(crate) struct DiskImageExport {
    pub path: PathBuf,
    pub fs: FsType,
    pub image_bytes: u64,
    pub files_written: usize,
    pub bytes_written: u64,
    pub renamed_count: usize,
}

/// Compute required GPT `.img` size:
/// `max(ceil_1MiB(sum(sizes) * 1.5 + per_file_slack + fs_overhead + GPT_reserve), min_image_bytes)`.
pub(crate) fn compute_image_size(file_sizes: &[u64], fs: FsType) -> Result<u64> {
    let overflow = || Error::Output("disk image size estimate overflow".into());
    let mut sum = 0u64;
    for &sz in file_sizes {
        sum = sum.checked_add(sz).ok_or_else(overflow)?;
    }
    let scaled = sum.checked_add(sum / 2).ok_or_else(overflow)?;
    let per_file = (file_sizes.len() as u64)
        .checked_mul(4096)
        .ok_or_else(overflow)?;
    let fs_overhead = match fs {
        FsType::Exfat | FsType::Fat16 => 4 * MIB,
        FsType::Fat32 => 8 * MIB,
        FsType::Ext4 | FsType::Ntfs => 16 * MIB,
    };
    let raw_total = scaled
        .checked_add(per_file)
        .and_then(|n| n.checked_add(fs_overhead))
        .and_then(|n| n.checked_add(PART_START + TAIL_RESERVE))
        .ok_or_else(overflow)?;
    let aligned = raw_total
        .checked_next_multiple_of(MIB)
        .ok_or_else(overflow)?;
    Ok(aligned.max(min_image_bytes(fs)))
}

/// Validate destination path and available space without creating any file.
pub(crate) fn preflight_disk_image(
    source_path: &Path,
    range: Option<(u64, u64)>,
    unlock: Option<&crate::disk::volmgr::UnlockOptions>,
    rows: &[&Candidate],
    out_path: &Path,
    fs: FsType,
) -> Result<(u64, u64)> {
    let sel = Selection {
        partition: None,
        offset: range.map(|r| r.0),
        length: range.map(|r| r.1),
        overlay: None,
        unlock: unlock.cloned().unwrap_or_default(),
        http_headers: Vec::new(),
        http_token_file: None,
    };
    let (src, _) = sel.open(source_path)?;
    src.access()?;
    let abs_out = std::path::absolute(out_path)?;
    src.assert_not_on_source(&abs_out)?;
    if std::fs::symlink_metadata(&abs_out).is_ok() {
        return Err(Error::Output(format!(
            "destination image {} already exists",
            abs_out.display()
        )));
    }
    let parent = abs_out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| Error::Output("missing destination parent directory".into()))?
        .canonicalize()?;
    src.guard_image_parent(&parent)?;
    let sizes: Vec<u64> = rows.iter().map(|c| c.event.size).collect();
    let required = compute_image_size(&sizes, fs)?;
    let available = available_bytes(&parent)?;
    if available < required {
        return Err(Error::Output(format!(
            "destination filesystem has {available} bytes available, need {required}"
        )));
    }
    Ok((required, available))
}

/// Stream one candidate's bytes from any supported source filesystem into `out`.
pub(crate) fn stream_candidate(
    source_path: &Path,
    range: Option<(u64, u64)>,
    unlock: Option<&crate::disk::volmgr::UnlockOptions>,
    event: Event,
    out: &mut impl Write,
    progress: &Progress,
) -> Result<String> {
    let sel = Selection {
        partition: None,
        offset: range.map(|r| r.0),
        length: range.map(|r| r.1),
        overlay: None,
        unlock: unlock.cloned().unwrap_or_default(),
        http_headers: Vec::new(),
        http_token_file: None,
    };
    let (source, mut reader) = sel.open(source_path)?;
    if crate::fs_fat::app::is_fat(&reader) {
        return crate::fs_fat::app::stream(&mut reader, event, &mut progress.watch(out), progress);
    }
    if crate::fs_mac::app::is_mac(&reader) {
        return crate::fs_mac::app::stream(&mut reader, event, &mut progress.watch(out), progress);
    }
    if crate::fs_ntfs::app::is_ntfs(&reader) {
        return crate::fs_ntfs::app::stream(&mut reader, event, &mut progress.watch(out), progress);
    }
    if crate::fs_xfs::app::is_xfs(&reader) {
        return crate::fs_xfs::app::stream(&mut reader, event, &mut progress.watch(out), progress);
    }
    if crate::fs_btrfs::app::is_btrfs(&reader) {
        return crate::fs_btrfs::app::stream(
            &mut reader,
            event,
            &mut progress.watch(out),
            progress,
        );
    }
    if crate::fs_f2fs::app::is_f2fs(&reader) {
        return crate::fs_f2fs::app::stream(&mut reader, event, &mut progress.watch(out), progress);
    }
    if !crate::disk::probe::is_ext_primary(&reader) {
        if crate::fs_squashfs::app::is_squashfs(&reader) {
            return crate::fs_squashfs::app::stream(
                &mut reader,
                event,
                &mut progress.watch(out),
                progress,
            );
        }
        if let Some(k) = crate::fs_iso::app::kind(&reader) {
            return crate::fs_iso::app::stream(
                k,
                &mut reader,
                event,
                &mut progress.watch(out),
                progress,
            );
        }
        if crate::fs_zfs::app::is_zfs(&reader) {
            return crate::fs_zfs::app::stream(
                &mut reader,
                event,
                &mut progress.watch(out),
                progress,
            );
        }
    }
    source.access()?;
    let fs = Superblock::read(&mut reader)?;
    let mut recovery = Recovery::for_dump(&mut reader, &fs, progress)?;
    Ok(recovery
        .stream(event, &mut progress.watch(out))?
        .content_sha256)
}

fn write_single_partition_gpt(
    file: &mut std::fs::File,
    image_bytes: u64,
    fs: FsType,
) -> Result<()> {
    let sec = u64::from(SECTOR_SIZE);
    let total_sectors = image_bytes / sec;
    let t_secs = gpt::table_sectors(
        gpt::DEFAULT_ENTRY_COUNT,
        gpt::DEFAULT_ENTRY_SIZE,
        SECTOR_SIZE,
    )?;
    let first_usable = 2 + t_secs;
    let last_usable = total_sectors - 2 - t_secs;
    let part_len = image_bytes
        .checked_sub(PART_START + TAIL_RESERVE)
        .ok_or_else(|| Error::Output("disk image too small for GPT layout".into()))?;
    let start_lba = PART_START / sec;
    let end_lba = start_lba + (part_len / sec) - 1;
    let state = gpt::GptState {
        sector_size: SECTOR_SIZE,
        disk_size: image_bytes,
        disk_guid: gpt::random_v4_guid(),
        entry_count: gpt::DEFAULT_ENTRY_COUNT,
        entry_size: gpt::DEFAULT_ENTRY_SIZE,
        first_usable_lba: first_usable,
        last_usable_lba: last_usable,
        entries: vec![PartEntry {
            number: 1,
            start_lba,
            end_lba,
            type_guid: gpt::parse_type_alias(fs.gpt_type_alias())?,
            unique_guid: gpt::random_v4_guid(),
            mbr_type: fs.mbr_type_byte(),
            bootable: false,
            attributes: 0,
            name: Some("Recovered".into()),
        }],
        primary_ok: true,
        backup_ok: true,
        protective_mbr_ok: true,
        copies_differ: false,
        backup_lba_stale: false,
        boot_code: None,
        extra_backup_ranges: Vec::new(),
    };
    for sw in gpt::encode_writes(&state)? {
        file.seek(SeekFrom::Start(sw.offset))?;
        file.write_all(&sw.bytes)?;
    }
    file.sync_all()?;
    Ok(())
}

fn verify_source_and_dest(
    source_path: &Path,
    range: Option<(u64, u64)>,
    unlock: Option<&crate::disk::volmgr::UnlockOptions>,
    out_path: &Path,
    required: u64,
) -> Result<(Source, PathBuf, PathBuf)> {
    let sel = Selection {
        partition: None,
        offset: range.map(|r| r.0),
        length: range.map(|r| r.1),
        overlay: None,
        unlock: unlock.cloned().unwrap_or_default(),
        http_headers: Vec::new(),
        http_token_file: None,
    };
    let (src, _) = sel.open(source_path)?;
    src.access()?;
    let abs_out = std::path::absolute(out_path)?;
    src.assert_not_on_source(&abs_out)?;
    if std::fs::symlink_metadata(&abs_out).is_ok() {
        return Err(Error::Output(format!(
            "destination image {} already exists",
            abs_out.display()
        )));
    }
    let parent = abs_out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| Error::Output("missing destination parent directory".into()))?
        .canonicalize()?;
    src.guard_image_parent(&parent)?;
    let avail = available_bytes(&parent)?;
    if avail < required {
        return Err(Error::Output(format!(
            "destination filesystem has {avail} bytes available, need {required}"
        )));
    }
    Ok((src, abs_out, parent))
}

/// Create a fresh GPT `.img`, format partition 1 as `fs` via pure-Rust `part_format`, and copy
/// every candidate in `rows` (preserving parent directories) via mount-free `fs_write`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn export_to_disk_image(
    source_path: &Path,
    range: Option<(u64, u64)>,
    unlock: Option<&crate::disk::volmgr::UnlockOptions>,
    rows: &[Candidate],
    out_path: &Path,
    fs: FsType,
    portable: bool,
    progress: &Progress,
) -> Result<DiskImageExport> {
    let sizes: Vec<u64> = rows.iter().map(|c| c.event.size).collect();
    let image_bytes = compute_image_size(&sizes, fs)?;
    let part_len = image_bytes
        .checked_sub(PART_START + TAIL_RESERVE)
        .ok_or_else(|| Error::Output("disk image too small for partition".into()))?;
    let (src, abs_out, parent) =
        verify_source_and_dest(source_path, range, unlock, out_path, image_bytes)?;

    let mut temp = NamedTempFile::new_in(&parent)?;
    temp.as_file().set_len(image_bytes)?;
    write_single_partition_gpt(temp.as_file_mut(), image_bytes, fs)?;
    let temp_path = temp.path().to_path_buf();
    part_format::format_slice(
        &temp_path,
        PART_START,
        part_len,
        fs,
        SECTOR_SIZE,
        Some("RECOVERED"),
    )?;

    let use_windows_rules = portable
        || matches!(
            fs,
            FsType::Fat16 | FsType::Fat32 | FsType::Exfat | FsType::Ntfs
        );
    let mut mapper = if use_windows_rules {
        names::Mapper::new(names::Rules::WINDOWS)
    } else {
        names::Mapper::for_output(false)
    };
    let mut created_dirs = BTreeSet::<String>::new();
    let mut files_written = 0usize;
    let mut bytes_written = 0u64;
    let mut renamed_count = 0usize;

    let mut phase = progress.phase("dump_files", "Writing recovered files", rows.len() as u64)?;
    for c in rows {
        let mapped = mapper.path(c, false)?;
        if !mapped.changes.is_empty() {
            renamed_count += 1;
        }
        let rel_str = mapped.relative.to_string_lossy().replace('\\', "/");
        let parts: Vec<&str> = rel_str.split('/').filter(|s| !s.is_empty()).collect();
        if parts.is_empty() {
            return Err(Error::Invalid(format!(
                "empty mapped output path for {}",
                c.event.path
            )));
        }
        // Create any missing parent directories cleanly from root downwards.
        let mut dir_accum = String::new();
        for dir_part in &parts[..parts.len() - 1] {
            dir_accum.push('/');
            dir_accum.push_str(dir_part);
            if created_dirs.insert(dir_accum.clone()) {
                fs_write::mkdir_on_slice(&temp_path, PART_START, part_len, &dir_accum)?;
            }
        }
        let dest_path = format!("/{}", parts.join("/"));
        let mut data = Vec::with_capacity(usize::try_from(c.event.size).unwrap_or(0).min(16 << 20));
        let hash = stream_candidate(
            source_path,
            range,
            unlock,
            c.event.clone(),
            &mut data,
            progress,
        )?;
        if hash != c.content_sha256 {
            return Err(Error::Invalid(format!(
                "recovered output hash mismatch for {}",
                c.event.path
            )));
        }
        fs_write::put_bytes_on_slice(
            &temp_path, PART_START, part_len, &dest_path, &data, false, true,
        )?;
        files_written += 1;
        bytes_written = bytes_written.saturating_add(data.len() as u64);
        phase.advance()?;
    }

    src.recheck()?;
    src.assert_not_on_source(&abs_out)?;
    temp.as_file_mut().sync_all()?;
    temp.persist_noclobber(&abs_out).map_err(|e| {
        if e.error.kind() == io::ErrorKind::AlreadyExists {
            Error::Output(format!(
                "destination image {} already exists",
                abs_out.display()
            ))
        } else {
            Error::Io(e.error)
        }
    })?;
    Ok(DiskImageExport {
        path: abs_out,
        fs,
        image_bytes,
        files_written,
        bytes_written,
        renamed_count,
    })
}
