//! Linux `systemd-boot`, GRUB, and `/etc/fstab` UUID/PARTUUID diagnostics and safe repair.

use super::esp::EspInspection;
use super::{BootIssue, BootPartitionInfo, FilePatch, SubReader, silent_progress};
use crate::fs_btrfs::volume::Volume as BtrfsVolume;
use crate::fs_ext::{
    dirent, layout as ext_l, mapping, superblock::Superblock, volume::Volume as ExtVolume,
};
use crate::fs_xfs::Volume as XfsVolume;
use crate::safety::reader::BlockReader;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const MAX_CONFIG_BYTES: u64 = 2 << 20;
const LINUX_CONFIG_PATHS: &[&str] = &["/etc/fstab", "/boot/grub/grub.cfg", "/boot/grub2/grub.cfg"];

#[derive(Clone, Debug, Default)]
pub(crate) struct LinuxInspection {
    pub issues: Vec<BootIssue>,
    pub file_patches: Vec<FilePatch>,
    pub warnings: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RefKind {
    Uuid,
    PartUuid,
}

impl RefKind {
    fn label(self) -> &'static str {
        match self {
            Self::Uuid => "UUID",
            Self::PartUuid => "PARTUUID",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConfigSource {
    Fstab,
    Grub,
    LoaderEntry,
}

impl ConfigSource {
    fn issue_code(self) -> &'static str {
        match self {
            Self::Fstab => "LINUX_FSTAB_UUID_MISMATCH",
            Self::Grub => "LINUX_GRUB_UUID_MISMATCH",
            Self::LoaderEntry => "LINUX_LOADER_UUID_MISMATCH",
        }
    }
}

#[derive(Clone, Debug)]
struct IdRef {
    kind: RefKind,
    value: String,
    span_start: usize,
    span_end: usize,
    mount_hint: Option<String>,
}

struct ScannedFile {
    partition: u32,
    part_start: u64,
    part_len: u64,
    fs: String,
    path: String,
    source: ConfigSource,
    bytes: Vec<u8>,
}

fn is_writable_linux_fs(fs: &str) -> bool {
    matches!(fs, "ext2" | "ext3" | "ext4")
}

fn is_writable_esp_fs(fs: &str) -> bool {
    matches!(fs, "fat16" | "fat32")
}

fn is_linux_root_fs(fs: &str) -> bool {
    matches!(fs, "ext2" | "ext3" | "ext4" | "xfs" | "btrfs")
}

fn looks_like_id(tok: &str) -> bool {
    let b = tok.as_bytes();
    if b.is_empty() || !b.iter().all(|c| c.is_ascii_hexdigit() || *c == b'-') {
        return false;
    }
    // RFC 4122 (8-4-4-4-12 = 36), FAT volume serial (4-4 = 9), MBR PARTUUID (8-2 = 11),
    // NTFS serial (16 hex digits), or unhyphenated 32-hex UUID.
    matches!(b.len(), 9 | 11 | 16 | 32 | 36)
}

fn extract_kv_refs(
    line: &str,
    line_offset: usize,
    prefix: &str,
    kind: RefKind,
    out: &mut Vec<IdRef>,
) {
    let upper = line.to_ascii_uppercase();
    let mut search_from = 0usize;
    while let Some(rel) = upper[search_from..].find(prefix) {
        let abs_key = search_from + rel;
        // Require a word/delimiter boundary before UUID= / PARTUUID= (allow `root=UUID=...`).
        let ok_before = abs_key == 0 || !upper.as_bytes()[abs_key - 1].is_ascii_alphanumeric();
        let val_start = abs_key + prefix.len();
        search_from = val_start;
        if !ok_before {
            continue;
        }
        let rest = &line[val_start..];
        let val_len = rest
            .bytes()
            .take_while(|b| b.is_ascii_hexdigit() || *b == b'-')
            .count();
        let token = &rest[..val_len];
        if looks_like_id(token) {
            out.push(IdRef {
                kind,
                value: token.to_owned(),
                span_start: line_offset + val_start,
                span_end: line_offset + val_start + val_len,
                mount_hint: None,
            });
        }
        search_from = val_start + val_len;
    }
}

fn parse_fstab_refs(text: &str) -> Vec<IdRef> {
    let mut out = Vec::new();
    let mut line_off = 0usize;
    for raw_line in text.split_inclusive('\n') {
        let line = raw_line.trim_end_matches(['\r', '\n']);
        let trimmed = line.trim_start();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            let lead = line.len() - trimmed.len();
            let first_end = trimmed
                .find(|c: char| c.is_ascii_whitespace())
                .unwrap_or(trimmed.len());
            let spec = &trimmed[..first_end];
            let after_first = trimmed[first_end..].trim_start();
            let mount_point = after_first.split_whitespace().next().map(str::to_owned);
            let spec_upper = spec.to_ascii_uppercase();
            if let Some(rest) = spec_upper.strip_prefix("PARTUUID=") {
                let raw_val = &spec["PARTUUID=".len()..];
                let clean = raw_val.trim_matches(['"', '\'']);
                if looks_like_id(clean) && rest.len() >= clean.len() {
                    let quote_off = raw_val.find(clean).unwrap_or(0);
                    let start = line_off + lead + "PARTUUID=".len() + quote_off;
                    out.push(IdRef {
                        kind: RefKind::PartUuid,
                        value: clean.to_owned(),
                        span_start: start,
                        span_end: start + clean.len(),
                        mount_hint: mount_point,
                    });
                }
            } else if let Some(rest) = spec_upper.strip_prefix("UUID=") {
                let raw_val = &spec["UUID=".len()..];
                let clean = raw_val.trim_matches(['"', '\'']);
                if looks_like_id(clean) && rest.len() >= clean.len() {
                    let quote_off = raw_val.find(clean).unwrap_or(0);
                    let start = line_off + lead + "UUID=".len() + quote_off;
                    out.push(IdRef {
                        kind: RefKind::Uuid,
                        value: clean.to_owned(),
                        span_start: start,
                        span_end: start + clean.len(),
                        mount_hint: mount_point,
                    });
                }
            }
        }
        line_off += raw_line.len();
    }
    out
}

fn parse_grub_refs(text: &str) -> Vec<IdRef> {
    let mut out = Vec::new();
    let mut line_off = 0usize;
    for raw_line in text.split_inclusive('\n') {
        let line = raw_line.trim_end_matches(['\r', '\n']);
        let trimmed = line.trim_start();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            extract_kv_refs(line, line_off, "PARTUUID=", RefKind::PartUuid, &mut out);
            extract_kv_refs(line, line_off, "UUID=", RefKind::Uuid, &mut out);

            // Handle GRUB `search --fs-uuid ... <uuid>` and `search --partuuid ... <guid>`.
            for segment in split_statements(line) {
                parse_grub_search_segment(line, line_off, segment, &mut out);
            }
        }
        line_off += raw_line.len();
    }
    out
}

fn split_statements(line: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let mut start = 0usize;
    for (idx, ch) in line.char_indices() {
        if ch == ';' {
            out.push((start, &line[start..idx]));
            start = idx + 1;
        }
    }
    out.push((start, &line[start..]));
    out
}

fn parse_grub_search_segment(
    _full_line: &str,
    line_off: usize,
    (seg_off, seg): (usize, &str),
    out: &mut Vec<IdRef>,
) {
    let mut tokens: Vec<(usize, &str)> = Vec::new();
    let bytes = seg.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let s = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        tokens.push((seg_off + s, &seg[s..i]));
    }
    let Some((_, first)) = tokens.first() else {
        return;
    };
    if !first.eq_ignore_ascii_case("search") && !first.eq_ignore_ascii_case("search.fs_uuid") {
        return;
    }
    let mut kind = if first.eq_ignore_ascii_case("search.fs_uuid") {
        Some(RefKind::Uuid)
    } else {
        None
    };
    let mut skip_next = false;
    for &(tok_off, raw_tok) in tokens.iter().skip(1) {
        if skip_next {
            skip_next = false;
            continue;
        }
        if raw_tok.starts_with('-') {
            match raw_tok {
                "--fs-uuid" | "-u" => kind = Some(RefKind::Uuid),
                "--partuuid" => kind = Some(RefKind::PartUuid),
                "--set" | "-s" | "--hint" | "--hint-bios" | "--hint-efi" | "--hint-baremetal"
                | "--hint-ieee1275" | "--hint-hd" | "--label" | "-l" | "--file" | "-f" => {
                    if matches!(raw_tok, "--label" | "-l" | "--file" | "-f") {
                        kind = None;
                    }
                    skip_next = true;
                }
                _ => {}
            }
            continue;
        }
        if let Some(k) = kind {
            let clean = raw_tok.trim_matches(['"', '\'']);
            if looks_like_id(clean) {
                let q = raw_tok.find(clean).unwrap_or(0);
                out.push(IdRef {
                    kind: k,
                    value: clean.to_owned(),
                    span_start: line_off + tok_off + q,
                    span_end: line_off + tok_off + q + clean.len(),
                    mount_hint: None,
                });
                break;
            }
        }
    }
}

fn parse_loader_refs(text: &str) -> Vec<IdRef> {
    let mut out = Vec::new();
    let mut line_off = 0usize;
    for raw_line in text.split_inclusive('\n') {
        let line = raw_line.trim_end_matches(['\r', '\n']);
        let trimmed = line.trim_start();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            extract_kv_refs(line, line_off, "PARTUUID=", RefKind::PartUuid, &mut out);
            extract_kv_refs(line, line_off, "UUID=", RefKind::Uuid, &mut out);
        }
        line_off += raw_line.len();
    }
    out
}

fn read_ext_file(
    source_path: &Path,
    overlay: Option<&Path>,
    part: &BootPartitionInfo,
    abs_path: &str,
) -> Option<Vec<u8>> {
    let (_, mut reader) =
        crate::disk::Selection::open_all_remote_with_overlay(source_path, &[], None, overlay)
            .ok()?;
    reader.narrow(part.start_byte, part.len_bytes).ok()?;
    let sb = Superblock::read(&mut reader).ok()?;
    if sb.needs_recovery {
        return None;
    }
    let mut vol = ExtVolume::new(&mut reader, &sb).ok()?;
    let typed = sb.incompat & 2 != 0;
    let bs = u64::from(sb.block_size);
    let mut cur_ino = 2u32;

    let parts: Vec<&str> = abs_path.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return None;
    }

    for (idx, comp) in parts.iter().enumerate() {
        let inode = vol.inode(cur_ino).ok()?;
        let mode = u16::from_le_bytes([inode[ext_l::I_MODE], inode[ext_l::I_MODE + 1]]);
        let flags = u32::from_le_bytes(*inode.get(ext_l::I_FLAGS..)?.first_chunk()?);
        let size_lo = u64::from(u32::from_le_bytes(
            *inode.get(ext_l::I_SIZE_LO..)?.first_chunk()?,
        ));
        let size_hi = if mode & 0xF000 == 0x8000 || mode & 0xF000 == 0x4000 {
            u64::from(u32::from_le_bytes(
                *inode.get(ext_l::I_SIZE_HI..)?.first_chunk()?,
            ))
        } else {
            0
        };
        let size = (size_hi << 32) | size_lo;
        if mode & 0xF000 != 0x4000 {
            return None;
        }
        let runs = mapping::runs(&mut vol, &inode, size, flags).ok()?;
        let blocks = size.div_ceil(bs);
        let mut found = None;
        'outer: for run in &runs {
            if run.unwritten {
                continue;
            }
            for i in 0..run.length.min(blocks.saturating_sub(run.logical)) {
                let blk = vol.block(run.physical + i).ok()?;
                let entries = dirent::typed_entries(&blk, sb.block_size, typed, sb.inodes).ok()?;
                for (child_ino, name, _) in entries {
                    if name == *comp {
                        found = Some(child_ino);
                        break 'outer;
                    }
                }
            }
        }
        cur_ino = found?;
        if idx + 1 == parts.len() {
            let file_inode = vol.inode(cur_ino).ok()?;
            let fmode =
                u16::from_le_bytes([file_inode[ext_l::I_MODE], file_inode[ext_l::I_MODE + 1]]);
            if fmode & 0xF000 != 0x8000 {
                return None;
            }
            let fflags = u32::from_le_bytes(*file_inode.get(ext_l::I_FLAGS..)?.first_chunk()?);
            let fsize_lo = u64::from(u32::from_le_bytes(
                *file_inode.get(ext_l::I_SIZE_LO..)?.first_chunk()?,
            ));
            let fsize_hi = u64::from(u32::from_le_bytes(
                *file_inode.get(ext_l::I_SIZE_HI..)?.first_chunk()?,
            ));
            let fsize = (fsize_hi << 32) | fsize_lo;
            if fsize > MAX_CONFIG_BYTES {
                return None;
            }
            let fruns = mapping::runs(&mut vol, &file_inode, fsize, fflags).ok()?;
            let mut out = vec![0u8; fsize as usize];
            for run in &fruns {
                if run.unwritten {
                    continue;
                }
                let start = (run.logical * bs).min(fsize);
                let end = ((run.logical + run.length) * bs).min(fsize);
                if end <= start {
                    continue;
                }
                let phys_off = vol.offset(run.physical).ok()?;
                vol.read_at(phys_off, &mut out[start as usize..end as usize])
                    .ok()?;
            }
            return Some(out);
        }
    }
    None
}

fn config_source_for_path(path: &str) -> ConfigSource {
    if path.eq_ignore_ascii_case("/etc/fstab") {
        ConfigSource::Fstab
    } else if path.to_ascii_lowercase().starts_with("/loader/entries/") {
        ConfigSource::LoaderEntry
    } else {
        ConfigSource::Grub
    }
}

fn pick_target<'a>(
    file_src: ConfigSource,
    r: &IdRef,
    partitions: &'a [BootPartitionInfo],
    table_kind: &str,
) -> Option<&'a BootPartitionInfo> {
    let esp_parts: Vec<&BootPartitionInfo> = partitions
        .iter()
        .filter(|p| super::esp::is_esp_partition(table_kind, p))
        .collect();
    let linux_parts: Vec<&BootPartitionInfo> = partitions
        .iter()
        .filter(|p| is_linux_root_fs(&p.fs))
        .collect();

    if file_src == ConfigSource::Fstab {
        match r.mount_hint.as_deref() {
            Some("/boot/efi") | Some("/efi") => {
                return match esp_parts.as_slice() {
                    [only] => Some(*only),
                    _ => None,
                };
            }
            Some("/") | Some("/boot") => {
                return match linux_parts.as_slice() {
                    [only] => Some(*only),
                    _ => None,
                };
            }
            _ => return None,
        }
    }
    // For GRUB / systemd-boot root=UUID=... / root=PARTUUID=... / search --fs-uuid:
    match linux_parts.as_slice() {
        [only] => Some(*only),
        _ => None,
    }
}

fn target_id_string(kind: RefKind, p: &BootPartitionInfo) -> Option<String> {
    match kind {
        RefKind::Uuid => p.fs_uuid.clone(),
        RefKind::PartUuid => p.part_guid.as_deref().map(|g| {
            // Preserve lowercase canonical form for Linux boot configs.
            g.to_ascii_lowercase()
        }),
    }
}

/// Inspect Linux bootloader configs and `/etc/fstab` across ESP and Linux partitions.
pub(crate) fn inspect_linux(
    source_path: &Path,
    overlay: Option<&Path>,
    reader: &BlockReader,
    table_kind: &str,
    esp: &EspInspection,
    partitions: &[BootPartitionInfo],
) -> LinuxInspection {
    let mut out = LinuxInspection::default();
    let mut scanned: Vec<ScannedFile> = Vec::new();

    if let Some(esp_num) = esp.esp_partition {
        for f in &esp.loader_entries {
            scanned.push(ScannedFile {
                partition: esp_num,
                part_start: esp.esp_start,
                part_len: esp.esp_len,
                fs: partitions
                    .iter()
                    .find(|p| p.number == esp_num)
                    .map(|p| p.fs.clone())
                    .unwrap_or_else(|| "fat32".into()),
                path: f.path.clone(),
                source: ConfigSource::LoaderEntry,
                bytes: f.bytes.clone(),
            });
        }
        for f in &esp.grub_cfgs {
            scanned.push(ScannedFile {
                partition: esp_num,
                part_start: esp.esp_start,
                part_len: esp.esp_len,
                fs: partitions
                    .iter()
                    .find(|p| p.number == esp_num)
                    .map(|p| p.fs.clone())
                    .unwrap_or_else(|| "fat32".into()),
                path: f.path.clone(),
                source: ConfigSource::Grub,
                bytes: f.bytes.clone(),
            });
        }
    }

    let progress = silent_progress();
    let filter_patterns: Vec<String> = LINUX_CONFIG_PATHS.iter().map(|s| (*s).to_owned()).collect();
    for p in partitions {
        match p.fs.as_str() {
            "ext2" | "ext3" | "ext4" => {
                for cfg in LINUX_CONFIG_PATHS {
                    if let Some(bytes) = read_ext_file(source_path, overlay, p, cfg) {
                        scanned.push(ScannedFile {
                            partition: p.number,
                            part_start: p.start_byte,
                            part_len: p.len_bytes,
                            fs: p.fs.clone(),
                            path: (*cfg).to_owned(),
                            source: config_source_for_path(cfg),
                            bytes,
                        });
                    }
                }
            }
            "xfs" => {
                let mut sub = SubReader::new(reader, p.start_byte, p.len_bytes);
                if let Ok(vol) = XfsVolume::open(&mut sub)
                    && let Ok(rows) = vol.candidates_filtered(&mut sub, &filter_patterns)
                {
                    for cand in rows.into_iter().filter(|c| c.event.is_live()) {
                        if cand.event.size <= MAX_CONFIG_BYTES {
                            let mut buf = Vec::new();
                            if vol.stream(&mut sub, cand.event.clone(), &mut buf).is_ok() {
                                scanned.push(ScannedFile {
                                    partition: p.number,
                                    part_start: p.start_byte,
                                    part_len: p.len_bytes,
                                    fs: p.fs.clone(),
                                    path: cand.event.path.clone(),
                                    source: config_source_for_path(&cand.event.path),
                                    bytes: buf,
                                });
                            }
                        }
                    }
                }
            }
            "btrfs" => {
                let mut sub = SubReader::new(reader, p.start_byte, p.len_bytes);
                if let Ok(vol) = BtrfsVolume::open(&mut sub, &progress)
                    && let Ok(rows) = vol.candidates_filtered(&mut sub, &progress, &filter_patterns)
                {
                    for cand in rows.into_iter().filter(|c| c.event.is_live()) {
                        if cand.event.size <= MAX_CONFIG_BYTES {
                            let mut buf = Vec::new();
                            if vol.stream(&mut sub, cand.event.clone(), &mut buf).is_ok() {
                                scanned.push(ScannedFile {
                                    partition: p.number,
                                    part_start: p.start_byte,
                                    part_len: p.len_bytes,
                                    fs: p.fs.clone(),
                                    path: cand.event.path.clone(),
                                    source: config_source_for_path(&cand.event.path),
                                    bytes: buf,
                                });
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let valid_uuids: BTreeSet<String> = partitions
        .iter()
        .filter_map(|p| p.fs_uuid.as_deref().map(|s| s.to_ascii_lowercase()))
        .collect();
    let valid_partuuids: BTreeSet<String> = partitions
        .iter()
        .filter_map(|p| p.part_guid.as_deref().map(|s| s.to_ascii_lowercase()))
        .collect();

    for file in scanned {
        let Ok(text) = std::str::from_utf8(&file.bytes) else {
            out.warnings.push(format!(
                "Skipping non-UTF-8 Linux boot config {} on partition {}.",
                file.path, file.partition
            ));
            continue;
        };
        let refs = match file.source {
            ConfigSource::Fstab => parse_fstab_refs(text),
            ConfigSource::Grub => parse_grub_refs(text),
            ConfigSource::LoaderEntry => parse_loader_refs(text),
        };
        let file_writable = is_writable_linux_fs(&file.fs) || is_writable_esp_fs(&file.fs);
        let mut replacements: BTreeMap<(usize, usize), (String, String, String)> = BTreeMap::new();

        for r in refs {
            let needle = r.value.to_ascii_lowercase();
            let exists = match r.kind {
                RefKind::Uuid => valid_uuids.contains(&needle),
                RefKind::PartUuid => valid_partuuids.contains(&needle),
            };
            if exists {
                continue;
            }

            let target = pick_target(file.source, &r, partitions, table_kind);
            let new_val = target.and_then(|tp| target_id_string(r.kind, tp));
            let target_writable = target.is_some();
            let repairable = file_writable && target_writable && new_val.is_some();
            let loc = format!("partition:{}:{}", file.partition, file.path);
            let mount_desc = r
                .mount_hint
                .as_deref()
                .map(|m| format!(" for mount '{m}'"))
                .unwrap_or_default();
            let detail = match (target, &new_val, file_writable) {
                (Some(tp), Some(nv), true) => format!(
                    "Stale {}={} {mount_desc} not found on disk; unambiguous target is partition {} ({nv}).",
                    r.kind.label(),
                    r.value,
                    tp.number
                ),
                (Some(_), Some(_), false) => format!(
                    "Stale {}={} {mount_desc} not found on disk (read-only {} partition; offline edit unsupported).",
                    r.kind.label(),
                    r.value,
                    file.fs
                ),
                _ => format!(
                    "Stale {}={} {mount_desc} not found on disk and no unambiguous target partition exists.",
                    r.kind.label(),
                    r.value
                ),
            };
            out.issues.push(BootIssue::error(
                file.source.issue_code(),
                "linux",
                loc,
                detail,
                repairable,
            ));

            if repairable && let Some(nv) = new_val {
                replacements.insert(
                    (r.span_start, r.span_end),
                    (r.value.clone(), nv, r.kind.label().to_owned()),
                );
            }
        }

        if !replacements.is_empty() {
            let mut updated = text.to_owned();
            let mut changes = Vec::new();
            // Apply from end to start so byte offsets remain valid.
            for ((start, end), (old, new, kind_label)) in replacements.into_iter().rev() {
                if updated.is_char_boundary(start) && updated.is_char_boundary(end) {
                    updated.replace_range(start..end, &new);
                    changes.push(format!("{kind_label} {old} -> {new}"));
                }
            }
            changes.reverse();
            out.file_patches.push(FilePatch {
                partition: file.partition,
                part_start: file.part_start,
                part_len: file.part_len,
                path: file.path.clone(),
                new_bytes: updated.into_bytes(),
                codes: vec![file.source.issue_code().to_owned()],
                os: "linux".into(),
                detail: format!("Update {} ({}).", file.path, changes.join("; ")),
            });
        }
    }

    out
}
