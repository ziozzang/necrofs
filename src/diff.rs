//! Strictly read-only two-image forensic diff (`necrofs diff`).
//!
//! Compares two disk, partition, raw image, or supported container images
//! (VHD, VHDX, QCOW/QCOW2, VMDK, VDI, DMG, E01/EWF v1, AFF4 v1.0) across all
//! 8 supported filesystem families without mounting or writing any bytes.
//! Permitted in `--agent` mode.

pub use crate::api::diff::{
    BlockDiffReport, DiffFile, DiffOptions, DiffReport, ModifiedFile, RansomwareSuspect,
    RenamedFile, diff_images,
};

#[cfg(feature = "cli")]
use crate::agent::Output;
use crate::api::scan::FileEntry;
use crate::disk::Selection;
use crate::error::{Error, Result};
use crate::forensics::entropy::HIGH_ENTROPY_THRESHOLD;
use crate::safety::reader::BlockReader;
#[cfg(feature = "cli")]
use clap::Args;
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;

/// Default comparison block size (bytes) for `--blocks`.
pub(crate) const DEFAULT_BLOCK_SIZE: u64 = 4096;
/// Minimum entropy jump (bits/byte) required to flag a modified file as ransomware-suspect.
pub(crate) const ENTROPY_JUMP_THRESHOLD: f64 = 1.5;
/// SHA-256 of an empty (0-byte) file, excluded from exact-hash rename pairing.
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
/// Maximum streaming read buffer per side during block-level comparison (1 MiB).
const BLOCK_IO_BUFFER: usize = 1024 * 1024;
/// Maximum changed byte ranges printed in human-readable text output before summarizing.
#[cfg(feature = "cli")]
const TEXT_RANGE_LIMIT: usize = 20;

/// CLI arguments for `necrofs diff`.
#[cfg_attr(feature = "cli", derive(Args))]
pub(crate) struct DiffArgs {
    /// Baseline ("before") disk, partition, raw image, or supported container (opened read-only).
    #[cfg_attr(feature = "cli", arg(long))]
    pub before: PathBuf,
    /// Comparison ("after") disk, partition, raw image, or supported container (opened read-only).
    #[cfg_attr(feature = "cli", arg(long))]
    pub after: PathBuf,
    /// Select a partition or byte range inside both images.
    #[cfg_attr(feature = "cli", command(flatten))]
    pub region: Selection,
    /// Also compare raw or virtual container byte streams block by block.
    #[cfg_attr(feature = "cli", arg(long))]
    pub blocks: bool,
    /// Block size in bytes for --blocks (default 4096; accepts KiB, MiB, GiB, TiB).
    #[cfg_attr(
        feature = "cli",
        arg(
            long,
            value_name = "BYTES",
            default_value = "4096",
            value_parser = crate::cli::capacity
        )
    )]
    pub block_size: u64,
    /// Emit machine-readable JSON.
    #[cfg_attr(feature = "cli", arg(long))]
    pub json: bool,
}

fn round4(v: f64) -> f64 {
    (v * 10_000.0).round() / 10_000.0
}

fn round6(v: f64) -> f64 {
    (v * 1_000_000.0).round() / 1_000_000.0
}

fn split_parent_name(path: &str) -> (&str, &str) {
    match path.rsplit_once('/') {
        Some(("", name)) => ("/", name),
        Some((parent, name)) => (parent, name),
        None => ("", path),
    }
}

fn is_rename_hash(size: u64, sha256: &str) -> bool {
    size > 0 && !sha256.is_empty() && !sha256.eq_ignore_ascii_case(EMPTY_SHA256)
}

/// True when `created_path` sits in the same directory as `deleted_path` and extends its name
/// like a ransomware suffix (e.g. `/docs/report.txt` -> `/docs/report.txt.locked`).
fn matches_ransomware_prefix(deleted_path: &str, created_path: &str) -> bool {
    let (d_parent, d_name) = split_parent_name(deleted_path);
    let (c_parent, c_name) = split_parent_name(created_path);
    if d_parent != c_parent {
        return false;
    }
    let d_lower = d_name.to_ascii_lowercase();
    let c_lower = c_name.to_ascii_lowercase();
    if d_lower.is_empty() || c_lower.len() <= d_lower.len() {
        return false;
    }
    let Some(suffix) = c_lower.strip_prefix(&d_lower) else {
        return false;
    };
    suffix.starts_with(['.', '_', '-', '~']) || d_lower.len() >= 4
}

/// Snapshot of one live file extracted from a scan.
#[derive(Clone, Debug)]
pub(crate) struct LiveSnapshot {
    pub path: String,
    pub size: u64,
    pub sha256: String,
    pub entropy: Option<f64>,
    pub mtime: Option<i64>,
}

impl LiveSnapshot {
    pub(crate) fn from_entry(entry: &FileEntry) -> Self {
        Self {
            path: entry.path.clone(),
            size: entry.size,
            sha256: entry.sha256.clone(),
            entropy: entry.entropy,
            mtime: entry.modified,
        }
    }

    fn to_diff_file(&self) -> DiffFile {
        DiffFile {
            path: self.path.clone(),
            size: self.size,
            content_sha256: self.sha256.clone(),
            entropy: self.entropy,
            mtime: self.mtime,
        }
    }
}

/// Classified file-level diff buckets between two live file trees.
pub(crate) struct FileDiffOutcome {
    pub before_file_count: usize,
    pub after_file_count: usize,
    pub unchanged_count: usize,
    pub created: Vec<DiffFile>,
    pub deleted: Vec<DiffFile>,
    pub modified: Vec<ModifiedFile>,
    pub renamed: Vec<RenamedFile>,
    pub ransomware_suspect: Vec<RansomwareSuspect>,
    pub warnings: Vec<String>,
}

fn to_live_map(
    files: Vec<LiveSnapshot>,
    side: &str,
    warnings: &mut Vec<String>,
) -> BTreeMap<String, LiveSnapshot> {
    let mut map = BTreeMap::new();
    for file in files {
        if map.contains_key(&file.path) {
            let msg = format!(
                "duplicate live path {} on {side} image; keeping first entry",
                file.path
            );
            if !warnings.contains(&msg) {
                warnings.push(msg);
            }
            continue;
        }
        map.insert(file.path.clone(), file);
    }
    map
}

/// Pair deleted and created files sharing an identical non-empty SHA-256 one-to-one.
///
/// Prefers same basename, then same parent directory, then deterministic sorted path order.
fn pair_renames(
    raw_deleted: Vec<LiveSnapshot>,
    raw_created: Vec<LiveSnapshot>,
) -> (Vec<RenamedFile>, Vec<LiveSnapshot>, Vec<LiveSnapshot>) {
    let mut del_by_hash: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut cre_by_hash: BTreeMap<String, Vec<usize>> = BTreeMap::new();

    for (idx, file) in raw_deleted.iter().enumerate() {
        if is_rename_hash(file.size, &file.sha256) {
            del_by_hash
                .entry(file.sha256.to_ascii_lowercase())
                .or_default()
                .push(idx);
        }
    }
    for (idx, file) in raw_created.iter().enumerate() {
        if is_rename_hash(file.size, &file.sha256) {
            cre_by_hash
                .entry(file.sha256.to_ascii_lowercase())
                .or_default()
                .push(idx);
        }
    }

    let mut del_used = HashSet::new();
    let mut cre_used = HashSet::new();
    let mut renamed = Vec::new();

    for (hash, d_indices) in del_by_hash {
        let Some(c_indices) = cre_by_hash.get(&hash) else {
            continue;
        };
        let mut remaining_c = c_indices.clone();
        let mut remaining_d = Vec::new();

        // Pass 1: exact same basename (e.g. /dirA/report.txt -> /dirB/report.txt).
        for d_idx in d_indices {
            let (_, d_name) = split_parent_name(&raw_deleted[d_idx].path);
            if let Some(pos) = remaining_c
                .iter()
                .position(|&c_idx| split_parent_name(&raw_created[c_idx].path).1 == d_name)
            {
                let c_idx = remaining_c.remove(pos);
                del_used.insert(d_idx);
                cre_used.insert(c_idx);
                renamed.push(make_rename(&raw_deleted[d_idx], &raw_created[c_idx]));
            } else {
                remaining_d.push(d_idx);
            }
        }

        // Pass 2: same parent directory (e.g. /dir/old.txt -> /dir/new.txt).
        let mut leftover_d = Vec::new();
        for d_idx in remaining_d {
            let (d_parent, _) = split_parent_name(&raw_deleted[d_idx].path);
            if let Some(pos) = remaining_c
                .iter()
                .position(|&c_idx| split_parent_name(&raw_created[c_idx].path).0 == d_parent)
            {
                let c_idx = remaining_c.remove(pos);
                del_used.insert(d_idx);
                cre_used.insert(c_idx);
                renamed.push(make_rename(&raw_deleted[d_idx], &raw_created[c_idx]));
            } else {
                leftover_d.push(d_idx);
            }
        }

        // Pass 3: deterministic sorted path order for any remaining matches.
        for (d_idx, c_idx) in leftover_d.into_iter().zip(remaining_c) {
            del_used.insert(d_idx);
            cre_used.insert(c_idx);
            renamed.push(make_rename(&raw_deleted[d_idx], &raw_created[c_idx]));
        }
    }

    renamed.sort_by(|a, b| {
        a.before_path
            .cmp(&b.before_path)
            .then_with(|| a.after_path.cmp(&b.after_path))
    });

    let deleted = raw_deleted
        .into_iter()
        .enumerate()
        .filter_map(|(idx, f)| (!del_used.contains(&idx)).then_some(f))
        .collect();
    let created = raw_created
        .into_iter()
        .enumerate()
        .filter_map(|(idx, f)| (!cre_used.contains(&idx)).then_some(f))
        .collect();
    (renamed, deleted, created)
}

fn make_rename(before: &LiveSnapshot, after: &LiveSnapshot) -> RenamedFile {
    RenamedFile {
        before_path: before.path.clone(),
        after_path: after.path.clone(),
        size: after.size,
        content_sha256: after.sha256.clone(),
        entropy: after.entropy,
        before_mtime: before.mtime,
        after_mtime: after.mtime,
    }
}

/// Compare live file inventories from `before` and `after` and classify changes.
pub(crate) fn compare_files(
    before_files: Vec<LiveSnapshot>,
    after_files: Vec<LiveSnapshot>,
) -> FileDiffOutcome {
    let mut warnings = Vec::new();
    let before = to_live_map(before_files, "before", &mut warnings);
    let after = to_live_map(after_files, "after", &mut warnings);
    let before_file_count = before.len();
    let after_file_count = after.len();

    let mut unchanged_count = 0usize;
    let mut modified = Vec::new();
    let mut raw_deleted = Vec::new();
    let mut raw_created = Vec::new();
    let mut ransomware_suspect = Vec::new();

    for (path, b) in &before {
        if let Some(a) = after.get(path) {
            if b.sha256.eq_ignore_ascii_case(&a.sha256) && b.size == a.size {
                unchanged_count += 1;
            } else {
                let entropy_delta = match (b.entropy, a.entropy) {
                    (Some(be), Some(ae)) => Some(round4(ae - be)),
                    _ => None,
                };
                let suspect = match (b.entropy, a.entropy) {
                    (Some(be), Some(ae)) => {
                        ae >= HIGH_ENTROPY_THRESHOLD && (ae - be) >= ENTROPY_JUMP_THRESHOLD
                    }
                    _ => false,
                };
                if suspect {
                    ransomware_suspect.push(RansomwareSuspect {
                        reason: "entropy_jump".to_owned(),
                        before_path: path.clone(),
                        after_path: path.clone(),
                        before_size: b.size,
                        after_size: a.size,
                        before_sha256: b.sha256.clone(),
                        after_sha256: a.sha256.clone(),
                        before_entropy: b.entropy,
                        after_entropy: a.entropy,
                        entropy_delta,
                    });
                }
                modified.push(ModifiedFile {
                    path: path.clone(),
                    before_size: b.size,
                    after_size: a.size,
                    before_sha256: b.sha256.clone(),
                    after_sha256: a.sha256.clone(),
                    before_entropy: b.entropy,
                    after_entropy: a.entropy,
                    entropy_delta,
                    before_mtime: b.mtime,
                    after_mtime: a.mtime,
                    ransomware_suspect: suspect,
                });
            }
        } else {
            raw_deleted.push(b.clone());
        }
    }

    for (path, a) in &after {
        if !before.contains_key(path) {
            raw_created.push(a.clone());
        }
    }

    let (renamed, deleted_snaps, created_snaps) = pair_renames(raw_deleted, raw_created);

    // Flag deleted files paired with a matching-prefix newly created high-entropy file.
    // Iterate longest deleted path first so the most specific prefix matches cleanly 1-to-1.
    let mut del_order: Vec<usize> = (0..deleted_snaps.len()).collect();
    del_order.sort_by(|&i, &j| {
        deleted_snaps[j]
            .path
            .len()
            .cmp(&deleted_snaps[i].path.len())
            .then_with(|| deleted_snaps[i].path.cmp(&deleted_snaps[j].path))
    });
    let mut used_created = HashSet::new();
    for d_idx in del_order {
        let d = &deleted_snaps[d_idx];
        let matched = created_snaps.iter().enumerate().find(|(c_idx, c)| {
            !used_created.contains(c_idx)
                && c.entropy.is_some_and(|e| e >= HIGH_ENTROPY_THRESHOLD)
                && matches_ransomware_prefix(&d.path, &c.path)
        });
        if let Some((c_idx, c)) = matched {
            used_created.insert(c_idx);
            let entropy_delta = match (d.entropy, c.entropy) {
                (Some(be), Some(ae)) => Some(round4(ae - be)),
                _ => None,
            };
            ransomware_suspect.push(RansomwareSuspect {
                reason: "deleted_replaced_by_high_entropy".to_owned(),
                before_path: d.path.clone(),
                after_path: c.path.clone(),
                before_size: d.size,
                after_size: c.size,
                before_sha256: d.sha256.clone(),
                after_sha256: c.sha256.clone(),
                before_entropy: d.entropy,
                after_entropy: c.entropy,
                entropy_delta,
            });
        }
    }

    ransomware_suspect.sort_by(|a, b| {
        a.before_path
            .cmp(&b.before_path)
            .then_with(|| a.after_path.cmp(&b.after_path))
            .then_with(|| a.reason.cmp(&b.reason))
    });

    let deleted = deleted_snaps
        .iter()
        .map(LiveSnapshot::to_diff_file)
        .collect();
    let created = created_snaps
        .iter()
        .map(LiveSnapshot::to_diff_file)
        .collect();

    FileDiffOutcome {
        before_file_count,
        after_file_count,
        unchanged_count,
        created,
        deleted,
        modified,
        renamed,
        ransomware_suspect,
        warnings,
    }
}

fn push_changed_range(ranges: &mut Vec<[u64; 2]>, start: u64, end: u64) {
    if start >= end {
        return;
    }
    if let Some(last) = ranges.last_mut()
        && last[1] == start
    {
        last[1] = end;
    } else {
        ranges.push([start, end]);
    }
}

/// Compare two byte streams block by block using bounded streaming buffers.
pub(crate) fn diff_blocks(
    before: &mut BlockReader,
    after: &mut BlockReader,
    block_size: u64,
) -> Result<BlockDiffReport> {
    if block_size == 0 {
        return Err(Error::Usage("block_size must be greater than 0".into()));
    }
    let before_bytes = before.length;
    let after_bytes = after.length;
    let total_bytes = before_bytes.max(after_bytes);
    let min_bytes = before_bytes.min(after_bytes);
    let mut changed_ranges = Vec::new();

    if total_bytes > 0 {
        if block_size <= BLOCK_IO_BUFFER as u64 {
            let bs = block_size as usize;
            let batch_cap = (BLOCK_IO_BUFFER / bs).max(1) * bs;
            let mut b_buf = vec![0u8; batch_cap];
            let mut a_buf = vec![0u8; batch_cap];
            let mut pos = 0u64;

            while pos < min_bytes {
                let remaining = min_bytes - pos;
                let span = remaining.min(batch_cap as u64) as usize;
                before.read(pos, &mut b_buf[..span])?;
                after.read(pos, &mut a_buf[..span])?;

                let mut off = 0usize;
                while off < span {
                    let sub_end = (off + bs).min(span);
                    let abs_start = pos + off as u64;
                    let abs_end = (abs_start + block_size).min(total_bytes);
                    // A partial tail block before min_bytes also differs if total_bytes extends beyond min_bytes.
                    let extends_past_min = sub_end == span && abs_end > min_bytes;
                    if extends_past_min || b_buf[off..sub_end] != a_buf[off..sub_end] {
                        push_changed_range(&mut changed_ranges, abs_start, abs_end);
                    }
                    off = sub_end;
                }
                pos += span as u64;
            }
        } else {
            let mut b_buf = vec![0u8; BLOCK_IO_BUFFER];
            let mut a_buf = vec![0u8; BLOCK_IO_BUFFER];
            let mut pos = 0u64;

            while pos < min_bytes {
                let block_end = pos.saturating_add(block_size).min(total_bytes);
                let mut changed = block_end > min_bytes;
                if !changed {
                    let mut cur = pos;
                    while cur < block_end {
                        let step = (block_end - cur).min(BLOCK_IO_BUFFER as u64) as usize;
                        before.read(cur, &mut b_buf[..step])?;
                        after.read(cur, &mut a_buf[..step])?;
                        if b_buf[..step] != a_buf[..step] {
                            changed = true;
                            break;
                        }
                        cur += step as u64;
                    }
                }
                if changed {
                    push_changed_range(&mut changed_ranges, pos, block_end);
                }
                pos = block_end;
            }
        }

        if total_bytes > min_bytes {
            push_changed_range(&mut changed_ranges, min_bytes, total_bytes);
        }
    }

    let changed_bytes: u64 = changed_ranges
        .iter()
        .fold(0u64, |acc, &[s, e]| acc.saturating_add(e - s));
    let changed_ratio = if total_bytes == 0 {
        0.0
    } else {
        round6(changed_bytes as f64 / total_bytes as f64)
    };

    Ok(BlockDiffReport {
        block_size,
        total_bytes,
        before_bytes,
        after_bytes,
        changed_bytes,
        changed_ratio,
        changed_ranges,
    })
}

#[cfg(feature = "cli")]
fn format_entropy(val: Option<f64>) -> String {
    val.map_or_else(|| "-".to_owned(), |e| format!("{e:.4}"))
}

#[cfg(feature = "cli")]
pub(crate) fn format_text(report: &DiffReport) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let before_label = match &report.before_container {
        Some(c) => format!("{} ({c})", report.before_filesystem),
        None => report.before_filesystem.clone(),
    };
    let after_label = match &report.after_container {
        Some(c) => format!("{} ({c})", report.after_filesystem),
        None => report.after_filesystem.clone(),
    };
    let _ = writeln!(
        out,
        "Before: {} [{} | {} bytes | {} live files]",
        report.before, before_label, report.before_source_size, report.before_file_count
    );
    let _ = writeln!(
        out,
        "After:  {} [{} | {} bytes | {} live files]",
        report.after, after_label, report.after_source_size, report.after_file_count
    );
    let _ = writeln!(
        out,
        "Summary: {} created, {} deleted, {} modified, {} renamed, {} unchanged, {} ransomware suspect",
        report.created.len(),
        report.deleted.len(),
        report.modified.len(),
        report.renamed.len(),
        report.unchanged_count,
        report.ransomware_suspect.len(),
    );

    if !report.ransomware_suspect.is_empty() {
        let _ = writeln!(out, "\nRansomware suspect:");
        for s in &report.ransomware_suspect {
            let delta = s
                .entropy_delta
                .map_or_else(|| "-".to_owned(), |d| format!("{d:+.4}"));
            let _ = writeln!(
                out,
                "  [{}] {} -> {} (entropy {} -> {}, delta {})",
                s.reason,
                s.before_path,
                s.after_path,
                format_entropy(s.before_entropy),
                format_entropy(s.after_entropy),
                delta,
            );
        }
    }
    if !report.created.is_empty() {
        let _ = writeln!(out, "\nCreated:");
        for f in &report.created {
            let _ = writeln!(
                out,
                "  + {} ({} bytes, entropy {}, sha256 {})",
                f.path,
                f.size,
                format_entropy(f.entropy),
                f.content_sha256,
            );
        }
    }
    if !report.deleted.is_empty() {
        let _ = writeln!(out, "\nDeleted:");
        for f in &report.deleted {
            let _ = writeln!(
                out,
                "  - {} ({} bytes, entropy {}, sha256 {})",
                f.path,
                f.size,
                format_entropy(f.entropy),
                f.content_sha256,
            );
        }
    }
    if !report.modified.is_empty() {
        let _ = writeln!(out, "\nModified:");
        for m in &report.modified {
            let tag = if m.ransomware_suspect {
                " [SUSPECT]"
            } else {
                ""
            };
            let delta = m
                .entropy_delta
                .map_or_else(|| "-".to_owned(), |d| format!("{d:+.4}"));
            let _ = writeln!(
                out,
                "  ~ {}{} ({} -> {} bytes, entropy {} -> {}, delta {})",
                m.path,
                tag,
                m.before_size,
                m.after_size,
                format_entropy(m.before_entropy),
                format_entropy(m.after_entropy),
                delta,
            );
        }
    }
    if !report.renamed.is_empty() {
        let _ = writeln!(out, "\nRenamed:");
        for r in &report.renamed {
            let _ = writeln!(
                out,
                "  R {} -> {} ({} bytes, sha256 {})",
                r.before_path, r.after_path, r.size, r.content_sha256,
            );
        }
    }
    if let Some(b) = &report.block_diff {
        let _ = writeln!(
            out,
            "\nBlock diff ({}-byte blocks): {} / {} bytes changed ({:.2}%), {} ranges",
            b.block_size,
            b.changed_bytes,
            b.total_bytes,
            b.changed_ratio * 100.0,
            b.changed_ranges.len(),
        );
        for &[start, end] in b.changed_ranges.iter().take(TEXT_RANGE_LIMIT) {
            let _ = writeln!(out, "  [{start}, {end}) ({} bytes)", end - start);
        }
        if b.changed_ranges.len() > TEXT_RANGE_LIMIT {
            let _ = writeln!(
                out,
                "  ... and {} more ranges",
                b.changed_ranges.len() - TEXT_RANGE_LIMIT
            );
        }
    }
    for w in &report.warnings {
        let _ = writeln!(out, "\nWarning: {w}");
    }
    out
}

/// Execute `necrofs diff` (strictly read-only; permitted in `--agent` mode).
#[cfg(feature = "cli")]
pub(crate) fn run(args: DiffArgs, output: Output) -> Result<()> {
    let opts = DiffOptions {
        partition: args.region.partition,
        offset: args.region.offset,
        length: args.region.length,
        blocks: args.blocks,
        block_size: args.block_size,
    };
    let report = diff_images(&args.before, &args.after, &opts)?;
    if args.json || output.agent {
        return output.report(&report);
    }
    for w in &report.warnings {
        output.warning(w)?;
    }
    let mut text = format_text(&report);
    // Warnings were already printed to stderr in human mode.
    if !report.warnings.is_empty()
        && let Some(idx) = text.find("\n\nWarning: ")
    {
        text.truncate(idx);
    }
    output.text(&text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safety::reader::BlockReader;
    use std::fs;

    fn snap(
        path: &str,
        size: u64,
        sha256: &str,
        entropy: Option<f64>,
        mtime: Option<i64>,
    ) -> LiveSnapshot {
        LiveSnapshot {
            path: path.to_owned(),
            size,
            sha256: sha256.to_owned(),
            entropy,
            mtime,
        }
    }

    #[test]
    fn classifies_created_deleted_modified_renamed_and_ransomware_suspects() {
        let before = vec![
            snap("/docs/keep.txt", 100, "h_keep", Some(4.2), Some(10)),
            snap("/docs/edit.txt", 100, "h_edit_1", Some(4.1), Some(10)),
            snap("/docs/config.ini", 2048, "h_cfg_1", Some(4.5), Some(10)),
            snap("/docs/report.txt", 4096, "h_rep", Some(4.3), Some(10)),
            snap("/docs/a", 20, "h_short", Some(3.0), Some(10)),
            snap("/dir1/move.txt", 500, "h_move", Some(4.0), Some(10)),
            snap("/dir1/dup.txt", 500, "h_dup", Some(4.0), Some(10)),
            snap("/dir2/dup.txt", 500, "h_dup", Some(4.0), Some(10)),
            snap("/tmp/empty_a.txt", 0, EMPTY_SHA256, Some(0.0), Some(10)),
            snap("/tmp/gone.txt", 50, "h_gone", Some(3.5), Some(10)),
        ];
        let after = vec![
            snap("/docs/keep.txt", 100, "h_keep", Some(4.2), Some(10)),
            snap("/docs/edit.txt", 120, "h_edit_2", Some(4.4), Some(20)),
            snap("/docs/config.ini", 2048, "h_cfg_2", Some(7.92), Some(20)),
            snap(
                "/docs/report.txt.locked",
                4128,
                "h_rep_enc",
                Some(7.95),
                Some(20),
            ),
            snap("/docs/alpha.bin", 2048, "h_alpha", Some(7.99), Some(20)),
            snap("/dir2/moved.txt", 500, "h_move", Some(4.0), Some(15)),
            snap("/dir3/dup.txt", 500, "h_dup", Some(4.0), Some(15)),
            snap("/tmp/empty_b.txt", 0, EMPTY_SHA256, Some(0.0), Some(20)),
            snap("/docs/note.txt", 80, "h_note", Some(4.0), Some(20)),
        ];

        let out = compare_files(before, after);
        assert_eq!(out.before_file_count, 10);
        assert_eq!(out.after_file_count, 9);
        assert_eq!(out.unchanged_count, 1);

        // /dir1/move.txt -> /dir2/moved.txt and /dir2/dup.txt -> /dir3/dup.txt (same basename preferred).
        //Wait: /dir1/dup.txt has same basename as /dir3/dup.txt too, so sorted order picks /dir1/dup.txt -> /dir3/dup.txt.
        assert_eq!(out.renamed.len(), 2);
        assert_eq!(out.renamed[0].before_path, "/dir1/dup.txt");
        assert_eq!(out.renamed[0].after_path, "/dir3/dup.txt");
        assert_eq!(out.renamed[1].before_path, "/dir1/move.txt");
        assert_eq!(out.renamed[1].after_path, "/dir2/moved.txt");

        let del_paths: Vec<&str> = out.deleted.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(
            del_paths,
            vec![
                "/dir2/dup.txt",
                "/docs/a",
                "/docs/report.txt",
                "/tmp/empty_a.txt",
                "/tmp/gone.txt",
            ]
        );
        let cre_paths: Vec<&str> = out.created.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(
            cre_paths,
            vec![
                "/docs/alpha.bin",
                "/docs/note.txt",
                "/docs/report.txt.locked",
                "/tmp/empty_b.txt",
            ]
        );
        assert_eq!(out.modified.len(), 2);
        assert_eq!(out.modified[0].path, "/docs/config.ini");
        assert!(out.modified[0].ransomware_suspect);
        assert_eq!(out.modified[1].path, "/docs/edit.txt");
        assert!(!out.modified[1].ransomware_suspect);
        assert_eq!(out.ransomware_suspect.len(), 2);
    }

    #[test]
    fn ransomware_flags_entropy_jump_and_prefix_pair_without_false_positives() {
        let before = vec![
            snap("/docs/config.ini", 2048, "h_cfg_1", Some(4.5), Some(10)),
            snap("/docs/edit.txt", 100, "h_edit_1", Some(4.1), Some(10)),
            snap("/docs/already.zip", 2048, "h_zip_1", Some(7.6), Some(10)),
            snap("/docs/report.txt", 4096, "h_rep", Some(4.3), Some(10)),
            snap("/docs/a", 20, "h_short", Some(3.0), Some(10)),
            snap("/docs/plain.txt", 100, "h_plain", Some(4.0), Some(10)),
            snap("/docs/case.TXT", 100, "h_case", Some(4.0), Some(10)),
        ];
        let after = vec![
            // Entropy jump: 4.5 -> 7.92 (+3.42 >= 1.5 and >= 7.8) => flagged.
            snap("/docs/config.ini", 2048, "h_cfg_2", Some(7.92), Some(20)),
            // Low entropy edit => not flagged.
            snap("/docs/edit.txt", 120, "h_edit_2", Some(4.4), Some(20)),
            // High entropy already (7.6 -> 7.9, delta 0.3 < 1.5) => not flagged.
            snap("/docs/already.zip", 2048, "h_zip_2", Some(7.9), Some(20)),
            // Matching prefix + high entropy => flagged.
            snap(
                "/docs/report.txt.locked",
                4128,
                "h_rep_enc",
                Some(7.95),
                Some(20),
            ),
            // Short unrelated prefix `/docs/a` vs `/docs/alpha.bin` => NOT flagged.
            snap("/docs/alpha.bin", 2048, "h_alpha", Some(7.99), Some(20)),
            // Matching prefix but low entropy => NOT flagged.
            snap(
                "/docs/plain.txt.bak",
                120,
                "h_plain_bak",
                Some(4.1),
                Some(20),
            ),
            // Case-insensitive matching prefix + high entropy => flagged.
            snap(
                "/docs/case.txt.enc",
                256,
                "h_case_enc",
                Some(7.85),
                Some(20),
            ),
        ];

        let out = compare_files(before, after);
        assert_eq!(out.ransomware_suspect.len(), 3);
        assert_eq!(
            out.ransomware_suspect[0].reason,
            "deleted_replaced_by_high_entropy"
        );
        assert_eq!(out.ransomware_suspect[0].before_path, "/docs/case.TXT");
        assert_eq!(out.ransomware_suspect[0].after_path, "/docs/case.txt.enc");
        assert_eq!(out.ransomware_suspect[1].reason, "entropy_jump");
        assert_eq!(out.ransomware_suspect[1].before_path, "/docs/config.ini");
        assert_eq!(
            out.ransomware_suspect[2].reason,
            "deleted_replaced_by_high_entropy"
        );
        assert_eq!(out.ransomware_suspect[2].before_path, "/docs/report.txt");
        assert_eq!(
            out.ransomware_suspect[2].after_path,
            "/docs/report.txt.locked"
        );

        let cfg = out
            .modified
            .iter()
            .find(|m| m.path == "/docs/config.ini")
            .unwrap();
        assert!(cfg.ransomware_suspect);
        assert_eq!(cfg.entropy_delta, Some(3.42));
        let zip = out
            .modified
            .iter()
            .find(|m| m.path == "/docs/already.zip")
            .unwrap();
        assert!(!zip.ransomware_suspect);
    }

    #[test]
    fn block_diff_merges_contiguous_ranges_and_handles_size_mismatch_and_large_blocks() {
        let dir = tempfile::tempdir().unwrap();
        let a_path = dir.path().join("a.bin");
        let b_path = dir.path().join("b.bin");

        let mut a = vec![0u8; 4096 * 6];
        let mut b = a.clone();
        // Flip bytes in blocks 1 and 2 (contiguous -> [4096, 12288)) and block 5 ([20480, 24576)).
        b[4096 + 10] = 0xAA;
        b[4096 * 2 + 5] = 0xBB;
        b[4096 * 5 + 4000] = 0xCC;
        fs::write(&a_path, &a).unwrap();
        fs::write(&b_path, &b).unwrap();

        let mut ra = BlockReader::open_path(&a_path).unwrap();
        let mut rb = BlockReader::open_path(&b_path).unwrap();
        let rep = diff_blocks(&mut ra, &mut rb, 4096).unwrap();
        assert_eq!(rep.changed_ranges, vec![[4096, 12288], [20480, 24576]]);
        assert_eq!(rep.changed_bytes, 12288);
        assert_eq!(rep.total_bytes, 24576);
        assert_eq!(rep.changed_ratio, 0.5);

        // Identical files -> 0 changes.
        let mut ra2 = BlockReader::open_path(&a_path).unwrap();
        let mut ra3 = BlockReader::open_path(&a_path).unwrap();
        let same = diff_blocks(&mut ra2, &mut ra3, 4096).unwrap();
        assert!(same.changed_ranges.is_empty());
        assert_eq!(same.changed_bytes, 0);
        assert_eq!(same.changed_ratio, 0.0);

        // Shorter before + tail extension + non-multiple length.
        b.extend_from_slice(&[0xDD; 500]);
        fs::write(&b_path, &b).unwrap();
        let mut ra4 = BlockReader::open_path(&a_path).unwrap();
        let mut rb4 = BlockReader::open_path(&b_path).unwrap();
        let ext = diff_blocks(&mut ra4, &mut rb4, 4096).unwrap();
        assert_eq!(ext.changed_ranges, vec![[4096, 12288], [20480, 25076]]);
        assert_eq!(ext.total_bytes, 25076);

        // Block size larger than 1 MiB streaming buffer.
        a.resize(3 * 1024 * 1024, 0);
        let mut b_big = a.clone();
        b_big[2 * 1024 * 1024 + 123] = 0x77;
        fs::write(&a_path, &a).unwrap();
        fs::write(&b_path, &b_big).unwrap();
        let mut ra5 = BlockReader::open_path(&a_path).unwrap();
        let mut rb5 = BlockReader::open_path(&b_path).unwrap();
        let big = diff_blocks(&mut ra5, &mut rb5, 2 * 1024 * 1024).unwrap();
        assert_eq!(big.changed_ranges, vec![[2 * 1024 * 1024, 3 * 1024 * 1024]]);
        assert_eq!(big.changed_bytes, 1024 * 1024);

        // Zero block size rejected.
        assert!(diff_blocks(&mut ra5, &mut rb5, 0).is_err());
    }
}
