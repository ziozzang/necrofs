//! Selective zero-fill (`necrofs wipe`) for Ext3/Ext4, FAT12/16/32, exFAT, NTFS, and HFS+/HFSX.
//!
//! All other `necrofs` subcommands remain strictly `O_RDONLY`. This module enforces hard safety
//! gates before writing a single byte:
//! - Default mode is read-only `--dry-run`.
//! - In-place modification requires BOTH `--allow-write` and `--i-understand-this-erases`.
//! - `--agent` mode unconditionally refuses in-place writes (`Error::AgentOverride`, exit 22).
//! - Any mounted source (even read-only) is refused for in-place writes (`Error::Live`, exit 22).
//! - `--out-image NEW_FILE` keeps `--source` strictly `O_RDONLY` and writes a sanitized copy.
//! - APFS is honestly refused with `APFS_COW_UNSUPPORTED`.
//! - Every report includes `SSD_WEAR_LEVELING_CAVEAT`.

mod ext;
mod fat;
mod hfs;
mod io;
mod ntfs;

use crate::agent::Output;
use crate::cli::WipeArgs;
use crate::error::{Error, Result};
use crate::fs_mac::MacKind;
use crate::progress::Progress;
use crate::safety::access::Access;
use serde::Serialize;
use std::io::{self as stdio, Write};

pub(crate) const SSD_WEAR_LEVELING_CAVEAT: &str = "SSD_WEAR_LEVELING_CAVEAT Zero-filling logical blocks on SSD, NVMe, or USB flash media cannot guarantee physical cell erasure because of FTL wear leveling, spare blocks, and controller remapping.";
pub(crate) const APFS_COW_UNSUPPORTED: &str = "APFS_COW_UNSUPPORTED: APFS uses copy-on-write snapshots and chained Fletcher-64 checksums across container objects. Partial zero-filling cannot safely erase individual files without breaking container integrity. Reformat or cryptographically erase the full container instead.";

/// Operating mode selected by CLI flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    DryRun,
    OutImage,
    InPlace,
}

impl Mode {
    fn as_str(self) -> &'static str {
        match self {
            Self::DryRun => "dry_run",
            Self::OutImage => "out_image",
            Self::InPlace => "in_place",
        }
    }
}

/// Resolve CLI arguments into a safe execution mode, rejecting unsafe or ambiguous combinations.
pub(crate) fn resolve_mode(opts: &WipeArgs, agent: bool) -> Result<Mode> {
    if agent && (opts.allow_write || opts.i_understand_this_erases) {
        return Err(Error::AgentOverride);
    }
    if opts.out_image.is_some() && (opts.allow_write || opts.i_understand_this_erases) {
        return Err(Error::Usage(
            "cannot combine --out-image with in-place write flags (--allow-write / --i-understand-this-erases)".into(),
        ));
    }
    if opts.out_image.is_some() && opts.dry_run {
        return Ok(Mode::DryRun);
    }
    if opts.out_image.is_some() {
        return Ok(Mode::OutImage);
    }
    if opts.dry_run {
        return Ok(Mode::DryRun);
    }
    match (opts.allow_write, opts.i_understand_this_erases) {
        (true, true) => Ok(Mode::InPlace),
        (true, false) => Err(Error::Usage(
            "in-place wipe requires BOTH --allow-write and --i-understand-this-erases (add --dry-run to preview without writing)".into(),
        )),
        (false, true) => Err(Error::Usage(
            "in-place wipe requires BOTH --allow-write and --i-understand-this-erases (add --dry-run to preview without writing)".into(),
        )),
        (false, false) => Ok(Mode::DryRun),
    }
}

/// Check that a source is acceptable for the chosen wipe mode (refusing any mount for `InPlace`).
pub(crate) fn check_source_access(access: Access, mounted: bool, mode: Mode) -> Result<()> {
    if mode == Mode::InPlace && (access != Access::Unmounted || mounted) {
        return Err(Error::Live(
            "refusing to perform in-place wipe on a mounted source (even read-only). Unmount the volume first, or use --out-image to write a sanitized copy.".into(),
        ));
    }
    Ok(())
}

/// Exact glob matcher supporting `*` (non-`/`), `**` (any, with `**/` matching zero or more
/// directory segments), and `?` (single non-`/`). Runs in `O(p * t)` time and `O(t)` memory.
fn glob_match(pattern: &str, text: &str) -> bool {
    #[derive(Clone, Copy)]
    enum Tok {
        Lit(char),
        AnyNonSlash,
        Star,
        DoubleStar,
        DoubleStarSlash,
    }
    let raw: Vec<char> = pattern.chars().collect();
    let mut toks = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        match raw[i] {
            '*' => {
                let mut stars = 0usize;
                while i < raw.len() && raw[i] == '*' {
                    stars += 1;
                    i += 1;
                }
                if stars >= 2 {
                    if i < raw.len() && raw[i] == '/' {
                        toks.push(Tok::DoubleStarSlash);
                        i += 1;
                    } else {
                        toks.push(Tok::DoubleStar);
                    }
                } else {
                    toks.push(Tok::Star);
                }
            }
            '?' => {
                toks.push(Tok::AnyNonSlash);
                i += 1;
            }
            c => {
                toks.push(Tok::Lit(c));
                i += 1;
            }
        }
    }
    let t: Vec<char> = text.chars().collect();
    let mut dp = vec![false; t.len() + 1];
    dp[0] = true;
    for tok in toks {
        let mut next = vec![false; t.len() + 1];
        match tok {
            Tok::Lit(c) => {
                for j in 0..t.len() {
                    if dp[j] && t[j] == c {
                        next[j + 1] = true;
                    }
                }
            }
            Tok::AnyNonSlash => {
                for j in 0..t.len() {
                    if dp[j] && t[j] != '/' {
                        next[j + 1] = true;
                    }
                }
            }
            Tok::Star => {
                for j in 0..=t.len() {
                    if dp[j] {
                        next[j] = true;
                    }
                    if j > 0 && next[j - 1] && t[j - 1] != '/' {
                        next[j] = true;
                    }
                }
            }
            Tok::DoubleStar => {
                let mut seen = false;
                for j in 0..=t.len() {
                    seen |= dp[j];
                    next[j] = seen;
                }
            }
            Tok::DoubleStarSlash => {
                // Matches either empty (zero directory segments) or anything ending with '/'.
                let mut seen = false;
                for j in 0..=t.len() {
                    if dp[j] {
                        next[j] = true;
                        seen = true;
                    } else if seen && j > 0 && t[j - 1] == '/' {
                        next[j] = true;
                    }
                }
            }
        }
        dp = next;
    }
    dp[t.len()]
}

/// Normalize a path string to start with `/` and have no repeated trailing slash.
pub(crate) fn normalize_path(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return "/".into();
    }
    let with_slash = if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    };
    with_slash.trim_end_matches('/').to_owned()
}

/// Match a candidate absolute path against user-supplied patterns (`--match` / `--target-path` / `--path`).
///
/// Patterns without `/` match either the full root-level path or the basename component.
/// Patterns containing `/` match against the full normalized path.
pub(crate) fn path_matches(patterns: &[String], path: &str, case_insensitive: bool) -> bool {
    if patterns.is_empty() {
        return false;
    }
    let norm = normalize_path(path);
    let base = norm.rsplit('/').next().unwrap_or(norm.as_str()).to_owned();
    let cmp_path = if case_insensitive {
        norm.to_ascii_lowercase()
    } else {
        norm
    };
    let cmp_base = if case_insensitive {
        base.to_ascii_lowercase()
    } else {
        base
    };
    for raw in patterns {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let pat = if case_insensitive {
            trimmed.to_ascii_lowercase()
        } else {
            trimmed.to_owned()
        };
        if pat.contains('/') {
            let full_pat = normalize_path(&pat);
            if glob_match(&full_pat, &cmp_path) {
                return true;
            }
        } else if glob_match(&pat, &cmp_base)
            || glob_match(&format!("/{pat}"), &cmp_path)
            || glob_match(&pat, cmp_path.trim_start_matches('/'))
        {
            return true;
        }
    }
    false
}

/// Final JSON/human report emitted by `necrofs wipe`.
#[derive(Serialize)]
struct WipeReport {
    mode: &'static str,
    applied: bool,
    filesystem: &'static str,
    source_access: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    out_image: Option<String>,
    matched_paths: Vec<String>,
    journal_cleared: bool,
    journal_blocks_scrubbed: usize,
    bytes_zeroed: u64,
    bytes_rewritten: u64,
    ranges: Vec<io::RangeReport>,
    skipped_shared: Vec<io::SkippedRange>,
    warnings: Vec<String>,
}

/// Entry point for `necrofs wipe`.
pub(crate) fn run(opts: WipeArgs, output: Output) -> Result<()> {
    let mut patterns: Vec<String> = opts.matches.clone();
    patterns.extend(opts.paths.iter().cloned());
    if patterns.is_empty() && !opts.clear_journal {
        return Err(Error::Usage(
            "specify at least one --match <PATH_OR_GLOB> (or --clear-journal)".into(),
        ));
    }
    let mode = resolve_mode(&opts, output.agent)?;
    let (src, mut reader) = opts.region.open(&opts.source)?;
    let access = src.access()?;
    check_source_access(access, src.mounted(), mode)?;

    // Reject --out-image aliases before doing heavy planning work.
    if mode == Mode::OutImage
        && let Some(ref out_path) = opts.out_image
    {
        let abs_out = std::path::absolute(out_path)?;
        src.assert_not_on_source(&abs_out)?;
        let parent = abs_out
            .parent()
            .ok_or_else(|| Error::Output("missing parent directory for --out-image".into()))?;
        src.guard_staging_parent(parent)?;
        if abs_out.try_exists()? {
            return Err(Error::Output(format!(
                "--out-image target already exists and will not be overwritten: {}",
                abs_out.display()
            )));
        }
    }

    let progress = Progress::new(output.agent);
    let region_base = reader.base();
    let region_len = reader.length;
    let total_len = reader.source_length();

    let mut plan = if crate::fs_fat::app::is_fat(&reader) {
        fat::plan(&mut reader, &patterns, opts.clear_journal, &progress)?
    } else if let Some(kind) = crate::fs_mac::app::kind(&reader) {
        if kind == MacKind::Apfs {
            return Err(Error::Invalid(format!(
                "{APFS_COW_UNSUPPORTED} ({SSD_WEAR_LEVELING_CAVEAT})"
            )));
        }
        hfs::plan(&mut reader, &patterns, opts.clear_journal, &progress)?
    } else if crate::fs_ntfs::app::is_ntfs(&reader) {
        ntfs::plan(&mut reader, &patterns, opts.clear_journal, &progress)?
    } else {
        ext::plan(&mut reader, &patterns, opts.clear_journal, &progress)?
    };

    plan.finalize(region_len)?;
    plan.warnings.insert(0, SSD_WEAR_LEVELING_CAVEAT.into());
    plan.warnings.extend(src.warnings());

    // Release the read-only descriptor before opening in-place read-write.
    drop(reader);

    let applied = match mode {
        Mode::DryRun => false,
        Mode::OutImage => {
            let out_path = opts
                .out_image
                .as_deref()
                .ok_or_else(|| Error::Usage("missing --out-image path".into()))?;
            io::apply_out_image(
                &src,
                out_path,
                region_base,
                region_len,
                total_len,
                &plan.patches,
            )?;
            true
        }
        Mode::InPlace => {
            io::apply_in_place(&src, region_base, region_len, total_len, &plan.patches)?;
            true
        }
    };

    let (bytes_zeroed, bytes_rewritten) = plan.totals();
    let report = WipeReport {
        mode: mode.as_str(),
        applied,
        filesystem: plan.filesystem,
        source_access: access.as_str(),
        out_image: opts
            .out_image
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        matched_paths: plan.matched_paths.clone(),
        journal_cleared: plan.journal_cleared,
        journal_blocks_scrubbed: plan.journal_blocks_scrubbed,
        bytes_zeroed,
        bytes_rewritten,
        ranges: plan.range_reports(region_base),
        skipped_shared: plan.skipped,
        warnings: plan.warnings,
    };

    if opts.json || output.agent {
        return output.report(&report);
    }

    let mut out = stdio::stdout().lock();
    writeln!(
        out,
        "wipe ({}, applied={}): filesystem={}, matched={}, zeroed={} bytes, rewritten={} bytes, journal_blocks_scrubbed={}",
        report.mode,
        report.applied,
        report.filesystem,
        report.matched_paths.len(),
        report.bytes_zeroed,
        report.bytes_rewritten,
        report.journal_blocks_scrubbed
    )?;
    if let Some(ref dest) = report.out_image {
        writeln!(out, "Sanitized copy written to: {dest}")?;
    }
    for p in &report.matched_paths {
        writeln!(out, "  matched: {p}")?;
    }
    for r in &report.ranges {
        writeln!(
            out,
            "  [{:#x}..{:#x}) {} {} bytes ({})",
            r.offset,
            r.offset.saturating_add(r.length),
            r.kind,
            r.length,
            r.detail
        )?;
    }
    for s in &report.skipped_shared {
        writeln!(
            out,
            "  skipped [{:#x}..{:#x}) {} bytes ({})",
            s.offset,
            s.offset.saturating_add(s.length),
            s.length,
            s.reason
        )?;
    }
    for w in &report.warnings {
        writeln!(out, "Warning: {w}")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk::Selection;
    use std::path::PathBuf;

    fn base_args() -> WipeArgs {
        WipeArgs {
            source: PathBuf::from("disk.img"),
            region: Selection::default(),
            matches: vec!["/secret.txt".into()],
            paths: Vec::new(),
            out_image: None,
            clear_journal: false,
            dry_run: false,
            allow_write: false,
            i_understand_this_erases: false,
            json: false,
        }
    }

    #[test]
    fn mode_resolution_enforces_safety_gates() {
        let mut a = base_args();
        assert_eq!(resolve_mode(&a, false).unwrap(), Mode::DryRun);
        assert_eq!(resolve_mode(&a, true).unwrap(), Mode::DryRun);

        a.allow_write = true;
        assert!(matches!(resolve_mode(&a, false), Err(Error::Usage(_))));
        assert!(matches!(resolve_mode(&a, true), Err(Error::AgentOverride)));

        a.allow_write = false;
        a.i_understand_this_erases = true;
        assert!(matches!(resolve_mode(&a, false), Err(Error::Usage(_))));
        assert!(matches!(resolve_mode(&a, true), Err(Error::AgentOverride)));

        a.allow_write = true;
        assert_eq!(resolve_mode(&a, false).unwrap(), Mode::InPlace);
        assert!(matches!(resolve_mode(&a, true), Err(Error::AgentOverride)));

        a.dry_run = true;
        assert_eq!(resolve_mode(&a, false).unwrap(), Mode::DryRun);
        assert!(matches!(resolve_mode(&a, true), Err(Error::AgentOverride)));

        let mut copy = base_args();
        copy.out_image = Some(PathBuf::from("sanitized.img"));
        assert_eq!(resolve_mode(&copy, false).unwrap(), Mode::OutImage);
        assert_eq!(resolve_mode(&copy, true).unwrap(), Mode::OutImage);
        copy.allow_write = true;
        assert!(matches!(resolve_mode(&copy, false), Err(Error::Usage(_))));
    }

    #[test]
    fn in_place_refuses_even_read_only_mount() {
        assert!(check_source_access(Access::Unmounted, false, Mode::InPlace).is_ok());
        assert_eq!(
            check_source_access(Access::ReadOnlyMount, true, Mode::InPlace)
                .unwrap_err()
                .code(),
            22
        );
        assert_eq!(
            check_source_access(Access::Unmounted, true, Mode::InPlace)
                .unwrap_err()
                .code(),
            22
        );
        assert!(check_source_access(Access::ReadOnlyMount, true, Mode::DryRun).is_ok());
        assert!(check_source_access(Access::ReadOnlyMount, true, Mode::OutImage).is_ok());
    }

    #[test]
    fn glob_matching_handles_paths_basenames_and_case() {
        let pats = vec!["/docs/*.txt".into()];
        assert!(path_matches(&pats, "/docs/secret.txt", false));
        assert!(!path_matches(&pats, "/docs/sub/secret.txt", false));
        assert!(!path_matches(&pats, "/docs/SECRET.TXT", false));
        assert!(path_matches(&pats, "/docs/SECRET.TXT", true));

        let any = vec!["**/secret.*".into()];
        assert!(path_matches(&any, "/a/b/secret.bin", false));
        assert!(path_matches(&any, "/secret.bin", false));

        let base = vec!["target.txt".into()];
        assert!(path_matches(&base, "/nested/dir/target.txt", false));
        assert!(!path_matches(&base, "/nested/dir/other.txt", false));
    }
}
