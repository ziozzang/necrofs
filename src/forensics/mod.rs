//! Pure-Rust forensic utilities: streaming multi-hash (SHA-256/SHA-1/MD5), IoC hashsets,
//! Shannon entropy, MIME/magic mismatch detection, NTFS timestomp detection, content grep,
//! Sleuth Kit bodyfile/CSV timelines, and streaming USTAR/PAX archive & split writers.

pub use crate::api::forensics::{
    MultiHash, compute_hashes, compute_reader_hashes, detect_mime, shannon_entropy,
};

pub(crate) mod archive;
pub(crate) mod bodyfile;
pub(crate) mod entropy;
pub(crate) mod hashes;

use crate::{
    cli::{Predicate, Scan},
    error::{Error, Result},
    fs_ext::recovery::Candidate,
    recover::Files,
};
use std::io;

pub(crate) const FLAG_HASHSET_MATCH: &str = "HASHSET_MATCH";
pub(crate) const FLAG_TIMESTOMP_SUSPECT: &str = "TIMESTOMP_SUSPECT";
pub(crate) const FLAG_HIGH_ENTROPY_MISMATCH: &str = "HIGH_ENTROPY_MISMATCH";
pub(crate) const FLAG_EXT_MIME_MISMATCH: &str = "EXT_MIME_MISMATCH";

/// NTFS timestomp threshold: `$SI` predating `$FN` creation time by strictly more than 60 seconds.
pub(crate) const TIMESTOMP_SKEW_SECS: i64 = 60;

/// Add a flag to a candidate event if it is not already present.
pub(crate) fn push_flag(flags: &mut Vec<String>, flag: &str) {
    if !flags.iter().any(|existing| existing == flag) {
        flags.push(flag.to_owned());
    }
}

/// Populate multi-hash, Shannon entropy, MIME, and content-based anomaly flags on a candidate.
pub(crate) fn enrich_candidate(candidate: &mut Candidate, digests: hashes::HashDigests) {
    let path = candidate.event.path.clone();
    let size = candidate.event.size;
    let detected_mime = entropy::candidate_mime(&path, &digests.head);
    if entropy::is_high_entropy_mismatch(&path, size, digests.entropy) {
        push_flag(
            &mut candidate.event.evidence.flags,
            FLAG_HIGH_ENTROPY_MISMATCH,
        );
    }
    if entropy::is_ext_mime_mismatch(&path, &digests.head) {
        push_flag(&mut candidate.event.evidence.flags, FLAG_EXT_MIME_MISMATCH);
    }
    candidate.content_sha1 = Some(digests.sha1);
    candidate.content_md5 = Some(digests.md5);
    candidate.entropy = Some(digests.entropy);
    candidate.mime = detected_mime.map(str::to_owned);
}

/// Detect classic NTFS timestomping where `$STANDARD_INFORMATION` created or modified
/// timestamps predate `$FILE_NAME` creation time by more than 60 seconds.
pub(crate) fn ntfs_timestomp_reason(
    si_created: Option<i64>,
    si_modified: Option<i64>,
    fn_created: Option<i64>,
) -> Option<String> {
    let fn_c = fn_created?;
    if let Some(si_c) = si_created
        && fn_c
            .checked_sub(si_c)
            .is_some_and(|skew| skew > TIMESTOMP_SKEW_SECS)
    {
        return Some(format!(
            "$STANDARD_INFORMATION creation time ({si_c}) predates $FILE_NAME creation time ({fn_c}) by {}s",
            fn_c - si_c
        ));
    }
    if let Some(si_m) = si_modified
        && fn_c
            .checked_sub(si_m)
            .is_some_and(|skew| skew > TIMESTOMP_SKEW_SECS)
    {
        return Some(format!(
            "$STANDARD_INFORMATION modification time ({si_m}) predates $FILE_NAME creation time ({fn_c}) by {}s",
            fn_c - si_m
        ));
    }
    None
}

/// Streaming literal substring matcher with bounded overlap memory across chunk boundaries.
#[derive(Clone)]
pub(crate) struct GrepMatcher {
    needle: Vec<u8>,
    ignore_case: bool,
    tail: Vec<u8>,
    matched: bool,
}

impl GrepMatcher {
    /// Build a matcher for a non-empty UTF-8 pattern.
    pub(crate) fn new(pattern: &str, ignore_case: bool) -> Result<Self> {
        if pattern.is_empty() {
            return Err(Error::Usage("--grep pattern must not be empty".into()));
        }
        let needle = if ignore_case {
            pattern.to_lowercase().into_bytes()
        } else {
            pattern.as_bytes().to_vec()
        };
        Ok(Self {
            needle,
            ignore_case,
            tail: Vec::new(),
            matched: false,
        })
    }

    /// Feed a chunk of candidate file bytes into the streaming matcher.
    pub(crate) fn update(&mut self, chunk: &[u8]) {
        if self.matched || chunk.is_empty() {
            return;
        }
        let owned;
        let hay: &[u8] = if self.ignore_case {
            if self.needle.is_ascii() {
                owned = chunk.iter().map(u8::to_ascii_lowercase).collect();
            } else {
                owned = String::from_utf8_lossy(chunk).to_lowercase().into_bytes();
            }
            &owned
        } else {
            chunk
        };
        if self.needle.len() == 1 {
            if hay.contains(&self.needle[0]) {
                self.matched = true;
            }
            return;
        }
        let overlap = self.needle.len() - 1;
        let mut combined = Vec::with_capacity(self.tail.len() + hay.len());
        combined.extend_from_slice(&self.tail);
        combined.extend_from_slice(hay);
        if contains_subslice(&combined, &self.needle) {
            self.matched = true;
            self.tail.clear();
            return;
        }
        let keep = overlap.min(combined.len());
        self.tail.clear();
        self.tail
            .extend_from_slice(&combined[combined.len() - keep..]);
    }

    /// True once the pattern has been seen anywhere in the streamed bytes.
    pub(crate) fn matched(&self) -> bool {
        self.matched
    }
}

impl io::Write for GrepMatcher {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    let first = needle[0];
    let limit = haystack.len() - needle.len();
    let mut i = 0;
    while i <= limit {
        if haystack[i] == first && haystack[i..i + needle.len()] == *needle {
            return true;
        }
        i += 1;
    }
    false
}

/// Loaded `--hashset` / `--exclude-hashset` IoC/whitelist matchers.
#[derive(Default)]
pub(crate) struct HashSelectors {
    pub include: Option<hashes::HashSetMatcher>,
    pub exclude: Option<hashes::HashSetMatcher>,
}

impl HashSelectors {
    /// Load any configured `--hashset` and `--exclude-hashset` files up front.
    pub(crate) fn load(opts: &Scan) -> Result<Self> {
        let include = opts
            .hashset
            .as_deref()
            .map(hashes::HashSetMatcher::from_file)
            .transpose()?;
        let exclude = opts
            .exclude_hashset
            .as_deref()
            .map(hashes::HashSetMatcher::from_file)
            .transpose()?;
        Ok(Self { include, exclude })
    }

    /// Apply whitelist exclusion and IoC inclusion (adding `HASHSET_MATCH` on matches).
    pub(crate) fn apply(&self, rows: &mut Vec<Candidate>) {
        if self.include.is_none() && self.exclude.is_none() {
            return;
        }
        rows.retain_mut(|c| {
            if let Some(exclude) = &self.exclude
                && exclude.matches_candidate(c)
            {
                return false;
            }
            if let Some(include) = &self.include {
                if include.matches_candidate(c) {
                    push_flag(&mut c.event.evidence.flags, FLAG_HASHSET_MATCH);
                    true
                } else {
                    false
                }
            } else {
                true
            }
        });
    }
}

/// Evaluate whether a candidate satisfies one extended forensic predicate.
pub(crate) fn matches_predicate(p: &Predicate, c: &Candidate) -> bool {
    let e = &c.event;
    match p {
        Predicate::AtimeAfter(lo) => e.atime.is_some_and(|t| t >= *lo),
        Predicate::AtimeBefore(hi) => e.atime.is_some_and(|t| t < *hi),
        Predicate::MtimeAfter(lo) => e.mtime.is_some_and(|t| t >= *lo),
        Predicate::MtimeBefore(hi) => e.mtime.is_some_and(|t| t < *hi),
        Predicate::CtimeAfter(lo) => e.ctime.is_some_and(|t| t >= *lo),
        Predicate::CtimeBefore(hi) => e.ctime.is_some_and(|t| t < *hi),
        Predicate::CreatedAfter(lo) => e.crtime.is_some_and(|t| t >= *lo),
        Predicate::CreatedBefore(hi) => e.crtime.is_some_and(|t| t < *hi),
        Predicate::SizeMin(min) => e.size >= *min,
        Predicate::SizeMax(max) => e.size <= *max,
        Predicate::Ext(exts) => entropy::extension_of(&e.path)
            .is_some_and(|actual| exts.iter().any(|want| want == &actual)),
        Predicate::Mime(pattern) => {
            let actual = c
                .mime
                .as_deref()
                .or_else(|| entropy::extension_mime(&e.path));
            actual.is_some_and(|mime| entropy::mime_matches(pattern, mime))
        }
        Predicate::Flag(flag) => e
            .evidence
            .flags
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(flag)),
        _ => true,
    }
}

/// Validate `--hashset`, `--exclude-hashset`, and `--grep` options before scanning.
pub(crate) fn validate_scan_options(opts: &Scan) -> Result<HashSelectors> {
    if let Some(pattern) = &opts.grep {
        let _ = GrepMatcher::new(pattern, opts.grep_ignore_case)?;
    }
    HashSelectors::load(opts)
}

/// Stream candidate bytes through `--grep` without writing recovered files to disk.
pub(crate) fn filter_by_grep(
    opts: &Scan,
    rows: &mut Vec<Candidate>,
    files: &mut dyn Files,
) -> Result<()> {
    let Some(pattern) = opts.grep.as_deref() else {
        return Ok(());
    };
    let template = GrepMatcher::new(pattern, opts.grep_ignore_case)?;
    let mut kept = Vec::with_capacity(rows.len());
    for c in rows.drain(..) {
        let mut matcher = template.clone();
        let _ = files.stream(c.event.clone(), &mut matcher)?;
        if matcher.matched() {
            kept.push(c);
        }
    }
    *rows = kept;
    Ok(())
}

/// Check whether `filter:flag:HASHSET_MATCH` was used (requiring `--hashset` or allowing empty).
pub(crate) fn needs_hash_filter(opts: &Scan) -> bool {
    opts.hashset.is_some()
        || opts.exclude_hashset.is_some()
        || opts
            .predicates
            .iter()
            .any(|p| matches!(p, Predicate::Flag(f) if f.eq_ignore_ascii_case(FLAG_HASHSET_MATCH)))
}

/// Apply `--hashset` / `--exclude-hashset` and re-apply `flag:` predicates that depend on
/// `HASHSET_MATCH` (since `HASHSET_MATCH` is computed dynamically at filter time).
pub(crate) fn apply_post_selectors(
    opts: &Scan,
    selectors: &HashSelectors,
    rows: &mut Vec<Candidate>,
) {
    selectors.apply(rows);
    if opts
        .predicates
        .iter()
        .any(|p| matches!(p, Predicate::Flag(f) if f.eq_ignore_ascii_case(FLAG_HASHSET_MATCH)))
    {
        rows.retain(|c| {
            c.event
                .evidence
                .flags
                .iter()
                .any(|f| f.eq_ignore_ascii_case(FLAG_HASHSET_MATCH))
        });
    }
}
