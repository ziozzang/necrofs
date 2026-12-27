//! Name hypotheses are independent of content verification. Keep the supporting source.
use super::{
    history::{Engine, Event},
    mapping::Run,
    recovery::{Candidate, Recovery},
    volume::Volume,
};
use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Serialize, Deserialize, PartialEq)]
pub(crate) struct Hypothesis {
    name: String,
    tier: u8,
    weight: f32,
    source: String,
    #[serde(skip)]
    identifies_content: bool,
}

impl Hypothesis {
    pub(super) fn new(name: &str, tier: u8, weight: f32, source: &str) -> Self {
        Self {
            name: name.to_owned(),
            tier,
            weight,
            source: source.to_owned(),
            identifies_content: false,
        }
    }
    fn content_name(name: &str, tier: u8, weight: f32, source: &str) -> Self {
        Self {
            identifies_content: true,
            ..Self::new(name, tier, weight, source)
        }
    }
}

/// Describes the displayed basename independently of the recovered byte stream.
#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum NameStatus {
    Verified,
    Estimated,
    #[default]
    Fallback,
}

impl NameStatus {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Estimated => "estimated",
            Self::Fallback => "fallback",
        }
    }
}

const MAX_CLUES: usize = 8192;
const MAX_REFERENCES: usize = 65536;
const MAX_HYPOTHESES: usize = 256;
const MAX_TRACE_FILES: usize = 1024;
const MAX_TRACE_BYTES: u64 = 16 << 20;

#[derive(Default)]
pub(crate) struct Clues {
    pub(super) directory_names: super::directory_names::DirectoryNames,
    trace_files: usize,
    trace_bytes: u64,
    directory_entry_count: usize,
    copy_count: usize,
    directory_entries: BTreeMap<(u32, Option<u32>), BTreeMap<String, String>>,
    references: BTreeSet<(u8, String, String)>,
    pub(crate) edges: BTreeSet<(String, String, String)>,
    copies: BTreeMap<String, Vec<Hypothesis>>,
}

/// A hypothesis with the field that the catalog format leaves out.
type SavedHypothesis = (String, u8, u32, String, bool);

fn save_hypotheses(list: &[Hypothesis]) -> Vec<SavedHypothesis> {
    list.iter()
        .map(|h| {
            (
                h.name.clone(),
                h.tier,
                h.weight.to_bits(),
                h.source.clone(),
                h.identifies_content,
            )
        })
        .collect()
}

fn load_hypotheses(list: Vec<SavedHypothesis>) -> Vec<Hypothesis> {
    list.into_iter()
        .map(
            |(name, tier, weight, source, identifies_content)| Hypothesis {
                name,
                tier,
                weight: f32::from_bits(weight),
                source,
                identifies_content,
            },
        )
        .collect()
}

type DirectoryKey = (u32, Option<u32>);

#[derive(Serialize, Deserialize)]
struct SavedClues {
    reads: usize,
    names: Vec<((u64, u64), Vec<SavedHypothesis>)>,
    trace_files: usize,
    trace_bytes: u64,
    directory_entry_count: usize,
    copy_count: usize,
    directory_entries: Vec<(DirectoryKey, Vec<(String, String)>)>,
    references: Vec<(u8, String, String)>,
    edges: Vec<(String, String, String)>,
    copies: Vec<(String, Vec<SavedHypothesis>)>,
}

impl Clues {
    /// Capture every clue and budget counter for a scan checkpoint.
    pub(super) fn snapshot(&self) -> serde_json::Value {
        let (reads, names) = self.directory_names.parts();
        let saved = SavedClues {
            reads,
            names: names
                .iter()
                .map(|(key, list)| (*key, save_hypotheses(list)))
                .collect(),
            trace_files: self.trace_files,
            trace_bytes: self.trace_bytes,
            directory_entry_count: self.directory_entry_count,
            copy_count: self.copy_count,
            directory_entries: self
                .directory_entries
                .iter()
                .map(|(key, names)| (*key, names.clone().into_iter().collect()))
                .collect(),
            references: self.references.iter().cloned().collect(),
            edges: self.edges.iter().cloned().collect(),
            copies: self
                .copies
                .iter()
                .map(|(hash, list)| (hash.clone(), save_hypotheses(list)))
                .collect(),
        };
        serde_json::to_value(saved).unwrap_or(serde_json::Value::Null)
    }

    /// Rebuild the clues captured by `snapshot`. Fails on a state from another format.
    pub(super) fn restore(value: serde_json::Value) -> Result<Self> {
        let saved: SavedClues = serde_json::from_value(value)?;
        Ok(Self {
            directory_names: super::directory_names::DirectoryNames::from_parts(
                saved.reads,
                saved
                    .names
                    .into_iter()
                    .map(|(key, list)| (key, load_hypotheses(list)))
                    .collect(),
            ),
            trace_files: saved.trace_files,
            trace_bytes: saved.trace_bytes,
            directory_entry_count: saved.directory_entry_count,
            copy_count: saved.copy_count,
            directory_entries: saved
                .directory_entries
                .into_iter()
                .map(|(key, names)| (key, names.into_iter().collect()))
                .collect(),
            references: saved.references.into_iter().collect(),
            edges: saved.edges.into_iter().collect(),
            copies: saved
                .copies
                .into_iter()
                .map(|(hash, list)| (hash, load_hypotheses(list)))
                .collect(),
        })
    }
}

fn basename(s: &str) -> Option<&str> {
    let name = s.rsplit('/').next()?;
    (name.len() <= 255
        && !name.starts_with('.')
        && !name.ends_with('.')
        && name.contains('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)))
    .then_some(name)
}

fn ext(name: &str) -> &str {
    name.rsplit_once('.').map_or("", |(_, ext)| ext)
}

fn checksum_list(name: &str) -> bool {
    name == "SHA256SUMS" || name.ends_with(".sha256")
}

pub(super) fn interesting(name: &str) -> bool {
    if checksum_list(name) {
        return true;
    }
    matches!(ext(name), "py" | "sh" | "m" | "R" | "pyc" | "asv") || name.ends_with("history")
}

pub(super) fn sample(
    vol: &mut Volume<'_>,
    runs: &[Run],
    size: u64,
    allocated: bool,
) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let limit = size.min(65536) as usize;
    let bs = u64::from(vol.fs.block_size);
    for r in runs {
        if r.logical != bytes.len() as u64 / bs || r.unwritten {
            break;
        }
        let end = r
            .physical
            .checked_add(r.length)
            .ok_or_else(|| super::volume::invalid("name trace block range overflow"))?;
        for n in r.physical..end {
            if bytes.len() == limit || vol.block_allocated(n)? != allocated {
                return Ok(bytes);
            }
            let b = vol.block(n)?;
            bytes.extend_from_slice(&b[..(limit - bytes.len()).min(b.len())]);
        }
    }
    Ok(bytes)
}

fn pyc_header(bytes: &[u8]) -> bool {
    bytes.get(2..4) == Some(b"\r\n") && bytes.get(16).is_some_and(|b| b & 0x7f == b'c')
}

impl Clues {
    fn directory_conflict(&self, e: &mut Event, undamaged: bool, block_size: u32) -> bool {
        // Prefer the directory entry witnessed with this inode generation.
        // A residual entry alone cannot distinguish two uses of the same slot.
        let suffix = ext(&e.name);
        let h = &mut e.evidence.name_hypotheses;
        let bound = e
            .ino
            .zip(e.generation)
            .filter(|_| e.evidence.engine == Engine::Journal)
            .and_then(|(ino, generation)| self.directory_entries.get(&(ino, Some(generation))));
        let mut directory = Vec::new();
        if let Some(names) = bound.or_else(|| {
            e.ino
                .filter(|_| e.evidence.engine == Engine::Journal)
                .and_then(|ino| self.directory_entries.get(&(ino, None)))
        }) {
            directory.extend(
                names
                    .iter()
                    .map(|(name, source)| Hypothesis::new(name, 3, 0.80, source)),
            );
        } else if e.evidence.engine == Engine::Carve && e.status == "UNVERIFIED" && undamaged {
            directory.extend_from_slice(self.directory_names.matching(e.size, &e.runs, block_size));
        }
        directory.retain(|d| suffix.is_empty() || ext(&d.name).eq_ignore_ascii_case(suffix));
        let mut conflict = false;
        if let Some(first) = directory.first() {
            let mut supported = bound.is_some();
            conflict = directory.iter().any(|d| d.name != first.name);
            for clue in h.iter().filter(|h| h.identifies_content) {
                supported |= clue.name == first.name;
                conflict |= clue.name != first.name;
            }
            if supported || conflict {
                h.extend(directory);
            }
        }
        conflict
    }

    pub(super) fn reserve_trace(&mut self, name: &str, size: u64) -> bool {
        let saturated = if name.ends_with(".asv") || checksum_list(name) {
            self.copy_count >= MAX_CLUES
        } else {
            self.references.len() >= MAX_REFERENCES
                && self.edges.len() >= MAX_REFERENCES
                && !name.ends_with(".pyc")
                && !name.ends_with("history")
        };
        if saturated {
            return false;
        }
        let size = size.min(65536);
        if self.trace_files >= MAX_TRACE_FILES || size > MAX_TRACE_BYTES - self.trace_bytes {
            return false;
        }
        self.trace_files += 1;
        self.trace_bytes += size;
        true
    }

    pub(super) fn directory_entries_full(&self) -> bool {
        self.directory_entry_count >= MAX_CLUES
    }

    pub(super) fn add_directory_entry(
        &mut self,
        ino: u32,
        generation: Option<u32>,
        name: String,
        source: &str,
    ) {
        if self.directory_entries_full() {
            return;
        }
        let names = self.directory_entries.entry((ino, generation)).or_default();
        if let std::collections::btree_map::Entry::Vacant(slot) = names.entry(name) {
            slot.insert(source.to_owned());
            self.directory_entry_count += 1;
        }
    }

    /// Recognize a modern CPython code object and bounded marshal string filenames in its first block.
    pub(super) fn pyc_block(&mut self, block: u64, bytes: &[u8]) {
        if !pyc_header(bytes) {
            return;
        }
        for (at, &tag) in bytes.iter().enumerate().skip(17) {
            let rest = &bytes[at + 1..];
            let field = match tag & 0x7f {
                b'z' | b'Z' => rest
                    .split_first()
                    .and_then(|(&n, r)| r.get(..usize::from(n))),
                b'u' | b'a' | b'A' => rest.get(..4).and_then(|n| {
                    let n = u32::from_le_bytes(n.try_into().ok()?) as usize;
                    rest.get(4..)?.get(..n)
                }),
                _ => None,
            };
            if let Some(path) = field
                .and_then(|f| std::str::from_utf8(f).ok())
                .filter(|s| s.ends_with(".py"))
            {
                self.reference(path, 4, &format!("bytecode at block {block}"));
            }
        }
    }

    fn reference(&mut self, name: &str, tier: u8, source: &str) {
        if let Some(base) = basename(name) {
            self.references
                .insert((tier, base.to_owned(), source.to_owned()));
            if self.references.len() > MAX_REFERENCES {
                self.references.pop_last();
            }
        }
    }
    pub(super) fn trace(&mut self, path: &str, bytes: &[u8], size: u64) {
        // Provenance is cloned into hypotheses and SQLite rows.
        if path.len() > 4096 {
            return;
        }
        let file = path.rsplit('/').next().unwrap_or(path);
        if checksum_list(file) {
            // Accept only complete GNU sha256sum records from a bounded trace.
            if bytes.len() as u64 != size {
                return;
            }
            for line in bytes.split(|&b| b == b'\n').take(MAX_CLUES) {
                if self.copy_count == MAX_CLUES {
                    break;
                }
                let line = line.strip_suffix(b"\r").unwrap_or(line);
                let Some((digest, field)) = line.split_at_checked(64) else {
                    continue;
                };
                let Some(name) = field
                    .strip_prefix(b"  ")
                    .or_else(|| field.strip_prefix(b" *"))
                    .and_then(|s| std::str::from_utf8(s).ok())
                    .and_then(basename)
                else {
                    continue;
                };
                if digest.iter().all(u8::is_ascii_hexdigit)
                    && let Ok(hash) = std::str::from_utf8(digest)
                {
                    self.copies
                        .entry(hash.to_ascii_lowercase())
                        .or_default()
                        .push(Hypothesis::content_name(name, 4, 0.92, path));
                    self.copy_count += 1;
                }
            }
            return;
        }
        if let Some(stem) = file.strip_suffix(".asv") {
            if self.copy_count < MAX_CLUES
                && bytes.len() as u64 == size
                && let Some(name) = basename(&format!("{stem}.m"))
            {
                self.copy_count += 1;
                self.copies
                    .entry(format!("{:x}", Sha256::digest(bytes)))
                    .or_default()
                    .push(Hypothesis::content_name(name, 4, 0.92, path));
            }
            return;
        }
        if file.ends_with(".pyc") {
            if pyc_header(bytes) {
                let stem = file
                    .trim_end_matches(".pyc")
                    .split('.')
                    .next()
                    .unwrap_or("");
                self.reference(&format!("{stem}.py"), 4, path);
            }
            return;
        }
        let Ok(text) = std::str::from_utf8(bytes) else {
            return;
        };
        let history = file.ends_with("history");
        let mut refs = BTreeSet::new();
        for line in text.lines().take(1024) {
            let line = line.trim();
            let mut words = line.split_whitespace();
            if matches!(
                words.next(),
                Some("python" | "python3" | "Rscript" | "bash" | "sh" | "source" | "vim" | "nvim")
            ) && let Some(target) = words.next()
            {
                refs.insert((target.trim_matches(['\'', '"']), "invoke"));
            }
            for (before, quote) in line.match_indices(['\'', '"']) {
                let prefix = line[..before].trim_end();
                if [
                    "open(",
                    "load(",
                    "save(",
                    "read.csv(",
                    "write.csv(",
                    "readRDS(",
                    "saveRDS(",
                ]
                .iter()
                .any(|call| prefix.ends_with(call))
                    && let Some((name, _)) = line[before + 1..].split_once(quote)
                {
                    let operation = if ["save(", "write.csv(", "saveRDS("]
                        .iter()
                        .any(|call| prefix.ends_with(call))
                    {
                        "write"
                    } else if prefix.ends_with("open(") {
                        "open"
                    } else {
                        "read"
                    };
                    refs.insert((name, operation));
                }
            }
        }
        for (target, operation) in refs.into_iter().take(256) {
            if let Some(name) = basename(target)
                && self.edges.len() < MAX_REFERENCES
            {
                self.edges
                    .insert((path.to_owned(), operation.to_owned(), name.to_owned()));
            }
            self.reference(target, if history { 4 } else { 5 }, path);
        }
    }
}

/// Accept explicit metadata in source comments. Imports, package names and the
/// interpreter in a shebang can be shared by many files.
fn header_names(text: &str, suffix: &str, path: &str, out: &mut Vec<Hypothesis>) {
    for line in text.trim_start_matches('\u{feff}').lines().take(32) {
        let line = line.trim();
        if line.is_empty() || line.starts_with("#!") {
            continue;
        }
        let Some(comment) = line.strip_prefix(['#', '%']) else {
            break;
        };
        let comment = comment.trim();
        let file = comment.strip_prefix("@file ").or_else(|| {
            let (key, value) = comment.split_once(':')?;
            (key.eq_ignore_ascii_case("file") || key.eq_ignore_ascii_case("filename"))
                .then_some(value)
        });
        if let Some(name) = file
            .and_then(|s| basename(s.trim()))
            .filter(|n| suffix.is_empty() || ext(n) == suffix)
        {
            out.push(Hypothesis::content_name(
                name,
                6,
                0.85,
                &format!("file header in {path}"),
            ));
        }
        if suffix == "py"
            && let Some((key, value)) = comment.split_once(':')
            && key.eq_ignore_ascii_case("module")
        {
            let module = value.trim();
            if module.len() <= 250
                && module.split('.').all(|part| {
                    let mut bytes = part.bytes();
                    bytes
                        .next()
                        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
                        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
                })
                && let Some(stem) = module.rsplit('.').next()
            {
                out.push(Hypothesis::content_name(
                    &format!("{stem}.py"),
                    6,
                    0.75,
                    &format!("module header in {path}"),
                ));
            }
        }
    }
}

fn declared(text: &str, suffix: &str, path: &str) -> Option<Hypothesis> {
    for line in text.lines().take(64).map(str::trim) {
        // Retain the previously supported filename comment outside the header.
        if let Some(comment) = line
            .strip_prefix("# filename:")
            .or_else(|| line.strip_prefix("% filename:"))
            && let Some(name) = basename(comment.trim()).filter(|n| ext(n) == suffix)
        {
            return Some(Hypothesis::content_name(name, 6, 0.75, path));
        }
        let id = match suffix {
            "py" => line
                .strip_prefix("def ")
                .and_then(|s| s.split_once('(').map(|p| p.0)),
            "m" => line.strip_prefix("function ").map(|s| {
                s.rsplit('=')
                    .next()
                    .unwrap_or(s)
                    .trim()
                    .split(['(', ' '])
                    .next()
                    .unwrap_or("")
            }),
            "R" => line.split_once("<- function").map(|p| p.0.trim()),
            _ => None,
        };
        if let Some(id) = id.filter(|s| {
            !s.is_empty()
                && s.len() < 200
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        }) {
            return Some(Hypothesis::new(&format!("{id}.{suffix}"), 6, 0.75, path));
        }
    }
    None
}

impl Recovery<'_> {
    /// Rank names and retain graph edges with the referring file as provenance.
    pub(crate) fn infer_names(&mut self, clues: &mut Clues, rows: &mut [Candidate]) -> Result<()> {
        let mut extensions: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut counts = BTreeMap::new();
        for c in rows.iter_mut() {
            if c.event.is_live() {
                continue;
            }
            *counts.entry(c.content_sha256.clone()).or_insert(0usize) += 1;
            let e = &mut c.event;
            let suffix = ext(&e.name);
            let h = &mut e.evidence.name_hypotheses;
            if e.name_evidence.is_empty() || e.evidence.engine != Engine::Journal {
                h.push(Hypothesis::new(&e.name, 7, 0.10, &e.path));
            }
            if e.evidence.git_oid.is_none() && e.status != "PARTIAL" {
                extensions
                    .entry(suffix.to_owned())
                    .or_default()
                    .insert(c.content_sha256.clone());
                if (interesting(&e.name)
                    || suffix == "txt"
                    || (e.evidence.engine == Engine::Journal && e.name_evidence.is_empty()))
                    && clues.reserve_trace(&e.name, e.size)
                    && let Some(data) =
                        optional_trace(sample(&mut self.0, &e.runs, e.size, false), || {
                            e.evidence.flags.push("UNREADABLE_NAME_TRACE".into());
                        })?
                {
                    clues.trace(&e.path, &data, e.size);
                    if let Ok(s) = std::str::from_utf8(&data) {
                        header_names(s, suffix, &e.path, h);
                        if let Some(declaration) = declared(s, suffix, &e.path)
                            && !h
                                .iter()
                                .any(|clue| clue.tier == 6 && clue.name == declaration.name)
                        {
                            h.push(declaration);
                        }
                    }
                }
                if let [variable] = e.evidence.variables.as_slice() {
                    let suggested = format!("{}.{}", variable, suffix);
                    if let Some(n) = basename(&suggested) {
                        h.push(Hypothesis::new(n, 6, 0.50, "variable declaration"));
                    }
                }
            }
        }
        let mut by_ext: BTreeMap<String, Vec<Hypothesis>> = BTreeMap::new();
        // Tuple order already ranks and deduplicates before the per-candidate cut.
        for (tier, name, source) in std::mem::take(&mut clues.references) {
            let h = Hypothesis {
                identifies_content: false,
                name,
                tier,
                weight: if tier == 4 { 0.75 } else { 0.65 },
                source,
            };
            by_ext.entry(ext(&h.name).to_string()).or_default().push(h);
        }
        for copies in clues.copies.values_mut() {
            rank(copies);
        }
        for c in rows {
            if c.event.is_live() {
                continue;
            }
            let e = &mut c.event;
            let suffix = ext(&e.name);
            let h = &mut e.evidence.name_hypotheses;
            if let Some(copies) = clues.copies.get(&c.content_sha256) {
                h.extend(copies.iter().take(MAX_HYPOTHESES).cloned());
            }
            if counts.get(&c.content_sha256).is_some_and(|n| *n > 1) {
                e.evidence.duplicate_group = Some(c.content_sha256.clone());
            }
            if let Some(refs) = by_ext.get(suffix) {
                let unique = extensions.get(suffix).is_some_and(|s| s.len() == 1);
                let declared: BTreeSet<_> = h
                    .iter()
                    .filter(|h| h.tier == 6)
                    .map(|h| h.name.clone())
                    .collect();
                if unique || !declared.is_empty() {
                    h.extend(
                        refs.iter()
                            .filter(|r| {
                                r.source != e.path && (unique || declared.contains(&r.name))
                            })
                            .take(MAX_HYPOTHESES)
                            .cloned(),
                    );
                }
            }
            let conflict =
                clues.directory_conflict(e, c.damaged_ranges.is_empty(), self.0.fs.block_size);
            let h = &mut e.evidence.name_hypotheses;
            rank(h);
            if (e.evidence.engine != Engine::Journal || e.name_evidence.is_empty())
                && !conflict
                && let Some(best) = preferred(h)
                && h.iter().take(MAX_HYPOTHESES).any(|clue| clue.name == best)
                && let Some(first) = e.runs.first()
            {
                e.evidence.name_status = NameStatus::Estimated;
                e.name = best.to_owned();
                e.path = format!("/recovered/block-{}/{}", first.physical, e.name);
            }
            h.truncate(MAX_HYPOTHESES);
        }
        Ok(())
    }
}

fn rank(h: &mut Vec<Hypothesis>) {
    h.sort_by(|a, b| {
        a.tier
            .cmp(&b.tier)
            .then_with(|| b.weight.total_cmp(&a.weight))
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.source.cmp(&b.source))
    });
    h.dedup();
}

pub(super) fn optional_trace<T>(result: Result<T>, warn: impl FnOnce()) -> Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(Error::Invalid(_)) => {
            warn();
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// Compare independent evidence tiers in priority order, keeping equally supported names ambiguous.
fn preferred(hypotheses: &[Hypothesis]) -> Option<&str> {
    let mut ranks = BTreeMap::<&str, [u8; 6]>::new();
    for h in hypotheses {
        if (1..=6).contains(&h.tier) {
            let slot = &mut ranks.entry(&h.name).or_default()[usize::from(h.tier - 1)];
            *slot = (*slot).max((h.weight * 100.0).round() as u8);
        }
    }
    let best = ranks.values().max()?;
    let mut winners = ranks.iter().filter(|(_, rank)| *rank == best);
    let (name, _) = winners.next()?;
    winners.next().is_none().then_some(*name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn optional_trace_limits_bound_attempts_bytes_and_stored_names() {
        let mut small = Clues::default();
        for i in 0..MAX_TRACE_FILES {
            assert!(small.reserve_trace("trace.m", 1), "{i}");
        }
        assert!(!small.reserve_trace("trace.m", 1));
        let mut large = Clues::default();
        for _ in 0..MAX_TRACE_BYTES / 65536 {
            assert!(large.reserve_trace("trace.m", 65536));
        }
        assert!(!large.reserve_trace("trace.m", 1));
        for i in 0..=MAX_CLUES {
            small.add_directory_entry(i as u32, None, "file.m".into(), "directory slack");
            small.trace(&format!("/{i}.asv"), b"x", 1);
        }
        assert_eq!(small.directory_entries.len(), MAX_CLUES);
        assert_eq!(
            small.copies.values().map(Vec::len).sum::<usize>(),
            MAX_CLUES
        );
    }

    #[test]
    fn empty_extensions_are_rejected() {
        assert_eq!(basename("dir/foo."), None);
        assert_eq!(basename("a.."), None);
        assert_eq!(basename("dir/a.m"), Some("a.m"));
    }

    #[test]
    fn inferred_extensions_do_not_verify_journal_bytes_and_bad_samples_are_local() {
        let tmp = tempfile::tempdir().unwrap();
        let image = tmp.path().join("source.img");
        assert!(
            std::process::Command::new("zstd")
                .args(["-qd", "tests/fixtures/images/F1/deleted.img.zst", "-o"])
                .arg(&image)
                .status()
                .unwrap()
                .success()
        );
        let mut reader =
            crate::safety::reader::BlockReader::open(&image, &image.metadata().unwrap()).unwrap();
        let fs = super::super::superblock::Superblock::read(&mut reader).unwrap();
        let mut history =
            super::super::history::read(&mut reader, &fs, &crate::progress::Progress::new(false))
                .unwrap();
        let mut event = history
            .events
            .drain(..)
            .find(|e| e.name.ends_with(".py"))
            .unwrap();
        let mut recovery = Recovery::new(&mut reader, &fs, &history.journal).unwrap();
        let stream = |r: &mut Recovery<'_>, e| r.stream(e, &mut std::io::sink()).unwrap();
        assert_eq!(
            stream(&mut recovery, event.clone()).event.status,
            "VERIFIED"
        );
        let ino = event.ino.unwrap();
        event.name_evidence.clear();
        event.evidence.name_hypotheses.clear();
        event.name = "unknown".into();
        let mut clues = Clues::default();
        clues.add_directory_entry(ino, None, "stale.py".into(), "directory slack");
        clues.add_directory_entry(
            ino,
            event.generation,
            "restored.py".into(),
            "same-generation live entry",
        );
        let mut rows = [stream(&mut recovery, event)];
        recovery.infer_names(&mut clues, &mut rows).unwrap();
        let renamed = &rows[0].event;
        assert_eq!(renamed.name, "restored.py");
        assert_eq!(renamed.status, "UNVERIFIED");
        assert_eq!(
            stream(&mut recovery, renamed.clone()).event.status,
            renamed.status
        );
        rows[0].event.runs[0].physical = fs.block_count;
        let mut clues = Clues::default();
        for i in 0..MAX_REFERENCES {
            clues.reference(&format!("low{i}.py"), 5, "/driver.sh");
        }
        clues.reference("strong.py", 4, "bytecode at block 2");
        recovery.infer_names(&mut clues, &mut rows).unwrap();
        assert!(
            rows[0]
                .event
                .evidence
                .flags
                .iter()
                .any(|f| f == "UNREADABLE_NAME_TRACE")
        );
        let hypotheses = &rows[0].event.evidence.name_hypotheses;
        assert_eq!(hypotheses.len(), MAX_HYPOTHESES);
        assert!(hypotheses.iter().any(|h| h.name == "strong.py"));
    }
}
