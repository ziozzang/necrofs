//! Scan results arranged for browsing. Rows keep their index, so marks survive every view.
use super::{lang::Lang, link::everything, text};
use crate::{
    catalog,
    cli::{Predicate, Scan},
    fs_ext::{
        history::{Engine, History},
        recovery::Candidate,
    },
};
use std::{
    cmp::Ordering,
    collections::{BTreeMap, HashMap},
    path::Path,
    sync::Arc,
};

pub(super) const KINDS: [&str; 3] = ["LIVE", "DELETED", "PREV_VERSION"];
pub(super) const STATES: [&str; 5] = [
    "LIVE",
    "VERIFIED",
    "PARTIAL",
    "UNVERIFIED",
    "TRIMMED_SUSPECT",
];
pub(super) const ENGINES: [Engine; 9] = [
    Engine::Journal,
    Engine::Orphan,
    Engine::Carve,
    Engine::Auxiliary,
    Engine::Directory,
    Engine::Snapshot,
    Engine::Checkpoint,
    Engine::Mft,
    Engine::Live,
];

/// Forensic flags the scan may set on a file, with the short badge shown in the list.
pub(super) const FLAGS: [(&str, &str); 4] = [
    (crate::forensics::FLAG_HASHSET_MATCH, "HASH"),
    (crate::forensics::FLAG_HIGH_ENTROPY_MISMATCH, "ENT!"),
    (crate::forensics::FLAG_EXT_MIME_MISMATCH, "MIME!"),
    (crate::forensics::FLAG_TIMESTOMP_SUSPECT, "STOMP"),
];

/// Badges of the flags a file carries, in the order of `FLAGS`.
pub(super) fn badges(c: &Candidate) -> Vec<&'static str> {
    FLAGS
        .iter()
        .filter(|(flag, _)| has_flag(c, flag))
        .map(|(_, badge)| *badge)
        .collect()
}

/// Whether the file carries a flag, decided by the filter predicate of the command line.
pub(super) fn has_flag(c: &Candidate, flag: &str) -> bool {
    crate::forensics::matches_predicate(&Predicate::Flag(flag.to_owned()), c)
}

/// The file's own dates, in the order created, modified, changed, accessed.
pub(super) const MACB: usize = 4;

/// One committed or damaged journal transaction, without its block contents.
pub(super) struct Transaction {
    pub seq: u32,
    pub block: u32,
    pub time: Option<u64>,
    pub committed: bool,
    pub copies: usize,
    pub bad_copies: usize,
}

/// One recorded copy of an inode.
pub(super) struct Version {
    pub seq: u32,
    pub generation: u32,
    pub size: u64,
    pub mtime: i64,
    pub links: u16,
    pub dtime: u32,
    pub checksum: Option<bool>,
    pub trusted: bool,
}

/// One directory entry that named an inode.
pub(super) struct Entry {
    pub seq: u32,
    pub directory: u32,
    pub name: String,
    pub checksum: Option<bool>,
}

/// Journal evidence about the files on screen.
#[derive(Default)]
pub(super) struct Trace {
    pub transactions: Vec<Transaction>,
    pub versions: BTreeMap<u32, Vec<Version>>,
    pub names: BTreeMap<u32, Vec<Entry>>,
}

impl Trace {
    /// Keep records of regular files. Block copies, which can be large, are left behind.
    pub(super) fn collect(h: &History) -> Self {
        let mut trace = Self::default();
        for t in &h.journal.transactions {
            trace.transactions.push(Transaction {
                seq: t.seq,
                block: t.first_jblk,
                time: t.commit_time,
                committed: t.committed,
                copies: t.copies.len(),
                bad_copies: t.copies.iter().filter(|c| c.csum_ok == Some(false)).count(),
            });
        }
        for v in h.versions.iter().filter(|v| v.mode & 0xf000 == 0x8000) {
            trace.versions.entry(v.ino).or_default().push(Version {
                seq: v.seq,
                generation: v.generation,
                size: v.size,
                mtime: v.mtime,
                links: v.links,
                dtime: v.dtime,
                checksum: v.csum_ok,
                trusted: v.trusted,
            });
        }
        for n in &h.names {
            if trace.versions.contains_key(&n.ino) {
                trace.names.entry(n.ino).or_default().push(Entry {
                    seq: n.seq,
                    directory: n.dir_ino,
                    name: text::name(&n.name),
                    checksum: n.csum_ok,
                });
            }
        }
        trace
    }
    pub(super) fn transaction(&self, seq: u32) -> Option<&Transaction> {
        self.transactions.iter().rev().find(|t| t.seq == seq)
    }
}

pub(super) struct Folder {
    pub name: String,
    pub parent: usize,
    folders: Vec<usize>,
    files: Vec<usize>,
    /// Totals of everything below, under the current filter.
    pub count: usize,
    pub bytes: u64,
    pub marked: usize,
}

/// A quick look has no source digest and no catalog, so it cannot start a recovery.
/// A targeted scan skips whole-disk hashing and carving, and extracts matching files directly.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Depth {
    Quick,
    Full,
    Targeted,
}

pub(super) struct Findings {
    pub depth: Depth,
    /// Patterns used when `depth == Depth::Targeted`.
    pub only: Vec<String>,
    /// Shared with background jobs that read or export these files.
    pub rows: Arc<Vec<Candidate>>,
    pub warnings: Vec<String>,
    pub trace: Trace,
    /// The scan went on from an interrupted one.
    pub resumed: bool,
    /// Options at which the free-space search stopped.
    pub limits: Vec<String>,
    pub names: Vec<String>,
    pub folders: Vec<Folder>,
    folder_of: Vec<usize>,
    rank: Vec<u32>,
    time_rank: Vec<u32>,
}

/// Seconds shown and filtered as the deletion time. The same choice as the engine's own filter.
pub(super) fn deleted(c: &Candidate) -> Option<i64> {
    c.event
        .deleted_at
        .map(i64::from)
        .or_else(|| c.event.commit_time.and_then(|t| i64::try_from(t).ok()))
}

impl Findings {
    /// Build the folder tree and sort orders. Runs on the worker thread because it can be large.
    pub(super) fn new(
        depth: Depth,
        rows: Vec<Candidate>,
        warnings: Vec<String>,
        trace: Trace,
    ) -> Self {
        let root = Folder {
            name: String::new(),
            parent: 0,
            folders: Vec::new(),
            files: Vec::new(),
            count: 0,
            bytes: 0,
            marked: 0,
        };
        let mut folders = vec![root];
        let mut known = HashMap::<(usize, &str), usize>::new();
        let mut names = Vec::with_capacity(rows.len());
        let mut folder_of = Vec::with_capacity(rows.len());
        for (index, c) in rows.iter().enumerate() {
            let mut parts = c.event.path.split('/').filter(|p| !p.is_empty()).peekable();
            let mut at = 0;
            let mut last = "";
            while let Some(part) = parts.next() {
                if parts.peek().is_none() {
                    last = part;
                    break;
                }
                at = *known.entry((at, part)).or_insert_with(|| {
                    folders.push(Folder {
                        name: text::name(part),
                        parent: at,
                        folders: Vec::new(),
                        files: Vec::new(),
                        count: 0,
                        bytes: 0,
                        marked: 0,
                    });
                    let new = folders.len() - 1;
                    folders[at].folders.push(new);
                    new
                });
            }
            names.push(text::name(last));
            folders[at].files.push(index);
            folder_of.push(at);
        }
        let mut order: Vec<usize> = (0..rows.len()).collect();
        order.sort_by(|&a, &b| rows[a].event.path.cmp(&rows[b].event.path).then(a.cmp(&b)));
        let rank = ranks(&order);
        // The order of the timeline command: journal transaction, then inode.
        let position: HashMap<u32, usize> = trace
            .transactions
            .iter()
            .enumerate()
            .map(|(i, t)| (t.seq, i))
            .collect();
        let key = |i: usize| {
            let e = &rows[i].event;
            let at = e.deleted_seq.and_then(|s| position.get(&s)).copied();
            (
                at.is_none(),
                at,
                deleted(&rows[i]).is_none(),
                deleted(&rows[i]),
                e.ino,
                rank[i],
            )
        };
        order.sort_by_key(|&i| key(i));
        let time_rank = ranks(&order);
        let mut found = Self {
            depth,
            only: Vec::new(),
            resumed: false,
            limits: Vec::new(),
            warnings,
            trace,
            names,
            folders,
            folder_of,
            rank,
            time_rank,
            rows: Arc::new(rows),
        };
        for i in 0..found.folders.len() {
            let mut below = std::mem::take(&mut found.folders[i].folders);
            below.sort_by(|&a, &b| found.folders[a].name.cmp(&found.folders[b].name));
            found.folders[i].folders = below;
        }
        found
    }

    pub(super) fn empty(depth: Depth, only: Vec<String>) -> Self {
        let mut found = Self::new(depth, Vec::new(), Vec::new(), Trace::default());
        found.only = only;
        found
    }

    /// Append a live-streamed batch of candidates while keeping existing row indices,
    /// folder IDs, selection marks, active filter, and sort order intact.
    pub(super) fn append_batch(&mut self, batch: Vec<Candidate>, list: &mut Listing) {
        if batch.is_empty() {
            return;
        }
        let added = batch.len();
        let rows = Arc::make_mut(&mut self.rows);
        rows.reserve(added);
        self.names.reserve(added);
        self.folder_of.reserve(added);
        let mut dirty_parents = std::collections::BTreeSet::new();
        for c in batch {
            let index = rows.len();
            let path = c.event.path.clone();
            let mut parts = path.split('/').filter(|p| !p.is_empty()).peekable();
            let mut at = 0usize;
            let mut last = "";
            while let Some(part) = parts.next() {
                if parts.peek().is_none() {
                    last = part;
                    break;
                }
                let shown = text::name(part);
                let existing = self.folders[at]
                    .folders
                    .iter()
                    .copied()
                    .find(|&id| self.folders[id].name == shown);
                at = match existing {
                    Some(id) => id,
                    None => {
                        let new = self.folders.len();
                        self.folders.push(Folder {
                            name: shown,
                            parent: at,
                            folders: Vec::new(),
                            files: Vec::new(),
                            count: 0,
                            bytes: 0,
                            marked: 0,
                        });
                        self.folders[at].folders.push(new);
                        dirty_parents.insert(at);
                        new
                    }
                };
            }
            self.names.push(text::name(last));
            self.folder_of.push(at);
            self.folders[at].files.push(index);
            rows.push(c);
        }
        for parent in dirty_parents {
            let mut below = std::mem::take(&mut self.folders[parent].folders);
            below.sort_by(|&a, &b| self.folders[a].name.cmp(&self.folders[b].name));
            self.folders[parent].folders = below;
        }
        let mut order: Vec<usize> = (0..rows.len()).collect();
        order.sort_by(|&a, &b| rows[a].event.path.cmp(&rows[b].event.path).then(a.cmp(&b)));
        self.rank = ranks(&order);
        let position: HashMap<u32, usize> = self
            .trace
            .transactions
            .iter()
            .enumerate()
            .map(|(i, t)| (t.seq, i))
            .collect();
        let key = |i: usize| {
            let e = &rows[i].event;
            let at = e.deleted_seq.and_then(|s| position.get(&s)).copied();
            (
                at.is_none(),
                at,
                deleted(&rows[i]).is_none(),
                deleted(&rows[i]),
                e.ino,
                self.rank[i],
            )
        };
        order.sort_by_key(|&i| key(i));
        self.time_rank = ranks(&order);
        list.marks.resize(rows.len(), false);
        list.refilter(self);
    }

    pub(super) fn folder_of(&self, row: usize) -> usize {
        self.folder_of.get(row).copied().unwrap_or(0)
    }

    pub(super) fn folder_path(&self, mut at: usize) -> String {
        let mut parts = Vec::new();
        while at != 0 {
            parts.push(self.folders[at].name.as_str());
            at = self.folders[at].parent;
        }
        parts.reverse();
        format!("/{}", parts.join("/"))
    }

    pub(super) fn path(&self, row: usize) -> String {
        let folder = self.folder_path(self.folder_of(row));
        format!("{}/{}", folder.trim_end_matches('/'), self.names[row])
    }

    pub(super) fn in_path_order(&self) -> Vec<usize> {
        let mut order: Vec<usize> = (0..self.rows.len()).collect();
        order.sort_by_key(|&i| self.rank[i]);
        order
    }

    /// Other recorded contents of the same inode number or the same path.
    pub(super) fn relatives(&self, row: usize) -> Vec<usize> {
        let e = &self.rows[row].event;
        (0..self.rows.len())
            .filter(|&i| {
                let other = &self.rows[i].event;
                i != row && (e.ino.is_some() && other.ino == e.ino || other.path == e.path)
            })
            .collect()
    }
}

fn ranks(order: &[usize]) -> Vec<u32> {
    let mut rank = vec![0; order.len()];
    for (at, &row) in order.iter().enumerate() {
        rank[row] = at as u32;
    }
    rank
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum SortKey {
    Name,
    Size,
    Deleted,
    State,
}

#[derive(Clone, PartialEq, Debug)]
pub(super) struct Filter {
    pub after: Option<i64>,
    pub before: Option<i64>,
    pub uid: Option<u32>,
    pub name: String,
    pub kinds: [bool; 3],
    pub states: [bool; 5],
    pub engines: [bool; 9],
    /// Flags every shown file must carry. None ticked means no condition.
    pub flags: [bool; 4],
    /// From and before for created, modified, changed and accessed.
    pub macb: [(Option<i64>, Option<i64>); MACB],
}

impl Default for Filter {
    fn default() -> Self {
        Self {
            after: None,
            before: None,
            uid: None,
            name: String::new(),
            kinds: [true; 3],
            states: [true; 5],
            engines: [true; 9],
            flags: [false; 4],
            macb: [(None, None); MACB],
        }
    }
}

impl Filter {
    pub(super) fn active(&self) -> bool {
        *self != Self::default()
    }
    /// The command line's predicates for the file's own dates.
    fn dates(&self) -> Vec<Predicate> {
        type Pair = (fn(i64) -> Predicate, fn(i64) -> Predicate);
        let pairs: [Pair; MACB] = [
            (Predicate::CreatedAfter, Predicate::CreatedBefore),
            (Predicate::MtimeAfter, Predicate::MtimeBefore),
            (Predicate::CtimeAfter, Predicate::CtimeBefore),
            (Predicate::AtimeAfter, Predicate::AtimeBefore),
        ];
        let mut out = Vec::new();
        for ((from, before), (after, until)) in self.macb.iter().zip(pairs) {
            out.extend(from.map(after));
            out.extend(before.map(until));
        }
        out
    }
    /// Time and owner use the engine's own predicate. Several kinds, states or engines may be accepted.
    fn accepts(&self, engine: &Scan, c: &Candidate, name: &str) -> bool {
        catalog::selected(engine, c)
            && KINDS
                .iter()
                .zip(self.kinds)
                .any(|(k, on)| on && *k == c.event.kind)
            && STATES
                .iter()
                .zip(self.states)
                .any(|(s, on)| on && *s == c.event.status)
            && ENGINES
                .iter()
                .zip(self.engines)
                .any(|(e, on)| on && *e == c.event.evidence.engine)
            && FLAGS
                .iter()
                .zip(self.flags)
                .all(|((flag, _), on)| !on || has_flag(c, flag))
            && (self.name.is_empty() || found_in(&self.name, name))
    }
}

/// A pattern with * or ? must match the whole name. Other text may appear anywhere in it.
pub(super) fn found_in(pattern: &str, name: &str) -> bool {
    if pattern.contains(['*', '?']) {
        text::matches(pattern, name)
    } else {
        name.to_lowercase().contains(&pattern.to_lowercase())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Item {
    Up,
    Folder(usize),
    File(usize),
    /// Heading of a deletion transaction in the time view, with its first file and file count.
    Moment(usize, usize),
}

/// What the left panel lists and which files are marked.
pub(super) struct Listing {
    pub filter: Filter,
    pub sort: SortKey,
    pub descending: bool,
    pub newest_first: bool,
    pub flat: bool,
    pub folder: usize,
    pub items: Vec<Item>,
    pub times: Vec<Item>,
    accepted: Vec<bool>,
    pub accepted_count: usize,
    marks: Vec<bool>,
    pub marked: usize,
    pub marked_bytes: u64,
}

impl Listing {
    pub(super) fn new(found: &mut Findings) -> Self {
        let mut list = Self {
            filter: Filter::default(),
            sort: SortKey::Name,
            descending: false,
            newest_first: false,
            flat: false,
            folder: 0,
            items: Vec::new(),
            times: Vec::new(),
            accepted: Vec::new(),
            accepted_count: 0,
            marks: vec![false; found.rows.len()],
            marked: 0,
            marked_bytes: 0,
        };
        list.refilter(found);
        list
    }

    pub(super) fn is_marked(&self, row: usize) -> bool {
        self.marks.get(row).copied().unwrap_or(false)
    }

    pub(super) fn accepts(&self, row: usize) -> bool {
        self.accepted.get(row).copied().unwrap_or(false)
    }

    pub(super) fn marked_rows(&self) -> Vec<usize> {
        (0..self.marks.len()).filter(|&i| self.marks[i]).collect()
    }

    /// Apply the filter, then rebuild folder totals and both lists.
    pub(super) fn refilter(&mut self, found: &mut Findings) {
        let mut engine = everything(Path::new(""), None, Path::new(""));
        engine.uid = self.filter.uid;
        engine
            .predicates
            .extend(self.filter.after.map(Predicate::After));
        engine
            .predicates
            .extend(self.filter.before.map(Predicate::Before));
        engine.predicates.extend(self.filter.dates());
        self.accepted = found
            .rows
            .iter()
            .zip(&found.names)
            .map(|(c, name)| self.filter.accepts(&engine, c, name))
            .collect();
        self.accepted_count = self.accepted.iter().filter(|a| **a).count();
        for f in &mut found.folders {
            (f.count, f.bytes, f.marked) = (0, 0, 0);
        }
        for row in 0..found.rows.len() {
            if self.accepted[row] {
                let f = &mut found.folders[found.folder_of[row]];
                f.count += 1;
                f.bytes = f.bytes.saturating_add(found.rows[row].event.size);
                f.marked += usize::from(self.marks[row]);
            }
        }
        // A folder is always created after its parent.
        for i in (1..found.folders.len()).rev() {
            let (count, bytes, marked) = (
                found.folders[i].count,
                found.folders[i].bytes,
                found.folders[i].marked,
            );
            let parent = found.folders[i].parent.min(i - 1);
            let parent = &mut found.folders[parent];
            parent.count += count;
            parent.bytes = parent.bytes.saturating_add(bytes);
            parent.marked += marked;
        }
        self.arrange(found);
        self.arrange_times(found);
    }

    fn compare(&self, found: &Findings, a: usize, b: usize) -> Ordering {
        let (x, y) = (&found.rows[a].event, &found.rows[b].event);
        let state = |s: &str| STATES.iter().position(|k| *k == s);
        let order = match self.sort {
            SortKey::Name if self.flat => Ordering::Equal,
            SortKey::Name => found.names[a].cmp(&found.names[b]),
            SortKey::Size => x.size.cmp(&y.size),
            SortKey::Deleted => deleted(&found.rows[a]).cmp(&deleted(&found.rows[b])),
            SortKey::State => state(&x.status).cmp(&state(&y.status)),
        }
        .then(found.rank[a].cmp(&found.rank[b]));
        if self.descending {
            order.reverse()
        } else {
            order
        }
    }

    /// Rebuild the file list after changing folder, sort order or shape.
    pub(super) fn arrange(&mut self, found: &Findings) {
        let mut files: Vec<usize>;
        let mut items = Vec::new();
        if self.flat {
            files = (0..found.rows.len())
                .filter(|&i| self.accepted[i])
                .collect();
        } else {
            let folder = &found.folders[self.folder];
            if self.folder != 0 {
                items.push(Item::Up);
            }
            items.extend(
                folder
                    .folders
                    .iter()
                    .filter(|&&f| found.folders[f].count > 0)
                    .map(|&f| Item::Folder(f)),
            );
            files = folder
                .files
                .iter()
                .copied()
                .filter(|&i| self.accepted[i])
                .collect();
        }
        files.sort_by(|&a, &b| self.compare(found, a, b));
        items.extend(files.into_iter().map(Item::File));
        self.items = items;
    }

    pub(super) fn arrange_times(&mut self, found: &Findings) {
        let mut order: Vec<usize> = (0..found.rows.len())
            .filter(|&i| self.accepted[i] && !found.rows[i].event.is_live())
            .collect();
        order.sort_by_key(|&i| found.time_rank[i]);
        let moment = |i: usize| {
            let e = &found.rows[i].event;
            (
                e.deleted_seq,
                e.deleted_seq
                    .is_none()
                    .then(|| deleted(&found.rows[i]))
                    .flatten(),
            )
        };
        let mut groups: Vec<&[usize]> = order.chunk_by(|&a, &b| moment(a) == moment(b)).collect();
        if self.newest_first {
            // Files without a time stay at the end.
            let known = groups.partition_point(|g| moment(g[0]) != (None, None));
            groups[..known].reverse();
        }
        self.times = Vec::with_capacity(order.len() + groups.len());
        for group in groups {
            self.times.push(Item::Moment(group[0], group.len()));
            self.times.extend(group.iter().map(|&i| Item::File(i)));
        }
    }

    /// Mark or unmark one file and keep the totals of its folders current.
    pub(super) fn mark(&mut self, found: &mut Findings, row: usize, on: bool) {
        if self.is_marked(row) == on || row >= self.marks.len() {
            return;
        }
        self.marks[row] = on;
        let size = found.rows[row].event.size;
        if on {
            self.marked += 1;
            self.marked_bytes = self.marked_bytes.saturating_add(size);
        } else {
            self.marked -= 1;
            self.marked_bytes = self.marked_bytes.saturating_sub(size);
        }
        if self.accepts(row) {
            let mut at = found.folder_of(row);
            loop {
                let f = &mut found.folders[at];
                if on {
                    f.marked += 1;
                } else {
                    f.marked = f.marked.saturating_sub(1);
                }
                if at == 0 {
                    break;
                }
                at = f.parent;
            }
        }
    }

    /// Files an item stands for: itself, or everything visible below a folder.
    pub(super) fn covered(&self, found: &Findings, item: Item) -> Vec<usize> {
        match item {
            Item::Up => Vec::new(),
            Item::File(row) => vec![row],
            Item::Folder(top) => {
                let mut out = Vec::new();
                let mut pending = vec![top];
                while let Some(at) = pending.pop() {
                    let f = &found.folders[at];
                    out.extend(f.files.iter().copied().filter(|&i| self.accepts(i)));
                    pending.extend(&f.folders);
                }
                out
            }
            Item::Moment(first, count) => self
                .times
                .iter()
                .skip_while(|i| **i != Item::File(first))
                .take(count)
                .filter_map(|i| match i {
                    Item::File(row) => Some(*row),
                    _ => None,
                })
                .collect(),
        }
    }

    pub(super) fn clear_marks(&mut self, found: &mut Findings) {
        self.marks.fill(false);
        (self.marked, self.marked_bytes) = (0, 0);
        for f in &mut found.folders {
            f.marked = 0;
        }
    }
}

/// Identity used to carry marks from a quick look to the full scan.
pub(super) type Carried = (Option<u32>, Option<u32>, String);

pub(super) fn carried(c: &Candidate) -> Carried {
    (c.event.ino, c.event.generation, c.event.path.clone())
}

/// Byte ranges filled with zeros because no written block backs them.
pub(super) fn holes(c: &Candidate, block_size: u64) -> Vec<[u64; 2]> {
    let mut out: Vec<[u64; 2]> = Vec::new();
    if c.event.evidence.git_oid.is_some() || block_size == 0 {
        return out;
    }
    let mut at = 0;
    let end = c.event.size;
    let mut add = |from: u64, to: u64| {
        let (from, to) = (from.min(end), to.min(end));
        if from >= to {
            return;
        }
        match out.last_mut() {
            Some(last) if last[1] == from => last[1] = to,
            _ => out.push([from, to]),
        }
    };
    for r in &c.event.runs {
        let from = r.logical.saturating_mul(block_size);
        let to = from.saturating_add(r.length.saturating_mul(block_size));
        add(at, from);
        if r.unwritten {
            add(from, to);
        }
        at = to;
    }
    add(at, end);
    out
}

pub(super) fn bytes_in(ranges: &[[u64; 2]]) -> u64 {
    ranges
        .iter()
        .map(|r| r[1].saturating_sub(r[0]))
        .fold(0, u64::saturating_add)
}

/// Count results by what the engine confirmed in the manifest, not by what was requested.
#[derive(Default, Debug, PartialEq, Eq, Clone)]
pub(super) struct Tally {
    pub live: usize,
    pub verified: usize,
    pub partial: usize,
    pub unverified: usize,
    pub zeros: usize,
    pub deleted_kind: usize,
    pub prev_kind: usize,
}

impl Tally {
    pub(super) fn of_manifest(manifest: &serde_json::Value) -> Self {
        let mut t = Self::default();
        for row in manifest["files"].as_array().into_iter().flatten() {
            match row["kind"].as_str() {
                Some("LIVE") => {}
                Some("PREV_VERSION") => t.prev_kind += 1,
                _ => t.deleted_kind += 1,
            }
            match row["status"].as_str() {
                Some("LIVE") if row["ok"] == true => t.live += 1,
                Some("VERIFIED") if row["ok"] == true => t.verified += 1,
                Some("PARTIAL") => t.partial += 1,
                Some("TRIMMED_SUSPECT") => t.zeros += 1,
                _ => t.unverified += 1,
            }
        }
        t
    }
    pub(super) fn of_rows<'a>(rows: impl Iterator<Item = &'a Candidate>) -> Self {
        let mut t = Self::default();
        for c in rows {
            match c.event.kind.as_str() {
                "LIVE" => {}
                "PREV_VERSION" => t.prev_kind += 1,
                _ => t.deleted_kind += 1,
            }
            match c.event.status.as_str() {
                "LIVE" => t.live += 1,
                "VERIFIED" => t.verified += 1,
                "PARTIAL" => t.partial += 1,
                "TRIMMED_SUSPECT" => t.zeros += 1,
                _ => t.unverified += 1,
            }
        }
        t
    }
    pub(super) fn total(&self) -> usize {
        self.live + self.verified + self.partial + self.unverified + self.zeros
    }
    pub(super) fn intact(&self) -> usize {
        self.live + self.verified
    }
    /// Live vs deleted breakdown for status bar, scan summary and F5 dialog.
    pub(super) fn kind_counts(&self) -> (usize, usize, usize) {
        let total = self.total();
        let deleted = self.deleted_kind;
        let prev = self.prev_kind;
        let live = total.saturating_sub(deleted + prev);
        (live, deleted, prev)
    }
    pub(super) fn kind_line(&self, l: Lang) -> String {
        let (live, deleted, prev) = self.kind_counts();
        let mut parts = vec![
            format!("{} {live}", l.t("live")),
            format!("{} {deleted}", l.t("deleted")),
        ];
        if prev > 0 {
            parts.push(format!("{} {prev}", l.t("prev")));
        }
        parts.join(", ")
    }
    /// "검증됨 3 · 일부 1": zero counts are left out except for the verified ones.
    pub(super) fn line(&self, l: Lang) -> String {
        let mut parts = Vec::new();
        if self.live > 0 {
            parts.push(format!("{} {}", l.t("ok"), self.live));
        }
        if self.verified > 0 || self.live == 0 {
            parts.push(format!("{} {}", l.t("verified"), self.verified));
        }
        for (n, label) in [
            (self.partial, l.t("partial")),
            (self.unverified, l.t("unverified")),
            (self.zeros, l.t("zeros only")),
        ] {
            if n > 0 {
                parts.push(format!("{label} {n}"));
            }
        }
        parts.join(" · ")
    }
}
