//! Background work for the screen: threads, their answers and the wording of failures.
use super::{
    lang::Lang,
    link::{self, DiskRow, Match, Opened, Origin, Region, Seen},
    model::{Depth, Findings, holes},
};
use crate::{
    cli,
    error::{Error, Result},
    fs_ext::recovery::Candidate,
    progress::{Monitor, Progress},
};
use std::{
    collections::BTreeMap,
    io::{self, Write},
    panic::{AssertUnwindSafe, catch_unwind},
    path::{Path, PathBuf},
    sync::{
        Arc,
        mpsc::{Receiver, Sender, channel},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

/// An engine refusal or failure, kept with its original wording.
#[derive(Clone, Debug)]
pub(super) struct Trouble {
    key: &'static str,
    pub detail: String,
}

impl From<Error> for Trouble {
    fn from(e: Error) -> Self {
        let key = match &e {
            Error::Io(e) if e.kind() == io::ErrorKind::PermissionDenied => "PERMISSION",
            Error::Io(e) if e.kind() == io::ErrorKind::NotFound => "MISSING",
            Error::Invalid(s) if s.starts_with("missing Ext signature") => "NOT_EXT",
            Error::Invalid(s) if s.starts_with("catalog") || s.contains("catalog version") => {
                "CATALOG"
            }
            e => e.key(),
        };
        Self {
            key,
            detail: super::text::show(e.to_string().as_bytes()),
        }
    }
}

impl Trouble {
    pub(super) fn needs_permission(&self) -> bool {
        self.key == "PERMISSION"
    }

    /// The disk went away while it was being read.
    pub(super) fn gone(&self) -> bool {
        self.key == "SOURCE_GONE"
    }

    pub(super) fn in_use(&self) -> bool {
        self.key == "LIVE_SOURCE"
    }

    fn crash(detail: String) -> Self {
        Self {
            key: "CRASH",
            detail: super::text::show(detail.as_bytes()),
        }
    }

    /// What happened, and what the user can do about it.
    pub(super) fn explain(&self, l: Lang) -> (&'static str, &'static str) {
        match self.key {
            "LIVE_SOURCE" => (
                l.t("This disk is in use, so it cannot be chosen."),
                l.t("Unmount it, then choose it again. Scanning never needs a mount.",
                ),
            ),
            "NOT_EXT" => (
                l.t("There is no Ext3/Ext4 filesystem here."),
                l.t("Choose a range marked ext3 or ext4 on the right.",
                ),
            ),
            "PERMISSION" => (
                l.t("You do not have permission to read this."),
                l.t("Reading a disk directly needs administrator permission.",
                ),
            ),
            "MISSING" => (
                l.t("That path was not found."),
                l.t("Check whether the device was removed, then refresh the list."),
            ),
            "CATALOG" => (
                l.t("The scan catalog cannot be used."),
                l.t("It may belong to another source. Enter a new file name. The existing file was not changed.",
                ),
            ),
            "UNSAFE_OUTPUT" => (
                l.t("That destination was refused. It overlaps the source, is already in use, or lacks space."),
                l.t("Choose a new or empty folder on a different disk from the source.",
                ),
            ),
            "RESOURCE_LIMIT" => (
                l.t("The scan reached a resource limit."),
                l.t("Keep the source unchanged and report the message below."),
            ),
            "CRASH" => (
                l.t("The job stopped on a program error. Do not use its result."),
                l.t("Report the message below."),
            ),
            "IO_ERROR" => (
                l.t("Reading or writing failed."),
                l.t("Check the disk connection and free space."),
            ),
            _ => (
                l.t("The source or the result failed a check."),
                l.t("Keep the source unchanged and review the message below."),
            ),
        }
    }
}

/// A disk or image opened read-only, with the ranges found in its own bytes.
pub(super) struct Disk {
    pub path: PathBuf,
    pub size: u64,
    pub regions: Vec<Region>,
    /// Why a range cannot be chosen, in the same order.
    pub refused: Vec<Option<Trouble>>,
    /// What the parser noticed about the tables, one line each.
    pub notes: Vec<String>,
    /// The whole disk was searched for unlisted filesystems.
    pub deep: bool,
}

impl Disk {
    /// Only the beginning was searched for filesystems, so others may be missing.
    pub(super) fn partly_searched(&self) -> bool {
        self.notes.iter().any(|n| n.starts_with("SEARCH_LIMITED"))
    }
}

/// What every later step reads: a disk or image and one byte range in it.
#[derive(Clone)]
pub(super) struct Target {
    pub path: PathBuf,
    pub region: Region,
}

impl Target {
    pub(super) fn range(&self) -> Option<(u64, u64)> {
        (self.region.origin != Origin::Whole).then_some((self.region.start, self.region.len))
    }
}

/// A target that passed the engine's checks.
pub(super) struct Probe {
    pub target: Target,
    pub seen: Seen,
    pub opened: Opened,
}

/// Part of a recovered file as the engine would write it.
pub(super) struct Slice {
    pub row: usize,
    pub start: u64,
    pub bytes: Vec<u8>,
    pub size: u64,
    pub damaged: Vec<[u64; 2]>,
    pub holes: Vec<[u64; 2]>,
    /// Whether the whole file was read and matched the hash from the scan.
    pub matches: Option<bool>,
}

/// A finished recovery: its folder and the manifest that describes every file in it.
pub(super) struct Exported {
    pub folder: PathBuf,
    pub manifest: serde_json::Value,
}

pub(super) struct Preflight {
    pub required: u64,
    pub available: u64,
}

pub(super) enum Reply {
    Disks(std::result::Result<Vec<DiskRow>, Trouble>),
    Recognized(PathBuf, std::result::Result<Match, Trouble>),
    Opened(PathBuf, std::result::Result<Disk, Trouble>),
    Probed(Box<std::result::Result<Probe, Trouble>>),
    Scanned(Box<std::result::Result<Findings, Trouble>>),
    Read(std::result::Result<Slice, Trouble>),
    Checked(u64, std::result::Result<Preflight, Trouble>),
    Exported(std::result::Result<Exported, Trouble>),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Task {
    Open,
    Search,
    Recognize,
    Probe,
    Scan(Depth),
    Read,
    Export,
}

pub(super) struct Job {
    pub task: Task,
    pub monitor: Arc<Monitor>,
    pub started: Instant,
    thread: Option<JoinHandle<()>>,
}

impl Drop for Job {
    /// A job may hold a private output folder. Let it finish cleaning up before the program ends.
    fn drop(&mut self) {
        self.monitor.stop();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

pub(super) const WORKER: &str = "necrofs-worker";

pub(super) struct Engine {
    send: Sender<Reply>,
    pub replies: Receiver<Reply>,
    pub job: Option<Job>,
}

/// Turn a panic in a worker into an ordinary failure.
fn guarded<T>(work: impl FnOnce() -> Result<T>) -> std::result::Result<T, Trouble> {
    match catch_unwind(AssertUnwindSafe(work)) {
        Ok(result) => result.map_err(Trouble::from),
        Err(payload) => Err(Trouble::crash(
            payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                .unwrap_or_else(|| "unknown panic".into()),
        )),
    }
}

impl Engine {
    pub(super) fn new() -> Self {
        let (send, replies) = channel();
        Self {
            send,
            replies,
            job: None,
        }
    }

    /// Run made-up work as a job, to test how it is displayed.
    #[cfg(test)]
    pub(super) fn pretend(&mut self, task: Task, work: impl FnOnce(&Progress) + Send + 'static) {
        self.start(task, move |progress| {
            work(progress);
            Reply::Disks(Ok(Vec::new()))
        });
    }

    fn start(&mut self, task: Task, work: impl FnOnce(&Progress) -> Reply + Send + 'static) {
        let monitor = Arc::new(Monitor::default());
        let progress_monitor = Arc::clone(&monitor);
        let send = self.send.clone();
        let thread = std::thread::Builder::new()
            .name(WORKER.into())
            .spawn(move || {
                let _ = send.send(work(&Progress::monitored(progress_monitor)));
            });
        self.job = Some(Job {
            task,
            monitor,
            started: Instant::now(),
            thread: thread.ok(),
        });
    }

    /// List connected disks every second until the screen closes. Mounts are checked less often.
    /// No disk is opened.
    pub(super) fn watch(&self) {
        let send = self.send.clone();
        let _ = std::thread::Builder::new()
            .name(WORKER.into())
            .spawn(move || {
                let mut in_use = BTreeMap::<PathBuf, bool>::new();
                for turn in 0u64.. {
                    let mut rows = guarded(link::disks);
                    let list = rows.as_mut().map(Vec::as_mut_slice).unwrap_or_default();
                    in_use.retain(|path, _| list.iter().any(|d| d.path == *path));
                    // Show a new disk at once. Its mounts follow on the next turn.
                    if turn % 5 == 1
                        || list.iter().any(|d| !in_use.contains_key(&d.path)) && turn > 0
                    {
                        for d in &*list {
                            in_use.insert(d.path.clone(), link::in_use(&d.path));
                        }
                    }
                    for d in list {
                        d.in_use = in_use.get(&d.path).copied();
                    }
                    if send.send(Reply::Disks(rows)).is_err() {
                        break;
                    }
                    std::thread::sleep(if turn == 0 {
                        Duration::from_millis(50)
                    } else {
                        link::INTERVAL
                    });
                }
            });
    }

    /// Compare a disk that was just plugged in with the one that was lost.
    pub(super) fn recognize(&mut self, path: PathBuf, target: Target, seen: Seen) {
        self.start(Task::Recognize, move |_| {
            let found = guarded(|| Ok(link::compare(&seen, &link::look(&path, target.range())?)));
            Reply::Recognized(path, found)
        });
    }

    /// Open a disk or image read-only and list its ranges.
    pub(super) fn open(&mut self, path: PathBuf, deep: bool) {
        let task = if deep { Task::Search } else { Task::Open };
        self.start(task, move |progress| {
            let result = guarded(|| open(&path, deep, progress));
            Reply::Opened(path, result)
        });
    }

    /// Check that a range is free to scan and read its superblock.
    pub(super) fn probe(&mut self, target: Target) {
        self.start(Task::Probe, move |_| {
            Reply::Probed(Box::new(guarded(|| probe(target))))
        });
    }

    pub(super) fn scan(
        &mut self,
        target: Target,
        catalog: PathBuf,
        depth: Depth,
        only: Vec<String>,
    ) {
        self.start(Task::Scan(depth), move |progress| {
            Reply::Scanned(Box::new(guarded(|| {
                scan(&target, &catalog, depth, only, progress)
            })))
        });
    }

    pub(super) fn read(&mut self, request: ReadRequest) {
        self.start(Task::Read, move |progress| {
            Reply::Read(guarded(|| read(&request, progress)))
        });
    }

    /// Check a destination without creating anything. `ticket` identifies the request being answered.
    pub(super) fn check(&self, ticket: u64, order: Order) {
        let send = self.send.clone();
        let _ = std::thread::Builder::new()
            .name(WORKER.into())
            .spawn(move || {
                let _ = send.send(Reply::Checked(ticket, guarded(|| preflight(&order))));
            });
    }

    pub(super) fn export(&mut self, order: Order) {
        self.start(Task::Export, move |progress| {
            Reply::Exported(guarded(|| {
                let (folder, manifest) = link::export(&order.options(), order.rows(), progress)?;
                Ok(Exported { folder, manifest })
            }))
        });
    }
}

fn open(path: &Path, deep: bool, progress: &Progress) -> Result<Disk> {
    let layout = link::layout(path, deep, progress)?;
    Ok(Disk {
        path: path.into(),
        size: layout.size,
        regions: layout.regions,
        refused: layout
            .refused
            .into_iter()
            .map(|e| e.map(Trouble::from))
            .collect(),
        notes: layout.notes,
        deep,
    })
}

fn probe(target: Target) -> Result<Probe> {
    Ok(Probe {
        opened: link::open(&target.path, target.range())?,
        seen: link::look(&target.path, target.range())?,
        target,
    })
}

fn scan(
    target: &Target,
    catalog: &Path,
    depth: Depth,
    only: Vec<String>,
    progress: &Progress,
) -> Result<Findings> {
    let done = link::scan(
        &target.path,
        target.range(),
        catalog,
        depth,
        &only,
        progress,
    )?;
    let mut found = Findings::new(depth, done.rows, done.warnings, done.trace);
    found.only = only;
    (found.resumed, found.limits) = (done.resumed, done.limits);
    Ok(found)
}

pub(super) struct ReadRequest {
    pub row: usize,
    pub target: Target,
    pub rows: Arc<Vec<Candidate>>,
    pub block_size: u32,
    pub start: u64,
    pub limit: usize,
}

/// Keeps one window of the stream and stops the engine once the window is full.
struct Window {
    skip: u64,
    limit: usize,
    bytes: Vec<u8>,
    full: bool,
}

impl Write for Window {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let drop = self.skip.min(data.len() as u64);
        self.skip -= drop;
        let rest = data.get(drop as usize..).unwrap_or_default();
        let take = rest.len().min(self.limit - self.bytes.len());
        self.bytes.extend_from_slice(&rest[..take]);
        if take < rest.len() {
            self.full = true;
            return Err(io::Error::other("preview window is full"));
        }
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Reconstruct part of one file with the same reader the export uses.
fn read(request: &ReadRequest, progress: &Progress) -> Result<Slice> {
    let candidate = request
        .rows
        .get(request.row)
        .ok_or_else(|| Error::Invalid("no such file".into()))?;
    let mut window = Window {
        skip: request.start,
        limit: request.limit,
        bytes: Vec::new(),
        full: false,
    };
    let result = link::stream(
        &request.target.path,
        request.target.range(),
        candidate.event.clone(),
        &mut window,
        progress,
    );
    let matches = match result {
        Ok(hash) => Some(hash == candidate.content_sha256),
        Err(_) if window.full => None,
        Err(e) => return Err(e),
    };
    Ok(Slice {
        row: request.row,
        start: request.start,
        bytes: window.bytes,
        size: candidate.event.size,
        damaged: candidate.damaged_ranges.clone(),
        holes: holes(candidate, u64::from(request.block_size)),
        matches,
    })
}

/// Marked files and the folder they should be recovered to.
#[derive(Clone)]
pub(super) struct Order {
    pub from: Target,
    pub catalog: PathBuf,
    pub folder: PathBuf,
    /// Targeted `--only` patterns when recovering directly from a targeted scan.
    pub only: Vec<String>,
    /// Rewrite names that Windows and exFAT cannot hold.
    pub portable: bool,
    pub all: Arc<Vec<Candidate>>,
    pub chosen: Arc<Vec<usize>>,
}

impl Order {
    fn rows(&self) -> impl Iterator<Item = &Candidate> {
        self.chosen.iter().filter_map(|&i| self.all.get(i))
    }

    /// A plain directory with every check left on. This screen never offers a block device.
    fn options(&self) -> cli::Dump {
        cli::Dump {
            scan: link::everything_only(
                &self.from.path,
                self.from.range(),
                &self.catalog,
                self.only.clone(),
            ),
            target_kind: cli::TargetKind::Directory,
            dry_run: false,
            size: None,
            fs_type: None,
            mkfs_option: Vec::new(),
            i_understand_this_erases: None,
            target: Some(self.folder.clone()),
            archive: None,
            no_preserve_tree: false,
            no_verify_hash: false,
            portable_names: self.portable,
        }
    }
}

fn preflight(order: &Order) -> Result<Preflight> {
    let (required, available) = link::preflight(&order.options(), &mut order.rows())?;
    Ok(Preflight {
        required,
        available,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_window_keeps_only_the_requested_bytes() {
        let mut w = Window {
            skip: 5,
            limit: 4,
            bytes: Vec::new(),
            full: false,
        };
        w.write_all(b"abc").unwrap();
        w.write_all(b"defg").unwrap();
        assert!(w.write_all(b"hijk").is_err());
        assert_eq!((w.bytes.as_slice(), w.full), (b"fghi".as_slice(), true));
    }

    #[test]
    fn a_worker_panic_is_reported_as_a_failure() {
        let hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let result = guarded(|| -> Result<()> { panic!("boom {}", 1) });
        std::panic::set_hook(hook);
        let trouble = result.unwrap_err();
        assert_eq!((trouble.key, trouble.detail.as_str()), ("CRASH", "boom 1"));
    }
}
