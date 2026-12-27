//! Background work for the screen: threads, their answers and the wording of failures.
use super::{
    lang::Lang,
    link::{self, DiskRow, Match, Opened, Origin, Region, Seen},
    model::{Depth, Findings, holes},
};
use crate::{
    check::{CheckArgs, InternalCheckReport},
    cli,
    clone::CloneArgs,
    disk::Selection,
    error::{Error, Result},
    fs_ext::recovery::Candidate,
    image::{CompressArg, CreateArgs, Created, ImageFormat},
    progress::{Monitor, Progress},
    smart::{HardwareInfo, SmartReport},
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
            Error::Output(s) if s.starts_with("READONLY_CONTAINER") => "READONLY_CONTAINER",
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
            "SYSTEM_DISK" => (
                l.t("This disk holds the running system, so nothing is written to it."),
                l.t("Make an image with g and work on the image, or use the disk from another computer."),
            ),
            "READONLY_CONTAINER" => (
                l.t("This is a virtual disk or forensic container, which necrofs only reads."),
                l.t("Make a raw image of it with g, then work on the raw image."),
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
    /// Optional in-memory volume-manager / decryption credentials (redacted & zeroized on drop).
    pub unlock: Option<crate::disk::volmgr::UnlockOptions>,
}

impl Target {
    pub(super) fn new(path: PathBuf, region: Region) -> Self {
        Self {
            path,
            region,
            unlock: None,
        }
    }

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

/// Destination type chosen in the `F5` recover dialog.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum RecoverTarget {
    Folder,
    Archive,
    DiskImage(crate::part_format::FsType),
}

/// A finished recovery: folder, compressed archive, or newly formatted disk image.
pub(super) enum Exported {
    Folder {
        folder: PathBuf,
        manifest: serde_json::Value,
    },
    Archive {
        path: PathBuf,
        manifest: serde_json::Value,
    },
    DiskImage(crate::export::disk_image::DiskImageExport),
}

pub(super) struct Preflight {
    pub required: u64,
    pub available: u64,
}

/// An integrity report of one range. With `repair` it tells what an in-place repair did.
pub(super) struct Verified {
    pub target: Target,
    pub repair: bool,
    pub report: InternalCheckReport,
}

pub(super) enum Reply {
    Disks(std::result::Result<Vec<DiskRow>, Trouble>),
    /// The health of one listed disk. It is read beside any job and never ends one.
    Health(PathBuf, Box<SmartReport>),
    Recognized(PathBuf, std::result::Result<Match, Trouble>),
    Opened(PathBuf, std::result::Result<Disk, Trouble>),
    Probed(Box<std::result::Result<Probe, Trouble>>),
    ScanBatch(Vec<Candidate>),
    Scanned(Box<std::result::Result<Findings, Trouble>>),
    Read(std::result::Result<Slice, Trouble>),
    Checked(u64, std::result::Result<Preflight, Trouble>),
    Exported(std::result::Result<Exported, Trouble>),
    Verified(Box<std::result::Result<Verified, Trouble>>),
    Imaged(Box<std::result::Result<Created, Trouble>>),
    Rescued(Box<std::result::Result<crate::rescue::RescueReport, Trouble>>),
    BootChecked(Box<std::result::Result<crate::boot::BootReport, Trouble>>),
    /// A planned clone, or with `true` one that was written.
    Cloned(bool, Box<std::result::Result<Created, Trouble>>),
    Unlocked(Box<Target>, Box<std::result::Result<Probe, Trouble>>),
    Diffed(Box<std::result::Result<crate::diff::DiffReport, Trouble>>),
    Artifacts(Box<std::result::Result<crate::artifacts::ArtifactsReport, Trouble>>),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Task {
    Open,
    Search,
    Recognize,
    Probe,
    Unlock,
    Scan(Depth),
    Read,
    Export,
    Check,
    Repair,
    BootCheck,
    Image,
    Rescue,
    /// Planning a clone, or with `true` writing it.
    Clone(bool),
    Diff,
    Artifacts,
}

pub(super) struct Job {
    pub task: Task,
    pub monitor: Arc<Monitor>,
    pub started: Instant,
    thread: Option<JoinHandle<()>>,
}

impl Job {
    #[cfg(test)]
    pub(super) fn parked(task: Task, monitor: Arc<Monitor>, started: Instant) -> Self {
        Self {
            task,
            monitor,
            started,
            thread: None,
        }
    }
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
    /// Dedicated background slot for live streaming scans so users can browse, preview, and dump concurrently.
    pub scan_job: Option<Job>,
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
            scan_job: None,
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
        const BATCH_MAX: usize = 64;
        const BATCH_INTERVAL: Duration = Duration::from_millis(120);
        struct Batcher {
            send: Sender<Reply>,
            buf: Vec<Candidate>,
            last_flush: Instant,
        }
        impl Batcher {
            fn push(&mut self, c: &Candidate) {
                self.buf.push(c.clone());
                if self.buf.len() >= BATCH_MAX || self.last_flush.elapsed() >= BATCH_INTERVAL {
                    self.flush();
                }
            }
            fn flush(&mut self) {
                if !self.buf.is_empty() {
                    let batch = std::mem::take(&mut self.buf);
                    let _ = self.send.send(Reply::ScanBatch(batch));
                    self.last_flush = Instant::now();
                }
            }
        }
        let monitor = Arc::new(Monitor::default());
        monitor.set_total_bytes(target.region.len);
        let progress_monitor = Arc::clone(&monitor);
        let send = self.send.clone();
        let batch_send = self.send.clone();
        let thread = std::thread::Builder::new()
            .name(WORKER.into())
            .spawn(move || {
                let batcher = Arc::new(std::sync::Mutex::new(Batcher {
                    send: batch_send,
                    buf: Vec::with_capacity(BATCH_MAX),
                    last_flush: Instant::now(),
                }));
                let mut progress = Progress::monitored(progress_monitor);
                let b_push = Arc::clone(&batcher);
                progress.set_candidate_sink(move |c| {
                    b_push
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(c);
                });
                let b_flush = Arc::clone(&batcher);
                progress.set_flush_hook(move || {
                    b_flush
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .flush();
                });
                let reply = Reply::Scanned(Box::new(guarded(|| {
                    scan(&target, &catalog, depth, only, &progress)
                })));
                batcher
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .flush();
                let _ = send.send(reply);
            });
        self.scan_job = Some(Job {
            task: Task::Scan(depth),
            monitor,
            started: Instant::now(),
            thread: thread.ok(),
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

    /// Check a destination for an immediate mid-scan partial export without touching the scan's catalog lock.
    pub(super) fn check_partial(&self, ticket: u64, order: Order) {
        let send = self.send.clone();
        let _ = std::thread::Builder::new()
            .name(WORKER.into())
            .spawn(move || {
                let _ = send.send(Reply::Checked(
                    ticket,
                    guarded(|| match order.kind {
                        RecoverTarget::DiskImage(fs) => {
                            let rows: Vec<&Candidate> = order.rows().collect();
                            let (required, available) =
                                crate::export::disk_image::preflight_disk_image(
                                    &order.from.path,
                                    order.from.range(),
                                    order.from.unlock.as_ref(),
                                    &rows,
                                    &order.folder,
                                    fs,
                                )?;
                            Ok(Preflight {
                                required,
                                available,
                            })
                        }
                        RecoverTarget::Folder | RecoverTarget::Archive => {
                            let (required, available) =
                                link::preflight_partial(&order.options(), &mut order.rows())?;
                            Ok(Preflight {
                                required,
                                available,
                            })
                        }
                    }),
                ));
            });
    }

    pub(super) fn export(&mut self, order: Order) {
        self.start(Task::Export, move |progress| {
            Reply::Exported(guarded(|| match order.kind {
                RecoverTarget::DiskImage(fs) => {
                    let rows: Vec<Candidate> = order.rows().cloned().collect();
                    let done = crate::export::disk_image::export_to_disk_image(
                        &order.from.path,
                        order.from.range(),
                        order.from.unlock.as_ref(),
                        &rows,
                        &order.folder,
                        fs,
                        order.portable,
                        progress,
                    )?;
                    Ok(Exported::DiskImage(done))
                }
                RecoverTarget::Archive => {
                    let (path, manifest) = link::export(&order.options(), order.rows(), progress)?;
                    Ok(Exported::Archive { path, manifest })
                }
                RecoverTarget::Folder => {
                    let (folder, manifest) =
                        link::export(&order.options(), order.rows(), progress)?;
                    Ok(Exported::Folder { folder, manifest })
                }
            }))
        });
    }

    /// Export already-discovered rows directly read-only while a background scan is paused or stopped early.
    pub(super) fn export_partial(&mut self, order: Order) {
        let rows: Vec<Candidate> = order.rows().cloned().collect();
        self.start(Task::Export, move |progress| {
            Reply::Exported(guarded(|| match order.kind {
                RecoverTarget::DiskImage(fs) => {
                    let done = crate::export::disk_image::export_to_disk_image(
                        &order.from.path,
                        order.from.range(),
                        order.from.unlock.as_ref(),
                        &rows,
                        &order.folder,
                        fs,
                        order.portable,
                        progress,
                    )?;
                    Ok(Exported::DiskImage(done))
                }
                RecoverTarget::Archive => Err(Error::Usage(
                    "Archive export is not available while a scan is paused; stop the scan or choose Folder / Disk image (.img).".into(),
                )),
                RecoverTarget::Folder => {
                    let (folder, manifest) =
                        link::export_partial(&order.options(), rows, progress)?;
                    Ok(Exported::Folder { folder, manifest })
                }
            }))
        });
    }

    /// Read the health of disks one after another, beside any job. Only read-only queries are sent.
    pub(super) fn health(&self, paths: Vec<PathBuf>, probe: fn(&Path) -> SmartReport) {
        let send = self.send.clone();
        let _ = std::thread::Builder::new()
            .name(WORKER.into())
            .spawn(move || {
                for path in paths {
                    let report =
                        catch_unwind(AssertUnwindSafe(|| probe(&path))).unwrap_or_else(|_| {
                            crate::smart::health::SmartReport::unsupported(
                                path.display().to_string(),
                                "none",
                                "SMART_QUERY_FAILED",
                                "The health query stopped on a program error.",
                                HardwareInfo::default(),
                            )
                        });
                    if send.send(Reply::Health(path, Box::new(report))).is_err() {
                        break;
                    }
                }
            });
    }

    /// Check the integrity of a range read-only, or repair it in place after the typed confirmation.
    pub(super) fn verify(&mut self, target: Target, repair: bool) {
        let task = if repair { Task::Repair } else { Task::Check };
        self.start(task, move |_| {
            Reply::Verified(Box::new(guarded(|| {
                let report = crate::check::check_report(check_args(&target, repair), false)?;
                Ok(Verified {
                    target,
                    repair,
                    report,
                })
            })))
        });
    }

    /// Copy a disk, range or image into a new image file. The source is only read.
    pub(super) fn image(&mut self, order: ImageOrder) {
        self.start(Task::Image, move |progress| {
            Reply::Imaged(Box::new(guarded(|| {
                crate::image::create_report(order.args(), Some(progress))
            })))
        });
    }

    /// Rescue a failing disk or range using multi-pass imaging with an atomic mapfile.
    pub(super) fn rescue(&mut self, order: RescueOrder) {
        self.start(Task::Rescue, move |progress| {
            Reply::Rescued(Box::new(guarded(|| {
                let region = match order.range {
                    Some((offset, length)) => Selection {
                        partition: None,
                        offset: Some(offset),
                        length: Some(length),
                        overlay: None,
                        unlock: Default::default(),
                        http_headers: Vec::new(),
                        http_token_file: None,
                    },
                    None => Selection::default(),
                };
                let priority = if order.only.is_empty() {
                    crate::rescue::PriorityMode::Metadata
                } else {
                    crate::rescue::PriorityMode::Files
                };
                let cfg = crate::rescue::RescueConfig {
                    partition: None,
                    offset: region.offset,
                    length: region.length,
                    priority,
                    only: order.only,
                    resume: order.resume,
                    ..crate::rescue::RescueConfig::default()
                };
                crate::rescue::execute_rescue_with_progress(
                    &order.source,
                    &order.out,
                    &order.mapfile,
                    &region,
                    &cfg,
                    Some(progress),
                )
            })))
        });
    }

    /// Inspect UEFI ESP, Windows BCD, Linux bootloader/fstab, and MBR flags read-only.
    pub(super) fn boot_check(&mut self, path: PathBuf) {
        self.start(Task::BootCheck, move |_| {
            Reply::BootChecked(Box::new(guarded(|| crate::boot::check_boot(&path))))
        });
    }

    /// Plan a clone, or with `write` carry it out. Writing repeats the target as its confirmation.
    pub(super) fn clone_disk(&mut self, order: CloneOrder, write: bool) {
        self.start(Task::Clone(write), move |_| {
            Reply::Cloned(
                write,
                Box::new(guarded(|| crate::clone::clone_report(order.args(write)))),
            )
        });
    }

    /// Unlock an encrypted region read-only using user-supplied credentials.
    pub(super) fn unlock(&mut self, target: Target, unlock: crate::disk::volmgr::UnlockOptions) {
        let retry_target = target.clone();
        self.start(Task::Unlock, move |_| {
            let result = guarded(|| {
                let (opened, region) =
                    link::open_unlocked(&target.path, target.range(), &unlock, &target.region)?;
                let seen = link::look(&target.path, target.range())?;
                Ok(Probe {
                    target: Target {
                        path: target.path,
                        region,
                        unlock: Some(unlock),
                    },
                    seen,
                    opened,
                })
            });
            Reply::Unlocked(Box::new(retry_target), Box::new(result))
        });
    }

    /// Compare a "before" image path against the selected "after" target read-only.
    pub(super) fn diff(&mut self, before: PathBuf, after: Target) {
        self.start(Task::Diff, move |_| {
            let result = guarded(|| {
                link::diff(
                    &before,
                    &after.path,
                    after.region.origin,
                    after.range(),
                    after.unlock.as_ref(),
                )
            });
            Reply::Diffed(Box::new(result))
        });
    }

    /// Extract forensic OS artifacts read-only from the selected target.
    pub(super) fn artifacts(&mut self, target: Target) {
        self.start(Task::Artifacts, move |_| {
            let result =
                guarded(|| link::artifacts(&target.path, target.range(), target.unlock.as_ref()));
            Reply::Artifacts(Box::new(result))
        });
    }
}

/// Options of `necrofs check` for one range. A repair passes the confirmation the user typed.
fn check_args(target: &Target, repair: bool) -> CheckArgs {
    let region = match target.range() {
        Some((offset, length)) => Selection {
            partition: None,
            offset: Some(offset),
            length: Some(length),
            overlay: None,
            unlock: target.unlock.clone().unwrap_or_default(),
            http_headers: Vec::new(),
            http_token_file: None,
        },
        None => Selection {
            unlock: target.unlock.clone().unwrap_or_default(),
            ..Selection::default()
        },
    };
    CheckArgs {
        source: target.path.clone(),
        region,
        repair,
        dry_run: false,
        out_image: None,
        shadow_overlay: None,
        allow_write: repair,
        i_understand_this_erases: repair.then(|| target.path.clone()),
        json: true,
    }
}

/// Output formats offered by the imaging dialog, in its order.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Shape {
    Raw,
    Zst,
    E01,
    Aff4,
}

impl Shape {
    pub(super) const ALL: [Self; 4] = [Self::Raw, Self::Zst, Self::E01, Self::Aff4];

    /// The usual file name ending.
    pub(super) fn extension(self) -> &'static str {
        match self {
            Self::Raw => ".img",
            Self::Zst => ".img.zst",
            Self::E01 => ".E01",
            Self::Aff4 => ".aff4",
        }
    }
}

/// A new image of a disk, a range of it or an image file.
#[derive(Clone, Debug)]
pub(super) struct ImageOrder {
    pub source: PathBuf,
    pub range: link::Range,
    pub out: PathBuf,
    pub shape: Shape,
    pub split: Option<u64>,
    pub used_only: bool,
}

impl ImageOrder {
    fn args(&self) -> CreateArgs {
        let region = match self.range {
            Some((offset, length)) => Selection {
                partition: None,
                offset: Some(offset),
                length: Some(length),
                overlay: None,
                unlock: Default::default(),
                http_headers: Vec::new(),
                http_token_file: None,
            },
            None => Selection::default(),
        };
        let (format, compress) = match self.shape {
            Shape::Raw => (ImageFormat::Raw, CompressArg::None),
            Shape::Zst => (ImageFormat::Raw, CompressArg::Zst),
            Shape::E01 => (ImageFormat::E01, CompressArg::None),
            Shape::Aff4 => (ImageFormat::Aff4, CompressArg::None),
        };
        CreateArgs {
            source: self.source.clone(),
            region,
            format,
            out: self.out.clone(),
            meta: None,
            map: None,
            resume: false,
            compress,
            split: self.split,
            case_number: None,
            evidence_number: None,
            examiner: None,
            description: None,
            compression: None,
            used_only: self.used_only,
            json: true,
        }
    }
}

/// Multi-pass rescue imaging request created by the `g` wizard.
#[derive(Clone, Debug)]
pub(super) struct RescueOrder {
    pub source: PathBuf,
    pub range: link::Range,
    pub out: PathBuf,
    pub mapfile: PathBuf,
    pub only: Vec<String>,
    pub resume: bool,
}

/// A whole source copied onto an existing disk or image file of a fitting size.
#[derive(Clone, Debug)]
pub(super) struct CloneOrder {
    pub source: PathBuf,
    pub target: PathBuf,
    pub smart: bool,
    pub auto_expand: bool,
    pub auto_shrink: bool,
    pub new_uuids: bool,
}

impl CloneOrder {
    fn args(&self, write: bool) -> CloneArgs {
        CloneArgs {
            source: self.source.clone(),
            target: self.target.clone(),
            smart: self.smart,
            auto_expand: self.auto_expand,
            auto_shrink: self.auto_shrink,
            new_uuids: self.new_uuids,
            no_verify: false,
            dry_run: !write,
            allow_write: write,
            i_understand_this_erases: write.then(|| self.target.clone()),
            json: true,
        }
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
        opened: link::open(&target.path, target.range(), target.unlock.as_ref())?,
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
        target.unlock.as_ref(),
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
        request.target.unlock.as_ref(),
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

/// Marked files and the destination they should be recovered to.
#[derive(Clone)]
pub(super) struct Order {
    pub from: Target,
    pub catalog: PathBuf,
    pub folder: PathBuf,
    pub kind: RecoverTarget,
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

    /// Directory or archive options with every safety check left on. Never offers a block device.
    fn options(&self) -> cli::Dump {
        let (target, archive) = match self.kind {
            RecoverTarget::Archive => (None, Some(self.folder.clone())),
            RecoverTarget::Folder | RecoverTarget::DiskImage(_) => {
                (Some(self.folder.clone()), None)
            }
        };
        cli::Dump {
            scan: link::everything_only(
                &self.from.path,
                self.from.range(),
                &self.catalog,
                self.only.clone(),
                self.from.unlock.as_ref(),
            ),
            target_kind: cli::TargetKind::Directory,
            dry_run: false,
            size: None,
            fs_type: None,
            mkfs_option: Vec::new(),
            i_understand_this_erases: None,
            target,
            archive,
            no_preserve_tree: false,
            no_verify_hash: false,
            portable_names: self.portable,
        }
    }
}

fn preflight(order: &Order) -> Result<Preflight> {
    if let RecoverTarget::DiskImage(fs) = order.kind {
        let rows: Vec<&Candidate> = order.rows().collect();
        let (required, available) = crate::export::disk_image::preflight_disk_image(
            &order.from.path,
            order.from.range(),
            order.from.unlock.as_ref(),
            &rows,
            &order.folder,
            fs,
        )?;
        return Ok(Preflight {
            required,
            available,
        });
    }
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
