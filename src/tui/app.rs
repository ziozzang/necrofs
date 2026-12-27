//! What the screen shows and how keys change it. Drawing lives in `view`.
use super::{
    engine::{
        CloneOrder, Disk, Engine, Exported, Order, Preflight, Probe, ReadRequest, RecoverTarget,
        Reply, Target, Task, Trouble, Verified,
    },
    files::{Folder, Kind},
    form::{Field, Form, FormId, Input, Outcome, Spot},
    lang::Lang,
    link::{self, DiskRow, Elevation, Match},
    model::{
        Carried, Depth, FLAGS, Filter, Findings, Item, Listing, MACB, STATES, SortKey, Tally,
        carried, found_in,
    },
    preview::{Landing, Move, Preview, WINDOW},
    region::{self, Origin},
    screen::{Charset, Rect},
    text::{self, grouped, short},
    theme::Theme,
    tools::{self, Health, Wizard},
    trace,
};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Place {
    /// Choose a disk or image, then a range in it.
    Pick,
    Files,
    Times,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Side {
    Left,
    Right,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Action {
    Help,
    Scan,
    View,
    Filter,
    Recover,
    Times,
    Find,
    Unmark,
    Menu,
    Quit,
    Pick,
    Shape,
    Sort,
    Language,
    Lines,
    MarkSome,
    UnmarkSome,
    Invert,
    Next,
    Previous,
    Warnings,
    Refresh,
    PartEditor,
    SectorMap,
    Health,
    MetaEdit,
    Check,
    BootCheck,
    QuickFind,
    Image,
    Unlock,
    Diff,
    Artifacts,
    Forensic,
}

/// The function-key row, left to right.
pub(super) const KEYS: [(Action, &str); 10] = [
    (Action::Help, "Help"),
    (Action::Scan, "Scan"),
    (Action::View, "View"),
    (Action::Filter, "Filter"),
    (Action::Recover, "Rescue"),
    (Action::Times, "Time"),
    (Action::Find, "Find"),
    (Action::Unmark, "Unmark"),
    (Action::Menu, "Menu"),
    (Action::Quit, "Exit"),
];

type Entry = (Action, &'static str, &'static str);

pub(super) const MENUS: [(&str, &[Entry]); 4] = [
    (
        "File",
        &[
            (Action::Pick, "Choose target", "c"),
            (Action::PartEditor, "Partition editor", "p"),
            (Action::SectorMap, "Disk sector map", "M"),
            (Action::MetaEdit, "Edit volume metadata", "E"),
            (Action::Health, "Disk health", "h"),
            (Action::Check, "Check integrity", "k"),
            (Action::BootCheck, "Boot diagnostics", "B"),
            (Action::Image, "Export to disk image / Clone", "g"),
            (Action::Unlock, "Unlock encrypted volume", "U"),
            (Action::Diff, "Diff against image", "D"),
            (Action::Artifacts, "Forensic artifacts", "A"),
            (Action::Scan, "Scan", "F2"),
            (Action::Recover, "Recover", "F5"),
            (Action::Refresh, "Refresh", "r"),
            (Action::Quit, "Quit", "F10"),
        ],
    ),
    (
        "Mark",
        &[
            (Action::MarkSome, "Mark by pattern", "+"),
            (Action::UnmarkSome, "Unmark by pattern", "-"),
            (Action::Invert, "Invert marks", "*"),
            (Action::Unmark, "Clear all marks", "F8"),
        ],
    ),
    (
        "View",
        &[
            (Action::View, "Preview", "F3"),
            (Action::Times, "Timeline / files", "F6"),
            (Action::Shape, "Tree / flat list", "l"),
            (Action::Sort, "Sort", "o"),
            (Action::Filter, "Filter", "F4"),
            (Action::Find, "Find by name", "F7"),
            (Action::QuickFind, "Quick find file", "O"),
            (Action::Forensic, "Forensic columns", "i"),
            (Action::Warnings, "Scan warnings", "w"),
        ],
    ),
    (
        "Help",
        &[
            (Action::Help, "Help", "F1"),
            (Action::Language, "English", "L"),
            (Action::Lines, "Change line style", "="),
        ],
    ),
];

/// Scrolling text: help or scan warnings.
pub(super) struct Page {
    pub title: String,
    pub lines: Vec<String>,
    pub top: usize,
}

pub(super) enum Dialog {
    Form(Form),
    Menu(usize, usize),
    Page(Page),
}

/// What a mouse click on a drawn area means.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Hit {
    Act(Action),
    Title(usize),
    Entry(usize),
    Row(Side, usize),
    Panel(Side),
    Field(Spot),
}

/// A line of the right panel while choosing a target.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Slot {
    Region(usize),
    Gap(u64, u64),
    /// Look through the whole disk for filesystems missing from its table.
    Search,
}

/// Rows above the disks: open an image, type a path.
pub(super) const PICK_ACTIONS: usize = 2;

/// Cursor and first visible line of a list.
#[derive(Clone, Copy, Default, Debug)]
pub(super) struct Cursor {
    pub at: usize,
    pub top: usize,
}

impl Cursor {
    /// Keep the cursor inside `len` rows and the window around the cursor.
    pub(super) fn fit(&mut self, len: usize, height: usize) {
        self.at = self.at.min(len.saturating_sub(1));
        if self.at < self.top {
            self.top = self.at;
        }
        if height > 0 && self.at >= self.top + height {
            self.top = self.at + 1 - height;
        }
        self.top = self.top.min(len.saturating_sub(height.max(1)));
    }

    /// Handle a movement key. Returns false if the key means something else.
    fn step(&mut self, code: KeyCode, len: usize, page: usize) -> bool {
        let page = page.max(1);
        self.at = match code {
            KeyCode::Up => self.at.saturating_sub(1),
            KeyCode::Down => self.at + 1,
            KeyCode::PageUp => self.at.saturating_sub(page),
            KeyCode::PageDown => self.at + page,
            KeyCode::Home => 0,
            KeyCode::End => len,
            _ => return false,
        }
        .min(len.saturating_sub(1));
        true
    }
}

/// A target disk that was unplugged, and the scan to continue when it returns.
pub(super) struct Lost {
    resume: Option<Depth>,
    /// Disks that were already connected, and new ones that turned out to be different.
    others: HashSet<PathBuf>,
}

/// Staged mount-free local-file-to-disk copy awaiting mandatory typed confirmation.
pub(super) struct PendingCopy {
    pub source_path: PathBuf,
    pub offset: u64,
    pub len: u64,
    pub local_file: PathBuf,
    pub dest_path: String,
    pub expected_name: String,
    pub overwrite: bool,
    pub plan: crate::fs_write::FsWritePlan,
}

/// Free-space answer for the destination now in the recovery dialog.
#[derive(Default)]
pub(super) struct Check {
    pub ticket: u64,
    answer: Option<Result<Preflight, Trouble>>,
}

pub(super) struct App {
    pub lang: Lang,
    pub theme: Theme,
    pub engine: Engine,
    pub place: Place,
    pub side: Side,
    pub(super) home: PathBuf,
    pub disks: Option<Result<Vec<DiskRow>, Trouble>>,
    /// S.M.A.R.T. answers by disk, asked once per disk beside any job.
    pub health: HashMap<PathBuf, Health>,
    /// Asks a disk for its health. None asks nothing, as in tests.
    pub health_probe: Option<fn(&Path) -> crate::smart::SmartReport>,
    /// The integrity report on screen, which a repair acts on.
    pub verified: Option<Verified>,
    /// The source of the image or clone being set up.
    pub wizard: Option<Wizard>,
    pub clone_order: Option<CloneOrder>,
    /// The clone plan awaiting its typed confirmation.
    pub clone_plan: Option<serde_json::Value>,
    pub unlock_target: Option<Target>,
    pub unlock_bitlocker: bool,
    pub diff_target: Option<Target>,
    pub meta_state: Option<super::meta_ui::MetaUiState>,
    /// The file list shows entropy, MIME type, flags and hashes.
    pub forensic: bool,
    /// The left panel shows local folders instead of disks, to open an image file.
    pub browsing: bool,
    pub images: Folder,
    pub disk: Option<Result<Disk, (PathBuf, Trouble)>>,
    pub disk_cursor: Cursor,
    pub slot_cursor: Cursor,
    /// Go straight to the only usable range of a source named on the command line.
    direct: bool,
    pub probe: Option<Probe>,
    pub writable_fs: Option<&'static str>,
    pub pending_copy: Option<PendingCopy>,
    /// Kept on this thread to judge destinations while browsing. The export checks again.
    pub storage: Option<link::Storage>,
    pub found: Option<Findings>,
    pub list: Option<Listing>,
    pub file_cursor: Cursor,
    pub time_cursor: Cursor,
    pub trace: Vec<trace::Line>,
    pub traced: Option<(usize, usize, Lang)>,
    pub trace_cursor: Cursor,
    pub folder: Folder,
    pub catalog: PathBuf,
    pub dialogs: Vec<Dialog>,
    pub part_editor: Option<super::part_ui::PartEditor>,
    pub sector_map: Option<super::map_ui::SectorMapView>,
    pub preview: Option<Preview>,
    /// Escape was pressed and a digit may follow, for terminals without function keys.
    pub escape: bool,
    pub message: Option<String>,
    find: String,
    pub check: Check,
    order: Option<Order>,
    recover_base: PathBuf,
    recover_target: RecoverTarget,
    pending_only_target: Option<Target>,
    pending_only_patterns: Option<Vec<String>>,
    pub hits: Vec<(Rect, Hit)>,
    /// Rows that fit in each panel at the last drawing.
    pub heights: [usize; 2],
    clicked: Option<(Instant, Hit)>,
    pub quit: bool,
    pub charset: Charset,
    /// Show letters in the key row, where function keys belong to the system.
    pub letters: bool,
    pub lost: Option<Lost>,
    rejoining: Option<Option<Depth>>,
    candidate: Option<PathBuf>,
    /// Disks plugged in while the screen was open.
    pub fresh: HashMap<PathBuf, Instant>,
    samples: VecDeque<(Instant, usize, u64)>,
    pub telemetry: crate::progress::Telemetry,
    manual_pause: bool,
    paused_for_job: bool,
    keep_stream_on_stop: bool,
    pub scan_partial: bool,
    had_results_before_stream: bool,
    carried_marks: HashSet<Carried>,
}

/// How long a newly connected disk is pointed out.
pub(super) const FRESH: Duration = Duration::from_secs(30);

pub(super) fn target_line(t: &Target, l: Lang) -> String {
    let r = &t.region;
    let (fs, _) = region::describe(r.fs, l);
    let part = match r.origin {
        Origin::Whole => l.t("whole").to_owned(),
        Origin::Mbr(n) | Origin::Gpt(n) => format!("{} {n}", l.t("partition")),
        Origin::Found => l.t("found range").to_owned(),
    };
    let label = r
        .label
        .as_ref()
        .map_or_else(String::new, |n| format!(" \"{n}\""));
    let at = if r.origin == Origin::Whole {
        String::new()
    } else {
        format!(" @{}", grouped(r.start))
    };
    format!(
        "{} ► {part}{label} · {fs} {}{at}",
        link::name(&t.path, l),
        short(r.len)
    )
}

/// The way to run again with enough rights, ending in the command itself.
fn permission(path: &Path, l: Lang) -> Vec<String> {
    let (how, command) = link::elevated(path, l);
    let step = match how {
        Elevation::Sudo => l.t("Quit with F10, then run this command:",
        ),
        Elevation::AdministratorTerminal => l.t("Quit with F10. In the Start menu, right-click Terminal and choose Run as administrator. Then run this command:",
        ),
    };
    vec![step.to_owned(), command]
}

impl App {
    pub(super) fn new(lang: Lang, color: bool, home: &Path) -> Self {
        Self {
            lang,
            theme: Theme::new(color),
            engine: Engine::new(),
            place: Place::Pick,
            side: Side::Left,
            home: home.into(),
            disks: None,
            health: HashMap::new(),
            health_probe: tools::smart_probe(),
            verified: None,
            wizard: None,
            clone_order: None,
            clone_plan: None,
            unlock_target: None,
            unlock_bitlocker: false,
            diff_target: None,
            meta_state: None,
            forensic: false,
            browsing: false,
            images: Folder::open(home),
            disk: None,
            disk_cursor: Cursor::default(),
            slot_cursor: Cursor::default(),
            direct: false,
            probe: None,
            writable_fs: None,
            pending_copy: None,
            storage: None,
            found: None,
            list: None,
            file_cursor: Cursor::default(),
            time_cursor: Cursor::default(),
            trace: Vec::new(),
            traced: None,
            trace_cursor: Cursor::default(),
            folder: Folder::open(home),
            catalog: PathBuf::new(),
            dialogs: Vec::new(),
            part_editor: None,
            sector_map: None,
            preview: None,
            escape: false,
            message: None,
            find: String::new(),
            check: Check::default(),
            order: None,
            recover_base: PathBuf::new(),
            recover_target: RecoverTarget::Folder,
            pending_only_target: None,
            pending_only_patterns: None,
            hits: Vec::new(),
            heights: [1, 1],
            clicked: None,
            quit: false,
            charset: Charset::Full,
            letters: link::letter_keys(),
            lost: None,
            rejoining: None,
            candidate: None,
            fresh: HashMap::new(),
            samples: VecDeque::new(),
            telemetry: crate::progress::Telemetry::new(0),
            manual_pause: false,
            paused_for_job: false,
            keep_stream_on_stop: false,
            scan_partial: false,
            had_results_before_stream: false,
            carried_marks: HashSet::new(),
        }
    }

    /// Say how to get permission to read a disk.
    pub(super) fn permission_steps(&self, path: &Path) -> Vec<String> {
        permission(path, self.lang)
    }

    /// Begin with the list of disks, or with a source named on the command line.
    pub(super) fn begin(&mut self, source: Option<PathBuf>) {
        self.engine.watch();
        if let Some(source) = source {
            self.direct = true;
            self.engine.open(source, false);
        }
    }

    pub(super) fn task(&self) -> Option<Task> {
        self.engine
            .job
            .as_ref()
            .or(self.engine.scan_job.as_ref())
            .map(|j| j.task)
    }

    pub(super) fn scan_running(&self) -> bool {
        self.engine.scan_job.is_some()
    }

    #[cfg(test)]
    pub(super) fn scan_paused(&self) -> bool {
        self.engine
            .scan_job
            .as_ref()
            .is_some_and(|j| j.monitor.is_paused())
    }

    fn pause_scan_for_job(&mut self) {
        if let Some(job) = &self.engine.scan_job {
            self.paused_for_job = true;
            job.monitor.set_paused(true);
            self.telemetry.set_paused(true);
        }
    }

    fn resume_scan_after_job(&mut self) {
        if self.paused_for_job {
            self.paused_for_job = false;
            if !self.manual_pause
                && let Some(job) = &self.engine.scan_job
            {
                job.monitor.set_paused(false);
                self.telemetry.set_paused(false);
                self.say("Scan resumed.");
            }
        }
    }

    pub(super) fn toggle_scan_pause(&mut self) {
        let Some(job) = &self.engine.scan_job else {
            return;
        };
        self.manual_pause = !self.manual_pause;
        let paused = self.manual_pause || self.paused_for_job;
        job.monitor.set_paused(paused);
        self.telemetry.set_paused(paused);
        if self.manual_pause {
            self.say("Scan paused (z to resume).");
        } else if !self.paused_for_job {
            self.say("Scan resumed.");
        }
    }

    pub(super) fn stop_scan_keep(&mut self) {
        let Some(job) = &self.engine.scan_job else {
            return;
        };
        self.keep_stream_on_stop = true;
        self.manual_pause = false;
        self.paused_for_job = false;
        job.monitor.stop();
        self.say("Stopping scan...");
    }

    pub(super) fn say(&mut self, text: &'static str) {
        self.message = Some(self.lang.t(text).to_owned());
    }

    pub(super) fn notice(&mut self, title: &str, alert: bool, fields: Vec<Field>) {
        let mut fields = fields;
        fields.push(Field::Gap);
        fields.push(Field::Buttons {
            labels: vec![self.lang.t("OK").into()],
            at: 0,
        });
        let mut form = Form::new(FormId::Notice, title, fields);
        form.alert = alert;
        self.dialogs.push(Dialog::Form(form));
    }

    pub(super) fn trouble(&mut self, title: &str, t: &Trouble) {
        let (what, next) = t.explain(self.lang);
        let mut fields = vec![
            Field::Strong(what.into()),
            Field::Gap,
            Field::Note(next.into()),
        ];
        if t.needs_permission()
            && let Some(p) = self.probe.as_ref().map(|p| p.target.path.clone())
        {
            fields.extend(permission(&p, self.lang).into_iter().map(Field::Note));
        }
        fields.push(Field::Gap);
        fields.push(Field::Note(format!(
            "{}: {}",
            self.lang.t("Engine message"),
            t.detail
        )));
        self.notice(title, true, fields);
    }

    /// Bytes read per second over the last few seconds of the current phase.
    pub(super) fn speed(&self) -> Option<u64> {
        let (first, last) = (self.samples.front()?, self.samples.back()?);
        let seconds = last.0.duration_since(first.0).as_secs_f64();
        (seconds >= 1.0).then(|| (last.2.saturating_sub(first.2) as f64 / seconds) as u64)
    }

    /// Called before every drawing. Measures progress and forgets which disks were new.
    pub(super) fn tick(&mut self) {
        self.fresh.retain(|_, since| since.elapsed() < FRESH);
        let active = self.engine.scan_job.as_ref().or(self.engine.job.as_ref());
        let Some(job) = active else {
            self.samples.clear();
            return;
        };
        let reading = job.monitor.read();
        self.telemetry.set_paused(reading.paused);
        self.telemetry.record_with_position(
            reading.bytes_read,
            reading.total_bytes,
            reading.current_offset,
            reading.block_size,
        );
        let Some(phase) = reading.phases.last() else {
            return;
        };
        let unit = match phase.name {
            "source_hash_bytes" | "superblock_search" => 1,
            "journal_blocks" | "orphan_map_blocks" | "free_block_sweep" => self
                .probe
                .as_ref()
                .map_or(0, |p| u64::from(p.opened.block_size)),
            _ => 0,
        };
        let (count, bytes) = (reading.phases.len(), reading.done.saturating_mul(unit));
        if unit == 0 || self.samples.back().is_some_and(|s| s.1 != count) {
            self.samples.clear();
        }
        if unit > 0 {
            self.samples.push_back((Instant::now(), count, bytes));
        }
        while self
            .samples
            .front()
            .is_some_and(|s| s.0.elapsed() > Duration::from_secs(4))
        {
            self.samples.pop_front();
        }
    }

    // ---- disks coming and going ----

    /// Take a new list of disks, keeping the cursor on the same disk.
    fn update_disks(&mut self, rows: Result<Vec<DiskRow>, Trouble>) {
        let l = self.lang;
        // Another disk can appear under the same name, so hardware counts as well.
        type Known = (PathBuf, u64, Option<String>, Option<String>);
        let known = |rows: &Option<Result<Vec<DiskRow>, Trouble>>| -> Option<Vec<Known>> {
            let rows = rows.as_ref()?.as_ref().ok()?;
            let key = |r: &DiskRow| (r.path.clone(), r.size, r.model.clone(), r.serial.clone());
            Some(rows.iter().map(key).collect())
        };
        let before = known(&self.disks);
        let chosen = self.disk_cursor.at.checked_sub(PICK_ACTIONS);
        let chosen = chosen.and_then(|i| before.as_ref()?.get(i).cloned());
        self.disks = Some(rows);
        self.ask_health();
        let Some(now) = known(&self.disks) else {
            return;
        };
        if let Some(chosen) = &chosen
            && let Some(i) = now.iter().position(|p| p == chosen)
        {
            self.disk_cursor.at = i + PICK_ACTIONS;
        }
        // The first list is not news.
        let Some(before) = before else {
            return;
        };
        let added: Vec<_> = now
            .iter()
            .filter(|p| !before.contains(p))
            .cloned()
            .collect();
        let removed: Vec<_> = before.into_iter().filter(|p| !now.contains(p)).collect();
        for (path, ..) in &added {
            self.fresh.insert(path.clone(), Instant::now());
            self.message = Some(format!(
                "{}: {}",
                l.t("New disk connected"),
                link::name(path, l)
            ));
        }
        for (path, ..) in &removed {
            self.fresh.remove(path);
            self.message = Some(format!("{}: {}", l.t("Disk removed"), link::name(path, l)));
            let shown = match &self.disk {
                Some(Ok(d)) => Some(&d.path),
                Some(Err((p, _))) => Some(p),
                None => None,
            };
            if shown == Some(path) {
                self.disk = None;
                self.slot_cursor = Cursor::default();
            }
            if self.probe.as_ref().is_some_and(|p| p.target.path == *path) {
                self.lose();
            }
        }
        let now: Vec<PathBuf> = now.into_iter().map(|k| k.0).collect();
        if let Some(lost) = &mut self.lost {
            // A name that was taken over by another disk is worth a look again.
            lost.others.retain(|p| !added.iter().any(|k| k.0 == *p));
        }
        self.look_for_lost(&now);
    }

    /// The disk being used is gone. Stop reading it and wait for its return.
    fn lose(&mut self) {
        if self.lost.is_some() {
            return;
        }
        let resume = match self.task() {
            Some(Task::Scan(depth)) => Some(depth),
            _ => None,
        };
        self.lose_with(resume);
    }

    pub(super) fn lose_with(&mut self, resume: Option<Depth>) {
        let l = self.lang;
        if let Some(job) = &self.engine.job {
            job.monitor.stop();
        }
        if let Some(job) = &self.engine.scan_job {
            job.monitor.stop();
        }
        let others = match &self.disks {
            Some(Ok(rows)) => rows.iter().map(|r| r.path.clone()).collect(),
            _ => HashSet::new(),
        };
        self.lost = Some(Lost { resume, others });
        self.preview = None;
        self.dialogs.clear();
        let note = if resume.is_some() {
            l.t("The disk was disconnected. Plug it in again to continue.")
        } else {
            l.t("The disk was disconnected. Plug it in again. It is checked before it is used.")
        };
        let mut form = Form::new(
            FormId::Lost,
            l.t("Disconnected"),
            vec![
                Field::Strong(note.into()),
                Field::Note(
                    l.t("Progress saved by a full scan is kept. Nothing unread is mixed into the results.",
                    )
                    .into(),
                ),
                Field::Gap,
                Field::Buttons {
                    labels: vec![l.t("Do not wait").into()],
                    at: 0,
                },
            ],
        );
        form.alert = true;
        self.dialogs.push(Dialog::Form(form));
    }

    /// Check a newly connected disk, or the same path returning, against the lost one.
    fn look_for_lost(&mut self, now: &[PathBuf]) {
        let (Some(lost), Some(probe)) = (&self.lost, &self.probe) else {
            return;
        };
        if self.engine.job.is_some() || self.candidate.is_some() {
            return;
        }
        if let Some(path) = now.iter().find(|p| !lost.others.contains(*p)) {
            self.engine
                .recognize(path.clone(), probe.target.clone(), probe.seen.clone());
        }
    }

    fn recognized(&mut self, path: PathBuf, result: Result<Match, Trouble>) {
        let l = self.lang;
        let name = link::name(&path, l);
        let Some(lost) = &mut self.lost else {
            return;
        };
        // Whatever the answer, this connection is not examined again.
        lost.others.insert(path.clone());
        match result {
            Ok(Match::Same) => self.rejoin(path),
            Ok(Match::Unsure) => {
                self.candidate = Some(path);
                let fields = vec![
                    Field::Note(format!(
                        "{name}: {}",
                        l.t("Its size and first contents match the lost disk, but no serial number confirms it. It could be a copy.",
                        )
                    )),
                    Field::Gap,
                    Field::Buttons {
                        labels: vec![
                            l.t("Same disk: continue").into(),
                            l.t("No").into(),
                        ],
                        at: 1,
                    },
                ];
                let title = l.t("Is this the same disk?");
                self.dialogs.push(Dialog::Form(Form::new(FormId::Rejoin, title, fields)));
            }
            Ok(Match::Different) => self.notice(
                l.t("A different disk"),
                true,
                vec![Field::Note(format!(
                    "{name}: {}",
                    l.t("Its size or contents differ from the lost disk, so the work does not continue. Plug in the original disk.",
                    )
                ))],
            ),
            Err(t) => self.trouble(l.t("The new disk could not be checked"), &t),
        }
    }

    /// Continue on the disk under its new name. The engine checks it again from the start.
    fn rejoin(&mut self, path: PathBuf) {
        let resume = self.lost.take().and_then(|l| l.resume);
        self.candidate = None;
        self.dialogs.retain(
            |d| !matches!(d, Dialog::Form(f) if matches!(f.id, FormId::Lost | FormId::Rejoin)),
        );
        if let Some(probe) = &mut self.probe {
            probe.target.path = path;
            self.rejoining = Some(resume);
            self.engine.probe(probe.target.clone());
        }
    }

    /// Whether the target can still be reached, asked when a job ends unexpectedly.
    fn target_gone(&self) -> bool {
        let Some(path) = self.probe.as_ref().map(|p| &p.target.path) else {
            return false;
        };
        // Both must agree: a listing can miss a disk, and an image file is never listed.
        let listed = link::disks().is_ok_and(|now| now.iter().any(|r| r.path == *path));
        !listed && !path.try_exists().unwrap_or(false)
    }

    // ---- choosing a target ----

    pub(super) fn slots(&self) -> Vec<Slot> {
        let Some(Ok(disk)) = &self.disk else {
            return Vec::new();
        };
        let mut out: Vec<(u64, Slot)> = disk
            .regions
            .iter()
            .enumerate()
            .map(|(i, r)| (r.start, Slot::Region(i)))
            .chain(
                region::gaps(&disk.regions, disk.size)
                    .into_iter()
                    .map(|(start, len)| (start, Slot::Gap(start, len))),
            )
            .collect();
        if !disk.deep {
            out.push((u64::MAX, Slot::Search));
        }
        out.sort_by_key(|(start, _)| *start);
        out.into_iter().map(|(_, slot)| slot).collect()
    }

    fn usable(&self, slot: Slot) -> bool {
        match (slot, &self.disk) {
            (Slot::Region(i), Some(Ok(d))) => {
                region::describe(d.regions[i].fs, self.lang).1 && d.refused[i].is_none()
            }
            _ => false,
        }
    }

    fn left_rows(&self) -> usize {
        match self.place {
            Place::Pick if self.browsing => self.images.entries.len() + 1,
            Place::Pick => {
                PICK_ACTIONS
                    + self
                        .disks
                        .as_ref()
                        .and_then(|d| d.as_ref().ok())
                        .map_or(0, Vec::len)
            }
            Place::Files => self.list.as_ref().map_or(0, |l| l.items.len()),
            Place::Times => self.list.as_ref().map_or(0, |l| l.times.len()),
        }
    }

    fn right_rows(&self) -> usize {
        match self.place {
            Place::Pick => self.slots().len(),
            Place::Files => self.folder.entries.len(),
            Place::Times => self.trace.len(),
        }
    }

    fn cursor(&mut self, side: Side) -> &mut Cursor {
        match (self.place, side) {
            (Place::Pick, Side::Left) if self.browsing => &mut self.images.cursor,
            (Place::Pick, Side::Left) => &mut self.disk_cursor,
            (Place::Pick, Side::Right) => &mut self.slot_cursor,
            (Place::Files, Side::Left) => &mut self.file_cursor,
            (Place::Files, Side::Right) => &mut self.folder.cursor,
            (Place::Times, Side::Left) => &mut self.time_cursor,
            (Place::Times, Side::Right) => &mut self.trace_cursor,
        }
    }

    fn open_target(&mut self, path: PathBuf) {
        self.disk = None;
        self.slot_cursor = Cursor::default();
        self.engine.open(path, false);
    }

    fn copy_to_disk_form(&mut self) {
        let l = self.lang;
        let Some(probe) = &self.probe else {
            self.say("Choose a target first.");
            return;
        };
        let Some(entry) = self.folder.entries.get(self.folder.cursor.at) else {
            self.say("Select a local file on the right side first.");
            return;
        };
        if entry.kind != Kind::File {
            self.say("Select a local file on the right side first.");
            return;
        }
        let Some(local_file) = self.folder.chosen(self.folder.cursor.at) else {
            self.say("Select a local file on the right side first.");
            return;
        };
        let file_name = entry.name.to_string_lossy().into_owned();
        let dir = match (&self.found, &self.list) {
            (Some(found), Some(list)) if !list.flat => found.folder_path(list.folder),
            _ => "/".to_owned(),
        };
        let dest_path = format!("{}/{}", dir.trim_end_matches('/'), file_name);
        let source_path = probe.target.path.clone();
        let offset = probe.target.region.start;
        let len = probe.target.region.len;

        let (plan, overwrite) = match crate::fs_write::dry_run_put_file(
            &source_path,
            offset,
            len,
            &local_file,
            &dest_path,
            false,
        ) {
            Ok(p) => (p, false),
            Err(e) if e.to_string().contains("already exists") => {
                match crate::fs_write::dry_run_put_file(
                    &source_path,
                    offset,
                    len,
                    &local_file,
                    &dest_path,
                    true,
                ) {
                    Ok(p) => (p, true),
                    Err(e2) => {
                        self.trouble(l.t("Cannot copy file to disk"), &Trouble::from(e2));
                        return;
                    }
                }
            }
            Err(e) => {
                self.trouble(l.t("Cannot copy file to disk"), &Trouble::from(e));
                return;
            }
        };

        let pending = PendingCopy {
            source_path,
            offset,
            len,
            local_file,
            dest_path,
            expected_name: file_name,
            overwrite,
            plan,
        };
        let form = self.build_copy_form(&pending, None);
        self.pending_copy = Some(pending);
        self.dialogs.push(Dialog::Form(form));
    }

    fn build_copy_form(&self, pending: &PendingCopy, error: Option<&str>) -> Form {
        let l = self.lang;
        let mut fields = Vec::new();
        if let Some(msg) = error {
            fields.push(Field::Strong(msg.to_owned()));
            fields.push(Field::Gap);
        }
        fields.extend([
            Field::Note(format!(
                "{}: {}",
                l.t("Source file"),
                pending.local_file.display()
            )),
            Field::Note(format!("{}: {}", l.t("Target"), pending.dest_path)),
            Field::Note(format!(
                "{}: {}",
                l.t("Filesystem"),
                pending.plan.filesystem
            )),
            Field::Note(format!(
                "{}: {} ({} B)",
                l.t("Size"),
                short(pending.plan.size_bytes),
                grouped(pending.plan.size_bytes)
            )),
            Field::Note(format!(
                "{}: {} {}(s)",
                l.t("Allocated units"),
                pending.plan.allocated_units,
                pending.plan.unit_kind
            )),
        ]);
        if pending.overwrite {
            fields.push(Field::Strong(l.t("Overwrites existing file!").into()));
        }
        fields.extend([
            Field::Gap,
            Field::Note(
                l.t("Disk-only write: the OS kernel is not notified.")
                    .into(),
            ),
            Field::Note(format!(
                "{} {}",
                l.t("Type the exact filename below to confirm:"),
                pending.expected_name
            )),
            Field::Text {
                label: l.t("Confirm name").into(),
                input: Input::default(),
            },
            Field::Gap,
            Field::Buttons {
                labels: vec![l.t("Write to disk").into(), l.t("Cancel").into()],
                at: 1,
            },
        ]);
        let mut form = Form::new(FormId::CopyToDisk, l.t("Copy local file to disk"), fields);
        form.alert = pending.overwrite;
        form
    }

    fn refresh_after_fs_write(&mut self) {
        if let Some(probe) = &self.probe {
            let (depth, only) = match &self.found {
                Some(f) => (f.depth, f.only.clone()),
                None => (Depth::Quick, Vec::new()),
            };
            self.engine
                .scan(probe.target.clone(), self.catalog.clone(), depth, only);
        }
    }

    fn open_part_editor(&mut self) {
        let Some(Ok(disk)) = &self.disk else {
            self.say("Open a disk or image first.");
            return;
        };
        let path = disk.path.clone();
        match link::load_part_plan(&path) {
            Ok(plan) => {
                self.part_editor = Some(super::part_ui::PartEditor::new(plan));
            }
            Err(e) => {
                let trouble = Trouble::from(e);
                self.trouble(self.lang.t("Cannot open partition editor"), &trouble);
            }
        }
    }

    fn open_sector_map(&mut self) {
        let chosen = if self.place == Place::Pick {
            if self.side == Side::Right
                && let Some(Slot::Region(i)) = self.slots().get(self.slot_cursor.at).copied()
                && let Some(Ok(disk)) = &self.disk
                && let Some(reg) = disk.regions.get(i)
            {
                Some((disk.path.clone(), Some((reg.start, reg.len)), None))
            } else if let Some(Ok(disk)) = &self.disk {
                Some((disk.path.clone(), None, None))
            } else {
                self.chosen_disk().map(|d| (d.path.clone(), None, None))
            }
        } else if let Some(probe) = &self.probe {
            let reg = &probe.target.region;
            let range = if reg.origin == Origin::Whole {
                None
            } else {
                Some((reg.start, reg.len))
            };
            Some((
                probe.target.path.clone(),
                range,
                probe.target.unlock.clone(),
            ))
        } else if let Some(Ok(disk)) = &self.disk {
            Some((disk.path.clone(), None, None))
        } else {
            None
        };
        let Some((path, range, unlock)) = chosen else {
            self.say("Open a disk or image first.");
            return;
        };
        let label = link::name(&path, self.lang);
        match link::open_sector_reader(&path, range, unlock.as_ref()) {
            Ok(reader) => {
                match super::map_ui::SectorMapView::open(reader, label, 80, 24, self.charset) {
                    Ok(view) => self.sector_map = Some(view),
                    Err(e) => {
                        let trouble = Trouble::from(e);
                        self.trouble(self.lang.t("Cannot open sector map"), &trouble);
                    }
                }
            }
            Err(e) => {
                let trouble = Trouble::from(e);
                self.trouble(self.lang.t("Cannot open sector map"), &trouble);
            }
        }
    }

    fn pick_left(&mut self) {
        if self.browsing {
            // The first row leads back to the disks.
            if self.images.cursor.at == 0 {
                self.browsing = false;
                return;
            }
            let entry = self.images.cursor.at - 1;
            match self.images.entries.get(entry).map(|e| e.kind) {
                Some(Kind::File) => {
                    if let Some(path) = self.images.chosen(entry) {
                        self.open_target(path);
                    }
                }
                Some(Kind::Other) => self.say(
                    "Choose an image file or folder. Disks are in the disk list on the first row.",
                ),
                Some(_) => {
                    self.images.enter(entry, 1);
                }
                None => {}
            }
        } else if self.disk_cursor.at == 0 {
            self.browsing = true;
            self.images.cursor = Cursor { at: 1, top: 0 };
        } else if self.disk_cursor.at == 1 {
            self.path_form();
        } else if let Some(Ok(rows)) = &self.disks
            && let Some(row) = rows.get(self.disk_cursor.at - PICK_ACTIONS)
        {
            let path = row.path.clone();
            self.open_target(path);
        }
    }

    fn pick_right(&mut self) {
        let Some(slot) = self.slots().get(self.slot_cursor.at).copied() else {
            return;
        };
        let Some(Ok(disk)) = &self.disk else {
            return;
        };
        match slot {
            Slot::Search => {
                let path = disk.path.clone();
                self.engine.open(path, true);
            }
            Slot::Gap(..) => self.say("Unassigned space. Choose a range marked ext."),
            Slot::Region(i) => {
                if let Some(t) = disk.refused[i].clone() {
                    let title = self.lang.t("Range not available");
                    self.trouble(title, &t);
                } else if self.usable(slot) {
                    let target = Target::new(disk.path.clone(), disk.regions[i].clone());
                    self.engine.probe(target);
                } else {
                    self.say(
                        "This kind of range is not supported. Only ext3 and ext4 can be scanned.",
                    );
                }
            }
        }
    }

    pub(super) fn default_catalog(&self, target: &Target) -> PathBuf {
        let name = target.path.file_name().unwrap_or("source".as_ref());
        let suffix = match target.region.origin {
            Origin::Whole => String::new(),
            Origin::Mbr(n) | Origin::Gpt(n) => format!("-p{n}"),
            Origin::Found => format!("-at{}", target.region.start),
        };
        let mut file = name.to_owned();
        file.push(format!("{suffix}.necrofs.sqlite"));
        self.home.join(file)
    }

    // ---- dialogs ----

    /// Any path the system understands, for disks the list does not know.
    fn path_form(&mut self) {
        let l = self.lang;
        let fields = vec![
            Field::Note(
                l.t("Type the path of a disk or image that is not listed. It is opened read-only.")
                    .into(),
            ),
            Field::Gap,
            Field::Text {
                label: l.t("Path").into(),
                input: Input::default(),
            },
            Field::Gap,
            Field::Buttons {
                labels: vec![l.t("Open").into(), l.t("Cancel").into()],
                at: 0,
            },
        ];
        self.dialogs.push(Dialog::Form(Form::new(
            FormId::Path,
            l.t("Type a path"),
            fields,
        )));
    }

    pub(super) fn scan_form(&mut self) {
        let Some(probe) = &self.probe else {
            self.say("Choose a target first.");
            self.place = Place::Pick;
            return;
        };
        let l = self.lang;
        let quick_done = self.found.as_ref().is_some_and(|f| f.depth == Depth::Quick);
        let mut fields = vec![
            Field::Strong(target_line(&probe.target, l)),
            Field::Note(format!(
                "{}: {}",
                l.t("Path"),
                text::show(probe.target.path.as_os_str().as_encoded_bytes())
            )),
            Field::Note(
                l.t("Read directly and read-only. It is never mounted and nothing is written to it.",
                )
                .into(),
            ),
        ];
        if !probe.opened.warnings.is_empty() {
            fields.push(Field::Note(format!(
                "{}: {}",
                l.t("Notes"),
                probe.opened.warnings.join(" ")
            )));
        }
        let unfinished = link::unfinished(&self.catalog);
        let full = quick_done || unfinished;
        if unfinished {
            fields.push(Field::Strong(
                l.t("An earlier full scan was interrupted. A full scan goes on from there.")
                    .into(),
            ));
        }
        fields.extend([
            Field::Gap,
            Field::Choice {
                label: l.t("Quick scan").into(),
                note: l
                    .t("Reads the journal, the filesystem's own change log. Skips free space and the full source hash. An estimate.",
                    )
                    .into(),
                on: !full,
            },
            Field::Choice {
                label: l.t("Full scan").into(),
                note: l
                    .t("Reads the journal, orphan maps, free space and the full source hash. Needed for recovery. Large ranges take long.",
                    )
                    .into(),
                on: full,
            },
            Field::Choice {
                label: l.t("Find specific file (fast)").into(),
                note: l
                    .t("Enter a path, filename, or glob (like *.docx). Skips full-source hashing and free-space carving.",
                    )
                    .into(),
                on: false,
            },
            Field::Gap,
            Field::Text {
                label: l.t("Catalog").into(),
                input: Input::new(&self.catalog.to_string_lossy()),
            },
            Field::Note(
                l.t("A new file for full scan results. Keep it off the source disk.",
                )
                .into(),
            ),
            Field::Buttons {
                labels: vec![
                    l.t("Start").into(),
                    l.t("Cancel").into(),
                ],
                at: 0,
            },
        ]);
        let mut form = Form::new(FormId::Scan, l.t("Confirm target and scan"), fields);
        if full {
            form.focus += 1;
        }
        self.dialogs.push(Dialog::Form(form));
    }

    fn only_form(&mut self) {
        let l = self.lang;
        let fields = vec![
            Field::Note(
                l.t("Type a path, filename, or glob pattern (comma-separated for multiple). Example: /work/report.pdf or *.docx",
                )
                .into(),
            ),
            Field::Gap,
            Field::Text {
                label: l.t("Pattern").into(),
                input: Input::default(),
            },
            Field::Gap,
            Field::Buttons {
                labels: vec![l.t("Find").into(), l.t("Cancel").into()],
                at: 0,
            },
        ];
        self.dialogs.push(Dialog::Form(Form::new(
            FormId::Only,
            l.t("Find specific file (fast)"),
            fields,
        )));
    }

    fn quick_find_form(&mut self) {
        let picked = if self.place == Place::Pick {
            if let Some(Ok(disk)) = &self.disk
                && let Some(Slot::Region(i)) = self.slots().get(self.slot_cursor.at)
                && self.usable(Slot::Region(*i))
            {
                Some(Target::new(disk.path.clone(), disk.regions[*i].clone()))
            } else {
                self.probe.as_ref().map(|p| p.target.clone())
            }
        } else {
            self.probe.as_ref().map(|p| p.target.clone())
        };
        let Some(target) = picked else {
            return self.say("Choose a range on the right first, then press O.");
        };
        self.pending_only_target = Some(target);
        self.only_form();
    }

    fn start_scan(&mut self, depth: Depth) {
        self.start_scan_only(depth, Vec::new());
    }

    fn start_scan_only(&mut self, depth: Depth, only: Vec<String>) {
        if let Some(probe) = &self.probe {
            self.had_results_before_stream = self.found.is_some();
            if let (Some(old), Some(list)) = (&self.found, &self.list) {
                self.carried_marks = list
                    .marked_rows()
                    .iter()
                    .map(|&i| carried(&old.rows[i]))
                    .collect();
            } else {
                self.carried_marks.clear();
            }
            let mut empty_found = Findings::empty(depth, only.clone());
            let list = Listing::new(&mut empty_found);
            self.found = Some(empty_found);
            self.list = Some(list);
            self.traced = None;
            (self.file_cursor, self.time_cursor) = Default::default();
            self.place = Place::Files;
            self.side = Side::Left;
            self.manual_pause = false;
            self.paused_for_job = false;
            self.keep_stream_on_stop = false;
            self.scan_partial = false;
            self.telemetry = crate::progress::Telemetry::new(probe.target.region.len);
            self.engine
                .scan(probe.target.clone(), self.catalog.clone(), depth, only);
            self.say("Live scan started. Browse and recover while scanning (z pause, Z stop).");
        }
    }

    /// Positions in `ENGINES` the filter offers.
    fn shown_engines(&self) -> Vec<usize> {
        let has_live = self.found.as_ref().is_some_and(|f| {
            f.rows
                .iter()
                .any(|c| c.event.evidence.engine == crate::fs_ext::history::Engine::Live)
        });
        let fat = self.found.as_ref().is_some_and(|f| {
            f.rows
                .iter()
                .any(|c| c.event.evidence.engine == crate::fs_ext::history::Engine::Directory)
        });
        let mac = self.found.as_ref().is_some_and(|f| {
            f.rows.iter().any(|c| {
                matches!(
                    c.event.evidence.engine,
                    crate::fs_ext::history::Engine::Snapshot
                        | crate::fs_ext::history::Engine::Checkpoint
                )
            })
        });
        let ntfs = self.found.as_ref().is_some_and(|f| {
            f.rows
                .iter()
                .any(|c| c.event.evidence.engine == crate::fs_ext::history::Engine::Mft)
        });
        let mut shown = if ntfs {
            vec![7]
        } else if fat {
            vec![4]
        } else if mac {
            vec![5, 6, 0, 1]
        } else {
            (0..4).collect()
        };
        if has_live {
            shown.push(8);
        }
        shown
    }

    fn filter_form(&mut self) {
        let shown = self.shown_engines();
        let Some(list) = &self.list else {
            return self.no_results();
        };
        let l = self.lang;
        let f = &list.filter;
        let field = |label: &'static str, value: String| Field::Text {
            label: l.t(label).into(),
            input: Input::new(&value),
        };
        let time = |t: Option<i64>| t.map(text::when).unwrap_or_default();
        let span = |(from, before): (Option<i64>, Option<i64>)| match (from, before) {
            (Some(a), Some(b)) => format!("{}..{}", text::when(a), text::when(b)),
            (Some(a), None) => text::when(a),
            (None, Some(b)) => format!("..{}", text::when(b)),
            (None, None) => String::new(),
        };
        let short_engines = [
            l.t("journal"),
            l.t("orphan"),
            l.t("carved"),
            "Git/Vim",
            "FAT/exFAT",
            l.t("snapshot"),
            l.t("checkpoint"),
            "NTFS MFT",
            l.t("live"),
        ];
        let kind_labels = [l.t("live"), l.t("del"), l.t("prev")];
        let fields = vec![
            Field::Note(
                l.t("Only files matching every condition are shown. Marks are kept. Dates: 2026-01-31 or 2026-01-31 09:30",
                )
                .into(),
            ),
            Field::Gap,
            field("Deleted from", time(f.after)),
            field("Deleted before", time(f.before)),
            field("Owner uid", f.uid.map(|u| u.to_string()).unwrap_or_default()),
            field("Name", f.name.clone()),
            Field::Checks {
                label: l.file_kind_header().to_owned(),
                items: kind_labels
                    .iter()
                    .zip(f.kinds)
                    .map(|(k, on)| ((*k).to_owned(), on))
                    .collect(),
                at: 0,
            },
            Field::Checks {
                label: l.t("State").into(),
                items: STATES
                    .iter()
                    .zip(f.states)
                    .map(|(s, on)| (l.state(s).to_owned(), on))
                    .collect(),
                at: 0,
            },
            Field::Checks {
                label: l.t("Found by").into(),
                items: shown
                    .iter()
                    .filter_map(|&i| Some(((*short_engines.get(i)?).to_owned(), *f.engines.get(i)?)))
                    .collect(),
                at: 0,
            },
            Field::Checks {
                label: l.t("Flags").into(),
                items: FLAGS
                    .iter()
                    .zip(f.flags)
                    .map(|((_, badge), on)| ((*badge).to_owned(), on))
                    .collect(),
                at: 0,
            },
            Field::Note(l.t("The file's own dates: FROM, FROM..BEFORE or ..BEFORE").into()),
            field("Created", span(f.macb[0])),
            field("Modified", span(f.macb[1])),
            field("Changed", span(f.macb[2])),
            field("Accessed", span(f.macb[3])),
            Field::Gap,
            Field::Buttons {
                labels: vec![
                    l.t("Apply").into(),
                    l.t("Show all").into(),
                    l.t("Cancel").into(),
                ],
                at: 0,
            },
        ];
        self.dialogs.push(Dialog::Form(Form::new(
            FormId::Filter,
            l.t("Filter"),
            fields,
        )));
    }

    /// Read the filter dialog. The error names the field that could not be understood.
    fn read_filter(&self, form: &Form) -> Result<Filter, String> {
        let l = self.lang;
        let time = |nth: usize, label: &str| match form.input(nth).trim() {
            "" => Ok(None),
            s => text::instant(s)
                .map(Some)
                .ok_or_else(|| format!("{label}: {}", l.t("write a date like 2026-01-31."))),
        };
        let uid = match form.input(2).trim() {
            "" => None,
            s => Some(
                s.parse()
                    .map_err(|_| l.t("The owner must be a number.").to_owned())?,
            ),
        };
        let kinds: [bool; 3] = form.checks(0).try_into().unwrap_or([true; 3]);
        let states: [bool; 5] = form.checks(1).try_into().unwrap_or([true; 5]);
        // Engines the dialog did not offer stay accepted.
        let mut engines = [true; 9];
        for (&i, on) in self.shown_engines().iter().zip(form.checks(2)) {
            if let Some(slot) = engines.get_mut(i) {
                *slot = on;
            }
        }
        let flags: [bool; 4] = form.checks(3).try_into().unwrap_or([false; 4]);
        let date = |s: &str, label: &str| match s.trim() {
            "" => Ok(None),
            s => text::instant(s)
                .map(Some)
                .ok_or_else(|| format!("{label}: {}", l.t("write a date like 2026-01-31."))),
        };
        let mut macb = [(None, None); MACB];
        for (i, label) in ["Created", "Modified", "Changed", "Accessed"]
            .into_iter()
            .enumerate()
        {
            let typed = form.input(4 + i);
            let label = l.t(label);
            macb[i] = match typed.split_once("..") {
                Some((from, before)) => (date(from, label)?, date(before, label)?),
                None => (date(typed, label)?, None),
            };
        }
        Ok(Filter {
            after: time(0, l.t("Deleted from"))?,
            before: time(1, l.t("Deleted before"))?,
            uid,
            name: form.input(3).trim().to_owned(),
            kinds,
            states,
            engines,
            flags,
            macb,
        })
    }

    fn set_filter(&mut self, filter: Filter) {
        let row = self.current();
        if let (Some(found), Some(list)) = (&mut self.found, &mut self.list) {
            list.filter = filter;
            list.refilter(found);
            // A folder that no longer shows anything gives way to its parent.
            while !list.flat && list.folder != 0 && found.folders[list.folder].count == 0 {
                list.folder = found.folders[list.folder].parent;
            }
            list.arrange(found);
        }
        self.show(row);
    }

    fn sort_form(&mut self) {
        let Some(list) = &self.list else {
            return self.no_results();
        };
        let l = self.lang;
        let mut fields: Vec<Field> = [
            (SortKey::Name, l.t("Name")),
            (SortKey::Size, l.t("Size")),
            (SortKey::Deleted, l.t("Deletion time")),
            (SortKey::State, l.t("State")),
        ]
        .into_iter()
        .map(|(key, label)| Field::Choice {
            label: label.into(),
            note: String::new(),
            on: key == list.sort,
        })
        .collect();
        let reversed = if self.place == Place::Times {
            list.newest_first
        } else {
            list.descending
        };
        fields.extend([
            Field::Checks {
                label: l.t("Reverse").into(),
                items: vec![(l.t("largest or latest first").into(), reversed)],
                at: 0,
            },
            Field::Gap,
            Field::Buttons {
                labels: vec![l.t("Sort").into(), l.t("Cancel").into()],
                at: 0,
            },
        ]);
        let mut form = Form::new(FormId::Sort, l.t("Sort"), fields);
        form.focus = form.choice();
        self.dialogs.push(Dialog::Form(form));
    }

    fn text_form(&mut self, id: FormId) {
        if self.list.is_none() {
            return self.no_results();
        }
        let l = self.lang;
        let (title, note, value) = match id {
            FormId::Mark => (
                l.t("Mark by pattern"),
                l.t("Marks matching files in the current list. Example: *.py"),
                "*".to_owned(),
            ),
            FormId::Unmark => (
                l.t("Unmark by pattern"),
                l.t("Unmarks matching files in the current list. Example: *.tmp"),
                "*".to_owned(),
            ),
            _ => (
                l.t("Find by name"),
                l.t("Part of a name, or a pattern like *.py, in every folder. n next, N previous"),
                self.find.clone(),
            ),
        };
        let fields = vec![
            Field::Note(note.into()),
            Field::Gap,
            Field::Text {
                label: l.t("Name").into(),
                input: Input::new(&value),
            },
            Field::Gap,
            Field::Buttons {
                labels: vec![l.t("OK").into(), l.t("Cancel").into()],
                at: 0,
            },
        ];
        self.dialogs
            .push(Dialog::Form(Form::new(id, title, fields)));
    }

    fn quit_form(&mut self) {
        let l = self.lang;
        let mut fields = vec![Field::Note(if self.task().is_some() {
            l.t("Stop the current job and quit? An unfinished recovery folder is removed.")
                .into()
        } else {
            l.t("Quit necrofs?").into()
        })];
        fields.extend([
            Field::Gap,
            Field::Buttons {
                labels: vec![l.t("Quit").into(), l.t("Stay").into()],
                at: 0,
            },
        ]);
        self.dialogs
            .push(Dialog::Form(Form::new(FormId::Quit, l.t("Quit"), fields)));
    }

    fn stop_form(&mut self) {
        let l = self.lang;
        let fields = vec![
            Field::Note(
                l.t("Stop the current job? The source is not affected.")
                    .into(),
            ),
            Field::Gap,
            Field::Buttons {
                labels: vec![l.t("Stop").into(), l.t("Continue").into()],
                at: 1,
            },
        ];
        self.dialogs
            .push(Dialog::Form(Form::new(FormId::Stop, l.t("Stop"), fields)));
    }

    fn no_results(&mut self) {
        self.say("No results yet. Press F2 to scan.");
    }

    // ---- recovery ----

    fn recover_form(&mut self) {
        let (Some(probe), Some(found), Some(list)) = (&self.probe, &self.found, &self.list) else {
            return self.no_results();
        };
        let l = self.lang;
        if found.depth == Depth::Quick {
            let fields = vec![
                Field::Note(l.t("A quick scan is an estimate and cannot start a recovery. A full scan records the source hash and checks each file first.",
                ).into()),
                Field::Note(l.t("Your marks carry over to the full scan.").into()),
                Field::Gap,
                Field::Buttons {
                    labels: vec![l.t("Run full scan").into(), l.t("Cancel").into()],
                    at: 0,
                },
            ];
            self.dialogs.push(Dialog::Form(Form::new(
                FormId::NeedFull,
                l.t("Full scan needed"),
                fields,
            )));
            return;
        }
        let mut chosen = list.marked_rows();
        if chosen.is_empty() {
            chosen.extend(self.current());
        }
        if chosen.is_empty() {
            self.say("Mark files with the space bar first.");
            return;
        }
        let rows_arc = Arc::clone(&found.rows);
        let only = found.only.clone();
        let tally = Tally::of_rows(chosen.iter().filter_map(|&i| rows_arc.get(i)));
        let bytes = chosen
            .iter()
            .filter_map(|&i| rows_arc.get(i))
            .fold(0u64, |n, c| n.saturating_add(c.event.size));
        let folder = self.folder.unused("recovered");
        self.recover_base = folder.clone();
        self.recover_target = RecoverTarget::Folder;
        let fields = vec![
            Field::Strong(format!(
                "{} {} ({}) · {} {}",
                l.t("Files"),
                tally.total(),
                tally.kind_line(l),
                grouped(bytes),
                l.t("bytes")
            )),
            Field::Note(tally.line(l)),
            Field::Gap,
            Field::Choice {
                label: l.t("Folder").into(),
                note: l
                    .t("Intact live and verified files go under files/. Everything else goes under files_partial/.")
                    .into(),
                on: true,
            },
            Field::Choice {
                label: l.t("Archive (.tar.zst)").into(),
                note: l
                    .t("Single compressed archive with manifest, log, and SHA256SUMS.")
                    .into(),
                on: false,
            },
            Field::Choice {
                label: l.t("Disk image (.img)").into(),
                note: l
                    .t("Fresh GPT disk image formatted in pure Rust with files copied mount-free.")
                    .into(),
                on: false,
            },
            Field::Select {
                label: l.t("Image FS").into(),
                items: vec!["FAT32", "exFAT", "Ext4", "NTFS"],
                at: 0,
            },
            Field::Text {
                label: l.t("Destination").into(),
                input: Input::new(&folder.to_string_lossy()),
            },
            Field::Strong(String::new()),
            Field::Checks {
                label: l.t("Names").into(),
                items: vec![(
                    l.t("change names Windows or exFAT cannot hold").into(),
                    false,
                )],
                at: 0,
            },
            Field::Gap,
            Field::Buttons {
                labels: vec![l.t("Start recovery").into(), l.t("Cancel").into()],
                at: 0,
            },
        ];
        self.order = Some(Order {
            from: probe.target.clone(),
            catalog: self.catalog.clone(),
            folder,
            kind: RecoverTarget::Folder,
            only,
            portable: false,
            all: rows_arc,
            chosen: Arc::new(chosen),
        });
        self.dialogs.push(Dialog::Form(Form::new(
            FormId::Recover,
            l.t("Recover"),
            fields,
        )));
        self.recheck();
    }

    fn recover_suggestion(base: &Path, kind: RecoverTarget) -> PathBuf {
        let mut s = base.as_os_str().to_owned();
        match kind {
            RecoverTarget::Folder => {}
            RecoverTarget::Archive => s.push(".tar.zst"),
            RecoverTarget::DiskImage(_) => s.push(".img"),
        }
        PathBuf::from(s)
    }

    fn selected_recover_target(form: &Form) -> RecoverTarget {
        use crate::part_format::FsType;
        match form.choice() {
            1 => RecoverTarget::Archive,
            2 => {
                let fs = [FsType::Fat32, FsType::Exfat, FsType::Ext4, FsType::Ntfs]
                    [form.select(0).min(3)];
                RecoverTarget::DiskImage(fs)
            }
            _ => RecoverTarget::Folder,
        }
    }

    /// Ask the engine about the destination now typed in the recovery dialog.
    fn recheck(&mut self) {
        let (kind, prev_kind, base) = {
            let Some(Dialog::Form(form)) = self.dialogs.last() else {
                return;
            };
            (
                Self::selected_recover_target(form),
                self.recover_target,
                self.recover_base.clone(),
            )
        };
        if kind != prev_kind {
            let old_sug = Self::recover_suggestion(&base, prev_kind)
                .to_string_lossy()
                .into_owned();
            let new_sug = Self::recover_suggestion(&base, kind)
                .to_string_lossy()
                .into_owned();
            if let Some(Dialog::Form(form)) = self.dialogs.last_mut()
                && let Some(Field::Text { input, .. }) = form
                    .fields
                    .iter_mut()
                    .find(|f| matches!(f, Field::Text { .. }))
                && input.text == old_sug
            {
                *input = Input::new(&new_sug);
            }
            self.recover_target = kind;
        }
        let Some(Dialog::Form(form)) = self.dialogs.last() else {
            return;
        };
        let folder = PathBuf::from(form.input(0));
        let portable = form.checks(0) == [true];
        let is_partial = self.scan_running() || self.scan_partial;
        if let Some(order) = &mut self.order {
            order.folder = folder;
            order.kind = kind;
            order.portable = portable;
            self.check.ticket += 1;
            self.check.answer = None;
            if is_partial {
                self.engine.check_partial(self.check.ticket, order.clone());
            } else {
                self.engine.check(self.check.ticket, order.clone());
            }
        }
        self.show_check();
    }

    fn show_check(&mut self) {
        let l = self.lang;
        let line = match &self.check.answer {
            None => l.t("Checking the destination...").to_owned(),
            Some(Ok(p)) => format!(
                "{} · {} {} · {} {}",
                l.t("Ready"),
                l.t("needs"),
                short(p.required),
                l.t("free"),
                short(p.available)
            ),
            Some(Err(t)) => format!("{} {}", t.explain(l).0, t.detail),
        };
        if let Some(Dialog::Form(form)) = self.dialogs.last_mut()
            && form.id == FormId::Recover
            && let Some(text_idx) = form
                .fields
                .iter()
                .position(|f| matches!(f, Field::Text { .. }))
            && let Some(Field::Strong(s)) = form.fields.get_mut(text_idx + 1)
        {
            *s = line;
        }
    }

    fn exported(&mut self, done: &Exported) {
        let l = self.lang;
        let path_text = |p: &Path| text::show(p.as_os_str().as_encoded_bytes());
        match done {
            Exported::DiskImage(img) => {
                let mut fields = vec![
                    Field::Strong(format!(
                        "{} {} · {} ({} B)",
                        l.t("Files"),
                        img.files_written,
                        short(img.bytes_written),
                        grouped(img.bytes_written)
                    )),
                    Field::Note(format!("{}: {}", l.t("Image"), path_text(&img.path))),
                    Field::Note(format!(
                        "{}: {} · {} ({} B)",
                        l.t("Format"),
                        img.fs.display_name(),
                        short(img.image_bytes),
                        grouped(img.image_bytes)
                    )),
                ];
                if img.renamed_count > 0 {
                    fields.push(Field::Note(format!(
                        "{} {}",
                        l.t("Names changed for compatibility:"),
                        img.renamed_count
                    )));
                }
                self.notice(l.t("Recovery finished: disk image created"), false, fields);
                if let Some(parent) = img.path.parent() {
                    self.folder = Folder::open(parent);
                    if let Some(name) = img.path.file_name() {
                        self.folder.select(name);
                    }
                }
            }
            Exported::Archive { path, manifest } => {
                let tally = Tally::of_manifest(manifest);
                let fields = vec![
                    Field::Strong(tally.line(l)),
                    Field::Note(format!("{}: {}", l.t("Archive"), path_text(path))),
                    Field::Gap,
                    Field::Note(
                        l.t("Verified means consistent with the disk's records. Compare with any hashes kept from before the deletion. The source was the same before and after.")
                            .into(),
                    ),
                ];
                self.notice(l.t("Recovery finished: archive created"), false, fields);
                if let Some(parent) = path.parent() {
                    self.folder = Folder::open(parent);
                    if let Some(name) = path.file_name() {
                        self.folder.select(name);
                    }
                }
            }
            Exported::Folder { folder, manifest } => {
                let tally = Tally::of_manifest(manifest);
                let title = if tally.intact() == tally.total() {
                    l.t("Recovery finished: all verified")
                } else if tally.intact() == 0 {
                    l.t("Recovery finished: nothing verified")
                } else {
                    l.t("Recovery finished: only some verified")
                };
                let mut fields = vec![
                    Field::Strong(tally.line(l)),
                    Field::Note(format!("{}: {}", l.t("Folder"), path_text(folder))),
                    Field::Note(format!(
                        "manifest: {}",
                        path_text(&folder.join("manifest.json"))
                    )),
                    Field::Gap,
                ];
                let renamed = (manifest["files"].as_array().into_iter().flatten())
                    .filter(|f| {
                        f["output_changes"]
                            .as_array()
                            .is_some_and(|c| !c.is_empty())
                    })
                    .count();
                if renamed > 0 {
                    fields.push(Field::Note(format!(
                        "{} {renamed}",
                        l.t("Names changed to fit the destination, listed in the manifest:")
                    )));
                }
                if tally.intact() < tally.total() {
                    fields.push(Field::Strong(l.t("Files that were not verified are under files_partial/. They may differ from the originals. Check their damaged ranges in the manifest.",
                    ).into()));
                }
                fields.push(Field::Note(l.t("Verified means consistent with the disk's records. Compare with any hashes kept from before the deletion. The source was the same before and after.",
                ).into()));
                self.notice(title, false, fields);
                if let Some(parent) = folder.parent() {
                    self.folder = Folder::open(parent);
                    if let Some(name) = folder.file_name() {
                        self.folder.select(name);
                    }
                }
            }
        }
    }

    // ---- results ----

    /// The file under the cursor, whichever view is showing.
    pub(super) fn current(&self) -> Option<usize> {
        let list = self.list.as_ref()?;
        let item = match self.place {
            Place::Times => list.times.get(self.time_cursor.at),
            _ => list.items.get(self.file_cursor.at),
        };
        match item {
            Some(Item::File(row) | Item::Moment(row, _)) => Some(*row),
            _ => None,
        }
    }

    /// Put both views on a file, entering its folder. A hidden file leaves the cursors in range.
    fn show(&mut self, row: Option<usize>) {
        if let (Some(found), Some(list)) = (&self.found, &mut self.list) {
            if let Some(row) = row.filter(|&r| list.accepts(r)) {
                if !list.flat && list.folder != found.folder_of(row) {
                    list.folder = found.folder_of(row);
                    list.arrange(found);
                }
                let at = |items: &[Item]| items.iter().position(|i| *i == Item::File(row));
                if let Some(at) = at(&list.items) {
                    self.file_cursor.at = at;
                }
                if let Some(at) = at(&list.times) {
                    self.time_cursor.at = at;
                }
            }
            let last = list.items.len().saturating_sub(1);
            self.file_cursor.at = self.file_cursor.at.min(last);
            self.time_cursor.at = self.time_cursor.at.min(list.times.len().saturating_sub(1));
        }
    }

    fn append_scan_batch(&mut self, batch: Vec<crate::fs_ext::recovery::Candidate>) {
        if batch.is_empty() || self.lost.is_some() {
            return;
        }
        let had_rows = self.found.as_ref().is_some_and(|f| !f.rows.is_empty());
        let prev = self.current();
        if let (Some(found), Some(list)) = (&mut self.found, &mut self.list) {
            let offset = found.rows.len();
            found.append_batch(batch, list);
            if !self.carried_marks.is_empty() {
                for i in offset..found.rows.len() {
                    if self.carried_marks.contains(&carried(&found.rows[i])) {
                        list.mark(found, i, true);
                    }
                }
            }
        }
        if prev.is_some() {
            self.show(prev);
        } else if !had_rows && self.list.as_ref().is_some_and(|l| !l.items.is_empty()) {
            self.file_cursor = Cursor::default();
        }
    }

    fn receive(&mut self, mut found: Findings) {
        let mut kept = std::mem::take(&mut self.carried_marks);
        if let (Some(old), Some(list)) = (&self.found, &self.list) {
            kept.extend(list.marked_rows().iter().map(|&i| carried(&old.rows[i])));
        }
        let prev_filter = self.list.as_ref().map(|l| l.filter.clone());
        let prev_sort = self
            .list
            .as_ref()
            .map(|l| (l.sort, l.descending, l.newest_first, l.flat));
        let cursor = self
            .current()
            .and_then(|i| self.found.as_ref().map(|f| carried(&f.rows[i])));
        let mut list = Listing::new(&mut found);
        if let Some(filter) = prev_filter
            && filter.active()
        {
            list.filter = filter;
        }
        if let Some((sort, desc, newest, flat)) = prev_sort {
            list.sort = sort;
            list.descending = desc;
            list.newest_first = newest;
            list.flat = flat;
        }
        list.refilter(&mut found);
        let mut row = None;
        for i in 0..found.rows.len() {
            let id = carried(&found.rows[i]);
            if kept.contains(&id) {
                list.mark(&mut found, i, true);
            }
            if cursor.as_ref() == Some(&id) {
                row = row.or(Some(i));
            }
        }
        let l = self.lang;
        let tally = Tally::of_rows(found.rows.iter());
        let bytes = found.folders[0].bytes;
        let quick = found.depth == Depth::Quick;
        let targeted = found.depth == Depth::Targeted;
        let mut count = format!("{} {}", l.t("Files found"), found.rows.len());
        let mut fields = Vec::new();
        if found.rows.is_empty() {
            fields.push(Field::Strong(count));
        } else {
            count.push_str(&format!(" ({}) · {}", tally.kind_line(l), short(bytes)));
            fields.extend([Field::Strong(count), Field::Note(tally.line(l))]);
        }
        if !kept.is_empty() {
            fields.push(Field::Note(format!(
                "{} {} / {}",
                l.t("Marks carried over"),
                list.marked,
                kept.len()
            )));
        }
        if found.resumed {
            fields.push(Field::Note(
                l.t("Continued from the interrupted scan.").into(),
            ));
        }
        if !found.limits.is_empty() {
            fields.push(Field::Strong(format!(
                "{} {}",
                l.t("The free-space search stopped at a limit, so more deleted files may exist. Run necrofs scan with a higher limit and another catalog:"),
                found.limits.join(", ")
            )));
        }
        if !found.warnings.is_empty() {
            fields.push(Field::Note(format!(
                "{} {} (w)",
                l.t("Warnings"),
                found.warnings.len()
            )));
        }
        if quick || targeted || found.rows.is_empty() {
            fields.push(Field::Gap);
        }
        if quick {
            fields.push(Field::Note(
                l.t("An estimate from the journal only. A file missing here may still be recoverable. A full scan also searches free space.",
                )
                .into(),
            ));
        } else if targeted && found.rows.is_empty() {
            fields.push(Field::Note(
                l.t("No matching live or deleted file was found. Press F2 or choose Start full scan for a full streaming scan.",
                )
                .into(),
            ));
        } else if found.rows.is_empty() {
            fields.push(Field::Note(
                l.t("No trace of deleted files in the journal or free space. Try another range or an earlier image if you have one.",
                )
                .into(),
            ));
        }
        let mut labels = vec![l.t("Show results").to_owned()];
        if quick || (targeted && found.rows.is_empty()) {
            labels.push(l.t("Start full scan").to_owned());
        }
        fields.extend([Field::Gap, Field::Buttons { labels, at: 0 }]);
        let (id, title) = if quick {
            (FormId::QuickDone, l.t("Quick scan finished"))
        } else if targeted {
            (FormId::FullDone, l.t("Targeted scan finished"))
        } else {
            (FormId::FullDone, l.t("Full scan finished"))
        };
        self.dialogs
            .push(Dialog::Form(Form::new(id, title, fields)));
        self.found = Some(found);
        self.list = Some(list);
        self.traced = None;
        (self.file_cursor, self.time_cursor) = Default::default();
        if self.place == Place::Pick {
            self.place = Place::Files;
        }
        self.side = Side::Left;
        if row.is_none() {
            self.descend();
        }
        self.show(row);
    }

    /// Skip folders that hold nothing but one other folder, so that files are seen at once.
    fn descend(&mut self) {
        if let (Some(found), Some(list)) = (&self.found, &mut self.list) {
            let inside = |items: &[Item]| -> Vec<Item> {
                items.iter().copied().filter(|i| *i != Item::Up).collect()
            };
            while let [Item::Folder(only)] = inside(&list.items)[..] {
                list.folder = only;
                list.arrange(found);
            }
            // The first file rather than the way back up.
            self.file_cursor.at = usize::from(list.folder != 0);
        }
    }

    /// Refresh the evidence panel if the file, width or language changed.
    pub(super) fn trace_for(&mut self, room: usize) {
        let Some(row) = self.current() else {
            self.trace.clear();
            self.traced = None;
            return;
        };
        let key = (row, room, self.lang);
        if self.traced == Some(key) {
            return;
        }
        if self.traced.is_none_or(|t| t.0 != row) {
            self.trace_cursor = Cursor::default();
        }
        if let (Some(found), Some(probe)) = (&self.found, &self.probe) {
            self.trace =
                trace::describe(found, row, probe.opened.block_size.into(), self.lang, room);
            self.traced = Some(key);
        }
    }

    fn preview_current(&mut self) {
        let (Some(row), Some(found)) = (self.current(), &self.found) else {
            self.say("Choose a file to view.");
            return;
        };
        let state = self.lang.state(&found.rows[row].event.status).to_owned();
        self.preview = Some(Preview::new(row, found.path(row), state));
        self.load(0, Landing::Top);
    }

    fn load(&mut self, start: u64, landing: Landing) {
        let (Some(p), Some(found), Some(probe)) = (&mut self.preview, &self.found, &self.probe)
        else {
            return;
        };
        p.expect(landing);
        let request = ReadRequest {
            row: p.row,
            target: probe.target.clone(),
            rows: Arc::clone(&found.rows),
            block_size: probe.opened.block_size,
            start,
            limit: WINDOW,
        };
        if self.scan_running() {
            self.pause_scan_for_job();
        }
        self.engine.read(request);
    }

    /// Files listed now: this folder, the flat list or the timeline.
    fn listed(&self) -> Vec<usize> {
        let Some(list) = &self.list else {
            return Vec::new();
        };
        let items = if self.place == Place::Times {
            &list.times
        } else {
            &list.items
        };
        items
            .iter()
            .filter_map(|i| match i {
                Item::File(row) => Some(*row),
                _ => None,
            })
            .collect()
    }

    fn mark_matching(&mut self, pattern: &str, on: bool) {
        let rows = self.listed();
        let mut count = 0;
        if let (Some(found), Some(list)) = (&mut self.found, &mut self.list) {
            for row in rows {
                if text::matches(pattern, &found.names[row]) && list.is_marked(row) != on {
                    list.mark(found, row, on);
                    count += 1;
                }
            }
        }
        self.message = Some(format!(
            "{} {count}",
            if on {
                self.lang.t("Newly marked files")
            } else {
                self.lang.t("Unmarked files")
            }
        ));
    }

    fn toggle_mark(&mut self) {
        if let (Some(found), Some(list)) = (&mut self.found, &mut self.list) {
            let item = match self.place {
                Place::Times => list.times.get(self.time_cursor.at),
                _ => list.items.get(self.file_cursor.at),
            };
            if let Some(item) = item.copied() {
                let rows = list.covered(found, item);
                let on = !rows.iter().all(|&r| list.is_marked(r));
                for row in rows {
                    list.mark(found, row, on);
                }
            }
        }
        let len = self.left_rows();
        self.cursor(Side::Left).step(KeyCode::Down, len, 1);
    }

    /// Move to the next or previous matching name, around the end if needed.
    fn search(&mut self, back: bool) {
        if self.find.is_empty() {
            return self.text_form(FormId::Find);
        }
        let Some(found) = &self.found else {
            return self.no_results();
        };
        let Some(list) = &self.list else {
            return;
        };
        // The tree is searched in path order, a list in the order it is shown.
        let rows = if self.place == Place::Times || list.flat {
            self.listed()
        } else {
            found
                .in_path_order()
                .into_iter()
                .filter(|&r| list.accepts(r))
                .collect()
        };
        let start = self
            .current()
            .and_then(|c| rows.iter().position(|&r| r == c));
        let n = rows.len();
        let hit = (1..=n)
            .map(|i| match (start, back) {
                (Some(s), false) => (s + i) % n,
                (Some(s), true) => (s + n - i) % n,
                (None, false) => i - 1,
                (None, true) => n - i,
            })
            .map(|at| rows[at])
            .find(|&r| found_in(&self.find, &found.names[r]));
        match hit {
            Some(row) => {
                self.side = Side::Left;
                self.show(Some(row));
            }
            None => {
                let l = self.lang;
                self.message = Some(format!(
                    "{}: {}",
                    l.t("Not found"),
                    text::show(self.find.as_bytes())
                ));
            }
        }
    }

    // ---- input ----

    pub(super) fn act(&mut self, action: Action) {
        let results = self.place != Place::Pick;
        match action {
            Action::Help => {
                let page = super::help::page(self.lang);
                self.dialogs.push(Dialog::Page(page));
            }
            Action::Menu => self.dialogs.push(Dialog::Menu(0, 0)),
            Action::Quit => self.quit_form(),
            Action::Language => {
                self.lang = self.lang.next();
                // A chosen language is shown even if the locale did not promise its letters.
                if self.lang != Lang::EN && self.charset == Charset::Ascii {
                    self.charset = Charset::PlainLines;
                }
                self.message = Some(self.lang.name().to_owned());
            }
            Action::Lines => {
                self.charset = match self.charset {
                    Charset::Full => Charset::PlainLines,
                    Charset::PlainLines => Charset::Full,
                    // The locale cannot show anything else.
                    Charset::Ascii => Charset::Ascii,
                };
            }
            Action::Scan => self.scan_form(),
            Action::Pick if results => self.place = Place::Pick,
            Action::Pick => {
                if self.found.is_some() {
                    self.place = Place::Files;
                } else {
                    self.side = Side::Left;
                }
            }
            Action::Refresh => {
                if results {
                    let path = self.folder.path.clone();
                    self.folder = Folder::open(&path);
                } else {
                    let path = self.images.path.clone();
                    self.images = Folder::open(&path);
                }
            }
            Action::Warnings if !results => {
                if let Some(Ok(disk)) = &self.disk {
                    let page = Page {
                        title: self.lang.t("Notes on the disk layout").into(),
                        lines: super::help::warnings(&disk.notes, self.lang),
                        top: 0,
                    };
                    self.dialogs.push(Dialog::Page(page));
                }
            }
            Action::PartEditor => self.open_part_editor(),
            Action::SectorMap => self.open_sector_map(),
            Action::MetaEdit => self.meta_dialog(),
            Action::Health => self.health_dialog(),
            Action::Check => self.start_check(),
            Action::BootCheck => self.start_boot_check(),
            Action::QuickFind => self.quick_find_form(),
            Action::Image => self.wizard_form(),
            Action::Unlock => self.unlock_dialog(),
            Action::Diff => self.diff_dialog(),
            Action::Artifacts => self.start_artifacts(),
            Action::Forensic => {
                self.forensic = !self.forensic;
                if self.forensic {
                    self.say("Forensic columns: entropy, MIME type, flags, and hashes below.");
                } else {
                    self.say("Forensic columns off.");
                }
            }
            _ if self.found.is_none() => self.no_results(),
            _ if !results => {
                self.place = Place::Files;
                self.act(action);
            }
            Action::View => self.preview_current(),
            Action::Filter => self.filter_form(),
            Action::Recover => self.recover_form(),
            Action::Times => {
                let row = self.current();
                self.show(row);
                self.place = if self.place == Place::Times {
                    Place::Files
                } else {
                    Place::Times
                };
                self.side = Side::Left;
            }
            Action::Find => self.text_form(FormId::Find),
            Action::Next => self.search(false),
            Action::Previous => self.search(true),
            Action::Unmark => {
                if let (Some(found), Some(list)) = (&mut self.found, &mut self.list) {
                    list.clear_marks(found);
                }
            }
            Action::Shape => {
                let row = self.current();
                if let (Some(found), Some(list)) = (&self.found, &mut self.list) {
                    list.flat = !list.flat;
                    list.arrange(found);
                }
                self.place = Place::Files;
                self.show(row);
            }
            Action::Sort => self.sort_form(),
            Action::MarkSome => self.text_form(FormId::Mark),
            Action::UnmarkSome => self.text_form(FormId::Unmark),
            Action::Invert => {
                let rows = self.listed();
                if let (Some(found), Some(list)) = (&mut self.found, &mut self.list) {
                    for row in rows {
                        let on = !list.is_marked(row);
                        list.mark(found, row, on);
                    }
                }
            }
            Action::Warnings => {
                let lines = super::help::warnings(
                    self.found.as_ref().map_or(&[], |f| &f.warnings),
                    self.lang,
                );
                self.dialogs.push(Dialog::Page(Page {
                    title: self.lang.t("Scan warnings").into(),
                    lines,
                    top: 0,
                }));
            }
        }
    }

    pub(super) fn key(&mut self, key: KeyEvent) {
        let control = key.modifiers.contains(KeyModifiers::CONTROL);
        if control && key.code == KeyCode::Char('c') {
            if matches!(self.dialogs.last(), Some(Dialog::Form(f)) if f.id == FormId::Quit) {
                self.quit = true;
            } else {
                self.quit_form();
            }
            return;
        }
        self.message = None;
        if let Some(task) = self.engine.job.as_ref().map(|j| j.task) {
            let asking = matches!(self.dialogs.last(), Some(Dialog::Form(f)) if matches!(f.id, FormId::Stop | FormId::Quit));
            if !asking {
                if matches!(key.code, KeyCode::Esc | KeyCode::F(10)) {
                    match task {
                        Task::Scan(_)
                        | Task::Export
                        | Task::Search
                        | Task::Image
                        | Task::Rescue => {
                            self.stop_form();
                        }
                        Task::Repair | Task::Clone(true) => {
                            self.say("This step cannot be stopped safely. Wait for it to finish.");
                        }
                        Task::Open
                        | Task::Probe
                        | Task::Unlock
                        | Task::Read
                        | Task::Recognize
                        | Task::Check
                        | Task::BootCheck
                        | Task::Clone(false)
                        | Task::Diff
                        | Task::Artifacts => {
                            if let Some(job) = &self.engine.job {
                                job.monitor.stop();
                            }
                        }
                    }
                }
                return;
            }
        }
        if !self.dialogs.is_empty() {
            return self.dialog_key(key);
        }
        if let Some(editor) = &mut self.part_editor {
            editor.key(key, self.lang);
            let close = editor.close;
            let reload = (close && editor.written).then(|| editor.plan.source_path.clone());
            if close {
                self.part_editor = None;
            }
            if let Some(path) = reload {
                self.disk = None;
                self.slot_cursor = Cursor::default();
                self.engine.open(path, false);
            }
            return;
        }
        if let Some(map) = &mut self.sector_map {
            map.key(key);
            if map.close {
                self.sector_map = None;
            }
            return;
        }
        if let Some(p) = &mut self.preview {
            match p.key(key.code) {
                Move::Stay => {}
                Move::Close => self.preview = None,
                Move::Load(start, landing) => self.load(start, landing),
            }
            return;
        }
        // Escape then a digit, or Alt with a digit, stands for a function key.
        let escaped = std::mem::take(&mut self.escape) || key.modifiers.contains(KeyModifiers::ALT);
        if escaped && let KeyCode::Char(c @ '0'..='9') = key.code {
            let n = c.to_digit(10).map_or(0, |d| (d as usize + 9) % 10);
            return self.act(KEYS[n].0);
        }
        self.main_key(key.code);
    }

    fn main_key(&mut self, code: KeyCode) {
        let (len, page) = match self.side {
            Side::Left => (self.left_rows(), self.heights[0]),
            Side::Right => (self.right_rows(), self.heights[1]),
        };
        if self.cursor(self.side).step(code, len, page) {
            return;
        }
        match code {
            KeyCode::Esc => self.escape = true,
            KeyCode::F(n @ 1..=10) => self.act(KEYS[usize::from(n) - 1].0),
            KeyCode::Tab | KeyCode::BackTab => {
                self.side = if self.side == Side::Left {
                    Side::Right
                } else {
                    Side::Left
                };
            }
            KeyCode::Enter => self.enter(),
            KeyCode::Backspace | KeyCode::Left => self.leave(),
            KeyCode::Char(' ') | KeyCode::Insert
                if self.place != Place::Pick && self.side == Side::Left =>
            {
                self.toggle_mark();
            }
            KeyCode::Char(c) => {
                let action = match c {
                    // On a disk in the list, h shows its health. Help stays on ? and F1.
                    'h' if self.side == Side::Left && self.chosen_disk().is_some() => {
                        Action::Health
                    }
                    '?' | 'h' => Action::Help,
                    's' => Action::Scan,
                    'v' => Action::View,
                    'f' => Action::Filter,
                    'x' => Action::Recover,
                    't' => Action::Times,
                    '/' => Action::Find,
                    'u' => Action::Unmark,
                    'm' => Action::Menu,
                    'q' => Action::Quit,
                    'c' => Action::Pick,
                    'l' => Action::Shape,
                    'o' => Action::Sort,
                    'L' => Action::Language,
                    '=' => Action::Lines,
                    '+' => Action::MarkSome,
                    '-' => Action::UnmarkSome,
                    '*' => Action::Invert,
                    'n' => Action::Next,
                    'N' => Action::Previous,
                    'w' => Action::Warnings,
                    'r' => Action::Refresh,
                    'p' if self.place == Place::Pick => Action::PartEditor,
                    'M' if matches!(self.place, Place::Pick | Place::Files) => Action::SectorMap,
                    'E' if self.place == Place::Pick => Action::MetaEdit,
                    'k' => Action::Check,
                    'B' if self.place == Place::Pick => Action::BootCheck,
                    'O' if self.place == Place::Pick => Action::QuickFind,
                    'g' => Action::Image,
                    'U' if self.place == Place::Pick => Action::Unlock,
                    'D' if self.place == Place::Pick => Action::Diff,
                    'A' => Action::Artifacts,
                    'i' => Action::Forensic,
                    'z' if self.scan_running() => {
                        self.toggle_scan_pause();
                        return;
                    }
                    'Z' if self.scan_running() => {
                        self.stop_scan_keep();
                        return;
                    }
                    'P' if self.place == Place::Files => {
                        self.copy_to_disk_form();
                        return;
                    }
                    _ => return,
                };
                self.act(action);
            }
            _ => {}
        }
    }

    fn enter(&mut self) {
        match (self.place, self.side) {
            (Place::Pick, Side::Left) => self.pick_left(),
            (Place::Pick, Side::Right) => self.pick_right(),
            (Place::Files, Side::Left) => {
                let item = self
                    .list
                    .as_ref()
                    .and_then(|l| l.items.get(self.file_cursor.at).copied());
                match item {
                    Some(Item::Folder(f)) => {
                        if let (Some(found), Some(list)) = (&self.found, &mut self.list) {
                            list.folder = f;
                            list.arrange(found);
                            self.file_cursor = Cursor::default();
                        }
                    }
                    Some(Item::Up) => self.leave(),
                    Some(_) => self.preview_current(),
                    None => {}
                }
            }
            (Place::Files, Side::Right) => {
                let at = self.folder.cursor.at;
                self.folder.enter(at, 0);
            }
            (Place::Times, Side::Left) => self.preview_current(),
            (Place::Times, Side::Right) => {
                if let Some(trace::Tone::Link(row)) =
                    self.trace.get(self.trace_cursor.at).map(|t| t.tone)
                {
                    self.show(Some(row));
                    self.side = Side::Left;
                }
            }
        }
    }

    /// Go to the parent folder and stay on the folder just left.
    fn leave(&mut self) {
        match (self.place, self.side) {
            (Place::Pick, Side::Left) if self.browsing => {
                self.images.up(1);
            }
            (Place::Pick, Side::Right) => self.side = Side::Left,
            (Place::Files, Side::Right) => {
                self.folder.up(0);
            }
            (Place::Files, Side::Left) => {
                if let (Some(found), Some(list)) = (&self.found, &mut self.list)
                    && !list.flat
                    && list.folder != 0
                {
                    let left = list.folder;
                    list.folder = found.folders[left].parent;
                    list.arrange(found);
                    self.file_cursor = Cursor {
                        at: list
                            .items
                            .iter()
                            .position(|i| *i == Item::Folder(left))
                            .unwrap_or(0),
                        top: 0,
                    };
                }
            }
            _ => {}
        }
    }

    fn dialog_key(&mut self, key: KeyEvent) {
        // R in an integrity report stages the repair, as its first button does.
        if key.code == KeyCode::Char('R')
            && matches!(self.dialogs.last(), Some(Dialog::Form(f)) if f.id == FormId::CheckReport)
        {
            self.dialogs.pop();
            return self.stage_repair();
        }
        let outcome = match self.dialogs.last_mut() {
            Some(Dialog::Form(f)) => f.key(key),
            Some(Dialog::Page(p)) => {
                let last = p.lines.len().saturating_sub(1);
                match key.code {
                    KeyCode::Up => p.top = p.top.saturating_sub(1),
                    KeyCode::Down => p.top = (p.top + 1).min(last),
                    KeyCode::PageUp => p.top = p.top.saturating_sub(10),
                    KeyCode::PageDown | KeyCode::Char(' ') => p.top = (p.top + 10).min(last),
                    KeyCode::Home => p.top = 0,
                    KeyCode::End => p.top = last,
                    KeyCode::Esc | KeyCode::Enter | KeyCode::F(1 | 10) | KeyCode::Char('q') => {
                        self.dialogs.pop();
                    }
                    _ => {}
                }
                return;
            }
            Some(Dialog::Menu(column, row)) => {
                let entries = MENUS[*column].1;
                match key.code {
                    KeyCode::Left => {
                        (*column, *row) = ((*column + MENUS.len() - 1) % MENUS.len(), 0)
                    }
                    KeyCode::Right | KeyCode::Tab => {
                        (*column, *row) = ((*column + 1) % MENUS.len(), 0)
                    }
                    KeyCode::Up => *row = (*row + entries.len() - 1) % entries.len(),
                    KeyCode::Down => *row = (*row + 1) % entries.len(),
                    KeyCode::Enter => {
                        let action = entries[*row].0;
                        self.dialogs.pop();
                        self.act(action);
                    }
                    KeyCode::Esc | KeyCode::F(9 | 10) => {
                        self.dialogs.pop();
                    }
                    _ => {}
                }
                return;
            }
            None => return,
        };
        self.outcome(outcome);
    }

    pub(super) fn outcome(&mut self, outcome: Outcome) {
        match outcome {
            Outcome::Stay => {}
            Outcome::Changed => {
                if matches!(self.dialogs.last(), Some(Dialog::Form(f)) if f.id == FormId::Recover) {
                    self.recheck();
                }
            }
            Outcome::Close => {
                if let Some(Dialog::Form(form)) = self.dialogs.pop()
                    && matches!(form.id, FormId::Lost | FormId::Rejoin)
                {
                    // Escape means the same as the cautious button.
                    self.press(form, usize::MAX);
                }
            }
            Outcome::Press(button) => {
                if let Some(Dialog::Form(form)) = self.dialogs.pop() {
                    self.press(form, button);
                }
            }
        }
    }

    /// Carry out a dialog that was just closed by a button. The last button always cancels.
    fn press(&mut self, mut form: Form, button: usize) {
        match (form.id, button) {
            (FormId::Scan, 0) => {
                self.catalog = PathBuf::from(form.input(0));
                match form.choice() {
                    0 => self.start_scan(Depth::Quick),
                    1 => self.start_scan(Depth::Full),
                    _ => self.only_form(),
                }
            }
            (FormId::Only, 0) => {
                let patterns: Vec<String> = form
                    .input(0)
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect();
                if patterns.is_empty() {
                    self.only_form();
                } else if let Some(target) = self.pending_only_target.take() {
                    let already = self.probe.as_ref().is_some_and(|p| {
                        p.target.path == target.path && p.target.region == target.region
                    });
                    if already {
                        self.start_scan_only(Depth::Targeted, patterns);
                    } else {
                        self.pending_only_patterns = Some(patterns);
                        self.engine.probe(target);
                    }
                } else {
                    self.start_scan_only(Depth::Targeted, patterns);
                }
            }
            (FormId::Only, _) => {
                self.pending_only_target = None;
            }
            (FormId::QuickDone, 1) | (FormId::FullDone, 1) | (FormId::NeedFull, 0) => {
                self.start_scan(Depth::Full)
            }
            (FormId::Stop, 0) => {
                if let Some(job) = &self.engine.job {
                    job.monitor.stop();
                }
            }
            (FormId::Quit, 0) => self.quit = true,
            (FormId::Path, 0) if !form.input(0).trim().is_empty() => {
                self.open_target(PathBuf::from(form.input(0).trim()));
            }
            (FormId::Lost, _) => self.lost = None,
            (FormId::Rejoin, 0) => {
                if let Some(path) = self.candidate.take() {
                    self.rejoin(path);
                }
            }
            (FormId::Rejoin, _) => self.candidate = None,
            (FormId::Filter, 0) => match self.read_filter(&form) {
                Ok(filter) => self.set_filter(filter),
                Err(why) => {
                    form.fields[0] = Field::Strong(why);
                    self.dialogs.push(Dialog::Form(form));
                }
            },
            (FormId::Filter, 1) => self.set_filter(Filter::default()),
            (FormId::Sort, 0) => {
                let row = self.current();
                let reverse = form.checks(0) == [true];
                let times = self.place == Place::Times;
                if let (Some(found), Some(list)) = (&self.found, &mut self.list) {
                    if times {
                        // The timeline is always ordered by time. Only its direction changes.
                        list.newest_first = reverse;
                        list.arrange_times(found);
                    } else {
                        list.sort = [
                            SortKey::Name,
                            SortKey::Size,
                            SortKey::Deleted,
                            SortKey::State,
                        ][form.choice()];
                        list.descending = reverse;
                        list.arrange(found);
                    }
                }
                self.show(row);
            }
            (FormId::Find, 0) => {
                self.find = form.input(0).to_owned();
                if !self.find.is_empty() {
                    self.search(false);
                }
            }
            (FormId::Mark, 0) => self.mark_matching(form.input(0), true),
            (FormId::Unmark, 0) => self.mark_matching(form.input(0), false),
            (FormId::Recover, 0) => match (&self.check.answer, self.order.take()) {
                (Some(Ok(_)), Some(order)) => {
                    if self.scan_running() {
                        self.pause_scan_for_job();
                        self.say("Scan paused briefly for recovery...");
                        self.engine.export_partial(order);
                    } else if self.scan_partial {
                        self.engine.export_partial(order);
                    } else {
                        self.engine.export(order);
                    }
                }
                (_, order) => {
                    self.order = order;
                    self.dialogs.push(Dialog::Form(form));
                }
            },
            (FormId::CopyToDisk, 0) => {
                let Some(pending) = self.pending_copy.take() else {
                    return;
                };
                if form.input(0).trim() != pending.expected_name {
                    let retry = self.build_copy_form(
                        &pending,
                        Some(
                            self.lang
                                .t("Typed filename does not match. Nothing was written."),
                        ),
                    );
                    self.pending_copy = Some(pending);
                    self.dialogs.push(Dialog::Form(retry));
                    return;
                }
                match crate::fs_write::put_file_direct(
                    &pending.source_path,
                    pending.offset,
                    pending.len,
                    &pending.local_file,
                    &pending.dest_path,
                    pending.overwrite,
                ) {
                    Ok(res) => {
                        self.message = Some(format!(
                            "{} ({})",
                            self.lang.t("Copied to disk."),
                            res.target_path
                        ));
                        self.refresh_after_fs_write();
                    }
                    Err(e) => {
                        self.trouble(self.lang.t("Copy to disk failed"), &Trouble::from(e));
                    }
                }
            }
            (FormId::CopyToDisk, _) => {
                self.pending_copy = None;
            }
            (FormId::Health, 0) => self.wizard_form(),
            (FormId::CheckReport, 0) => self.stage_repair(),
            (FormId::CheckReport, _) => self.verified = None,
            (FormId::Repair, 0) => self.confirm_repair(form.input(0)),
            (FormId::Repair, _) => self.verified = None,
            (FormId::Wizard, 0) => match form.choice() {
                0 => self.image_form(),
                1 => self.clone_form(),
                _ => self.rescue_form(),
            },
            (FormId::ImageSetup, 0) => self.start_image(form),
            (FormId::RescueSetup, 0) => self.start_rescue(form),
            (FormId::CloneSetup, 0) => self.plan_clone(form),
            (FormId::CloneConfirm, 0) => self.confirm_clone(form.input(0)),
            (FormId::CloneConfirm, _) => (self.clone_order, self.clone_plan) = (None, None),
            (FormId::Unlock, 0) => self.start_unlock(form),
            (FormId::Unlock, _) => self.unlock_target = None,
            (FormId::Diff, 0) => self.start_diff(form),
            (FormId::Diff, _) => self.diff_target = None,
            (FormId::MetaEdit, 0) => self.meta_submit(form, true),
            (FormId::MetaEdit, 1) => self.meta_submit(form, false),
            (FormId::MetaEdit, _) => self.meta_state = None,
            (FormId::MetaConfirm, 0) => self.meta_confirm(form.input(0)),
            (FormId::MetaConfirm, _) => self.meta_state = None,
            _ => {}
        }
    }

    pub(super) fn paste(&mut self, s: &str) {
        if let Some(Dialog::Form(f)) = self.dialogs.last_mut() {
            let outcome = f.paste(s);
            self.outcome(outcome);
        } else if let Some(editor) = &mut self.part_editor {
            editor.paste(s);
        }
    }

    pub(super) fn mouse(&mut self, event: MouseEvent) {
        let (x, y) = (usize::from(event.column), usize::from(event.row));
        // Later areas were drawn on top.
        let hit = self
            .hits
            .iter()
            .rev()
            .find(|(r, _)| r.contains(x, y))
            .map(|h| h.1);
        if let MouseEventKind::ScrollUp | MouseEventKind::ScrollDown = event.kind {
            let code = if event.kind == MouseEventKind::ScrollUp {
                KeyCode::Up
            } else {
                KeyCode::Down
            };
            if self.engine.job.is_some() {
                return;
            }
            if self.preview.is_some() || !self.dialogs.is_empty() {
                if !matches!(self.dialogs.last(), Some(Dialog::Form(_))) {
                    for _ in 0..3 {
                        self.key(code.into());
                    }
                }
            } else if let Some(Hit::Row(side, _) | Hit::Panel(side)) = hit {
                let len = if side == Side::Left {
                    self.left_rows()
                } else {
                    self.right_rows()
                };
                for _ in 0..3 {
                    self.cursor(side).step(code, len, 1);
                }
            }
            return;
        }
        if event.kind != MouseEventKind::Down(MouseButton::Left) {
            return;
        }
        let Some(hit) = hit else {
            // A click outside a menu closes it.
            if matches!(self.dialogs.last(), Some(Dialog::Menu(..))) {
                self.dialogs.pop();
            }
            return;
        };
        let twice = self
            .clicked
            .replace((Instant::now(), hit))
            .is_some_and(|(at, last)| last == hit && at.elapsed() < Duration::from_millis(400));
        let dialog = !self.dialogs.is_empty();
        self.message = None;
        match hit {
            Hit::Field(spot) => {
                if let Some(Dialog::Form(f)) = self.dialogs.last_mut() {
                    let outcome = f.click(spot);
                    self.outcome(outcome);
                }
            }
            Hit::Entry(row) => {
                if let Some(Dialog::Menu(column, _)) = self.dialogs.pop() {
                    self.act(MENUS[column].1[row].0);
                }
            }
            Hit::Title(column) if self.engine.job.is_none() => match self.dialogs.last_mut() {
                Some(Dialog::Menu(c, r)) => (*c, *r) = (column, 0),
                None if self.preview.is_none() => self.dialogs.push(Dialog::Menu(column, 0)),
                _ => {}
            },
            _ if dialog || self.engine.job.is_some() || self.preview.is_some() => {}
            Hit::Act(action) => self.act(action),
            Hit::Panel(side) => self.side = side,
            Hit::Row(side, row) => {
                self.side = side;
                self.cursor(side).at = row;
                if twice {
                    self.enter();
                }
            }
            Hit::Title(_) => {}
        }
    }

    // ---- replies from the engine ----

    pub(super) fn reply(&mut self, reply: Reply) {
        if let Reply::ScanBatch(batch) = reply {
            self.append_scan_batch(batch);
            return;
        }
        let is_scanned = matches!(reply, Reply::Scanned(_));
        let from_scan_job = is_scanned && self.engine.scan_job.is_some();
        let task = if from_scan_job {
            self.engine.scan_job.as_ref().map(|j| j.task)
        } else {
            self.engine.job.as_ref().map(|j| j.task)
        };
        let stopped = if from_scan_job {
            self.engine
                .scan_job
                .as_ref()
                .is_some_and(|j| j.monitor.stopped())
        } else {
            self.engine
                .job
                .as_ref()
                .is_some_and(|j| j.monitor.stopped())
        };
        if is_scanned {
            if from_scan_job {
                self.engine.scan_job = None;
            } else {
                self.engine.job = None;
            }
            self.manual_pause = false;
            self.paused_for_job = false;
            self.dialogs
                .retain(|d| !matches!(d, Dialog::Form(f) if f.id == FormId::Stop));
        } else if !matches!(
            reply,
            Reply::Disks(_) | Reply::Checked(..) | Reply::Health(..)
        ) {
            self.engine.job = None;
            // The question "stop?" is moot once the job has ended.
            self.dialogs
                .retain(|d| !matches!(d, Dialog::Form(f) if f.id == FormId::Stop));
        }
        let l = self.lang;
        match reply {
            Reply::ScanBatch(_) => unreachable!(),
            Reply::Disks(rows) => self.update_disks(rows),
            Reply::Health(path, report) => {
                self.health.insert(path, Some(report));
            }
            Reply::Verified(result) => self.verified_reply(*result, task == Some(Task::Repair)),
            Reply::Imaged(result) => match *result {
                Ok(created) => self.imaged(&created),
                Err(_) if stopped => self.say(
                    "Imaging was stopped. A partial file may remain where the image was going.",
                ),
                Err(t) => self.trouble(l.t("Imaging failed"), &t),
            },
            Reply::Rescued(result) => match *result {
                Ok(report) => self.rescued(&report),
                Err(_) if stopped => {
                    self.say("Rescue stopped. Mapfile saved; enable resume to continue.")
                }
                Err(t) => self.trouble(l.t("Rescue failed"), &t),
            },
            Reply::BootChecked(result) => self.boot_reply(*result),
            Reply::Cloned(written, result) => self.cloned(written, *result),
            Reply::Unlocked(target, result) => self.unlocked_reply(*target, *result),
            Reply::Diffed(result) => self.diff_reply(*result),
            Reply::Artifacts(result) => self.artifacts_reply(*result),
            Reply::Recognized(path, result) => self.recognized(path, result),
            // A disk that went away while it was being read gives no usable result.
            Reply::Scanned(_) if self.lost.is_some() => {
                if !self.had_results_before_stream {
                    (self.found, self.list, self.traced) = (None, None, None);
                }
                self.keep_stream_on_stop = false;
            }
            Reply::Scanned(result)
                if result.as_ref().as_ref().is_err_and(Trouble::gone) || self.target_gone() =>
            {
                drop(result);
                if !self.had_results_before_stream {
                    (self.found, self.list, self.traced) = (None, None, None);
                }
                self.keep_stream_on_stop = false;
                self.lose_with(match task {
                    Some(Task::Scan(depth)) => Some(depth),
                    _ => None,
                });
            }
            // A stopped search keeps the list that was already there.
            Reply::Opened(_, Err(_)) if stopped => {}
            Reply::Opened(path, result) => {
                self.disk = Some(result.map_err(|t| (path, t)));
                let slots = self.slots();
                let usable: Vec<_> = (0..slots.len())
                    .filter(|&i| self.usable(slots[i]))
                    .collect();
                self.slot_cursor.at = usable.first().copied().unwrap_or(0);
                if !slots.is_empty() {
                    self.side = Side::Right;
                }
                let partly = matches!(&self.disk, Some(Ok(d)) if d.partly_searched());
                if partly {
                    self.say("Only the first part of the disk was searched. The last row searches all of it.");
                }
                if std::mem::take(&mut self.direct) && usable.len() == 1 && !partly {
                    self.pick_right();
                }
            }
            Reply::Probed(result) => match *result {
                Ok(probe) => {
                    let same = self.probe.as_ref().is_some_and(|p| {
                        p.target.path == probe.target.path && p.target.region == probe.target.region
                    });
                    if !same {
                        self.catalog = self.default_catalog(&probe.target);
                        (self.found, self.list, self.traced) = (None, None, None);
                    }
                    let t = &probe.target;
                    self.storage = link::Storage::of(&t.path, t.range()).ok();
                    self.writable_fs =
                        crate::fs_write::probe_writable_fs(&t.path, t.region.start, t.region.len);
                    self.probe = Some(probe);
                    match self.rejoining.take() {
                        Some(Some(depth)) => self.start_scan(depth),
                        Some(None) => self.say("The disk is connected again."),
                        None => {
                            if let Some(only) = self.pending_only_patterns.take() {
                                self.start_scan_only(Depth::Targeted, only);
                            } else {
                                self.scan_form();
                            }
                        }
                    }
                }
                Err(t) => self.trouble(l.t("This range cannot be opened"), &t),
            },
            Reply::Scanned(result) => match *result {
                Ok(found) => {
                    self.keep_stream_on_stop = false;
                    self.scan_partial = false;
                    self.receive(found);
                }
                Err(_) if stopped && self.keep_stream_on_stop => {
                    self.keep_stream_on_stop = false;
                    self.scan_partial = true;
                    self.say("Scan stopped. Found files kept for browsing and recovery.");
                }
                Err(_) if stopped && link::RESUMES && task == Some(Task::Scan(Depth::Full)) => {
                    if !self.had_results_before_stream {
                        (self.found, self.list, self.traced) = (None, None, None);
                    }
                    self.say("The scan was stopped. Progress is kept. Start a full scan to go on.");
                }
                Err(_) if stopped => {
                    if !self.had_results_before_stream {
                        (self.found, self.list, self.traced) = (None, None, None);
                    }
                    self.say("The scan was stopped. The source is unchanged.");
                }
                Err(t) => {
                    if !self.had_results_before_stream {
                        (self.found, self.list, self.traced) = (None, None, None);
                    }
                    self.trouble(l.t("The scan failed"), &t);
                }
            },
            Reply::Read(result) => {
                self.resume_scan_after_job();
                let row = result.as_ref().map(|slice| slice.row).ok();
                if let Some(p) = self
                    .preview
                    .as_mut()
                    .filter(|p| row.is_none_or(|r| r == p.row))
                {
                    if stopped && result.is_err() {
                        if p.is_empty() {
                            self.preview = None;
                        }
                    } else {
                        p.receive(result);
                    }
                }
            }
            Reply::Checked(ticket, answer) => {
                if ticket == self.check.ticket {
                    self.check.answer = Some(answer);
                    self.show_check();
                }
            }
            Reply::Exported(result) => {
                self.resume_scan_after_job();
                match result {
                    Ok(done) => self.exported(&done),
                    Err(_) if stopped => self.say("Recovery was stopped. The unfinished folder was removed and nothing was produced.",
                    ),
                    Err(t) => self.trouble(
                        l.t("Recovery failed. No result folder was created"),
                        &t,
                    ),
                }
            }
        }
    }
}
