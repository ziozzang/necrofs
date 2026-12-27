//! Disk health, integrity checks, imaging and cloning on the screen. Each one runs as a job, and
//! every write waits for the exact file name to be typed, as the partition editor does.
use super::{
    app::{App, Dialog, PICK_ACTIONS, Place, Side, Slot, target_line},
    engine::{CloneOrder, ImageOrder, RescueOrder, Shape, Target, Trouble, Verified},
    form::{Field, Form, FormId, Input},
    lang::Lang,
    link::{self, DiskRow},
    region::Origin,
    text::{self, grouped, short},
};
use crate::{
    check::Severity,
    error::Error,
    image::Created,
    smart::{HealthStatus, SmartReport},
};
use serde_json::Value;
use std::path::{Path, PathBuf};

/// Problems listed in one dialog. The rest are counted.
const SHOWN_ISSUES: usize = 8;

/// The health probe of the screen. Unit tests, and runs with `NECROFS_NO_SMART` set, ask no disk.
pub(super) fn smart_probe() -> Option<fn(&Path) -> SmartReport> {
    if cfg!(test) || std::env::var_os("NECROFS_NO_SMART").is_some() {
        None
    } else {
        Some(crate::smart::inspect_source)
    }
}

/// What the health query said so far: `None` while it runs.
pub(super) type Health = Option<Box<SmartReport>>;

/// Up to four columns for a disk's health in the list. Image files and disks without data show -.
pub(super) fn badge(l: Lang, health: Option<&Health>) -> &'static str {
    match health {
        Some(None) => "..",
        Some(Some(r)) => match r.status {
            HealthStatus::Healthy => l.tag("health:OK"),
            HealthStatus::Warning => l.tag("health:WARN"),
            HealthStatus::CriticalImagingRecommended => l.tag("health:CRIT"),
            HealthStatus::Unsupported => "-",
        },
        None => "-",
    }
}

/// Whether a disk reported signs of failing.
pub(super) fn failing(health: Option<&Health>) -> bool {
    matches!(health, Some(Some(r)) if r.status == HealthStatus::CriticalImagingRecommended)
}

fn shown(path: &Path) -> String {
    text::show(path.as_os_str().as_encoded_bytes())
}

/// The file name a person types to allow a write, as the partition editor asks.
fn file_name(path: &Path) -> String {
    path.file_name()
        .map_or_else(|| shown(path), |n| n.to_string_lossy().into_owned())
}

fn line(fields: &mut Vec<Field>, label: &str, value: Option<String>) {
    if let Some(value) = value {
        fields.push(Field::Note(format!("{label}: {value}")));
    }
}

/// The lines of the health dialog. Reasons stay in the engine's words, like other engine messages.
fn health_fields(r: &SmartReport, l: Lang) -> Vec<Field> {
    let status = match r.status {
        HealthStatus::Healthy => l.t("Healthy. The disk reports no warning signs."),
        HealthStatus::Warning => l.t("Warning signs. Copy what matters soon."),
        HealthStatus::CriticalImagingRecommended => l.t("Failing. Make an image before scanning."),
        HealthStatus::Unsupported => {
            l.t("No health data. The disk or its connection does not report it.")
        }
    };
    let mut fields = vec![Field::Strong(status.into())];
    let hw = &r.hardware;
    line(&mut fields, l.t("Model"), hw.model.clone());
    line(&mut fields, l.t("Serial"), hw.serial.clone());
    line(&mut fields, l.t("Bus"), hw.bus.clone());
    let media = hw
        .media_type
        .as_deref()
        .map(|m| match (m, hw.rotation_rate_rpm) {
            ("hdd", Some(rpm)) => format!("HDD, {rpm} rpm"),
            ("hdd", None) => "HDD".to_owned(),
            ("ssd", _) => "SSD".to_owned(),
            _ => l.t("unknown").to_owned(),
        });
    line(&mut fields, l.t("Media"), media);
    line(
        &mut fields,
        l.t("Temperature"),
        r.temperature_celsius.map(|t| format!("{t} °C")),
    );
    line(
        &mut fields,
        l.t("Power-on hours"),
        r.power_on_hours.map(|h| format!("{} h", grouped(h))),
    );
    line(
        &mut fields,
        l.t("Power cycles"),
        r.power_cycles.map(grouped),
    );
    let tbw = r
        .nvme
        .as_ref()
        .map(|n| n.tbw_tb)
        .or_else(|| r.ata.as_ref().and_then(|a| a.tbw_tb));
    line(
        &mut fields,
        l.t("Written (TBW)"),
        tbw.map(|t| format!("{t:.2} TB")),
    );
    if let Some(n) = &r.nvme {
        line(
            &mut fields,
            l.t("Spare"),
            Some(format!(
                "{}% ({} {}%)",
                n.available_spare,
                l.t("threshold"),
                n.available_spare_threshold
            )),
        );
        line(
            &mut fields,
            l.t("Life used"),
            Some(format!("{}%", n.percentage_used)),
        );
        line(
            &mut fields,
            l.t("Media errors"),
            Some(grouped(n.media_errors)),
        );
        line(
            &mut fields,
            l.t("Unsafe shutdowns"),
            Some(grouped(n.unsafe_shutdowns)),
        );
    }
    if let Some(a) = &r.ata {
        line(
            &mut fields,
            l.t("Reallocated sectors"),
            a.reallocated_sectors.map(grouped),
        );
        line(
            &mut fields,
            l.t("Pending sectors"),
            a.current_pending_sectors.map(grouped),
        );
        line(
            &mut fields,
            l.t("Uncorrectable sectors"),
            a.offline_uncorrectable_sectors.map(grouped),
        );
        line(
            &mut fields,
            l.t("Life left"),
            a.ssd_life_left_percent.map(|p| format!("{p}%")),
        );
    }
    if !r.reasons.is_empty() {
        fields.push(Field::Gap);
        fields.push(Field::Note(l.t("Reasons reported by the disk:").into()));
        fields.extend(r.reasons.iter().map(|why| Field::Note(format!("- {why}"))));
    }
    if let Some(message) = &r.message {
        fields.push(Field::Gap);
        fields.push(Field::Note(format!("{}: {message}", l.t("Engine message"))));
    }
    if r.status == HealthStatus::CriticalImagingRecommended {
        fields.push(Field::Gap);
        fields.push(Field::Note(
            l.t("Every read can wear a failing disk further. Image it once, then scan the image.")
                .into(),
        ));
    }
    fields
}

fn severity(l: Lang, s: Severity) -> &'static str {
    match s {
        Severity::Error => l.t("error"),
        Severity::Warning => l.t("warning"),
        Severity::Info => l.t("info"),
    }
}

/// Bytes copied, bytes skipped as free space, and the share saved, from an image or clone report.
fn savings(r: &Value, l: Lang) -> String {
    let logical = r["logical_bytes"]
        .as_u64()
        .or_else(|| r["size_bytes"].as_u64())
        .or_else(|| r["source_size_bytes"].as_u64())
        .unwrap_or(0);
    let allocated = r["allocated_bytes"].as_u64().unwrap_or(logical);
    let skipped = r["skipped_free_bytes"].as_u64().unwrap_or(0);
    let ratio = r["savings_ratio"].as_f64().unwrap_or(0.0);
    format!(
        "{} {} · {} {} · {} {:.1}%",
        l.t("copied"),
        short(allocated),
        l.t("skipped free space"),
        short(skipped),
        l.t("saved"),
        ratio * 100.0
    )
}

fn push_wrapped(lines: &mut Vec<String>, text: String, width: usize, cont: &str) {
    let wrapped = text::wrap(&text, width);
    for (idx, line) in wrapped.into_iter().enumerate() {
        if idx == 0 {
            lines.push(line);
        } else {
            lines.push(format!("{cont}{line}"));
        }
    }
}

fn warnings_of(r: &Value) -> Vec<String> {
    r["warnings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(|w| text::show(w.as_bytes()))
        .collect()
}

/// The source of an image or a clone, as chosen on the target screen.
pub(super) struct Wizard {
    pub source: PathBuf,
    pub range: link::Range,
    pub label: String,
    /// The suggested output, before its format's file name ending.
    pub stem: PathBuf,
}

impl App {
    // ---- health ----

    /// Ask for the health of disks seen for the first time. Nothing waits for the answer.
    pub(super) fn ask_health(&mut self) {
        let (Some(probe), Some(Ok(rows))) = (self.health_probe, &self.disks) else {
            return;
        };
        let new: Vec<PathBuf> = rows
            .iter()
            .map(|r| r.path.clone())
            .filter(|p| !self.health.contains_key(p))
            .collect();
        if new.is_empty() {
            return;
        }
        for path in &new {
            self.health.insert(path.clone(), None);
        }
        self.engine.health(new, probe);
    }

    /// The disk under the cursor on the left of the target screen.
    pub(super) fn chosen_disk(&self) -> Option<&DiskRow> {
        if self.place != Place::Pick || self.browsing {
            return None;
        }
        let Some(Ok(rows)) = &self.disks else {
            return None;
        };
        self.disk_cursor
            .at
            .checked_sub(PICK_ACTIONS)
            .and_then(|i| rows.get(i))
    }

    /// The chosen disk on the left, or else the opened disk or image.
    fn health_path(&self) -> Option<PathBuf> {
        if self.side == Side::Left
            && let Some(d) = self.chosen_disk()
        {
            return Some(d.path.clone());
        }
        match &self.disk {
            Some(Ok(d)) => Some(d.path.clone()),
            _ => None,
        }
    }

    pub(super) fn health_dialog(&mut self) {
        let l = self.lang;
        let Some(path) = self.health_path() else {
            return self.say("Choose a disk first.");
        };
        let title = format!("{} · {}", l.t("Disk health"), link::name(&path, l));
        let fields = match self.health.get(&path) {
            Some(Some(r)) => health_fields(r, l),
            Some(None) => vec![Field::Note(l.t("Reading the health of the disk...").into())],
            None => vec![Field::Note(
                l.t("The health of this disk was not read. Image files have none.")
                    .into(),
            )],
        };
        if !failing(self.health.get(&path)) {
            return self.notice(&title, false, fields);
        }
        let mut fields = fields;
        fields.extend([
            Field::Gap,
            Field::Buttons {
                labels: vec![l.t("Make an image").into(), l.t("Close").into()],
                at: 0,
            },
        ]);
        let mut form = Form::new(FormId::Health, &title, fields);
        form.alert = true;
        self.dialogs.push(Dialog::Form(form));
    }

    // ---- integrity ----

    /// The range a check applies to: the one chosen on the right, or the scanned one.
    fn check_target(&self) -> Option<Target> {
        if self.place != Place::Pick {
            return self.probe.as_ref().map(|p| p.target.clone());
        }
        let Some(Ok(disk)) = &self.disk else {
            return None;
        };
        match self.slots().get(self.slot_cursor.at) {
            Some(Slot::Region(i)) if self.side == Side::Right => {
                Some(Target::new(disk.path.clone(), disk.regions[*i].clone()))
            }
            _ => None,
        }
    }

    pub(super) fn start_check(&mut self) {
        match self.check_target() {
            Some(target) => self.engine.verify(target, false),
            None => self.say("Choose a range on the right first, then press k."),
        }
    }

    pub(super) fn verified_reply(&mut self, result: Result<Verified, Trouble>, repair: bool) {
        let l = self.lang;
        match result {
            Ok(v) if v.repair => self.repaired(v),
            Ok(v) => self.check_dialog(v),
            Err(t) if repair => self.trouble(l.t("The repair failed"), &t),
            Err(t) => self.trouble(l.t("The check failed"), &t),
        }
    }

    fn issue_lines(&self, v: &Verified, fields: &mut Vec<Field>) {
        let l = self.lang;
        for issue in v.report.issues.iter().take(SHOWN_ISSUES) {
            let fix = if issue.repairable {
                l.t("can be repaired")
            } else {
                l.t("cannot be repaired safely")
            };
            fields.push(Field::Note(format!(
                "[{}] {} · {fix} · {}: {}",
                severity(l, issue.severity),
                issue.code,
                issue.location,
                text::show(issue.detail.as_bytes())
            )));
        }
        if v.report.issues.len() > SHOWN_ISSUES {
            fields.push(Field::Note(format!(
                "{} {}",
                l.t("More problems, not shown:"),
                v.report.issues.len() - SHOWN_ISSUES
            )));
        }
    }

    fn check_dialog(&mut self, v: Verified) {
        let l = self.lang;
        let r = &v.report;
        let problems = r
            .issues
            .iter()
            .filter(|i| i.severity != Severity::Info)
            .count();
        let repairable = r
            .issues
            .iter()
            .filter(|i| i.severity != Severity::Info && i.repairable)
            .count();
        let mut fields = vec![
            Field::Strong(target_line(&v.target, l)),
            Field::Note(format!("{}: {}", l.t("Filesystem"), r.filesystem)),
            Field::Strong(if problems == 0 {
                l.t("No integrity problems were found.").to_owned()
            } else {
                format!(
                    "{} {problems} · {} {repairable}",
                    l.t("Problems found"),
                    l.t("repairable")
                )
            }),
        ];
        self.issue_lines(&v, &mut fields);
        fields.extend([
            Field::Gap,
            Field::Note(format!("{}: {}", l.t("Engine advice"), r.recommendation)),
            Field::Note(
                l.t("Nothing was written. R repairs what can be repaired safely, after you type the file name.")
                    .into(),
            ),
            Field::Gap,
            Field::Buttons {
                labels: vec![l.t("Repair (R)").into(), l.t("Close").into()],
                at: 1,
            },
        ]);
        let mut form = Form::new(FormId::CheckReport, l.t("Integrity check"), fields);
        form.alert = problems > 0;
        self.dialogs.push(Dialog::Form(form));
        self.verified = Some(v);
    }

    /// Stage the repair of the last report. Refusals are explained before anything is asked.
    pub(super) fn stage_repair(&mut self) {
        let l = self.lang;
        let Some(v) = &self.verified else {
            return;
        };
        let path = v.target.path.clone();
        let refused = l.t("Repair is not offered");
        if !v.report.repair_supported {
            let fields = vec![
                Field::Strong(
                    l.t("necrofs only inspects this kind of filesystem. It does not repair it.")
                        .into(),
                ),
                Field::Note(format!(
                    "{}: {}",
                    l.t("Engine advice"),
                    v.report.recommendation
                )),
            ];
            return self.notice(refused, true, fields);
        }
        let planned: Vec<String> = v
            .report
            .issues
            .iter()
            .filter(|i| i.severity != Severity::Info && i.repairable)
            .map(|i| format!("- {} · {}", i.code, i.location))
            .collect();
        if planned.is_empty() {
            let fields = vec![
                Field::Strong(l.t("No problem here can be repaired safely.").into()),
                Field::Note(
                    l.t("Copy the files you need first, then use the repair tool of the operating system.")
                        .into(),
                ),
            ];
            return self.notice(refused, true, fields);
        }
        let title = l.t("This target cannot be repaired");
        if let Err(e) = crate::part::refuse_readonly_container(&path)
            .and_then(|()| crate::part::refuse_system_disk(&path))
        {
            return self.trouble(title, &Trouble::from(e));
        }
        if link::in_use(&path) {
            let why = format!(
                "{} is mounted. Unmount it before repairing.",
                path.display()
            );
            return self.trouble(title, &Trouble::from(Error::Live(why)));
        }
        let form = self.repair_form(None);
        self.dialogs.push(Dialog::Form(form));
    }

    fn repair_form(&self, error: Option<&str>) -> Form {
        let l = self.lang;
        let mut fields = Vec::new();
        if let Some(v) = &self.verified {
            if let Some(why) = error {
                fields.extend([Field::Strong(why.to_owned()), Field::Gap]);
            }
            fields.push(Field::Strong(target_line(&v.target, l)));
            fields.push(Field::Note(l.t("Planned repairs:").into()));
            fields.extend(
                v.report
                    .issues
                    .iter()
                    .filter(|i| i.severity != Severity::Info && i.repairable)
                    .take(SHOWN_ISSUES)
                    .map(|i| Field::Note(format!("- {} · {}", i.code, i.location))),
            );
            fields.extend([
                Field::Gap,
                Field::Note(
                    l.t("Disk-only write: the OS kernel is not notified.")
                        .into(),
                ),
                Field::Note(format!(
                    "{} {}",
                    l.t("Type the exact filename below to confirm:"),
                    file_name(&v.target.path)
                )),
                Field::Text {
                    label: l.t("Confirm name").into(),
                    input: Input::default(),
                },
                Field::Gap,
                Field::Buttons {
                    labels: vec![l.t("Repair in place").into(), l.t("Cancel").into()],
                    at: 1,
                },
            ]);
        }
        let mut form = Form::new(FormId::Repair, l.t("Repair in place"), fields);
        form.alert = true;
        form
    }

    pub(super) fn confirm_repair(&mut self, typed: &str) {
        let Some(v) = &self.verified else {
            return;
        };
        if typed.trim() != file_name(&v.target.path) {
            let why = self
                .lang
                .t("Typed filename does not match. Nothing was written.");
            let form = self.repair_form(Some(why));
            self.dialogs.push(Dialog::Form(form));
            return;
        }
        let target = v.target.clone();
        self.engine.verify(target, true);
    }

    fn repaired(&mut self, v: Verified) {
        let l = self.lang;
        let r = &v.report;
        let title = match (r.applied, r.post_check_ok) {
            (true, Some(true)) => l.t("Repair finished"),
            (true, _) => l.t("Repair finished, problems remain"),
            (false, _) => l.t("Nothing was repaired"),
        };
        let mut fields = vec![
            Field::Strong(target_line(&v.target, l)),
            Field::Note(format!(
                "{}: {} B",
                l.t("Bytes written"),
                grouped(r.bytes_written)
            )),
        ];
        match r.post_check_ok {
            Some(true) => fields.push(Field::Note(l.t("A new check found no problems.").into())),
            Some(false) => {
                fields.push(Field::Strong(
                    l.t("A new check still finds problems.").into(),
                ));
            }
            None => {}
        }
        if !r.ok {
            self.issue_lines(&v, &mut fields);
        }
        fields.extend([
            Field::Gap,
            Field::Note(
                l.t("Disk-only write: the OS kernel is not notified.")
                    .into(),
            ),
            Field::Note(format!("{}: {}", l.t("Engine advice"), r.recommendation)),
        ]);
        let alert = !r.ok;
        self.verified = None;
        self.notice(title, alert, fields);
    }

    // ---- imaging and cloning ----

    /// What `g` copies: the chosen disk, a chosen range of the opened disk, or the scanned disk.
    fn image_source(&self) -> Option<Wizard> {
        let l = self.lang;
        let whole = |path: &Path| {
            let stem = path.file_stem().unwrap_or("source".as_ref());
            let mut name = stem.to_owned();
            name.push("-image");
            Wizard {
                source: path.into(),
                range: None,
                label: shown(path),
                stem: self.home.join(name),
            }
        };
        if self.place != Place::Pick {
            return self.probe.as_ref().map(|p| whole(&p.target.path));
        }
        if self.side == Side::Left
            && let Some(d) = self.chosen_disk()
        {
            return Some(whole(&d.path));
        }
        let Some(Ok(disk)) = &self.disk else {
            return None;
        };
        let mut wizard = whole(&disk.path);
        if self.side == Side::Right
            && let Some(Slot::Region(i)) = self.slots().get(self.slot_cursor.at)
            && disk.regions[*i].origin != Origin::Whole
        {
            let target = Target::new(disk.path.clone(), disk.regions[*i].clone());
            wizard.range = target.range();
            wizard.label = target_line(&target, l);
            let suffix = match target.region.origin {
                Origin::Mbr(n) | Origin::Gpt(n) => format!("-p{n}"),
                _ => format!("-at{}", target.region.start),
            };
            let mut name = wizard.stem.into_os_string();
            name.push(suffix);
            wizard.stem = name.into();
        }
        Some(wizard)
    }

    pub(super) fn wizard_form(&mut self) {
        let l = self.lang;
        let Some(wizard) = self.image_source() else {
            return self.say("Open a disk or image first.");
        };
        let fields = vec![
            Field::Strong(wizard.label.clone()),
            Field::Note(l.t("The source is only read.").into()),
            Field::Gap,
            Field::Choice {
                label: l.t("Make an image file").into(),
                note: l
                    .t("A new file holds a copy of every byte. Scan the copy instead of a failing disk.")
                    .into(),
                on: true,
            },
            Field::Choice {
                label: l.t("Clone to another disk or image file").into(),
                note: l
                    .t("Copies the whole source onto an existing disk or file. Everything on the target is replaced.")
                    .into(),
                on: false,
            },
            Field::Choice {
                label: l.t("Rescue failing disk to image (multi-pass)").into(),
                note: l
                    .t("Multi-pass bad-sector copy with an atomic mapfile and resume support.")
                    .into(),
                on: false,
            },
            Field::Gap,
            Field::Buttons {
                labels: vec![l.t("Next").into(), l.t("Cancel").into()],
                at: 0,
            },
        ];
        self.wizard = Some(wizard);
        self.dialogs.push(Dialog::Form(Form::new(
            FormId::Wizard,
            l.t("Export to disk image / Clone"),
            fields,
        )));
    }

    /// The suggested output path for a format.
    fn suggested(&self, shape: Shape) -> PathBuf {
        let Some(w) = &self.wizard else {
            return PathBuf::new();
        };
        let mut name = w.stem.clone().into_os_string();
        name.push(shape.extension());
        name.into()
    }

    pub(super) fn image_form(&mut self) {
        let l = self.lang;
        let Some(w) = &self.wizard else {
            return;
        };
        let choice = |shape: Shape, label: &str, note: &str| Field::Choice {
            label: label.into(),
            note: note.into(),
            on: shape == Shape::Raw,
        };
        let fields = vec![
            Field::Note(
                l.t("Choose where the image goes and its format. Keep it off the source disk.")
                    .into(),
            ),
            Field::Strong(w.label.clone()),
            Field::Gap,
            Field::Text {
                label: l.t("Output").into(),
                input: Input::new(&self.suggested(Shape::Raw).to_string_lossy()),
            },
            choice(
                Shape::Raw,
                l.t("Raw (.img)"),
                l.t("Byte for byte. Every tool can read it."),
            ),
            choice(
                Shape::Zst,
                l.t("Raw + zstd (.img.zst)"),
                l.t("Compressed while copying, so free space takes almost no room."),
            ),
            choice(
                Shape::E01,
                l.t("E01 (EWF)"),
                l.t("Forensic format with its own MD5 and SHA-1. Can be split."),
            ),
            choice(
                Shape::Aff4,
                l.t("AFF4"),
                l.t("Forensic container of compressed chunks. Cannot be split."),
            ),
            Field::Checks {
                label: l.t("Options").into(),
                items: vec![(l.t("used blocks only").into(), false)],
                at: 0,
            },
            Field::Text {
                label: l.t("Split size").into(),
                input: Input::default(),
            },
            Field::Note(
                l.t("Split: empty for one file, or a size such as 4GiB. Used blocks only skips free space of clean ext, FAT, exFAT, NTFS and HFS+ volumes.")
                    .into(),
            ),
            Field::Gap,
            Field::Buttons {
                labels: vec![l.t("Start imaging").into(), l.t("Cancel").into()],
                at: 0,
            },
        ];
        self.dialogs.push(Dialog::Form(Form::new(
            FormId::ImageSetup,
            l.t("Make an image file"),
            fields,
        )));
    }

    /// Read the imaging dialog. The error says what to change.
    fn read_image(&self, form: &Form) -> Result<ImageOrder, String> {
        let l = self.lang;
        let Some(w) = &self.wizard else {
            return Err(String::new());
        };
        let shape = Shape::ALL[form.choice().min(Shape::ALL.len() - 1)];
        let typed = form.input(0).trim();
        if typed.is_empty() {
            return Err(l.t("Type where the image goes.").into());
        }
        let mut out = PathBuf::from(typed);
        // The suggestion follows the chosen format until it is edited.
        if out == self.suggested(Shape::Raw) {
            out = self.suggested(shape);
        }
        if out.exists() {
            return Err(l.t("That file already exists. Choose a new name.").into());
        }
        let split = match form.input(1).trim() {
            "" => None,
            s => Some(crate::image::parse_split_bytes(s).map_err(|_| {
                l.t("Split size: write a number of bytes such as 4GiB.")
                    .to_owned()
            })?),
        };
        Ok(ImageOrder {
            source: w.source.clone(),
            range: w.range,
            out,
            shape,
            split,
            used_only: form.checks(0) == [true],
        })
    }

    pub(super) fn start_image(&mut self, mut form: Form) {
        match self.read_image(&form) {
            Ok(order) => self.engine.image(order),
            Err(why) => {
                form.fields[0] = Field::Strong(why);
                self.dialogs.push(Dialog::Form(form));
            }
        }
    }

    pub(super) fn imaged(&mut self, created: &Created) {
        let l = self.lang;
        let r = &created.report;
        let text = |key: &str| r[key].as_str().map(|s| text::show(s.as_bytes()));
        let sha = text("raw_sha256").or_else(|| text("sha256"));
        let size = r["size_bytes"].as_u64().unwrap_or(0);
        let mut format = r["format"].as_str().unwrap_or("raw").to_owned();
        if let Some(c) = r["compression"].as_str().filter(|c| *c != "none") {
            format.push_str(&format!(" + {c}"));
        }
        let mut fields = vec![
            Field::Strong(format!("SHA-256 {}", sha.unwrap_or_else(|| "-".into()))),
            Field::Note(format!(
                "{}: {}",
                l.t("Image"),
                text("output_path").unwrap_or_default()
            )),
            Field::Note(format!("{}: {format}", l.t("Format"))),
            Field::Note(format!(
                "{}: {} ({} B)",
                l.t("Source size"),
                short(size),
                grouped(size)
            )),
            Field::Note(savings(r, l)),
        ];
        if let Some(n) = r["compressed_size_bytes"].as_u64() {
            fields.push(Field::Note(format!(
                "{}: {}",
                l.t("Compressed size"),
                short(n)
            )));
        }
        for (key, label) in [("md5", "MD5"), ("sha1", "SHA-1")] {
            if let Some(v) = text(key) {
                fields.push(Field::Note(format!("{label} {v}")));
            }
        }
        fields.push(Field::Note(format!(
            "{}: {}",
            l.t("Details"),
            text("metadata_path").unwrap_or_default()
        )));
        let warnings = warnings_of(r);
        if !warnings.is_empty() {
            fields.push(Field::Note(format!(
                "{}: {}",
                l.t("Warnings"),
                warnings.join(" ")
            )));
        }
        fields.push(Field::Note(
            l.t("The SHA-256 is of the source bytes. Keep it to show later that the image is unchanged.")
                .into(),
        ));
        self.wizard = None;
        self.notice(l.t("Image created"), false, fields);
    }

    pub(super) fn rescue_form(&mut self) {
        let l = self.lang;
        let Some(w) = &self.wizard else {
            return;
        };
        let mut out_name = w.stem.clone().into_os_string();
        out_name.push("-rescue.img");
        let mut map_name = w.stem.clone().into_os_string();
        map_name.push("-rescue.map");
        let fields = vec![
            Field::Note(
                l.t("Choose output image and mapfile paths off the source disk. Resume continues from an existing mapfile.")
                    .into(),
            ),
            Field::Strong(w.label.clone()),
            Field::Gap,
            Field::Text {
                label: l.t("Output").into(),
                input: Input::new(&PathBuf::from(out_name).to_string_lossy()),
            },
            Field::Text {
                label: l.t("Mapfile").into(),
                input: Input::new(&PathBuf::from(map_name).to_string_lossy()),
            },
            Field::Text {
                label: l.t("Priority files").into(),
                input: Input::default(),
            },
            Field::Checks {
                label: l.t("Options").into(),
                items: vec![(l.t("resume from mapfile").into(), false)],
                at: 0,
            },
            Field::Gap,
            Field::Buttons {
                labels: vec![l.t("Start rescue").into(), l.t("Cancel").into()],
                at: 0,
            },
        ];
        self.dialogs.push(Dialog::Form(Form::new(
            FormId::RescueSetup,
            l.t("Rescue failing disk to image (multi-pass)"),
            fields,
        )));
    }

    fn read_rescue(&self, form: &Form) -> Result<RescueOrder, String> {
        let l = self.lang;
        let Some(w) = &self.wizard else {
            return Err(String::new());
        };
        let out_raw = form.input(0).trim();
        let map_raw = form.input(1).trim();
        if out_raw.is_empty() {
            return Err(l.t("Type where the image goes.").into());
        }
        if map_raw.is_empty() {
            return Err(l.t("Type the mapfile path.").into());
        }
        let out = PathBuf::from(out_raw);
        let mapfile = PathBuf::from(map_raw);
        if out == mapfile {
            return Err(l.t("Output and mapfile paths must differ.").into());
        }
        let resume = form.checks(0) == [true];
        if resume {
            if !out.exists() || !mapfile.exists() {
                return Err(l
                    .t("To resume, both output image and mapfile must already exist.")
                    .into());
            }
        } else if out.exists() {
            return Err(l.t("That file already exists. Choose a new name.").into());
        } else if mapfile.exists() {
            return Err(l
                .t("Mapfile already exists. Enable resume or pick a new name.")
                .into());
        }
        let only: Vec<String> = form
            .input(2)
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        Ok(RescueOrder {
            source: w.source.clone(),
            range: w.range,
            out,
            mapfile,
            only,
            resume,
        })
    }

    pub(super) fn start_rescue(&mut self, mut form: Form) {
        match self.read_rescue(&form) {
            Ok(order) => self.engine.rescue(order),
            Err(why) => {
                form.fields[0] = Field::Strong(why);
                self.dialogs.push(Dialog::Form(form));
            }
        }
    }

    pub(super) fn rescued(&mut self, r: &crate::rescue::RescueReport) {
        let l = self.lang;
        let mut fields = vec![
            Field::Strong(format!(
                "{}: {} / {} ({} B)",
                l.t("Rescued"),
                short(r.rescued_bytes),
                short(r.source_bytes),
                grouped(r.rescued_bytes)
            )),
            Field::Note(format!(
                "{}: {} ({} B, {} areas)",
                l.t("Bad sectors"),
                short(r.bad_bytes),
                grouped(r.bad_bytes),
                r.bad_areas
            )),
            Field::Note(format!(
                "{}: {} · {}: {}",
                l.t("Passes"),
                r.passes_completed,
                l.t("Phase"),
                r.phase
            )),
            Field::Note(format!(
                "{}: {}",
                l.t("Image"),
                text::show(r.output_path.as_bytes())
            )),
            Field::Note(format!(
                "{}: {}",
                l.t("Mapfile"),
                text::show(r.mapfile_path.as_bytes())
            )),
        ];
        if !r.warnings.is_empty() {
            fields.push(Field::Note(format!(
                "{}: {}",
                l.t("Warnings"),
                r.warnings.join(" ")
            )));
        }
        self.wizard = None;
        self.notice(l.t("Rescue finished"), r.bad_bytes > 0, fields);
    }

    pub(super) fn clone_form(&mut self) {
        let l = self.lang;
        let Some(w) = &self.wizard else {
            return;
        };
        let check = |label: &str, items: &[&str]| Field::Checks {
            label: label.into(),
            items: items.iter().map(|i| ((*i).to_owned(), false)).collect(),
            at: 0,
        };
        let fields = vec![
            Field::Note(
                l.t("Type the disk or image file that receives the copy. It must already exist.")
                    .into(),
            ),
            Field::Strong(shown(&w.source)),
            Field::Gap,
            Field::Text {
                label: l.t("Target").into(),
                input: Input::default(),
            },
            check(l.t("Copy"), &[l.t("used blocks only")]),
            check(l.t("Size"), &[l.t("auto-expand"), l.t("auto-shrink")]),
            check("GPT", &[l.t("new UUIDs")]),
            Field::Note(
                l.t("Auto-expand grows the last partition onto a larger target. Auto-shrink fits it onto a smaller one when the data fits. New UUIDs keeps the two disks apart.")
                    .into(),
            ),
            Field::Gap,
            Field::Buttons {
                labels: vec![l.t("Plan the clone").into(), l.t("Cancel").into()],
                at: 0,
            },
        ];
        self.dialogs.push(Dialog::Form(Form::new(
            FormId::CloneSetup,
            l.t("Clone to another disk or image file"),
            fields,
        )));
    }

    pub(super) fn plan_clone(&mut self, mut form: Form) {
        let l = self.lang;
        let Some(w) = &self.wizard else {
            return;
        };
        let target = PathBuf::from(form.input(0).trim());
        let why = if target.as_os_str().is_empty() {
            Some(l.t("Type the disk or image file that receives the copy."))
        } else if target == w.source {
            Some(l.t("The target must differ from the source."))
        } else {
            None
        };
        if let Some(why) = why {
            form.fields[0] = Field::Strong(why.into());
            self.dialogs.push(Dialog::Form(form));
            return;
        }
        let size = form.checks(1);
        let order = CloneOrder {
            source: w.source.clone(),
            target,
            smart: form.checks(0) == [true],
            auto_expand: size.first() == Some(&true),
            auto_shrink: size.get(1) == Some(&true),
            new_uuids: form.checks(2) == [true],
        };
        self.clone_order = Some(order.clone());
        self.engine.clone_disk(order, false);
    }

    fn clone_confirm_form(&self, plan: &Value, error: Option<&str>) -> Form {
        let l = self.lang;
        let mut fields = Vec::new();
        if let Some(why) = error {
            fields.extend([Field::Strong(why.to_owned()), Field::Gap]);
        }
        let target = self
            .clone_order
            .as_ref()
            .map(|o| o.target.clone())
            .unwrap_or_default();
        fields.push(Field::Strong(format!(
            "{} {}",
            l.t("Everything on this target is replaced:"),
            shown(&target)
        )));
        fields.push(Field::Note(format!(
            "{}: {} -> {}",
            l.t("Size"),
            short(plan["source_size_bytes"].as_u64().unwrap_or(0)),
            short(plan["target_size_bytes"].as_u64().unwrap_or(0))
        )));
        fields.push(Field::Note(savings(plan, l)));
        let resize = &plan["resize_plan"];
        if !resize.is_null() {
            fields.push(Field::Note(format!(
                "{}: {} {} ({} -> {})",
                l.t("Planned resize"),
                resize["filesystem"].as_str().unwrap_or("?"),
                resize["direction"].as_str().unwrap_or("?"),
                short(resize["current_bytes"].as_u64().unwrap_or(0)),
                short(resize["target_bytes"].as_u64().unwrap_or(0))
            )));
        }
        let warnings = warnings_of(plan);
        if !warnings.is_empty() {
            fields.push(Field::Note(format!(
                "{}: {}",
                l.t("Warnings"),
                warnings.join(" ")
            )));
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
                file_name(&target)
            )),
            Field::Text {
                label: l.t("Confirm name").into(),
                input: Input::default(),
            },
            Field::Gap,
            Field::Buttons {
                labels: vec![l.t("Clone now").into(), l.t("Cancel").into()],
                at: 1,
            },
        ]);
        let mut form = Form::new(FormId::CloneConfirm, l.t("Confirm the clone"), fields);
        form.alert = true;
        form
    }

    pub(super) fn cloned(&mut self, written: bool, result: Result<Created, Trouble>) {
        let l = self.lang;
        match result {
            Err(t) if written => self.trouble(l.t("The clone failed"), &t),
            Err(t) => self.trouble(l.t("The clone cannot be planned"), &t),
            Ok(plan) if !written => {
                let form = self.clone_confirm_form(&plan.report, None);
                self.clone_plan = Some(plan.report);
                self.dialogs.push(Dialog::Form(form));
            }
            Ok(done) => {
                let r = &done.report;
                let sha = r["verified_sha256"].as_str().unwrap_or("-");
                let fields = vec![
                    Field::Strong(format!("{} {sha}", l.t("Verified SHA-256"))),
                    Field::Note(format!(
                        "{}: {} B",
                        l.t("Bytes written"),
                        grouped(r["bytes_written"].as_u64().unwrap_or(0))
                    )),
                    Field::Note(savings(r, l)),
                    Field::Note(
                        l.t("Disk-only write: the OS kernel is not notified.")
                            .into(),
                    ),
                ];
                (self.clone_order, self.clone_plan, self.wizard) = (None, None, None);
                self.notice(l.t("Clone finished"), false, fields);
            }
        }
    }

    pub(super) fn confirm_clone(&mut self, typed: &str) {
        let (Some(order), Some(plan)) = (&self.clone_order, &self.clone_plan) else {
            return;
        };
        if typed.trim() != file_name(&order.target) {
            let why = self
                .lang
                .t("Typed filename does not match. Nothing was written.");
            let form = self.clone_confirm_form(plan, Some(why));
            self.dialogs.push(Dialog::Form(form));
            return;
        }
        let order = order.clone();
        self.engine.clone_disk(order, true);
    }

    // ---- unlock encrypted volumes (U) ----

    fn selected_encrypted_target(&self) -> Option<Target> {
        if self.place != Place::Pick {
            return None;
        }
        let Some(Ok(disk)) = &self.disk else {
            return None;
        };
        let Slot::Region(i) = *self.slots().get(self.slot_cursor.at)? else {
            return None;
        };
        let region = disk.regions.get(i)?;
        if region.fs != link::FsKind::Encrypted || disk.refused[i].is_some() {
            return None;
        }
        Some(Target::new(disk.path.clone(), region.clone()))
    }

    pub(super) fn unlock_dialog(&mut self) {
        let Some(target) = self.selected_encrypted_target() else {
            return self.say("Choose an encrypted region on the right first, then press U.");
        };
        let is_bitlocker = link::encrypted_kind(&target.path, target.range()) == Some("bitlocker");
        self.unlock_bitlocker = is_bitlocker;
        self.unlock_target = Some(target.clone());
        let form = self.build_unlock_form(&target, is_bitlocker, None);
        self.dialogs.push(Dialog::Form(form));
    }

    fn build_unlock_form(&self, target: &Target, is_bitlocker: bool, error: Option<&str>) -> Form {
        let l = self.lang;
        let mut fields = Vec::new();
        if let Some(msg) = error {
            fields.push(Field::Strong(msg.to_owned()));
            fields.push(Field::Gap);
        }
        let (prompt, label) = if is_bitlocker {
            (
                l.t("Enter the 48-digit BitLocker recovery password."),
                l.t("Recovery key"),
            )
        } else {
            (l.t("Enter the LUKS passphrase."), l.t("Passphrase"))
        };
        fields.extend([
            Field::Strong(target_line(target, l)),
            Field::Note(
                l.t("Read-only unlock in memory. Your key is masked and never saved or logged.")
                    .into(),
            ),
            Field::Note(prompt.into()),
            Field::Gap,
            Field::Secret {
                label: label.into(),
                input: Input::default(),
            },
            Field::Gap,
            Field::Buttons {
                labels: vec![l.t("Unlock").into(), l.t("Cancel").into()],
                at: 0,
            },
        ]);
        let mut form = Form::new(FormId::Unlock, l.t("Unlock encrypted volume"), fields);
        form.alert = error.is_some();
        form
    }

    pub(super) fn start_unlock(&mut self, mut form: Form) {
        let secret = form.take_secret(0);
        let Some(target) = self.unlock_target.clone() else {
            return;
        };
        let is_bitlocker = self.unlock_bitlocker;
        if secret.as_bytes().is_empty() {
            let msg = self.lang.t("Type a passphrase or recovery key.");
            let retry = self.build_unlock_form(&target, is_bitlocker, Some(msg));
            self.dialogs.push(Dialog::Form(retry));
            return;
        }
        let unlock = if is_bitlocker {
            crate::disk::volmgr::UnlockOptions {
                recovery_key: Some(secret),
                ..Default::default()
            }
        } else {
            crate::disk::volmgr::UnlockOptions {
                passphrase: Some(secret),
                ..Default::default()
            }
        };
        self.engine.unlock(target, unlock);
    }

    pub(super) fn unlocked_reply(
        &mut self,
        retry_target: Target,
        result: Result<super::engine::Probe, Trouble>,
    ) {
        match result {
            Ok(probe) => {
                self.unlock_target = None;
                self.catalog = self.default_catalog(&probe.target);
                (self.found, self.list, self.traced) = (None, None, None);
                self.storage = link::Storage::of(&probe.target.path, probe.target.range()).ok();
                self.writable_fs = None;
                self.probe = Some(probe);
                self.scan_form();
            }
            Err(_) => {
                let msg = self.lang.t("Unlock failed. Check your key and try again.");
                let retry = self.build_unlock_form(&retry_target, self.unlock_bitlocker, Some(msg));
                self.unlock_target = Some(retry_target);
                self.dialogs.push(Dialog::Form(retry));
            }
        }
    }

    // ---- diff against another image (D) ----

    pub(super) fn active_target(&self) -> Option<Target> {
        if self.place != Place::Pick {
            return self.probe.as_ref().map(|p| p.target.clone());
        }
        if self.side == Side::Right
            && let Some(Ok(disk)) = &self.disk
            && let Some(Slot::Region(i)) = self.slots().get(self.slot_cursor.at)
            && let Some(region) = disk.regions.get(*i)
        {
            return Some(Target::new(disk.path.clone(), region.clone()));
        }
        if let Some(d) = self.chosen_disk() {
            return Some(Target::new(
                d.path.clone(),
                link::Region {
                    start: 0,
                    len: d.size,
                    origin: Origin::Whole,
                    label: None,
                    fs: link::FsKind::Unknown,
                },
            ));
        }
        if let Some(Ok(disk)) = &self.disk {
            return Some(Target::new(
                disk.path.clone(),
                link::Region {
                    start: 0,
                    len: disk.size,
                    origin: Origin::Whole,
                    label: None,
                    fs: link::FsKind::Unknown,
                },
            ));
        }
        None
    }

    pub(super) fn diff_dialog(&mut self) {
        let l = self.lang;
        let Some(after) = self.active_target() else {
            return self.say("Open a disk or image first.");
        };
        let label = format!("{}: {}", l.t("After (current)"), shown(&after.path));
        self.diff_target = Some(after);
        let fields = vec![
            Field::Strong(label),
            Field::Note(
                l.t("Enter the path of the earlier (before) disk or image. Both are opened read-only.")
                    .into(),
            ),
            Field::Gap,
            Field::Text {
                label: l.t("Before image").into(),
                input: Input::default(),
            },
            Field::Gap,
            Field::Buttons {
                labels: vec![l.t("Compare").into(), l.t("Cancel").into()],
                at: 0,
            },
        ];
        self.dialogs.push(Dialog::Form(Form::new(
            FormId::Diff,
            l.t("Diff against earlier image"),
            fields,
        )));
    }

    pub(super) fn start_diff(&mut self, mut form: Form) {
        let typed = form.input(0).trim().to_owned();
        if typed.is_empty() {
            form.fields[1] =
                Field::Strong(self.lang.t("Type the path of the before image.").into());
            self.dialogs.push(Dialog::Form(form));
            return;
        }
        let Some(after) = self.diff_target.take() else {
            return;
        };
        self.engine.diff(PathBuf::from(typed), after);
    }

    pub(super) fn diff_reply(&mut self, result: Result<crate::diff::DiffReport, Trouble>) {
        let l = self.lang;
        let report = match result {
            Ok(r) => r,
            Err(t) => return self.trouble(l.t("Diff failed"), &t),
        };
        let clean = |s: &str| text::show(s.as_bytes());
        let ent = |v: Option<f64>| v.map_or_else(|| "-".to_owned(), |e| format!("{e:.2}"));
        let mut lines = vec![
            format!(
                "{}: {} [{} | {}]",
                l.t("Before"),
                clean(&report.before),
                clean(&report.before_filesystem),
                short(report.before_source_size)
            ),
            format!(
                "{}: {} [{} | {}]",
                l.t("After"),
                clean(&report.after),
                clean(&report.after_filesystem),
                short(report.after_source_size)
            ),
            format!(
                "  +{} -{} ~{} R{} ={} !{}",
                report.created.len(),
                report.deleted.len(),
                report.modified.len(),
                report.renamed.len(),
                report.unchanged_count,
                report.ransomware_suspect.len()
            ),
        ];
        if report.created.is_empty()
            && report.deleted.is_empty()
            && report.modified.is_empty()
            && report.renamed.is_empty()
            && report.ransomware_suspect.is_empty()
        {
            lines.push(String::new());
            lines.push(format!("  {}", l.t("No file differences found.")));
        }
        if !report.ransomware_suspect.is_empty() {
            lines.push(String::new());
            lines.push(format!(
                "{} ({})",
                l.t("Ransomware suspect"),
                report.ransomware_suspect.len()
            ));
            for s in &report.ransomware_suspect {
                let delta = s
                    .entropy_delta
                    .map_or_else(|| "-".to_owned(), |d| format!("{d:+.2}"));
                push_wrapped(
                    &mut lines,
                    format!(
                        "  [{}] {} -> {} (ent {} -> {}, {})",
                        clean(&s.reason),
                        clean(&s.before_path),
                        clean(&s.after_path),
                        ent(s.before_entropy),
                        ent(s.after_entropy),
                        delta
                    ),
                    72,
                    "    ",
                );
            }
        }
        if !report.created.is_empty() {
            lines.push(String::new());
            lines.push(format!("{} ({})", l.t("Created"), report.created.len()));
            for f in &report.created {
                push_wrapped(
                    &mut lines,
                    format!(
                        "  + {} ({} B, ent {})",
                        clean(&f.path),
                        grouped(f.size),
                        ent(f.entropy)
                    ),
                    72,
                    "    ",
                );
            }
        }
        if !report.deleted.is_empty() {
            lines.push(String::new());
            lines.push(format!("{} ({})", l.t("Deleted"), report.deleted.len()));
            for f in &report.deleted {
                push_wrapped(
                    &mut lines,
                    format!(
                        "  - {} ({} B, ent {})",
                        clean(&f.path),
                        grouped(f.size),
                        ent(f.entropy)
                    ),
                    72,
                    "    ",
                );
            }
        }
        if !report.modified.is_empty() {
            lines.push(String::new());
            lines.push(format!("{} ({})", l.t("Modified"), report.modified.len()));
            for m in &report.modified {
                let tag = if m.ransomware_suspect {
                    " [SUSPECT]"
                } else {
                    ""
                };
                push_wrapped(
                    &mut lines,
                    format!(
                        "  ~ {}{} ({} -> {} B, ent {} -> {})",
                        clean(&m.path),
                        tag,
                        grouped(m.before_size),
                        grouped(m.after_size),
                        ent(m.before_entropy),
                        ent(m.after_entropy)
                    ),
                    72,
                    "    ",
                );
            }
        }
        if !report.renamed.is_empty() {
            lines.push(String::new());
            lines.push(format!("{} ({})", l.t("Renamed"), report.renamed.len()));
            for r in &report.renamed {
                push_wrapped(
                    &mut lines,
                    format!(
                        "  R {} -> {} ({} B)",
                        clean(&r.before_path),
                        clean(&r.after_path),
                        grouped(r.size)
                    ),
                    72,
                    "    ",
                );
            }
        }
        if !report.warnings.is_empty() {
            lines.push(String::new());
            lines.push(l.t("Warnings").into());
            for w in &report.warnings {
                push_wrapped(&mut lines, format!("  {}", clean(w)), 72, "    ");
            }
        }
        self.dialogs.push(Dialog::Page(super::app::Page {
            title: l.t("Diff report").into(),
            lines,
            top: 0,
        }));
    }

    // ---- forensic OS artifacts (A) ----

    pub(super) fn start_artifacts(&mut self) {
        let Some(target) = self.active_target() else {
            return self.say("Open a disk or image first.");
        };
        self.engine.artifacts(target);
    }

    pub(super) fn artifacts_reply(
        &mut self,
        result: Result<crate::artifacts::ArtifactsReport, Trouble>,
    ) {
        let l = self.lang;
        let report = match result {
            Ok(r) => r,
            Err(t) => return self.trouble(l.t("Artifact extraction failed"), &t),
        };
        let clean = |s: &str| text::show(s.as_bytes());
        let mut lines = vec![format!(
            "{} · sqlite={} lnk={} pf={} evtx={} reg={} zone={} quar={}",
            clean(&report.filesystem),
            report.sqlite.len(),
            report.lnk.len(),
            report.prefetch.len(),
            report.evtx.len(),
            report.registry.len(),
            report.zone_identifier.len(),
            report.quarantine.len()
        )];
        let any = !report.sqlite.is_empty()
            || !report.lnk.is_empty()
            || !report.prefetch.is_empty()
            || !report.evtx.is_empty()
            || !report.registry.is_empty()
            || !report.zone_identifier.is_empty()
            || !report.quarantine.is_empty();
        if !any {
            lines.push(String::new());
            lines.push(format!("  {}", l.t("No forensic OS artifacts were found.")));
        }
        if !report.sqlite.is_empty() {
            lines.push(String::new());
            lines.push(format!(
                "{} ({})",
                l.t("SQLite databases"),
                report.sqlite.len()
            ));
            for db in &report.sqlite {
                push_wrapped(
                    &mut lines,
                    format!(
                        "  {} (wal={}, recovered={})",
                        clean(&db.path),
                        db.wal_present,
                        db.recovered_records.len()
                    ),
                    72,
                    "    ",
                );
                for rec in &db.recovered_records {
                    let vals = serde_json::to_string(&rec.values).unwrap_or_default();
                    push_wrapped(
                        &mut lines,
                        format!(
                            "    [{}] {} p{} {}",
                            clean(rec.provenance.as_str()),
                            clean(rec.table.as_deref().unwrap_or("?")),
                            rec.page_number,
                            clean(&vals)
                        ),
                        72,
                        "      ",
                    );
                }
            }
        }
        if !report.lnk.is_empty() {
            lines.push(String::new());
            lines.push(format!(
                "{} ({})",
                l.t("Windows shortcuts (.lnk)"),
                report.lnk.len()
            ));
            for item in &report.lnk {
                let target = item
                    .local_base_path
                    .as_deref()
                    .or(item.network_share.as_deref())
                    .or(item.relative_path.as_deref())
                    .unwrap_or("-");
                push_wrapped(
                    &mut lines,
                    format!(
                        "  {} -> {} {}",
                        clean(&item.path),
                        clean(target),
                        clean(item.arguments.as_deref().unwrap_or(""))
                    ),
                    72,
                    "    ",
                );
            }
        }
        if !report.prefetch.is_empty() {
            lines.push(String::new());
            lines.push(format!(
                "{} ({})",
                l.t("Windows Prefetch (.pf)"),
                report.prefetch.len()
            ));
            for pf in &report.prefetch {
                push_wrapped(
                    &mut lines,
                    format!(
                        "  {} exe={} runs={}",
                        clean(&pf.path),
                        clean(pf.executable.as_deref().unwrap_or("-")),
                        pf.run_count
                            .map_or_else(|| "-".to_owned(), |n| n.to_string())
                    ),
                    72,
                    "    ",
                );
            }
        }
        if !report.evtx.is_empty() {
            lines.push(String::new());
            lines.push(format!(
                "{} ({})",
                l.t("Windows Event Logs (.evtx)"),
                report.evtx.len()
            ));
            for ev in &report.evtx {
                push_wrapped(
                    &mut lines,
                    format!(
                        "  {} chunks={} records={}",
                        clean(&ev.path),
                        ev.chunks_parsed,
                        ev.record_count
                    ),
                    72,
                    "    ",
                );
            }
        }
        if !report.registry.is_empty() {
            lines.push(String::new());
            lines.push(format!(
                "{} ({})",
                l.t("Registry hives"),
                report.registry.len()
            ));
            for hive in &report.registry {
                push_wrapped(
                    &mut lines,
                    format!(
                        "  {} hive={} run_keys={}",
                        clean(&hive.path),
                        clean(hive.hive_name.as_deref().unwrap_or("-")),
                        hive.run_keys.len()
                    ),
                    72,
                    "    ",
                );
                for rk in &hive.run_keys {
                    push_wrapped(
                        &mut lines,
                        format!(
                            "    RUN {}\\{} = {}",
                            clean(&rk.key_path),
                            clean(&rk.name),
                            clean(&rk.value)
                        ),
                        72,
                        "      ",
                    );
                }
            }
        }
        if !report.zone_identifier.is_empty() {
            lines.push(String::new());
            lines.push(format!(
                "{} ({})",
                l.t("Zone.Identifier (mark-of-the-web)"),
                report.zone_identifier.len()
            ));
            for z in &report.zone_identifier {
                push_wrapped(
                    &mut lines,
                    format!(
                        "  {} zone={} url={}",
                        clean(&z.path),
                        z.zone_id.map_or_else(|| "-".to_owned(), |n| n.to_string()),
                        clean(z.host_url.as_deref().unwrap_or("-"))
                    ),
                    72,
                    "    ",
                );
            }
        }
        if !report.quarantine.is_empty() {
            lines.push(String::new());
            lines.push(format!(
                "{} ({})",
                l.t("macOS com.apple.quarantine"),
                report.quarantine.len()
            ));
            for q in &report.quarantine {
                push_wrapped(
                    &mut lines,
                    format!(
                        "  {} agent={} time={}",
                        clean(&q.path),
                        clean(q.agent.as_deref().unwrap_or("-")),
                        clean(q.timestamp.as_deref().unwrap_or("-"))
                    ),
                    72,
                    "    ",
                );
            }
        }
        if !report.warnings.is_empty() {
            lines.push(String::new());
            lines.push(l.t("Warnings").into());
            for w in &report.warnings {
                push_wrapped(&mut lines, format!("  {}", clean(w)), 72, "    ");
            }
        }
        self.dialogs.push(Dialog::Page(super::app::Page {
            title: l.t("Forensic artifacts").into(),
            lines,
            top: 0,
        }));
    }

    // ---- read-only boot diagnostics (B) ----

    pub(super) fn start_boot_check(&mut self) {
        let Some(target) = self.active_target() else {
            return self.say("Open a disk or image first.");
        };
        self.engine.boot_check(target.path);
    }

    pub(super) fn boot_reply(&mut self, result: Result<crate::boot::BootReport, Trouble>) {
        let l = self.lang;
        let report = match result {
            Ok(r) => r,
            Err(t) => return self.trouble(l.t("Boot check failed"), &t),
        };
        let clean = |s: &str| text::show(s.as_bytes());
        let mut lines = vec![
            format!("{}: {}", l.t("Target"), clean(&report.source)),
            format!(
                "{}: {} ({} B)",
                l.t("Table"),
                clean(&report.table),
                report.sector_size
            ),
        ];
        if let Some(guid) = &report.disk_guid {
            lines.push(format!("  GUID: {}", clean(guid)));
        }
        if let Some(sig) = &report.mbr_signature {
            lines.push(format!("  MBR sig: {}", clean(sig)));
        }
        let esp_state = if report.esp_found {
            match report.esp_partition {
                Some(n) => format!("{} (#{n})", l.t("found")),
                None => l.t("found").to_owned(),
            }
        } else {
            l.t("not found").to_owned()
        };
        lines.push(format!("{}: {esp_state}", l.t("UEFI ESP")));
        lines.push(if report.issues.is_empty() {
            l.t("No boot problems were found.").to_owned()
        } else {
            format!("{}: {}", l.t("Boot problems found"), report.issues.len())
        });
        if !report.partitions.is_empty() {
            lines.push(String::new());
            lines.push(format!(
                "{} ({})",
                l.t("Partitions"),
                report.partitions.len()
            ));
            for p in &report.partitions {
                let flag = if p.bootable { " *" } else { "" };
                let uuid = p.fs_uuid.as_deref().unwrap_or("-");
                let label = p
                    .label
                    .as_deref()
                    .map(|s| format!(" \"{}\"", clean(s)))
                    .unwrap_or_default();
                push_wrapped(
                    &mut lines,
                    format!(
                        "  #{} {}{} {} {}{} uuid={}",
                        p.number,
                        clean(&p.fs),
                        flag,
                        short(p.len_bytes),
                        clean(p.gpt_type.as_deref().unwrap_or("")),
                        label,
                        clean(uuid),
                    ),
                    72,
                    "    ",
                );
            }
        }
        if !report.bootloaders.is_empty() {
            lines.push(String::new());
            lines.push(format!(
                "{} ({})",
                l.t("UEFI bootloaders"),
                report.bootloaders.len()
            ));
            for b in &report.bootloaders {
                let pe = if b.pe_valid { "PE-OK" } else { "PE-BAD" };
                let mach = b.machine.as_deref().unwrap_or("-");
                push_wrapped(
                    &mut lines,
                    format!(
                        "  p{}:{} ({} B, {mach}, {pe}) {}",
                        b.partition,
                        clean(&b.path),
                        grouped(b.size),
                        clean(&b.detail)
                    ),
                    72,
                    "    ",
                );
            }
        }
        if !report.issues.is_empty() {
            lines.push(String::new());
            lines.push(format!("{} ({})", l.t("Issues"), report.issues.len()));
            for issue in &report.issues {
                let sev = match issue.severity {
                    crate::boot::BootSeverity::Error => "ERROR",
                    crate::boot::BootSeverity::Warning => "WARN",
                    crate::boot::BootSeverity::Info => "INFO",
                };
                let fix = if issue.repairable {
                    l.t("can be repaired")
                } else {
                    l.t("cannot be repaired safely")
                };
                push_wrapped(
                    &mut lines,
                    format!(
                        "  [{sev}] {} ({}) {} · {fix}: {}",
                        clean(&issue.code),
                        clean(&issue.os),
                        clean(&issue.location),
                        clean(&issue.detail)
                    ),
                    72,
                    "    ",
                );
            }
            lines.push(String::new());
            lines.push(l.t("Remediation").into());
            push_wrapped(
                &mut lines,
                format!(
                    "  necrofs boot repair --source \"{}\" --dry-run",
                    clean(&report.source)
                ),
                72,
                "    ",
            );
        }
        if !report.warnings.is_empty() {
            lines.push(String::new());
            lines.push(l.t("Warnings").into());
            for w in &report.warnings {
                push_wrapped(&mut lines, format!("  {}", clean(w)), 72, "    ");
            }
        }
        self.dialogs.push(Dialog::Page(super::app::Page {
            title: l.t("Boot diagnostics").into(),
            lines,
            top: 0,
        }));
    }
}
