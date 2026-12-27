//! Disk health, integrity checks, imaging and cloning on the screen. Each one runs as a job, and
//! every write waits for the exact file name to be typed, as the partition editor does.
use super::{
    app::{App, Dialog, PICK_ACTIONS, Place, Side, Slot, target_line},
    engine::{CloneOrder, ImageOrder, Shape, Target, Trouble, Verified},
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
            Some(Slot::Region(i)) if self.side == Side::Right => Some(Target {
                path: disk.path.clone(),
                region: disk.regions[*i].clone(),
            }),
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
            let target = Target {
                path: disk.path.clone(),
                region: disk.regions[*i].clone(),
            };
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
            Field::Gap,
            Field::Buttons {
                labels: vec![l.t("Next").into(), l.t("Cancel").into()],
                at: 0,
            },
        ];
        self.wizard = Some(wizard);
        self.dialogs.push(Dialog::Form(Form::new(
            FormId::Wizard,
            l.t("Image or clone"),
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
}
