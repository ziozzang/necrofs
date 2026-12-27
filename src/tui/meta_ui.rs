//! Interactive mount-free volume & partition metadata editor modal (`E` on `Pick` screen or
//! `F9 -> File -> Edit volume metadata`).
//!
//! Opens a read-only snapshot via `crate::meta::inspect_metadata`, lets the user edit Label,
//! UUID/Serial, GPT Partition Name (when a GPT partition is selected), and optional Clear Dirty
//! flag, supports dry-run preview (0 bytes written), and requires typing the exact filename
//! before writing directly to disk with no OS kernel notification.

use super::{
    app::{App, Dialog, Page},
    form::{Field, Form, FormId, Input},
    lang::Lang,
    region::Origin,
    text,
};
use crate::meta::{MetaEditOptions, MetaReport};
use std::path::{Path, PathBuf};

/// State retained while the metadata editor or its confirmation dialog is open.
pub(super) struct MetaUiState {
    pub path: PathBuf,
    pub partition: Option<u32>,
    pub report: MetaReport,
    pub pending: Option<MetaEditOptions>,
    pub expected_name: String,
}

fn confirm_token(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| path.to_string_lossy().into_owned())
}

fn edit_fields(report: &MetaReport, l: Lang) -> Vec<Field> {
    let mut fields = Vec::new();
    let header = match (&report.filesystem, report.partition.as_ref()) {
        (Some(fs), Some(p)) => format!(
            "{}  ({fs}, #{} )",
            text::show(report.source_path.as_bytes()),
            p.number
        ),
        (Some(fs), None) => format!("{}  ({fs})", text::show(report.source_path.as_bytes())),
        (None, Some(p)) => format!(
            "{}  (#{})",
            text::show(report.source_path.as_bytes()),
            p.number
        ),
        (None, None) => format!(
            "{}  ({})",
            text::show(report.source_path.as_bytes()),
            report.partition_table.as_deref().unwrap_or("raw")
        ),
    };
    fields.push(Field::Strong(header));
    fields.push(Field::Note(
        l.t("Metadata changes are written to disk only. The OS kernel is not notified.")
            .into(),
    ));
    fields.push(Field::Gap);

    if report.filesystem.is_some() {
        fields.push(Field::Text {
            label: l.t("Label").into(),
            input: Input::new(report.label.as_deref().unwrap_or("")),
        });
        fields.push(Field::Text {
            label: l.t("UUID / Serial").into(),
            input: Input::new(report.uuid.as_deref().unwrap_or("")),
        });
    }
    if report.partition_table.as_deref() == Some("gpt") && report.partition.is_some() {
        fields.push(Field::Text {
            label: l.t("GPT Partition Name").into(),
            input: Input::new(
                report
                    .partition
                    .as_ref()
                    .and_then(|p| p.name.as_deref())
                    .unwrap_or(""),
            ),
        });
    }
    if let Some(dirty) = report.dirty {
        fields.push(Field::Note(format!("{}: {dirty}", l.t("Dirty flag"))));
        if dirty && report.editable_fields.iter().any(|f| f == "clear_dirty") {
            fields.push(Field::Checks {
                label: l.t("Dirty flag").into(),
                items: vec![(l.t("Clear dirty flag").into(), false)],
                at: 0,
            });
        }
    }
    fields.push(Field::Gap);
    fields.push(Field::Buttons {
        labels: vec![
            l.t("Preview (dry-run)").into(),
            l.t("Apply").into(),
            l.t("Cancel").into(),
        ],
        at: 0,
    });
    fields
}

fn collect_options(state: &MetaUiState, form: &Form) -> Option<MetaEditOptions> {
    let mut idx = 0usize;
    let mut opts = MetaEditOptions {
        partition: state.partition,
        ..MetaEditOptions::default()
    };
    let mut changed = false;

    if state.report.filesystem.is_some() {
        let new_label = form.input(idx).to_owned();
        idx += 1;
        let orig_label = state.report.label.as_deref().unwrap_or("");
        if new_label != orig_label {
            opts.label = Some(new_label);
            changed = true;
        }
        let new_uuid = form.input(idx).trim().to_owned();
        idx += 1;
        let orig_uuid = state.report.uuid.as_deref().unwrap_or("");
        if !new_uuid.is_empty() && new_uuid != orig_uuid {
            opts.uuid = Some(new_uuid);
            changed = true;
        }
    }
    if state.report.partition_table.as_deref() == Some("gpt") && state.report.partition.is_some() {
        let new_pname = form.input(idx).to_owned();
        let orig_pname = state
            .report
            .partition
            .as_ref()
            .and_then(|p| p.name.as_deref())
            .unwrap_or("");
        if new_pname != orig_pname {
            opts.part_name = Some(new_pname);
            changed = true;
        }
    }
    if form.checks(0).first().copied() == Some(true) {
        opts.clear_dirty = true;
        changed = true;
    }
    changed.then_some(opts)
}

impl App {
    pub(super) fn meta_dialog(&mut self) {
        let l = self.lang;
        let Some(target) = self.active_target() else {
            return self.say("Open a disk or image first.");
        };
        let partition = match target.region.origin {
            Origin::Gpt(n) | Origin::Mbr(n) => Some(n),
            _ => None,
        };
        let report = match crate::meta::inspect_metadata(&target.path, partition, None, None, None)
        {
            Ok(r) => r,
            Err(e) => {
                let trouble = super::engine::Trouble::from(e);
                return self.trouble(l.t("Cannot read metadata"), &trouble);
            }
        };
        let fields = edit_fields(&report, l);
        let expected_name = confirm_token(&target.path);
        self.meta_state = Some(MetaUiState {
            path: target.path,
            partition,
            report,
            pending: None,
            expected_name,
        });
        self.dialogs.push(Dialog::Form(Form::new(
            FormId::MetaEdit,
            l.t("Volume metadata"),
            fields,
        )));
    }

    pub(super) fn meta_submit(&mut self, form: Form, preview_only: bool) {
        let l = self.lang;
        let Some(state) = self.meta_state.as_mut() else {
            return;
        };
        let Some(mut opts) = collect_options(state, &form) else {
            self.say("No metadata fields changed.");
            self.meta_state = None;
            return;
        };
        if preview_only {
            opts.dry_run = true;
            let path = state.path.clone();
            match crate::meta::edit_metadata(&path, &opts) {
                Ok(out) => {
                    let mut lines: Vec<String> = out
                        .changes
                        .iter()
                        .map(|c| {
                            format!(
                                "{}: {} -> {}",
                                c.field,
                                c.before.as_deref().unwrap_or("-"),
                                c.after.as_deref().unwrap_or("-")
                            )
                        })
                        .collect();
                    lines.push(out.notice);
                    self.dialogs.push(Dialog::Page(Page {
                        title: l.t("Metadata preview (0 bytes written)").into(),
                        lines,
                        top: 0,
                    }));
                }
                Err(e) => {
                    let trouble = super::engine::Trouble::from(e);
                    self.trouble(l.t("Metadata edit failed"), &trouble);
                }
            }
            self.meta_state = None;
            return;
        }

        let expected = state.expected_name.clone();
        state.pending = Some(opts);
        let fields = vec![
            Field::Note(
                l.t("Metadata changes are written to disk only. The OS kernel is not notified.")
                    .into(),
            ),
            Field::Strong(format!(
                "{} {expected}",
                l.t("Type the exact filename to write metadata to disk only:")
            )),
            Field::Gap,
            Field::Text {
                label: l.t("Filename").into(),
                input: Input::default(),
            },
            Field::Gap,
            Field::Buttons {
                labels: vec![l.t("Apply").into(), l.t("Cancel").into()],
                at: 1,
            },
        ];
        self.dialogs.push(Dialog::Form(Form::new(
            FormId::MetaConfirm,
            l.t("Confirm metadata edit"),
            fields,
        )));
    }

    pub(super) fn meta_confirm(&mut self, typed: &str) {
        let l = self.lang;
        let Some(state) = self.meta_state.take() else {
            return;
        };
        if typed.trim() != state.expected_name {
            return self.say("Filename did not match; metadata was not modified.");
        }
        let Some(mut opts) = state.pending else {
            return;
        };
        opts.dry_run = false;
        opts.allow_write = true;
        opts.confirm_source = Some(state.path.clone());
        match crate::meta::edit_metadata(&state.path, &opts) {
            Ok(out) => {
                let mut lines: Vec<String> = out
                    .changes
                    .iter()
                    .map(|c| {
                        format!(
                            "{}: {} -> {}",
                            c.field,
                            c.before.as_deref().unwrap_or("-"),
                            c.after.as_deref().unwrap_or("-")
                        )
                    })
                    .collect();
                if let Some(b) = out.backup_path {
                    lines.push(format!("backup: {b}"));
                }
                lines.push(out.notice);
                self.dialogs.push(Dialog::Page(Page {
                    title: l.t("Metadata updated on disk only").into(),
                    lines,
                    top: 0,
                }));
            }
            Err(e) => {
                let trouble = super::engine::Trouble::from(e);
                self.trouble(l.t("Metadata edit failed"), &trouble);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tui::{
        engine::Disk,
        screen::{Charset, Screen},
        view,
    };
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use std::fs;

    #[test]
    fn meta_edit_modal_opens_on_e_key_and_previews_dry_run() {
        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("meta_tui.img");
        let f = fs::File::create(&img).unwrap();
        f.set_len(20 << 20).unwrap();
        drop(f);
        let mk = std::process::Command::new("/sbin/mkfs.vfat")
            .args(["-F", "16", "-n", "TUITEST", img.to_str().unwrap()])
            .output()
            .expect("mkfs.vfat");
        assert!(mk.status.success());

        let mut app = App::new(Lang::EN, false, dir.path());
        app.charset = Charset::Ascii;
        app.disk = Some(Ok(Disk {
            path: img.clone(),
            size: 20 << 20,
            regions: Vec::new(),
            refused: Vec::new(),
            notes: Vec::new(),
            deep: false,
        }));
        assert_eq!(app.task(), None);

        app.key(KeyEvent::new(KeyCode::Char('E'), KeyModifiers::SHIFT));
        assert!(app.meta_state.is_some());
        let mut screen = Screen::new(100, 30, Charset::Ascii);
        view::draw(&mut app, &mut screen);
        let rendered = screen.text();
        assert!(rendered.contains("Volume metadata"), "{rendered}");
        assert!(rendered.contains("TUITEST"), "{rendered}");

        // Edit label in-dialog (Ctrl+U clears, type NEWLBL), then trigger Preview (dry-run).
        app.key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        for ch in "NEWLBL".chars() {
            app.key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
        }
        // Move focus down past UUID field to Buttons row and press Enter (button 0 = Preview).
        app.key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
        app.key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
        app.key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        let mut screen2 = Screen::new(100, 30, Charset::Ascii);
        view::draw(&mut app, &mut screen2);
        let preview = screen2.text();
        assert!(preview.contains("0 bytes written"), "{preview}");
        assert!(preview.contains("NEWLBL"), "{preview}");
    }
}
