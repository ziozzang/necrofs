//! Interactive staging-first Partition Editor overlay inside the TUI.
//!
//! All edits stay strictly in memory inside [`crate::part::PartPlan`] until the user presses `w`,
//! passes read-only/system-disk/mount safety checks, and types the exact target filename in the
//! confirmation modal. Writes go strictly to disk sectors only (no OS kernel notification).

use super::{
    app::Cursor,
    form::{Field, Form, FormId, Input, Outcome},
    lang::Lang,
    screen::{Rect, Screen},
    text::{self, grouped, short},
    theme::Theme,
};
use crate::part::{
    AddSpec, DiffKind, EditSpec, MIB, PartEntry, PartPlan, PartTable, Scheme, backup,
    recover::RecoveredFs,
};
use crossterm::event::{KeyCode, KeyEvent};
use std::path::Path;

const TYPE_ALIASES: [&str; 6] = ["linux", "efi", "msdata", "apfs", "hfs+", "swap"];

fn type_choice_label(idx: usize, l: Lang) -> &'static str {
    match idx {
        0 => l.t("Linux filesystem"),
        1 => l.t("EFI System Partition"),
        2 => l.t("Windows (NTFS / FAT / exFAT)"),
        3 => l.t("Apple APFS"),
        4 => l.t("Apple HFS+"),
        _ => l.t("Linux swap"),
    }
}

enum PartRow {
    Entry {
        entry: PartEntry,
        badge: Option<DiffKind>,
        deleted: bool,
    },
    Gap {
        start_lba: u64,
        end_lba: u64,
        start_byte: u64,
        len_bytes: u64,
    },
}

enum PartModal {
    Init(Form),
    Add(Form),
    Edit {
        form: Form,
        number: u32,
    },
    Grow {
        form: Form,
        number: u32,
    },
    Resize {
        form: Form,
        number: u32,
    },
    Format {
        form: Form,
        number: u32,
    },
    Recover {
        form: Form,
        candidates: Vec<RecoveredFs>,
        can_repair: bool,
    },
    ConfirmWrite {
        form: Form,
        expected: String,
    },
    Result {
        form: Form,
        close_after: bool,
    },
    DiscardConfirm(Form),
}

impl PartModal {
    fn form(&self) -> &Form {
        match self {
            Self::Init(f)
            | Self::Add(f)
            | Self::Edit { form: f, .. }
            | Self::Grow { form: f, .. }
            | Self::Resize { form: f, .. }
            | Self::Format { form: f, .. }
            | Self::Recover { form: f, .. }
            | Self::ConfirmWrite { form: f, .. }
            | Self::Result { form: f, .. }
            | Self::DiscardConfirm(f) => f,
        }
    }

    fn form_mut(&mut self) -> &mut Form {
        match self {
            Self::Init(f)
            | Self::Add(f)
            | Self::Edit { form: f, .. }
            | Self::Grow { form: f, .. }
            | Self::Resize { form: f, .. }
            | Self::Format { form: f, .. }
            | Self::Recover { form: f, .. }
            | Self::ConfirmWrite { form: f, .. }
            | Self::Result { form: f, .. }
            | Self::DiscardConfirm(f) => f,
        }
    }
}

pub(super) struct PartEditor {
    pub plan: PartPlan,
    pub cursor: Cursor,
    modal: Option<PartModal>,
    pub message: Option<String>,
    pub written: bool,
    pub close: bool,
    height: usize,
}

fn badge_text(kind: DiffKind, l: Lang) -> &'static str {
    match kind {
        DiffKind::Add => l.t("+ ADD"),
        DiffKind::Delete => l.t("- DEL"),
        DiffKind::Edit => l.t("~ EDIT"),
        DiffKind::Grow => l.t("^ GROW"),
        DiffKind::Resize => l.t("↔ RESIZE"),
        DiffKind::Format => l.t("! FORMAT"),
        DiffKind::InitGpt => l.t("! INIT GPT"),
        DiffKind::InitMbr => l.t("! INIT MBR"),
        DiffKind::Repair => l.t("↺ REPAIR"),
        DiffKind::Recover => l.t("+ RECOVER"),
    }
}

fn parse_size_input(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    for (suffix, factor) in [
        ("TiB", 1u64 << 40),
        ("GiB", 1 << 30),
        ("MiB", 1 << 20),
        ("KiB", 1 << 10),
        ("B", 1),
        ("", 1),
    ] {
        if let Some(num) = trimmed.strip_suffix(suffix)
            && !num.is_empty()
        {
            return num
                .parse::<u64>()
                .ok()
                .and_then(|n| n.checked_mul(factor))
                .filter(|&n| n > 0)
                .ok_or_else(|| "invalid size".into());
        }
    }
    Err("invalid size".into())
}

fn parse_start_input(raw: &str, sector_size: u32) -> Result<u64, String> {
    let trimmed = raw.trim();
    if let Some(lba_s) = trimmed
        .strip_prefix("lba:")
        .or_else(|| trimmed.strip_prefix("LBA:"))
    {
        return lba_s.parse::<u64>().map_err(|_| "invalid LBA".into());
    }
    if let Some(sec_s) = trimmed
        .strip_suffix('s')
        .or_else(|| trimmed.strip_suffix('S'))
    {
        return sec_s.parse::<u64>().map_err(|_| "invalid sector".into());
    }
    let bytes = parse_size_input(trimmed)?;
    Ok(bytes / u64::from(sector_size.max(512)))
}

fn target_confirm_token(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| path.to_string_lossy().into_owned())
}

impl PartEditor {
    pub(super) fn new(plan: PartPlan) -> Self {
        Self {
            plan,
            cursor: Cursor::default(),
            modal: None,
            message: None,
            written: false,
            close: false,
            height: 10,
        }
    }

    fn rows(&self) -> Vec<PartRow> {
        let mut out: Vec<(u64, PartRow)> = Vec::new();
        for entry in self.plan.after.entries() {
            out.push((
                entry.start_lba,
                PartRow::Entry {
                    badge: self.plan.badge_for(entry.number),
                    entry: entry.clone(),
                    deleted: false,
                },
            ));
        }
        for entry in &self.plan.deleted_entries {
            out.push((
                entry.start_lba,
                PartRow::Entry {
                    badge: Some(DiffKind::Delete),
                    entry: entry.clone(),
                    deleted: true,
                },
            ));
        }
        for gap in self.plan.after.free_gaps() {
            if gap.len_bytes >= u64::from(self.plan.sector_size) {
                out.push((
                    gap.start_lba,
                    PartRow::Gap {
                        start_lba: gap.start_lba,
                        end_lba: gap.end_lba,
                        start_byte: gap.start_byte,
                        len_bytes: gap.len_bytes,
                    },
                ));
            }
        }
        out.sort_by_key(|(start, row)| {
            let order = match row {
                PartRow::Entry { deleted: false, .. } => 0u8,
                PartRow::Entry { deleted: true, .. } => 1u8,
                PartRow::Gap { .. } => 2u8,
            };
            (*start, order)
        });
        out.into_iter().map(|(_, row)| row).collect()
    }

    fn selected_row(&self) -> Option<PartRow> {
        self.rows().into_iter().nth(self.cursor.at)
    }

    pub(super) fn paste(&mut self, s: &str) {
        if let Some(modal) = &mut self.modal {
            modal.form_mut().paste(s);
        }
    }

    pub(super) fn key(&mut self, key: KeyEvent, l: Lang) {
        self.message = None;
        if let Some(modal) = &mut self.modal {
            let outcome = modal.form_mut().key(key);
            self.handle_modal(outcome, l);
            return;
        }
        let len = self.rows().len();
        match key.code {
            KeyCode::Up => self.cursor.at = self.cursor.at.saturating_sub(1),
            KeyCode::Down => self.cursor.at = (self.cursor.at + 1).min(len.saturating_sub(1)),
            KeyCode::PageUp => self.cursor.at = self.cursor.at.saturating_sub(self.height.max(1)),
            KeyCode::PageDown => {
                self.cursor.at = (self.cursor.at + self.height.max(1)).min(len.saturating_sub(1))
            }
            KeyCode::Home => self.cursor.at = 0,
            KeyCode::End => self.cursor.at = len.saturating_sub(1),
            KeyCode::Esc | KeyCode::Char('q') => {
                if self.plan.pending() > 0 {
                    self.open_discard(l);
                } else {
                    self.close = true;
                }
            }
            KeyCode::Char('i') => self.open_init(l),
            KeyCode::Char('a') => self.open_add(l),
            KeyCode::Char('d') => self.stage_delete_selected(l),
            KeyCode::Char('e') => self.open_edit(l),
            KeyCode::Char('g') => self.open_grow(l),
            KeyCode::Char('s') => self.open_resize(l),
            KeyCode::Char('f') => self.open_format(l),
            KeyCode::Char('r') => self.open_recover(l),
            KeyCode::Char('u') => {
                if self.plan.undo() {
                    self.message = Some(l.t("Undid last staged change.").to_owned());
                } else {
                    self.message = Some(l.t("Nothing to undo.").to_owned());
                }
            }
            KeyCode::Char('U') => {
                if self.plan.pending() > 0 {
                    self.plan.discard_all();
                    self.message = Some(l.t("Discarded all staged changes.").to_owned());
                }
            }
            KeyCode::Char('w') => self.open_write(l),
            _ => {}
        }
    }

    fn show_error(&mut self, title: &str, detail: String, l: Lang) {
        let mut form = Form::new(
            FormId::Part,
            title,
            vec![
                Field::Note(detail),
                Field::Gap,
                Field::Buttons {
                    labels: vec![l.t("OK").into()],
                    at: 0,
                },
            ],
        );
        form.alert = true;
        self.modal = Some(PartModal::Result {
            form,
            close_after: false,
        });
    }

    fn open_discard(&mut self, l: Lang) {
        let fields = vec![
            Field::Strong(l.t("Discard staged partition changes?").into()),
            Field::Note(l.t("Nothing has been written to disk yet.").into()),
            Field::Gap,
            Field::Buttons {
                labels: vec![l.t("Discard").into(), l.t("Stay").into()],
                at: 1,
            },
        ];
        self.modal = Some(PartModal::DiscardConfirm(Form::new(
            FormId::Part,
            l.t("Unsaved changes"),
            fields,
        )));
    }

    fn open_init(&mut self, l: Lang) {
        let mut form = Form::new(
            FormId::Part,
            l.t("Initialize disk"),
            vec![
                Field::Strong(
                    l.t("All existing partition entries will be cleared (staged until write).")
                        .into(),
                ),
                Field::Gap,
                Field::Choice {
                    label: "GPT".into(),
                    note: l
                        .t("Recommended UEFI table with primary and backup copies.")
                        .into(),
                    on: true,
                },
                Field::Choice {
                    label: "MBR".into(),
                    note: l
                        .t("Legacy PC table (4 primary slots, clears stale GPT headers).")
                        .into(),
                    on: false,
                },
                Field::Gap,
                Field::Buttons {
                    labels: vec![l.t("Stage init").into(), l.t("Cancel").into()],
                    at: 0,
                },
            ],
        );
        form.alert = true;
        self.modal = Some(PartModal::Init(form));
    }

    fn open_add(&mut self, l: Lang) {
        let Some(scheme) = self.plan.after.scheme() else {
            self.message = Some(
                l.t("No partition table yet. Press i to initialize GPT or MBR.")
                    .to_owned(),
            );
            return;
        };
        let sec = u64::from(self.plan.sector_size);
        let align = (MIB / sec).max(1);
        let default_gap = match self.selected_row() {
            Some(PartRow::Gap {
                start_lba,
                end_lba,
                start_byte,
                len_bytes,
            }) => Some((start_lba, end_lba, start_byte, len_bytes)),
            _ => self
                .plan
                .after
                .free_gaps()
                .into_iter()
                .find(|g| g.len_bytes >= sec)
                .map(|g| (g.start_lba, g.end_lba, g.start_byte, g.len_bytes)),
        };
        let Some((gap_start, gap_end, _, _)) = default_gap else {
            self.message = Some(l.t("No free space available.").to_owned());
            return;
        };
        let aligned_start = gap_start.next_multiple_of(align);
        let start_lba = if aligned_start <= gap_end {
            aligned_start
        } else {
            gap_start
        };
        let max_bytes = (gap_end.saturating_sub(start_lba).saturating_add(1)) * sec;
        let mut fields = vec![
            Field::Text {
                label: l.t("Start (bytes or lba:N)").into(),
                input: Input::new(&format!("lba:{start_lba}")),
            },
            Field::Text {
                label: l.t("Size (bytes or max)").into(),
                input: Input::new(&max_bytes.to_string()),
            },
            Field::Gap,
        ];
        for idx in 0..TYPE_ALIASES.len() {
            fields.push(Field::Choice {
                label: type_choice_label(idx, l).into(),
                note: String::new(),
                on: idx == 0,
            });
        }
        if scheme == Scheme::Gpt {
            fields.push(Field::Gap);
            fields.push(Field::Text {
                label: l.t("GPT name").into(),
                input: Input::default(),
            });
        } else {
            fields.push(Field::Gap);
            fields.push(Field::Checks {
                label: l.t("Flags").into(),
                items: vec![(l.t("Bootable / active").into(), false)],
                at: 0,
            });
        }
        fields.push(Field::Gap);
        fields.push(Field::Buttons {
            labels: vec![l.t("Stage add").into(), l.t("Cancel").into()],
            at: 0,
        });
        self.modal = Some(PartModal::Add(Form::new(
            FormId::Part,
            l.t("Add partition"),
            fields,
        )));
    }

    fn stage_delete_selected(&mut self, l: Lang) {
        let Some(PartRow::Entry {
            entry,
            deleted: false,
            ..
        }) = self.selected_row()
        else {
            self.message = Some(l.t("Select an active partition row to delete.").to_owned());
            return;
        };
        match self.plan.stage_delete(entry.number) {
            Ok(()) => {
                self.message = Some(format!(
                    "{} #{}",
                    l.t("Staged delete for partition"),
                    entry.number
                ));
            }
            Err(e) => self.show_error(l.t("Cannot delete partition"), e.to_string(), l),
        }
    }

    fn open_edit(&mut self, l: Lang) {
        let Some(scheme) = self.plan.after.scheme() else {
            return;
        };
        let Some(PartRow::Entry {
            entry,
            deleted: false,
            ..
        }) = self.selected_row()
        else {
            self.message = Some(l.t("Select an active partition row to edit.").to_owned());
            return;
        };
        let cur_label = entry.type_display(Some(scheme));
        let mut selected_type = 0usize;
        for (i, &alias) in TYPE_ALIASES.iter().enumerate() {
            if cur_label.starts_with(alias)
                || (alias == "msdata" && cur_label.starts_with("ntfs"))
                || (alias == "hfs+" && cur_label.starts_with("hfs+"))
            {
                selected_type = i;
                break;
            }
        }
        let mut fields = Vec::new();
        for i in 0..TYPE_ALIASES.len() {
            fields.push(Field::Choice {
                label: type_choice_label(i, l).into(),
                note: String::new(),
                on: i == selected_type,
            });
        }
        fields.push(Field::Gap);
        if scheme == Scheme::Gpt {
            fields.push(Field::Text {
                label: l.t("GPT name").into(),
                input: Input::new(entry.name.as_deref().unwrap_or("")),
            });
        } else {
            fields.push(Field::Checks {
                label: l.t("Flags").into(),
                items: vec![(l.t("Bootable / active").into(), entry.bootable)],
                at: 0,
            });
        }
        fields.push(Field::Gap);
        fields.push(Field::Buttons {
            labels: vec![l.t("Stage edit").into(), l.t("Cancel").into()],
            at: 0,
        });
        self.modal = Some(PartModal::Edit {
            form: Form::new(FormId::Part, l.t("Edit partition"), fields),
            number: entry.number,
        });
    }

    fn open_grow(&mut self, l: Lang) {
        let Some(PartRow::Entry {
            entry,
            deleted: false,
            ..
        }) = self.selected_row()
        else {
            self.message = Some(l.t("Select an active partition row to grow.").to_owned());
            return;
        };
        let max_end = match self.plan.after.max_contiguous_end_lba(entry.number) {
            Ok(e) => e,
            Err(err) => {
                self.show_error(l.t("Cannot grow partition"), err.to_string(), l);
                return;
            }
        };
        if max_end <= entry.end_lba {
            self.message = Some(
                l.t("No contiguous trailing free space after this partition.")
                    .to_owned(),
            );
            return;
        }
        let sec = u64::from(self.plan.sector_size);
        let max_bytes = (max_end - entry.start_lba + 1) * sec;
        let cur_bytes = entry.len_bytes(self.plan.sector_size);
        let fields = vec![
            Field::Note(format!(
                "{}: {} -> {} max",
                l.t("Current size"),
                short(cur_bytes),
                short(max_bytes)
            )),
            Field::Note(
                l.t("Filesystem resize (e.g. resize2fs, ntfsresize) is a separate OS step.")
                    .into(),
            ),
            Field::Gap,
            Field::Text {
                label: l.t("New size (bytes or max)").into(),
                input: Input::new(&max_bytes.to_string()),
            },
            Field::Gap,
            Field::Buttons {
                labels: vec![l.t("Stage grow").into(), l.t("Cancel").into()],
                at: 0,
            },
        ];
        self.modal = Some(PartModal::Grow {
            form: Form::new(FormId::Part, l.t("Grow partition"), fields),
            number: entry.number,
        });
    }

    fn open_resize(&mut self, l: Lang) {
        let Some(PartRow::Entry {
            entry,
            deleted: false,
            ..
        }) = self.selected_row()
        else {
            self.message = Some(l.t("Select an active partition row to resize.").to_owned());
            return;
        };
        let (probe, max_part_bytes) = match self.plan.probe_resize(entry.number) {
            Ok(info) => info,
            Err(err) => {
                self.show_error(l.t("Cannot resize partition"), err.to_string(), l);
                return;
            }
        };
        let cur_bytes = entry.len_bytes(self.plan.sector_size);
        let max_cap = match probe.max_bytes {
            Some(fs_max) => max_part_bytes.min(fs_max),
            None => max_part_bytes,
        };
        let fields = vec![
            Field::Note(format!("{}: {}", l.t("Filesystem"), probe.filesystem)),
            Field::Note(format!(
                "{}: {} · min {} · max {}",
                l.t("Current size"),
                short(cur_bytes),
                short(probe.min_bytes),
                short(max_cap)
            )),
            Field::Note(
                l.t("Shrinking relocates tail data first; growing expands the table first.")
                    .into(),
            ),
            Field::Gap,
            Field::Text {
                label: l.t("Target size (MiB/GiB/bytes/min/max)").into(),
                input: Input::new(&cur_bytes.to_string()),
            },
            Field::Gap,
            Field::Buttons {
                labels: vec![l.t("Stage resize").into(), l.t("Cancel").into()],
                at: 0,
            },
        ];
        self.modal = Some(PartModal::Resize {
            form: Form::new(FormId::Part, l.t("Resize partition"), fields),
            number: entry.number,
        });
    }

    fn open_format(&mut self, l: Lang) {
        let Some(PartRow::Entry {
            entry,
            deleted: false,
            ..
        }) = self.selected_row()
        else {
            self.message = Some(l.t("Select an active partition row to format.").to_owned());
            return;
        };
        let len_bytes = entry.len_bytes(self.plan.sector_size);
        let mut form = Form::new(
            FormId::Part,
            l.t("Format partition"),
            vec![
                Field::Strong(
                    l.t("Formatting erases all data inside this partition (staged until write).")
                        .into(),
                ),
                Field::Note(format!(
                    "{}: #{} ({})",
                    l.t("Partition"),
                    entry.number,
                    short(len_bytes)
                )),
                Field::Gap,
                Field::Choice {
                    label: "FAT32".into(),
                    note: String::new(),
                    on: true,
                },
                Field::Choice {
                    label: "exFAT".into(),
                    note: String::new(),
                    on: false,
                },
                Field::Choice {
                    label: "Ext4".into(),
                    note: String::new(),
                    on: false,
                },
                Field::Choice {
                    label: "NTFS".into(),
                    note: String::new(),
                    on: false,
                },
                Field::Choice {
                    label: "FAT16".into(),
                    note: String::new(),
                    on: false,
                },
                Field::Gap,
                Field::Text {
                    label: l.t("Volume label (optional)").into(),
                    input: Input::default(),
                },
                Field::Gap,
                Field::Buttons {
                    labels: vec![l.t("Stage format").into(), l.t("Cancel").into()],
                    at: 0,
                },
            ],
        );
        form.alert = true;
        self.modal = Some(PartModal::Format {
            form,
            number: entry.number,
        });
    }

    fn open_recover(&mut self, l: Lang) {
        let can_repair = self.plan.after.gpt_needs_repair();
        let candidates = self.plan.scan_recoverable().unwrap_or_default();
        let mut fields = Vec::new();
        if can_repair {
            fields.push(Field::Choice {
                label: l.t("Repair damaged GPT header/table").into(),
                note: l
                    .t("Rebuilds the damaged copy from the valid GPT copy.")
                    .into(),
                on: true,
            });
        }
        fields.push(Field::Choice {
            label: format!(
                "{} ({})",
                l.t("Recover filesystems from free space"),
                candidates.len()
            ),
            note: if candidates.is_empty() {
                l.t("No recoverable filesystems found in unallocated space.")
                    .into()
            } else {
                candidates
                    .iter()
                    .map(|c| {
                        format!(
                            "{} {} @{}",
                            c.filesystem,
                            short(c.len_bytes),
                            grouped(c.start_byte)
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            },
            on: !can_repair,
        });
        fields.push(Field::Gap);
        fields.push(Field::Buttons {
            labels: vec![l.t("Stage recovery").into(), l.t("Cancel").into()],
            at: 0,
        });
        self.modal = Some(PartModal::Recover {
            form: Form::new(FormId::Part, l.t("Repair / Recover table"), fields),
            candidates,
            can_repair,
        });
    }

    fn open_write(&mut self, l: Lang) {
        if self.plan.pending() == 0 {
            self.message = Some(l.t("No staged changes to write.").to_owned());
            return;
        }
        // Run safety checks immediately before asking for typed confirmation.
        let is_block = match self.plan.check_write_safety() {
            Ok((_, is_block)) => is_block,
            Err(e) => {
                self.show_error(l.t("Write refused"), e.to_string(), l);
                return;
            }
        };
        let expected = target_confirm_token(&self.plan.source_path);
        let backup_preview = backup::default_path(&self.plan.source_path, is_block);
        let mut fields = vec![Field::Strong(
            l.t("Confirm partition table write (disk only; kernel not notified)")
                .into(),
        )];
        for op in &self.plan.ops {
            fields.push(Field::Note(format!("• {}", op.summary)));
        }
        fields.push(Field::Gap);
        fields.push(Field::Note(format!(
            "{}: {}",
            l.t("Auto backup"),
            backup_preview.display()
        )));
        fields.push(Field::Note(format!(
            "{}: {expected}",
            l.t("Type exact target name to confirm")
        )));
        fields.push(Field::Text {
            label: l.t("Confirm").into(),
            input: Input::default(),
        });
        fields.push(Field::Gap);
        fields.push(Field::Buttons {
            labels: vec![l.t("Write to disk").into(), l.t("Cancel").into()],
            at: 1,
        });
        let mut form = Form::new(FormId::Part, l.t("Apply & Write"), fields);
        form.alert = true;
        self.modal = Some(PartModal::ConfirmWrite { form, expected });
    }

    fn handle_modal(&mut self, outcome: Outcome, l: Lang) {
        match outcome {
            Outcome::Stay | Outcome::Changed => {}
            Outcome::Close => {
                if let Some(PartModal::Result {
                    close_after: true, ..
                }) = self.modal.take()
                {
                    self.close = true;
                }
            }
            Outcome::Press(btn) => {
                let Some(modal) = self.modal.take() else {
                    return;
                };
                if btn != 0 {
                    // Cancel / Stay button.
                    return;
                }
                match modal {
                    PartModal::DiscardConfirm(_) => {
                        self.plan.discard_all();
                        self.close = true;
                    }
                    PartModal::Result { close_after, .. } => {
                        if close_after {
                            self.close = true;
                        }
                    }
                    PartModal::Init(form) => {
                        let scheme = if form.choice() == 0 {
                            Scheme::Gpt
                        } else {
                            Scheme::Mbr
                        };
                        match self.plan.stage_init(scheme) {
                            Ok(()) => {
                                self.cursor.at = 0;
                                self.message = Some(
                                    match scheme {
                                        Scheme::Gpt => l.t("Staged fresh GPT initialization."),
                                        Scheme::Mbr => l.t("Staged fresh MBR initialization."),
                                    }
                                    .to_owned(),
                                );
                            }
                            Err(e) => {
                                self.show_error(l.t("Cannot initialize disk"), e.to_string(), l)
                            }
                        }
                    }
                    PartModal::Add(form) => {
                        let start_res = parse_start_input(form.input(0), self.plan.sector_size);
                        let size_raw = form.input(1).trim();
                        let size_res =
                            if size_raw.is_empty() || size_raw.eq_ignore_ascii_case("max") {
                                Ok(None)
                            } else {
                                parse_size_input(size_raw).map(Some)
                            };
                        let type_alias = TYPE_ALIASES
                            .get(form.choice())
                            .copied()
                            .unwrap_or("linux")
                            .to_owned();
                        let (name, bootable) = if self.plan.after.scheme() == Some(Scheme::Gpt) {
                            let n = form.input(2).trim();
                            ((!n.is_empty()).then(|| n.to_owned()), false)
                        } else {
                            (None, form.checks(0).first().copied().unwrap_or(false))
                        };
                        match (start_res, size_res) {
                            (Ok(start_lba), Ok(size_bytes)) => {
                                match self.plan.stage_add(&AddSpec {
                                    start_lba: Some(start_lba),
                                    size_bytes,
                                    type_spec: type_alias,
                                    name,
                                    bootable,
                                }) {
                                    Ok(num) => {
                                        self.message =
                                            Some(format!("{} #{num}", l.t("Staged new partition")));
                                    }
                                    Err(e) => self.show_error(
                                        l.t("Cannot add partition"),
                                        e.to_string(),
                                        l,
                                    ),
                                }
                            }
                            (Err(e), _) | (_, Err(e)) => {
                                self.show_error(l.t("Invalid input"), e, l);
                            }
                        }
                    }
                    PartModal::Edit { form, number } => {
                        let type_alias = TYPE_ALIASES
                            .get(form.choice())
                            .copied()
                            .unwrap_or("linux")
                            .to_owned();
                        let edit = if self.plan.after.scheme() == Some(Scheme::Gpt) {
                            EditSpec {
                                name: Some(form.input(0).trim().to_owned()),
                                type_spec: Some(type_alias),
                                bootable: None,
                            }
                        } else {
                            EditSpec {
                                name: None,
                                type_spec: Some(type_alias),
                                bootable: Some(form.checks(0).first().copied().unwrap_or(false)),
                            }
                        };
                        match self.plan.stage_edit(number, &edit) {
                            Ok(()) => {
                                self.message =
                                    Some(format!("{} #{number}", l.t("Staged edit for partition")));
                            }
                            Err(e) => {
                                self.show_error(l.t("Cannot edit partition"), e.to_string(), l)
                            }
                        }
                    }
                    PartModal::Grow { form, number } => {
                        let raw = form.input(0).trim();
                        let (size_opt, max) = if raw.is_empty() || raw.eq_ignore_ascii_case("max") {
                            (Ok(None), true)
                        } else {
                            (parse_size_input(raw).map(Some), false)
                        };
                        match size_opt {
                            Ok(bytes) => match self.plan.stage_grow(number, bytes, max) {
                                Ok(()) => {
                                    self.message = Some(format!(
                                        "{} #{number}",
                                        l.t("Staged grow for partition")
                                    ));
                                }
                                Err(e) => {
                                    self.show_error(l.t("Cannot grow partition"), e.to_string(), l)
                                }
                            },
                            Err(e) => self.show_error(l.t("Invalid input"), e, l),
                        }
                    }
                    PartModal::Resize { form, number } => {
                        let raw = form.input(0).trim();
                        match self.plan.stage_resize(number, raw) {
                            Ok(pending) => {
                                self.message = Some(format!(
                                    "{} #{} ({}, {} B -> {} B, {} units / {} inodes)",
                                    l.t("Staged resize for partition"),
                                    number,
                                    pending.plan.direction,
                                    pending.current_len,
                                    pending.target_len,
                                    pending.plan.relocated_units,
                                    pending.plan.relocated_inodes,
                                ));
                            }
                            Err(e) => {
                                self.show_error(l.t("Cannot resize partition"), e.to_string(), l)
                            }
                        }
                    }
                    PartModal::Format { form, number } => {
                        let fs = match form.choice() {
                            0 => crate::part_format::FsType::Fat32,
                            1 => crate::part_format::FsType::Exfat,
                            2 => crate::part_format::FsType::Ext4,
                            3 => crate::part_format::FsType::Ntfs,
                            _ => crate::part_format::FsType::Fat16,
                        };
                        let raw_label = form.input(0).trim();
                        let label = (!raw_label.is_empty()).then_some(raw_label);
                        match self.plan.stage_format(number, fs, label) {
                            Ok(pending) => {
                                self.message = Some(format!(
                                    "{} #{} ({})",
                                    l.t("Staged format for partition"),
                                    number,
                                    pending.fs.display_name(),
                                ));
                            }
                            Err(e) => {
                                self.show_error(l.t("Cannot format partition"), e.to_string(), l)
                            }
                        }
                    }
                    PartModal::Recover {
                        form,
                        candidates,
                        can_repair,
                    } => {
                        let want_repair = can_repair && form.choice() == 0;
                        if want_repair {
                            match self.plan.stage_repair() {
                                Ok(_) => {
                                    self.message = Some(l.t("Staged GPT repair.").to_owned());
                                }
                                Err(e) => {
                                    self.show_error(l.t("Cannot repair GPT"), e.to_string(), l)
                                }
                            }
                        } else {
                            match self.plan.stage_recover(None, &candidates) {
                                Ok(n) => {
                                    self.message = Some(format!(
                                        "{} {n}",
                                        l.t("Staged recovered partitions:")
                                    ));
                                }
                                Err(e) => self.show_error(
                                    l.t("No partitions recovered"),
                                    e.to_string(),
                                    l,
                                ),
                            }
                        }
                    }
                    PartModal::ConfirmWrite { form, expected } => {
                        let typed = form.input(0).trim();
                        if typed != expected {
                            self.show_error(
                                l.t("Confirmation did not match"),
                                format!(
                                    "{}: {expected}",
                                    l.t("No bytes were written. Exact text required")
                                ),
                                l,
                            );
                            return;
                        }
                        match self.plan.apply(None, false) {
                            Ok(res) => {
                                self.written = true;
                                let mut fields = vec![
                                    Field::Strong(
                                        l.t("Partition table written successfully.").into(),
                                    ),
                                    Field::Note(format!(
                                        "{}: {} B ({})",
                                        l.t("Bytes written"),
                                        grouped(res.bytes_written),
                                        res.sectors_written
                                    )),
                                ];
                                if let Some(bp) = res.backup_path {
                                    fields.push(Field::Note(format!(
                                        "{}: {bp}",
                                        l.t("Backup saved")
                                    )));
                                }
                                fields.push(Field::Gap);
                                fields.push(Field::Note(
                                    l.t("Partition table written to disk only. The OS kernel was not notified; re-plug the disk or run your OS partition reload tool (e.g. partprobe) if you want the OS to see the new layout.")
                                        .into(),
                                ));
                                fields.push(Field::Gap);
                                fields.push(Field::Buttons {
                                    labels: vec![l.t("OK").into()],
                                    at: 0,
                                });
                                self.modal = Some(PartModal::Result {
                                    form: Form::new(FormId::Part, l.t("Write complete"), fields),
                                    close_after: true,
                                });
                            }
                            Err(e) => self.show_error(l.t("Write failed"), e.to_string(), l),
                        }
                    }
                }
            }
        }
    }

    pub(super) fn draw(&mut self, s: &mut Screen, l: Lang, t: Theme) {
        let body = Rect::new(0, 2, s.w, s.h.saturating_sub(4));
        s.frame(body, t.panel());
        let file_label = text::show(
            self.plan
                .source_path
                .file_name()
                .unwrap_or(self.plan.source_path.as_os_str())
                .as_encoded_bytes(),
        );
        let title_text = format!(
            " {} — {file_label} ({}: {}) ",
            l.t("Partition editor"),
            l.t("pending"),
            self.plan.pending()
        );
        let title_shown = text::head(&title_text, body.w.saturating_sub(4));
        s.put(
            body.x + body.w.saturating_sub(text::width(&title_shown)) / 2,
            body.y,
            body.w,
            &title_shown,
            t.title(),
        );

        let rows = self.rows();
        let footer_h = 3;
        let list_y = body.y + 2;
        let bottom = body.y + body.h.saturating_sub(1 + footer_h);
        let height = bottom.saturating_sub(list_y);
        self.height = height;
        self.cursor.fit(rows.len(), height);

        let inner_w = body.w.saturating_sub(2);
        let name_w = inner_w.saturating_sub(4 + 12 + 12 + 8 + 12 + 5);
        let header = format!(
            " {:<3} {:<12} {:>11} {:>8} {:<12} {}",
            l.t("No."),
            l.t("Diff"),
            l.t("Start LBA"),
            l.t("Size"),
            l.t("Type"),
            l.t("Name")
        );
        s.fill(
            Rect::new(body.x + 1, body.y + 1, inner_w, 1),
            " ",
            t.heading(),
        );
        s.put(body.x + 1, body.y + 1, inner_w, &header, t.heading());

        let sec = self.plan.sector_size;
        let scheme = self.plan.after.scheme();
        for (idx, row) in rows.iter().enumerate().skip(self.cursor.top).take(height) {
            let y = list_y + (idx - self.cursor.top);
            let here = idx == self.cursor.at;
            let base_style = if here {
                t.cursor()
            } else {
                match row {
                    PartRow::Entry { deleted: true, .. } => t.damaged(),
                    PartRow::Entry { badge: Some(_), .. } => t.marked(),
                    PartRow::Entry { .. } => t.folder(),
                    PartRow::Gap { .. } => t.faint(),
                }
            };
            s.fill(Rect::new(body.x + 1, y, inner_w, 1), " ", base_style);
            let line = match row {
                PartRow::Entry {
                    entry,
                    badge,
                    deleted,
                } => {
                    let badge_str = if *deleted {
                        badge_text(DiffKind::Delete, l)
                    } else {
                        badge.map_or("", |b| badge_text(b, l))
                    };
                    let name = entry.name.as_deref().unwrap_or("-");
                    let name_disp = text::head(name, name_w.max(6));
                    let type_disp = text::head(&entry.type_display(scheme), 12);
                    format!(
                        " {:<3} {:<12} {:>11} {:>8} {:<12} {name_disp}",
                        entry.number,
                        text::head(badge_str, 12),
                        entry.start_lba,
                        short(entry.len_bytes(sec)),
                        type_disp
                    )
                }
                PartRow::Gap {
                    start_lba,
                    len_bytes,
                    ..
                } => format!(
                    " {:<3} {:<12} {:>11} {:>8} {:<12} {}",
                    "-",
                    "",
                    start_lba,
                    short(*len_bytes),
                    "",
                    l.t("free space")
                ),
            };
            s.put(body.x + 1, y, inner_w, &line, base_style);
        }

        s.divider(body, bottom, t.panel());
        let health = match &self.plan.after {
            PartTable::Gpt(g) => format!(
                "GPT · {} B/s · {}:{} · {}:{} · PMBR:{}",
                g.sector_size,
                l.t("primary"),
                if g.primary_ok { "OK" } else { "BAD" },
                l.t("backup"),
                if g.backup_ok { "OK" } else { "BAD" },
                if g.protective_mbr_ok { "OK" } else { "BAD" }
            ),
            PartTable::Mbr(m) => format!("MBR · {} B/s · {}/4", m.sector_size, m.entries.len()),
            PartTable::Empty { sector_size, .. } => {
                format!("{} · {sector_size} B/s", l.t("No partition table"))
            }
        };
        s.put(
            body.x + 2,
            bottom + 1,
            body.w.saturating_sub(4),
            &health,
            t.panel(),
        );
        s.put(
            body.x + 2,
            bottom + 2,
            body.w.saturating_sub(4),
            l.t("Staged changes stay in memory until w. Writes go to disk only (kernel not notified)."),
            t.faint(),
        );

        let status_y = s.h.saturating_sub(2);
        s.fill(Rect::new(0, status_y, s.w, 1), " ", t.status());
        let status_line = self.message.clone().unwrap_or_else(|| {
            format!(
                "{}: {} · {}",
                l.t("pending"),
                self.plan.pending(),
                l.t("u undo · U discard · w write · Esc close")
            )
        });
        s.put(1, status_y, s.w.saturating_sub(2), &status_line, t.alert());

        let key_y = s.h.saturating_sub(1);
        s.fill(Rect::new(0, key_y, s.w, 1), " ", t.key());
        let mut x = 0usize;
        for (k, label) in [
            ("i", l.t("Init")),
            ("a", l.t("Add")),
            ("d", l.t("Del")),
            ("e", l.t("Edit")),
            ("g", l.t("Grow")),
            ("s", l.t("Resize")),
            ("f", l.tag("part:Format")),
            ("r", l.t("Recover")),
            ("u", l.t("Undo")),
            ("w", l.t("Write")),
            ("Esc", l.t("Close")),
        ] {
            if x + text::width(k) + text::width(label) + 3 > s.w {
                break;
            }
            x += s.put(x, key_y, s.w.saturating_sub(x), &format!(" {k}"), t.key());
            x += s.put(
                x,
                key_y,
                s.w.saturating_sub(x),
                &format!(" {label} "),
                t.key_label(),
            );
        }

        if let Some(modal) = &self.modal {
            s.cursor = None;
            let _ = modal.form().draw(s, t);
        }
    }
}
