//! Dialog boxes built from a few kinds of field, with the same keys everywhere.
use super::{
    screen::{Rect, Screen, Style},
    text,
    theme::Theme,
};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use unicode_segmentation::UnicodeSegmentation;

/// One line of editable text. The caret is a byte offset on a character boundary.
#[derive(Default, Clone)]
pub(super) struct Input {
    pub text: String,
    caret: usize,
}

impl Input {
    pub(super) fn new(text: &str) -> Self {
        Self {
            text: text.to_owned(),
            caret: text.len(),
        }
    }

    fn before(&self) -> &str {
        self.text.get(..self.caret).unwrap_or("")
    }

    pub(super) fn insert(&mut self, s: &str) {
        for c in s.chars().filter(|c| !c.is_control()) {
            self.text.insert(self.caret, c);
            self.caret += c.len_utf8();
        }
    }

    /// Return whether the text changed. None means the key is not for this field.
    fn key(&mut self, key: KeyEvent) -> Option<bool> {
        let back = self
            .before()
            .graphemes(true)
            .next_back()
            .map_or(0, str::len);
        let forward = self
            .text
            .get(self.caret..)
            .and_then(|s| s.graphemes(true).next())
            .map_or(0, str::len);
        let control = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Char('u') if control => {
                self.text.clear();
                self.caret = 0;
            }
            // Windows reports AltGr, which types ordinary characters, as Control with Alt.
            KeyCode::Char(c) if control == key.modifiers.contains(KeyModifiers::ALT) => {
                self.insert(c.encode_utf8(&mut [0; 4]));
            }
            KeyCode::Backspace => {
                self.text.replace_range(self.caret - back..self.caret, "");
                self.caret -= back;
            }
            KeyCode::Delete => self
                .text
                .replace_range(self.caret..self.caret + forward, ""),
            KeyCode::Left => {
                self.caret -= back;
                return Some(false);
            }
            KeyCode::Right => {
                self.caret += forward;
                return Some(false);
            }
            KeyCode::Home => {
                self.caret = 0;
                return Some(false);
            }
            KeyCode::End => {
                self.caret = self.text.len();
                return Some(false);
            }
            _ => return None,
        }
        Some(true)
    }

    pub(super) fn clear_zeroize(&mut self) {
        let mut bytes = std::mem::take(&mut self.text).into_bytes();
        crate::disk::volmgr::crypto::zeroize(&mut bytes);
        self.caret = 0;
    }

    /// Masked representation (`*` per grapheme) around the caret, never revealing real characters.
    fn view_masked(&self, room: usize) -> (String, usize) {
        let before_len = self.before().graphemes(true).count();
        let after_len = self
            .text
            .get(self.caret..)
            .unwrap_or("")
            .graphemes(true)
            .count();
        let vis_before = before_len.min(room.saturating_sub(1));
        let vis_after = after_len.min(room.saturating_sub(vis_before));
        ("*".repeat(vis_before + vis_after), vis_before)
    }

    /// The visible part around the caret, and the caret's column in it.
    fn view(&self, room: usize) -> (String, usize) {
        let before = text::show(self.before().as_bytes());
        let after = text::show(self.text.get(self.caret..).unwrap_or("").as_bytes());
        let visible = text::tail(&before, room.saturating_sub(1));
        let column = text::width(&visible);
        let rest = text::prefix(&after, room.saturating_sub(column)).to_owned();
        (visible + &rest, column)
    }
}

pub(super) enum Field {
    Gap,
    Note(String),
    Strong(String),
    Text {
        label: String,
        input: Input,
    },
    /// Masked secret input rendered strictly as `*` characters and zeroized on drop.
    Secret {
        label: String,
        input: Input,
    },
    /// One of several exclusive options, with an explanation below it.
    Choice {
        label: String,
        note: String,
        on: bool,
    },
    /// One inline selector cycling through fixed options (Left/Right/Space/click).
    Select {
        label: String,
        items: Vec<&'static str>,
        at: usize,
    },
    Checks {
        label: String,
        items: Vec<(String, bool)>,
        at: usize,
    },
    Buttons {
        labels: Vec<String>,
        at: usize,
    },
}

impl Field {
    fn takes_focus(&self) -> bool {
        !matches!(self, Self::Gap | Self::Note(_) | Self::Strong(_))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum FormId {
    Scan,
    Only,
    Stop,
    QuickDone,
    FullDone,
    NeedFull,
    Notice,
    Path,
    Lost,
    Rejoin,
    Filter,
    Sort,
    Find,
    Mark,
    Unmark,
    Recover,
    CopyToDisk,
    Part,
    Quit,
    /// S.M.A.R.T. details of one disk.
    Health,
    /// Integrity report of a range, which may lead to a repair.
    CheckReport,
    /// Typed confirmation of an in-place repair.
    Repair,
    /// Choose between a new image file, a clone, or multi-pass rescue.
    Wizard,
    ImageSetup,
    RescueSetup,
    CloneSetup,
    /// Typed confirmation of a clone that erases its target.
    CloneConfirm,
    /// Masked passphrase or recovery-key prompt for LUKS1/LUKS2 or BitLocker.
    Unlock,
    /// Prompt for the "before" image path when diffing against the selected target.
    Diff,
    /// Edit volume label, UUID/serial, GPT partition name, and dirty flag.
    MetaEdit,
    /// Typed filename confirmation before writing metadata changes to disk.
    MetaConfirm,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Outcome {
    Stay,
    Changed,
    Close,
    Press(usize),
}

pub(super) struct Form {
    pub id: FormId,
    pub title: String,
    pub fields: Vec<Field>,
    pub focus: usize,
    pub alert: bool,
}

/// Where a mouse click in a dialog lands: a field, and an item within it.
pub(super) type Spot = (usize, usize);

enum Line {
    Blank,
    Plain(String, bool),
    Field(usize),
    Remark(usize, String),
}

impl Drop for Form {
    fn drop(&mut self) {
        for field in &mut self.fields {
            if let Field::Secret { input, .. } = field {
                input.clear_zeroize();
            }
        }
    }
}

impl Form {
    pub(super) fn new(id: FormId, title: &str, fields: Vec<Field>) -> Self {
        let focus = fields.iter().position(Field::takes_focus).unwrap_or(0);
        Self {
            id,
            title: title.to_owned(),
            fields,
            focus,
            alert: false,
        }
    }

    pub(super) fn input(&self, nth: usize) -> &str {
        self.fields
            .iter()
            .filter_map(|f| match f {
                Field::Text { input, .. } => Some(input.text.as_str()),
                _ => None,
            })
            .nth(nth)
            .unwrap_or("")
    }

    pub(super) fn take_secret(&mut self, nth: usize) -> crate::disk::volmgr::SecretString {
        if let Some(Field::Secret { input, .. }) = self
            .fields
            .iter_mut()
            .filter(|f| matches!(f, Field::Secret { .. }))
            .nth(nth)
        {
            let secret = crate::disk::volmgr::SecretString::from(input.text.clone());
            input.clear_zeroize();
            return secret;
        }
        crate::disk::volmgr::SecretString::default()
    }

    pub(super) fn checks(&self, nth: usize) -> Vec<bool> {
        self.fields
            .iter()
            .filter_map(|f| match f {
                Field::Checks { items, .. } => Some(items.iter().map(|i| i.1).collect()),
                _ => None,
            })
            .nth(nth)
            .unwrap_or_default()
    }

    pub(super) fn select(&self, nth: usize) -> usize {
        self.fields
            .iter()
            .filter_map(|f| match f {
                Field::Select { at, .. } => Some(*at),
                _ => None,
            })
            .nth(nth)
            .unwrap_or(0)
    }

    pub(super) fn choice(&self) -> usize {
        self.fields
            .iter()
            .filter_map(|f| match f {
                Field::Choice { on, .. } => Some(*on),
                _ => None,
            })
            .position(|on| on)
            .unwrap_or(0)
    }

    fn choose(&mut self, at: usize) {
        for (i, f) in self.fields.iter_mut().enumerate() {
            if let Field::Choice { on, .. } = f {
                *on = i == at;
            }
        }
    }

    fn step(&mut self, back: bool) {
        let n = self.fields.len();
        for i in 1..=n {
            let at = (self.focus + if back { n - i } else { i }) % n;
            if self.fields[at].takes_focus() {
                self.focus = at;
                return;
            }
        }
    }

    pub(super) fn paste(&mut self, s: &str) -> Outcome {
        if let Some(Field::Text { input, .. } | Field::Secret { input, .. }) =
            self.fields.get_mut(self.focus)
        {
            input.insert(s);
            return Outcome::Changed;
        }
        Outcome::Stay
    }

    pub(super) fn key(&mut self, key: KeyEvent) -> Outcome {
        // Tab visits every button before leaving the row.
        if let Some(Field::Buttons { labels, at }) = self.fields.get_mut(self.focus) {
            match key.code {
                KeyCode::Tab if *at + 1 < labels.len() => {
                    *at += 1;
                    return Outcome::Stay;
                }
                KeyCode::BackTab if *at > 0 => {
                    *at -= 1;
                    return Outcome::Stay;
                }
                _ => {}
            }
        }
        match key.code {
            KeyCode::Esc | KeyCode::F(10) => return Outcome::Close,
            KeyCode::Tab | KeyCode::Down => {
                self.step(false);
                return Outcome::Stay;
            }
            KeyCode::BackTab | KeyCode::Up => {
                self.step(true);
                return Outcome::Stay;
            }
            _ => {}
        }
        let focus = self.focus;
        match self.fields.get_mut(focus) {
            Some(Field::Text { input, .. } | Field::Secret { input, .. }) => {
                if let Some(changed) = input.key(key) {
                    return if changed {
                        Outcome::Changed
                    } else {
                        Outcome::Stay
                    };
                }
            }
            Some(Field::Select { items, at, .. }) if !items.is_empty() => match key.code {
                KeyCode::Left => {
                    *at = (*at + items.len() - 1) % items.len();
                    return Outcome::Changed;
                }
                KeyCode::Right | KeyCode::Char(' ') => {
                    *at = (*at + 1) % items.len();
                    return Outcome::Changed;
                }
                _ => {}
            },
            Some(Field::Checks { items, at, .. }) => match key.code {
                KeyCode::Left => *at = at.saturating_sub(1),
                KeyCode::Right => *at = (*at + 1).min(items.len().saturating_sub(1)),
                KeyCode::Char(' ') => {
                    if let Some(item) = items.get_mut(*at) {
                        item.1 = !item.1;
                    }
                    return Outcome::Changed;
                }
                _ => {}
            },
            Some(Field::Buttons { labels, at }) => match key.code {
                KeyCode::Left => *at = at.saturating_sub(1),
                KeyCode::Right => *at = (*at + 1).min(labels.len().saturating_sub(1)),
                KeyCode::Char(' ') | KeyCode::Enter => return Outcome::Press(*at),
                _ => {}
            },
            Some(Field::Choice { .. })
                if matches!(key.code, KeyCode::Char(' ') | KeyCode::Enter) =>
            {
                self.choose(focus);
            }
            _ => {}
        }
        if key.code == KeyCode::Enter {
            Outcome::Press(0)
        } else {
            Outcome::Stay
        }
    }

    pub(super) fn click(&mut self, (field, item): Spot) -> Outcome {
        if !self.fields.get(field).is_some_and(Field::takes_focus) {
            return Outcome::Stay;
        }
        self.focus = field;
        match self.fields.get_mut(field) {
            Some(Field::Choice { .. }) => self.choose(field),
            Some(Field::Select { items, at, .. }) if !items.is_empty() => {
                *at = (*at + 1) % items.len();
                return Outcome::Changed;
            }
            Some(Field::Checks { items, at, .. }) => {
                *at = item;
                if let Some(i) = items.get_mut(item) {
                    i.1 = !i.1;
                }
                return Outcome::Changed;
            }
            Some(Field::Buttons { at, .. }) => {
                *at = item;
                return Outcome::Press(item);
            }
            _ => {}
        }
        Outcome::Stay
    }

    /// Draw the dialog in the middle of the screen and return its clickable places.
    pub(super) fn draw(&self, s: &mut Screen, theme: Theme) -> Vec<(Rect, Spot)> {
        let w = 74.min(s.w.saturating_sub(2));
        let room = w.saturating_sub(6);
        let mut lines = Vec::new();
        for (i, f) in self.fields.iter().enumerate() {
            match f {
                Field::Gap => lines.push(Line::Blank),
                Field::Note(t) => lines.extend(
                    text::wrap(t, room)
                        .into_iter()
                        .map(|l| Line::Plain(l, false)),
                ),
                Field::Strong(t) => lines.extend(
                    text::wrap(t, room)
                        .into_iter()
                        .map(|l| Line::Plain(l, true)),
                ),
                Field::Choice { note, .. } => {
                    lines.push(Line::Field(i));
                    if note.is_empty() {
                        continue;
                    }
                    lines.extend(
                        text::wrap(note, room.saturating_sub(4))
                            .into_iter()
                            .map(|l| Line::Remark(i, l)),
                    );
                }
                _ => lines.push(Line::Field(i)),
            }
        }
        let h = (lines.len() + 4).min(s.h);
        let shown = h.saturating_sub(4);
        // Keep the focused field and its explanation in view when the box is taller than the screen.
        let last = lines
            .iter()
            .rposition(|l| matches!(l, Line::Field(i) | Line::Remark(i, _) if *i == self.focus))
            .unwrap_or(0);
        let skip = (last + 1).saturating_sub(shown);
        let r = Rect::new((s.w - w) / 2, (s.h - h) / 2, w, h);
        let (body, title, strong) = if self.alert {
            (theme.error(), theme.error_title(), theme.error_strong())
        } else {
            (theme.dialog(), theme.dialog_title(), theme.dialog_strong())
        };
        shadowed(s, r, body, theme);
        let name = format!(" {} ", text::head(&self.title, w.saturating_sub(6)));
        s.put(r.x + (w - text::width(&name)) / 2, r.y, w, &name, title);
        if skip > 0 {
            s.put(r.x + w - 3, r.y + 1, 1, "▲", strong);
        }
        if skip + shown < lines.len() {
            s.put(r.x + w - 3, r.y + h - 2, 1, "▼", strong);
        }
        let mut spots = Vec::new();
        let x = r.x + 3;
        for (n, line) in lines.iter().skip(skip).take(shown).enumerate() {
            let y = r.y + 2 + n;
            match line {
                Line::Blank => {}
                Line::Plain(t, bold) => {
                    s.put(x, y, room, t, if *bold { strong } else { body });
                }
                Line::Remark(i, t) => {
                    s.put(x + 4, y, room - 4, t, body);
                    spots.push((Rect::new(x, y, room, 1), (*i, 0)));
                }
                Line::Field(i) => self.draw_field(s, *i, (x, y, room), theme, body, &mut spots),
            }
        }
        spots
    }

    fn draw_field(
        &self,
        s: &mut Screen,
        i: usize,
        (x, y, room): (usize, usize, usize),
        theme: Theme,
        body: Style,
        spots: &mut Vec<(Rect, Spot)>,
    ) {
        let focused = i == self.focus;
        match &self.fields[i] {
            Field::Text { label, input } => {
                let column = self.label_width(room);
                s.field(x, y, column, label, body);
                let room = room.saturating_sub(column);
                let (visible, caret) = input.view(room);
                s.field(x + column, y, room, &visible, theme.input());
                if focused {
                    s.cursor = Some((x + column + caret, y));
                }
                spots.push((Rect::new(x, y, column + room, 1), (i, 0)));
            }
            Field::Secret { label, input } => {
                let column = self.label_width(room);
                s.field(x, y, column, label, body);
                let room = room.saturating_sub(column);
                let (visible, caret) = input.view_masked(room);
                s.field(x + column, y, room, &visible, theme.input());
                if focused {
                    s.cursor = Some((x + column + caret, y));
                }
                spots.push((Rect::new(x, y, column + room, 1), (i, 0)));
            }
            Field::Choice { label, on, .. } => {
                let mark = if *on { "(*) " } else { "( ) " };
                let style = if focused { theme.button() } else { body };
                let used = s.put(x, y, room, &format!("{mark}{label} "), style);
                if focused {
                    s.cursor = Some((x + 1, y));
                }
                spots.push((Rect::new(x, y, used, 1), (i, 0)));
            }
            Field::Select { label, items, at } => {
                let column = self.label_width(room);
                s.field(x, y, column, label, body);
                let value = items.get(*at).copied().unwrap_or("-");
                let cell = format!("< {value} >");
                let left = room.saturating_sub(column);
                let used = s.put(
                    x + column,
                    y,
                    left,
                    &cell,
                    if focused { theme.button() } else { body },
                );
                if focused {
                    s.cursor = Some((x + column, y));
                }
                spots.push((Rect::new(x, y, column + used, 1), (i, 0)));
            }
            Field::Checks { label, items, at } => {
                let column = self.label_width(room);
                s.field(x, y, column, label, body);
                let mut at_x = x + column;
                for (n, (name, on)) in items.iter().enumerate() {
                    let here = focused && n == *at;
                    let cell = format!("[{}] {name}", if *on { "x" } else { " " });
                    let left = (x + room).saturating_sub(at_x);
                    let used = s.put(
                        at_x,
                        y,
                        left,
                        &cell,
                        if here { theme.button() } else { body },
                    );
                    if here {
                        s.cursor = Some((at_x + 1, y));
                    }
                    spots.push((Rect::new(at_x, y, used, 1), (i, n)));
                    at_x += used + 1;
                }
            }
            Field::Buttons { labels, at } => {
                let total: usize = labels.iter().map(|l| text::width(l) + 6).sum();
                let mut at_x = x + room.saturating_sub(total) / 2;
                for (n, label) in labels.iter().enumerate() {
                    let here = focused && n == *at;
                    let cell = if here {
                        format!("[> {label} <]")
                    } else {
                        format!("[ {label} ]")
                    };
                    let left = (x + room).saturating_sub(at_x);
                    let used = s.put(
                        at_x,
                        y,
                        left,
                        &cell,
                        if here { theme.button() } else { body },
                    );
                    spots.push((Rect::new(at_x, y, used, 1), (i, n)));
                    at_x += used + 2;
                }
            }
            Field::Gap | Field::Note(_) | Field::Strong(_) => {}
        }
    }

    /// Labels share one column, at most two fifths of the box.
    fn label_width(&self, room: usize) -> usize {
        self.fields
            .iter()
            .map(|f| match f {
                Field::Text { label, .. }
                | Field::Secret { label, .. }
                | Field::Select { label, .. }
                | Field::Checks { label, .. } => text::width(label) + 1,
                _ => 0,
            })
            .max()
            .unwrap_or(0)
            .min(room * 2 / 5)
    }
}

/// A framed box with the traditional shadow to its right and below.
pub(super) fn shadowed(s: &mut Screen, r: Rect, style: Style, theme: Theme) {
    s.tint(Rect::new(r.x + r.w, r.y + 1, 2, r.h), theme.shadow());
    s.tint(Rect::new(r.x + 2, r.y + r.h, r.w, 1), theme.shadow());
    s.frame(r, style);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn press(f: &mut Form, code: KeyCode) -> Outcome {
        f.key(KeyEvent::from(code))
    }

    #[test]
    fn text_editing_moves_by_whole_characters() {
        let mut i = Input::new("보고서");
        for (code, text) in [
            (KeyCode::Backspace, "보고"),
            (KeyCode::Left, "보고"),
            (KeyCode::Char('x'), "보x고"),
            (KeyCode::Delete, "보x"),
            (KeyCode::Home, "보x"),
            (KeyCode::Delete, "x"),
        ] {
            i.key(KeyEvent::from(code)).unwrap();
            assert_eq!(i.text, text, "{code:?}");
        }
        i.insert("a\x1b[2J\n");
        assert_eq!(i.text, "a[2Jx");
        let i = Input::new("/아주/긴/경로/이름");
        let (shown, caret) = i.view(8);
        assert!(text::width(&shown) <= 7 && caret == text::width(&shown));
    }

    #[test]
    fn fields_buttons_and_choices_share_keys() {
        let mut f = Form::new(
            FormId::Scan,
            "t",
            vec![
                Field::Note("note".into()),
                Field::Choice {
                    label: "a".into(),
                    note: String::new(),
                    on: true,
                },
                Field::Choice {
                    label: "b".into(),
                    note: String::new(),
                    on: false,
                },
                Field::Checks {
                    label: "c".into(),
                    items: vec![("x".into(), true), ("y".into(), true)],
                    at: 0,
                },
                Field::Text {
                    label: "d".into(),
                    input: Input::default(),
                },
                Field::Buttons {
                    labels: vec!["ok".into(), "no".into()],
                    at: 0,
                },
            ],
        );
        assert_eq!((f.focus, f.choice()), (1, 0));
        press(&mut f, KeyCode::Down);
        assert_eq!(press(&mut f, KeyCode::Char(' ')), Outcome::Stay);
        assert_eq!(f.choice(), 1);
        press(&mut f, KeyCode::Tab);
        press(&mut f, KeyCode::Right);
        assert_eq!(press(&mut f, KeyCode::Char(' ')), Outcome::Changed);
        assert_eq!(f.checks(0), [true, false]);
        press(&mut f, KeyCode::Tab);
        // A space is ordinary text here, and Enter presses the default button.
        assert_eq!(press(&mut f, KeyCode::Char(' ')), Outcome::Changed);
        assert_eq!(f.input(0), " ");
        assert_eq!(press(&mut f, KeyCode::Enter), Outcome::Press(0));
        press(&mut f, KeyCode::Tab);
        press(&mut f, KeyCode::Right);
        assert_eq!(press(&mut f, KeyCode::Enter), Outcome::Press(1));
        press(&mut f, KeyCode::Tab);
        assert_eq!(f.focus, 1, "focus wraps past the note");
        assert_eq!(press(&mut f, KeyCode::Esc), Outcome::Close);
    }

    #[test]
    fn secret_field_masks_with_asterisks_and_zeroizes_on_take() {
        let mut f = Form::new(
            FormId::Unlock,
            "Unlock",
            vec![Field::Secret {
                label: "Passphrase".into(),
                input: Input::default(),
            }],
        );
        for ch in "hunter2!".chars() {
            press(&mut f, KeyCode::Char(ch));
        }
        let mut s = Screen::new(80, 12, super::super::screen::Charset::Full);
        f.draw(&mut s, Theme::new(false));
        let rendered = s.text();
        assert!(rendered.contains("********"), "{rendered}");
        assert!(!rendered.contains("hunter2!"), "{rendered}");
        let secret = f.take_secret(0);
        assert_eq!(secret.as_bytes(), b"hunter2!");
        let mut s2 = Screen::new(80, 12, super::super::screen::Charset::Full);
        f.draw(&mut s2, Theme::new(false));
        assert!(!s2.text().contains("********"));
    }
}
