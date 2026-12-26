//! Show a recovered file as text or hexadecimal, one bounded window at a time.
use super::{
    engine::{Slice, Trouble},
    lang::Lang,
    screen::{Rect, Screen},
    text,
    theme::Theme,
};
use crossterm::event::KeyCode;

/// Bytes held for the screen. Later windows are read again from the source.
pub(super) const WINDOW: usize = 256 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Landing {
    Top,
    Bottom,
    At(u64),
}

pub(super) struct Preview {
    pub row: usize,
    pub title: String,
    pub state: String,
    pub hex: Option<bool>,
    slice: Option<Slice>,
    pub trouble: Option<Trouble>,
    lines: Vec<(usize, usize)>,
    laid: (usize, bool),
    top: usize,
    height: usize,
    landing: Landing,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Move {
    Stay,
    Close,
    /// Read a window starting at this offset.
    Load(u64, Landing),
}

fn inside(ranges: &[[u64; 2]], from: u64, to: u64) -> bool {
    let at = ranges.partition_point(|r| r[1] <= from);
    ranges.get(at).is_some_and(|r| r[0] < to)
}

/// Decide from the first bytes whether a file reads as text.
fn binary(bytes: &[u8]) -> bool {
    let head = &bytes[..bytes.len().min(4096)];
    let odd: usize = head
        .utf8_chunks()
        .map(|c| {
            c.invalid().len()
                + c.valid()
                    .chars()
                    .filter(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
                    .count()
        })
        .sum();
    // A cut character at the end of the sample is not evidence.
    odd > 3 + head.len() / 50 || head.contains(&0)
}

const TAB: usize = 8;

/// Visit each displayed character with its byte range. Returns early when `each` says so.
fn characters(bytes: &[u8], mut each: impl FnMut(usize, usize, Option<char>)) {
    let mut at = 0;
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            each(at, at + c.len_utf8(), Some(c));
            at += c.len_utf8();
        }
        for _ in chunk.invalid() {
            each(at, at + 1, None);
            at += 1;
        }
    }
}

fn wrap(bytes: &[u8], room: usize) -> Vec<(usize, usize)> {
    let mut lines = Vec::new();
    let (mut start, mut used) = (0, 0);
    characters(bytes, |from, to, c| {
        if c == Some('\n') {
            lines.push((start, to));
            (start, used) = (to, 0);
            return;
        }
        let columns = match c {
            Some('\r') => 0,
            Some('\t') => TAB - used % TAB,
            Some(' '..='~') => 1,
            _ => text::width(&text::show(bytes.get(from..to).unwrap_or_default())),
        };
        if used + columns > room && used > 0 {
            lines.push((start, from));
            (start, used) = (from, 0);
        }
        used += columns;
    });
    if start < bytes.len() {
        lines.push((start, bytes.len()));
    }
    lines
}

fn printable(bytes: &[u8]) -> String {
    let mut out = String::new();
    let end = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    let end = end.strip_suffix(b"\r").unwrap_or(end);
    characters(end, |from, to, c| {
        if c == Some('\t') {
            let pad = TAB - text::width(&out) % TAB;
            out.push_str(&" ".repeat(pad));
        } else {
            out.push_str(&text::show(end.get(from..to).unwrap_or_default()));
        }
    });
    out
}

/// Sixteen bytes in 76 columns, or 77 for files of 4 GiB and more.
fn hex_line(offset: u64, bytes: &[u8], long: bool) -> String {
    let mut line = if long {
        format!("{offset:010X} ")
    } else {
        format!("{offset:08X}  ")
    };
    for i in 0..16 {
        match bytes.get(i) {
            Some(b) => line.push_str(&format!("{b:02X} ")),
            None => line.push_str("   "),
        }
        if i == 7 && !long {
            line.push(' ');
        }
    }
    line.push(' ');
    line.extend(bytes.iter().map(|b| {
        if (0x20..0x7f).contains(b) {
            char::from(*b)
        } else {
            '.'
        }
    }));
    line
}

impl Preview {
    pub(super) fn new(row: usize, title: String, state: String) -> Self {
        Self {
            row,
            title,
            state,
            hex: None,
            slice: None,
            trouble: None,
            lines: Vec::new(),
            laid: (0, false),
            top: 0,
            height: 1,
            landing: Landing::Top,
        }
    }

    pub(super) fn expect(&mut self, landing: Landing) {
        self.landing = landing;
    }

    pub(super) fn receive(&mut self, result: Result<Slice, Trouble>) {
        match result {
            Ok(slice) => {
                self.hex.get_or_insert_with(|| binary(&slice.bytes));
                self.slice = Some(slice);
                self.trouble = None;
                self.laid = (0, false);
            }
            Err(trouble) => self.trouble = Some(trouble),
        }
    }

    /// Nothing has been read yet.
    pub(super) fn is_empty(&self) -> bool {
        self.slice.is_none()
    }

    fn is_hex(&self) -> bool {
        self.hex.unwrap_or(false)
    }

    fn layout(&mut self, width: usize) {
        let key = (width.max(1), self.is_hex());
        if self.laid == key {
            return;
        }
        let Some(slice) = &self.slice else {
            return;
        };
        // Switching the display keeps the same place in the file.
        let place = self.lines.get(self.top).map(|l| slice.start + l.0 as u64);
        self.lines = if key.1 {
            (0..slice.bytes.len())
                .step_by(16)
                .map(|at| (at, (at + 16).min(slice.bytes.len())))
                .collect()
        } else {
            wrap(&slice.bytes, width.saturating_sub(2).max(2))
        };
        let landing = match (
            std::mem::replace(&mut self.landing, Landing::Top),
            self.laid.0,
            place,
        ) {
            (Landing::Top, 1.., Some(place)) => Landing::At(place),
            (landing, ..) => landing,
        };
        self.laid = key;
        self.top = match landing {
            Landing::Top => 0,
            Landing::Bottom => self.last_top(),
            Landing::At(offset) => {
                let at = offset.saturating_sub(slice.start) as usize;
                self.lines
                    .partition_point(|l| l.1 <= at)
                    .min(self.lines.len().saturating_sub(1))
            }
        };
    }

    fn last_top(&self) -> usize {
        self.lines.len().saturating_sub(self.height)
    }

    fn offset(&self) -> u64 {
        let start = self.slice.as_ref().map_or(0, |s| s.start);
        start + self.lines.get(self.top).map_or(0, |l| l.0 as u64)
    }

    pub(super) fn key(&mut self, code: KeyCode) -> Move {
        let (start, len, size) = self
            .slice
            .as_ref()
            .map_or((0, 0, 0), |s| (s.start, s.bytes.len() as u64, s.size));
        let end = start + len;
        let window = WINDOW as u64;
        let last = self.last_top();
        match code {
            KeyCode::Esc | KeyCode::F(3) | KeyCode::F(10) | KeyCode::Char('q') => {
                return Move::Close;
            }
            KeyCode::Tab | KeyCode::F(4) | KeyCode::Char('h') => self.hex = Some(!self.is_hex()),
            KeyCode::Up if self.top > 0 => self.top -= 1,
            KeyCode::PageUp if self.top > 0 => self.top = self.top.saturating_sub(self.height),
            KeyCode::Up | KeyCode::PageUp if start > 0 => {
                return Move::Load(start.saturating_sub(window), Landing::Bottom);
            }
            KeyCode::Down if self.top < last => self.top += 1,
            KeyCode::PageDown | KeyCode::Char(' ') if self.top < last => {
                self.top = (self.top + self.height).min(last);
            }
            KeyCode::Down | KeyCode::PageDown | KeyCode::Char(' ') if end < size => {
                return Move::Load(end, Landing::Top);
            }
            KeyCode::Home if start > 0 => return Move::Load(0, Landing::Top),
            KeyCode::Home => self.top = 0,
            KeyCode::End if end < size => {
                return Move::Load((size - 1) / window * window, Landing::Bottom);
            }
            KeyCode::End => self.top = last,
            KeyCode::Char('d') => {
                let here = self.lines.get(self.top).map_or(0, |l| start + l.1 as u64);
                if let Some(at) = self.next_problem(here) {
                    if (start..end).contains(&at) {
                        let at = (at - start) as usize;
                        self.top = self.lines.partition_point(|l| l.1 <= at);
                    } else {
                        return Move::Load(at / window * window, Landing::At(at));
                    }
                }
            }
            _ => {}
        }
        Move::Stay
    }

    /// First damaged or zero-filled byte at or after `from`, wrapping to the beginning.
    fn next_problem(&self, from: u64) -> Option<u64> {
        let slice = self.slice.as_ref()?;
        let starts = || slice.damaged.iter().chain(&slice.holes).map(|r| r[0]);
        starts()
            .filter(|&s| s >= from)
            .min()
            .or_else(|| starts().min())
    }

    pub(super) fn draw(&mut self, s: &mut Screen, l: Lang, theme: Theme, loading: bool) {
        // The first row belongs to the target line and the last to the keys.
        let r = Rect::new(0, 1, s.w, s.h.saturating_sub(2));
        s.frame(r, theme.panel());
        let area = Rect::new(1, 2, r.w.saturating_sub(2), r.h.saturating_sub(4));
        self.height = area.h.max(1);
        let title = format!(" {} ", text::tail(&self.title, r.w.saturating_sub(6)));
        s.put(
            r.x + (r.w.saturating_sub(text::width(&title))) / 2,
            r.y,
            r.w,
            &title,
            theme.title(),
        );
        s.divider(r, r.h.saturating_sub(2), theme.panel());
        let y = r.h.saturating_sub(1);
        self.layout(area.w);
        if let Some(slice) = &self.slice {
            for (n, &(from, to)) in self.lines.iter().skip(self.top).take(area.h).enumerate() {
                let (a, b) = (slice.start + from as u64, slice.start + to as u64);
                let bytes = slice.bytes.get(from..to).unwrap_or_default();
                let (mark, style) = if inside(&slice.damaged, a, b) {
                    ("!", theme.damaged())
                } else if inside(&slice.holes, a, b) {
                    ("0", theme.faint())
                } else {
                    (" ", theme.panel())
                };
                s.put(area.x, area.y + n, 1, mark, style);
                let line = if self.is_hex() {
                    hex_line(a, bytes, slice.size > u64::from(u32::MAX))
                } else {
                    printable(bytes)
                };
                s.put(
                    area.x + 2,
                    area.y + n,
                    area.w.saturating_sub(2),
                    &line,
                    style,
                );
            }
            if slice.size == 0 {
                s.put(
                    area.x + 2,
                    area.y,
                    area.w,
                    l.t("(empty file)"),
                    theme.faint(),
                );
            }
            let mut notes = vec![
                self.state.clone(),
                format!(
                    "{} / {} B",
                    text::grouped(self.offset()),
                    text::grouped(slice.size)
                ),
            ];
            if !slice.damaged.is_empty() {
                notes.push(l.t("! damaged").into());
            }
            if !slice.holes.is_empty() {
                notes.push(l.t("0 no data").into());
            }
            match slice.matches {
                Some(true) => notes.push(l.t("same bytes as the scan").into()),
                Some(false) => notes.push(l.t("WARNING: bytes changed since the scan").into()),
                None => {}
            }
            let style = if slice.matches == Some(false) {
                theme.damaged()
            } else {
                theme.folder()
            };
            s.put(2, y, r.w.saturating_sub(4), &notes.join(" · "), style);
        }
        if let Some(t) = &self.trouble {
            let (what, next) = t.explain(l);
            for (n, line) in [what, next, &t.detail].iter().enumerate() {
                s.put(
                    area.x + 2,
                    area.y + n,
                    area.w.saturating_sub(4),
                    line,
                    theme.damaged(),
                );
            }
        }
        if loading {
            let note = l.t(" Reading... Esc stops ");
            s.put(area.x + 2, y, area.w, note, theme.title());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tui::screen::Charset;

    fn loaded(bytes: &[u8], damaged: Vec<[u64; 2]>, hex: bool) -> Preview {
        let mut p = Preview::new(0, "/t".into(), "s".into());
        p.hex = Some(hex);
        p.receive(Ok(Slice {
            row: 0,
            start: 0,
            bytes: bytes.to_vec(),
            size: bytes.len() as u64,
            damaged,
            holes: vec![[32, 48]],
            matches: Some(true),
        }));
        p
    }

    #[test]
    fn escape_sequences_in_a_file_stay_inert() {
        let mut p = loaded(
            b"ok\x1b]0;owned\x07\r\n\x1b[31mred\xff\ttab\n",
            vec![],
            false,
        );
        let mut s = Screen::new(60, 12, Charset::Full);
        p.draw(&mut s, Lang::EN, Theme::new(true), false);
        let shown = s.text();
        assert!(
            shown.contains("ok␛]0;owned␇") && shown.contains("␛[31mred<FF>"),
            "{shown}"
        );
        let mut sent = Vec::new();
        s.flush(&mut sent, None).unwrap();
        let sent = String::from_utf8(sent).unwrap();
        assert!(!sent.contains("\x1b]") && !sent.contains("\x07") && !sent.contains("\x1b[31m"));
    }

    #[test]
    fn hexadecimal_rows_mark_damage() {
        let bytes: Vec<u8> = (0..64).collect();
        let mut p = loaded(&bytes, vec![[20, 21]], true);
        let mut s = Screen::new(90, 12, Charset::Full);
        p.draw(&mut s, Lang::EN, Theme::new(false), false);
        let rows: Vec<String> = s.text().lines().map(str::to_owned).collect();
        assert!(rows[2].starts_with("║  00000000  00 01"), "{}", rows[2]);
        assert!(rows[3].starts_with("║! 00000010  10 11"));
        assert!(rows[4].starts_with("║0 00000020") && rows[4].contains(" !\"#$%&'()*+,-./"));
        assert!(rows[5].starts_with("║  00000030"));
    }

    #[test]
    fn long_files_move_between_windows() {
        let mut p = loaded(
            &[b'a'; WINDOW],
            vec![[WINDOW as u64 + 5, WINDOW as u64 + 9]],
            true,
        );
        p.slice.as_mut().unwrap().size = 3 * WINDOW as u64 + 1;
        p.slice.as_mut().unwrap().holes.clear();
        let mut s = Screen::new(90, 24, Charset::Full);
        p.draw(&mut s, Lang::EN, Theme::new(true), false);
        let w = WINDOW as u64;
        assert_eq!(p.key(KeyCode::PageUp), Move::Stay);
        assert_eq!(p.key(KeyCode::Char('d')), Move::Load(w, Landing::At(w + 5)));
        assert_eq!(p.key(KeyCode::End), Move::Load(3 * w, Landing::Bottom));
        while p.top < p.last_top() {
            assert_eq!(p.key(KeyCode::PageDown), Move::Stay);
        }
        assert_eq!(p.key(KeyCode::Down), Move::Load(w, Landing::Top));
    }

    #[test]
    fn wrapping_covers_every_byte_once() {
        for bytes in [
            "한글과 text\n\n둘째 줄\r\n끝".as_bytes(),
            b"\xff\xfe\x00long line without end",
        ] {
            for room in 2..20 {
                let lines = wrap(bytes, room);
                assert_eq!(lines.first().unwrap().0, 0);
                assert_eq!(lines.last().unwrap().1, bytes.len());
                assert!(lines.windows(2).all(|w| w[0].1 == w[1].0));
            }
        }
    }
}
