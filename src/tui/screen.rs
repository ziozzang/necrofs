//! A cell buffer that prints only changed cells, using the sixteen standard terminal colors.
use super::text;
use std::io::{self, Write};
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

#[cfg(test)]
thread_local! {
    /// Texts that did not fit where they were drawn. Names and paths are shortened beforehand.
    pub(super) static CUT: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Foreground and background are ANSI color numbers 0-15. None keeps the terminal's own color.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub(super) struct Style {
    pub fg: Option<u8>,
    pub bg: Option<u8>,
    pub bold: bool,
    pub reverse: bool,
    pub underline: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub(super) struct Rect {
    pub x: usize,
    pub y: usize,
    pub w: usize,
    pub h: usize,
}

impl Rect {
    pub(super) fn new(x: usize, y: usize, w: usize, h: usize) -> Self {
        Self { x, y, w, h }
    }
    pub(super) fn contains(self, x: usize, y: usize) -> bool {
        (self.x..self.x + self.w).contains(&x) && (self.y..self.y + self.h).contains(&y)
    }
}

/// The second column of a wide character has an empty symbol.
#[derive(Clone, PartialEq, Eq)]
struct Cell {
    symbol: String,
    style: Style,
}

/// Characters the terminal can show in one column.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Charset {
    Full,
    /// Letters of any language, but lines and symbols only from ASCII.
    PlainLines,
    Ascii,
}

pub(super) struct Screen {
    pub w: usize,
    pub h: usize,
    cells: Vec<Cell>,
    pub cursor: Option<(usize, usize)>,
    charset: Charset,
}

impl Screen {
    pub(super) fn new(w: usize, h: usize, charset: Charset) -> Self {
        let blank = Cell {
            symbol: " ".into(),
            style: Style::default(),
        };
        Self {
            w,
            h,
            cells: vec![blank; w * h],
            cursor: None,
            charset,
        }
    }

    fn set(&mut self, x: usize, y: usize, symbol: &str, style: Style) {
        if x >= self.w || y >= self.h {
            return;
        }
        let at = y * self.w + x;
        // Overwriting half of a wide character leaves the other half blank.
        if x > 0 && self.cells[at].symbol.is_empty() && !symbol.is_empty() {
            self.cells[at - 1].symbol.replace_range(.., " ");
        }
        if x + 1 < self.w && self.cells[at + 1].symbol.is_empty() {
            self.cells[at + 1].symbol.replace_range(.., " ");
        }
        self.cells[at].symbol.replace_range(.., symbol);
        self.cells[at].style = style;
    }

    /// Draw at most `room` columns and return the columns used.
    pub(super) fn put(&mut self, x: usize, y: usize, room: usize, s: &str, style: Style) -> usize {
        let room = room.min(self.w.saturating_sub(x));
        let mut used = 0;
        for g in s.graphemes(true) {
            let columns = g.width();
            if columns == 0 {
                continue;
            }
            if used + columns > room {
                #[cfg(test)]
                CUT.with_borrow_mut(|cut| cut.push(s.trim().to_owned()));
                break;
            }
            self.set(x + used, y, g, style);
            for extra in 1..columns {
                self.set(x + used + extra, y, "", style);
            }
            used += columns;
        }
        used
    }

    /// Draw a field of exactly `room` columns.
    pub(super) fn field(&mut self, x: usize, y: usize, room: usize, s: &str, style: Style) {
        #[cfg(test)]
        if text::width(s.trim_end()) > room {
            CUT.with_borrow_mut(|cut| cut.push(s.trim().to_owned()));
        }
        self.put(x, y, room, &text::left(s, room), style);
    }

    pub(super) fn fill(&mut self, r: Rect, symbol: &str, style: Style) {
        for y in r.y..(r.y + r.h).min(self.h) {
            for x in r.x..(r.x + r.w).min(self.w) {
                self.set(x, y, symbol, style);
            }
        }
    }

    /// Change colors without touching the text, for shadows.
    pub(super) fn tint(&mut self, r: Rect, style: Style) {
        for y in r.y..(r.y + r.h).min(self.h) {
            for x in r.x..(r.x + r.w).min(self.w) {
                self.cells[y * self.w + x].style = style;
            }
        }
    }

    /// Clear a rectangle and draw a double border around it.
    pub(super) fn frame(&mut self, r: Rect, style: Style) {
        if r.w < 2 || r.h < 2 {
            return;
        }
        self.fill(r, " ", style);
        let (right, bottom) = (r.x + r.w - 1, r.y + r.h - 1);
        for x in r.x + 1..right {
            self.set(x, r.y, "═", style);
            self.set(x, bottom, "═", style);
        }
        for y in r.y + 1..bottom {
            self.set(r.x, y, "║", style);
            self.set(right, y, "║", style);
        }
        for (x, y, corner) in [
            (r.x, r.y, "╔"),
            (right, r.y, "╗"),
            (r.x, bottom, "╚"),
            (right, bottom, "╝"),
        ] {
            self.set(x, y, corner, style);
        }
    }

    /// A single line joined to the double border at both ends.
    pub(super) fn divider(&mut self, r: Rect, y: usize, style: Style) {
        if r.w < 2 {
            return;
        }
        for x in r.x + 1..r.x + r.w - 1 {
            self.set(x, y, "─", style);
        }
        self.set(r.x, y, "╟", style);
        self.set(r.x + r.w - 1, y, "╢", style);
    }

    fn symbol<'a>(&self, cell: &'a Cell) -> &'a str {
        if self.charset == Charset::Full || cell.symbol.is_ascii() {
            return &cell.symbol;
        }
        match cell.symbol.as_str() {
            "═" | "─" | "·" | "–" => "-",
            "║" => "|",
            "╔" | "╗" | "╚" | "╝" | "╟" | "╢" => "+",
            "█" => "#",
            "░" | "…" => ".",
            "▲" => "^",
            "▼" => "v",
            "►" | "→" => ">",
            "←" => "<",
            "√" | "■" => "*",
            "×" => "x",
            // Pictures of control characters are missing from most fonts.
            s if s.starts_with(|c| ('\u{2400}'..='\u{2426}').contains(&c)) => "^",
            s if self.charset == Charset::PlainLines => s,
            s if s.width() == 2 => "??",
            _ => "?",
        }
    }

    /// Print the cells that differ from `shown`, or everything if the size changed.
    pub(super) fn flush(&self, out: &mut impl Write, shown: Option<&Screen>) -> io::Result<()> {
        let shown = shown.filter(|s| (s.w, s.h) == (self.w, self.h));
        let mut bytes = Vec::new();
        write!(bytes, "\x1b[?25l")?;
        if shown.is_none() {
            write!(bytes, "\x1b[0m\x1b[2J")?;
        }
        let mut style = None;
        // The terminal may disagree about the width of a character, so trust
        // the cursor position only after ASCII.
        let mut at = None;
        for y in 0..self.h {
            for x in 0..self.w {
                let i = y * self.w + x;
                let cell = &self.cells[i];
                let wide = self.cells.get(i + 1).filter(|_| x + 1 < self.w);
                let wide = wide.is_some_and(|c| c.symbol.is_empty());
                let same = shown.is_some_and(|s| {
                    s.cells[i] == *cell && (!wide || s.cells[i + 1] == self.cells[i + 1])
                });
                if same || cell.symbol.is_empty() {
                    continue;
                }
                if at != Some((x, y)) {
                    write!(bytes, "\x1b[{};{}H", y + 1, x + 1)?;
                }
                if style != Some(cell.style) {
                    sgr(&mut bytes, cell.style)?;
                    style = Some(cell.style);
                }
                let symbol = self.symbol(cell);
                bytes.extend_from_slice(symbol.as_bytes());
                at = (symbol.len() == 1).then_some((x + 1, y));
            }
        }
        write!(bytes, "\x1b[0m")?;
        if let Some((x, y)) = self.cursor {
            write!(bytes, "\x1b[{};{}H\x1b[?25h", y + 1, x + 1)?;
        }
        out.write_all(&bytes)?;
        out.flush()
    }

    /// Plain rows without trailing spaces.
    #[cfg(test)]
    pub(super) fn text(&self) -> String {
        let mut out = String::new();
        for row in self.cells.chunks(self.w) {
            let line: String = row.iter().map(|c| self.symbol(c)).collect();
            out.push_str(line.trim_end());
            out.push('\n');
        }
        out
    }
}

fn sgr(out: &mut Vec<u8>, s: Style) -> io::Result<()> {
    write!(out, "\x1b[0")?;
    for (on, code) in [(s.bold, 1), (s.underline, 4), (s.reverse, 7)] {
        if on {
            write!(out, ";{code}")?;
        }
    }
    for (color, base) in [(s.fg, 30), (s.bg, 40)] {
        if let Some(n) = color {
            let code = if n < 8 { base + n } else { base + 52 + n };
            write!(out, ";{code}")?;
        }
    }
    write!(out, "m")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlapping_wide_characters_leave_no_half() {
        let mut s = Screen::new(8, 1, Charset::Full);
        let plain = Style::default();
        s.put(0, 0, 8, "가나다라", plain);
        s.put(1, 0, 1, "x", plain);
        assert_eq!(s.text(), " x나다라\n");
        s.put(4, 0, 1, "y", plain);
        assert_eq!(s.text(), " x나y 라\n");
        s.put(0, 0, 3, "마바", plain);
        assert_eq!(s.text(), "마나y 라\n");
        // A wide character does not fit in the last column.
        s.put(7, 0, 1, "사", plain);
        assert_eq!(s.text(), "마나y 라\n");
    }

    #[test]
    fn only_changed_cells_are_sent_with_sixteen_color_codes() {
        let blue = Style {
            fg: Some(15),
            bg: Some(4),
            ..Style::default()
        };
        let mut a = Screen::new(20, 2, Charset::Full);
        a.put(0, 0, 20, "same line", blue);
        let mut b = Screen::new(20, 2, Charset::Full);
        b.put(0, 0, 20, "same lint", blue);
        let mut out = Vec::new();
        b.flush(&mut out, Some(&a)).unwrap();
        let sent = String::from_utf8(out).unwrap();
        assert_eq!(sent, "\x1b[?25l\x1b[1;9H\x1b[0;97;44mt\x1b[0m");
        let mut out = Vec::new();
        b.flush(&mut out, Some(&b)).unwrap();
        assert_eq!(out, b"\x1b[?25l\x1b[0m");
    }

    #[test]
    fn a_plain_locale_gets_ascii() {
        let mut s = Screen::new(6, 3, Charset::Ascii);
        s.frame(Rect::new(0, 0, 6, 3), Style::default());
        s.put(1, 1, 4, "가é", Style::default());
        assert_eq!(s.text(), "+----+\n|??? |\n+----+\n");
        assert!(s.text().is_ascii());
    }

    #[test]
    fn an_older_console_keeps_letters_and_loses_line_drawing() {
        let mut s = Screen::new(12, 3, Charset::PlainLines);
        s.frame(Rect::new(0, 0, 12, 3), Style::default());
        s.put(1, 1, 10, "► 검사·␛", Style::default());
        assert_eq!(s.text(), "+----------+\n|> 검사-^  |\n+----------+\n");
    }
}
