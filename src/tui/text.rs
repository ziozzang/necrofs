//! Text that reaches the terminal: harmless characters, display widths, sizes and local times.
use std::fmt::Write as _;
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

/// Characters that could move the cursor, reorder a line or hide themselves.
fn deceptive(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e007f}')
}

fn push(out: &mut String, c: char) {
    let code = u32::from(c);
    if !deceptive(c) {
        out.push(c);
    } else if let Some(picture) = (code < 0x20)
        .then(|| char::from_u32(0x2400 + code))
        .flatten()
    {
        out.push(picture);
    } else {
        let _ = write!(out, "<{code:X}>");
    }
}

/// Show arbitrary bytes. Control characters become visible symbols and invalid bytes hexadecimal.
pub(super) fn show(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for part in bytes.utf8_chunks() {
        for c in part.valid().chars() {
            push(&mut out, c);
        }
        for byte in part.invalid() {
            let _ = write!(out, "<{byte:02X}>");
        }
    }
    out
}

/// Undo the engine's reversible %HH spelling of a recovered name, then make it safe to show.
pub(super) fn name(escaped: &str) -> String {
    if !escaped.contains('%') {
        return show(escaped.as_bytes());
    }
    let mut bytes = Vec::with_capacity(escaped.len());
    let mut rest = escaped.bytes();
    while let Some(b) = rest.next() {
        let digit = |b: Option<u8>| b.and_then(|b| char::from(b).to_digit(16));
        match b {
            b'%' => match (digit(rest.next()), digit(rest.next())) {
                (Some(high), Some(low)) => bytes.push((high * 16 + low) as u8),
                _ => return show(escaped.as_bytes()),
            },
            _ => bytes.push(b),
        }
    }
    show(&bytes)
}

pub(super) fn width(s: &str) -> usize {
    s.graphemes(true).map(UnicodeWidthStr::width).sum()
}

/// Longest prefix that fits in `room` columns, without splitting a character.
pub(super) fn prefix(s: &str, room: usize) -> &str {
    let mut used = 0;
    for (at, g) in s.grapheme_indices(true) {
        used += g.width();
        if used > room {
            return s.get(..at).unwrap_or("");
        }
    }
    s
}

/// Keep the beginning and mark a cut with "~", as two-panel file managers do.
pub(super) fn head(s: &str, room: usize) -> String {
    if width(s) <= room {
        return s.to_owned();
    }
    match room {
        0 => String::new(),
        _ => format!("{}~", prefix(s, room - 1)),
    }
}

/// Keep the end, which identifies a file within a long path.
pub(super) fn tail(s: &str, room: usize) -> String {
    if width(s) <= room {
        return s.to_owned();
    }
    if room == 0 {
        return String::new();
    }
    let mut used = 0;
    let mut from = s.len();
    for (at, g) in s.grapheme_indices(true).rev() {
        used += g.width();
        if used > room - 1 {
            break;
        }
        from = at;
    }
    format!("~{}", s.get(from..).unwrap_or(""))
}

/// Fill or cut to exactly `room` columns.
pub(super) fn left(s: &str, room: usize) -> String {
    let mut out = head(s, room);
    out.extend(std::iter::repeat_n(' ', room.saturating_sub(width(&out))));
    out
}

pub(super) fn right(s: &str, room: usize) -> String {
    let cut = head(s, room);
    let pad = room.saturating_sub(width(&cut));
    " ".repeat(pad) + &cut
}

/// Break text into lines of at most `room` columns, preferring spaces. Newlines are kept.
pub(super) fn wrap(s: &str, room: usize) -> Vec<String> {
    let room = room.max(2);
    let mut out = Vec::new();
    for paragraph in s.split('\n') {
        let mut line = String::new();
        let mut used = 0;
        for word in paragraph.split_inclusive(' ') {
            let mut word = word;
            if used + width(word.trim_end()) > room && !line.is_empty() {
                out.push(line.trim_end().to_owned());
                line.clear();
                used = 0;
            }
            while width(word.trim_end()) > room {
                let piece = prefix(word, room);
                if piece.is_empty() {
                    break;
                }
                out.push(piece.to_owned());
                word = word.get(piece.len()..).unwrap_or("");
            }
            line.push_str(word);
            used += width(word);
        }
        out.push(line.trim_end().to_owned());
    }
    out
}

/// Exact byte count with thousands separators.
pub(super) fn grouped(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// At most five columns: 999, 12.3K, 4.0G.
pub(super) fn short(n: u64) -> String {
    let mut value = n as f64;
    if n < 1000 {
        return n.to_string();
    }
    for unit in ["K", "M", "G", "T", "P"] {
        value /= 1024.0;
        if value < 99.95 {
            return format!("{value:.1}{unit}");
        }
        if value < 999.5 {
            return format!("{value:.0}{unit}");
        }
    }
    format!("{:.0}E", value / 1024.0)
}

fn local(seconds: i64) -> Option<chrono::DateTime<chrono::Local>> {
    chrono::TimeZone::timestamp_opt(&chrono::Local, seconds, 0).single()
}

/// Local date and time to the second, or a question mark when it is out of range.
pub(super) fn when(seconds: i64) -> String {
    local(seconds).map_or_else(|| "?".into(), |t| t.format("%Y-%m-%d %H:%M:%S").to_string())
}

/// Offset of local time at that instant, such as UTC+09:00.
pub(super) fn zone(seconds: i64) -> String {
    local(seconds).map_or_else(|| "UTC".into(), |t| t.format("UTC%:z").to_string())
}

/// Read a local date with an optional time. A missing time means midnight.
pub(super) fn instant(s: &str) -> Option<i64> {
    let s = s.trim();
    let naive = ["%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"]
        .iter()
        .find_map(|f| chrono::NaiveDateTime::parse_from_str(s, f).ok())
        .or_else(|| {
            chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d")
                .ok()?
                .and_hms_opt(0, 0, 0)
        })?;
    // A time repeated when clocks go back means its first occurrence.
    naive
        .and_local_timezone(chrono::Local)
        .earliest()
        .map(|t| t.timestamp())
}

/// Elapsed or remaining time as 0:07, 12:30 or 3:04:05.
pub(super) fn clock(seconds: u64) -> String {
    let (h, m, s) = (seconds / 3600, seconds / 60 % 60, seconds % 60);
    if h > 0 {
        format!("{h}:{m:02}:{s:02}")
    } else {
        format!("{m}:{s:02}")
    }
}

/// Match a whole name against * and ?, ignoring case.
pub(super) fn matches(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let n: Vec<char> = name.to_lowercase().chars().collect();
    let (mut i, mut j) = (0, 0);
    let mut star = None;
    while j < n.len() {
        match p.get(i) {
            Some('*') => {
                star = Some((i, j));
                i += 1;
            }
            Some(c) if *c == '?' || Some(c) == n.get(j) => {
                i += 1;
                j += 1;
            }
            _ => match star {
                Some((at, from)) => {
                    star = Some((at, from + 1));
                    i = at + 1;
                    j = from + 1;
                }
                None => return false,
            },
        }
    }
    p.iter().skip(i).all(|c| *c == '*')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_controls_never_survive() {
        let hostile = b"a\x1b[2J\x07\r\n\x9b1m\xe2\x80\xaeexe.txt\x7f\xc2\x9b\xff";
        let shown = show(hostile);
        assert!(!shown.chars().any(deceptive), "{shown:?}");
        assert_eq!(shown, "a␛[2J␇␍␊<9B>1m<202E>exe.txt<7F><9B><FF>");
        assert_eq!(name("%1B]0;x%07"), "␛]0;x␇");
    }

    #[test]
    fn escaped_names_become_readable_again() {
        assert_eq!(name("%EB%B3%B4%EA%B3%A0.txt"), "보고.txt");
        assert_eq!(name("100%25.csv"), "100%.csv");
        assert_eq!(name("%FF.dat"), "<FF>.dat");
        assert_eq!(name("odd%2"), "odd%2");
    }

    #[test]
    fn cuts_respect_wide_characters() {
        assert_eq!(width("보고서.txt"), 10);
        assert_eq!(head("보고서.txt", 6), "보고~");
        assert_eq!(left("보고서.txt", 6), "보고~ ");
        assert_eq!(tail("/연구/보고서.txt", 9), "~고서.txt");
        assert_eq!(right("가", 4), "  가");
        for room in 0..12 {
            for s in ["보고서.txt", "/연구/보고서.txt", "e\u{301}clair 한"] {
                assert!(width(&head(s, room)) <= room, "{s} {room}");
                assert!(width(&tail(s, room)) <= room, "{s} {room}");
                assert_eq!(width(&left(s, room)), room);
            }
        }
        assert_eq!(wrap("하나 둘 셋", 5), ["하나", "둘 셋"]);
        assert_eq!(wrap("at 2026-12-01", 11), ["at", "2026-12-01"]);
        assert_eq!(wrap("abcdefgh", 3), ["abc", "def", "gh"]);
    }

    #[test]
    fn sizes_and_patterns() {
        assert_eq!(grouped(2_097_280), "2,097,280");
        assert_eq!(grouped(12), "12");
        for (n, s) in [
            (999, "999"),
            (1000, "1.0K"),
            (2_097_280, "2.0M"),
            (150 << 30, "150G"),
        ] {
            assert_eq!(short(n), s);
        }
        assert!((0..64).all(|bit| short(1 << bit).len() <= 5));
        assert!(matches("*.py", "Analyze.PY") && matches("a?c*", "abc") && matches("**", ""));
        assert!(!matches("*.py", "a.pyc") && !matches("a", "ab"));
        assert_eq!(clock(3 * 3600 + 65), "3:01:05");
    }

    #[test]
    fn local_times_read_back() {
        for t in [0, 1_700_000_000, 1_720_000_000] {
            assert_eq!(instant(&when(t)), Some(t));
        }
        assert!(instant("yesterday").is_none());
    }
}
