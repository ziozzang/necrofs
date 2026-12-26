//! Explain where one file came from: its deletion, older copies, name evidence and damage.
use super::{
    lang::Lang,
    model::{Findings, bytes_in, deleted, holes},
    text::{self, grouped},
};
use crate::fs_ext::history::Engine;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Tone {
    Heading,
    Plain,
    Good,
    Bad,
    /// Leads to another file in the results.
    Link(usize),
}

pub(super) struct Line {
    pub text: String,
    pub tone: Tone,
}

struct Report {
    lines: Vec<Line>,
    room: usize,
}

impl Report {
    fn heading(&mut self, s: &str) {
        if !self.lines.is_empty() {
            self.add(Tone::Plain, "");
        }
        self.add(Tone::Heading, s);
    }
    /// Continuation lines are indented so entries stay apart.
    fn add(&mut self, tone: Tone, s: &str) {
        let indent = if tone == Tone::Heading { 0 } else { 2 };
        let room = self.room.saturating_sub(indent + 2);
        for (i, part) in text::wrap(s, room).into_iter().enumerate() {
            // A separator at either end of a line separates nothing.
            let part = part.trim_end_matches([' ', '·']);
            let part = part.strip_prefix("· ").unwrap_or(part);
            let pad = if part.is_empty() {
                0
            } else {
                indent + usize::from(i > 0) * 2
            };
            self.lines.push(Line {
                text: " ".repeat(pad) + part,
                tone,
            });
        }
    }
}

/// Long maps are cut after this many entries, with a count of the rest.
const MOST: usize = 60;

fn checksum(l: Lang, ok: Option<bool>) -> &'static str {
    match ok {
        Some(true) => l.t("checksum ok"),
        Some(false) => l.t("checksum bad"),
        None => l.t("no checksum"),
    }
}

/// Describe a file in lines of at most `room` columns.
pub(super) fn describe(
    found: &Findings,
    row: usize,
    block_size: u64,
    l: Lang,
    room: usize,
) -> Vec<Line> {
    let c = &found.rows[row];
    let e = &c.event;
    let mut r = Report {
        lines: Vec::new(),
        room,
    };
    r.heading(l.t("■ File"));
    r.add(Tone::Plain, &found.path(row));
    let tone = if e.status == "VERIFIED" {
        Tone::Good
    } else {
        Tone::Bad
    };
    r.add(tone, l.state_long(&e.status));
    r.add(
        Tone::Plain,
        &format!(
            "{} {} · {}",
            grouped(e.size),
            l.t("bytes"),
            if e.evidence.engine == Engine::Journal || e.evidence.size_exact {
                l.t("recorded size")
            } else {
                l.t("estimated size")
            }
        ),
    );
    r.add(
        Tone::Plain,
        &format!("{}: {}", l.t("Found through"), l.engine(e.evidence.engine)),
    );
    let unknown = || l.t("unknown").to_owned();
    r.add(
        Tone::Plain,
        &format!(
            "{}: {}",
            l.t("Owner"),
            e.uid.map_or_else(unknown, |u| format!("uid {u}"))
        ),
    );
    r.add(
        Tone::Plain,
        &format!(
            "{}: {}",
            l.t("Modified"),
            e.mtime.map_or_else(unknown, text::when)
        ),
    );
    if e.kind == "PREV_VERSION" {
        r.add(
            Tone::Plain,
            l.t("This file still exists. The entry is its content before it was overwritten."),
        );
    }

    r.heading(l.t("■ Deletion"));
    match deleted(c) {
        Some(t) => r.add(
            Tone::Plain,
            &format!("{} ({})", text::when(t), text::zone(t)),
        ),
        None => r.add(Tone::Bad, l.t("No record of when it was deleted.")),
    }
    if let Some(seq) = e.deleted_seq {
        match found.trace.transaction(seq) {
            Some(t) => {
                r.add(
                    if t.committed { Tone::Plain } else { Tone::Bad },
                    &format!(
                        "{} {seq} · {} {} · {}",
                        l.t("Transaction"),
                        l.t("journal block"),
                        t.block,
                        if t.committed {
                            l.t("committed")
                        } else {
                            l.t("not committed")
                        }
                    ),
                );
                if let Some(time) = t.time.and_then(|t| i64::try_from(t).ok()) {
                    r.add(
                        Tone::Plain,
                        &format!("{}: {}", l.t("Commit time"), text::when(time)),
                    );
                }
                r.add(
                    if t.bad_copies == 0 {
                        Tone::Plain
                    } else {
                        Tone::Bad
                    },
                    &format!(
                        "{} {} · {} {}",
                        l.t("block copies"),
                        t.copies,
                        l.t("bad checksums"),
                        t.bad_copies
                    ),
                );
            }
            None => r.add(Tone::Plain, &format!("{} {seq}", l.t("Transaction"))),
        }
    }

    if let Some(ino) = e.ino {
        let versions = found
            .trace
            .versions
            .get(&ino)
            .map_or(&[][..], Vec::as_slice);
        r.heading(&format!(
            "{} inode {ino} ({})",
            l.t("■ Older copies of"),
            versions.len()
        ));
        for v in versions {
            let time = found
                .trace
                .transaction(v.seq)
                .and_then(|t| i64::try_from(t.time?).ok())
                .map_or_else(unknown, text::when);
            let tone = if v.trusted { Tone::Plain } else { Tone::Bad };
            let what = if Some(v.generation) != e.generation {
                l.t("another file with this number").to_owned()
            } else if v.links == 0 && v.dtime != 0 {
                l.t("deleted").to_owned()
            } else {
                format!("{} B", grouped(v.size))
            };
            r.add(tone, &format!("{} {} · {time} · {what}", l.t("tx"), v.seq));
            let mut detail = checksum(l, v.checksum).to_owned();
            if v.links != 0 {
                detail = format!("{} {} · {detail}", l.t("modified"), text::when(v.mtime));
            }
            r.add(tone, &format!("  {detail}"));
        }
    }

    names(&mut r, found, row, l);
    damage(&mut r, found, row, block_size, l);

    let others = found.relatives(row);
    if !others.is_empty() {
        r.heading(&format!(
            "{} ({})",
            l.t("■ Other results for this number or path"),
            others.len()
        ));
        for i in others.into_iter().take(MOST) {
            let other = &found.rows[i];
            r.add(
                Tone::Link(i),
                &format!(
                    "► {} · {} B · {} · {}",
                    found.names[i],
                    grouped(other.event.size),
                    l.state(&other.event.status),
                    deleted(other).map_or_else(unknown, text::when)
                ),
            );
        }
    }
    if let Some(ino) = e.ino {
        let number = ino.to_string();
        let related: Vec<_> = found
            .warnings
            .iter()
            .filter(|w| w.split(|c: char| !c.is_ascii_digit()).any(|n| n == number))
            .collect();
        if !related.is_empty() {
            r.heading(l.t("■ Related warnings"));
            for w in related.into_iter().take(MOST) {
                r.add(Tone::Bad, &text::show(w.as_bytes()));
            }
        }
    }
    r.lines
}

fn names(r: &mut Report, found: &Findings, row: usize, l: Lang) {
    let e = &found.rows[row].event;
    r.heading(l.t("■ Name evidence"));
    let (tone, summary) = match e.evidence.name_status.as_str() {
        "verified" => (
            Tone::Good,
            l.t("confirmed by a directory record before deletion"),
        ),
        "estimated" => (Tone::Bad, l.t("estimated from traces")),
        _ => (Tone::Bad, l.t("temporary: the original name was not found")),
    };
    r.add(tone, summary);
    let entries = e.ino.and_then(|ino| found.trace.names.get(&ino));
    for n in entries.into_iter().flatten().take(MOST) {
        r.add(
            Tone::Plain,
            &format!(
                "{} {} · {} inode {} · {} · {}",
                l.t("tx"),
                n.seq,
                l.t("folder"),
                n.directory,
                n.name,
                checksum(l, n.checksum)
            ),
        );
    }
    // Hypotheses are read through the same fields the manifest publishes.
    let evidence = serde_json::to_value(&e.evidence).unwrap_or_default();
    for h in evidence["name_hypotheses"]
        .as_array()
        .into_iter()
        .flatten()
        .take(MOST)
    {
        r.add(
            Tone::Plain,
            &format!(
                "{} {}: {} ← {}",
                l.t("tier"),
                h["tier"],
                text::name(h["name"].as_str().unwrap_or("?")),
                text::name(h["source"].as_str().unwrap_or("?"))
            ),
        );
    }
}

fn damage(r: &mut Report, found: &Findings, row: usize, block_size: u64, l: Lang) {
    let c = &found.rows[row];
    let holes = holes(c, block_size);
    for (ranges, title, tone) in [
        (&c.damaged_ranges, l.t("■ Damaged ranges"), Tone::Bad),
        (&holes, l.t("■ Ranges filled with zeros"), Tone::Plain),
    ] {
        if ranges.is_empty() {
            if tone == Tone::Bad {
                r.heading(title);
                r.add(Tone::Good, l.t("none"));
            }
            continue;
        }
        let total = bytes_in(ranges);
        r.heading(title);
        r.add(
            tone,
            &format!(
                "{} · {} / {} B ({:.1}%)",
                ranges.len(),
                grouped(total),
                grouped(c.event.size),
                100.0 * total as f64 / c.event.size.max(1) as f64
            ),
        );
        for [from, to] in ranges.iter().take(MOST) {
            r.add(tone, &format!("{} – {}", grouped(*from), grouped(*to)));
        }
        if ranges.len() > MOST {
            r.add(tone, &format!("+ {}", ranges.len() - MOST));
        }
    }
    let runs = &c.event.runs;
    r.heading(&format!(
        "{} ({})",
        l.t("■ Location: file block → disk block"),
        runs.len()
    ));
    for run in runs.iter().take(MOST) {
        r.add(
            Tone::Plain,
            &format!(
                "{} → {} × {}{}",
                run.logical,
                run.physical,
                run.length,
                if run.unwritten {
                    l.t(" (unwritten)")
                } else {
                    ""
                }
            ),
        );
    }
    if runs.len() > MOST {
        r.add(Tone::Plain, &format!("+ {}", runs.len() - MOST));
    }
}
