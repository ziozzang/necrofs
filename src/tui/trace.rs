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
    let tone = if matches!(e.status.as_str(), "VERIFIED" | "LIVE") {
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
    if e.is_live() {
        r.add(
            Tone::Good,
            l.t("This file currently exists on the filesystem (not deleted)."),
        );
    } else if e.kind == "PREV_VERSION" {
        r.add(
            Tone::Plain,
            l.t("This file still exists. The entry is its content before it was overwritten."),
        );
    }

    if !e.is_live() {
        r.heading(l.t("■ Deletion"));
        match deleted(c) {
            Some(t) => r.add(
                Tone::Plain,
                &format!("{} ({})", text::when(t), text::zone(t)),
            ),
            None => r.add(Tone::Bad, l.t("No record of when it was deleted.")),
        }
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
        if !e.is_live() || !versions.is_empty() {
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
    }

    names(&mut r, found, row, l);
    if e.evidence.engine == Engine::Directory {
        directory_entry(&mut r, e, l);
    } else if e.evidence.engine == Engine::Mft {
        ntfs_entry(&mut r, e, l);
    } else if e.evidence.details.iter().any(|d| d.starts_with("Btrfs")) {
        btrfs_entry(&mut r, e, l);
    } else if matches!(
        e.evidence.engine,
        Engine::Snapshot | Engine::Checkpoint | Engine::Orphan | Engine::Journal
    ) && !e.evidence.details.is_empty()
    {
        mac_entry(&mut r, e, l);
    }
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

/// FAT and exFAT: what the surviving directory entry records, and what was assumed.
fn directory_entry(r: &mut Report, e: &crate::fs_ext::history::Event, l: Lang) {
    r.heading(l.t("■ How the file was found"));
    r.add(
        Tone::Bad,
        if e.evidence.confidence == "RECORDED_RUN" {
            l.t("The deleted entry records where all of its clusters were. Nothing records whether they still hold its bytes.")
        } else {
            l.t("Only the first cluster is recorded. The others are assumed to follow it. This is a guess.")
        },
    );
    r.add(
        Tone::Plain,
        l.t("FAT and exFAT keep no journal and no deletion time, so no file is verified."),
    );
    for flag in &e.evidence.flags {
        let text = match flag.as_str() {
            "CONTIG_ASSUMED" => l.t("clusters assumed to be consecutive"),
            "FAT_CHAIN_UNCONFIRMED" => l.t("cluster chain left in the FAT, not confirmed"),
            "NO_FAT_CHAIN" => l.t("stored in one piece, as the entry records"),
            "IN_DELETED_FOLDER" => l.t("listed in a deleted folder"),
            "REUSED_BY_LIVE_FILE" => l.t("some clusters now belong to a live file"),
            "CLUSTERS_IN_USE" => l.t("some clusters are marked in use"),
            "FAT_COPIES_DISAGREE" => l.t("the FAT copies differ along its chain"),
            "TIME_ZONE_UNKNOWN" => l.t("time stored without a time zone, shown as UTC"),
            "VALID_DATA_LENGTH_SHORT" => l.t("the end was never written and reads as zeros"),
            "RUN_PAST_VOLUME_END" => l.t("the clusters run past the end of the volume"),
            "LOW_CONFIDENCE" => continue,
            other => other,
        };
        r.add(Tone::Plain, &format!("· {}", text::show(text.as_bytes())));
    }
    if !e.evidence.reused_by.is_empty() {
        r.add(Tone::Bad, l.t("Now used by:"));
        for path in e.evidence.reused_by.iter().take(MOST) {
            r.add(Tone::Bad, &format!("  {}", text::name(path)));
        }
    }
    for detail in e.evidence.details.iter().take(MOST) {
        r.add(Tone::Plain, &text::show(detail.as_bytes()));
    }
}

/// macOS (HFS+/HFSX/APFS): explain the evidence tier and flags honestly.
fn mac_entry(r: &mut Report, e: &crate::fs_ext::history::Event, l: Lang) {
    r.heading(l.t("■ How the file was found"));
    let (tone, summary) = match e.evidence.confidence.as_str() {
        "SNAPSHOT" => (
            Tone::Good,
            l.t("Recovered from an immutable APFS snapshot (highest confidence)."),
        ),
        "CHECKPOINT" => (
            Tone::Good,
            l.t("Recovered from an earlier APFS container checkpoint (high confidence)."),
        ),
        "EXACT_EXTENT" => (
            Tone::Good,
            l.t("Recovered from an HFS+ journal catalog record (high confidence)."),
        ),
        "MAPPED_ORPHAN" => (
            Tone::Bad,
            l.t("Recovered from a leftover unallocated APFS B-tree node (medium confidence)."),
        ),
        _ => (Tone::Plain, l.t("estimated from traces")),
    };
    r.add(tone, summary);
    for flag in &e.evidence.flags {
        let text = match flag.as_str() {
            "DECMPFS_ZLIB" | "DECMPFS_LZVN" | "DECMPFS_LZFSE" => {
                l.t("transparently compressed (decmpfs)")
            }
            "RESOURCE_FORK" => l.t("resource fork"),
            "HARD_LINK" => l.t("HFS+ hard link"),
            "CLONED_EXTENT" => l.t("blocks shared with a live file or clone"),
            "JOURNAL_PARTIAL_RING" => l.t("journal ring wrapped or partially overwritten"),
            "JOURNAL_CHECKSUM_BAD" => l.t("journal checksum failed"),
            "DECMPFS_DECODE_FAILED" => l.t("decompression failed"),
            "REUSED_BY_LIVE_FILE" => l.t("some clusters now belong to a live file"),
            "CLUSTERS_IN_USE" => l.t("some clusters are marked in use"),
            "RUN_PAST_VOLUME_END" => l.t("the clusters run past the end of the volume"),
            "LOW_CONFIDENCE" | "SNAPSHOT_VERIFIED" => continue,
            other => other,
        };
        r.add(Tone::Plain, &format!("· {}", text::show(text.as_bytes())));
    }
    if !e.evidence.reused_by.is_empty() {
        r.add(Tone::Bad, l.t("Now used by:"));
        for path in e.evidence.reused_by.iter().take(MOST) {
            r.add(Tone::Bad, &format!("  {}", text::name(path)));
        }
    }
    for detail in e.evidence.details.iter().take(MOST) {
        r.add(Tone::Plain, &text::show(detail.as_bytes()));
    }
}

/// Btrfs: explain snapshot, live subvolume, or orphan CoW leaf evidence honestly.
fn btrfs_entry(r: &mut Report, e: &crate::fs_ext::history::Event, l: Lang) {
    r.heading(l.t("■ How the file was found"));
    let (tone, summary) = match e.evidence.confidence.as_str() {
        "SNAPSHOT" => (
            Tone::Good,
            l.t("Recovered from a Btrfs snapshot (highest confidence)."),
        ),
        "MAPPED_ORPHAN" => (
            Tone::Bad,
            l.t("Recovered from an unreferenced older-generation Btrfs leaf node (medium confidence)."),
        ),
        _ => (Tone::Plain, l.t("estimated from traces")),
    };
    r.add(tone, summary);
    for flag in &e.evidence.flags {
        let text = match flag.as_str() {
            "BTRFS_COMPRESS_ZLIB" | "BTRFS_COMPRESS_ZSTD" | "BTRFS_COMPRESS_LZO" => {
                l.t("transparently compressed (Btrfs)")
            }
            "CLONED_EXTENT" => l.t("blocks shared with a live file or clone"),
            "BTRFS_DECODE_FAILED" => l.t("decompression failed"),
            "LOW_CONFIDENCE" | "SNAPSHOT_VERIFIED" => continue,
            other => other,
        };
        r.add(Tone::Plain, &format!("· {}", text::show(text.as_bytes())));
    }
    for detail in e.evidence.details.iter().take(MOST) {
        r.add(Tone::Plain, &text::show(detail.as_bytes()));
    }
}

/// NTFS: what the surviving MFT record, `$UsnJrnl:$J`, and `$LogFile` show.
fn ntfs_entry(r: &mut Report, e: &crate::fs_ext::history::Event, l: Lang) {
    r.heading(l.t("■ How the file was found"));
    let (tone, summary) = match e.evidence.confidence.as_str() {
        "MFT_RESIDENT" => (
            Tone::Good,
            l.t("Payload bytes are stored directly inside the MFT record."),
        ),
        "RECORDED_RUN" => (
            Tone::Plain,
            l.t("The runlist is intact and corroborated by $UsnJrnl or $LogFile."),
        ),
        _ => (
            Tone::Bad,
            l.t("Only the MFT runlist survived without $UsnJrnl or $LogFile corroboration."),
        ),
    };
    r.add(tone, summary);
    r.add(
        Tone::Plain,
        l.t("NTFS candidates are reported honestly with their evidence and are never marked Ext-verified."),
    );
    for flag in &e.evidence.flags {
        let text = match flag.as_str() {
            "RESIDENT_DATA" => l.t("stored inline inside the MFT record"),
            "USN_CORROBORATED" => l.t("corroborated by $UsnJrnl:$J"),
            "LOGFILE_CORROBORATED" => l.t("referenced by $LogFile"),
            "JOURNAL_WRAPPED" => l.t("MFT LSN predates the oldest $LogFile entry"),
            "UNCORROBORATED_RUN" => l.t("no $UsnJrnl or $LogFile corroboration"),
            "COMPRESSED_LZNT1" => l.t("LZNT1 compressed stream"),
            "SPARSE" => l.t("sparse stream with zero-filled holes"),
            "ALTERNATE_DATA_STREAM" => l.t("named Alternate Data Stream"),
            "EFS_ENCRYPTED" => l.t("EFS encrypted; key required"),
            "PARENT_REUSED" => l.t("parent folder MFT record was reused"),
            "ATTR_LIST_INCOMPLETE" => l.t("some $ATTRIBUTE_LIST extents were missing"),
            "MISSING_FILE_NAME" => l.t("no surviving $FILE_NAME attribute"),
            "IN_DELETED_FOLDER" => l.t("listed in a deleted folder"),
            "REUSED_BY_LIVE_FILE" => l.t("some clusters now belong to a live file"),
            "CLUSTERS_IN_USE" => l.t("some clusters are marked in use"),
            "RUN_PAST_VOLUME_END" => l.t("the clusters run past the end of the volume"),
            "LOW_CONFIDENCE" | "ENCRYPT" => continue,
            other => other,
        };
        r.add(Tone::Plain, &format!("· {}", text::show(text.as_bytes())));
    }
    if !e.evidence.reused_by.is_empty() {
        r.add(Tone::Bad, l.t("Now used by:"));
        for path in e.evidence.reused_by.iter().take(MOST) {
            r.add(Tone::Bad, &format!("  {}", text::name(path)));
        }
    }
    for detail in e.evidence.details.iter().take(MOST) {
        r.add(Tone::Plain, &text::show(detail.as_bytes()));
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
        if matches!(c.event.evidence.engine, Engine::Directory | Engine::Mft) {
            l.t("■ Location: file cluster → disk cluster")
        } else {
            l.t("■ Location: file block → disk block")
        },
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
