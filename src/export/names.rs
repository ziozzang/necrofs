//! Give every recovered file a place in the output folder that the output filesystem can hold.
//!
//! An Ext file name is any run of bytes except `/` and NUL. Linux filesystems store it
//! unchanged, and there this module changes nothing. Windows cannot create some names
//! at all (`CON`, `a:b`, `name.`), and both Windows and macOS treat `Data` and `data`
//! as the same file. A name that would be refused, or would silently land somewhere
//! else, is rewritten here, and the original name and the reason are returned so the
//! manifest can say so. Nothing is dropped without a record.
use crate::{
    error::{Error, Result},
    fs_ext::{escaped, recovery::Candidate},
    safety::platform::output,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, path::PathBuf};

/// Longest file name, in bytes, on Ext and on every output filesystem considered here.
const MAX_NAME: usize = 255;

/// What the output filesystem cannot hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Rules {
    /// Windows naming: no `< > : " \ | ? *` or control characters, no trailing dot or
    /// space, no device names such as `CON` or `COM1`.
    pub windows: bool,
    /// Names that differ only in letter case are the same file.
    pub fold_case: bool,
    /// Names must be valid UTF-8.
    pub utf8: bool,
}

impl Rules {
    /// Linux: every Ext name can be stored as it is.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) const BYTES: Self = Self {
        windows: false,
        fold_case: false,
        utf8: false,
    };
    /// macOS: UTF-8 names on a filesystem that usually ignores letter case.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(crate) const MACOS: Self = Self {
        windows: false,
        fold_case: true,
        utf8: true,
    };
    pub(crate) const WINDOWS: Self = Self {
        windows: true,
        fold_case: true,
        utf8: true,
    };
}

/// One name that could not be written as it was.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Change {
    /// The original name, with bytes outside printable ASCII shown as `%HH`.
    pub original: String,
    /// The name used in the output folder.
    pub written: String,
    /// Why: `forbidden_character`, `trailing_dot_or_space`, `reserved_name`,
    /// `invalid_utf8`, `too_long` or `case_collision`.
    pub reasons: Vec<&'static str>,
}

/// Where one candidate goes.
pub(crate) struct Mapped {
    /// Path below the output folder, for the filesystem.
    pub relative: PathBuf,
    /// The same path with `/` separators, for the manifest.
    display: Vec<u8>,
    pub changes: Vec<Change>,
}

impl Mapped {
    /// Record the output path in a manifest row, and any renamed parts with their reasons.
    pub(crate) fn describe(&self, row: &mut serde_json::Value) {
        match std::str::from_utf8(&self.display) {
            Ok(text) => row["output"] = serde_json::json!(text),
            Err(_) => {
                row["output"] = serde_json::json!(escaped(&self.display));
                row["output_encoding"] = serde_json::json!("percent-bytes");
            }
        }
        if !self.changes.is_empty() {
            row["output_changes"] = serde_json::json!(self.changes);
        }
    }
}

const RESERVED: &[&str] = &[
    "CON",
    "PRN",
    "AUX",
    "NUL",
    "CONIN$",
    "CONOUT$",
    "COM1",
    "COM2",
    "COM3",
    "COM4",
    "COM5",
    "COM6",
    "COM7",
    "COM8",
    "COM9",
    "COM\u{b9}",
    "COM\u{b2}",
    "COM\u{b3}",
    "LPT1",
    "LPT2",
    "LPT3",
    "LPT4",
    "LPT5",
    "LPT6",
    "LPT7",
    "LPT8",
    "LPT9",
    "LPT\u{b9}",
    "LPT\u{b2}",
    "LPT\u{b3}",
];

fn hex(out: &mut Vec<u8>, byte: u8) {
    out.extend_from_slice(format!("%{byte:02X}").as_bytes());
}

/// Rewrite one name so the rules allow it. Returns the name unchanged with no reasons
/// when nothing is wrong with it.
fn fit(raw: &[u8], rules: Rules) -> (Vec<u8>, Vec<&'static str>) {
    let mut reasons = Vec::new();
    let forbidden = |b: u8| {
        rules.windows
            && (b < 0x20 || matches!(b, b'<' | b'>' | b':' | b'"' | b'\\' | b'|' | b'?' | b'*'))
    };
    let invalid_utf8 = rules.utf8 && std::str::from_utf8(raw).is_err();
    let has_forbidden = raw.iter().any(|&b| forbidden(b));
    let trailing = if rules.windows {
        raw.iter()
            .rev()
            .take_while(|&&b| b == b'.' || b == b' ')
            .count()
    } else {
        0
    };
    let stem_end = raw.iter().position(|&b| b == b'.').unwrap_or(raw.len());
    let reserved = rules.windows
        && raw
            .get(..stem_end)
            .and_then(|stem| std::str::from_utf8(stem).ok())
            .is_some_and(|stem| {
                let stem = stem.trim_end_matches(' ').to_uppercase();
                RESERVED.contains(&stem.as_str())
            });
    if invalid_utf8 {
        reasons.push("invalid_utf8");
    }
    if has_forbidden {
        reasons.push("forbidden_character");
    }
    if trailing > 0 {
        reasons.push("trailing_dot_or_space");
    }
    if reserved {
        reasons.push("reserved_name");
    }
    let mut name = Vec::with_capacity(raw.len());
    if reasons.is_empty() {
        name.extend_from_slice(raw);
    } else {
        // Once anything is escaped, a literal percent sign is escaped too, so the
        // written name can be turned back into the original bytes.
        let keep_until = raw.len() - trailing;
        let mut at = 0;
        for chunk in raw.utf8_chunks() {
            for &b in chunk.valid().as_bytes() {
                if forbidden(b) || b == b'%' || at >= keep_until || (reserved && at == 0) {
                    hex(&mut name, b);
                } else {
                    name.push(b);
                }
                at += 1;
            }
            for &b in chunk.invalid() {
                if rules.utf8 {
                    hex(&mut name, b);
                } else {
                    name.push(b);
                }
                at += 1;
            }
        }
    }
    if name.len() > MAX_NAME {
        reasons.push("too_long");
        let digest = Sha256::digest(raw);
        let tag: String = digest.iter().take(4).map(|b| format!("{b:02x}")).collect();
        let keep = prefix_len(&name, MAX_NAME - tag.len() - 1);
        name.truncate(keep);
        name.push(b'~');
        name.extend_from_slice(tag.as_bytes());
    }
    (name, reasons)
}

/// Longest prefix of at most `limit` bytes that does not split a UTF-8 character.
/// Bytes that are not UTF-8 are kept one by one.
fn prefix_len(bytes: &[u8], limit: usize) -> usize {
    let limit = bytes.len().min(limit);
    let mut keep = 0;
    for chunk in bytes.utf8_chunks() {
        let text = chunk.valid();
        if limit - keep <= text.len() {
            keep += text.floor_char_boundary(limit - keep);
            break;
        }
        keep += text.len() + chunk.invalid().len().min(limit - keep - text.len());
        if keep == limit {
            break;
        }
    }
    keep
}

/// Hands out output paths and remembers which are taken.
pub(crate) struct Mapper {
    rules: Rules,
    /// Paths already used, compared the way the output filesystem compares them.
    used: BTreeSet<Vec<u8>>,
    /// Paths already used, byte for byte. Only kept when letter case is folded.
    exact: BTreeSet<Vec<u8>>,
}

impl Mapper {
    pub(crate) fn new(rules: Rules) -> Self {
        Self {
            rules,
            used: BTreeSet::new(),
            exact: BTreeSet::new(),
        }
    }

    /// The rules of the system this program runs on, or the strictest set when the
    /// output has to be readable on Windows and macOS as well.
    pub(crate) fn for_output(portable: bool) -> Self {
        Self::new(if portable {
            Rules::WINDOWS
        } else {
            output::NAME_RULES
        })
    }

    fn key(&self, path: &[u8]) -> Vec<u8> {
        if self.rules.fold_case {
            String::from_utf8_lossy(path).to_lowercase().into_bytes()
        } else {
            path.to_vec()
        }
    }

    /// Claim `path`. Returns false when the output filesystem already has that name.
    fn claim(&mut self, path: &[u8]) -> bool {
        let key = self.key(path);
        self.used.insert(key)
    }

    /// Choose the output path of a candidate: `files/` or `files_partial/`, then the
    /// original directories unless `flat`, then the name. A second file with the same
    /// path gets a suffix naming its inode or block. Fails on a catalog path that is
    /// not absolute or has an empty, `.`, `..` or NUL-bearing component.
    pub(crate) fn path(&mut self, c: &Candidate, flat: bool) -> Result<Mapped> {
        let raw = c
            .event
            .path
            .strip_prefix('/')
            .ok_or_else(|| Error::Invalid("catalog path is not absolute".into()))?;
        let mut parts = Vec::new();
        for component in raw.split('/') {
            let mut bytes = Vec::new();
            let mut it = component.bytes();
            while let Some(b) = it.next() {
                if b == b'%' {
                    let mut hex = || {
                        it.next()
                            .and_then(|v| char::from(v).to_digit(16))
                            .ok_or_else(|| Error::Invalid("invalid escaped filename".into()))
                    };
                    bytes.push((hex()? * 16 + hex()?) as u8);
                } else {
                    bytes.push(b)
                }
            }
            if bytes.is_empty()
                || bytes == b"."
                || bytes == b".."
                || bytes.contains(&0)
                || bytes.contains(&b'/')
            {
                return Err(Error::Invalid("invalid recovered path component".into()));
            }
            parts.push(bytes);
        }
        if flat {
            parts.drain(..parts.len().saturating_sub(1));
        }
        let mut changes = Vec::new();
        let mut fitted = Vec::with_capacity(parts.len() + 1);
        fitted.push(
            if matches!(c.event.status.as_str(), "VERIFIED" | "LIVE") {
                "files"
            } else {
                "files_partial"
            }
            .as_bytes()
            .to_vec(),
        );
        for part in &parts {
            let (name, reasons) = fit(part, self.rules);
            if !reasons.is_empty() {
                changes.push(Change {
                    original: escaped(part),
                    written: String::from_utf8_lossy(&name).into_owned(),
                    reasons,
                });
            }
            fitted.push(name);
        }
        let name = fitted
            .pop()
            .filter(|_| !parts.is_empty())
            .ok_or_else(|| Error::Invalid("missing name".into()))?;
        let join = |name: &[u8]| {
            let mut path = fitted.join(&b'/');
            path.push(b'/');
            path.extend_from_slice(name);
            path
        };
        let mut chosen = name.clone();
        let wanted = join(&name);
        let same_bytes_seen = self.rules.fold_case && !self.exact.insert(wanted.clone());
        if !self.claim(&wanted) {
            let suffix = if let (Some(ino), Some(generation)) = (c.event.ino, c.event.generation) {
                format!(".inode-{ino}-{generation}")
            } else if let Some(run) = c.event.runs.first() {
                format!(".block-{}", run.physical)
            } else {
                ".inferred".into()
            };
            let mut ending = suffix.clone();
            for number in 2u64.. {
                // Preserve arbitrary Ext filename bytes and avoid splitting a UTF-8 character.
                let keep = prefix_len(&name, MAX_NAME.saturating_sub(ending.len()));
                chosen = name.get(..keep).unwrap_or(&name).to_vec();
                chosen.extend_from_slice(ending.as_bytes());
                if self.claim(&join(&chosen)) {
                    break;
                }
                ending = format!("{suffix}-{number}");
            }
            if self.rules.fold_case && !same_bytes_seen {
                // Not the same path twice, but one that differs only in letter case.
                changes.push(Change {
                    original: parts.last().map(|p| escaped(p)).unwrap_or_default(),
                    written: String::from_utf8_lossy(&chosen).into_owned(),
                    reasons: vec!["case_collision"],
                });
            }
        }
        fitted.push(chosen);
        let mut relative = PathBuf::new();
        for part in &fitted {
            relative.push(output::component_from_bytes(part.clone())?);
        }
        Ok(Mapped {
            relative,
            display: fitted.join(&b'/'),
            changes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(path: &str, ino: u32) -> Candidate {
        serde_json::from_value(serde_json::json!({
            "ino":ino, "generation":7, "size":1, "mtime":0, "uid":0,
            "name":"n", "path":path, "name_evidence":[], "runs":[],
            "kind":"DELETED", "status":"VERIFIED", "trusted":true,
            "engine":"journal", "free_block_ratio":1.0, "damaged_ranges":[], "content_sha256":""
        }))
        .unwrap()
    }

    fn written(rules: Rules, raw: &[u8]) -> (String, Vec<&'static str>) {
        let (name, reasons) = fit(raw, rules);
        (String::from_utf8(name).unwrap(), reasons)
    }

    #[test]
    fn linux_rules_keep_every_byte() {
        for raw in [
            &b"CON"[..],
            b"a:b",
            b"name.",
            b"tab\there",
            b"\xff\xfe",
            b"100%",
            "\u{d55c}\u{ae00}.txt".as_bytes(),
        ] {
            assert_eq!(fit(raw, Rules::BYTES), (raw.to_vec(), vec![]));
        }
    }

    #[test]
    fn windows_rules_rewrite_what_windows_cannot_create() {
        let w = Rules::WINDOWS;
        assert_eq!(written(w, b"report.txt"), ("report.txt".into(), vec![]));
        assert_eq!(written(w, b"100%.txt"), ("100%.txt".into(), vec![]));
        assert_eq!(
            written(w, "\u{d55c}\u{ae00} \u{c774}\u{b984}.m".as_bytes()).1,
            Vec::<&str>::new()
        );
        assert_eq!(
            written(w, b"a:b?.txt"),
            ("a%3Ab%3F.txt".into(), vec!["forbidden_character"])
        );
        assert_eq!(
            written(w, b"50%<x"),
            ("50%25%3Cx".into(), vec!["forbidden_character"])
        );
        assert_eq!(
            written(w, b"line\nbreak"),
            ("line%0Abreak".into(), vec!["forbidden_character"])
        );
        assert_eq!(
            written(w, b"notes. "),
            ("notes%2E%20".into(), vec!["trailing_dot_or_space"])
        );
        for (raw, out) in [
            (&b"CON"[..], "%43ON"),
            (b"nul.txt", "%6Eul.txt"),
            (b"Com1", "%43om1"),
            (b"LPT9.tar.gz", "%4CPT9.tar.gz"),
            (b"aux ", "%61ux%20"),
        ] {
            let (name, reasons) = written(w, raw);
            assert_eq!(name, out);
            assert!(reasons.contains(&"reserved_name"), "{out}");
        }
        for fine in [&b"CONSOLE"[..], b"COM10", b"nul_", b".nul", b"a.CON"] {
            assert_eq!(written(w, fine).1, Vec::<&str>::new(), "{fine:?}");
        }
        assert_eq!(
            written(w, b"bad\xffname"),
            ("bad%FFname".into(), vec!["invalid_utf8"])
        );
        // Every rewritten name is itself acceptable.
        for raw in [
            &b"a:b?.txt"[..],
            b"notes. ",
            b"CON",
            b"bad\xffname",
            b"x*|y",
        ] {
            let (name, _) = fit(raw, w);
            assert_eq!(fit(&name, w).1, Vec::<&str>::new());
        }
    }

    #[test]
    fn an_over_long_rewritten_name_is_cut_at_a_character_and_tagged() {
        let raw = [":".repeat(100), "\u{d55c}".repeat(40)].concat();
        let (name, reasons) = fit(raw.as_bytes(), Rules::WINDOWS);
        assert!(reasons.contains(&"too_long"));
        assert!(name.len() <= MAX_NAME);
        let text = String::from_utf8(name).unwrap();
        assert_eq!(text.len() - text.rfind('~').unwrap(), 9);
        // A different original gets a different tag even when the kept prefix is equal.
        let other = [":".repeat(100), "\u{d55c}".repeat(41)].concat();
        assert_ne!(fit(other.as_bytes(), Rules::WINDOWS).0, text.into_bytes());
    }

    #[test]
    fn macos_rules_only_escape_bytes_that_are_not_utf8() {
        assert_eq!(written(Rules::MACOS, b"a:b"), ("a:b".into(), vec![]));
        assert_eq!(written(Rules::MACOS, b"CON"), ("CON".into(), vec![]));
        assert_eq!(
            written(Rules::MACOS, b"caf\xe9"),
            ("caf%E9".into(), vec!["invalid_utf8"])
        );
    }

    #[test]
    fn names_that_differ_only_in_case_do_not_overwrite_each_other() {
        let mut exact = Mapper::new(Rules::BYTES);
        let a = exact
            .path(&candidate("/Data/Readme.md", 12), false)
            .unwrap();
        let b = exact
            .path(&candidate("/data/README.md", 13), false)
            .unwrap();
        assert_eq!(a.display, b"files/Data/Readme.md");
        assert_eq!(b.display, b"files/data/README.md");
        assert!(a.changes.is_empty() && b.changes.is_empty());

        let mut folded = Mapper::new(Rules::WINDOWS);
        let a = folded
            .path(&candidate("/Data/Readme.md", 12), false)
            .unwrap();
        let b = folded
            .path(&candidate("/data/README.md", 13), false)
            .unwrap();
        assert_eq!(a.display, b"files/Data/Readme.md");
        assert_eq!(b.display, b"files/data/README.md.inode-13-7");
        assert_eq!(
            b.changes,
            [Change {
                original: "README.md".into(),
                written: "README.md.inode-13-7".into(),
                reasons: vec!["case_collision"]
            }]
        );
        // The very same path a second time is an older version, not a renamed file.
        let again = folded
            .path(&candidate("/Data/Readme.md", 14), false)
            .unwrap();
        assert_eq!(again.display, b"files/Data/Readme.md.inode-14-7");
        assert!(again.changes.is_empty());
    }

    #[test]
    fn the_manifest_row_names_the_written_path_and_every_change() {
        let mut mapper = Mapper::new(Rules::WINDOWS);
        let mapped = mapper
            .path(&candidate("/lab/run:1/CON.m", 20), false)
            .unwrap();
        let mut row = serde_json::json!({});
        mapped.describe(&mut row);
        assert_eq!(row["output"], "files/lab/run%3A1/%43ON.m");
        assert_eq!(row["output_changes"][0]["original"], "run:1");
        assert_eq!(
            row["output_changes"][0]["reasons"][0],
            "forbidden_character"
        );
        assert_eq!(row["output_changes"][1]["written"], "%43ON.m");
        assert!(row.get("output_encoding").is_none());
        let flat = Mapper::new(Rules::WINDOWS)
            .path(&candidate("/lab/run:1/ok.m", 20), true)
            .unwrap();
        assert_eq!(flat.display, b"files/ok.m");
        assert!(flat.changes.is_empty());
    }

    #[test]
    fn invalid_catalog_paths_are_refused() {
        for bad in ["relative", "/a//b", "/a/../b", "/a/%00", "/a/%zz", "/"] {
            assert!(
                Mapper::new(Rules::BYTES)
                    .path(&candidate(bad, 1), false)
                    .is_err(),
                "{bad}"
            );
        }
    }
}
