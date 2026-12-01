//! Noninteractive reports, embedded guides and read-only workflow planning.
use crate::{
    error::{Error, Result},
    export,
    fs_ext::superblock::Superblock,
    safety::{guard::Source, reader::BlockReader},
};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    ffi::CString,
    io::{self, Write},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

macro_rules! manual {
    ($($topic:literal),+) => {
        &[$(($topic, include_str!(concat!("../docs/agent/", $topic, ".md")),
                    include_str!(concat!("../docs/agent/", $topic, ".ko.md")))),+]
    };
}
const MANUAL: &[(&str, &str, &str)] = manual!(
    "workflow",
    "safety",
    "engines",
    "status",
    "filters",
    "outputs",
    "troubleshooting",
    "limits",
    "plugins",
    "exit-codes"
);

const PROHIBITIONS: [&str; 2] = [
    "Do not write to the source volume.",
    "Do not mount the source read-write.",
];
#[derive(Clone, Copy)]
pub(crate) struct Output {
    pub agent: bool,
    pub command: &'static str,
}

impl Output {
    pub(crate) fn start(self) -> Result<()> {
        if self.agent {
            crate::json(
                &json!({"event":"start","command":self.command,"schema":1,"version":env!("CARGO_PKG_VERSION")}),
            )?;
        }
        Ok(())
    }

    /// Report a completed work unit using an exact counter from this run.
    pub(crate) fn progress(self, phase: &str, done: u64, total: u64) -> Result<()> {
        if self.agent {
            crate::json(&json!({"event":"progress","phase":phase,"done":done,"total":total}))?;
        }
        Ok(())
    }

    pub(crate) fn warning(self, message: &str) -> Result<()> {
        if self.agent {
            let code = warning_code(message);
            crate::json(
                &json!({"event":"warning","code":code,"message":message,"explain":format!("necrofs explain {code}")}),
            )?;
        } else {
            eprintln!("Warning: {message}");
        }
        Ok(())
    }

    pub(crate) fn report(self, data: &impl Serialize) -> Result<()> {
        if !self.agent {
            return crate::json(data);
        }
        let data = serde_json::to_value(data)?;
        if let Some(warnings) = data["warnings"].as_array() {
            for message in warnings.iter().filter_map(Value::as_str) {
                self.warning(message)?;
            }
        }
        let (topic, why) = match self.command {
            "dump" => (
                "outputs",
                "Review each file status and check against independent hashes.",
            ),
            "scan" | "filter" | "timeline" => {
                ("status", "Interpret the evidence for each candidate.")
            }
            "journal" => ("engines", "Review the journal evidence and its limits."),
            "plan" => (
                "workflow",
                "Review the paths before executing the listed steps.",
            ),
            _ => ("workflow", "Review the recovery workflow."),
        };
        crate::json(
            &json!({"event":"result","schema":1,"ok":true,"exit_code":0,"summary":data,
            "next_actions":[{"why":why,"command":format!("necrofs agent-guide {topic}")}],"do_not":PROHIBITIONS}),
        )
    }

    pub(crate) fn text(self, message: &str) -> Result<()> {
        if self.agent {
            self.report(&json!({"text":message}))
        } else {
            writeln!(io::stdout().lock(), "{}", message.trim_end())?;
            Ok(())
        }
    }

    pub(crate) fn failure(self, code: u8, key: &str, message: &str) -> Result<()> {
        let remedy = explanation(key).unwrap_or("Review the diagnostic.");
        crate::json(
            &json!({"event":"result","schema":1,"ok":false,"exit_code":code,"needs_human":matches!(code,20|22),
            "error":{"code":key,"message":message,"remedy":remedy},"do_not":PROHIBITIONS,
            "next_actions":[{"why":remedy,"command":format!("necrofs explain {key}")}]}),
        )
    }
}

pub(crate) fn guide(topic: Option<&str>, all: bool, ko: bool) -> Result<String> {
    let mut sections = Vec::new();
    for &(name, en, kr) in MANUAL {
        if all || Some(name) == topic || (topic.is_none() && name == "workflow") {
            sections.push(if ko { kr.trim_end() } else { en.trim_end() });
        }
    }
    if sections.is_empty() {
        return Err(Error::Usage(
            "unknown topic; run necrofs agent-guide".into(),
        ));
    }
    let index = if topic.is_none() {
        format!(
            "{}\n\n{}\n\n",
            if ko {
                "# 복구 안내"
            } else {
                "# Recovery guide"
            },
            MANUAL
                .iter()
                .map(|item| item.0)
                .collect::<Vec<_>>()
                .join(" · ")
        )
    } else {
        String::new()
    };
    Ok(index + &sections.join("\n\n"))
}

const WARNINGS: &str = include_str!("../docs/agent/warnings.tsv");

fn warning_code(message: &str) -> &str {
    let first = message.split_whitespace().next().unwrap_or("");
    WARNINGS
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .find(|(code, _)| *code == first)
        .map_or("SCAN_WARNING", |(code, _)| code)
}

pub(crate) fn explanation(key: &str) -> Option<&'static str> {
    include_str!("../docs/agent/glossary.tsv")
        .lines()
        .chain(WARNINGS.lines())
        .filter_map(|s| s.split_once('\t'))
        .find_map(|(keys, text)| {
            keys.split('|')
                .any(|k| k.eq_ignore_ascii_case(key))
                .then_some(text)
        })
}

// Paths are opaque argument values. Quote the display string for POSIX shells and
// provide argv separately so automation never needs a shell.
fn step(id: &str, args: Vec<&str>, purpose: &str, reads: &[&str], writes: &[&str]) -> Value {
    let argv: Vec<&str> = ["necrofs", "--agent", id].into_iter().chain(args).collect();
    let command = argv
        .iter()
        .map(|s| {
            if !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_./-".contains(&b))
            {
                s.to_string()
            } else {
                format!("'{}'", s.replace('\'', "'\"'\"'"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ");
    json!({"id":id,"command":command,"argv":argv,"purpose":purpose,"reads":reads,"writes":writes,
        "expected_exit_codes":[0],"on_failure":"Stop. Read error.remedy and resolve the cause before continuing."})
}

fn path_text(p: &Path) -> Result<&str> {
    p.to_str()
        .ok_or_else(|| Error::Invalid("this JSON report requires UTF-8 path arguments".into()))
}

pub(crate) fn plan(source: &Path, target: Option<&Path>) -> Result<Value> {
    let src = Source::resolve(source)?;
    if src.mounted_rw {
        return Err(Error::Live);
    }
    let mut reader = BlockReader::open(&src.path, &src.metadata)?;
    let fs = Superblock::read(&mut reader)?;
    let target = std::path::absolute(target.unwrap_or(Path::new("recovered")))?;
    src.assert_not_on_source(&target)?;
    let parent = target
        .parent()
        .ok_or_else(|| Error::Output("missing recovery parent".into()))?;
    src.guard_staging_parent(parent)?;
    export::check_file_destination(&target, crate::cli::TargetKind::Directory)?;
    let mut db = target.as_os_str().to_owned();
    db.push(".sqlite");
    let db = PathBuf::from(db);
    src.guard_catalog(&db)?;
    let s = path_text(&src.path)?;
    let t = path_text(&target)?;
    let c = path_text(&db)?;
    let mut warnings = fs.warnings();
    if !reader.bad_ranges.is_empty() {
        warnings.push("BAD_RANGES");
    }
    let mut steps = vec![
        step(
            "doctor",
            vec!["--source", s, "--target", t],
            "Check access and available storage.",
            &[s],
            &[],
        ),
        step(
            "inspect",
            vec!["--source", s],
            "Review filesystem geometry and risks.",
            &[s],
            &[],
        ),
    ];
    if fs.needs_recovery {
        steps.push(step(
            "journal",
            vec!["--source", s],
            "Review committed metadata before virtual replay.",
            &[s],
            &[],
        ));
    }
    let catalog_exists = db.try_exists()?;
    let scan_reads = if catalog_exists { vec![s, c] } else { vec![s] };
    let scan_writes = if catalog_exists { vec![] } else { vec![c] };
    steps.extend([
        step(
            "scan",
            vec!["--source", s, "--catalog", c],
            "Index candidates and journal evidence.",
            &scan_reads,
            &scan_writes,
        ),
        step(
            "timeline",
            vec!["--source", s],
            "Inspect deletion times and paths.",
            &[s],
            &[],
        ),
        step(
            "filter",
            vec!["--source", s, "--catalog", c],
            "Review candidates before export.",
            &[s, c],
            &[],
        ),
        step(
            "dump",
            vec!["--source", s, "--catalog", c, "--target", t],
            "Recover files and check output hashes.",
            &[s, c],
            &[t],
        ),
    ]);
    Ok(json!({"schema":1,"warnings":warnings,"needs_recovery":fs.needs_recovery,"steps":steps}))
}

fn access(path: &Path, mode: i32) -> Result<bool> {
    let c = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| Error::Invalid("invalid pathname".into()))?;
    // SAFETY: the C string is NUL-terminated and lives through the access check.
    Ok(unsafe { libc::faccessat(libc::AT_FDCWD, c.as_ptr(), mode, libc::AT_EACCESS) } == 0)
}

pub(crate) fn doctor(source: Option<&Path>, target: Option<&Path>) -> Result<Value> {
    let explicit = target.is_some();
    let target = std::path::absolute(target.unwrap_or(Path::new(".")))?;
    let parent = if explicit {
        let parent = target
            .parent()
            .ok_or_else(|| Error::Output("missing recovery parent".into()))?;
        if !parent.is_dir() {
            return Err(Error::Output(
                "recovery parent must be an existing directory".into(),
            ));
        }
        parent
    } else {
        target.as_path()
    };
    let source_report = if let Some(path) = source {
        let src = Source::resolve(path)?;
        src.assert_not_on_source(&target)?;
        src.guard_staging_parent(parent)?;
        json!({"path":path_text(path)?,"kind":src.kind,"mounted_rw":src.mounted_rw,
            "readable":access(&src.path,libc::R_OK)?})
    } else {
        Value::Null
    };
    if explicit {
        export::check_file_destination(&target, crate::cli::TargetKind::Directory)?;
    }
    let mut tools = serde_json::Map::new();
    for name in ["mke2fs", "debugfs"] {
        let path = Path::new("/usr/sbin").join(name);
        let found = path.is_file() && access(&path, libc::X_OK)?;
        tools.insert(name.into(), json!(found));
    }
    let warnings = if source_report["mounted_rw"] == true {
        vec!["LIVE_SOURCE"]
    } else {
        Vec::new()
    };
    Ok(
        json!({"source":source_report,"target":path_text(&target)?,"target_available_bytes":export::available_bytes(parent)?,
        "target_writable":access(parent,libc::W_OK|libc::X_OK)?,"disk_export_tools":tools,"warnings":warnings}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn every_manual_command_parses_in_both_languages() {
        for &(topic, en, ko) in MANUAL {
            for manual in [en, ko] {
                let mut commands = 0;
                for line in manual.lines() {
                    let inline = line.split('`').skip(1).step_by(2);
                    for example in std::iter::once(line.trim())
                        .chain(inline)
                        .filter(|s| s.starts_with("necrofs "))
                    {
                        let args = shlex::split(example).expect("balanced shell quoting");
                        crate::cli::Cli::try_parse_from(args)
                            .unwrap_or_else(|e| panic!("{topic}: {example}: {e}"));
                        commands += 1;
                    }
                }
                if topic == "filters" {
                    assert!(commands >= 20);
                }
            }
        }
    }

    #[test]
    fn prose_and_field_names_are_not_warning_codes() {
        for message in ["A block was skipped", "Size unknown", "ok", "0 files"] {
            assert_eq!(warning_code(message), "SCAN_WARNING");
        }
        assert_eq!(
            warning_code("EXTENT_TREE_INCOMPLETE 42"),
            "EXTENT_TREE_INCOMPLETE"
        );
    }

    #[test]
    fn exit_status_and_event_codes_have_explanations() {
        for key in [
            "0",
            "1",
            "2",
            "20",
            "22",
            "VERIFIED",
            "PARTIAL",
            "UNVERIFIED",
            "TRIMMED_SUSPECT",
            "USAGE",
            "LIVE_SOURCE",
            "HUMAN_REQUIRED",
            "UNSAFE_OUTPUT",
            "IO_ERROR",
            "INVALID_INPUT",
            "RESOURCE_LIMIT",
            "NEEDS_RECOVERY",
            "FAST_COMMIT",
            "INLINE_DATA",
            "BIGALLOC",
            "META_BG",
            "EXTERNAL_JOURNAL",
            "ENCRYPT",
            "BAD_RANGES",
            "DISCARD_SUPPORTED",
            "NO_JOURNAL",
            "UNSUPPORTED_JOURNAL_COMPAT",
            "INVALID_TRANSACTION",
            "JOURNAL_BACKUP",
            "JOURNAL_LOCATION_INFERRED",
            "OLDER_INODE_COPY",
            "UNSUPPORTED_INODE",
            "EXTENT_TREE_INCOMPLETE",
            "UNREADABLE_NAME_TRACE",
            "SCAN_WARNING",
        ] {
            assert!(explanation(key).is_some(), "{key}");
        }
    }
}
