//! Noninteractive reports, embedded guides and read-only workflow planning.
use crate::{
    disk::Selection,
    error::{Error, Result},
    export,
    fs_ext::superblock::Superblock,
    safety::{
        guard::Source,
        platform::{image_export, output},
    },
};
use serde::Serialize;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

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
    "Do not mount the source. If it is already mounted, never make it writable.",
];
#[derive(Clone, Copy)]
pub(crate) struct Output {
    pub agent: bool,
    pub stream: bool,
    pub stop_after: Option<usize>,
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
        if self.stream && self.command == "scan" {
            let val = serde_json::to_value(data)?;
            if self.agent
                && let Some(warnings) = val["warnings"].as_array()
            {
                for message in warnings.iter().filter_map(Value::as_str) {
                    self.warning(message)?;
                }
            }
            let mut summary = val.clone();
            if let Some(obj) = summary.as_object_mut() {
                obj.insert("event".into(), json!("summary"));
            }
            crate::json(&summary)?;
            if !self.agent {
                return Ok(());
            }
            let mut actions = val["next_actions"].as_array().cloned().unwrap_or_default();
            actions.push(json!({"why":"Interpret the evidence for each candidate.","command":"necrofs agent-guide status"}));
            return crate::json(
                &json!({"event":"result","schema":1,"ok":true,"exit_code":0,"summary":val,
                "next_actions":actions,"do_not":PROHIBITIONS}),
            );
        }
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
            "wipe" => (
                "safety",
                "Review planned byte ranges, skipped shared blocks, and SSD_WEAR_LEVELING_CAVEAT.",
            ),
            "image" => (
                "outputs",
                "Review image scope, SHA-256 checksums, and any bad-sector ranges.",
            ),
            "part" => (
                "safety",
                "Review staged partition changes, backup paths, and note that writes go to disk only without notifying the OS kernel.",
            ),
            "check" => (
                "safety",
                "Review detected issues, repairable vs refused repairs, and run necrofs dump read-only before attempting native OS fsck/chkdsk/diskutil on unsafe corruptions.",
            ),
            "fs" => (
                "safety",
                "Review planned filesystem allocations, warnings, and note that writes go to disk only without notifying the OS kernel.",
            ),
            "smart" => (
                "safety",
                "Review hardware identity and health warnings. If status is CRITICAL_IMAGING_RECOMMENDED, run necrofs image create immediately before scanning.",
            ),
            "diff" => (
                "status",
                "Review created, deleted, modified, renamed, and ransomware_suspect entries before triage or recovery.",
            ),
            "artifacts" => (
                "outputs",
                "Review extracted OS artifacts, deleted SQLite record provenance (FREELIST/UNALLOCATED_CELL/WAL_FRAME), Run/RunOnce persistence entries, and Zone.Identifier/quarantine URLs.",
            ),
            "carve" => (
                "outputs",
                "Review carved files (always confidence CARVED and status UNVERIFIED), offsets, validated lengths, hashes, and any allocation-bitmap fallback warnings.",
            ),
            "report" => (
                "outputs",
                "Review the generated offline HTML or Markdown forensic report path, summary counts, anomalies, YARA matches, and warnings.",
            ),
            "serve" => (
                "safety",
                "The server is strictly read-only and rejects mutating HTTP methods with 405. Use Bearer auth when exposing beyond loopback.",
            ),
            "boot" => (
                "safety",
                "boot check is strictly read-only. boot repair defaults to --dry-run, saves a .nfpart backup before in-place writes, writes strictly to disk (kernel_notified: false), and refuses unsafe or ambiguous edits.",
            ),
            "overlay" => (
                "safety",
                "Preview repaired files through --overlay before committing with overlay apply --allow-write --i-understand-this-erases <EXACT_SOURCE>. Keep the .nfovlbak rollback backup until verified.",
            ),
            _ => ("workflow", "Review the recovery workflow."),
        };
        // A report can name the concrete next command. The guide always follows it.
        let mut actions = data["next_actions"].as_array().cloned().unwrap_or_default();
        actions.push(json!({"why":why,"command":format!("necrofs agent-guide {topic}")}));
        crate::json(
            &json!({"event":"result","schema":1,"ok":true,"exit_code":0,"summary":data,
            "next_actions":actions,"do_not":PROHIBITIONS}),
        )
    }

    pub(crate) fn text(self, message: &str) -> Result<()> {
        if self.agent {
            self.report(&json!({"text":message}))
        } else {
            crate::with_stdout(|out| writeln!(out, "{}", message.trim_end()))?;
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
            title(if ko { "ko" } else { "en" }),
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

/// Title of the manual in each language. The text of an added language lives in the
/// documents, never in the code.
const TITLES: &str = include_str!("../docs/agent/titles.tsv");

fn title(language: &str) -> String {
    let find = |language: &str| {
        TITLES
            .lines()
            .filter_map(|line| line.split_once('\t'))
            .find(|(key, _)| *key == language)
            .map(|(_, title)| title)
    };
    // A language without a title falls back to English.
    format!(
        "# {}",
        find(language).or(find("en")).unwrap_or("Recovery guide")
    )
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

/// Quote one argument for display in a POSIX shell command line.
pub(crate) fn quoted(s: &str) -> String {
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_./-".contains(&b))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\"'\"'"))
    }
}

// Paths are opaque argument values. Quote the display string for POSIX shells and
// provide argv separately so automation never needs a shell.
fn step(id: &str, args: Vec<String>, purpose: &str, reads: &[&str], writes: &[&str]) -> Value {
    let argv: Vec<String> = ["necrofs", "--agent", id]
        .into_iter()
        .map(str::to_owned)
        .chain(args)
        .collect();
    let command = argv.iter().map(|s| quoted(s)).collect::<Vec<_>>().join(" ");
    json!({"id":id,"command":command,"argv":argv,"purpose":purpose,"reads":reads,"writes":writes,
        "expected_exit_codes":[0],"on_failure":"Stop. Read error.remedy and resolve the cause before continuing."})
}

fn path_text(p: &Path) -> Result<&str> {
    p.to_str()
        .ok_or_else(|| Error::Invalid("this JSON report requires UTF-8 path arguments".into()))
}

pub(crate) fn plan(
    source: &Path,
    region: &Selection,
    target: Option<&Path>,
    only: &[String],
) -> Result<Value> {
    let (src, mut reader) = region.open(source)?;
    src.access()?;
    // FAT/exFAT, macOS (HFS+/APFS), and NTFS volumes have no Ext superblock.
    let fat = crate::fs_fat::app::kind(&reader);
    let mac = fat
        .is_none()
        .then(|| crate::fs_mac::app::kind(&reader))
        .flatten();
    let ntfs = fat.is_none() && mac.is_none() && crate::fs_ntfs::app::is_ntfs(&reader);
    let xfs = fat.is_none() && mac.is_none() && !ntfs && crate::fs_xfs::app::is_xfs(&reader);
    let btrfs =
        fat.is_none() && mac.is_none() && !ntfs && !xfs && crate::fs_btrfs::app::is_btrfs(&reader);
    let f2fs = fat.is_none()
        && mac.is_none()
        && !ntfs
        && !xfs
        && !btrfs
        && crate::fs_f2fs::app::is_f2fs(&reader);
    let ext_fast = fat.is_none()
        && mac.is_none()
        && !ntfs
        && !xfs
        && !btrfs
        && !f2fs
        && crate::disk::probe::is_ext_primary(&reader);
    let squashfs = fat.is_none()
        && mac.is_none()
        && !ntfs
        && !xfs
        && !btrfs
        && !f2fs
        && !ext_fast
        && crate::fs_squashfs::app::is_squashfs(&reader);
    let optical = (fat.is_none()
        && mac.is_none()
        && !ntfs
        && !xfs
        && !btrfs
        && !f2fs
        && !ext_fast
        && !squashfs)
        .then(|| crate::fs_iso::app::kind(&reader))
        .flatten();
    let zfs = fat.is_none()
        && mac.is_none()
        && !ntfs
        && !xfs
        && !btrfs
        && !f2fs
        && !ext_fast
        && !squashfs
        && optical.is_none()
        && crate::fs_zfs::app::is_zfs(&reader);
    let fs = match (fat, mac, ntfs, xfs, btrfs, f2fs, squashfs, optical, zfs) {
        (None, None, false, false, false, false, false, None, false) => {
            Some(Superblock::read(&mut reader)?)
        }
        _ => None,
    };
    let needs_recovery = fs.as_ref().is_some_and(|f| f.needs_recovery);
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
    if only.is_empty() {
        src.guard_catalog(&db)?;
    }
    let s = path_text(&src.path)?;
    let t = path_text(&target)?;
    let c = path_text(&db)?;
    // Every later step must read the same part of the disk. The choice comes last in
    // each argument list, after the step's own options.
    let chosen = region.args();
    let from = |tail: &[&str]| -> Vec<String> {
        ["--source", s]
            .into_iter()
            .chain(tail.iter().copied())
            .chain(chosen.iter().map(String::as_str))
            .map(str::to_owned)
            .collect()
    };
    let attached = src.warnings();
    let mut warnings = fs.as_ref().map(|f| f.warnings()).unwrap_or_default();
    if fat.is_some()
        || mac == Some(crate::fs_mac::MacKind::Apfs)
        || btrfs
        || squashfs
        || optical.is_some()
        || zfs
    {
        warnings.push("NO_JOURNAL");
    } else if ntfs {
        warnings.push("NTFS_EVIDENCE");
    } else if xfs {
        warnings.push("XFS_EVIDENCE");
    } else if f2fs {
        warnings.push("F2FS_EVIDENCE");
    }
    warnings.extend(attached.iter().map(String::as_str));
    if !reader.bad_ranges.is_empty() {
        warnings.push("BAD_RANGES");
    }
    let mut steps = vec![
        step(
            "doctor",
            from(&["--target", t]),
            "Check access and available storage.",
            &[s],
            &[],
        ),
        step(
            "inspect",
            from(&[]),
            "Review filesystem geometry and risks.",
            &[s],
            &[],
        ),
    ];
    if needs_recovery {
        steps.push(step(
            "journal",
            from(&[]),
            "Review committed metadata before virtual replay.",
            &[s],
            &[],
        ));
    }
    if !only.is_empty() {
        let mut only_args: Vec<&str> = Vec::with_capacity(only.len() * 2);
        for pat in only {
            only_args.push("--only");
            only_args.push(pat);
        }
        let mut dump_args = only_args.clone();
        dump_args.extend(["--target", t]);
        steps.extend([
            step(
                "scan",
                from(&only_args),
                "Targeted fast scan for matching live and deleted files (skips source hash and free-space sweep).",
                &[s],
                &[],
            ),
            step(
                "dump",
                from(&dump_args),
                "Extract matching live and deleted files directly with manifest and read-back verification.",
                &[s],
                &[t],
            ),
        ]);
    } else {
        let catalog_exists = db.try_exists()?;
        let scan_reads = if catalog_exists { vec![s, c] } else { vec![s] };
        let scan_writes = if catalog_exists { vec![] } else { vec![c] };
        steps.extend([
            step(
                "scan",
                from(&["--catalog", c]),
                "Index candidates and journal evidence.",
                &scan_reads,
                &scan_writes,
            ),
            step(
                "timeline",
                from(&[]),
                "Inspect deletion times and paths.",
                &[s],
                &[],
            ),
        ]);
        // FAT, exFAT, ISO 9660, UDF, and SquashFS record no deletion times, so their plan has no timeline step.
        if fat.is_some() || squashfs || optical.is_some() {
            steps.pop();
        }
        steps.extend([
            step(
                "filter",
                from(&["--catalog", c]),
                "Review candidates before export.",
                &[s, c],
                &[],
            ),
            step(
                "dump",
                from(&["--catalog", c, "--target", t]),
                "Recover files and check output hashes.",
                &[s, c],
                &[t],
            ),
        ]);
    }
    let fs_label = if let Some(k) = fat {
        k.name()
    } else if let Some(k) = mac {
        k.name()
    } else if ntfs {
        "ntfs"
    } else if f2fs {
        "f2fs"
    } else if squashfs {
        "squashfs"
    } else if let Some(k) = optical {
        k.name()
    } else if zfs {
        "zfs"
    } else {
        "ext"
    };
    Ok(
        json!({"schema":1,"warnings":warnings,"needs_recovery":needs_recovery,"filesystem":fs_label,"source_state":src.state(),"steps":steps}),
    )
}

/// Diagnose a source and a target without creating anything. Fails for a source that
/// cannot be resolved and for an unsafe target. A source that is in use is not a
/// failure here: the report says `ready: false` and why.
pub(crate) fn doctor(
    source: Option<&Path>,
    region: &Selection,
    target: Option<&Path>,
) -> Result<Value> {
    // A chosen region is judged on its own. Without one, the whole source is.
    let resolved = source
        .map(|path| {
            if region.is_set() {
                region.open(path).map(|(source, _)| source)
            } else {
                Source::resolve(path)
            }
        })
        .transpose()?;
    diagnose(source.zip(resolved.as_ref()), target)
}

fn diagnose(source: Option<(&Path, &Source)>, target: Option<&Path>) -> Result<Value> {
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
    let mut warnings = Vec::new();
    // Doctor diagnoses to the end. What stands in the way of a recovery is reported as
    // `ready: false` with the reasons, and the command still exits 0.
    let mut not_ready = Vec::new();
    let source_report = if let Some((path, src)) = source {
        // A destination the user named and that is unsafe is an error. The working
        // directory is only a default: say that it will not do and go on diagnosing.
        let safe = src
            .assert_not_on_source(&target)
            .and_then(|()| src.guard_staging_parent(parent));
        match safe {
            Err(Error::Output(_)) if !explicit => not_ready.push(format!(
                "recovered files cannot be written to {}: it is on the source's storage. Name a folder on another disk with --target.",
                target.display()
            )),
            other => other?,
        }
        // The same decision as every reading command, reported instead of ending the run.
        let access = match src.access() {
            Ok(access) => {
                warnings = src.warnings();
                access.as_str()
            }
            Err(Error::Live(why)) => {
                warnings.push("LIVE_SOURCE".to_string());
                not_ready.push(why);
                "refused"
            }
            Err(e) => return Err(e),
        };
        let readable = output::can_read(&src.path)?;
        if !readable {
            not_ready.push(format!(
                "the source {} cannot be opened for reading with the rights of this process. Reading a disk device needs administrator rights.",
                src.path.display()
            ));
        }
        json!({"path":path_text(path)?,"kind":src.kind,"mounted":src.mounted(),"mounted_rw":src.mounted_rw,
            "access":access,"state":src.state(),"readable":readable})
    } else {
        Value::Null
    };
    if explicit {
        export::check_file_destination(&target, crate::cli::TargetKind::Directory)?;
    }
    let target_writable = output::can_write_dir(parent)?;
    if !target_writable {
        not_ready.push(format!(
            "this process cannot create files in {}",
            parent.display()
        ));
    }
    Ok(json!({"ready":not_ready.is_empty(),"not_ready":not_ready,
        "source":source_report,"target":path_text(&target)?,"target_available_bytes":export::available_bytes(parent)?,
        "target_writable":target_writable,"disk_export_tools":image_export::tools()?,"warnings":warnings}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    /// The mount state is fabricated as a Linux mount table and sysfs tree.
    #[cfg(target_os = "linux")]
    #[test]
    fn doctor_reports_a_source_in_use_as_not_ready_and_still_succeeds() {
        use crate::safety::platform::guard::{Probe, Source as LocalSource};
        use std::{cell::RefCell, fs, os::unix::ffi::OsStrExt, os::unix::fs::symlink, rc::Rc};
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("disk.img");
        fs::write(&image, [0u8; 4096]).unwrap();
        // A made-up host on which the image is attached to loop device 7:1.
        let host = tempfile::tempdir().unwrap();
        let node = host.path().join("class/block/loop1");
        for part in ["holders", "slaves", "loop"] {
            fs::create_dir_all(node.join(part)).unwrap();
        }
        fs::write(node.join("dev"), "7:1").unwrap();
        fs::write(node.join("loop/backing_file"), image.as_os_str().as_bytes()).unwrap();
        fs::write(node.join("loop/offset"), "0").unwrap();
        fs::write(node.join("loop/sizelimit"), "0").unwrap();
        fs::create_dir_all(host.path().join("dev/block")).unwrap();
        symlink(&node, host.path().join("dev/block/7:1")).unwrap();
        let report = |mounts: &str| {
            let table = Rc::new(RefCell::new(mounts.as_bytes().to_vec()));
            let source: Source =
                LocalSource::resolve_with(&image, Probe::fixed(host.path(), table))
                    .unwrap()
                    .into();
            diagnose(Some((&image, &source)), Some(&dir.path().join("out"))).unwrap()
        };
        // Mounted read-write: the diagnosis finishes, says no, and says why and what to do.
        let busy = report("30 1 7:1 / /mnt/evidence rw - ext4 /dev/loop1 rw\n");
        assert_eq!(busy["ready"], false);
        assert_eq!(busy["source"]["access"], "refused");
        assert_eq!(busy["source"]["mounted_rw"], true);
        let why = busy["not_ready"][0].as_str().unwrap();
        assert!(
            why.contains("/mnt/evidence") && why.contains("mounted read-write"),
            "{why}"
        );
        assert!(why.contains("umount /mnt/evidence"), "{why}");
        assert_eq!(busy["warnings"], json!(["LIVE_SOURCE"]));
        // The rest of the diagnosis is still there.
        assert_eq!(busy["target_writable"], true);
        assert!(busy["target_available_bytes"].as_u64().unwrap() > 0);
        // Unmounted, and mounted read-only: ready.
        let free = report("");
        assert_eq!(
            (&free["ready"], &free["source"]["access"]),
            (&json!(true), &json!("unmounted"))
        );
        assert_eq!(free["not_ready"], json!([]));
        let read_only = report("30 1 7:1 / /mnt/evidence ro - ext4 /dev/loop1 ro\n");
        assert_eq!(read_only["ready"], true);
        assert_eq!(read_only["source"]["access"], "read_only_mount");
        assert_eq!(read_only["warnings"], json!(["READ_ONLY_MOUNT"]));
        // Without a source only the target is diagnosed.
        let alone = diagnose(None, Some(&dir.path().join("out"))).unwrap();
        assert_eq!(
            (&alone["ready"], &alone["source"]),
            (&json!(true), &Value::Null)
        );
    }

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
            "23",
            "SOURCE_GONE",
            "REGION_REQUIRED",
            "GPT_PRIMARY_DAMAGED",
            "GPT_BACKUP_DAMAGED",
            "GPT_COPIES_DIFFER",
            "GPT_WITHOUT_PROTECTIVE_MBR",
            "PARTITION_TABLE_DAMAGED",
            "PARTITION_OUT_OF_RANGE",
            "PARTITION_TRUNCATED",
            "PARTITION_OVERLAP",
            "EXTENDED_CHAIN_DAMAGED",
            "SECTOR_SIZE_ASSUMED",
            "WHOLE_DISK_SIGNATURE",
            "SUPERBLOCK_UNCONFIRMED",
            "PRIMARY_SUPERBLOCK_MISSING",
            "SEARCH_LIMITED",
            "SEARCH_READ_ERRORS",
            "CONTAINER_NOT_READABLE",
            "output_changes",
            "same_disk",
            "READ_ONLY_MOUNT",
            "SAME_DISK_IN_USE",
            "SAME_DISK_OUTPUT",
            "BACKUP_SUPERBLOCK",
            "BACKUP_GROUP_DESCRIPTOR",
            "GROUP_DESCRIPTOR_CHECKSUM",
            "quick",
            "not_examined",
            "offset",
            "partition",
            "scan_progress",
            "FREE_SPACE_LIMIT_REACHED",
            "ready",
            "not_ready",
            "limits_reached",
            "max_inferred_files",
            "uses",
            "disk_offline",
            "ENCRYPTED_APFS",
            "JOURNAL_WRAPPED",
            "JOURNAL_DAMAGED",
            "HFS_WRAPPER",
            "HFS_CATALOG_LIMIT",
            "APFS_OMAP_UNREADABLE",
            "SNAPSHOT",
            "CHECKPOINT",
            "snapshot",
            "checkpoint",
            "HARD_LINK",
            "RESOURCE_FORK",
            "CLONED_EXTENT",
            "DECMPFS_DECODE_FAILED",
            "JOURNAL_PARTIAL_RING",
            "JOURNAL_CHECKSUM_BAD",
            "SSD_WEAR_LEVELING_CAVEAT",
            "APFS_COW_UNSUPPORTED",
            "SCOPE_MISMATCH",
            "container",
            "container_info",
            "CONTAINER_DIRTY",
            "EWF_V2_UNSUPPORTED",
            "AFF4_ENCRYPTED",
            "EWF_SECTION_SKIPPED",
            "SCOPE_METADATA_DIFFERS",
            "TARGETED_NO_MATCH",
            "SYSTEM_DISK",
            "READONLY_CONTAINER",
            "part",
            "check",
            "APFS_REPAIR_UNSUPPORTED",
            "BTRFS_REPAIR_UNSUPPORTED",
            "BTRFS_BACKUP_SUPERBLOCK",
            "BTRFS_CSUM_UNSUPPORTED",
            "BTRFS_MISSING_DEVICE",
            "BTRFS_RAID_UNSUPPORTED",
            "BTRFS_ORPHAN_SCAN_LIMIT",
            "ZFS_REPAIR_UNSUPPORTED",
            "ZFS_ENCRYPTED",
            "ZFS_MISSING_VDEV",
            "READONLY_FS_REPAIR_UNSUPPORTED",
            "fs",
            "FS_WRITE_UNSUPPORTED",
            "DIRTY_FILESYSTEM",
            "INSUFFICIENT_SPACE",
            "smart",
            "CRITICAL_IMAGING_RECOMMENDED",
            "NOT_A_PHYSICAL_DISK",
            "SMART_UNSUPPORTED_BY_BRIDGE",
            "SMART_CHECKSUM_BAD",
            "BITMAP_UNAVAILABLE_FULL_COPY",
            "AUTO_EXPAND_SKIPPED",
            "clone",
            "diff",
            "UNLOCK_FAILED",
            "RAID_DEGRADED",
            "artifacts",
            "REMOTE_SOURCE_READONLY",
            "PARTITION_TOO_SMALL",
            "YARA_MATCH",
            "carve",
            "report",
        ] {
            assert!(explanation(key).is_some(), "{key}");
        }
    }
}
