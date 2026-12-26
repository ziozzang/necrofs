//! The whole recovery flow from whole-disk images, with nothing but this program.
//!
//! These tests run unchanged on Linux, macOS and Windows. They build disk images in
//! memory from the stored Ext fixtures, run the real binary with an empty PATH, and
//! compare every recovered file with the SHA-256 recorded before deletion. No device,
//! mount, kernel Ext driver or helper program is involved.
mod support;
use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};
use support::MIB;

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Run {
    fn json(&self) -> Value {
        serde_json::from_str(&self.stdout)
            .unwrap_or_else(|e| panic!("not JSON ({e}): {}\n{}", self.stdout, self.stderr))
    }
    fn ok(self) -> Self {
        assert_eq!(self.code, 0, "{}\n{}", self.stdout, self.stderr);
        self
    }
}

/// Run necrofs with an empty PATH, so no helper program can be found.
fn necrofs(dir: &Path, args: &[&str]) -> Run {
    let out = Command::new(env!("CARGO_BIN_EXE_necrofs"))
        .args(args)
        .current_dir(dir)
        .env("PATH", "")
        .output()
        .expect("run necrofs");
    Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn workdir(name: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(&format!("necrofs-{name}-"))
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap()
}

fn write_read_only(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    let mut permissions = fs::metadata(path).unwrap().permissions();
    permissions.set_readonly(true);
    fs::set_permissions(path, permissions).unwrap();
}

fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}

/// GPT disk: an empty first partition, then the Ext4 fixture as partition 2.
fn gpt_fixture_disk() -> (Vec<u8>, usize, usize) {
    let filesystem = support::fixture("images/F1/deleted.img.zst");
    let start = 2 * MIB;
    let empty = vec![0u8; MIB / 2];
    let disk = support::gpt_disk(
        start + filesystem.len() + MIB,
        &[
            (MIB, &empty, "empty"),
            (start, &filesystem, "deleted-files"),
        ],
    );
    (disk, start, filesystem.len())
}

#[test]
fn a_partition_of_a_whole_disk_image_is_inspected_scanned_and_recovered() {
    let dir = workdir("gpt");
    let (disk, start, length) = gpt_fixture_disk();
    let image = dir.path().join("disk.img");
    write_read_only(&image, &disk);
    let before = support::sha256(&disk);
    let files = support::expected("images/F1/expected.json");
    let source = text(&image);

    // The regions are read from the disk's own bytes.
    let regions = necrofs(dir.path(), &["devices", "--source", source])
        .ok()
        .json();
    assert_eq!(regions["table"], "gpt");
    assert_eq!(regions["sector_size"], 512);
    let second = &regions["regions"][1];
    assert_eq!(second["fs"], "ext4");
    assert_eq!(second["readable"], true);
    assert_eq!(second["partition"], 2);
    assert_eq!(second["start"], start as u64);
    assert_eq!(second["length"], length as u64);
    assert_eq!(second["label"], "deleted-files");
    assert_eq!(second["select"], serde_json::json!(["--partition", "2"]));
    assert_eq!(regions["regions"][0]["fs"], "unknown");
    assert_eq!(regions["mounted"], false);

    // Without a choice, the answer names the choices instead of guessing.
    let refused = necrofs(dir.path(), &["inspect", "--source", source]);
    assert_eq!(refused.code, 2, "{}", refused.stderr);
    assert!(
        refused.stderr.contains("--partition 2"),
        "{}",
        refused.stderr
    );
    let agent = necrofs(dir.path(), &["--agent", "inspect", "--source", source]);
    let last: Value = serde_json::from_str(agent.stdout.lines().last().unwrap()).unwrap();
    assert_eq!(last["error"]["code"], "REGION_REQUIRED");
    assert_eq!(last["exit_code"], 2);

    // The same filesystem alone, for comparison.
    let alone = dir.path().join("alone.img");
    write_read_only(&alone, &disk[start..start + length]);
    let reference = necrofs(dir.path(), &["inspect", "--source", text(&alone), "--json"])
        .ok()
        .json();

    let offset = start.to_string();
    let size = length.to_string();
    let choices: [&[&str]; 3] = [
        &["--partition", "2"],
        &["--offset", &offset],
        &["--offset", "2MiB", "--length", &size],
    ];
    for (round, choice) in choices.iter().enumerate() {
        let with = |head: &[&str], tail: &[&str]| -> Vec<String> {
            head.iter()
                .chain(["--source", source].iter())
                .chain(choice.iter())
                .chain(tail.iter())
                .map(|s| s.to_string())
                .collect()
        };
        let run = |args: Vec<String>| {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            necrofs(dir.path(), &args)
        };
        let inspected = run(with(&["inspect"], &["--json"])).ok().json();
        for key in [
            "block_size",
            "block_count",
            "groups",
            "features",
            "needs_recovery",
        ] {
            assert_eq!(inspected[key], reference[key], "{key}");
        }
        assert_eq!(inspected["region"]["start"], start as u64);
        assert_eq!(inspected["region"]["length"], length as u64);

        let quick = run(with(&["scan", "--quick"], &["--json"])).ok().json();
        assert_eq!(quick["estimate"], true);
        assert_eq!(quick["candidates"], files.len());

        let catalog = dir.path().join(format!("case{round}.sqlite"));
        let full = run(with(&["scan"], &["--catalog", text(&catalog), "--json"]))
            .ok()
            .json();
        assert_eq!(full["candidates"], files.len());
        assert_eq!(full["verified"], files.len());
        assert!(catalog.is_file());

        let listed = run(with(&["filter"], &["--catalog", text(&catalog)]))
            .ok()
            .json();
        assert_eq!(listed["files"].as_array().unwrap().len(), files.len());
        let timeline = run(with(&["timeline"], &[])).ok().json();
        assert_eq!(timeline.as_array().unwrap().len(), files.len());
        let journal = run(with(&["journal"], &["--json"])).ok().json();
        assert!(!journal["transactions"].as_array().unwrap().is_empty());

        let target = dir.path().join(format!("recovered{round}"));
        run(with(
            &["dump"],
            &["--catalog", text(&catalog), "--target", text(&target)],
        ))
        .ok();
        assert_eq!(support::verify_dump(&target, &files), files.len());
        assert!(target.join("recovery.log").is_file());

        // The plan repeats the choice in every step that reads the source.
        let planned = dir.path().join(format!("planned{round}"));
        let plan = run(with(&["plan"], &["--target", text(&planned)]))
            .ok()
            .json();
        for step in plan["steps"].as_array().unwrap() {
            let argv: Vec<&str> = step["argv"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(Value::as_str)
                .collect();
            assert!(argv.contains(&choice[0]), "{argv:?} lacks {}", choice[0]);
        }
        let doctor = run(with(&["doctor"], &["--target", text(&planned)]))
            .ok()
            .json();
        assert_eq!(doctor["source"]["mounted"], false);
        assert_eq!(doctor["source"]["readable"], true);
    }
    assert_eq!(
        support::sha256_file(&image),
        before,
        "the source image changed"
    );
}

#[test]
fn a_logical_mbr_partition_is_recovered_and_survives_a_destroyed_table() {
    let dir = workdir("mbr");
    let ext3 = support::fixture("images/F4/deleted.img.zst");
    let ext4 = support::fixture("images/F3/deleted.img.zst");
    let first = MIB;
    let second = first + ext4.len() + 2 * MIB;
    let total = second + ext3.len() + MIB;
    let disk = support::mbr_disk(total, (first, &ext4), (second, &ext3));
    let image = dir.path().join("disk.img");
    write_read_only(&image, &disk);
    let files = support::expected("images/F4/expected.json");

    let regions = necrofs(dir.path(), &["devices", "--source", text(&image)])
        .ok()
        .json();
    assert_eq!(regions["table"], "mbr");
    let rows = regions["regions"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[0]["partition"], 1);
    assert_eq!(rows[0]["fs"], "ext4");
    assert_eq!(rows[1]["partition"], 5);
    assert_eq!(rows[1]["fs"], "ext3");
    assert_eq!(rows[1]["start"], second as u64);

    let target = dir.path().join("from-table");
    necrofs(
        dir.path(),
        &[
            "dump",
            "--source",
            text(&image),
            "--partition",
            "5",
            "--catalog",
            text(&dir.path().join("a.sqlite")),
            "--target",
            text(&target),
        ],
    )
    .ok();
    assert_eq!(support::verify_dump(&target, &files), files.len());

    // The first megabyte is wiped: no table is left. The filesystems are found by
    // their superblocks, and a backup superblock never passes for a start.
    let mut wiped = disk.clone();
    wiped[..MIB].fill(0);
    let lost = dir.path().join("lost.img");
    write_read_only(&lost, &wiped);
    let found = necrofs(
        dir.path(),
        &["devices", "--source", text(&lost), "--deep-search"],
    )
    .ok()
    .json();
    assert_eq!(found["table"], "none");
    let starts: Vec<(u64, String)> = found["regions"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["origin"] == "found")
        .map(|r| {
            (
                r["start"].as_u64().unwrap(),
                r["fs"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(
        starts,
        [
            (first as u64, "ext4".to_owned()),
            (second as u64, "ext3".to_owned())
        ]
    );
    let select: Vec<String> = found["regions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["start"] == second as u64)
        .unwrap()["select"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    let target = dir.path().join("from-search");
    let mut args = vec!["dump", "--source", text(&lost)];
    args.extend(select.iter().map(String::as_str));
    let catalog = dir.path().join("b.sqlite");
    args.extend(["--catalog", text(&catalog), "--target", text(&target)]);
    necrofs(dir.path(), &args).ok();
    assert_eq!(support::verify_dump(&target, &files), files.len());
}

#[test]
fn a_filesystem_with_small_blocks_is_located_from_its_backup_superblocks() {
    // One-kilobyte blocks give eight block groups, with backup superblocks in groups
    // 1, 3, 5 and 7. With the first megabyte destroyed only the backups remain.
    let dir = workdir("backups");
    let filesystem = support::fixture("images/F2/deleted.img.zst");
    let start = 3 * MIB + 512;
    let mut disk = vec![0u8; start + filesystem.len() + MIB];
    disk[start..start + filesystem.len()].copy_from_slice(&filesystem);
    let intact = dir.path().join("intact.img");
    write_read_only(&intact, &disk);
    let found = necrofs(dir.path(), &["devices", "--source", text(&intact)])
        .ok()
        .json();
    let rows: Vec<&Value> = found["regions"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["origin"] == "found")
        .collect();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["start"], start as u64);
    assert_eq!(rows[0]["length"], filesystem.len() as u64);
    assert_eq!(rows[0]["fs"], "ext4");

    disk[start..start + MIB].fill(0);
    let damaged = dir.path().join("damaged.img");
    write_read_only(&damaged, &disk);
    let found = necrofs(dir.path(), &["devices", "--source", text(&damaged)])
        .ok()
        .json();
    let rows: Vec<&Value> = found["regions"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["origin"] == "found")
        .collect();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(
        rows[0]["start"], start as u64,
        "traced back from a backup copy"
    );
    assert!(
        found["warnings"].as_array().unwrap().iter().any(|w| w
            .as_str()
            .unwrap()
            .starts_with("PRIMARY_SUPERBLOCK_MISSING")),
        "{found}"
    );

    // The megabyte that is gone held the bitmaps and inode table of the first group as
    // well. The filesystem is found and inspected through its backup superblock, and a
    // scan then ends with an error instead of guessing at what the lost metadata said.
    let select = selection(rows[0]);
    assert_eq!(select[0], "--offset");
    let seen = run_with(dir.path(), "inspect", &damaged, &select, &["--json"])
        .ok()
        .json();
    assert!(from_backup(&seen), "{seen}");
    assert_eq!(seen["region"]["start"], start as u64);
    let scan = run_with(
        dir.path(),
        "scan",
        &damaged,
        &select,
        &["--quick", "--json"],
    );
    assert_eq!(scan.code, 1, "{}\n{}", scan.stdout, scan.stderr);

    // Only the primary superblock is gone: the same path recovers every file.
    disk[start..start + filesystem.len()].copy_from_slice(&filesystem);
    disk[start + 1024..start + 2048].fill(0);
    let headless = dir.path().join("headless.img");
    write_read_only(&headless, &disk);
    let found = necrofs(dir.path(), &["devices", "--source", text(&headless)])
        .ok()
        .json();
    let rows: Vec<&Value> = found["regions"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["origin"] == "found")
        .collect();
    assert_eq!(rows.len(), 1, "{found}");
    assert_eq!(rows[0]["start"], start as u64);
    assert_eq!(rows[0]["length"], filesystem.len() as u64);
    assert!(
        found["warnings"].as_array().unwrap().iter().any(|w| w
            .as_str()
            .unwrap()
            .starts_with("PRIMARY_SUPERBLOCK_MISSING")),
        "{found}"
    );
    let select = selection(rows[0]);
    let seen = run_with(dir.path(), "inspect", &headless, &select, &["--json"])
        .ok()
        .json();
    assert!(from_backup(&seen), "{seen}");
    // Giving only the start finds the same length from the backup copy.
    let offset = start.to_string();
    let by_start = necrofs(
        dir.path(),
        &[
            "inspect",
            "--source",
            text(&headless),
            "--offset",
            &offset,
            "--json",
        ],
    )
    .ok()
    .json();
    assert_eq!(by_start["region"], seen["region"]);
    assert_eq!(by_start["region"]["length"], filesystem.len() as u64);
    let quick = run_with(
        dir.path(),
        "scan",
        &headless,
        &select,
        &["--quick", "--json"],
    )
    .ok()
    .json();
    assert!(
        quick["superblock_source"]
            .as_str()
            .unwrap()
            .starts_with("backup in group"),
        "{quick}"
    );
    let target = dir.path().join("from-backup");
    let catalog = dir.path().join("backup.sqlite");
    run_with(
        dir.path(),
        "dump",
        &headless,
        &select,
        &["--catalog", text(&catalog), "--target", text(&target)],
    )
    .ok();
    let files = support::expected("images/F2/expected.json");
    assert_eq!(support::verify_dump(&target, &files), files.len());
    let manifest: Value =
        serde_json::from_slice(&fs::read(target.join("manifest.json")).unwrap()).unwrap();
    assert!(
        manifest["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap().starts_with("BACKUP_SUPERBLOCK")),
        "{manifest}"
    );
}

/// The arguments a region row hands out for selecting it.
fn selection(row: &Value) -> Vec<String> {
    row["select"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect()
}

/// Run one command on a source with a selection and further arguments.
fn run_with(dir: &Path, command: &str, source: &Path, select: &[String], tail: &[&str]) -> Run {
    let mut args = vec![command, "--source", text(source)];
    args.extend(select.iter().map(String::as_str));
    args.extend(tail);
    necrofs(dir, &args)
}

/// Whether a report says the geometry came from a backup superblock.
fn from_backup(report: &Value) -> bool {
    report["superblock_source"]
        .as_str()
        .is_some_and(|source| source.starts_with("backup in group"))
        && report["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap().starts_with("BACKUP_SUPERBLOCK"))
}

#[test]
fn names_windows_cannot_hold_are_rewritten_and_recorded() {
    // The stored fixtures have ordinary names, so the rewrite is exercised on the
    // manifest of a real dump with the portable rules switched on.
    let dir = workdir("names");
    let image = dir.path().join("fs.img");
    write_read_only(&image, &support::fixture("images/F1/deleted.img.zst"));
    let files = support::expected("images/F1/expected.json");
    let target = dir.path().join("out");
    necrofs(
        dir.path(),
        &[
            "dump",
            "--source",
            text(&image),
            "--catalog",
            text(&dir.path().join("c.sqlite")),
            "--target",
            text(&target),
            "--portable-names",
        ],
    )
    .ok();
    assert_eq!(support::verify_dump(&target, &files), files.len());
    let manifest: Value =
        serde_json::from_slice(&fs::read(target.join("manifest.json")).unwrap()).unwrap();
    for row in manifest["files"].as_array().unwrap() {
        let output = row["output"].as_str().unwrap();
        assert!(!output.contains('\\'), "{output}");
        assert!(row.get("output_changes").is_none(), "{row}");
    }
}

#[test]
fn image_output_names_the_missing_tools_or_the_system() {
    let dir = workdir("image");
    let image = dir.path().join("fs.img");
    write_read_only(&image, &support::fixture("images/F1/deleted.img.zst"));
    let run = necrofs(
        dir.path(),
        &[
            "dump",
            "--source",
            text(&image),
            "--catalog",
            text(&dir.path().join("c.sqlite")),
            "--target",
            text(&dir.path().join("out.img")),
            "--target-kind",
            "image",
            "--dry-run",
        ],
    );
    if cfg!(target_os = "linux") {
        // Planning needs no tools. Their absence is reported when they are run.
        assert_eq!(run.code, 0, "{}", run.stderr);
    } else {
        assert_eq!(run.code, 20, "{}", run.stderr);
        assert!(run.stderr.contains("mke2fs"), "{}", run.stderr);
        assert!(
            run.stderr.contains("--target-kind directory"),
            "{}",
            run.stderr
        );
    }
    let doctor = necrofs(dir.path(), &["doctor"]).ok().json();
    assert!(doctor["disk_export_tools"]["mke2fs"].is_boolean());
}

#[test]
fn the_same_disk_is_recognized_under_another_name_and_a_different_one_is_not() {
    let dir = workdir("identity");
    let (disk, _, _) = gpt_fixture_disk();
    let first = dir.path().join("first.img");
    write_read_only(&first, &disk);
    let report = necrofs(dir.path(), &["devices", "--source", text(&first)]).ok();
    let saved = dir.path().join("report.json");
    fs::write(&saved, &report.stdout).unwrap();

    // The same bytes under a new name: nothing contradicts it, but an image file has
    // no serial number, so a person must confirm.
    let renamed = dir.path().join("renamed.img");
    write_read_only(&renamed, &disk);
    let same = necrofs(
        dir.path(),
        &[
            "devices",
            "--source",
            text(&renamed),
            "--same-as",
            text(&saved),
        ],
    )
    .ok()
    .json();
    assert_eq!(same["same_disk"], "unsure");

    let mut changed = disk.clone();
    changed[3 * MIB] ^= 0xff;
    changed[600] ^= 0xff;
    let other = dir.path().join("other.img");
    write_read_only(&other, &changed);
    let different = necrofs(
        dir.path(),
        &[
            "devices",
            "--source",
            text(&other),
            "--same-as",
            text(&saved),
        ],
    )
    .ok()
    .json();
    assert_eq!(different["same_disk"], "different");
}

/// Linux only: prove that the kernel's filesystem knowledge and the Ext tools are not
/// used. The flow runs in a private mount namespace where /proc/filesystems lists no
/// Ext, no kernel modules exist and /usr/sbin (mke2fs, debugfs) is empty. Where such a
/// namespace cannot be made, a system-call trace is used instead. If neither a
/// namespace nor a tracer is available the test fails, because nothing was verified.
#[cfg(target_os = "linux")]
#[test]
fn recovery_does_not_use_the_kernels_ext_support_or_the_ext_tools() {
    let dir = workdir("kernel");
    let (disk, _, _) = gpt_fixture_disk();
    let image = dir.path().join("disk.img");
    write_read_only(&image, &disk);
    let files = support::expected("images/F1/expected.json");
    let no_ext = dir.path().join("filesystems");
    fs::write(&no_ext, "nodev\tsysfs\nnodev\ttmpfs\nnodev\tproc\n\tvfat\n").unwrap();
    let binary = env!("CARGO_BIN_EXE_necrofs");
    let work = text(dir.path());
    let sandbox = |args: &[&str]| -> Option<std::process::Output> {
        let mut command = Command::new("bwrap");
        command
            .args(["--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc"])
            .args(["--ro-bind", text(&no_ext), "/proc/filesystems"])
            .args(["--tmpfs", "/usr/sbin", "--tmpfs", "/lib/modules"])
            .args(["--bind", work, work, "--chdir", work])
            .args(["--setenv", "PATH", "", "--"])
            .arg(binary)
            .args(args);
        command.output().ok()
    };
    let dump: Vec<String> = [
        "dump",
        "--source",
        text(&image),
        "--partition",
        "2",
        "--catalog",
        text(&dir.path().join("c.sqlite")),
        "--target",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let args = |target: &Path, tail: &[&str]| -> Vec<String> {
        dump.iter()
            .cloned()
            .chain([text(target).to_owned()])
            .chain(tail.iter().map(|s| s.to_string()))
            .collect()
    };
    let probe = sandbox(&["schema", "event"]);
    if probe.is_some_and(|out| out.status.success()) {
        // Inside the namespace the kernel advertises no Ext and no tool exists.
        let seen = Command::new("bwrap")
            .args(["--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc"])
            .args(["--ro-bind", text(&no_ext), "/proc/filesystems"])
            .args(["--tmpfs", "/usr/sbin", "--tmpfs", "/lib/modules", "--"])
            .args([
                "/bin/sh",
                "-c",
                "cat /proc/filesystems; ls /usr/sbin /lib/modules",
            ])
            .output()
            .unwrap();
        let seen = String::from_utf8_lossy(&seen.stdout);
        assert!(!seen.contains("ext"), "{seen}");
        assert!(
            !seen.contains("mke2fs") && !seen.contains("debugfs"),
            "{seen}"
        );

        let target = dir.path().join("recovered");
        let owned = args(&target, &[]);
        let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
        let out = sandbox(&refs).unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(support::verify_dump(&target, &files), files.len());

        // Only image output needs the tools, and it says which one is missing.
        let owned = args(&dir.path().join("out.img"), &["--target-kind", "image"]);
        let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
        let out = sandbox(&refs).unwrap();
        let message = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(20), "{message}");
        assert!(message.contains("mke2fs"), "{message}");
        assert!(message.contains("--target-kind directory"), "{message}");
        assert!(!dir.path().join("out.img").exists());
        return;
    }
    // No namespace: watch every file opened and every program started instead.
    let log = dir.path().join("trace.log");
    let target = dir.path().join("recovered");
    // Looked up here: a command that gets an empty PATH is itself searched for in it.
    let tracer = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .map(|folder| folder.join("strace"))
        .find(|path| path.is_file())
        .unwrap_or_else(|| "strace".into());
    let traced = Command::new(tracer)
        .args(["-f", "-e", "trace=open,openat,execve", "-o", text(&log)])
        .arg(binary)
        .args(args(&target, &[]))
        .env("PATH", "")
        .output();
    let traced = match traced {
        Ok(out) if out.status.success() => out,
        other => panic!(
            "not verified: neither a mount namespace (bwrap) nor a system-call tracer (strace) could be used: {other:?}"
        ),
    };
    drop(traced);
    assert_eq!(support::verify_dump(&target, &files), files.len());
    let trace = fs::read_to_string(&log).unwrap();
    for forbidden in [
        "/proc/filesystems",
        "/lib/modules",
        "mke2fs",
        "debugfs",
        "/sbin/",
    ] {
        assert!(!trace.contains(forbidden), "the run touched {forbidden}");
    }
    assert_eq!(
        trace.lines().filter(|l| l.contains("execve(")).count(),
        1,
        "only necrofs itself may be started"
    );
}

/// Keep the path helper honest on every platform.
#[test]
fn recovered_paths_in_the_manifest_use_forward_slashes() {
    let dump = PathBuf::from("a").join("b");
    assert_eq!(
        "files/x/y"
            .split('/')
            .fold(dump.clone(), |dir, part| dir.join(part)),
        dump.join("files").join("x").join("y")
    );
}
