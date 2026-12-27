//! End-to-end tests for `necrofs scan --stream`, real-time NDJSON telemetry, and SQLite WAL concurrency.
#[path = "common/fat.rs"]
mod fat;
mod support;

use fat::{Dir, Fat, pattern};
use rusqlite::{Connection, OpenFlags};
use serde_json::Value;
use std::{fs, path::Path, process::Command};

fn workdir(name: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(&format!("necrofs-stream-{name}-"))
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap()
}

fn run_necrofs(dir: &Path, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_necrofs"))
        .args(args)
        .current_dir(dir)
        .env("PATH", "")
        .output()
        .expect("run necrofs");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn parse_ndjson(stdout: &str) -> Vec<Value> {
    let lines: Vec<Value> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("invalid NDJSON ({e}): {l}")))
        .collect();
    assert!(!lines.is_empty(), "expected non-empty NDJSON output");
    lines
}

fn check_stream_contract(events: &[Value], expect_agent_result: bool) {
    let first_file = events.iter().position(|v| v["event"] == "file");
    let summary_idx = events.iter().position(|v| v["event"] == "summary");
    let progress_events: Vec<&Value> = events.iter().filter(|v| v["event"] == "progress").collect();

    assert!(
        first_file.is_some(),
        "expected at least one file event: {events:#?}"
    );
    assert!(summary_idx.is_some(), "expected summary event: {events:#?}");
    assert!(
        first_file.unwrap() < summary_idx.unwrap(),
        "file events must precede summary"
    );
    assert!(
        !progress_events.is_empty(),
        "expected progress events with telemetry"
    );
    for p in progress_events {
        let total_bytes = p["total_bytes"]
            .as_u64()
            .unwrap_or_else(|| panic!("missing total_bytes: {p}"));
        let current_offset = p["current_offset"]
            .as_u64()
            .unwrap_or_else(|| panic!("missing current_offset: {p}"));
        let block_size = p["block_size"]
            .as_u64()
            .unwrap_or_else(|| panic!("missing block_size: {p}"));
        let current_block = p["current_block"]
            .as_u64()
            .unwrap_or_else(|| panic!("missing current_block: {p}"));
        let total_blocks = p["total_blocks"]
            .as_u64()
            .unwrap_or_else(|| panic!("missing total_blocks: {p}"));
        assert!(block_size > 0, "block_size must be positive: {p}");
        assert_eq!(
            current_block,
            current_offset / block_size,
            "bad current_block: {p}"
        );
        assert_eq!(
            total_blocks,
            total_bytes / block_size,
            "bad total_blocks: {p}"
        );
        assert!(
            p.get("bytes_read").is_some_and(Value::is_u64),
            "missing bytes_read: {p}"
        );
        assert!(
            p.get("rate_bps").is_some_and(Value::is_u64),
            "missing rate_bps: {p}"
        );
        assert!(
            p.get("elapsed_secs").is_some_and(Value::is_u64),
            "missing elapsed_secs: {p}"
        );
        assert!(p.get("eta_secs").is_some(), "missing eta_secs: {p}");
        assert!(
            p.get("found").is_some_and(Value::is_u64),
            "missing found: {p}"
        );
    }
    if expect_agent_result {
        let last = events.last().unwrap();
        assert_eq!(last["event"], "result");
        assert_eq!(last["ok"], true);
        assert_eq!(last["exit_code"], 0);
        assert_eq!(events[0]["event"], "start");
    }
}

fn build_fat32_image(path: &Path) {
    let mut f = Fat::new(32);
    let (_, sub) = f.folder(Dir::Root, Some("Reports 2026"), b"REPORT~1   ", 2);
    f.file(
        sub,
        Some("live.txt"),
        b"LIVE    TXT",
        &pattern(700, 1),
        false,
    );
    let gone = pattern(2500, 2);
    let entry = f.file(sub, Some("deleted.bin"), b"DELETED BIN", &gone, false);
    f.delete(&entry);
    fs::write(path, &f.img).unwrap();
}

#[test]
fn ext4_stream_scan_and_agent_mode_emit_live_ndjson_and_wal_catalog() {
    let dir = workdir("ext4");
    let img = dir.path().join("ext4.img");
    let cat = dir.path().join("case.sqlite");
    fs::write(&img, support::fixture("images/F1/deleted.img.zst")).unwrap();

    let (code, stdout, stderr) = run_necrofs(
        dir.path(),
        &[
            "scan",
            "--source",
            img.to_str().unwrap(),
            "--catalog",
            cat.to_str().unwrap(),
            "--full",
            "--stream",
        ],
    );
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    let events = parse_ndjson(&stdout);
    check_stream_contract(&events, false);

    // Catalog must use SQLite WAL journal mode.
    let db = Connection::open_with_flags(&cat, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let mode: String = db
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mode.to_ascii_lowercase(), "wal");
    drop(db);

    // Re-running with --agent --stream on the same catalog must also emit file events before summary and end in result.
    let (code, stdout, stderr) = run_necrofs(
        dir.path(),
        &[
            "--agent",
            "scan",
            "--source",
            img.to_str().unwrap(),
            "--catalog",
            cat.to_str().unwrap(),
            "--full",
            "--stream",
        ],
    );
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    let events = parse_ndjson(&stdout);
    check_stream_contract(&events, true);
}

#[test]
fn fat32_stream_scan_emits_live_ndjson_and_wal_catalog() {
    let dir = workdir("fat32");
    let img = dir.path().join("fat32.img");
    let cat = dir.path().join("fat32.sqlite");
    build_fat32_image(&img);

    let (code, stdout, stderr) = run_necrofs(
        dir.path(),
        &[
            "scan",
            "--source",
            img.to_str().unwrap(),
            "--catalog",
            cat.to_str().unwrap(),
            "--full",
            "--stream",
        ],
    );
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    let events = parse_ndjson(&stdout);
    check_stream_contract(&events, false);

    let db = Connection::open_with_flags(&cat, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let mode: String = db
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mode.to_ascii_lowercase(), "wal");
}

#[test]
fn wal_catalog_allows_concurrent_filter_and_dump_while_writer_is_open() {
    let dir = workdir("wal-concurrent");
    let img = dir.path().join("ext4.img");
    let cat = dir.path().join("live.sqlite");
    let dump_dir = dir.path().join("rescued");
    fs::write(&img, support::fixture("images/F1/deleted.img.zst")).unwrap();

    // First build a valid WAL-mode catalog so it contains real source digest and candidate rows.
    let (code, stdout, stderr) = run_necrofs(
        dir.path(),
        &[
            "scan",
            "--source",
            img.to_str().unwrap(),
            "--catalog",
            cat.to_str().unwrap(),
            "--full",
        ],
    );
    assert_eq!(code, 0, "{stdout}\n{stderr}");

    // Hold an active writer connection open in WAL mode with an uncommitted mark in progress
    // (after committing a scan_progress update into the `-wal` file without checkpointing).
    let writer = Connection::open(&cat).unwrap();
    writer
        .execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000;",
        )
        .unwrap();
    let mode: String = writer
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mode.to_ascii_lowercase(), "wal");
    // Write a committed WAL transaction so `-wal` and `-shm` sidecars stay active on disk.
    writer
        .execute(
            "UPDATE scan_progress SET scan_kind='streaming', complete=0",
            [],
        )
        .unwrap();
    let mut wal_path = cat.as_os_str().to_owned();
    wal_path.push("-wal");
    assert!(
        Path::new(&wal_path).exists(),
        "expected active -wal sidecar while writer is open"
    );

    // Concurrent `necrofs filter` must succeed while writer holds the DB open in WAL mode.
    let (code, stdout, stderr) = run_necrofs(
        dir.path(),
        &[
            "filter",
            "--source",
            img.to_str().unwrap(),
            "--catalog",
            cat.to_str().unwrap(),
        ],
    );
    assert_eq!(
        code, 0,
        "filter failed under active WAL writer:\n{stdout}\n{stderr}"
    );
    let filtered: Value = serde_json::from_str(&stdout).unwrap();
    let count = filtered["files"].as_array().unwrap().len();
    assert!(count > 0, "expected candidates from active WAL catalog");
    assert!(
        filtered["warnings"].as_array().unwrap().iter().any(|w| w
            .as_str()
            .is_some_and(|s| s.starts_with("SCAN_IN_PROGRESS"))),
        "expected SCAN_IN_PROGRESS warning when reading incomplete WAL catalog: {}",
        filtered["warnings"]
    );

    // Concurrent `necrofs dump --catalog` must also succeed while writer holds the DB open!
    let (code, stdout, stderr) = run_necrofs(
        dir.path(),
        &[
            "dump",
            "--source",
            img.to_str().unwrap(),
            "--catalog",
            cat.to_str().unwrap(),
            "--target",
            dump_dir.to_str().unwrap(),
        ],
    );
    assert_eq!(
        code, 0,
        "dump failed under active WAL writer:\n{stdout}\n{stderr}"
    );
    assert!(dump_dir.join("manifest.json").exists());
}
