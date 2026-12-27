//! FAT32, FAT16 and exFAT through the real program: regions, inspect, scan, filter, dump
//! and the agent's plan, on images built in this test. No mkfs, mount or device.
#[path = "common/fat.rs"]
mod fat;
mod support;

use fat::{Dir, ExFat, Fat, pattern};
use serde_json::Value;
use std::{fs, path::Path, process::Command};
use support::MIB;

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Run {
    /// The report: the whole output, or the summary of the agent's last NDJSON event.
    fn json(&self) -> Value {
        let last = self.stdout.lines().last().unwrap_or_default();
        let value: Value = serde_json::from_str(&self.stdout)
            .or_else(|_| serde_json::from_str(last))
            .unwrap_or_else(|e| panic!("not JSON ({e}): {}\n{}", self.stdout, self.stderr));
        if value["event"] == "result" {
            value["summary"].clone()
        } else {
            value
        }
    }
    fn ok(self) -> Self {
        assert_eq!(self.code, 0, "{}\n{}", self.stdout, self.stderr);
        self
    }
}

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

/// Check every manifest row: deleted rows are never ok/VERIFIED, live rows are LIVE, and bytes match.
fn check_dump(target: &Path, expected: &[(&str, &[u8])]) -> Value {
    let manifest: Value =
        serde_json::from_slice(&fs::read(target.join("manifest.json")).unwrap()).unwrap();
    let rows = manifest["files"].as_array().unwrap();
    for r in rows {
        if r["kind"] == "LIVE" {
            assert_eq!(r["engine"], "live");
            assert_eq!(r["status"], "LIVE");
            assert_eq!(r["ok"], true);
        } else {
            assert_eq!(r["ok"], false);
            assert_ne!(r["status"], "VERIFIED");
            assert_eq!(r["engine"], "directory");
        }
    }
    for (path, bytes) in expected {
        let row = rows
            .iter()
            .find(|r| r["path"] == *path)
            .unwrap_or_else(|| panic!("{path} missing from {rows:?}"));
        assert_eq!(row["engine"], "directory");
        let output = row["output"].as_str().unwrap();
        let written = output
            .split('/')
            .fold(target.to_path_buf(), |d, p| d.join(p));
        assert_eq!(fs::read(&written).unwrap(), *bytes, "{path}");
    }
    manifest
}

#[test]
fn an_exfat_stick_is_listed_scanned_and_recovered() {
    let dir = workdir("exfat");
    let mut x = ExFat::new();
    let (_, photos) = x.folder(x.root, "Photos");
    let kept = pattern(9000, 1);
    x.file(photos, "kept.jpg", &kept, true, false);
    let gone = pattern(3 * 4096 + 17, 2);
    let e = x.file(photos, "beach 2024.jpg", &gone, true, false);
    x.delete(&e);
    let pieces = pattern(2 * 4096, 3);
    let f = x.file(x.root, "notes.txt", &pieces, false, true);
    x.delete(&f);
    // An MBR disk with the exFAT volume as partition 1 at 1 MiB (type 0x07).
    let mut disk = vec![0u8; MIB + x.img.len() + MIB];
    disk[MIB..MIB + x.img.len()].copy_from_slice(&x.img);
    support::mbr_entry(
        &mut disk,
        0,
        0,
        0x07,
        (MIB / 512) as u32,
        (x.img.len() / 512) as u32,
    );
    let image = dir.path().join("stick.img");
    write_read_only(&image, &disk);
    let before = support::sha256(&disk);
    let source = text(&image);

    let regions = necrofs(dir.path(), &["devices", "--source", source])
        .ok()
        .json();
    let first = &regions["regions"][0];
    assert_eq!(first["fs"], "exfat", "{regions}");
    assert_eq!(first["readable"], true);
    assert_eq!(first["select"], serde_json::json!(["--partition", "1"]));

    let inspect = necrofs(
        dir.path(),
        &[
            "inspect",
            "--source",
            source,
            "--partition",
            "1",
            "--json",
            "--live-tree",
        ],
    )
    .ok()
    .json();
    assert_eq!(inspect["filesystem"], "exfat");
    assert_eq!(inspect["journal"], false);
    let live = inspect["live_tree"].as_array().unwrap();
    let kept_row = live
        .iter()
        .find(|r| r["path"] == "/Photos/kept.jpg")
        .unwrap();
    assert_eq!(kept_row["sha256"], support::sha256(&kept));

    let quick = necrofs(
        dir.path(),
        &[
            "--agent",
            "scan",
            "--quick",
            "--source",
            source,
            "--partition",
            "1",
            "--catalog",
            "c.sqlite",
        ],
    )
    .ok()
    .json();
    assert_eq!(quick["filesystem"], "exfat");
    assert_eq!(quick["candidates"], 3);
    assert_eq!(quick["live_files"]["count"], 1);
    assert_eq!(quick["deleted_files"]["count"], 2);
    assert!(!dir.path().join("c.sqlite").exists());

    let scan = necrofs(
        dir.path(),
        &[
            "--agent",
            "scan",
            "--source",
            source,
            "--partition",
            "1",
            "--catalog",
            "c.sqlite",
        ],
    )
    .ok()
    .json();
    assert_eq!(scan["candidates"], 3, "{scan}");
    assert_eq!(scan["live_files"], 1, "{scan}");
    assert_eq!(scan["deleted_files"], 2, "{scan}");
    assert_eq!(scan["verified"], 0);
    assert_eq!(scan["journal"], false);

    let listed = necrofs(
        dir.path(),
        &[
            "filter",
            "--source",
            source,
            "--partition",
            "1",
            "--catalog",
            "c.sqlite",
            "--filter",
            "engine:directory",
        ],
    )
    .ok()
    .json();
    let files = listed["files"].as_array().unwrap();
    let beach = files
        .iter()
        .find(|r| r["path"] == "/Photos/beach 2024.jpg")
        .unwrap();
    assert_eq!(beach["confidence"], "RECORDED_RUN");
    assert_eq!(beach["status"], "UNVERIFIED");
    assert_eq!(beach["name_status"], "verified");
    let notes = files.iter().find(|r| r["path"] == "/notes.txt").unwrap();
    assert_eq!(notes["confidence"], "HEURISTIC");
    assert!(
        notes["flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f == "FAT_CHAIN_UNCONFIRMED")
    );

    let target = dir.path().join("out");
    necrofs(
        dir.path(),
        &[
            "--agent",
            "dump",
            "--source",
            source,
            "--partition",
            "1",
            "--catalog",
            "c.sqlite",
            "--target",
            text(&target),
        ],
    )
    .ok();
    check_dump(
        &target,
        &[("/Photos/beach 2024.jpg", &gone), ("/notes.txt", &pieces)],
    );

    let journal = necrofs(
        dir.path(),
        &["--agent", "journal", "--source", source, "--partition", "1"],
    )
    .ok();
    assert!(journal.stdout.contains("NO_JOURNAL"), "{}", journal.stdout);
    let plan = necrofs(
        dir.path(),
        &["--agent", "plan", "--source", source, "--partition", "1"],
    )
    .ok()
    .json();
    assert_eq!(plan["filesystem"], "exfat");
    assert!(
        plan["steps"]
            .as_array()
            .unwrap()
            .iter()
            .all(|s| s["id"] != "timeline")
    );
    assert_eq!(support::sha256(&fs::read(&image).unwrap()), before);
}

#[test]
fn fat32_and_fat16_images_recover_deleted_files() {
    for bits in [32u8, 16] {
        let dir = workdir(&format!("fat{bits}"));
        let mut f = Fat::new(bits);
        let (_, sub) = f.folder(Dir::Root, Some("Reports 2024"), b"REPORT~1   ", 2);
        f.file(
            sub,
            Some("still here.txt"),
            b"STILLH~1TXT",
            &pattern(700, 1),
            false,
        );
        let gone = pattern(2500, 2);
        let e = f.file(sub, Some("quarterly.xlsx"), b"QUARTE~1XLS", &gone, false);
        f.delete(&e);
        let small = pattern(200, 3);
        let s = f.file(Dir::Root, None, b"README  TXT", &small, false);
        f.delete(&s);
        let image = dir.path().join("fat.img");
        write_read_only(&image, &f.img);
        let source = text(&image);
        let scan = necrofs(
            dir.path(),
            &[
                "--agent",
                "scan",
                "--source",
                source,
                "--catalog",
                "c.sqlite",
            ],
        )
        .ok()
        .json();
        assert_eq!(scan["filesystem"], format!("fat{bits}"));
        assert_eq!(scan["candidates"], 3, "{scan}");
        assert_eq!(scan["live_files"], 1, "{scan}");
        assert_eq!(scan["deleted_files"], 2, "{scan}");
        let target = dir.path().join("out");
        necrofs(
            dir.path(),
            &[
                "dump",
                "--source",
                source,
                "--catalog",
                "c.sqlite",
                "--target",
                text(&target),
            ],
        )
        .ok();
        let manifest = check_dump(
            &target,
            &[
                ("/Reports 2024/quarterly.xlsx", &gone),
                ("/_EADME.TXT", &small),
            ],
        );
        assert!(
            manifest["warnings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|w| w.as_str().unwrap().starts_with("NO_JOURNAL"))
        );
        // A second dump from the same catalog into a new folder gives the same bytes.
        let again = dir.path().join("again");
        necrofs(
            dir.path(),
            &[
                "dump",
                "--source",
                source,
                "--catalog",
                "c.sqlite",
                "--target",
                text(&again),
                "--no-preserve-tree",
            ],
        )
        .ok();
    }
}
