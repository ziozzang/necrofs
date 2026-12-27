//! End-to-end tests of the real `necrofs` binary on synthetic NTFS disk images.
//!
//! No `mkntfs`, `mount`, `losetup`, `sudo`, or real block devices are used. Every image is built
//! in memory by `tests/common/ntfs.rs` and verified unchanged by SHA-256 before and after.

#[path = "common/ntfs.rs"]
mod ntfs;

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

fn workdir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("ntfs-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn file_sha256(path: &Path) -> String {
    sha256(&fs::read(path).unwrap())
}

fn run(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_necrofs"))
        .env("PATH", "")
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn run_json(args: &[&str]) -> Value {
    let (code, stdout, stderr) = run(args);
    assert_eq!(code, 0, "args={args:?}\nstdout={stdout}\nstderr={stderr}");
    serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("bad JSON for {args:?}: {e}\nstdout={stdout}"))
}

fn run_readonly_image(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    let mut perms = fs::metadata(path).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(path, perms).unwrap();
}

#[test]
fn ntfs_mbr_disk_is_listed_inspected_scanned_timelined_filtered_and_dumped() {
    let dir = workdir("mbr");
    let mut b = ntfs::NtfsBuilder::new("WINLAB");
    let lab = b.add_dir(5, 5, "Lab");
    let live_doc = b.add_resident_file(lab, "notes.txt", b"live resident notes");
    let _ = live_doc;
    let live_comp_plain = b"compressed live ntfs data block!\n".repeat(300);
    b.add_compressed_file(lab, "archive.txt", &live_comp_plain);
    let ads_body = b"https://example.org/data";
    b.add_file_with_ads(
        lab,
        "dataset.csv",
        b"a,b\n1,2\n",
        "Zone.Identifier",
        ads_body,
    );
    b.add_efs_file(lab, "locked.efs", b"ciphertext");

    // Deleted resident file with ADS and $UsnJrnl deletion timestamp.
    let del_res = b"deleted resident payload inside MFT";
    let del_ads = b"deleted stream bytes";
    b.add_deleted_resident(
        lab,
        "memo.txt",
        del_res,
        Some(("tag", del_ads)),
        Some(1_781_526_000),
    );

    // Deleted non-resident file corroborated by $UsnJrnl:$J (clusters free).
    let del_nr = ntfs::pattern(6000, 9);
    let lcn_nr = b.alloc_clusters(2);
    b.write_cluster(lcn_nr, &del_nr[..4096]);
    b.write_cluster(lcn_nr + 1, &del_nr[4096..]);
    b.mark_range(lcn_nr, 2, false);
    b.add_deleted_non_resident(
        lab,
        "results.bin",
        del_nr.len() as u64,
        &[(2, Some(lcn_nr))],
        490,
        Some(1_781_526_100),
        false,
    );

    // Deleted non-resident file partially overwritten by a live file -> PARTIAL.
    let live_bytes = ntfs::pattern(4096, 17);
    let (_live_rec, live_allocs) = b.add_non_resident_file(lab, "current.bin", &live_bytes, 1);
    let reused_lcn = live_allocs[0].0;
    let survived_lcn = b.alloc_clusters(1);
    let survived_bytes = ntfs::pattern(4096, 18);
    b.write_cluster(survived_lcn, &survived_bytes);
    b.mark_range(survived_lcn, 1, false);
    b.add_deleted_non_resident(
        lab,
        "damaged.bin",
        8192,
        &[(1, Some(survived_lcn)), (1, Some(reused_lcn))],
        490,
        Some(1_781_526_200),
        true,
    );

    // Wrap NTFS partition inside an MBR disk image.
    let disk_bytes = ntfs::wrap_mbr(&b.finish());
    let img = dir.join("win.img");
    run_readonly_image(&img, &disk_bytes);
    let before_hash = file_sha256(&img);
    let img_s = img.to_str().unwrap();

    // 1. devices --source lists partition 1 as readable "ntfs".
    let regions = run_json(&["devices", "--source", img_s]);
    let first = &regions["regions"][0];
    assert_eq!(first["fs"], "ntfs", "{regions}");
    assert_eq!(first["readable"], true, "{regions}");

    // 2. inspect --live-tree reads live files, compressed files, ADS, and flags EFS.
    let inspect = run_json(&[
        "inspect",
        "--source",
        img_s,
        "--partition",
        "1",
        "--live-tree",
        "--json",
    ]);
    assert_eq!(inspect["filesystem"], "ntfs", "{inspect}");
    assert_eq!(inspect["label"], "WINLAB");
    let tree = inspect["live_tree"].as_array().unwrap();
    let find_live = |p: &str| {
        tree.iter()
            .find(|e| e["path"] == p)
            .unwrap_or_else(|| panic!("missing {p} in {tree:?}"))
    };
    assert_eq!(
        find_live("/Lab/notes.txt")["sha256"],
        sha256(b"live resident notes")
    );
    assert_eq!(
        find_live("/Lab/archive.txt")["sha256"],
        sha256(&live_comp_plain)
    );
    assert_eq!(
        find_live("/Lab/dataset.csv:Zone.Identifier")["sha256"],
        sha256(ads_body)
    );
    assert_eq!(find_live("/Lab/locked.efs")["problem"], "EFS_ENCRYPTED");

    // 3. journal reports $LogFile and $UsnJrnl:$J metadata.
    let journal = run_json(&["journal", "--source", img_s, "--partition", "1", "--json"]);
    assert_eq!(journal["filesystem"], "ntfs");
    assert_eq!(journal["logfile"]["readable"], true);
    assert_eq!(journal["usn_journal"]["delete_records"], 3);

    // 4. timeline emits chronological USN-corroborated deletions.
    let timeline = run_json(&["timeline", "--source", img_s, "--partition", "1"]);
    let events = timeline.as_array().unwrap();
    assert!(events.len() >= 3, "{timeline}");
    assert_eq!(events[0]["path"], "/Lab/memo.txt");

    // 5. plan names ntfs and keeps timeline step.
    let plan = run_json(&[
        "plan",
        "--source",
        img_s,
        "--partition",
        "1",
        "--target",
        dir.join("plan-out").to_str().unwrap(),
    ]);
    assert_eq!(plan["filesystem"], "ntfs");
    assert!(
        plan["steps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["id"] == "timeline"),
        "{plan}"
    );

    // 6. scan --quick (no catalog written) and scan --full (writes catalog).
    let catalog = dir.join("ntfs.sqlite");
    let cat_s = catalog.to_str().unwrap();
    let quick = run_json(&[
        "scan",
        "--quick",
        "--source",
        img_s,
        "--partition",
        "1",
        "--catalog",
        cat_s,
        "--json",
    ]);
    assert_eq!(quick["filesystem"], "ntfs");
    assert_eq!(quick["candidates"], 10, "{quick}");
    assert_eq!(quick["live_files"]["count"], 6, "{quick}");
    assert_eq!(quick["deleted_files"]["count"], 4, "{quick}");
    assert!(!catalog.exists());

    let full = run_json(&[
        "scan",
        "--full",
        "--source",
        img_s,
        "--partition",
        "1",
        "--catalog",
        cat_s,
        "--json",
    ]);
    assert_eq!(full["filesystem"], "ntfs");
    assert_eq!(full["verified"], 0);
    // 1 damaged deleted file (/Lab/damaged.bin) + 1 EFS-encrypted live file (/Lab/locked.efs).
    assert_eq!(full["partial"], 2);
    assert!(catalog.exists());

    // 7. filter engine:mft lists all 4 deleted streams.
    let filtered = run_json(&[
        "filter",
        "--source",
        img_s,
        "--partition",
        "1",
        "--catalog",
        cat_s,
        "--filter",
        "engine:mft",
    ]);
    assert_eq!(filtered["files"].as_array().unwrap().len(), 4, "{filtered}");

    // 8. dump recovers all 4 deleted streams to files_partial/ with exact SHA-256 hashes.
    let out_dir = dir.join("recovered");
    let manifest = run_json(&[
        "dump",
        "--source",
        img_s,
        "--partition",
        "1",
        "--catalog",
        cat_s,
        "--target",
        out_dir.to_str().unwrap(),
        "--json",
    ]);
    let files = manifest["files"].as_array().unwrap();
    let deleted: Vec<_> = files.iter().filter(|f| f["kind"] == "DELETED").collect();
    let live: Vec<_> = files.iter().filter(|f| f["kind"] == "LIVE").collect();
    assert_eq!(deleted.len(), 4, "{manifest}");
    assert_eq!(live.len(), 6, "{manifest}");
    assert_eq!(files.len(), 10, "{manifest}");
    let find_out = |p: &str| {
        files
            .iter()
            .find(|f| f["path"] == p)
            .unwrap_or_else(|| panic!("missing {p} in {manifest}"))
    };
    let check_file = |p: &str, expected: &[u8]| {
        let row = find_out(p);
        let rel = row["output"].as_str().unwrap();
        assert_eq!(file_sha256(&out_dir.join(rel)), sha256(expected), "{p}");
    };
    check_file("/Lab/memo.txt", del_res);
    assert_eq!(find_out("/Lab/memo.txt")["confidence"], "MFT_RESIDENT");
    check_file("/Lab/memo.txt:tag", del_ads);
    check_file("/Lab/results.bin", &del_nr);
    assert_eq!(find_out("/Lab/results.bin")["confidence"], "RECORDED_RUN");
    let mut partial_expected = survived_bytes;
    partial_expected.extend_from_slice(&vec![0u8; 4096]);
    check_file("/Lab/damaged.bin", &partial_expected);
    assert_eq!(find_out("/Lab/damaged.bin")["status"], "PARTIAL");

    // 9. Source image is completely untouched.
    assert_eq!(file_sha256(&img), before_hash);
}

#[test]
fn backup_boot_sector_and_bitlocker_work_through_cli() {
    let dir = workdir("special");
    let mut b = ntfs::NtfsBuilder::new("TAILBOOT");
    b.add_resident_file(5, "kept.txt", b"backup boot works");
    let mut raw = b.finish();
    raw[0..512].fill(0xAA);
    let backup_img = dir.join("backup.img");
    run_readonly_image(&backup_img, &raw);

    let inspect = run_json(&[
        "inspect",
        "--source",
        backup_img.to_str().unwrap(),
        "--live-tree",
        "--json",
    ]);
    assert_eq!(inspect["boot_source"], "backup");
    assert_eq!(inspect["filesystem"], "ntfs");
    assert_eq!(
        inspect["live_tree"][0]["sha256"],
        sha256(b"backup boot works")
    );

    let bl_img = dir.join("bitlocker.img");
    run_readonly_image(&bl_img, &ntfs::bitlocker_image());
    let (code, stdout, stderr) = run(&["inspect", "--source", bl_img.to_str().unwrap(), "--json"]);
    assert_ne!(code, 0, "BitLocker inspect must refuse honestly");
    assert!(
        stdout.contains("encrypted") || stderr.contains("encrypted"),
        "stdout={stdout}\nstderr={stderr}"
    );
}

#[test]
fn ntfs_gpt_partition_is_detected_and_inspected() {
    let dir = workdir("gpt");
    let mut b = ntfs::NtfsBuilder::new("GPTWIN");
    b.add_resident_file(5, "hello.txt", b"gpt ntfs bytes");
    let raw = b.finish();
    let gpt = ntfs::wrap_gpt(&raw);
    let img = dir.join("gpt.img");
    run_readonly_image(&img, &gpt);
    let img_s = img.to_str().unwrap();

    let regions = run_json(&["devices", "--source", img_s]);
    let first = &regions["regions"][0];
    assert_eq!(first["origin"], "gpt", "{regions}");
    assert_eq!(first["fs"], "ntfs", "{regions}");
    assert_eq!(first["readable"], true, "{regions}");

    let inspect = run_json(&[
        "inspect",
        "--source",
        img_s,
        "--partition",
        "1",
        "--live-tree",
        "--json",
    ]);
    assert_eq!(inspect["label"], "GPTWIN");
    assert_eq!(inspect["live_tree"][0]["sha256"], sha256(b"gpt ntfs bytes"));
}
