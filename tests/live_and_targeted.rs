//! End-to-end tests for unified live + deleted scan/extraction, `--filter kind:*`,
//! and fast targeted `--only` scan & direct extraction across all 5 filesystem families.
//!
//! Uses only synthetic images built in memory (`tests/common/*`). Never touches `/dev`,
//! `mount`, `losetup`, `mkfs`, `hdiutil`, or `sudo`.

#[path = "common/ext.rs"]
mod ext_fx;
#[path = "common/fat.rs"]
mod fat_fx;
#[path = "common/mac.rs"]
mod mac_fx;
#[path = "common/ntfs.rs"]
mod ntfs_fx;

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{fs, path::Path, process::Command};

fn run(dir: &Path, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_necrofs"))
        .current_dir(dir)
        .env("PATH", "")
        .env("NECROFS_NO_UPDATE_CHECK", "1")
        .args(args)
        .output()
        .expect("run necrofs");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn run_json(dir: &Path, args: &[&str]) -> Value {
    let (code, stdout, stderr) = run(dir, args);
    assert_eq!(code, 0, "args={args:?}\nstdout={stdout}\nstderr={stderr}");
    serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("invalid JSON for {args:?}: {e}\nstdout={stdout}"))
}

fn sha256_bytes(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn sha256_file(path: &Path) -> String {
    sha256_bytes(&fs::read(path).expect("read file"))
}

fn assert_targeted_meta(val: &Value, pattern: &str) {
    assert_eq!(val["scan_kind"], "targeted", "{val}");
    assert!(val["source_sha256"].is_null(), "{val}");
    assert!(
        val["only"]
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v == pattern)),
        "{val}"
    );
    let skipped = val["not_examined"].as_array().expect("not_examined array");
    assert!(
        skipped.iter().any(|v| v == "source_hash"),
        "expected source_hash in not_examined: {val}"
    );
    assert!(
        skipped.iter().any(|v| v == "free_block_sweep"),
        "expected free_block_sweep in not_examined: {val}"
    );
}

fn assert_no_match(dir: &Path, img: &str) {
    let val = run_json(
        dir,
        &[
            "scan",
            "--only",
            "definitely-missing-999.xyz",
            "--source",
            img,
            "--json",
        ],
    );
    assert_targeted_meta(&val, "definitely-missing-999.xyz");
    assert_eq!(val["candidates"], 0, "{val}");
    assert!(
        val["warnings"].as_array().is_some_and(|w| {
            w.iter().any(|s| {
                s.as_str()
                    .is_some_and(|t| t.starts_with("TARGETED_NO_MATCH"))
            })
        }),
        "expected TARGETED_NO_MATCH warning: {val}"
    );
    assert!(
        !dir.join("necrofs_catalog.sqlite").exists(),
        "targeted scan without --catalog must not create default catalog"
    );
}

fn find_row<'a>(files: &'a [Value], path_suffix: &str, kind: &str) -> &'a Value {
    files
        .iter()
        .find(|r| r["kind"] == kind && r["path"].as_str().is_some_and(|p| p.ends_with(path_suffix)))
        .unwrap_or_else(|| panic!("missing {kind} {path_suffix} in {files:?}"))
}

#[test]
fn ext4_unified_live_and_deleted_plus_targeted_only() {
    let dir = tempfile::tempdir().unwrap();
    let fix = ext_fx::build_ext4_image(true);
    let img_path = dir.path().join("ext4.img");
    fs::write(&img_path, &fix.bytes).unwrap();
    let before = sha256_file(&img_path);
    let img = img_path.to_str().unwrap();

    // Full scan lists live + deleted together with split counts.
    let cat = dir.path().join("ext4.sqlite");
    let full = run_json(
        dir.path(),
        &[
            "scan",
            "--full",
            "--source",
            img,
            "--catalog",
            cat.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(full["live_files"].as_u64().unwrap() >= 1, "{full}");
    assert!(full["deleted_files"].as_u64().unwrap() >= 2, "{full}");

    // Filter kind:live and kind:deleted (and aliases state:live / engine:live / status:LIVE).
    let live_only = run_json(
        dir.path(),
        &[
            "filter",
            "--source",
            img,
            "--catalog",
            cat.to_str().unwrap(),
            "--filter",
            "kind:live",
        ],
    );
    let live_rows = live_only["files"].as_array().unwrap();
    let live_row = find_row(live_rows, "/live.txt", "LIVE");
    assert_eq!(live_row["status"], "LIVE");
    assert_eq!(live_row["engine"], "live");
    assert_eq!(live_row["free_block_ratio"], 0.0);
    assert!(live_row["deleted_at"].is_null());

    let state_alias = run_json(
        dir.path(),
        &[
            "filter",
            "--source",
            img,
            "--catalog",
            cat.to_str().unwrap(),
            "--filter",
            "state:live",
            "--filter",
            "engine:live",
            "--filter",
            "status:LIVE",
        ],
    );
    assert_eq!(
        state_alias["files"].as_array().unwrap().len(),
        live_rows.len()
    );

    let del_only = run_json(
        dir.path(),
        &[
            "filter",
            "--source",
            img,
            "--catalog",
            cat.to_str().unwrap(),
            "--filter",
            "kind:deleted",
        ],
    );
    assert!(
        del_only["files"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["kind"] == "DELETED")
    );

    // Full dump extracts both live and deleted files byte-for-byte intact.
    let dump_dir = dir.path().join("ext4-dump");
    let manifest = run_json(
        dir.path(),
        &[
            "dump",
            "--source",
            img,
            "--catalog",
            cat.to_str().unwrap(),
            "--target",
            dump_dir.to_str().unwrap(),
            "--json",
        ],
    );
    let mrows = manifest["files"].as_array().unwrap();
    let dl = find_row(mrows, "/live.txt", "LIVE");
    assert_eq!(dl["ok"], true);
    assert!(dl["output"].as_str().unwrap().starts_with("files/"));
    assert_eq!(
        sha256_file(&dump_dir.join(dl["output"].as_str().unwrap())),
        sha256_bytes(&fix.live_data)
    );
    let ds = find_row(mrows, "/secret.txt", "DELETED");
    assert_eq!(
        sha256_file(&dump_dir.join(ds["output"].as_str().unwrap())),
        sha256_bytes(&fix.secret_data)
    );

    // Targeted scan & direct dump without --catalog.
    let tdir = tempfile::tempdir().unwrap();
    let tscan = run_json(
        tdir.path(),
        &["scan", "--only", "/live.txt", "--source", img, "--json"],
    );
    assert_targeted_meta(&tscan, "/live.txt");
    assert_eq!(tscan["live_files"], 1);
    assert_eq!(tscan["deleted_files"], 0);
    assert!(!tdir.path().join("necrofs_catalog.sqlite").exists());

    // Text output tags rows [LIVE] / [DELETED].
    let (code, text, err) = run(tdir.path(), &["scan", "--only", "*.txt", "--source", img]);
    assert_eq!(code, 0, "{err}");
    assert!(text.contains("[LIVE]"), "{text}");
    assert!(text.contains("[DELETED]"), "{text}");

    let tdump = tdir.path().join("single-out");
    let tdmanifest = run_json(
        tdir.path(),
        &[
            "dump",
            "--only",
            "secret.txt",
            "--source",
            img,
            "--target",
            tdump.to_str().unwrap(),
            "--json",
        ],
    );
    assert_targeted_meta(&tdmanifest, "secret.txt");
    assert!(!tdir.path().join("necrofs_catalog.sqlite").exists());
    let srow = find_row(
        tdmanifest["files"].as_array().unwrap(),
        "/secret.txt",
        "DELETED",
    );
    assert_eq!(
        sha256_file(&tdump.join(srow["output"].as_str().unwrap())),
        sha256_bytes(&fix.secret_data)
    );

    // Plan with --only omits catalog and uses targeted steps.
    let plan = run_json(
        tdir.path(),
        &[
            "plan",
            "--source",
            img,
            "--only",
            "/live.txt",
            "--target",
            tdir.path().join("planned").to_str().unwrap(),
        ],
    );
    assert!(
        plan["steps"].as_array().unwrap().iter().any(|s| {
            s["id"] == "dump" && s["argv"].as_array().unwrap().iter().any(|a| a == "--only")
        }),
        "{plan}"
    );

    assert_no_match(tdir.path(), img);
    assert_eq!(sha256_file(&img_path), before);
}

#[test]
fn fat32_and_exfat_unified_live_and_deleted_plus_targeted_only() {
    let dir = tempfile::tempdir().unwrap();
    // FAT32
    let mut f = fat_fx::Fat::new(32);
    let (_, sub) = f.folder(fat_fx::Dir::Root, Some("Work"), b"WORK       ", 2);
    let live_bytes = fat_fx::pattern(3000, 11);
    f.file(sub, Some("alive.txt"), b"ALIVE   TXT", &live_bytes, false);
    let del_bytes = fat_fx::pattern(2100, 12);
    let de = f.file(sub, Some("gone.txt"), b"GONE    TXT", &del_bytes, false);
    f.delete(&de);
    let fat_path = dir.path().join("fat32.img");
    fs::write(&fat_path, &f.img).unwrap();
    let fat_before = sha256_file(&fat_path);
    let fat_img = fat_path.to_str().unwrap();

    let scan = run_json(
        dir.path(),
        &["scan", "--only", "*.txt", "--source", fat_img, "--json"],
    );
    assert_targeted_meta(&scan, "*.txt");
    assert_eq!(scan["live_files"], 1, "{scan}");
    assert_eq!(scan["deleted_files"], 1, "{scan}");
    let out_fat = dir.path().join("fat-out");
    let mfat = run_json(
        dir.path(),
        &[
            "dump",
            "--only",
            "*.txt",
            "--source",
            fat_img,
            "--target",
            out_fat.to_str().unwrap(),
            "--json",
        ],
    );
    assert_targeted_meta(&mfat, "*.txt");
    let frows = mfat["files"].as_array().unwrap();
    let flive = find_row(frows, "/Work/alive.txt", "LIVE");
    assert_eq!(flive["status"], "LIVE");
    assert_eq!(flive["engine"], "live");
    assert_eq!(flive["ok"], true);
    assert_eq!(
        sha256_file(&out_fat.join(flive["output"].as_str().unwrap())),
        sha256_bytes(&live_bytes)
    );
    let fdel = find_row(frows, "/Work/gone.txt", "DELETED");
    assert_eq!(
        sha256_file(&out_fat.join(fdel["output"].as_str().unwrap())),
        sha256_bytes(&del_bytes)
    );
    assert_no_match(dir.path(), fat_img);
    assert_eq!(sha256_file(&fat_path), fat_before);

    // exFAT
    let mut x = fat_fx::ExFat::new();
    let (_, docs) = x.folder(x.root, "Docs");
    let xlive = fat_fx::pattern(5000, 21);
    x.file(docs, "current.docx", &xlive, true, false);
    let xdel = fat_fx::pattern(4500, 22);
    let xe = x.file(docs, "old.docx", &xdel, true, false);
    x.delete(&xe);
    let exfat_path = dir.path().join("exfat.img");
    fs::write(&exfat_path, &x.img).unwrap();
    let exfat_before = sha256_file(&exfat_path);
    let exfat_img = exfat_path.to_str().unwrap();

    let out_ex = dir.path().join("exfat-out");
    let mex = run_json(
        dir.path(),
        &[
            "dump",
            "--only",
            "*.docx",
            "--source",
            exfat_img,
            "--target",
            out_ex.to_str().unwrap(),
            "--json",
        ],
    );
    assert_targeted_meta(&mex, "*.docx");
    let xrows = mex["files"].as_array().unwrap();
    let xl = find_row(xrows, "/Docs/current.docx", "LIVE");
    assert_eq!(xl["status"], "LIVE");
    assert_eq!(
        sha256_file(&out_ex.join(xl["output"].as_str().unwrap())),
        sha256_bytes(&xlive)
    );
    let xd = find_row(xrows, "/Docs/old.docx", "DELETED");
    assert_eq!(
        sha256_file(&out_ex.join(xd["output"].as_str().unwrap())),
        sha256_bytes(&xdel)
    );
    assert_eq!(sha256_file(&exfat_path), exfat_before);
}

#[test]
fn hfs_plus_and_apfs_unified_live_deleted_decmpfs_and_hangul_targeted() {
    let dir = tempfile::tempdir().unwrap();

    // HFS+
    let hfix = mac_fx::build_hfs_image(false, true, false, false);
    let hpath = dir.path().join("hfs.img");
    fs::write(&hpath, &hfix.bytes).unwrap();
    let hbefore = sha256_file(&hpath);
    let himg = hpath.to_str().unwrap();

    // Unified targeted extract of live file + Hangul NFC pattern matching NFD on disk.
    let hout = dir.path().join("hfs-out");
    let hman = run_json(
        dir.path(),
        &[
            "dump",
            "--only",
            "/docs/frag.bin",
            "--only",
            "보고서.txt",
            "--source",
            himg,
            "--target",
            hout.to_str().unwrap(),
            "--json",
        ],
    );
    assert_targeted_meta(&hman, "보고서.txt");
    let hrows = hman["files"].as_array().unwrap();
    let hlive = find_row(hrows, "/docs/frag.bin", "LIVE");
    assert_eq!(hlive["status"], "LIVE");
    assert_eq!(hlive["engine"], "live");
    assert_eq!(hlive["ok"], true);
    assert_eq!(
        sha256_file(&hout.join(hlive["output"].as_str().unwrap())),
        sha256_bytes(&hfix.frag_data)
    );
    let hdel = hrows
        .iter()
        .find(|r| r["kind"] == "DELETED")
        .unwrap_or_else(|| panic!("missing Hangul deleted file: {hrows:?}"));
    assert_eq!(
        sha256_file(&hout.join(hdel["output"].as_str().unwrap())),
        sha256_bytes(&hfix.hangul_deleted_data)
    );
    assert_no_match(dir.path(), himg);
    assert_eq!(sha256_file(&hpath), hbefore);

    // APFS (including live decmpfs file and Hangul NFC/NFD snapshot file)
    let afix = mac_fx::build_apfs_image(false);
    let apath = dir.path().join("apfs.img");
    fs::write(&apath, &afix.bytes).unwrap();
    let abefore = sha256_file(&apath);
    let aimg = apath.to_str().unwrap();

    let aout = dir.path().join("apfs-out");
    let aman = run_json(
        dir.path(),
        &[
            "dump",
            "--only",
            "/live.txt",
            "--only",
            "zlib_inline.txt",
            "--only",
            "사진.txt",
            "--source",
            aimg,
            "--target",
            aout.to_str().unwrap(),
            "--json",
        ],
    );
    assert_targeted_meta(&aman, "zlib_inline.txt");
    let arows = aman["files"].as_array().unwrap();
    let alive = find_row(arows, "/live.txt", "LIVE");
    assert_eq!(alive["status"], "LIVE");
    assert_eq!(alive["engine"], "live");
    assert_eq!(alive["ok"], true);
    assert_eq!(
        sha256_file(&aout.join(alive["output"].as_str().unwrap())),
        sha256_bytes(&afix.live_data)
    );
    let az = find_row(arows, "/zlib_inline.txt", "DELETED");
    assert_eq!(az["status"], "VERIFIED");
    assert_eq!(az["engine"], "snapshot");
    assert_eq!(az["ok"], true);
    assert_eq!(
        sha256_file(&aout.join(az["output"].as_str().unwrap())),
        sha256_bytes(&afix.zlib_inline_data)
    );
    let ap = find_row(arows, "/사진.txt", "DELETED");
    assert_eq!(
        sha256_file(&aout.join(ap["output"].as_str().unwrap())),
        sha256_bytes(&afix.hangul_snap_data)
    );
    assert_no_match(dir.path(), aimg);
    assert_eq!(sha256_file(&apath), abefore);
}

#[test]
fn ntfs_unified_live_lznt1_ads_and_targeted_only() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = ntfs_fx::NtfsBuilder::new("LIVEWIN");
    let lab = b.add_dir(5, 5, "Lab");
    let comp_plain = b"ntfs live lznt1 compressed content!\n".repeat(250);
    b.add_compressed_file(lab, "archive.txt", &comp_plain);
    let ads_body = b"https://example.org/file";
    b.add_file_with_ads(
        lab,
        "sheet.csv",
        b"col1,col2\n1,2\n",
        "Zone.Identifier",
        ads_body,
    );
    let del_res = b"deleted ntfs resident payload";
    b.add_deleted_resident(lab, "memo.txt", del_res, None, Some(1_781_526_000));
    let npath = dir.path().join("ntfs.img");
    fs::write(&npath, b.finish()).unwrap();
    let nbefore = sha256_file(&npath);
    let nimg = npath.to_str().unwrap();

    let nout = dir.path().join("ntfs-out");
    let nman = run_json(
        dir.path(),
        &[
            "dump",
            "--only",
            "archive.txt",
            "--only",
            "*:Zone.Identifier",
            "--only",
            "memo.txt",
            "--source",
            nimg,
            "--target",
            nout.to_str().unwrap(),
            "--json",
        ],
    );
    assert_targeted_meta(&nman, "archive.txt");
    let nrows = nman["files"].as_array().unwrap();
    let nc = find_row(nrows, "/Lab/archive.txt", "LIVE");
    assert_eq!(nc["status"], "LIVE");
    assert_eq!(nc["engine"], "live");
    assert_eq!(nc["ok"], true);
    assert_eq!(
        sha256_file(&nout.join(nc["output"].as_str().unwrap())),
        sha256_bytes(&comp_plain)
    );
    let nads = find_row(nrows, "/Lab/sheet.csv:Zone.Identifier", "LIVE");
    assert_eq!(nads["status"], "LIVE");
    assert_eq!(
        sha256_file(&nout.join(nads["output"].as_str().unwrap())),
        sha256_bytes(ads_body)
    );
    let ndel = find_row(nrows, "/Lab/memo.txt", "DELETED");
    assert_eq!(ndel["engine"], "mft");
    assert_eq!(
        sha256_file(&nout.join(ndel["output"].as_str().unwrap())),
        sha256_bytes(del_res)
    );
    assert_no_match(dir.path(), nimg);
    assert_eq!(sha256_file(&npath), nbefore);
}
