//! End-to-end integration tests running the real `necrofs` binary on synthetic HFS+, HFSX
//! and APFS images with an empty `PATH`.

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{fs, path::Path, process::Command};

#[path = "common/mac.rs"]
mod fx;

fn bin() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_necrofs"))
}

fn run(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(bin())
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

fn sha256_bytes(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn sha256_file(path: &Path) -> String {
    sha256_bytes(&fs::read(path).expect("read file"))
}

#[test]
fn hfs_plus_end_to_end_devices_inspect_journal_scan_filter_dump() {
    let dir = tempfile::tempdir().unwrap();
    let img_path = dir.path().join("mac-hfs.img");
    let fix = fx::build_hfs_image(false, true, false, false);
    fs::write(&img_path, &fix.bytes).unwrap();
    let before = sha256_file(&img_path);
    let img = img_path.to_str().unwrap();

    // devices --source recognizes hfs+ as readable.
    let (code, out, err) = run(&["devices", "--source", img]);
    assert_eq!(code, 0, "{err}");
    let dev: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(dev["regions"][0]["fs"], "hfs+");
    assert_eq!(dev["regions"][0]["readable"], true);

    // inspect --live-tree
    let (code, out, err) = run(&["inspect", "--source", img, "--live-tree", "--json"]);
    assert_eq!(code, 0, "{err}");
    let ins: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(ins["filesystem"], "hfs+");
    assert_eq!(ins["journal"], true);
    let live = ins["live_tree"].as_array().unwrap();
    let frag = live.iter().find(|e| e["path"] == "/docs/frag.bin").unwrap();
    assert_eq!(frag["sha256"], sha256_bytes(&fix.frag_data));

    // journal & timeline
    let (code, out, err) = run(&["journal", "--source", img, "--json"]);
    assert_eq!(code, 0, "{err}");
    let j: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(j["transactions"].as_array().unwrap().len(), 1);

    let (code, out, err) = run(&["timeline", "--source", img]);
    assert_eq!(code, 0, "{err}");
    let tl: Value = serde_json::from_str(&out).unwrap();
    assert!(
        tl.as_array()
            .unwrap()
            .iter()
            .any(|e| e["path"] == "/docs/deleted.txt")
    );

    // scan --quick
    let (code, out, err) = run(&["scan", "--quick", "--source", img, "--json"]);
    assert_eq!(code, 0, "{err}");
    let q: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(q["filesystem"], "hfs+");
    assert!(q["candidates"].as_u64().unwrap() >= 3);

    // scan --full + filter + dump
    let catalog = dir.path().join("hfs.sqlite");
    let target = dir.path().join("out");
    let (code, out, err) = run(&[
        "scan",
        "--full",
        "--source",
        img,
        "--catalog",
        catalog.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "{err}");
    let sc: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(sc["verified"], 3); // deleted.txt + deleted.txt.rsrc + NFD Korean 보고서.txt
    assert_eq!(sc["partial"], 1); // reused.bin

    let (code, out, err) = run(&[
        "filter",
        "--source",
        img,
        "--catalog",
        catalog.to_str().unwrap(),
        "--filter",
        "engine:journal",
    ]);
    assert_eq!(code, 0, "{err}");
    let flt: Value = serde_json::from_str(&out).unwrap();
    assert!(flt["files"].as_array().unwrap().len() >= 4);

    let (code, _out, err) = run(&[
        "dump",
        "--source",
        img,
        "--catalog",
        catalog.to_str().unwrap(),
        "--target",
        target.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        sha256_file(&target.join("files/docs/deleted.txt")),
        sha256_bytes(&fix.deleted_journal_data)
    );
    assert_eq!(
        sha256_file(&target.join("files/docs/deleted.txt.rsrc")),
        sha256_bytes(&fix.deleted_rsrc_data)
    );
    let expected_hfs_korean = if cfg!(target_os = "macos") {
        "files/docs/\u{1107}\u{1169}\u{1100}\u{1169}\u{1109}\u{1165}.txt"
    } else {
        "files/docs/보고서.txt"
    };
    assert_eq!(
        sha256_file(&target.join(expected_hfs_korean)),
        sha256_bytes(&fix.hangul_deleted_data)
    );
    assert!(target.join("files_partial/docs/reused.bin").exists());
    assert_eq!(sha256_file(&img_path), before, "source image mutated!");
}

#[test]
fn apfs_end_to_end_tiers_decmpfs_and_encrypted_refusal() {
    let dir = tempfile::tempdir().unwrap();
    let img_path = dir.path().join("mac.apfs.img");
    let fix = fx::build_apfs_image(false);
    fs::write(&img_path, &fix.bytes).unwrap();
    let before = sha256_file(&img_path);
    let img = img_path.to_str().unwrap();

    // devices --source recognizes apfs as readable.
    let (code, out, err) = run(&["devices", "--source", img]);
    assert_eq!(code, 0, "{err}");
    let dev: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(dev["regions"][0]["fs"], "apfs");
    assert_eq!(dev["regions"][0]["readable"], true);

    // inspect --live-tree
    let (code, out, err) = run(&["inspect", "--source", img, "--live-tree", "--json"]);
    assert_eq!(code, 0, "{err}");
    let ins: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(ins["filesystem"], "apfs");
    assert_eq!(ins["checkpoints_found"], 2);
    assert_eq!(ins["encrypted"], false);

    // scan --full + filter by engine:snapshot and engine:checkpoint + dump
    let catalog = dir.path().join("apfs.sqlite");
    let target = dir.path().join("out");
    let (code, _out, err) = run(&[
        "scan",
        "--full",
        "--source",
        img,
        "--catalog",
        catalog.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "{err}");

    let (code, out, err) = run(&[
        "filter",
        "--source",
        img,
        "--catalog",
        catalog.to_str().unwrap(),
        "--filter",
        "engine:snapshot",
    ]);
    assert_eq!(code, 0, "{err}");
    let snaps: Value = serde_json::from_str(&out).unwrap();
    assert!(
        snaps["files"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["path"] == "/snap_deleted.txt")
    );

    let (code, out, err) = run(&[
        "filter",
        "--source",
        img,
        "--catalog",
        catalog.to_str().unwrap(),
        "--filter",
        "engine:checkpoint",
    ]);
    assert_eq!(code, 0, "{err}");
    let cps: Value = serde_json::from_str(&out).unwrap();
    assert!(
        cps["files"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["path"] == "/cp_deleted.txt")
    );

    let (code, _out, err) = run(&[
        "dump",
        "--source",
        img,
        "--catalog",
        catalog.to_str().unwrap(),
        "--target",
        target.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        sha256_file(&target.join("files/snap_deleted.txt")),
        sha256_bytes(&fix.snap_deleted_data)
    );
    assert_eq!(
        sha256_file(&target.join("files/cp_deleted.txt")),
        sha256_bytes(&fix.cp_deleted_data)
    );
    assert_eq!(
        sha256_file(&target.join("files/zlib_inline.txt")),
        sha256_bytes(&fix.zlib_inline_data)
    );
    assert_eq!(
        sha256_file(&target.join("files/zlib_rsrc.txt")),
        sha256_bytes(&fix.zlib_rsrc_data)
    );
    assert_eq!(
        sha256_file(&target.join("files/lzvn_inline.txt")),
        sha256_bytes(&fix.lzvn_inline_data)
    );
    assert_eq!(
        sha256_file(&target.join("files/lzvn_rsrc.txt")),
        sha256_bytes(&fix.lzvn_rsrc_data)
    );
    assert_eq!(
        sha256_file(&target.join("files/lzfse_inline.txt")),
        sha256_bytes(&fix.lzfse_inline_data)
    );
    assert_eq!(
        sha256_file(&target.join("files/lzfse_rsrc.txt")),
        sha256_bytes(&fix.lzfse_rsrc_data)
    );
    assert_eq!(
        sha256_file(&target.join("files_partial/lost+found/orphan.txt")),
        sha256_bytes(&fix.orphan_data)
    );
    assert!(target.join("files_partial/cp_reused.bin").exists());
    let expected_apfs_korean = if cfg!(target_os = "macos") {
        "files/\u{1109}\u{1161}\u{110C}\u{1175}\u{11AB}.txt"
    } else {
        "files/사진.txt"
    };
    assert_eq!(
        sha256_file(&target.join(expected_apfs_korean)),
        sha256_bytes(&fix.hangul_snap_data)
    );
    assert_eq!(sha256_file(&img_path), before, "source image mutated!");

    // Encrypted APFS volume: inspect reports encrypted=true + ENCRYPTED_APFS; scan stops honestly.
    let enc_path = dir.path().join("enc.apfs.img");
    fs::write(&enc_path, fx::build_apfs_image(true).bytes).unwrap();
    let enc = enc_path.to_str().unwrap();
    let (code, out, err) = run(&["inspect", "--source", enc, "--json"]);
    assert_eq!(code, 0, "{err}");
    let eins: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(eins["encrypted"], true);
    assert!(
        eins["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap_or("").starts_with("ENCRYPTED_APFS"))
    );

    let (code, _out, err) = run(&[
        "scan",
        "--full",
        "--source",
        enc,
        "--catalog",
        dir.path().join("enc.sqlite").to_str().unwrap(),
    ]);
    assert_ne!(code, 0);
    assert!(err.contains("ENCRYPTED_APFS"), "{err}");
}
