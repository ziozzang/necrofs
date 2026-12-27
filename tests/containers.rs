//! End-to-end integration tests running the real `necrofs` binary on all 6 virtual disk
//! container formats wrapping real synthetic Ext4, FAT32, HFS+, APFS, and NTFS images.
//!
//! No devices, mounts, `losetup`, `sudo`, or external tools are used.

#[path = "common/containers.rs"]
mod containers;
#[allow(dead_code)]
#[path = "common/disk.rs"]
mod disk_fx;
#[path = "common/fat.rs"]
mod fat;
#[path = "common/mac.rs"]
mod mac;
#[path = "common/ntfs.rs"]
mod ntfs;

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{fs, path::Path, process::Command};

fn run(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_necrofs"))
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

fn run_json(args: &[&str]) -> Value {
    let (code, stdout, stderr) = run(args);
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

fn build_fat32_partition() -> (Vec<u8>, String, Vec<u8>) {
    let mut b = fat::Fat::new(32);
    let data = fat::pattern(6000, 42);
    let entry = b.file(
        fat::Dir::Root,
        Some("REPORT.TXT"),
        b"REPORT  TXT",
        &data,
        false,
    );
    b.delete(&entry);
    (b.img, "REPORT.TXT".to_owned(), data)
}

fn build_ntfs_mbr_disk() -> (Vec<u8>, Vec<u8>) {
    let mut b = ntfs::NtfsBuilder::new("NTFSC");
    let dir = b.add_dir(5, 5, "Lab");
    let payload = b"ntfs deleted payload inside virtual disk container".to_vec();
    b.add_deleted_resident(dir, "memo.txt", &payload, None, Some(1_781_526_000));
    (ntfs::wrap_mbr(&b.finish()), payload)
}

fn assert_dumped_contains_sha(dump_dir: &Path, expected_name: &str, expected_bytes: &[u8]) {
    let manifest: Value =
        serde_json::from_slice(&fs::read(dump_dir.join("manifest.json")).unwrap()).unwrap();
    let files = manifest["files"].as_array().expect("manifest files array");
    let row = files
        .iter()
        .find(|f| {
            f["path"]
                .as_str()
                .is_some_and(|p| p.ends_with(expected_name))
        })
        .unwrap_or_else(|| panic!("missing {expected_name} in {files:?}"));
    let rel = row["output"].as_str().expect("output field");
    let out_file = dump_dir.join(rel);
    assert_eq!(sha256_file(&out_file), sha256_bytes(expected_bytes));
    assert_eq!(row["content_sha256"], sha256_bytes(expected_bytes));
}

#[test]
fn ext4_inside_qcow2_v3_and_vhd_fixed_recovers_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let raw_ext = dir.path().join("ext.raw");
    disk_fx::unpack("recovery/F1-S4/deleted.img.zst", &raw_ext);
    let ext_bytes = fs::read(&raw_ext).unwrap();

    for (name, expected_fmt, bytes) in [
        (
            "ext_container.dat",
            "qcow2-v3",
            containers::build_qcow2(&ext_bytes, 14, 3, true, false),
        ),
        (
            "ext_fixed.bin",
            "vhd-fixed",
            containers::build_vhd_fixed(&ext_bytes),
        ),
    ] {
        let src = dir.path().join(name);
        fs::write(&src, &bytes).unwrap();
        let before = sha256_file(&src);
        let src_s = src.to_str().unwrap();

        let dev = run_json(&["devices", "--source", src_s]);
        assert_eq!(dev["container"], expected_fmt);
        assert_eq!(dev["regions"][0]["readable"], true);

        let ins = run_json(&["inspect", "--source", src_s, "--json"]);
        assert!(ins["block_count"].as_u64().unwrap() > 0);

        let cat = dir.path().join(format!("{name}.sqlite"));
        let sc = run_json(&[
            "scan",
            "--full",
            "--source",
            src_s,
            "--catalog",
            cat.to_str().unwrap(),
            "--json",
        ]);
        assert!(sc["verified"].as_u64().unwrap() > 0, "{name}: {sc}");

        let out = dir.path().join(format!("out-{name}"));
        let (code, _stdout, stderr) = run(&[
            "dump",
            "--source",
            src_s,
            "--catalog",
            cat.to_str().unwrap(),
            "--target",
            out.to_str().unwrap(),
        ]);
        assert_eq!(code, 0, "{name}: {stderr}");
        let manifest: Value =
            serde_json::from_slice(&fs::read(out.join("manifest.json")).unwrap()).unwrap();
        assert!(
            manifest["files"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["ok"] == true)
        );
        assert_eq!(
            sha256_file(&src),
            before,
            "container must never be modified"
        );
    }
}

#[test]
fn fat32_inside_vhd_dynamic_vdi_dynamic_and_vmdk_sparse_recovers_sha256() {
    let dir = tempfile::tempdir().unwrap();
    let (fat_bytes, expected_name, expected_data) = build_fat32_partition();

    for (name, expected_fmt, bytes) in [
        (
            "fat.vhd",
            "vhd-dynamic",
            containers::build_vhd_dynamic(&fat_bytes, 64 * 1024),
        ),
        (
            "fat.vdi",
            "vdi-dynamic",
            containers::build_vdi(&fat_bytes, 64 * 1024, false),
        ),
        (
            "fat.vmdk",
            "vmdk-sparse",
            containers::build_vmdk_sparse(&fat_bytes, 16, false),
        ),
    ] {
        let src = dir.path().join(name);
        fs::write(&src, &bytes).unwrap();
        let src_s = src.to_str().unwrap();

        let dev = run_json(&["devices", "--source", src_s]);
        assert_eq!(dev["container"], expected_fmt);
        assert_eq!(dev["regions"][0]["fs"], "fat32");

        let ins = run_json(&["inspect", "--source", src_s, "--json"]);
        assert_eq!(ins["filesystem"], "fat32");

        let cat = dir.path().join(format!("{name}.sqlite"));
        let sc = run_json(&[
            "scan",
            "--full",
            "--source",
            src_s,
            "--catalog",
            cat.to_str().unwrap(),
            "--json",
        ]);
        assert!(sc["candidates"].as_u64().unwrap() >= 1, "{name}: {sc}");

        let out = dir.path().join(format!("out-{name}"));
        let (code, _, stderr) = run(&[
            "dump",
            "--source",
            src_s,
            "--catalog",
            cat.to_str().unwrap(),
            "--target",
            out.to_str().unwrap(),
        ]);
        assert_eq!(code, 0, "{name}: {stderr}");
        assert_dumped_contains_sha(&out, &expected_name, &expected_data);
    }
}

#[test]
fn ntfs_mbr_inside_vhdx_dynamic_and_vmdk_stream_optimized_recovers_sha256() {
    let dir = tempfile::tempdir().unwrap();
    let (disk_bytes, expected_data) = build_ntfs_mbr_disk();

    for (name, expected_fmt, bytes) in [
        (
            "ntfs.vhdx",
            "vhdx-dynamic",
            containers::build_vhdx(&disk_bytes, 1024 * 1024, false, false, [0; 16]),
        ),
        (
            "ntfs-so.vmdk",
            "vmdk-stream-optimized",
            containers::build_vmdk_sparse(&disk_bytes, 16, true),
        ),
    ] {
        let src = dir.path().join(name);
        fs::write(&src, &bytes).unwrap();
        let src_s = src.to_str().unwrap();

        let dev = run_json(&["devices", "--source", src_s]);
        assert_eq!(dev["container"], expected_fmt);
        assert_eq!(dev["table"], "mbr");
        assert_eq!(dev["regions"][0]["fs"], "ntfs");

        let ins = run_json(&["inspect", "--source", src_s, "--partition", "1", "--json"]);
        assert_eq!(ins["filesystem"], "ntfs");

        let cat = dir.path().join(format!("{name}.sqlite"));
        let sc = run_json(&[
            "scan",
            "--full",
            "--source",
            src_s,
            "--partition",
            "1",
            "--catalog",
            cat.to_str().unwrap(),
            "--json",
        ]);
        assert!(sc["candidates"].as_u64().unwrap() >= 1, "{name}: {sc}");

        let out = dir.path().join(format!("out-{name}"));
        let (code, _, stderr) = run(&[
            "dump",
            "--source",
            src_s,
            "--partition",
            "1",
            "--catalog",
            cat.to_str().unwrap(),
            "--target",
            out.to_str().unwrap(),
        ]);
        assert_eq!(code, 0, "{name}: {stderr}");
        assert_dumped_contains_sha(&out, "memo.txt", &expected_data);
    }
}

#[test]
fn hfs_and_apfs_inside_dmg_zlib_and_lzfse_recover_sha256() {
    let dir = tempfile::tempdir().unwrap();

    // HFS+ inside DMG with mixed raw/zero/zlib/LZFSE chunks.
    let hfs_fix = mac::build_hfs_image(false, true, false, false);
    let hfs_dmg = dir.path().join("mac-hfs.dmg");
    fs::write(
        &hfs_dmg,
        containers::build_dmg(&hfs_fix.bytes, 16, true, None),
    )
    .unwrap();
    let hfs_s = hfs_dmg.to_str().unwrap();

    let dev = run_json(&["devices", "--source", hfs_s]);
    assert_eq!(dev["container"], "dmg");
    assert_eq!(dev["regions"][0]["fs"], "hfs+");

    let ins = run_json(&["inspect", "--source", hfs_s, "--live-tree", "--json"]);
    assert_eq!(ins["filesystem"], "hfs+");
    let live = ins["live_tree"].as_array().unwrap();
    let frag = live.iter().find(|e| e["path"] == "/docs/frag.bin").unwrap();
    assert_eq!(frag["sha256"], sha256_bytes(&hfs_fix.frag_data));

    let cat = dir.path().join("hfs.sqlite");
    let sc = run_json(&[
        "scan",
        "--full",
        "--source",
        hfs_s,
        "--catalog",
        cat.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(sc["verified"], 3, "{sc}");
    let out = dir.path().join("out-hfs");
    let (code, _, stderr) = run(&[
        "dump",
        "--source",
        hfs_s,
        "--catalog",
        cat.to_str().unwrap(),
        "--target",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{stderr}");
    assert_dumped_contains_sha(&out, "deleted.txt", &hfs_fix.deleted_journal_data);

    // APFS inside DMG with zlib + LZFSE chunks.
    let apfs_fix = mac::build_apfs_image(false);
    let apfs_dmg = dir.path().join("mac-apfs.unknownext");
    fs::write(
        &apfs_dmg,
        containers::build_dmg(&apfs_fix.bytes, 16, true, None),
    )
    .unwrap();
    let apfs_s = apfs_dmg.to_str().unwrap();

    let dev = run_json(&["devices", "--source", apfs_s]);
    assert_eq!(dev["container"], "dmg");
    assert_eq!(dev["regions"][0]["fs"], "apfs");

    let ins = run_json(&["inspect", "--source", apfs_s, "--json"]);
    assert_eq!(ins["filesystem"], "apfs");

    let apfs_cat = dir.path().join("apfs.sqlite");
    let sc = run_json(&[
        "scan",
        "--full",
        "--source",
        apfs_s,
        "--catalog",
        apfs_cat.to_str().unwrap(),
        "--json",
    ]);
    assert!(sc["candidates"].as_u64().unwrap() >= 1, "{sc}");
    let apfs_out = dir.path().join("out-apfs");
    let (code, _, stderr) = run(&[
        "dump",
        "--source",
        apfs_s,
        "--catalog",
        apfs_cat.to_str().unwrap(),
        "--target",
        apfs_out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(
        sha256_file(&apfs_out.join("files/lzfse_rsrc.txt")),
        sha256_bytes(&apfs_fix.lzfse_rsrc_data)
    );
}
