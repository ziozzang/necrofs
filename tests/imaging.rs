//! End-to-end integration tests for `necrofs image create` and `necrofs image write`.
//!
//! Uses only temporary regular files and synthetic images (no real `/dev`, `mount`, or `sudo`).

#[path = "common/containers.rs"]
mod containers;
#[path = "common/fat.rs"]
mod fat;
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

fn sha256_bytes(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn sha256_file(path: &Path) -> String {
    sha256_bytes(&fs::read(path).expect("read file"))
}

#[test]
fn image_create_whole_disk_and_partition_scopes_and_container_unpack() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = ntfs::NtfsBuilder::new("IMGWIN");
    let d = b.add_dir(5, 5, "Data");
    b.add_resident_file(d, "hello.txt", b"hello imaging");
    let part_raw = b.finish();
    let disk_raw = ntfs::wrap_mbr(&part_raw);
    let disk_path = dir.path().join("src_disk.img");
    fs::write(&disk_path, &disk_raw).unwrap();

    // 1. Whole-disk backup.
    let whole_out = dir.path().join("whole_backup.img");
    let whole_map = dir.path().join("whole_backup.map.json");
    let (code, stdout, stderr) = run(&[
        "image",
        "create",
        "--source",
        disk_path.to_str().unwrap(),
        "--out",
        whole_out.to_str().unwrap(),
        "--map",
        whole_map.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    let rep: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rep["scope"], "whole_disk");
    assert_eq!(rep["table_kind"], "mbr");
    assert_eq!(rep["size_bytes"], disk_raw.len() as u64);
    assert_eq!(rep["sha256"], sha256_bytes(&disk_raw));
    assert_eq!(sha256_file(&whole_out), sha256_bytes(&disk_raw));
    let sidecar: Value =
        serde_json::from_slice(&fs::read(dir.path().join("whole_backup.img.json")).unwrap())
            .unwrap();
    assert_eq!(sidecar["scope"], "whole_disk");
    assert_eq!(sidecar["complete"], true);
    let map_val: Value = serde_json::from_slice(&fs::read(&whole_map).unwrap()).unwrap();
    assert_eq!(map_val["complete"], true);

    // 2. Single-partition backup via --partition 1.
    let part_out = dir.path().join("part1.img");
    let (code, stdout, stderr) = run(&[
        "image",
        "create",
        "--source",
        disk_path.to_str().unwrap(),
        "--partition",
        "1",
        "--out",
        part_out.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    let rep: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rep["scope"], "partition");
    assert_eq!(rep["partition"], 1);
    assert_eq!(rep["filesystem"], "ntfs");
    assert_eq!(rep["size_bytes"], part_raw.len() as u64);
    assert_eq!(sha256_file(&part_out), sha256_bytes(&part_raw));

    // 3. Container-to-raw image create (QCOW2 -> raw .img).
    let qcow_path = dir.path().join("source.qcow2");
    fs::write(
        &qcow_path,
        containers::build_qcow2(&disk_raw, 14, 3, true, false),
    )
    .unwrap();
    let unpacked_out = dir.path().join("unpacked.img");
    let (code, stdout, stderr) = run(&[
        "image",
        "create",
        "--source",
        qcow_path.to_str().unwrap(),
        "--out",
        unpacked_out.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    let rep: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rep["container_format"], "qcow2-v3");
    assert_eq!(rep["scope"], "whole_disk");
    assert_eq!(sha256_file(&unpacked_out), sha256_bytes(&disk_raw));

    // 4. Same-storage destination refused (UNSAFE_OUTPUT, exit 20).
    let (code, _, stderr) = run(&[
        "image",
        "create",
        "--source",
        disk_path.to_str().unwrap(),
        "--out",
        disk_path.to_str().unwrap(),
    ]);
    assert_eq!(code, 20, "stderr={stderr}");

    // 5. Resume from an interrupted partial copy checkpoint.
    let resume_out = dir.path().join("resume.img");
    let resume_map = dir.path().join("resume.map.json");
    let split = disk_raw.len() / 2;
    fs::write(&resume_out, &disk_raw[..split]).unwrap();
    let mut sample_hash = Sha256::new();
    let head = disk_raw.len().min(1024 * 1024);
    sample_hash.update(&disk_raw[..head]);
    if disk_raw.len() > 1024 * 1024 {
        let tail = (disk_raw.len() - 1024 * 1024).min(64 * 1024);
        sample_hash.update(&disk_raw[disk_raw.len() - tail..]);
    }
    let cp = serde_json::json!({
        "version": 1,
        "scope": "whole_disk",
        "source_offset": 0,
        "source_size": disk_raw.len(),
        "source_sample_sha256": format!("{:x}", sample_hash.finalize()),
        "copied_bytes": split,
        "bad_ranges": [],
        "complete": false
    });
    fs::write(&resume_map, serde_json::to_vec_pretty(&cp).unwrap()).unwrap();
    let (code, stdout, stderr) = run(&[
        "image",
        "create",
        "--source",
        disk_path.to_str().unwrap(),
        "--out",
        resume_out.to_str().unwrap(),
        "--map",
        resume_map.to_str().unwrap(),
        "--resume",
        "--json",
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    let rep: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rep["resumed"], true);
    assert_eq!(sha256_file(&resume_out), sha256_bytes(&disk_raw));
}

#[test]
fn image_write_enforces_dry_run_flags_agent_scope_mismatch_size_and_verifies_sha256() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = fat::Fat::new(32);
    let data = fat::pattern(4096, 11);
    b.file(fat::Dir::Root, None, b"HELLO   BIN", &data, false);
    let part_raw = b.img;
    let disk_raw = ntfs::wrap_mbr(&part_raw);

    let part_img = dir.path().join("part.img");
    fs::write(&part_img, &part_raw).unwrap();
    let disk_img = dir.path().join("disk.img");
    fs::write(&disk_img, &disk_raw).unwrap();
    let disk_qcow = dir.path().join("disk.qcow2");
    fs::write(
        &disk_qcow,
        containers::build_qcow2(&disk_raw, 14, 3, true, false),
    )
    .unwrap();

    // Target initialized with recognizable filler bytes.
    let target = dir.path().join("target.img");
    let filler = vec![0xAAu8; disk_raw.len() + 4096];
    fs::write(&target, &filler).unwrap();

    // 1. Default without write flags is dry-run: 0 bytes written.
    let (code, stdout, stderr) = run(&[
        "image",
        "write",
        "--source",
        disk_img.to_str().unwrap(),
        "--target",
        target.to_str().unwrap(),
        "--target-scope",
        "whole_disk",
        "--json",
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    let rep: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rep["mode"], "dry_run");
    assert_eq!(rep["written"], false);
    assert_eq!(rep["bytes_written"], 0);
    assert_eq!(rep["source_sha256"], sha256_bytes(&disk_raw));
    assert_eq!(fs::read(&target).unwrap(), filler);

    // 2. Only one of the two write confirmation flags is refused (exit 22).
    for flag in ["--allow-write", "--i-understand-this-erases"] {
        let (code, _, stderr) = run(&[
            "image",
            "write",
            "--source",
            disk_img.to_str().unwrap(),
            "--target",
            target.to_str().unwrap(),
            "--target-scope",
            "whole_disk",
            flag,
        ]);
        assert_eq!(code, 22, "flag={flag} stderr={stderr}");
        assert_eq!(fs::read(&target).unwrap(), filler);
    }

    // 3. --agent mode unconditionally refuses image write (exit 22, HUMAN_REQUIRED).
    let (code, stdout, _) = run(&[
        "--agent",
        "image",
        "write",
        "--source",
        disk_img.to_str().unwrap(),
        "--target",
        target.to_str().unwrap(),
        "--target-scope",
        "whole_disk",
    ]);
    assert_eq!(code, 22, "stdout={stdout}");
    assert!(stdout.contains("HUMAN_REQUIRED"), "stdout={stdout}");
    let (code, stdout, _) = run(&[
        "--agent",
        "image",
        "write",
        "--source",
        disk_img.to_str().unwrap(),
        "--target",
        target.to_str().unwrap(),
        "--allow-write",
        "--i-understand-this-erases",
    ]);
    assert_eq!(code, 22, "stdout={stdout}");
    assert!(stdout.contains("HUMAN_REQUIRED"), "stdout={stdout}");
    assert_eq!(fs::read(&target).unwrap(), filler);

    // 4. SCOPE_MISMATCH refused both ways (exit 20).
    let (code, _, stderr) = run(&[
        "image",
        "write",
        "--source",
        disk_img.to_str().unwrap(),
        "--target",
        target.to_str().unwrap(),
        "--target-scope",
        "partition",
        "--allow-write",
        "--i-understand-this-erases",
    ]);
    assert_eq!(code, 20, "stderr={stderr}");
    assert!(stderr.contains("SCOPE_MISMATCH"), "stderr={stderr}");
    let (code, _, stderr) = run(&[
        "image",
        "write",
        "--source",
        part_img.to_str().unwrap(),
        "--target",
        target.to_str().unwrap(),
        "--target-scope",
        "whole_disk",
        "--allow-write",
        "--i-understand-this-erases",
    ]);
    assert_eq!(code, 20, "stderr={stderr}");
    assert!(stderr.contains("SCOPE_MISMATCH"), "stderr={stderr}");
    assert_eq!(fs::read(&target).unwrap(), filler);

    // 5. Image larger than target refused (exit 20).
    let tiny = dir.path().join("tiny.img");
    fs::write(&tiny, vec![0u8; 4096]).unwrap();
    let (code, _, stderr) = run(&[
        "image",
        "write",
        "--source",
        disk_img.to_str().unwrap(),
        "--target",
        tiny.to_str().unwrap(),
        "--target-scope",
        "whole_disk",
        "--allow-write",
        "--i-understand-this-erases",
    ]);
    assert_eq!(code, 20, "stderr={stderr}");

    // 6. Container-to-raw authorized write with default read-back SHA-256 verification.
    let (code, stdout, stderr) = run(&[
        "image",
        "write",
        "--source",
        disk_qcow.to_str().unwrap(),
        "--target",
        target.to_str().unwrap(),
        "--target-scope",
        "whole_disk",
        "--allow-write",
        "--i-understand-this-erases",
        "--json",
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    let rep: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rep["mode"], "written");
    assert_eq!(rep["written"], true);
    assert_eq!(rep["container_format"], "qcow2-v3");
    assert_eq!(rep["verified"], true);
    assert_eq!(rep["verified_sha256"], sha256_bytes(&disk_raw));
    let written = fs::read(&target).unwrap();
    assert_eq!(&written[..disk_raw.len()], disk_raw.as_slice());
}
