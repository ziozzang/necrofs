//! End-to-end integration tests for `necrofs part format` strictly on synthetic raw images.
//!
//! Never touches real `/dev` devices, `mount`, `losetup`, `mkfs`, or `sudo`.

#[path = "common/containers.rs"]
mod containers;

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::process::Command;

const MIB: u64 = 1 << 20;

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

fn blank_disk(path: &Path, size: u64) {
    let f = File::create(path).expect("create blank disk");
    f.set_len(size).expect("size blank disk");
}

fn extract_partition_slice(disk: &Path, part_num: u32, out_slice: &Path) {
    let (code, stdout, stderr) =
        run(&["part", "list", "--source", disk.to_str().unwrap(), "--json"]);
    assert_eq!(
        code, 0,
        "part list failed:\nstdout={stdout}\nstderr={stderr}"
    );
    let rep: Value = serde_json::from_str(&stdout).unwrap();
    let p = rep["partitions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["number"].as_u64() == Some(u64::from(part_num)))
        .expect("partition exists");
    let start = p["start_byte"].as_u64().unwrap();
    let len = p["size_bytes"].as_u64().unwrap();
    let mut src = File::open(disk).unwrap();
    src.seek(SeekFrom::Start(start)).unwrap();
    let mut dst = File::create(out_slice).unwrap();
    std::io::copy(&mut src.take(len), &mut dst).unwrap();
    dst.sync_all().unwrap();
}

fn verify_os_checker(tool: &str, args: &[&str], disk: &Path, part_num: u32, label: &str) {
    assert!(
        Path::new(tool).exists(),
        "expected OS checker tool {tool} to be installed for {label}"
    );
    let tmp = tempfile::tempdir().unwrap();
    let slice = tmp.path().join("part.img");
    extract_partition_slice(disk, part_num, &slice);
    let mut cmd = Command::new(tool);
    cmd.args(args).arg(&slice);
    let out = cmd.output().expect("run OS checker");
    assert!(
        out.status.success(),
        "{tool} {args:?} failed for {label} (status={:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn verify_necrofs_check_ok(disk: &Path, part_num: u32, expected_fs: &str) {
    let p = part_num.to_string();
    let (code, stdout, stderr) = run(&[
        "check",
        "--source",
        disk.to_str().unwrap(),
        "--partition",
        &p,
        "--json",
    ]);
    assert_eq!(
        code, 0,
        "necrofs check failed for p{part_num} ({expected_fs}):\nstdout={stdout}\nstderr={stderr}"
    );
    let rep: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(
        rep["filesystem"], expected_fs,
        "unexpected filesystem for p{part_num}: {rep:#}"
    );
    assert_eq!(
        rep["ok"], true,
        "necrofs check ok != true for p{part_num} ({expected_fs}): {rep:#}"
    );
}

fn inject_scan_dump_verify(disk: &Path, part_num: u32, expected_fs: &str, payload: &[u8]) {
    let tmp = tempfile::tempdir().unwrap();
    let sample = tmp.path().join("hello.txt");
    fs::write(&sample, payload).unwrap();
    let expected_sha = sha256_bytes(payload);
    let p = part_num.to_string();
    let disk_s = disk.to_str().unwrap();

    // Inject file with necrofs fs put.
    let (code, stdout, stderr) = run(&[
        "fs",
        "put",
        "--source",
        disk_s,
        "--partition",
        &p,
        "--file",
        sample.to_str().unwrap(),
        "--dest",
        "/hello.txt",
        "--allow-write",
        "--i-understand-this-erases",
        disk_s,
        "--json",
    ]);
    assert_eq!(
        code, 0,
        "fs put failed for p{part_num} ({expected_fs}):\nstdout={stdout}\nstderr={stderr}"
    );

    // Scan and dump back, checking exact SHA-256 match.
    let catalog = tmp.path().join("scan.sqlite");
    let dump_dir = tmp.path().join("dump");
    let (code, stdout, stderr) = run(&[
        "scan",
        "--source",
        disk_s,
        "--partition",
        &p,
        "--catalog",
        catalog.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        code, 0,
        "scan failed for p{part_num} ({expected_fs}):\nstdout={stdout}\nstderr={stderr}"
    );
    let (code, stdout, stderr) = run(&[
        "dump",
        "--source",
        disk_s,
        "--partition",
        &p,
        "--catalog",
        catalog.to_str().unwrap(),
        "--target",
        dump_dir.to_str().unwrap(),
    ]);
    assert_eq!(
        code, 0,
        "dump failed for p{part_num} ({expected_fs}):\nstdout={stdout}\nstderr={stderr}"
    );

    let mut found_sha = None;
    let mut stack = vec![dump_dir];
    while let Some(cur) = stack.pop() {
        for entry in fs::read_dir(&cur).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("hello.txt"))
            {
                found_sha = Some(sha256_file(&path));
            }
        }
    }
    assert_eq!(
        found_sha.as_deref(),
        Some(expected_sha.as_str()),
        "recovered hello.txt SHA-256 mismatch on p{part_num} ({expected_fs})"
    );
}

#[test]
fn gpt_end_to_end_format_all_four_fs_check_put_scan_dump_and_os_checkers() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("all4.img");
    // 1 MiB align + 36 MiB FAT32 + 8 MiB exFAT + 12 MiB Ext4 + 12 MiB NTFS + 2 MiB tail = 71 MiB.
    blank_disk(&img, 72 * MIB);
    let img_s = img.to_str().unwrap();

    // 1. Initialize GPT.
    let (code, stdout, stderr) = run(&[
        "part",
        "init",
        "--source",
        img_s,
        "--scheme",
        "gpt",
        "--allow-write",
        "--i-understand-this-erases",
        img_s,
        "--json",
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");

    // 2. Add 4 partitions (deliberately starting with mismatched types to verify GUID update).
    let specs = [
        ("36MiB", "linux", "P_FAT32"),
        ("8MiB", "linux", "P_EXFAT"),
        ("12MiB", "msdata", "P_EXT4"),
        ("12MiB", "linux", "P_NTFS"),
    ];
    for (size, ty, name) in specs {
        let (code, stdout, stderr) = run(&[
            "part",
            "add",
            "--source",
            img_s,
            "--size",
            size,
            "--type",
            ty,
            "--name",
            name,
            "--allow-write",
            "--i-understand-this-erases",
            img_s,
            "--json",
        ]);
        assert_eq!(
            code, 0,
            "add {name} failed:\nstdout={stdout}\nstderr={stderr}"
        );
    }

    // 3. Format all 4 partitions and verify GPT Type GUID updates, backup, and disk-only notice.
    let targets = [
        (
            "1",
            "fat32",
            "MYFAT32",
            "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7",
            "/sbin/fsck.vfat",
            &["-n"][..],
        ),
        (
            "2",
            "exfat",
            "MYEXFAT",
            "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7",
            "/sbin/fsck.exfat",
            &["-n"][..],
        ),
        (
            "3",
            "ext4",
            "MYEXT4",
            "0FC63DAF-8483-4772-8E79-3D69D8477DE4",
            "/sbin/e2fsck",
            &["-fn"][..],
        ),
        (
            "4",
            "ntfs",
            "MYNTFS",
            "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7",
            "/usr/bin/ntfsfix",
            &["-n"][..],
        ),
    ];

    for (part_s, fs_name, label, expected_guid, checker, checker_args) in targets {
        let part_num: u32 = part_s.parse().unwrap();
        let (code, stdout, stderr) = run(&[
            "part",
            "format",
            "--source",
            img_s,
            "--partition",
            part_s,
            "--fs",
            fs_name,
            "--label",
            label,
            "--allow-write",
            "--i-understand-this-erases",
            img_s,
            "--json",
        ]);
        assert_eq!(
            code, 0,
            "format p{part_s} ({fs_name}) failed:\nstdout={stdout}\nstderr={stderr}"
        );
        let rep: Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(rep["mode"], "written");
        assert_eq!(rep["written"], true);
        assert_eq!(rep["kernel_notified"], false);
        assert!(
            rep["notice"]
                .as_str()
                .unwrap_or("")
                .contains("OS kernel was not notified")
        );
        assert!(
            rep["backup_path"]
                .as_str()
                .is_some_and(|p| Path::new(p).exists())
        );
        assert_eq!(rep["format_plan"]["filesystem"], fs_name);
        assert_eq!(rep["format_plan"]["volume_label"], label);
        assert_eq!(rep["format_plan"]["gpt_type_guid"], expected_guid);
        assert_eq!(
            rep["after"]["partitions"][(part_num - 1) as usize]["type_guid"],
            expected_guid
        );

        // Clean check before file injection.
        verify_os_checker(
            checker,
            checker_args,
            &img,
            part_num,
            &format!("{fs_name} clean"),
        );
        verify_necrofs_check_ok(&img, part_num, fs_name);

        // Inject real file -> scan -> dump SHA-256 -> re-verify OS checker still exits 0.
        let payload =
            format!("necrofs pure-rust formatter round-trip payload for {fs_name}!\n").repeat(32);
        inject_scan_dump_verify(&img, part_num, fs_name, payload.as_bytes());
        verify_os_checker(
            checker,
            checker_args,
            &img,
            part_num,
            &format!("{fs_name} after fs put"),
        );
        verify_necrofs_check_ok(&img, part_num, fs_name);
    }
}

#[test]
fn fat16_format_and_mbr_type_byte_update_and_fsck() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("mbr_fat16.img");
    blank_disk(&img, 16 * MIB);
    let img_s = img.to_str().unwrap();

    assert_eq!(
        run(&[
            "part",
            "init",
            "--source",
            img_s,
            "--scheme",
            "mbr",
            "--allow-write",
            "--i-understand-this-erases",
            img_s,
        ])
        .0,
        0
    );
    assert_eq!(
        run(&[
            "part",
            "add",
            "--source",
            img_s,
            "--size",
            "8MiB",
            "--type",
            "linux",
            "--allow-write",
            "--i-understand-this-erases",
            img_s,
        ])
        .0,
        0
    );
    let (code, stdout, stderr) = run(&[
        "part",
        "format",
        "--source",
        img_s,
        "--partition",
        "1",
        "--fs",
        "fat16",
        "--label",
        "SMALLFAT",
        "--allow-write",
        "--i-understand-this-erases",
        img_s,
        "--json",
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    let rep: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rep["after"]["partitions"][0]["mbr_type"], "0x06");
    assert_eq!(rep["format_plan"]["filesystem"], "fat16");
    assert_eq!(rep["format_plan"]["volume_label"], "SMALLFAT");

    verify_os_checker("/sbin/fsck.vfat", &["-n"], &img, 1, "fat16 clean");
    verify_necrofs_check_ok(&img, 1, "fat16");
    inject_scan_dump_verify(&img, 1, "fat16", b"FAT16 pure rust format works!\n");
    verify_os_checker("/sbin/fsck.vfat", &["-n"], &img, 1, "fat16 after fs put");
    verify_necrofs_check_ok(&img, 1, "fat16");
}

#[test]
fn format_safety_gates_dry_run_single_flag_agent_out_image_too_small_and_container() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("safety.img");
    blank_disk(&img, 24 * MIB);
    let img_s = img.to_str().unwrap();

    assert_eq!(
        run(&[
            "part",
            "init",
            "--source",
            img_s,
            "--scheme",
            "gpt",
            "--allow-write",
            "--i-understand-this-erases",
            img_s,
        ])
        .0,
        0
    );
    // Partition 1: 8 MiB (valid for ext4/exfat/ntfs/fat16, TOO SMALL for fat32!).
    assert_eq!(
        run(&[
            "part",
            "add",
            "--source",
            img_s,
            "--size",
            "8MiB",
            "--type",
            "linux",
            "--allow-write",
            "--i-understand-this-erases",
            img_s,
        ])
        .0,
        0
    );
    // Partition 2: 512 KiB (TOO SMALL for every filesystem!).
    assert_eq!(
        run(&[
            "part",
            "add",
            "--source",
            img_s,
            "--size",
            "512KiB",
            "--type",
            "linux",
            "--allow-write",
            "--i-understand-this-erases",
            img_s,
        ])
        .0,
        0
    );

    let before_sha = sha256_file(&img);

    // 1. Default --dry-run writes 0 bytes and prints exact geometry.
    let (code, stdout, stderr) = run(&[
        "part",
        "format",
        "--source",
        img_s,
        "--partition",
        "1",
        "--fs",
        "ext4",
        "--label",
        "PREVIEW",
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert!(
        stdout.contains("Format preview:") && stdout.contains("block_size=4096"),
        "{stdout}"
    );
    assert!(stdout.contains("Dry run: 0 bytes written"), "{stdout}");
    assert_eq!(sha256_file(&img), before_sha);

    let (code, stdout, stderr) = run(&[
        "part",
        "format",
        "--source",
        img_s,
        "--partition",
        "1",
        "--fs",
        "ext4",
        "--label",
        "PREVIEW",
        "--json",
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    let dry: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(dry["mode"], "dry_run");
    assert_eq!(dry["written"], false);
    assert_eq!(dry["bytes_written"], 0);
    assert_eq!(dry["kernel_notified"], false);
    assert_eq!(dry["format_plan"]["filesystem"], "ext4");
    assert_eq!(sha256_file(&img), before_sha);

    // 2. Single flag (--allow-write alone) refused (exit 22, 0 bytes written).
    let (code, _, _) = run(&[
        "part",
        "format",
        "--source",
        img_s,
        "--partition",
        "1",
        "--fs",
        "ext4",
        "--allow-write",
    ]);
    assert_eq!(code, 22);
    assert_eq!(sha256_file(&img), before_sha);

    // 3. Mismatched confirmation spelling refused (exit 22, 0 bytes written).
    let (code, _, _) = run(&[
        "part",
        "format",
        "--source",
        img_s,
        "--partition",
        "1",
        "--fs",
        "ext4",
        "--allow-write",
        "--i-understand-this-erases",
        "wrong.img",
    ]);
    assert_eq!(code, 22);
    assert_eq!(sha256_file(&img), before_sha);

    // 4. --agent refuses write attempts (exit 22, HUMAN_REQUIRED), allows dry-run.
    let (code, stdout, _) = run(&[
        "--agent",
        "part",
        "format",
        "--source",
        img_s,
        "--partition",
        "1",
        "--fs",
        "ext4",
        "--allow-write",
        "--i-understand-this-erases",
        img_s,
    ]);
    assert_eq!(code, 22);
    assert!(stdout.contains("HUMAN_REQUIRED"), "{stdout}");
    assert_eq!(sha256_file(&img), before_sha);

    let (code, stdout, _) = run(&[
        "--agent",
        "part",
        "format",
        "--source",
        img_s,
        "--partition",
        "1",
        "--fs",
        "ext4",
        "--dry-run",
    ]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("\"written\":false"), "{stdout}");
    assert_eq!(sha256_file(&img), before_sha);

    // 5. --out-image keeps --source strictly O_RDONLY and formats the new copy.
    let out_copy = dir.path().join("formatted_copy.img");
    let (code, stdout, stderr) = run(&[
        "part",
        "format",
        "--source",
        img_s,
        "--partition",
        "1",
        "--fs",
        "exfat",
        "--label",
        "COPYVOL",
        "--out-image",
        out_copy.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    let rep: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rep["mode"], "out_image");
    assert_eq!(rep["source_modified"], false);
    assert_eq!(rep["kernel_notified"], false);
    assert_eq!(
        sha256_file(&img),
        before_sha,
        "source image must remain untouched"
    );
    verify_os_checker("/sbin/fsck.exfat", &["-n"], &out_copy, 1, "exfat out-image");
    verify_necrofs_check_ok(&out_copy, 1, "exfat");

    // 6. PARTITION_TOO_SMALL (exit 20) for FAT32 on 8 MiB and every FS on 512 KiB.
    for (part, fs_name) in [
        ("1", "fat32"),
        ("2", "fat16"),
        ("2", "fat32"),
        ("2", "exfat"),
        ("2", "ext4"),
        ("2", "ntfs"),
    ] {
        let (code, _, stderr) = run(&[
            "part",
            "format",
            "--source",
            img_s,
            "--partition",
            part,
            "--fs",
            fs_name,
            "--dry-run",
        ]);
        assert_eq!(
            code, 20,
            "expected exit 20 for p{part} {fs_name}: stderr={stderr}"
        );
        assert!(
            stderr.contains("PARTITION_TOO_SMALL"),
            "expected PARTITION_TOO_SMALL for p{part} {fs_name}: stderr={stderr}"
        );
    }

    // 7. READONLY_CONTAINER (exit 20) on qcow2 and vhd.
    let raw = vec![0u8; 4 * MIB as usize];
    let qcow2 = dir.path().join("disk.qcow2");
    fs::write(&qcow2, containers::build_qcow2(&raw, 16, 3, false, false)).unwrap();
    let vhd = dir.path().join("disk.vhd");
    fs::write(&vhd, containers::build_vhd_fixed(&raw)).unwrap();
    for path in [&qcow2, &vhd] {
        let (code, _, stderr) = run(&[
            "part",
            "format",
            "--source",
            path.to_str().unwrap(),
            "--partition",
            "1",
            "--fs",
            "ext4",
            "--dry-run",
        ]);
        assert_eq!(code, 20, "container should exit 20: {stderr}");
        assert!(stderr.contains("READONLY_CONTAINER"), "{stderr}");
    }
}
