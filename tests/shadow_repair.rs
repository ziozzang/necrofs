//! End-to-end integration tests for Shadow Repair / Copy-on-Write Overlays (`NFOVL001`).
//!
//! Uses only unmounted temp image files and userspace tools (`/sbin/mke2fs`, `/sbin/e2fsck`,
//! `/sbin/mkfs.vfat`, `/sbin/fsck.vfat`). Never touches `/dev`, `mount`, `losetup`, or `sudo`.

#[path = "common/containers.rs"]
mod containers;

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_necrofs")
}

fn sha256_bytes(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn sha256_file(path: &Path) -> String {
    sha256_bytes(&fs::read(path).expect("read file for sha256"))
}

fn run_necrofs(args: &[&str]) -> Output {
    Command::new(bin())
        .env("NECROFS_NO_UPDATE_CHECK", "1")
        .args(args)
        .output()
        .expect("run necrofs")
}

fn run_json_ok(args: &[&str]) -> Value {
    let out = run_necrofs(args);
    assert!(
        out.status.success(),
        "command {:?} failed ({}):\nstdout={}\nstderr={}",
        args,
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON for {:?}: {e}\nstdout={}",
            args,
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

fn run_agent_result(args: &[&str], expected_code: i32) -> Value {
    let out = run_necrofs(args);
    assert_eq!(
        out.status.code(),
        Some(expected_code),
        "command {:?} exit mismatch:\nstdout={}\nstderr={}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let last_line = stdout
        .lines()
        .last()
        .unwrap_or_else(|| panic!("empty agent stdout for {:?}", args));
    serde_json::from_str(last_line).expect("parse agent result line")
}

fn run_fsck(tool: &str, args: &[&str], img: &Path) {
    let out = Command::new(tool)
        .args(args)
        .arg(img)
        .output()
        .unwrap_or_else(|e| panic!("run {tool}: {e}"));
    assert!(
        out.status.success(),
        "{tool} failed ({}) on {}:\nstdout={}\nstderr={}",
        out.status,
        img.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn make_real_ext4(dir: &Path, name: &str, size_mib: usize) -> (PathBuf, String, String) {
    let seed_dir = dir.join(format!("{name}-seed"));
    fs::create_dir_all(seed_dir.join("sub")).unwrap();
    let hello = b"hello shadow repair overlay ext4\n";
    let data = vec![0x42u8; 4096];
    fs::write(seed_dir.join("hello.txt"), hello).unwrap();
    fs::write(seed_dir.join("sub/data.bin"), &data).unwrap();

    let img = dir.join(format!("{name}.img"));
    let f = fs::File::create(&img).unwrap();
    f.set_len((size_mib * 1024 * 1024) as u64).unwrap();
    drop(f);

    let out = Command::new("/sbin/mke2fs")
        .args(["-t", "ext4", "-F", "-q", "-b", "4096", "-d"])
        .arg(&seed_dir)
        .arg(&img)
        .output()
        .expect("run mke2fs");
    assert!(
        out.status.success(),
        "mke2fs failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    (img, sha256_bytes(hello), sha256_bytes(&data))
}

fn make_real_fat32(dir: &Path, name: &str, size_mib: u64) -> PathBuf {
    let img = dir.join(format!("{name}.img"));
    let f = fs::File::create(&img).unwrap();
    f.set_len(size_mib * 1024 * 1024).unwrap();
    drop(f);

    let out = Command::new("/sbin/mkfs.vfat")
        .args(["-F", "32", "-n", "SHDW32"])
        .arg(&img)
        .output()
        .expect("run mkfs.vfat");
    assert!(
        out.status.success(),
        "mkfs.vfat failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    img
}

fn make_empty_disk(dir: &Path, name: &str, size_mib: u64) -> PathBuf {
    let img = dir.join(format!("{name}.img"));
    let f = fs::File::create(&img).unwrap();
    f.set_len(size_mib * 1024 * 1024).unwrap();
    img
}

#[test]
fn ext4_superblock_and_orphan_blocks_shadow_repair_preview_commit_and_rollback() {
    let dir = tempfile::tempdir().unwrap();

    // --- Part A: Damaged primary superblock ---
    let (img, hello_sha, data_sha) = make_real_ext4(dir.path(), "ext4_sb", 160);
    let mut bytes = fs::read(&img).unwrap();
    bytes[1024..2048].fill(0);
    fs::write(&img, &bytes).unwrap();
    let orig_sha = sha256_file(&img);

    let ovl = dir.path().join("ext4_sb.ovl");
    let bak = dir.path().join("ext4_sb.nfovlbak");
    let catalog = dir.path().join("ext4_sb.sqlite");
    let dump_dir = dir.path().join("ext4_sb_dump");
    let report_html = dir.path().join("ext4_sb_report.html");

    let rep = run_json_ok(&[
        "check",
        "--source",
        img.to_str().unwrap(),
        "--repair",
        "--shadow-overlay",
        ovl.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(rep["mode"], "shadow_overlay", "{rep}");
    assert_eq!(rep["ok"], true, "{rep}");
    assert_eq!(rep["post_check_ok"], true, "{rep}");
    assert_eq!(rep["applied"], false, "{rep}");
    assert_eq!(rep["source_modified"], false, "{rep}");
    assert_eq!(rep["bytes_written_to_source"], 0, "{rep}");
    assert!(
        rep["bytes_written_to_overlay"].as_u64().unwrap() > 0,
        "{rep}"
    );
    assert_eq!(rep["kernel_notified"], false, "{rep}");
    assert_eq!(
        sha256_file(&img),
        orig_sha,
        "shadow repair modified --source!"
    );

    // Every read command honors --overlay without touching --source.
    let chk = run_json_ok(&[
        "check",
        "--source",
        img.to_str().unwrap(),
        "--overlay",
        ovl.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(chk["ok"], true, "{chk}");

    let dev = run_json_ok(&[
        "devices",
        "--source",
        img.to_str().unwrap(),
        "--overlay",
        ovl.to_str().unwrap(),
    ]);
    assert_eq!(dev["regions"][0]["fs"], "ext4", "{dev}");

    let insp = run_json_ok(&[
        "inspect",
        "--source",
        img.to_str().unwrap(),
        "--overlay",
        ovl.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(insp["block_size"], 4096, "{insp}");

    let scan = run_json_ok(&[
        "scan",
        "--source",
        img.to_str().unwrap(),
        "--overlay",
        ovl.to_str().unwrap(),
        "--catalog",
        catalog.to_str().unwrap(),
        "--json",
    ]);
    assert!(scan["candidates"].as_u64().unwrap() >= 2, "{scan}");

    let dump = run_json_ok(&[
        "dump",
        "--source",
        img.to_str().unwrap(),
        "--overlay",
        ovl.to_str().unwrap(),
        "--catalog",
        catalog.to_str().unwrap(),
        "--target",
        dump_dir.to_str().unwrap(),
        "--json",
    ]);
    let manifest_files = dump["files"].as_array().expect("manifest files");
    let find_sha = |suffix: &str| -> String {
        manifest_files
            .iter()
            .find(|f| f["path"].as_str().is_some_and(|p| p.ends_with(suffix)))
            .and_then(|f| f["content_sha256"].as_str())
            .map(str::to_owned)
            .unwrap_or_else(|| panic!("missing {suffix} in {dump}"))
    };
    assert_eq!(find_sha("hello.txt"), hello_sha);
    assert_eq!(find_sha("sub/data.bin"), data_sha);
    // Also verify the actual extracted bytes on disk match the original SHA-256.
    assert_eq!(sha256_file(&dump_dir.join("files/hello.txt")), hello_sha);
    assert_eq!(sha256_file(&dump_dir.join("files/sub/data.bin")), data_sha);

    let diff = run_json_ok(&[
        "diff",
        "--before",
        img.to_str().unwrap(),
        "--after",
        img.to_str().unwrap(),
        "--overlay",
        ovl.to_str().unwrap(),
        "--blocks",
        "--json",
    ]);
    assert!(
        diff["block_diff"]["changed_bytes"].as_u64().unwrap() > 0,
        "{diff}"
    );

    let _art = run_json_ok(&[
        "artifacts",
        "--source",
        img.to_str().unwrap(),
        "--overlay",
        ovl.to_str().unwrap(),
        "--json",
    ]);
    let _carve = run_json_ok(&[
        "carve",
        "--source",
        img.to_str().unwrap(),
        "--overlay",
        ovl.to_str().unwrap(),
        "--max-files",
        "10",
        "--json",
    ]);
    let report = run_json_ok(&[
        "report",
        "--source",
        img.to_str().unwrap(),
        "--overlay",
        ovl.to_str().unwrap(),
        "--include-check",
        "--out",
        report_html.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(report["check_ok"], true, "{report}");
    assert!(report_html.exists());

    // overlay inspect matches source and overlay SHA-256.
    let ov_insp = run_json_ok(&[
        "overlay",
        "inspect",
        "--source",
        img.to_str().unwrap(),
        "--overlay",
        ovl.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(ov_insp["format_version"], 1, "{ov_insp}");
    assert_eq!(ov_insp["source_matches"], true, "{ov_insp}");
    assert_eq!(ov_insp["overlay_sha256"], sha256_file(&ovl));
    assert!(ov_insp["total_changed_bytes"].as_u64().unwrap() >= 1024);

    // overlay apply --dry-run writes 0 bytes to source.
    let dry = run_json_ok(&[
        "overlay",
        "apply",
        "--source",
        img.to_str().unwrap(),
        "--overlay",
        ovl.to_str().unwrap(),
        "--dry-run",
        "--json",
    ]);
    assert_eq!(dry["applied"], false, "{dry}");
    assert_eq!(dry["bytes_written_to_source"], 0, "{dry}");
    assert_eq!(sha256_file(&img), orig_sha);

    // overlay apply with full confirmation + rollback backup -> e2fsck -fn exits 0.
    let applied = run_json_ok(&[
        "overlay",
        "apply",
        "--source",
        img.to_str().unwrap(),
        "--overlay",
        ovl.to_str().unwrap(),
        "--allow-write",
        "--i-understand-this-erases",
        img.to_str().unwrap(),
        "--backup",
        bak.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(applied["applied"], true, "{applied}");
    assert_eq!(applied["kernel_notified"], false, "{applied}");
    assert!(bak.exists());
    run_fsck("/sbin/e2fsck", &["-fn"], &img);

    // Double-applying the same overlay after commit is refused (OVERLAY_SOURCE_MISMATCH, exit 20).
    let reapply = run_necrofs(&[
        "overlay",
        "apply",
        "--source",
        img.to_str().unwrap(),
        "--overlay",
        ovl.to_str().unwrap(),
        "--allow-write",
        "--i-understand-this-erases",
        img.to_str().unwrap(),
        "--no-backup",
    ]);
    assert_eq!(reapply.status.code(), Some(20));
    assert!(String::from_utf8_lossy(&reapply.stderr).contains("OVERLAY_SOURCE_MISMATCH"));

    // Rollback restores exact original SHA-256.
    let rolled = run_json_ok(&[
        "overlay",
        "rollback",
        "--source",
        img.to_str().unwrap(),
        "--backup",
        bak.to_str().unwrap(),
        "--allow-write",
        "--i-understand-this-erases",
        img.to_str().unwrap(),
        "--no-backup",
        "--json",
    ]);
    assert_eq!(rolled["applied"], true, "{rolled}");
    assert_eq!(sha256_file(&img), orig_sha);

    // --- Part B: Orphan allocated block bit ---
    let (img_orph, _, _) = make_real_ext4(dir.path(), "ext4_orph", 160);
    let mut b = fs::read(&img_orph).unwrap();
    let bmap_blk = u32::from_le_bytes(b[4096..4100].try_into().unwrap()) as usize;
    let bmap_off = bmap_blk * 4096;
    for bit in 20000..30000usize {
        if b[bmap_off + bit / 8] & (1 << (bit % 8)) == 0 {
            b[bmap_off + bit / 8] |= 1 << (bit % 8);
            break;
        }
    }
    fs::write(&img_orph, &b).unwrap();
    let orph_sha = sha256_file(&img_orph);
    let orph_ovl = dir.path().join("ext4_orph.ovl");

    let orph_rep = run_json_ok(&[
        "check",
        "--source",
        img_orph.to_str().unwrap(),
        "--repair",
        "--shadow-overlay",
        orph_ovl.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(orph_rep["ok"], true, "{orph_rep}");
    assert_eq!(orph_rep["source_modified"], false, "{orph_rep}");
    assert_eq!(sha256_file(&img_orph), orph_sha);

    let orph_chk = run_json_ok(&[
        "check",
        "--source",
        img_orph.to_str().unwrap(),
        "--overlay",
        orph_ovl.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(orph_chk["ok"], true, "{orph_chk}");

    let _ = run_json_ok(&[
        "overlay",
        "apply",
        "--source",
        img_orph.to_str().unwrap(),
        "--overlay",
        orph_ovl.to_str().unwrap(),
        "--allow-write",
        "--i-understand-this-erases",
        img_orph.to_str().unwrap(),
        "--no-backup",
        "--json",
    ]);
    run_fsck("/sbin/e2fsck", &["-fn"], &img_orph);
}

#[test]
fn fat32_boot_and_fat2_shadow_repair_and_fs_put_overlay() {
    let dir = tempfile::tempdir().unwrap();

    // 1. Corrupt primary boot sector -> shadow repair -> preview -> apply -> fsck.vfat -n exit 0.
    let img_boot = make_real_fat32(dir.path(), "fat32_boot", 40);
    let mut b = fs::read(&img_boot).unwrap();
    b[0..512].fill(0);
    fs::write(&img_boot, &b).unwrap();
    let boot_sha = sha256_file(&img_boot);
    let boot_ovl = dir.path().join("fat32_boot.ovl");

    let rep = run_json_ok(&[
        "check",
        "--source",
        img_boot.to_str().unwrap(),
        "--repair",
        "--shadow-overlay",
        boot_ovl.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(rep["ok"], true, "{rep}");
    assert_eq!(rep["source_modified"], false, "{rep}");
    assert_eq!(sha256_file(&img_boot), boot_sha);

    assert_eq!(
        run_json_ok(&[
            "check",
            "--source",
            img_boot.to_str().unwrap(),
            "--overlay",
            boot_ovl.to_str().unwrap(),
            "--json"
        ])["ok"],
        true
    );

    let _ = run_json_ok(&[
        "overlay",
        "apply",
        "--source",
        img_boot.to_str().unwrap(),
        "--overlay",
        boot_ovl.to_str().unwrap(),
        "--dry-run",
        "--json",
    ]);
    assert_eq!(sha256_file(&img_boot), boot_sha);

    let _ = run_json_ok(&[
        "overlay",
        "apply",
        "--source",
        img_boot.to_str().unwrap(),
        "--overlay",
        boot_ovl.to_str().unwrap(),
        "--allow-write",
        "--i-understand-this-erases",
        img_boot.to_str().unwrap(),
        "--no-backup",
        "--json",
    ]);
    run_fsck("/sbin/fsck.vfat", &["-n"], &img_boot);

    // 2. Corrupt FAT2 copy -> shadow repair -> preview -> apply -> fsck.vfat -n exit 0.
    let img_f2 = make_real_fat32(dir.path(), "fat32_f2", 40);
    let mut b2 = fs::read(&img_f2).unwrap();
    let reserved = u16::from_le_bytes(b2[14..16].try_into().unwrap()) as usize;
    let fat_sectors = u32::from_le_bytes(b2[36..40].try_into().unwrap()) as usize;
    let fat2_off = (reserved + fat_sectors) * 512;
    b2[fat2_off + 20..fat2_off + 24].copy_from_slice(&0x0fff_ffffu32.to_le_bytes());
    fs::write(&img_f2, &b2).unwrap();
    let f2_sha = sha256_file(&img_f2);
    let f2_ovl = dir.path().join("fat32_f2.ovl");

    let rep2 = run_json_ok(&[
        "check",
        "--source",
        img_f2.to_str().unwrap(),
        "--repair",
        "--shadow-overlay",
        f2_ovl.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(rep2["ok"], true, "{rep2}");
    assert_eq!(sha256_file(&img_f2), f2_sha);
    let _ = run_json_ok(&[
        "overlay",
        "apply",
        "--source",
        img_f2.to_str().unwrap(),
        "--overlay",
        f2_ovl.to_str().unwrap(),
        "--allow-write",
        "--i-understand-this-erases",
        img_f2.to_str().unwrap(),
        "--no-backup",
        "--json",
    ]);
    run_fsck("/sbin/fsck.vfat", &["-n"], &img_f2);

    // 3. `fs put --shadow-overlay` -> verify via `inspect --live-tree --overlay` -> apply -> fsck.vfat -n exit 0.
    let img_fs = make_real_fat32(dir.path(), "fat32_put", 40);
    let payload = b"shadow fs put payload 123456\n";
    let payload_sha = sha256_bytes(payload);
    let local_file = dir.path().join("note.txt");
    fs::write(&local_file, payload).unwrap();
    let fs_sha = sha256_file(&img_fs);
    let fs_ovl = dir.path().join("fat32_put.ovl");

    let put_rep = run_json_ok(&[
        "fs",
        "put",
        "--source",
        img_fs.to_str().unwrap(),
        "--file",
        local_file.to_str().unwrap(),
        "--dest",
        "/NOTE.TXT",
        "--shadow-overlay",
        fs_ovl.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(put_rep["mode"], "shadow_overlay", "{put_rep}");
    assert_eq!(put_rep["source_modified"], false, "{put_rep}");
    assert_eq!(put_rep["bytes_written_to_source"], 0, "{put_rep}");
    assert_eq!(put_rep["kernel_notified"], false, "{put_rep}");
    assert_eq!(sha256_file(&img_fs), fs_sha);

    let insp = run_json_ok(&[
        "inspect",
        "--source",
        img_fs.to_str().unwrap(),
        "--overlay",
        fs_ovl.to_str().unwrap(),
        "--live-tree",
        "--json",
    ]);
    let entry = insp["live_tree"]
        .as_array()
        .expect("live_tree")
        .iter()
        .find(|e| {
            e["path"]
                .as_str()
                .is_some_and(|p| p.eq_ignore_ascii_case("/NOTE.TXT"))
        })
        .unwrap_or_else(|| panic!("missing NOTE.TXT in {insp}"));
    assert_eq!(entry["sha256"], payload_sha);

    let _ = run_json_ok(&[
        "overlay",
        "apply",
        "--source",
        img_fs.to_str().unwrap(),
        "--overlay",
        fs_ovl.to_str().unwrap(),
        "--allow-write",
        "--i-understand-this-erases",
        img_fs.to_str().unwrap(),
        "--no-backup",
        "--json",
    ]);
    run_fsck("/sbin/fsck.vfat", &["-n"], &img_fs);
}

#[test]
fn part_format_and_part_resize_shadow_overlay_preview_and_apply() {
    let dir = tempfile::tempdir().unwrap();

    // 1. `part format --shadow-overlay` on a GPT disk with an empty partition.
    let disk_fmt = make_empty_disk(dir.path(), "gpt_fmt", 80);
    let _ = run_json_ok(&[
        "part",
        "init",
        "--source",
        disk_fmt.to_str().unwrap(),
        "--scheme",
        "gpt",
        "--allow-write",
        "--i-understand-this-erases",
        disk_fmt.to_str().unwrap(),
        "--no-backup",
        "--json",
    ]);
    let _ = run_json_ok(&[
        "part",
        "add",
        "--source",
        disk_fmt.to_str().unwrap(),
        "--size",
        "40MiB",
        "--type",
        "linux",
        "--name",
        "DATA",
        "--allow-write",
        "--i-understand-this-erases",
        disk_fmt.to_str().unwrap(),
        "--no-backup",
        "--json",
    ]);
    let fmt_orig_sha = sha256_file(&disk_fmt);
    let fmt_ovl = dir.path().join("fmt.ovl");

    let fmt_rep = run_json_ok(&[
        "part",
        "format",
        "--source",
        disk_fmt.to_str().unwrap(),
        "--partition",
        "1",
        "--fs",
        "ext4",
        "--label",
        "SHADOW",
        "--shadow-overlay",
        fmt_ovl.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(fmt_rep["mode"], "shadow_overlay", "{fmt_rep}");
    assert_eq!(fmt_rep["source_modified"], false, "{fmt_rep}");
    assert_eq!(fmt_rep["bytes_written_to_source"], 0, "{fmt_rep}");
    assert_eq!(fmt_rep["kernel_notified"], false, "{fmt_rep}");
    assert_eq!(sha256_file(&disk_fmt), fmt_orig_sha);

    let dev_fmt = run_json_ok(&[
        "devices",
        "--source",
        disk_fmt.to_str().unwrap(),
        "--overlay",
        fmt_ovl.to_str().unwrap(),
    ]);
    let p1 = dev_fmt["regions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["partition"] == 1)
        .unwrap_or_else(|| panic!("missing partition 1 in {dev_fmt}"));
    assert_eq!(p1["fs"], "ext4", "{dev_fmt}");
    let p1_start = p1["start"].as_u64().unwrap() as usize;
    let p1_len = p1["length"].as_u64().unwrap() as usize;

    let chk_fmt = run_json_ok(&[
        "check",
        "--source",
        disk_fmt.to_str().unwrap(),
        "--partition",
        "1",
        "--overlay",
        fmt_ovl.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(chk_fmt["ok"], true, "{chk_fmt}");

    let _ = run_json_ok(&[
        "overlay",
        "apply",
        "--source",
        disk_fmt.to_str().unwrap(),
        "--overlay",
        fmt_ovl.to_str().unwrap(),
        "--allow-write",
        "--i-understand-this-erases",
        disk_fmt.to_str().unwrap(),
        "--no-backup",
        "--json",
    ]);
    let slice_ext4 = dir.path().join("p1_ext4.img");
    let full = fs::read(&disk_fmt).unwrap();
    fs::write(&slice_ext4, &full[p1_start..p1_start + p1_len]).unwrap();
    run_fsck("/sbin/e2fsck", &["-fn"], &slice_ext4);

    // 2. `part resize --shadow-overlay` growing a real Ext4 partition from 40 MiB -> 60 MiB.
    let disk_rsz = make_empty_disk(dir.path(), "gpt_rsz", 80);
    let _ = run_json_ok(&[
        "part",
        "init",
        "--source",
        disk_rsz.to_str().unwrap(),
        "--scheme",
        "gpt",
        "--allow-write",
        "--i-understand-this-erases",
        disk_rsz.to_str().unwrap(),
        "--no-backup",
        "--json",
    ]);
    let _ = run_json_ok(&[
        "part",
        "add",
        "--source",
        disk_rsz.to_str().unwrap(),
        "--size",
        "40MiB",
        "--type",
        "linux",
        "--allow-write",
        "--i-understand-this-erases",
        disk_rsz.to_str().unwrap(),
        "--no-backup",
        "--json",
    ]);
    let _ = run_json_ok(&[
        "part",
        "format",
        "--source",
        disk_rsz.to_str().unwrap(),
        "--partition",
        "1",
        "--fs",
        "ext4",
        "--allow-write",
        "--i-understand-this-erases",
        disk_rsz.to_str().unwrap(),
        "--no-backup",
        "--json",
    ]);
    let rsz_orig_sha = sha256_file(&disk_rsz);
    let rsz_ovl = dir.path().join("rsz.ovl");

    let rsz_rep = run_json_ok(&[
        "part",
        "resize",
        "--source",
        disk_rsz.to_str().unwrap(),
        "--partition",
        "1",
        "--size",
        "60MiB",
        "--shadow-overlay",
        rsz_ovl.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(rsz_rep["mode"], "shadow_overlay", "{rsz_rep}");
    assert_eq!(rsz_rep["source_modified"], false, "{rsz_rep}");
    assert_eq!(rsz_rep["bytes_written_to_source"], 0, "{rsz_rep}");
    assert_eq!(rsz_rep["kernel_notified"], false, "{rsz_rep}");
    assert_eq!(sha256_file(&disk_rsz), rsz_orig_sha);

    let dev_rsz = run_json_ok(&[
        "devices",
        "--source",
        disk_rsz.to_str().unwrap(),
        "--overlay",
        rsz_ovl.to_str().unwrap(),
    ]);
    let rsz_p1 = dev_rsz["regions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["partition"] == 1)
        .unwrap();
    assert_eq!(rsz_p1["length"], 60 * 1024 * 1024, "{dev_rsz}");
    assert_eq!(rsz_p1["fs"], "ext4", "{dev_rsz}");
    let r_start = rsz_p1["start"].as_u64().unwrap() as usize;
    let r_len = rsz_p1["length"].as_u64().unwrap() as usize;

    let chk_rsz = run_json_ok(&[
        "check",
        "--source",
        disk_rsz.to_str().unwrap(),
        "--partition",
        "1",
        "--overlay",
        rsz_ovl.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(chk_rsz["ok"], true, "{chk_rsz}");

    let _ = run_json_ok(&[
        "overlay",
        "apply",
        "--source",
        disk_rsz.to_str().unwrap(),
        "--overlay",
        rsz_ovl.to_str().unwrap(),
        "--allow-write",
        "--i-understand-this-erases",
        disk_rsz.to_str().unwrap(),
        "--no-backup",
        "--json",
    ]);
    let slice_ext4_rsz = dir.path().join("p1_ext4_rsz.img");
    let full_rsz = fs::read(&disk_rsz).unwrap();
    fs::write(&slice_ext4_rsz, &full_rsz[r_start..r_start + r_len]).unwrap();
    run_fsck("/sbin/e2fsck", &["-fn"], &slice_ext4_rsz);
}

#[test]
fn shadow_overlay_safety_refusals_and_agent_mode_rules() {
    let dir = tempfile::tempdir().unwrap();
    let img = make_real_fat32(dir.path(), "safety_a", 40);
    let other = make_real_fat32(dir.path(), "safety_b", 40);
    let mut b = fs::read(&img).unwrap();
    b[0..512].fill(0);
    fs::write(&img, &b).unwrap();
    let orig_sha = sha256_file(&img);
    let other_sha = sha256_file(&other);
    let ovl = dir.path().join("agent_fix.ovl");

    // `--agent` ALLOWS `--shadow-overlay`.
    let agent_shadow = run_agent_result(
        &[
            "--agent",
            "check",
            "--source",
            img.to_str().unwrap(),
            "--repair",
            "--shadow-overlay",
            ovl.to_str().unwrap(),
        ],
        0,
    );
    assert_eq!(agent_shadow["ok"], true, "{agent_shadow}");
    assert_eq!(
        agent_shadow["summary"]["source_modified"], false,
        "{agent_shadow}"
    );
    assert_eq!(sha256_file(&img), orig_sha);

    // `--agent` ALLOWS `overlay inspect` and `overlay apply --dry-run`.
    let agent_insp = run_agent_result(
        &[
            "--agent",
            "overlay",
            "inspect",
            "--source",
            img.to_str().unwrap(),
            "--overlay",
            ovl.to_str().unwrap(),
        ],
        0,
    );
    assert_eq!(agent_insp["ok"], true, "{agent_insp}");

    let agent_dry = run_agent_result(
        &[
            "--agent",
            "overlay",
            "apply",
            "--source",
            img.to_str().unwrap(),
            "--overlay",
            ovl.to_str().unwrap(),
            "--dry-run",
        ],
        0,
    );
    assert_eq!(agent_dry["ok"], true, "{agent_dry}");
    assert_eq!(agent_dry["summary"]["bytes_written_to_source"], 0);

    // `--agent` REFUSES `overlay apply --allow-write --i-understand-this-erases ...` (exit 22, HUMAN_REQUIRED).
    let agent_refused = run_agent_result(
        &[
            "--agent",
            "overlay",
            "apply",
            "--source",
            img.to_str().unwrap(),
            "--overlay",
            ovl.to_str().unwrap(),
            "--allow-write",
            "--i-understand-this-erases",
            img.to_str().unwrap(),
        ],
        22,
    );
    assert_eq!(agent_refused["error"]["code"], "HUMAN_REQUIRED");
    assert_eq!(sha256_file(&img), orig_sha);

    // Mismatched source refused with exit 20 (`OVERLAY_SOURCE_MISMATCH`) and 0 bytes written.
    for cmd in [
        vec![
            "overlay",
            "inspect",
            "--source",
            other.to_str().unwrap(),
            "--overlay",
            ovl.to_str().unwrap(),
        ],
        vec![
            "overlay",
            "apply",
            "--source",
            other.to_str().unwrap(),
            "--overlay",
            ovl.to_str().unwrap(),
            "--dry-run",
        ],
        vec![
            "overlay",
            "apply",
            "--source",
            other.to_str().unwrap(),
            "--overlay",
            ovl.to_str().unwrap(),
            "--allow-write",
            "--i-understand-this-erases",
            other.to_str().unwrap(),
        ],
        vec![
            "check",
            "--source",
            other.to_str().unwrap(),
            "--overlay",
            ovl.to_str().unwrap(),
        ],
    ] {
        let out = run_necrofs(&cmd);
        assert_eq!(out.status.code(), Some(20), "cmd={cmd:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("OVERLAY_SOURCE_MISMATCH"),
            "stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    assert_eq!(sha256_file(&other), other_sha);

    // `--shadow-overlay` pointing onto `--source` refused (exit 20).
    let on_src = run_necrofs(&[
        "check",
        "--source",
        img.to_str().unwrap(),
        "--repair",
        "--shadow-overlay",
        img.to_str().unwrap(),
    ]);
    assert_eq!(on_src.status.code(), Some(20));
    assert_eq!(sha256_file(&img), orig_sha);

    // Ambiguous flag combinations refused (exit 2).
    let ambig = run_necrofs(&[
        "check",
        "--source",
        img.to_str().unwrap(),
        "--repair",
        "--shadow-overlay",
        dir.path().join("x.ovl").to_str().unwrap(),
        "--allow-write",
    ]);
    assert_eq!(ambig.status.code(), Some(2));

    let comb = run_necrofs(&[
        "check",
        "--source",
        img.to_str().unwrap(),
        "--repair",
        "--overlay",
        ovl.to_str().unwrap(),
    ]);
    assert_eq!(comb.status.code(), Some(2));

    // Read-only container (VHD) refuses `overlay apply` (exit 20, READONLY_CONTAINER).
    let vhd = dir.path().join("disk.vhd");
    fs::write(&vhd, containers::build_vhd_fixed(&vec![0u8; 65536])).unwrap();
    let ro_out = run_necrofs(&[
        "overlay",
        "apply",
        "--source",
        vhd.to_str().unwrap(),
        "--overlay",
        ovl.to_str().unwrap(),
        "--allow-write",
        "--i-understand-this-erases",
        vhd.to_str().unwrap(),
    ]);
    assert_eq!(ro_out.status.code(), Some(20));
    assert!(String::from_utf8_lossy(&ro_out.stderr).contains("READONLY_CONTAINER"));

    // Public library API (`necrofs::api::overlay`) works directly.
    let lib_insp = necrofs::api::overlay::inspect_overlay(&img, &ovl).unwrap();
    assert_eq!(lib_insp.format_version, 1);
    assert!(lib_insp.source_matches);
    let lib_dry = necrofs::api::overlay::apply_overlay(
        &img,
        &ovl,
        &necrofs::api::overlay::OverlayApplyOptions {
            dry_run: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!lib_dry.applied);
    assert_eq!(lib_dry.bytes_written_to_source, 0);
}
