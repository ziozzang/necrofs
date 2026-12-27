//! End-to-end integration tests for `necrofs wipe` across Ext4, FAT32, exFAT, NTFS, HFS+, and APFS.
//! Runs the real `necrofs` binary strictly on synthetic images (and a disposable unpacked copy of
//! the committed Ext4 fixture F1). Never touches `/dev`, `mount`, `losetup`, `mkfs`, or `sudo`.

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{fs, path::Path, process::Command};

#[path = "common/ext.rs"]
mod ext_fx;
#[path = "common/fat.rs"]
mod fat_fx;
#[path = "common/mac.rs"]
mod mac_fx;
#[path = "common/ntfs.rs"]
mod ntfs_fx;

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

fn all_zero(slice: &[u8]) -> bool {
    slice.iter().all(|&b| b == 0)
}

fn has_warning(val: &Value, code: &str) -> bool {
    val["warnings"].as_array().is_some_and(|arr| {
        arr.iter()
            .any(|w| w.as_str().is_some_and(|s| s.contains(code)))
    })
}

fn live_file_sha(img: &str, path: &str) -> Option<String> {
    let (code, out, err) = run(&["inspect", "--source", img, "--live-tree", "--json"]);
    assert_eq!(code, 0, "inspect failed: {err}");
    let ins: Value = serde_json::from_str(&out).expect("inspect json");
    ins["live_tree"].as_array().and_then(|arr| {
        arr.iter()
            .find(|e| e["path"].as_str() == Some(path))
            .and_then(|e| e["sha256"].as_str().map(str::to_owned))
    })
}

fn scan_and_dump(img: &str, workdir: &Path, tag: &str) -> (Value, std::path::PathBuf) {
    let cat = workdir.join(format!("{tag}.sqlite"));
    let out_dir = workdir.join(format!("{tag}-dump"));
    let (code, out, err) = run(&[
        "scan",
        "--full",
        "--source",
        img,
        "--catalog",
        cat.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "scan failed ({tag}): {err}");
    let scan_val: Value = serde_json::from_str(&out).expect("scan json");
    let (dcode, _dout, derr) = run(&[
        "dump",
        "--catalog",
        cat.to_str().unwrap(),
        "--source",
        img,
        "--target",
        out_dir.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(dcode, 0, "dump failed ({tag}): {derr}");
    (scan_val, out_dir)
}

fn find_dumped_file(root: &Path, name: &str) -> Option<std::path::PathBuf> {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.file_name().and_then(|n| n.to_str()) == Some(name) {
                return Some(p);
            }
        }
    }
    None
}

fn scan_has_path(img: &str, workdir: &Path, tag: &str, needle: &str) -> bool {
    let cat = workdir.join(format!("{tag}.sqlite"));
    let (code, _out, err) = run(&[
        "scan",
        "--full",
        "--source",
        img,
        "--catalog",
        cat.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "scan failed ({tag}): {err}");
    let (fcode, fout, ferr) = run(&[
        "filter",
        "--source",
        img,
        "--catalog",
        cat.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(fcode, 0, "filter failed ({tag}): {ferr}");
    fout.contains(needle)
}

fn assert_all_jbd2_csums_ok(img: &str) {
    let (code, out, err) = run(&["journal", "--source", img, "--json"]);
    assert_eq!(code, 0, "journal failed: {err}");
    let j: Value = serde_json::from_str(&out).expect("journal json");
    if let Some(txs) = j["transactions"].as_array() {
        for tx in txs {
            if let Some(copies) = tx["copies"].as_array() {
                for copy in copies {
                    if let Some(ok) = copy["csum_ok"].as_bool() {
                        assert!(ok, "JBD2 copy checksum bad: {copy}");
                    }
                }
            }
        }
    }
}

fn assert_no_needle(bytes: &[u8], needle: &[u8], label: &str) {
    assert!(
        !bytes.windows(needle.len()).any(|w| w == needle),
        "{label} still found in image bytes"
    );
}

#[test]
fn wipe_safety_gates_refuse_unsafe_invocations_without_touching_source() {
    let dir = tempfile::tempdir().unwrap();
    let img_path = dir.path().join("ext4-gates.img");
    let fix = ext_fx::build_ext4_image(true);
    fs::write(&img_path, &fix.bytes).unwrap();
    let before = sha256_file(&img_path);
    let img = img_path.to_str().unwrap();

    // 1. Default invocation is dry-run: 0 bytes written, reports ranges + SSD caveat.
    let (code, out, err) = run(&["wipe", "--source", img, "--match", "secret.txt", "--json"]);
    assert_eq!(code, 0, "{err}");
    let dry: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(dry["mode"], "dry_run");
    assert_eq!(dry["applied"], false);
    assert!(dry["bytes_zeroed"].as_u64().unwrap_or(0) > 0);
    assert!(dry["journal_blocks_scrubbed"].as_u64().unwrap_or(0) > 0);
    assert!(has_warning(&dry, "SSD_WEAR_LEVELING_CAVEAT"));
    assert_eq!(sha256_file(&img_path), before);

    // 2. Explicit --dry-run even with --allow-write writes 0 bytes.
    let (code, out, err) = run(&[
        "wipe",
        "--source",
        img,
        "--match",
        "secret.txt",
        "--allow-write",
        "--dry-run",
        "--json",
    ]);
    assert_eq!(code, 0, "{err}");
    let dry2: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(dry2["mode"], "dry_run");
    assert_eq!(dry2["applied"], false);
    assert_eq!(sha256_file(&img_path), before);

    // 3. Only --allow-write (missing --i-understand-this-erases) refuses with 0 bytes written.
    let (code, _out, _err) = run(&[
        "wipe",
        "--source",
        img,
        "--match",
        "secret.txt",
        "--allow-write",
        "--json",
    ]);
    assert_ne!(code, 0);
    assert_eq!(sha256_file(&img_path), before);

    // 4. Only --i-understand-this-erases (missing --allow-write) refuses with 0 bytes written.
    let (code, _out, _err) = run(&[
        "wipe",
        "--source",
        img,
        "--match",
        "secret.txt",
        "--i-understand-this-erases",
        "--json",
    ]);
    assert_ne!(code, 0);
    assert_eq!(sha256_file(&img_path), before);

    // 5. --agent unconditionally refuses --allow-write with exit 22 / HUMAN_REQUIRED.
    let (code, out, err) = run(&[
        "--agent",
        "wipe",
        "--source",
        img,
        "--match",
        "secret.txt",
        "--allow-write",
        "--i-understand-this-erases",
    ]);
    assert_eq!(code, 22, "stdout={out} stderr={err}");
    let agent_err: Value = serde_json::from_str(out.lines().last().unwrap()).unwrap();
    assert_eq!(agent_err["error"]["code"], "HUMAN_REQUIRED");
    assert_eq!(sha256_file(&img_path), before);

    // 6. --agent refuses even --i-understand-this-erases alone.
    let (code, out, err) = run(&[
        "--agent",
        "wipe",
        "--source",
        img,
        "--match",
        "secret.txt",
        "--i-understand-this-erases",
    ]);
    assert_eq!(code, 22, "stdout={out} stderr={err}");
    let agent_err2: Value = serde_json::from_str(out.lines().last().unwrap()).unwrap();
    assert_eq!(agent_err2["error"]["code"], "HUMAN_REQUIRED");
    assert_eq!(sha256_file(&img_path), before);

    // 7. --agent allows --dry-run safely.
    let (code, out, err) = run(&[
        "--agent",
        "wipe",
        "--source",
        img,
        "--match",
        "secret.txt",
        "--dry-run",
    ]);
    assert_eq!(code, 0, "stdout={out} stderr={err}");
    assert_eq!(sha256_file(&img_path), before);

    // 8. --out-image refuses existing file and refuses source path itself.
    let existing = dir.path().join("exists.img");
    fs::write(&existing, b"keep").unwrap();
    let (code, _out, _err) = run(&[
        "wipe",
        "--source",
        img,
        "--match",
        "secret.txt",
        "--out-image",
        existing.to_str().unwrap(),
    ]);
    assert_ne!(code, 0);
    assert_eq!(fs::read(&existing).unwrap(), b"keep");

    let (code, _out, _err) = run(&[
        "wipe",
        "--source",
        img,
        "--match",
        "secret.txt",
        "--out-image",
        img,
    ]);
    assert_ne!(code, 0);
    assert_eq!(sha256_file(&img_path), before);
}

#[test]
fn wipe_ext4_csum_v3_and_v2_preserve_live_other_deleted_and_journal_checksums() {
    for csum_v3 in [true, false] {
        let label = if csum_v3 { "v3" } else { "v2" };
        let dir = tempfile::tempdir().unwrap();
        let src_path = dir.path().join(format!("ext4-{label}.img"));
        let copy_path = dir.path().join(format!("ext4-{label}-clean.img"));
        let fix = ext_fx::build_ext4_image(csum_v3);
        fs::write(&src_path, &fix.bytes).unwrap();
        let orig_sha = sha256_file(&src_path);
        let src = src_path.to_str().unwrap();
        let copy = copy_path.to_str().unwrap();

        // Sanity: before wipe, inspect dry-run + journal + scan on synthetic Ext4.
        if !scan_has_path(src, dir.path(), &format!("before-{label}"), "secret.txt") {
            let (_, jout, jerr) = run(&["journal", "--source", src, "--json"]);
            let (_, wout, werr) =
                run(&["wipe", "--source", src, "--match", "secret.txt", "--json"]);
            panic!(
                "ext4 {label}: secret.txt missing from baseline scan!\njournal={jout} {jerr}\nwipe={wout} {werr}"
            );
        }

        // --out-image leaves source byte-for-byte unchanged.
        let (code, out, err) = run(&[
            "wipe",
            "--source",
            src,
            "--match",
            "secret.txt",
            "--out-image",
            copy,
            "--json",
        ]);
        assert_eq!(code, 0, "ext4 {label} out-image failed: {err}");
        let res: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(res["mode"], "out_image");
        assert_eq!(res["applied"], true);
        assert!(has_warning(&res, "SSD_WEAR_LEVELING_CAVEAT"));
        assert_eq!(sha256_file(&src_path), orig_sha);

        // Verify sanitized copy: secret.txt data block zeroed, filename scrubbed, journal valid.
        let copy_bytes = fs::read(&copy_path).unwrap();
        let s_off = ext_fx::SECRET_DATA_BLK as usize * ext_fx::BS;
        assert!(all_zero(&copy_bytes[s_off..s_off + ext_fx::BS]));
        assert_no_needle(
            &copy_bytes,
            b"TOP-SECRET-EXT4-TARGET-TO-ZEROFILL!",
            "secret payload",
        );
        assert_no_needle(&copy_bytes, b"secret.txt", "secret filename");
        assert!(!scan_has_path(
            copy,
            dir.path(),
            &format!("after-copy-{label}"),
            "secret.txt"
        ));
        assert_all_jbd2_csums_ok(copy);

        // Live file and other deleted file stay 100% SHA-256 intact.
        assert_eq!(
            live_file_sha(copy, "/live.txt").as_deref(),
            Some(sha256_bytes(&fix.live_data).as_str())
        );
        let (_sc, dump_dir) = scan_and_dump(copy, dir.path(), &format!("dump-{label}"));
        let other = find_dumped_file(&dump_dir, "other_del.txt")
            .expect("other_del.txt must remain recoverable");
        assert_eq!(sha256_file(&other), sha256_bytes(&fix.other_deleted_data));

        // Now test in-place wipe of secret.txt AND shared_del.txt (shared block 30 MUST be skipped!).
        let (code, out, err) = run(&[
            "wipe",
            "--source",
            src,
            "--match",
            "secret.txt",
            "--match",
            "shared_del.txt",
            "--allow-write",
            "--i-understand-this-erases",
            "--json",
        ]);
        assert_eq!(code, 0, "ext4 {label} in-place failed: {err}");
        let inplace: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(inplace["mode"], "in_place");
        assert_eq!(inplace["applied"], true);
        assert!(
            inplace["skipped_shared"]
                .as_array()
                .is_some_and(|a| !a.is_empty()),
            "shared block 30 must be recorded as skipped: {inplace}"
        );
        assert_all_jbd2_csums_ok(src);
        assert_eq!(
            live_file_sha(src, "/live.txt").as_deref(),
            Some(sha256_bytes(&fix.live_data).as_str())
        );
        assert!(!scan_has_path(
            src,
            dir.path(),
            &format!("after-ip-{label}"),
            "secret.txt"
        ));
        let (_sc2, dump_dir2) = scan_and_dump(src, dir.path(), &format!("dump-ip-{label}"));
        let other2 = find_dumped_file(&dump_dir2, "other_del.txt").expect("other_del.txt intact");
        assert_eq!(sha256_file(&other2), sha256_bytes(&fix.other_deleted_data));

        // --clear-journal zeroes JBD2 blocks cleanly.
        let (code, out, err) = run(&[
            "wipe",
            "--source",
            src,
            "--clear-journal",
            "--allow-write",
            "--i-understand-this-erases",
            "--json",
        ]);
        assert_eq!(code, 0, "ext4 {label} clear-journal failed: {err}");
        let clr: Value = serde_json::from_str(&out).unwrap();
        assert!(clr["journal_cleared"].as_bool() == Some(true));
        let final_bytes = fs::read(&src_path).unwrap();
        let jbase = ext_fx::JOURNAL_START_BLK as usize * ext_fx::BS;
        let jend = jbase + ext_fx::JOURNAL_BLOCKS as usize * ext_fx::BS;
        // Ring blocks (jblk 1..maxlen) are zeroed; jblk 0 superblock stays valid with s_start = 0.
        assert!(all_zero(&final_bytes[jbase + ext_fx::BS..jend]));
        let (jcode, jout, jerr) = run(&["journal", "--source", src, "--json"]);
        assert_eq!(jcode, 0, "journal after clear-journal failed: {jerr}");
        let jval: Value = serde_json::from_str(&jout).unwrap();
        assert_eq!(jval["start"], 0);
        assert!(jval["transactions"].as_array().unwrap().is_empty());
    }
}

#[test]
fn wipe_ext4_real_kernel_fixture_f1_copy_keeps_csums_and_other_files_intact() {
    let dir = tempfile::tempdir().unwrap();
    let img_path = dir.path().join("f1-copy.img");
    let packed = fs::File::open(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/images/F1/deleted.img.zst"),
    )
    .expect("open F1 fixture");
    let mut dec = ruzstd::decoding::StreamingDecoder::new(packed).expect("zstd decode");
    std::io::copy(&mut dec, &mut fs::File::create(&img_path).unwrap()).unwrap();
    let img = img_path.to_str().unwrap();

    // Check baseline hashes of live files from F1 expected.json.
    let exp: Value = serde_json::from_str(
        &fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/images/F1/expected.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let target_live = "/study/plain.mat";
    let expected_analyze = exp["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"] == "/study/analyze.py")
        .unwrap()["sha256"]
        .as_str()
        .unwrap()
        .to_owned();

    // Wipe a single file inside the real kernel-created Ext4 image (metadata_csum + csum_v3).
    let (code, out, err) = run(&[
        "wipe",
        "--source",
        img,
        "--match",
        target_live,
        "--allow-write",
        "--i-understand-this-erases",
        "--json",
    ]);
    assert_eq!(code, 0, "F1 wipe failed: {err}");
    let res: Value = serde_json::from_str(&out).unwrap();
    assert!(
        res["bytes_zeroed"].as_u64().unwrap_or(0) > 0
            && res["bytes_rewritten"].as_u64().unwrap_or(0) > 0
    );
    assert_all_jbd2_csums_ok(img);
    assert!(!scan_has_path(img, dir.path(), "f1-after", "plain.mat"));
    let (_sc, dump_dir) = scan_and_dump(img, dir.path(), "f1-dump");
    let analyze = find_dumped_file(&dump_dir, "analyze.py")
        .expect("/study/analyze.py must remain recoverable in F1");
    assert_eq!(sha256_file(&analyze), expected_analyze);
}

#[test]
fn wipe_fat32_and_exfat_scrub_mid_dir_and_preserve_neighbors() {
    // --- FAT32 with VFAT LFN, mid-directory target ---
    let dir = tempfile::tempdir().unwrap();
    let mut f = fat_fx::Fat::new(32);
    let live_data = fat_fx::pattern(5000, 0x11);
    let secret_data = b"FAT32-SECRET-PAYLOAD-WIPED!!".repeat(200);
    let other_del_data = fat_fx::pattern(4500, 0x33);

    f.file(
        fat_fx::Dir::Root,
        Some("live_keep.txt"),
        b"LIVEKEEPTXT",
        &live_data,
        false,
    );
    let secret_e = f.file(
        fat_fx::Dir::Root,
        Some("secret_long_name.txt"),
        b"SECRET~1TXT",
        &secret_data,
        false,
    );
    let other_e = f.file(
        fat_fx::Dir::Root,
        Some("other_deleted.txt"),
        b"OTHERD~1TXT",
        &other_del_data,
        false,
    );
    f.delete(&secret_e);
    f.delete(&other_e);

    let fat_path = dir.path().join("fat32.img");
    fs::write(&fat_path, &f.img).unwrap();
    let fat_s = fat_path.to_str().unwrap();
    let fat_out = dir.path().join("fat32-clean.img");
    let before = sha256_file(&fat_path);

    let (code, out, err) = run(&[
        "wipe",
        "--source",
        fat_s,
        "--match",
        "secret_long_name.txt",
        "--out-image",
        fat_out.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "FAT32 out-image failed: {err}");
    let res: Value = serde_json::from_str(&out).unwrap();
    assert!(has_warning(&res, "SSD_WEAR_LEVELING_CAVEAT"));
    assert_eq!(sha256_file(&fat_path), before);

    let clean_bytes = fs::read(&fat_out).unwrap();
    for &c in &secret_e.clusters {
        let off = f.cluster_offset(c);
        assert!(all_zero(&clean_bytes[off..off + f.cluster_bytes()]));
    }
    assert_no_needle(
        &clean_bytes,
        b"FAT32-SECRET-PAYLOAD-WIPED!!",
        "FAT32 secret",
    );
    assert!(!scan_has_path(
        fat_out.to_str().unwrap(),
        dir.path(),
        "fat32-after",
        "secret_long_name"
    ));
    assert_eq!(
        live_file_sha(fat_out.to_str().unwrap(), "/live_keep.txt").as_deref(),
        Some(sha256_bytes(&live_data).as_str())
    );
    let (_sc, dump_dir) = scan_and_dump(fat_out.to_str().unwrap(), dir.path(), "fat32-dump");
    let other_p = find_dumped_file(&dump_dir, "other_deleted.txt")
        .expect("other_deleted.txt must stay recoverable after mid-dir wipe");
    assert_eq!(sha256_file(&other_p), sha256_bytes(&other_del_data));

    // --- exFAT with NoFatChain + FAT-chained, mid-directory target ---
    let mut x = fat_fx::ExFat::new();
    let x_live = fat_fx::pattern(5000, 0x44);
    let x_secret = b"EXFAT-SECRET-PAYLOAD-WIPED!!".repeat(200);
    let x_other = fat_fx::pattern(5000, 0x66);
    x.file(x.root, "live_exfat.bin", &x_live, true, false);
    let x_secret_e = x.file(x.root, "target_secret.bin", &x_secret, true, false);
    let x_other_e = x.file(x.root, "keep_deleted.bin", &x_other, false, true);
    x.delete(&x_secret_e);
    x.delete(&x_other_e);

    let ex_path = dir.path().join("exfat.img");
    fs::write(&ex_path, &x.img).unwrap();
    let ex_s = ex_path.to_str().unwrap();

    let (code, out, err) = run(&[
        "wipe",
        "--source",
        ex_s,
        "--match",
        "target_secret.bin",
        "--allow-write",
        "--i-understand-this-erases",
        "--json",
    ]);
    assert_eq!(code, 0, "exFAT in-place failed: {err}");
    let ex_res: Value = serde_json::from_str(&out).unwrap();
    assert!(ex_res["bytes_zeroed"].as_u64().unwrap_or(0) > 0);

    let ex_after = fs::read(&ex_path).unwrap();
    for &c in &x_secret_e.clusters {
        let off = x.cluster_offset(c);
        assert!(all_zero(&ex_after[off..off + x.cluster]));
    }
    assert_no_needle(&ex_after, b"EXFAT-SECRET-PAYLOAD-WIPED!!", "exFAT secret");
    assert!(!scan_has_path(
        ex_s,
        dir.path(),
        "exfat-after",
        "target_secret.bin"
    ));
    assert_eq!(
        live_file_sha(ex_s, "/live_exfat.bin").as_deref(),
        Some(sha256_bytes(&x_live).as_str())
    );
    let (_xsc, xdump) = scan_and_dump(ex_s, dir.path(), "exfat-dump");
    let xkeep = find_dumped_file(&xdump, "keep_deleted.bin")
        .expect("keep_deleted.bin must remain recoverable on exFAT");
    assert_eq!(sha256_file(&xkeep), sha256_bytes(&x_other));
}

#[test]
fn wipe_ntfs_scrubs_clusters_mft_usn_and_logfile_without_damaging_neighbors() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = ntfs_fx::NtfsBuilder::new("WIPE-NTFS");

    let live_data = ntfs_fx::pattern(5000, 0x21);
    let secret_res = b"NTFS-RESIDENT-SECRET-TO-ERASE!!".to_vec();
    let secret_nonres = b"NTFS-NONRES-SECRET-TO-ERASE!!!!".repeat(200);
    let other_del = ntfs_fx::pattern(4800, 0x55);

    // Live file occupies cluster `live_lcn`.
    let (_live_rec, live_allocs) = b.add_non_resident_file(5, "live.bin", &live_data, 1);
    let (live_lcn, live_cnt) = live_allocs[0];

    // Target deleted resident file with ADS and USN record.
    b.add_deleted_resident(
        5,
        "secret_res.txt",
        &secret_res,
        Some(("ads", b"SECRET-ADS-STREAM")),
        Some(ntfs_fx::SAMPLE_UNIX_TIME + 10),
    );

    // Target deleted non-resident file with USN record & distinct LogFile LSN.
    let sec_lcn = b.alloc_clusters(2);
    b.write_cluster(sec_lcn, &secret_nonres);
    b.mark_range(sec_lcn, 2, false); // free after deletion
    b.add_deleted_non_resident(
        5,
        "secret_big.bin",
        secret_nonres.len() as u64,
        &[(2, Some(sec_lcn))],
        490,
        Some(ntfs_fx::SAMPLE_UNIX_TIME + 20),
        true,
    );

    // Surviving deleted non-resident file.
    let oth_lcn = b.alloc_clusters(2);
    b.write_cluster(oth_lcn, &other_del);
    b.mark_range(oth_lcn, 2, false);
    b.add_deleted_non_resident(
        5,
        "keep_other.bin",
        other_del.len() as u64,
        &[(2, Some(oth_lcn))],
        495,
        Some(ntfs_fx::SAMPLE_UNIX_TIME + 30),
        false,
    );

    // Reused deleted file referencing live_lcn (must NOT wipe live_lcn!).
    b.add_deleted_non_resident(
        5,
        "reused_del.bin",
        live_data.len() as u64,
        &[(live_cnt, Some(live_lcn))],
        496,
        Some(ntfs_fx::SAMPLE_UNIX_TIME + 40),
        false,
    );

    let img_bytes = b.finish();
    let img_path = dir.path().join("ntfs.img");
    fs::write(&img_path, &img_bytes).unwrap();
    let img = img_path.to_str().unwrap();

    // Baseline check: secret files appear before wipe.
    assert!(scan_has_path(
        img,
        dir.path(),
        "ntfs-before",
        "secret_big.bin"
    ));

    let (code, out, err) = run(&[
        "wipe",
        "--source",
        img,
        "--match",
        "secret_res.txt",
        "--match",
        "secret_big.bin",
        "--match",
        "reused_del.bin",
        "--allow-write",
        "--i-understand-this-erases",
        "--json",
    ]);
    assert_eq!(code, 0, "NTFS wipe failed: {err}");
    let res: Value = serde_json::from_str(&out).unwrap();
    assert!(has_warning(&res, "SSD_WEAR_LEVELING_CAVEAT"));
    assert!(
        res["skipped_shared"]
            .as_array()
            .is_some_and(|a| !a.is_empty())
    );

    let after = fs::read(&img_path).unwrap();
    let sec_off = sec_lcn as usize * ntfs_fx::CLUSTER_SIZE;
    assert!(all_zero(
        &after[sec_off..sec_off + 2 * ntfs_fx::CLUSTER_SIZE]
    ));
    assert_no_needle(
        &after,
        b"NTFS-RESIDENT-SECRET-TO-ERASE!!",
        "NTFS resident secret",
    );
    assert_no_needle(&after, b"SECRET-ADS-STREAM", "NTFS ADS secret");
    assert_no_needle(
        &after,
        b"NTFS-NONRES-SECRET-TO-ERASE!!!!",
        "NTFS non-resident secret",
    );
    assert_no_needle(
        &after,
        &ntfs_fx::utf16le("secret_big.bin"),
        "NTFS UTF-16 name in MFT/USN",
    );
    assert_no_needle(
        &after,
        &ntfs_fx::utf16le("secret_res.txt"),
        "NTFS UTF-16 res name",
    );

    // Verify journal has no FIXUP_MISMATCH warnings.
    let (jcode, jout, jerr) = run(&["journal", "--source", img, "--json"]);
    assert_eq!(jcode, 0, "NTFS journal failed: {jerr}");
    let jval: Value = serde_json::from_str(&jout).unwrap();
    assert!(
        !has_warning(&jval, "FIXUP_MISMATCH"),
        "unexpected fixup warning: {jval}"
    );

    // Verify targets gone, live.bin and keep_other.bin 100% SHA-256 intact.
    assert!(!scan_has_path(
        img,
        dir.path(),
        "ntfs-after",
        "secret_big.bin"
    ));
    assert!(!scan_has_path(
        img,
        dir.path(),
        "ntfs-after-res",
        "secret_res.txt"
    ));
    assert_eq!(
        live_file_sha(img, "/live.bin").as_deref(),
        Some(sha256_bytes(&live_data).as_str())
    );
    let (_sc, dump_dir) = scan_and_dump(img, dir.path(), "ntfs-dump");
    let keep = find_dumped_file(&dump_dir, "keep_other.bin")
        .expect("keep_other.bin must stay recoverable");
    assert_eq!(sha256_file(&keep), sha256_bytes(&other_del));

    // Also verify --clear-journal succeeds cleanly on NTFS.
    let (ccode, cout, cerr) = run(&[
        "wipe",
        "--source",
        img,
        "--clear-journal",
        "--allow-write",
        "--i-understand-this-erases",
        "--json",
    ]);
    assert_eq!(ccode, 0, "NTFS clear-journal failed: {cerr}");
    let cval: Value = serde_json::from_str(&cout).unwrap();
    assert!(cval["journal_cleared"].as_bool() == Some(true));
}

#[test]
fn wipe_hfs_plus_scrubs_blocks_catalog_and_journal_with_valid_checksums() {
    let dir = tempfile::tempdir().unwrap();
    let fix = mac_fx::build_hfs_image(false, true, false, false);
    let img_path = dir.path().join("mac-hfs.img");
    fs::write(&img_path, &fix.bytes).unwrap();
    let img = img_path.to_str().unwrap();
    let bs = mac_fx::BS as usize;

    // Confirm baseline live & deleted hashes.
    let live_sha = live_file_sha(img, "/docs/live.txt").expect("live.txt exists");
    let frag_sha = sha256_bytes(&fix.frag_data);
    assert_eq!(
        live_file_sha(img, "/docs/frag.bin").as_deref(),
        Some(frag_sha.as_str())
    );
    let (_b_sc, b_dump) = scan_and_dump(img, dir.path(), "hfs-before");
    let rsrc_before = find_dumped_file(&b_dump, "deleted.txt.rsrc").expect("rsrc exists before");
    let rsrc_sha = sha256_file(&rsrc_before);

    // Wipe deleted.txt and reused.bin (reused.bin shares block 16 with live.txt!).
    let (code, out, err) = run(&[
        "wipe",
        "--source",
        img,
        "--match",
        "/docs/deleted.txt",
        "--match",
        "/docs/reused.bin",
        "--allow-write",
        "--i-understand-this-erases",
        "--json",
    ]);
    assert_eq!(code, 0, "HFS+ wipe failed: {err}");
    let res: Value = serde_json::from_str(&out).unwrap();
    assert!(has_warning(&res, "SSD_WEAR_LEVELING_CAVEAT"));
    assert!(res["journal_blocks_scrubbed"].as_u64().unwrap_or(0) > 0);
    assert!(
        res["skipped_shared"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "reused.bin block 16 must be skipped: {res}"
    );

    let after = fs::read(&img_path).unwrap();
    // Block 29 (deleted.txt data), block 30 (deleted.txt resource fork), and block 31 (reused.bin unshared block) must be zeroed.
    assert!(all_zero(&after[29 * bs..30 * bs]));
    assert!(all_zero(&after[30 * bs..31 * bs]));
    assert!(all_zero(&after[31 * bs..32 * bs]));
    assert_no_needle(
        &after,
        b"Deleted from HFS+ journal! Recovered intact via TN1150 block list.",
        "HFS+ deleted.txt payload",
    );
    assert_no_needle(
        &after,
        b"RESOURCE-FORK-METADATA-BYTES",
        "HFS+ resource fork payload",
    );

    // Journal checksum must still be valid!
    let (jcode, jout, jerr) = run(&["journal", "--source", img, "--json"]);
    assert_eq!(jcode, 0, "HFS+ journal failed: {jerr}");
    let jval: Value = serde_json::from_str(&jout).unwrap();
    assert!(
        !has_warning(&jval, "JOURNAL_CHECKSUM_BAD"),
        "bad journal csum: {jval}"
    );
    for tx in jval["transactions"].as_array().unwrap_or(&vec![]) {
        assert_eq!(tx["checksum_ok"], true, "HFS+ tx checksum failed: {tx}");
    }

    // deleted.txt, deleted.txt.rsrc, and reused.bin gone from scan; live.txt, frag.bin, and other deleted file survive.
    assert!(!scan_has_path(img, dir.path(), "hfs-after", "deleted.txt"));
    assert!(!scan_has_path(
        img,
        dir.path(),
        "hfs-after-reused",
        "reused.bin"
    ));
    assert_eq!(
        live_file_sha(img, "/docs/live.txt").as_deref(),
        Some(live_sha.as_str())
    );
    assert_eq!(
        live_file_sha(img, "/docs/frag.bin").as_deref(),
        Some(frag_sha.as_str())
    );
    let (_a_sc, a_dump) = scan_and_dump(img, dir.path(), "hfs-after-dump");
    assert!(find_dumped_file(&a_dump, "deleted.txt").is_none());
    assert!(find_dumped_file(&a_dump, "deleted.txt.rsrc").is_none());
    let expected_hangul = if cfg!(target_os = "macos") {
        "\u{1107}\u{1169}\u{1100}\u{1169}\u{1109}\u{1165}.txt"
    } else {
        "보고서.txt"
    };
    let hangul_before =
        find_dumped_file(&b_dump, expected_hangul).expect("보고서.txt exists before");
    let hangul_after =
        find_dumped_file(&a_dump, expected_hangul).expect("other deleted file survives");
    assert_eq!(sha256_file(&hangul_after), sha256_file(&hangul_before));
    let _ = rsrc_sha;

    // --clear-journal clears journal blocks (blocks 7..15).
    let (ccode, cout, cerr) = run(&[
        "wipe",
        "--source",
        img,
        "--clear-journal",
        "--allow-write",
        "--i-understand-this-erases",
        "--json",
    ]);
    assert_eq!(ccode, 0, "HFS+ clear-journal failed: {cerr}");
    let cval: Value = serde_json::from_str(&cout).unwrap();
    assert!(cval["journal_cleared"].as_bool() == Some(true));
}

#[test]
fn wipe_apfs_refuses_honestly_without_modifying_a_byte() {
    let dir = tempfile::tempdir().unwrap();
    let fix = mac_fx::build_apfs_image(false);
    let img_path = dir.path().join("mac-apfs.img");
    fs::write(&img_path, &fix.bytes).unwrap();
    let before = sha256_file(&img_path);
    let img = img_path.to_str().unwrap();

    let (code, out, err) = run(&[
        "wipe",
        "--source",
        img,
        "--match",
        "secret.txt",
        "--allow-write",
        "--i-understand-this-erases",
        "--json",
    ]);
    assert_ne!(code, 0, "APFS wipe must refuse");
    let combined = format!("{out}\n{err}");
    assert!(
        combined.contains("APFS_COW_UNSUPPORTED"),
        "expected APFS_COW_UNSUPPORTED, got: {combined}"
    );
    assert_eq!(sha256_file(&img_path), before);
}
