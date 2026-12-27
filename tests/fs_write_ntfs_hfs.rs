//! End-to-end integration tests for mount-free writes (`necrofs fs put / mkdir / rm`) on NTFS,
//! HFS+, and HFSX volumes, plus refusal guarantees (0 bytes written, exit 20) and `ntfsfix -n`
//! cross-checks.
//!
//! Uses strictly synthetic in-memory images (no `mkfs`, `mount`, `losetup`, `sudo`, or real
//! devices).

#[path = "common/mac.rs"]
mod mac;
#[path = "common/ntfs_fmt.rs"]
mod ntfs_fmt;

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;
use std::process::Command;
use unicode_normalization::UnicodeNormalization;

const MIB: u64 = 1 << 20;
const BS: usize = 4096;
const MAC_EPOCH_DIFF: u32 = 2_082_844_800;

fn necrofs() -> Command {
    Command::new(env!("CARGO_BIN_EXE_necrofs"))
}

fn run(args: &[&str]) -> (i32, String, String) {
    let out = necrofs().args(args).output().expect("run necrofs");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn run_json(args: &[&str]) -> Value {
    let (code, stdout, stderr) = run(args);
    assert_eq!(code, 0, "args={args:?}\nstdout={stdout}\nstderr={stderr}");
    serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("bad json ({e}): {stdout}"))
}

fn sha256_bytes(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut s = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn sha256_file(path: &Path) -> String {
    sha256_bytes(&fs::read(path).expect("read file for sha256"))
}

fn pattern(tag: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| tag.wrapping_mul(31).wrapping_add((i % 251) as u8))
        .collect()
}

fn check_slice(img: &Path, partition: Option<&str>) -> Value {
    let mut args = vec!["check", "--source", img.to_str().unwrap(), "--json"];
    if let Some(p) = partition {
        args.push("--partition");
        args.push(p);
    }
    run_json(&args)
}

fn dump_live_tree(
    dir: &Path,
    img: &Path,
    partition: Option<&str>,
    label: &str,
) -> std::collections::BTreeMap<String, String> {
    let catalog = dir.join(format!("{label}.sqlite"));
    let out = dir.join(format!("{label}_out"));
    let mut scan_args = vec![
        "scan",
        "--source",
        img.to_str().unwrap(),
        "--catalog",
        catalog.to_str().unwrap(),
        "--full",
        "--json",
    ];
    let mut dump_args = vec![
        "dump",
        "--source",
        img.to_str().unwrap(),
        "--catalog",
        catalog.to_str().unwrap(),
        "--target",
        out.to_str().unwrap(),
        "--json",
    ];
    if let Some(p) = partition {
        scan_args.extend(["--partition", p]);
        dump_args.extend(["--partition", p]);
    }
    let _ = run_json(&scan_args);
    let _ = run_json(&dump_args);

    let manifest_bytes = fs::read(out.join("manifest.json")).expect("read manifest.json");
    let manifest: Value = serde_json::from_slice(&manifest_bytes).expect("parse manifest.json");
    let entries = manifest["files"]
        .as_array()
        .or_else(|| manifest.as_array())
        .expect("manifest entries array");
    let mut map = std::collections::BTreeMap::new();
    for entry in entries {
        if entry["kind"].as_str() != Some("LIVE") {
            continue;
        }
        if let (Some(orig), Some(saved)) = (
            entry["path"].as_str(),
            entry["output"]
                .as_str()
                .or_else(|| entry["recovered_path"].as_str())
                .or_else(|| entry["output_path"].as_str()),
        ) {
            let full = if Path::new(saved).is_absolute() {
                std::path::PathBuf::from(saved)
            } else {
                out.join(saved)
            };
            let actual = sha256_file(&full);
            if let Some(expected) = entry["content_sha256"].as_str() {
                assert_eq!(
                    actual, expected,
                    "manifest content_sha256 mismatch for {orig}"
                );
            }
            map.insert(orig.to_owned(), actual);
        }
    }
    map
}

fn assert_ntfsfix_ok(slice_path: &Path) {
    let ntfsfix = Path::new("/usr/bin/ntfsfix");
    if !ntfsfix.is_file() {
        return;
    }
    let out = Command::new(ntfsfix)
        .args(["-n", slice_path.to_str().unwrap()])
        .output()
        .expect("run ntfsfix -n");
    assert!(
        out.status.success(),
        "ntfsfix -n failed (code {:?})\nstdout={}\nstderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

fn put_at(f: &mut File, at: u64, data: &[u8]) {
    f.seek(SeekFrom::Start(at)).expect("seek");
    f.write_all(data).expect("write");
}

fn crc32(bytes: &[u8]) -> [u8; 4] {
    let mut c = flate2::Crc::new();
    c.update(bytes);
    c.sum().to_le_bytes()
}

fn wrap_gpt_single(disk: &Path, start: u64, part_bytes: &[u8], type_guid: &[u8; 16], name: &str) {
    let total = (start + part_bytes.len() as u64 + MIB).next_multiple_of(MIB);
    let mut f = File::create(disk).expect("create gpt disk");
    f.set_len(total).expect("set gpt len");
    put_at(&mut f, start, part_bytes);

    let last_lba = total / 512 - 1;
    let mut mbr = [0u8; 512];
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    mbr[446 + 4] = 0xEE;
    mbr[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    mbr[446 + 12..446 + 16].copy_from_slice(&(last_lba as u32).to_le_bytes());
    put_at(&mut f, 0, &mbr);

    let mut entries = vec![0u8; 128 * 128];
    let e = &mut entries[..128];
    e[..16].copy_from_slice(type_guid);
    e[16] = 1;
    e[32..40].copy_from_slice(&(start / 512).to_le_bytes());
    e[40..48].copy_from_slice(&(((start + part_bytes.len() as u64) / 512) - 1).to_le_bytes());
    for (i, u) in name.encode_utf16().take(36).enumerate() {
        e[56 + i * 2..58 + i * 2].copy_from_slice(&u.to_le_bytes());
    }
    let ent_crc = crc32(&entries);
    for (here, other, table) in [(1u64, last_lba, 2u64), (last_lba, 1u64, last_lba - 32)] {
        let mut h = Vec::with_capacity(92);
        h.extend_from_slice(b"EFI PART");
        h.extend_from_slice(&0x0001_0000u32.to_le_bytes());
        h.extend_from_slice(&92u32.to_le_bytes());
        h.extend_from_slice(&0u32.to_le_bytes());
        h.extend_from_slice(&0u32.to_le_bytes());
        h.extend_from_slice(&here.to_le_bytes());
        h.extend_from_slice(&other.to_le_bytes());
        h.extend_from_slice(&34u64.to_le_bytes());
        h.extend_from_slice(&(last_lba - 33).to_le_bytes());
        h.extend_from_slice(&[0x42u8; 16]);
        h.extend_from_slice(&table.to_le_bytes());
        h.extend_from_slice(&128u32.to_le_bytes());
        h.extend_from_slice(&128u32.to_le_bytes());
        h.extend_from_slice(&ent_crc);
        let h_crc = crc32(&h);
        h[16..20].copy_from_slice(&h_crc);
        put_at(&mut f, here * 512, &h);
        put_at(&mut f, table * 512, &entries);
    }
    f.sync_all().expect("sync gpt");
}

// ===========================================================================
// NTFS tests
// ===========================================================================

fn apply_put(
    img: &Path,
    partition: Option<&str>,
    local: &Path,
    dest: &str,
    overwrite: bool,
) -> Value {
    let mut args = vec![
        "fs",
        "put",
        "--source",
        img.to_str().unwrap(),
        "--file",
        local.to_str().unwrap(),
        "--dest",
        dest,
        "--allow-write",
        "--i-understand-this-erases",
        img.to_str().unwrap(),
        "--json",
    ];
    if let Some(p) = partition {
        args.extend(["--partition", p]);
    }
    if overwrite {
        args.push("--overwrite");
    }
    run_json(&args)
}

fn apply_mkdir(img: &Path, partition: Option<&str>, path: &str) -> Value {
    let mut args = vec![
        "fs",
        "mkdir",
        "--source",
        img.to_str().unwrap(),
        "--path",
        path,
        "--allow-write",
        "--i-understand-this-erases",
        img.to_str().unwrap(),
        "--json",
    ];
    if let Some(p) = partition {
        args.extend(["--partition", p]);
    }
    run_json(&args)
}

fn apply_rm(img: &Path, partition: Option<&str>, path: &str) -> Value {
    let mut args = vec![
        "fs",
        "rm",
        "--source",
        img.to_str().unwrap(),
        "--path",
        path,
        "--allow-write",
        "--i-understand-this-erases",
        img.to_str().unwrap(),
        "--json",
    ];
    if let Some(p) = partition {
        args.extend(["--partition", p]);
    }
    run_json(&args)
}

#[test]
fn ntfs_offset0_put_mkdir_overwrite_rm_fragmented_korean_and_ntfsfix() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("ntfs.img");
    fs::write(&img, ntfs_fmt::format(&ntfs_fmt::NtfsFmt::default())).unwrap();
    assert_ntfsfix_ok(&img);

    let small = pattern(1, 200);
    let big = pattern(2, 200 * 1024); // 50 clusters (non-resident)
    let korean = pattern(3, 5120); // non-resident Korean name
    let deep = pattern(4, 1500); // non-resident inside promoted subdir
    let frag = pattern(5, 32 * 1024); // 8 clusters -> forced fragmented
    let filler_a = pattern(6, 16 * 1024); // 4 clusters
    let filler_b = pattern(7, 16 * 1024); // 4 clusters

    let p_small = dir.path().join("small.txt");
    let p_big = dir.path().join("big.bin");
    let p_kor = dir.path().join("kor.txt");
    let p_deep = dir.path().join("deep.txt");
    let p_frag = dir.path().join("frag.bin");
    let p_fa = dir.path().join("fa.bin");
    let p_fb = dir.path().join("fb.bin");
    fs::write(&p_small, &small).unwrap();
    fs::write(&p_big, &big).unwrap();
    fs::write(&p_kor, &korean).unwrap();
    fs::write(&p_deep, &deep).unwrap();
    fs::write(&p_frag, &frag).unwrap();
    fs::write(&p_fa, &filler_a).unwrap();
    fs::write(&p_fb, &filler_b).unwrap();

    // 1. Dry-run writes 0 bytes.
    let before = sha256_file(&img);
    let dry = run_json(&[
        "fs",
        "put",
        "--source",
        img.to_str().unwrap(),
        "--file",
        p_small.to_str().unwrap(),
        "--dest",
        "/small.txt",
        "--json",
    ]);
    assert_eq!(dry["applied"], false);
    assert_eq!(dry["filesystem"], "ntfs");
    assert_eq!(sha256_file(&img), before);

    // 2. Resident + large non-resident + Korean NFC file + mkdir + nested put.
    let r_small = apply_put(&img, None, &p_small, "/small.txt", false);
    assert_eq!(r_small["applied"], true);
    assert_eq!(
        r_small["allocated_units"], 0,
        "small file should be resident"
    );

    let r_big = apply_put(&img, None, &p_big, "/big.bin", false);
    assert_eq!(r_big["allocated_units"], 50);

    let r_kor = apply_put(&img, None, &p_kor, "/보고서_최종.txt", false);
    assert_eq!(r_kor["applied"], true);

    let _ = apply_mkdir(&img, None, "/nested");
    let _ = apply_mkdir(&img, None, "/nested/sub");
    let _ = apply_put(&img, None, &p_deep, "/nested/sub/deep.txt", false);

    // 3. Create fragmentation: put fa, fb, small barrier, rm fa & fb -> two separate 4-cluster holes
    //    NoWait: free tail after barrier is still contiguous! So test fragmented allocation by
    //    creating a 4-cluster hole before big.bin? Better: put filler across a small tight volume
    //    (see separate fragmented test below), AND test overwrite + rm + non-empty rm refusal here.
    let _ = apply_put(&img, None, &p_fa, "/fa.bin", false);
    let _ = apply_put(&img, None, &p_fb, "/fb.bin", false);
    let r_rm_fa = apply_rm(&img, None, "/fa.bin");
    assert_eq!(r_rm_fa["freed_units"], 4);

    // Refuse removing non-empty directory (0 bytes written).
    let pre_refuse = sha256_file(&img);
    let (code, _, err) = run(&[
        "fs",
        "rm",
        "--source",
        img.to_str().unwrap(),
        "--path",
        "/nested",
        "--allow-write",
        "--i-understand-this-erases",
        img.to_str().unwrap(),
    ]);
    assert_ne!(code, 0, "non-empty dir rm must fail");
    assert!(err.contains("not empty"), "{err}");
    assert_eq!(sha256_file(&img), pre_refuse);

    // 4. Overwrite resident -> non-resident, and non-resident -> resident.
    let repl_big = pattern(8, 12 * 1024);
    let p_repl_big = dir.path().join("repl_big.bin");
    fs::write(&p_repl_big, &repl_big).unwrap();
    let r_ov1 = apply_put(&img, None, &p_repl_big, "/small.txt", true);
    assert_eq!(r_ov1["overwritten"], true);
    assert_eq!(r_ov1["allocated_units"], 3);

    let repl_small = pattern(9, 128);
    let p_repl_small = dir.path().join("repl_small.bin");
    fs::write(&p_repl_small, &repl_small).unwrap();
    let r_ov2 = apply_put(&img, None, &p_repl_small, "/fb.bin", true);
    assert_eq!(r_ov2["overwritten"], true);
    assert_eq!(r_ov2["freed_units"], 4);
    assert_eq!(r_ov2["allocated_units"], 0);

    // Remove empty temp dir lifecycle.
    let _ = apply_mkdir(&img, None, "/empty_dir");
    let r_rm_dir = apply_rm(&img, None, "/empty_dir");
    assert_eq!(r_rm_dir["applied"], true);

    // 5. Promote a resident directory index inside /many into an INDX block.
    let _ = apply_mkdir(&img, None, "/many");
    let mut promoted = false;
    let mut many_expected = Vec::new();
    for i in 0..14u8 {
        let data = pattern(10 + i, 64);
        let lp = dir.path().join(format!("m{i:02}.txt"));
        fs::write(&lp, &data).unwrap();
        let name = format!("item_{i:02}_long_name.txt");
        let r = apply_put(&img, None, &lp, &format!("/many/{name}"), false);
        if r["dir_expanded"] == true {
            promoted = true;
        }
        many_expected.push((name, sha256_bytes(&data)));
    }
    assert!(
        promoted,
        "expected /many resident $INDEX_ROOT to promote to INDX"
    );

    // 6. --out-image keeps source strictly untouched.
    let out_img = dir.path().join("ntfs_copy.img");
    let src_hash = sha256_file(&img);
    let r_out = run_json(&[
        "fs",
        "put",
        "--source",
        img.to_str().unwrap(),
        "--file",
        p_frag.to_str().unwrap(),
        "--dest",
        "/copy_only.bin",
        "--out-image",
        out_img.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(r_out["mode"], "out_image");
    assert_eq!(r_out["applied"], true);
    assert_eq!(sha256_file(&img), src_hash);

    // Verify check ok: true and ntfsfix -n exit 0 on both images.
    let chk = check_slice(&img, None);
    assert_eq!(chk["ok"], true, "ntfs check failed: {chk}");
    let chk_out = check_slice(&out_img, None);
    assert_eq!(
        chk_out["ok"], true,
        "ntfs out-image check failed: {chk_out}"
    );
    assert_ntfsfix_ok(&img);
    assert_ntfsfix_ok(&out_img);

    // Verify scan/dump SHA-256 100%.
    let dumped = dump_live_tree(dir.path(), &out_img, None, "ntfs_out");
    assert_eq!(
        dumped.get("/small.txt").map(String::as_str),
        Some(sha256_bytes(&repl_big).as_str()),
        "{dumped:?}"
    );
    assert_eq!(
        dumped.get("/big.bin").map(String::as_str),
        Some(sha256_bytes(&big).as_str())
    );
    assert_eq!(
        dumped.get("/보고서_최종.txt").map(String::as_str),
        Some(sha256_bytes(&korean).as_str())
    );
    assert_eq!(
        dumped.get("/nested/sub/deep.txt").map(String::as_str),
        Some(sha256_bytes(&deep).as_str())
    );
    assert_eq!(
        dumped.get("/fb.bin").map(String::as_str),
        Some(sha256_bytes(&repl_small).as_str())
    );
    assert_eq!(
        dumped.get("/copy_only.bin").map(String::as_str),
        Some(sha256_bytes(&frag).as_str())
    );
    assert!(!dumped.contains_key("/fa.bin"));
    for (name, hash) in many_expected {
        let key = format!("/many/{name}");
        assert_eq!(
            dumped.get(&key).map(String::as_str),
            Some(hash.as_str()),
            "{key}"
        );
    }
}

#[test]
fn ntfs_fragmented_file_and_gpt_partition() {
    let dir = tempfile::tempdir().unwrap();
    // Create a tight NTFS volume (1 MiB -> ~255 clusters; ~140 reserved system clusters).
    let opts = ntfs_fmt::NtfsFmt {
        size_bytes: 2 << 20, // 511 clusters
        mft_records: 64,
        ..Default::default()
    };
    let raw = ntfs_fmt::format(&opts);
    let img = dir.path().join("ntfs_frag.img");
    fs::write(&img, &raw).unwrap();

    // Fill all remaining free space using 3 alternating chunks: A (80c), B (80c), C (rest).
    // Delete A and C? Better: fill with 50c chunks until full, then delete chunk 0 and chunk 2,
    // leaving 2 non-contiguous 50c holes and putting a 90c fragmented file!
    let c50 = pattern(21, 50 * 4096);
    let p_c50 = dir.path().join("c50.bin");
    fs::write(&p_c50, &c50).unwrap();
    let mut placed = Vec::new();
    for i in 0..20 {
        let name = format!("/slot_{i:02}.bin");
        let (code, _, _) = run(&[
            "fs",
            "put",
            "--source",
            img.to_str().unwrap(),
            "--file",
            p_c50.to_str().unwrap(),
            "--dest",
            &name,
            "--allow-write",
            "--i-understand-this-erases",
            img.to_str().unwrap(),
        ]);
        if code == 0 {
            placed.push(name);
        } else {
            break;
        }
    }
    assert!(
        placed.len() >= 3,
        "need at least 3 chunks, got {}",
        placed.len()
    );
    // Also pack the small remainder so no contiguous hole fits 90 clusters.
    for sz_c in [20usize, 10, 5, 2, 1] {
        let d = pattern(30 + sz_c as u8, sz_c * 4096);
        let p = dir.path().join(format!("pad_{sz_c}.bin"));
        fs::write(&p, &d).unwrap();
        for j in 0..4 {
            let (code, _, _) = run(&[
                "fs",
                "put",
                "--source",
                img.to_str().unwrap(),
                "--file",
                p.to_str().unwrap(),
                "--dest",
                &format!("/pad_{sz_c}_{j}.bin"),
                "--allow-write",
                "--i-understand-this-erases",
                img.to_str().unwrap(),
            ]);
            if code != 0 {
                break;
            }
        }
    }
    // Remove slot_00 and slot_02 (keeping slot_01 between them!).
    let _ = apply_rm(&img, None, &placed[0]);
    let _ = apply_rm(&img, None, &placed[2]);

    let frag = pattern(77, 90 * 4096);
    let p_frag = dir.path().join("frag90.bin");
    fs::write(&p_frag, &frag).unwrap();
    let r = apply_put(&img, None, &p_frag, "/frag90.bin", false);
    assert_eq!(r["allocated_units"], 90);

    // Verify `frag90.bin` really occupies multiple non-contiguous runs using necrofs reader.
    let meta = fs::metadata(&img).unwrap();
    let runs = necrofs_test_check_ntfs_runs(&img, &meta);
    assert!(
        runs >= 2,
        "expected fragmented file (>= 2 runs), got {runs}"
    );

    assert_eq!(check_slice(&img, None)["ok"], true);
    assert_ntfsfix_ok(&img);
    let dumped = dump_live_tree(dir.path(), &img, None, "ntfs_frag");
    assert_eq!(
        dumped.get("/frag90.bin").map(String::as_str),
        Some(sha256_bytes(&frag).as_str())
    );

    // GPT partition test: wrap the NTFS volume at offset 1 MiB.
    const MS_BASIC_DATA: [u8; 16] = [
        0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99,
        0xC7,
    ];
    let gpt = dir.path().join("ntfs_gpt.img");
    let part_raw = fs::read(&img).unwrap();
    wrap_gpt_single(&gpt, MIB, &part_raw, &MS_BASIC_DATA, "Data");

    let gpt_payload = pattern(99, 9000);
    let p_gpt = dir.path().join("gpt.bin");
    fs::write(&p_gpt, &gpt_payload).unwrap();
    let r_gpt = apply_put(&gpt, Some("1"), &p_gpt, "/gpt_보고서.bin", false);
    assert_eq!(r_gpt["applied"], true);
    assert_eq!(r_gpt["filesystem"], "ntfs");

    let chk = check_slice(&gpt, Some("1"));
    assert_eq!(chk["ok"], true, "gpt ntfs check failed: {chk}");

    let dumped_gpt = dump_live_tree(dir.path(), &gpt, Some("1"), "ntfs_gpt");
    assert_eq!(
        dumped_gpt.get("/gpt_보고서.bin").map(String::as_str),
        Some(sha256_bytes(&gpt_payload).as_str())
    );
    assert_eq!(
        dumped_gpt.get("/frag90.bin").map(String::as_str),
        Some(sha256_bytes(&frag).as_str())
    );

    // Extract partition 1 slice and verify `/usr/bin/ntfsfix -n`.
    let gpt_bytes = fs::read(&gpt).unwrap();
    let slice_path = dir.path().join("ntfs_gpt_slice.img");
    fs::write(
        &slice_path,
        &gpt_bytes[MIB as usize..MIB as usize + part_raw.len()],
    )
    .unwrap();
    assert_ntfsfix_ok(&slice_path);
}

/// Inspect the `$DATA` run count of `/frag90.bin` directly from the NTFS image to confirm fragmentation.
fn necrofs_test_check_ntfs_runs(img: &Path, _meta: &fs::Metadata) -> usize {
    let data = fs::read(img).unwrap();
    let mft_lcn = u64::from_le_bytes(data[0x30..0x38].try_into().unwrap());
    let cluster = 4096usize;
    let rec_size = 1024usize;
    let target = "frag90.bin"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<u8>>();
    for r in 24..64usize {
        let off = mft_lcn as usize * cluster + r * rec_size;
        let mut rec = data[off..off + rec_size].to_vec();
        if &rec[0..4] != b"FILE" {
            continue;
        }
        let usa = u16::from_le_bytes([rec[4], rec[5]]) as usize;
        let cnt = u16::from_le_bytes([rec[6], rec[7]]) as usize;
        for i in 0..cnt - 1 {
            let tail = (i + 1) * 512 - 2;
            rec[tail] = rec[usa + 2 + i * 2];
            rec[tail + 1] = rec[usa + 3 + i * 2];
        }
        if !rec.windows(target.len()).any(|w| w == target.as_slice()) {
            continue;
        }
        let mut pos = u16::from_le_bytes([rec[0x14], rec[0x15]]) as usize;
        while pos + 8 <= rec_size {
            let ty = u32::from_le_bytes(rec[pos..pos + 4].try_into().unwrap());
            if ty == 0xFFFF_FFFF {
                break;
            }
            let len = u32::from_le_bytes(rec[pos + 4..pos + 8].try_into().unwrap()) as usize;
            if ty == 0x80 && rec[pos + 8] == 1 {
                let ro = u16::from_le_bytes([rec[pos + 0x20], rec[pos + 0x21]]) as usize;
                let mut rp = pos + ro;
                let mut runs = 0usize;
                while rp < pos + len && rec[rp] != 0 {
                    let hdr = rec[rp];
                    rp += 1 + (hdr & 0x0F) as usize + (hdr >> 4) as usize;
                    runs += 1;
                }
                return runs;
            }
            pos += len;
        }
    }
    0
}

// ===========================================================================
// Sorted HFS+ / HFSX formatter for write tests
// ===========================================================================

fn put_be16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_be_bytes());
}
fn put_be32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_be_bytes());
}
fn put_be64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_be_bytes());
}

fn hfs_checksum(bytes: &[u8]) -> u32 {
    let mut cksum: u32 = 0;
    for &b in bytes {
        cksum = (cksum << 8) ^ cksum.wrapping_add(u32::from(b));
    }
    !cksum
}

fn encode_hfs_fork(b: &mut [u8], at: usize, size: u64, exts: &[(u32, u32)]) {
    let total: u32 = exts.iter().map(|&(_, c)| c).sum();
    put_be64(b, at, size);
    put_be32(b, at + 8, BS as u32);
    put_be32(b, at + 12, total);
    for (i, &(s, c)) in exts.iter().enumerate() {
        put_be32(b, at + 16 + i * 8, s);
        put_be32(b, at + 20 + i * 8, c);
    }
}

fn hfs_node(kind: i8, height: u8, recs: &[Vec<u8>]) -> Vec<u8> {
    let mut n = vec![0u8; BS];
    n[8] = kind as u8;
    n[9] = height;
    put_be16(&mut n, 10, recs.len() as u16);
    let mut off = 14usize;
    for (i, r) in recs.iter().enumerate() {
        put_be16(&mut n, BS - 2 * (i + 1), off as u16);
        n[off..off + r.len()].copy_from_slice(r);
        off += r.len();
    }
    put_be16(&mut n, BS - 2 * (recs.len() + 1), off as u16);
    n
}

fn hfs_cat_key(parent: u32, name: &str) -> Vec<u8> {
    let nfd: String = name.nfd().collect();
    let utf16: Vec<u8> = nfd.encode_utf16().flat_map(u16::to_be_bytes).collect();
    let klen = (6 + utf16.len()) as u16;
    let mut k = Vec::with_capacity(2 + klen as usize);
    k.extend_from_slice(&klen.to_be_bytes());
    k.extend_from_slice(&parent.to_be_bytes());
    k.extend_from_slice(&((utf16.len() / 2) as u16).to_be_bytes());
    k.extend_from_slice(&utf16);
    k
}

fn hfs_folder_rec(parent: u32, name: &str, id: u32, valence: u32) -> Vec<u8> {
    let mut r = hfs_cat_key(parent, name);
    let mut d = vec![0u8; 88];
    put_be16(&mut d, 0, 1);
    put_be32(&mut d, 4, valence);
    put_be32(&mut d, 8, id);
    put_be32(&mut d, 0x0C, MAC_EPOCH_DIFF + 1_700_000_000);
    put_be32(&mut d, 0x10, MAC_EPOCH_DIFF + 1_700_000_000);
    put_be16(&mut d, 0x2A, 0o040755);
    r.extend_from_slice(&d);
    r
}

fn hfs_file_rec(parent: u32, name: &str, id: u32, size: u64, exts: &[(u32, u32)]) -> Vec<u8> {
    let mut r = hfs_cat_key(parent, name);
    let mut d = vec![0u8; 248];
    put_be16(&mut d, 0, 2);
    put_be32(&mut d, 8, id);
    put_be32(&mut d, 0x0C, MAC_EPOCH_DIFF + 1_700_000_000);
    put_be32(&mut d, 0x10, MAC_EPOCH_DIFF + 1_700_000_000);
    put_be16(&mut d, 0x2A, 0o100644);
    encode_hfs_fork(&mut d, 0x58, size, exts);
    r.extend_from_slice(&d);
    r
}

fn hfs_thread_rec(is_file: bool, cnid: u32, parent: u32, name: &str) -> Vec<u8> {
    let mut r = hfs_cat_key(cnid, "");
    let nfd: String = name.nfd().collect();
    let utf16: Vec<u8> = nfd.encode_utf16().flat_map(u16::to_be_bytes).collect();
    let mut d = vec![0u8; 10 + utf16.len()];
    put_be16(&mut d, 0, if is_file { 4 } else { 3 });
    put_be32(&mut d, 4, parent);
    put_be16(&mut d, 8, (utf16.len() / 2) as u16);
    d[10..].copy_from_slice(&utf16);
    r.extend_from_slice(&d);
    r
}

fn build_sorted_hfs(
    case_sensitive: bool,
    journaled: bool,
    dirty_journal: bool,
    dirty_unmount: bool,
    cat_nodes: u32,
) -> (Vec<u8>, Vec<u8>) {
    let total_blocks = 128u32;
    let mut img = vec![0u8; total_blocks as usize * BS];
    let payload = b"initial sorted HFS+ payload".to_vec();

    // Layout:
    // 0 = Primary VH
    // 1 = Allocation File
    // 2..4 = Extents Overflow B-tree (2 nodes)
    // 4..4+cat_nodes = Catalog B-tree (node 0 header + node 1 leaf + free nodes)
    // 12 = JIB, 13..21 = journal (when journaled)
    // 21 = seed.txt
    // 127 = Alternate VH
    assert!(4 + cat_nodes <= 12);
    let seed_blk = 21u32;
    img[seed_blk as usize * BS..seed_blk as usize * BS + payload.len()].copy_from_slice(&payload);

    let mut used_blocks: Vec<u32> = vec![0, 1, 2, 3, seed_blk, total_blocks - 1];
    for b in 4..4 + cat_nodes {
        used_blocks.push(b);
    }
    if journaled {
        for b in 12..21 {
            used_blocks.push(b);
        }
    }
    for &b in &used_blocks {
        img[BS + (b / 8) as usize] |= 1u8 << (7 - (b % 8));
    }

    // Extents Overflow B-tree (empty).
    let mut ehdr = vec![0u8; 106];
    put_be16(&mut ehdr, 0x12, BS as u16);
    put_be16(&mut ehdr, 0x14, 10);
    put_be32(&mut ehdr, 0x16, 2);
    ehdr[0x25] = 0xBC;
    put_be32(&mut ehdr, 0x26, 2);
    let mut emap = vec![0u8; 256];
    emap[0] = 0x80; // node 0 used
    img[2 * BS..3 * BS].copy_from_slice(&hfs_node(1, 0, &[ehdr, vec![0u8; 128], emap]));

    // Catalog B-tree (sorted: (1, "MacWrite"), (2, ""), (2, "seed.txt"), (16, "")).
    let cat_recs = vec![
        hfs_folder_rec(1, "MacWrite", 2, 1),
        hfs_thread_rec(false, 2, 1, "MacWrite"),
        hfs_file_rec(2, "seed.txt", 16, payload.len() as u64, &[(seed_blk, 1)]),
        hfs_thread_rec(true, 16, 2, "seed.txt"),
    ];
    let mut chdr = vec![0u8; 106];
    put_be16(&mut chdr, 0x00, 1);
    put_be32(&mut chdr, 0x02, 1);
    put_be32(&mut chdr, 0x06, cat_recs.len() as u32);
    put_be32(&mut chdr, 0x0A, 1);
    put_be32(&mut chdr, 0x0E, 1);
    put_be16(&mut chdr, 0x12, BS as u16);
    put_be16(&mut chdr, 0x14, 516);
    put_be32(&mut chdr, 0x16, cat_nodes);
    put_be32(&mut chdr, 0x1A, cat_nodes - 2);
    chdr[0x25] = if case_sensitive { 0xBC } else { 0xCF };
    put_be32(&mut chdr, 0x26, 0x0000_0006); // kBTBigKeysMask | kBTVariableIndexKeysMask
    let mut cmap = vec![0u8; 256];
    cmap[0] = 0b1100_0000; // nodes 0 and 1 used
    img[4 * BS..5 * BS].copy_from_slice(&hfs_node(1, 0, &[chdr, vec![0u8; 128], cmap]));
    img[5 * BS..6 * BS].copy_from_slice(&hfs_node(-1, 1, &cat_recs));

    // Optional journal.
    if journaled {
        let j_off = 13u64 * BS as u64;
        let j_size = 8u64 * BS as u64;
        let mut jib = vec![0u8; 180];
        put_be32(&mut jib, 0x00, 0x01); // kJIJournalInFSMask
        put_be64(&mut jib, 0x24, j_off);
        put_be64(&mut jib, 0x2C, j_size);
        img[12 * BS..12 * BS + 180].copy_from_slice(&jib);

        let mut jhdr = vec![0u8; 48];
        put_be32(&mut jhdr, 0x00, 0x4A4E_4C78);
        put_be32(&mut jhdr, 0x04, 0x1234_5678);
        put_be64(&mut jhdr, 0x08, 512);
        put_be64(&mut jhdr, 0x10, if dirty_journal { 1024 } else { 512 });
        put_be64(&mut jhdr, 0x18, j_size);
        put_be32(&mut jhdr, 0x20, 512);
        put_be32(&mut jhdr, 0x28, 512);
        put_be32(&mut jhdr, 0x2C, 1);
        let ck = hfs_checksum(&jhdr);
        put_be32(&mut jhdr, 0x24, ck);
        img[j_off as usize..j_off as usize + 48].copy_from_slice(&jhdr);
    }

    // Volume Header (primary @ 1024, alternate @ end - 1024).
    let mut vh = [0u8; 512];
    if case_sensitive {
        put_be16(&mut vh, 0x00, 0x4858); // "HX"
        put_be16(&mut vh, 0x02, 5);
    } else {
        put_be16(&mut vh, 0x00, 0x482B); // "H+"
        put_be16(&mut vh, 0x02, 4);
    }
    let attrs =
        if dirty_unmount { 0u32 } else { 1u32 << 8 } | if journaled { 1u32 << 13 } else { 0 };
    put_be32(&mut vh, 0x04, attrs);
    put_be32(&mut vh, 0x0C, if journaled { 12 } else { 0 });
    put_be32(&mut vh, 0x10, MAC_EPOCH_DIFF + 1_700_000_000);
    put_be32(&mut vh, 0x14, MAC_EPOCH_DIFF + 1_700_000_000);
    put_be32(&mut vh, 0x20, 1);
    put_be32(&mut vh, 0x24, 1);
    put_be32(&mut vh, 0x28, BS as u32);
    put_be32(&mut vh, 0x2C, total_blocks);
    put_be32(&mut vh, 0x30, total_blocks - used_blocks.len() as u32);
    put_be32(&mut vh, 0x40, 17);
    encode_hfs_fork(&mut vh, 0x70, BS as u64, &[(1, 1)]);
    encode_hfs_fork(&mut vh, 0xC0, (2 * BS) as u64, &[(2, 2)]);
    encode_hfs_fork(
        &mut vh,
        0x110,
        (u64::from(cat_nodes)) * BS as u64,
        &[(4, cat_nodes)],
    );
    img[1024..1536].copy_from_slice(&vh);
    let alt = img.len() - 1024;
    img[alt..alt + 512].copy_from_slice(&vh);
    (img, payload)
}

fn assert_hfs_vh_synced(path: &Path) {
    let bytes = fs::read(path).unwrap();
    let alt = bytes.len() - 1024;
    assert_eq!(
        &bytes[1024..1536],
        &bytes[alt..alt + 512],
        "HFS+ primary and alternate volume headers differ"
    );
}

#[test]
fn hfs_plus_and_hfsx_put_mkdir_overwrite_rm_nfd_split_and_out_image() {
    let dir = tempfile::tempdir().unwrap();

    // --- HFS+ (case-folding, clean journaled, 6 catalog nodes so leaf split works) ---
    let (hfs_bytes, seed_data) = build_sorted_hfs(false, true, false, false, 6);
    let hfs_img = dir.path().join("hfsplus.img");
    fs::write(&hfs_img, &hfs_bytes).unwrap();
    assert_eq!(check_slice(&hfs_img, None)["ok"], true);

    let kor = pattern(41, 6000);
    let p_kor = dir.path().join("kor.txt");
    fs::write(&p_kor, &kor).unwrap();
    let repl = pattern(42, 9000);
    let p_repl = dir.path().join("repl.txt");
    fs::write(&p_repl, &repl).unwrap();

    let r_mkdir1 = apply_mkdir(&hfs_img, None, "/자료");
    assert_eq!(r_mkdir1["applied"], true);
    assert_eq!(r_mkdir1["filesystem"], "hfs+");
    let _ = apply_mkdir(&hfs_img, None, "/자료/하위");
    let r_kor = apply_put(&hfs_img, None, &p_kor, "/자료/하위/보고서.txt", false);
    assert_eq!(r_kor["applied"], true);

    // Confirm raw on-disk Catalog B-tree stores NFD UTF-16BE!
    let raw_after = fs::read(&hfs_img).unwrap();
    let nfd_needle: Vec<u8> = "\u{1107}\u{1169}\u{1100}\u{1169}\u{1109}\u{1165}.txt"
        .encode_utf16()
        .flat_map(u16::to_be_bytes)
        .collect();
    let nfc_needle: Vec<u8> = "보고서.txt"
        .encode_utf16()
        .flat_map(u16::to_be_bytes)
        .collect();
    let cat_region = &raw_after[4 * BS..10 * BS];
    assert!(
        cat_region
            .windows(nfd_needle.len())
            .any(|w| w == nfd_needle.as_slice()),
        "expected NFD filename bytes in HFS+ catalog"
    );
    assert!(
        !cat_region
            .windows(nfc_needle.len())
            .any(|w| w == nfc_needle.as_slice()),
        "NFC bytes must not appear in HFS+ catalog"
    );

    // Case-folding collision on HFS+: /Alpha.txt vs /alpha.txt.
    let _ = apply_put(&hfs_img, None, &p_kor, "/Alpha.txt", false);
    let pre_coll = sha256_file(&hfs_img);
    let (code, _, err) = run(&[
        "fs",
        "put",
        "--source",
        hfs_img.to_str().unwrap(),
        "--file",
        p_repl.to_str().unwrap(),
        "--dest",
        "/alpha.txt",
        "--allow-write",
        "--i-understand-this-erases",
        hfs_img.to_str().unwrap(),
    ]);
    assert_ne!(code, 0);
    assert!(err.contains("already exists"), "{err}");
    assert_eq!(sha256_file(&hfs_img), pre_coll);
    let r_ov = apply_put(&hfs_img, None, &p_repl, "/alpha.txt", true);
    assert_eq!(r_ov["overwritten"], true);

    // Remove seed.txt, then create and remove an empty directory.
    let r_rm = apply_rm(&hfs_img, None, "/seed.txt");
    assert_eq!(r_rm["applied"], true);
    assert_eq!(r_rm["freed_units"], 1);
    let _ = apply_mkdir(&hfs_img, None, "/tmp_empty");
    let _ = apply_rm(&hfs_img, None, "/tmp_empty");

    // Force leaf split inside Catalog B-tree by inserting several files.
    let mut split_happened = false;
    let mut split_files = Vec::new();
    for i in 0..14u8 {
        let b = pattern(50 + i, 512);
        let lp = dir.path().join(format!("s{i:02}.bin"));
        fs::write(&lp, &b).unwrap();
        let name = format!("split_file_{i:02}.bin");
        let r = apply_put(&hfs_img, None, &lp, &format!("/{name}"), false);
        if r["dir_expanded"] == true {
            split_happened = true;
        }
        split_files.push((name, sha256_bytes(&b)));
    }
    assert!(split_happened, "expected HFS+ Catalog B-tree leaf split");

    // --out-image keeps source untouched.
    let hfs_out = dir.path().join("hfsplus_out.img");
    let src_sha = sha256_file(&hfs_img);
    let r_out = run_json(&[
        "fs",
        "put",
        "--source",
        hfs_img.to_str().unwrap(),
        "--file",
        p_kor.to_str().unwrap(),
        "--dest",
        "/out_only.bin",
        "--out-image",
        hfs_out.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(r_out["mode"], "out_image");
    assert_eq!(sha256_file(&hfs_img), src_sha);

    assert_hfs_vh_synced(&hfs_img);
    assert_hfs_vh_synced(&hfs_out);
    let chk = check_slice(&hfs_img, None);
    assert_eq!(chk["ok"], true, "hfs+ check failed: {chk}");
    let chk_out = check_slice(&hfs_out, None);
    assert_eq!(
        chk_out["ok"], true,
        "hfs+ out-image check failed: {chk_out}"
    );

    let dumped = dump_live_tree(dir.path(), &hfs_out, None, "hfs_plus");
    assert_eq!(
        dumped.get("/자료/하위/보고서.txt").map(String::as_str),
        Some(sha256_bytes(&kor).as_str()),
        "{dumped:?}"
    );
    assert_eq!(
        dumped.get("/Alpha.txt").map(String::as_str),
        Some(sha256_bytes(&repl).as_str())
    );
    assert_eq!(
        dumped.get("/out_only.bin").map(String::as_str),
        Some(sha256_bytes(&kor).as_str())
    );
    assert!(!dumped.contains_key("/seed.txt"));
    for (name, hash) in split_files {
        let key = format!("/{name}");
        assert_eq!(
            dumped.get(&key).map(String::as_str),
            Some(hash.as_str()),
            "{key}"
        );
    }
    let _ = seed_data;

    // --- HFSX (binary case-sensitive 0xBC) ---
    let (hfsx_bytes, _) = build_sorted_hfs(true, false, false, false, 6);
    let hfsx_img = dir.path().join("hfsx.img");
    fs::write(&hfsx_img, &hfsx_bytes).unwrap();
    let upper = pattern(80, 1000);
    let lower = pattern(81, 2000);
    let p_up = dir.path().join("up.bin");
    let p_lo = dir.path().join("lo.bin");
    fs::write(&p_up, &upper).unwrap();
    fs::write(&p_lo, &lower).unwrap();

    let r1 = apply_put(&hfsx_img, None, &p_up, "/Case.txt", false);
    assert_eq!(r1["filesystem"], "hfsx");
    let r2 = apply_put(&hfsx_img, None, &p_lo, "/case.txt", false);
    assert_eq!(r2["applied"], true);
    let _ = apply_mkdir(&hfsx_img, None, "/sub");
    let _ = apply_put(&hfsx_img, None, &p_kor, "/sub/보고서.txt", false);
    let _ = apply_put(&hfsx_img, None, &p_repl, "/case.txt", true);
    let _ = apply_rm(&hfsx_img, None, "/seed.txt");

    assert_hfs_vh_synced(&hfsx_img);
    let chk_x = check_slice(&hfsx_img, None);
    assert_eq!(chk_x["ok"], true, "hfsx check failed: {chk_x}");
    let dumped_x = dump_live_tree(dir.path(), &hfsx_img, None, "hfsx");
    assert_eq!(
        dumped_x.get("/Case.txt").map(String::as_str),
        Some(sha256_bytes(&upper).as_str()),
        "{dumped_x:?}"
    );
    assert_eq!(
        dumped_x.get("/case.txt").map(String::as_str),
        Some(sha256_bytes(&repl).as_str())
    );
    assert_eq!(
        dumped_x.get("/sub/보고서.txt").map(String::as_str),
        Some(sha256_bytes(&kor).as_str())
    );
    assert!(!dumped_x.contains_key("/seed.txt"));
}

// ===========================================================================
// Refusal tests (0 bytes written, exit 20)
// ===========================================================================

#[test]
fn refusals_leave_zero_bytes_written() {
    let dir = tempfile::tempdir().unwrap();
    let payload = dir.path().join("p.bin");
    fs::write(&payload, b"hello").unwrap();

    let assert_refused = |path: &Path, expected_code: &str, args: &[&str]| {
        let before = sha256_file(path);
        let (code, _, err) = run(args);
        assert_eq!(
            code, 20,
            "expected exit 20 ({expected_code}), got {code}: {err}"
        );
        assert!(
            err.contains(expected_code),
            "expected '{expected_code}' in: {err}"
        );
        assert_eq!(
            sha256_file(path),
            before,
            "bytes modified on refusal ({expected_code})"
        );
    };

    // 1. Dirty NTFS ($Volume dirty flag).
    let o = ntfs_fmt::NtfsFmt {
        dirty: true,
        ..Default::default()
    };
    let p_dirty = dir.path().join("ntfs_dirty.img");
    fs::write(&p_dirty, ntfs_fmt::format(&o)).unwrap();
    assert_refused(
        &p_dirty,
        "DIRTY_FILESYSTEM",
        &[
            "fs",
            "put",
            "--source",
            p_dirty.to_str().unwrap(),
            "--file",
            payload.to_str().unwrap(),
            "--dest",
            "/a.txt",
            "--allow-write",
            "--i-understand-this-erases",
            p_dirty.to_str().unwrap(),
        ],
    );

    // 2. Dirty NTFS ($LogFile restart page not clean).
    let o = ntfs_fmt::NtfsFmt {
        dirty_logfile: true,
        ..Default::default()
    };
    let p_log = dir.path().join("ntfs_dirty_log.img");
    fs::write(&p_log, ntfs_fmt::format(&o)).unwrap();
    assert_refused(
        &p_log,
        "DIRTY_FILESYSTEM",
        &[
            "fs",
            "mkdir",
            "--source",
            p_log.to_str().unwrap(),
            "--path",
            "/d",
            "--allow-write",
            "--i-understand-this-erases",
            p_log.to_str().unwrap(),
        ],
    );

    // 3. BitLocker volume (-FVE-FS-).
    let p_bl = dir.path().join("bitlocker.img");
    fs::write(&p_bl, ntfs_fmt::bitlocker(64 * 1024)).unwrap();
    assert_refused(
        &p_bl,
        "BITLOCKER_ENCRYPTED",
        &[
            "fs",
            "put",
            "--source",
            p_bl.to_str().unwrap(),
            "--file",
            payload.to_str().unwrap(),
            "--dest",
            "/a.txt",
            "--allow-write",
            "--i-understand-this-erases",
            p_bl.to_str().unwrap(),
        ],
    );

    // 4. NTFS_MFT_FULL (all MFT records marked used and no free clusters left to grow $MFT).
    let o = ntfs_fmt::NtfsFmt {
        fill_mft_bitmap: true,
        fill_lcn_bitmap: true,
        ..Default::default()
    };
    let p_full = dir.path().join("ntfs_mft_full.img");
    fs::write(&p_full, ntfs_fmt::format(&o)).unwrap();
    assert_refused(
        &p_full,
        "NTFS_MFT_FULL",
        &[
            "fs",
            "put",
            "--source",
            p_full.to_str().unwrap(),
            "--file",
            payload.to_str().unwrap(),
            "--dest",
            "/a.txt",
            "--allow-write",
            "--i-understand-this-erases",
            p_full.to_str().unwrap(),
        ],
    );

    // 5. Dirty HFS+ (dirty journal start != end).
    let (dj, _) = build_sorted_hfs(false, true, true, false, 6);
    let p_hdj = dir.path().join("hfs_dirty_journal.img");
    fs::write(&p_hdj, &dj).unwrap();
    assert_refused(
        &p_hdj,
        "DIRTY_FILESYSTEM",
        &[
            "fs",
            "put",
            "--source",
            p_hdj.to_str().unwrap(),
            "--file",
            payload.to_str().unwrap(),
            "--dest",
            "/a.txt",
            "--allow-write",
            "--i-understand-this-erases",
            p_hdj.to_str().unwrap(),
        ],
    );

    // 6. Dirty HFS+ (unmounted bit cleared).
    let (du, _) = build_sorted_hfs(false, false, false, true, 6);
    let p_hdu = dir.path().join("hfs_dirty_unmount.img");
    fs::write(&p_hdu, &du).unwrap();
    assert_refused(
        &p_hdu,
        "DIRTY_FILESYSTEM",
        &[
            "fs",
            "mkdir",
            "--source",
            p_hdu.to_str().unwrap(),
            "--path",
            "/x",
            "--allow-write",
            "--i-understand-this-erases",
            p_hdu.to_str().unwrap(),
        ],
    );

    // 7. HFS wrapper ("BD" header wrapping embedded HFS+).
    let (inner, _) = build_sorted_hfs(false, false, false, false, 2);
    let mut wrapped = vec![0u8; 4096 + inner.len()];
    put_be16(&mut wrapped, 1024, 0x4244); // "BD"
    put_be32(&mut wrapped, 1024 + 0x14, 4096); // alBlkSiz
    put_be16(&mut wrapped, 1024 + 0x1C, 0); // alBlSt
    put_be16(&mut wrapped, 1024 + 0x7C, 0x482B); // embedSig "H+"
    put_be16(&mut wrapped, 1024 + 0x7E, 1); // start block
    put_be16(&mut wrapped, 1024 + 0x80, (inner.len() / 4096) as u16);
    wrapped[4096..].copy_from_slice(&inner);
    let p_wrap = dir.path().join("hfs_wrapper.img");
    fs::write(&p_wrap, &wrapped).unwrap();
    assert_refused(
        &p_wrap,
        "UNSUPPORTED_FEATURE",
        &[
            "fs",
            "mkdir",
            "--source",
            p_wrap.to_str().unwrap(),
            "--path",
            "/x",
            "--allow-write",
            "--i-understand-this-erases",
            p_wrap.to_str().unwrap(),
        ],
    );

    // 8. HFS_BTREE_SPLIT_UNSUPPORTED (only 2 catalog nodes, 0 free nodes -> cannot split).
    let (tight, _) = build_sorted_hfs(false, false, false, false, 2);
    let p_tight = dir.path().join("hfs_nosplit.img");
    fs::write(&p_tight, &tight).unwrap();
    let mut last_err = String::new();
    let mut hit_nosplit = false;
    for i in 0..20u8 {
        let before = sha256_file(&p_tight);
        let (code, _, err) = run(&[
            "fs",
            "put",
            "--source",
            p_tight.to_str().unwrap(),
            "--file",
            payload.to_str().unwrap(),
            "--dest",
            &format!("/fill_leaf_{i:02}_longname.bin"),
            "--allow-write",
            "--i-understand-this-erases",
            p_tight.to_str().unwrap(),
        ]);
        if code != 0 {
            assert_eq!(code, 20, "{err}");
            assert!(err.contains("HFS_BTREE_SPLIT_UNSUPPORTED"), "{err}");
            assert_eq!(
                sha256_file(&p_tight),
                before,
                "bytes modified on split refusal"
            );
            hit_nosplit = true;
            last_err = err;
            break;
        }
    }
    assert!(
        hit_nosplit,
        "expected HFS_BTREE_SPLIT_UNSUPPORTED: {last_err}"
    );

    // 9. HFS_EXTENTS_OVERFLOW_UNSUPPORTED (free space split into 9 single-block holes).
    let (mut frag_hfs, _) = build_sorted_hfs(false, false, false, false, 4);
    // Mark all blocks 8..127 used except 9 isolated single blocks.
    for blk in 8..127u32 {
        frag_hfs[BS + (blk / 8) as usize] |= 1u8 << (7 - (blk % 8));
    }
    for blk in [30u32, 32, 34, 36, 38, 40, 42, 44, 46] {
        frag_hfs[BS + (blk / 8) as usize] &= !(1u8 << (7 - (blk % 8)));
    }
    let free_cnt = (0..128u32)
        .filter(|&b| frag_hfs[BS + (b / 8) as usize] & (1u8 << (7 - (b % 8))) == 0)
        .count() as u32;
    put_be32(&mut frag_hfs, 1024 + 0x30, free_cnt);
    let alt = frag_hfs.len() - 1024;
    put_be32(&mut frag_hfs, alt + 0x30, free_cnt);
    let p_hfrag = dir.path().join("hfs_overflow.img");
    fs::write(&p_hfrag, &frag_hfs).unwrap();
    let p_9blk = dir.path().join("nine.bin");
    fs::write(&p_9blk, vec![0xABu8; 9 * BS]).unwrap();
    assert_refused(
        &p_hfrag,
        "HFS_EXTENTS_OVERFLOW_UNSUPPORTED",
        &[
            "fs",
            "put",
            "--source",
            p_hfrag.to_str().unwrap(),
            "--file",
            p_9blk.to_str().unwrap(),
            "--dest",
            "/nine.bin",
            "--allow-write",
            "--i-understand-this-erases",
            p_hfrag.to_str().unwrap(),
        ],
    );

    // 10. APFS -> FS_WRITE_UNSUPPORTED.
    let apfs_fix = mac::build_apfs_image(false);
    let p_apfs = dir.path().join("apfs.img");
    fs::write(&p_apfs, &apfs_fix.bytes).unwrap();
    assert_refused(
        &p_apfs,
        "FS_WRITE_UNSUPPORTED",
        &[
            "fs",
            "put",
            "--source",
            p_apfs.to_str().unwrap(),
            "--file",
            payload.to_str().unwrap(),
            "--dest",
            "/a.txt",
            "--allow-write",
            "--i-understand-this-erases",
            p_apfs.to_str().unwrap(),
        ],
    );
}
