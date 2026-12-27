//! Real OS tool interoperability verification suite.
//!
//! Creates disposable regular `.img` files inside `tempfile::TempDir` using whichever real
//! userspace filesystem/container tools are installed on the current host, then verifies
//! `necrofs` end-to-end (discovery, inspection, scan, dump with SHA-256 checks, `check`,
//! `fs put/mkdir/rm`, GPT-wrapped `part resize`, and `clone --smart --auto-expand`) and
//! cross-checks modified images with native OS checkers (`e2fsck -fn`, `fsck.vfat -n`,
//! `fsck.exfat -n`, `ntfsfix -n`, `debugfs`).
//!
//! Never touches real `/dev` devices and never runs `mount`, `losetup`, or `sudo`.

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const MIB: u64 = 1 << 20;
const LINUX_GUID: [u8; 16] = [
    0xaf, 0x3d, 0xc6, 0x0f, 0x83, 0x84, 0x72, 0x47, 0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47, 0x7d, 0xe4,
];
const MSDATA_GUID: [u8; 16] = [
    0xa2, 0xa0, 0xd0, 0xeb, 0xe5, 0xb9, 0x33, 0x44, 0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99, 0xc7,
];

fn find_tool(name: &str) -> Option<PathBuf> {
    if let Some(paths) = env::var_os("PATH") {
        for dir in env::split_paths(&paths) {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    #[cfg(unix)]
    for dir in [
        "/sbin",
        "/usr/sbin",
        "/bin",
        "/usr/bin",
        "/usr/local/sbin",
        "/usr/local/bin",
        "/opt/homebrew/sbin",
        "/opt/homebrew/bin",
    ] {
        let candidate = Path::new(dir).join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn require_tool(test_name: &str, name: &str) -> Option<PathBuf> {
    match find_tool(name) {
        Some(path) => {
            println!(
                "[os-interop] {test_name}: using real tool {name} -> {}",
                path.display()
            );
            Some(path)
        }
        None => {
            println!("[os-interop] {test_name}: skipping (tool not installed: {name})");
            None
        }
    }
}

fn run_tool(tool: &Path, args: &[&str], label: &str) -> Output {
    let out = Command::new(tool)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed to run {} ({label}): {e}", tool.display()));
    assert!(
        out.status.success(),
        "{} failed for {label} (exit={:?})\nargs={args:?}\nstdout:\n{}\nstderr:\n{}",
        tool.display(),
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    out
}

fn run_necrofs(args: &[&str]) -> (i32, String, String) {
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

fn run_necrofs_json(args: &[&str], label: &str) -> Value {
    let (code, stdout, stderr) = run_necrofs(args);
    assert_eq!(
        code, 0,
        "necrofs failed ({label}, exit={code}):\nargs={args:?}\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("invalid JSON from necrofs ({label}): {e}\nstdout:\n{stdout}\nstderr:\n{stderr}")
    })
}

fn sha256_bytes(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn sha256_file(path: &Path) -> String {
    sha256_bytes(&fs::read(path).expect("read file for sha256"))
}

fn pattern(tag: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| tag.wrapping_mul(37).wrapping_add((i % 251) as u8))
        .collect()
}

fn create_sparse_image(path: &Path, size_bytes: u64) {
    let f = File::create(path).expect("create image");
    f.set_len(size_bytes).expect("set image size");
    f.sync_all().expect("sync image");
}

fn populate_seed_dir(dir: &Path, include_korean: bool) -> BTreeMap<String, Vec<u8>> {
    fs::create_dir_all(dir.join("sub/nested")).unwrap();
    let mut files = BTreeMap::new();
    let entries: Vec<(&str, Vec<u8>)> = vec![
        ("hello.txt", b"hello real os interop\n".to_vec()),
        ("small.bin", pattern(1, 513)),
        ("sub/report.csv", b"id,value\n1,alpha\n2,beta\n".to_vec()),
        ("sub/nested/large.bin", pattern(7, 140 * 1024)),
    ];
    for (rel, data) in entries {
        let full = dir.join(rel);
        fs::write(&full, &data).unwrap();
        files.insert(format!("/{rel}"), data);
    }
    if include_korean {
        let ko_rel = "sub/보고서_샘플.txt";
        let ko_data = "한국어 파일 내용 검증\nreal OS tool round-trip\n"
            .as_bytes()
            .to_vec();
        fs::write(dir.join(ko_rel), &ko_data).unwrap();
        files.insert(format!("/{ko_rel}"), ko_data);
    }
    files
}

fn check_ok(img: &Path, partition: Option<&str>, label: &str) -> Value {
    let mut args = vec!["check", "--source", img.to_str().unwrap(), "--json"];
    if let Some(p) = partition {
        args.extend(["--partition", p]);
    }
    let rep = run_necrofs_json(&args, label);
    assert_eq!(rep["ok"], true, "check not ok for {label}: {rep}");
    rep
}

fn devices_json(img: &Path, label: &str) -> Value {
    run_necrofs_json(&["devices", "--source", img.to_str().unwrap()], label)
}

fn inspect_json(img: &Path, partition: Option<&str>, live_tree: bool, label: &str) -> Value {
    let mut args = vec!["inspect", "--source", img.to_str().unwrap(), "--json"];
    if live_tree {
        args.push("--live-tree");
    }
    if let Some(p) = partition {
        args.extend(["--partition", p]);
    }
    run_necrofs_json(&args, label)
}

fn scan_dump_live_hashes(
    work: &Path,
    img: &Path,
    partition: Option<&str>,
    tag: &str,
) -> BTreeMap<String, String> {
    let catalog = work.join(format!("{tag}.sqlite"));
    let out_dir = work.join(format!("{tag}_dump"));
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
        out_dir.to_str().unwrap(),
        "--json",
    ];
    if let Some(p) = partition {
        scan_args.extend(["--partition", p]);
        dump_args.extend(["--partition", p]);
    }
    let _ = run_necrofs_json(&scan_args, &format!("{tag} scan"));
    let _ = run_necrofs_json(&dump_args, &format!("{tag} dump"));

    let manifest_bytes = fs::read(out_dir.join("manifest.json")).expect("read manifest.json");
    let manifest: Value = serde_json::from_slice(&manifest_bytes).expect("parse manifest.json");
    let files = manifest["files"].as_array().expect("manifest files array");
    let mut map = BTreeMap::new();
    for entry in files {
        if entry["kind"].as_str() != Some("LIVE") {
            continue;
        }
        if let (Some(orig), Some(rel)) = (entry["path"].as_str(), entry["output"].as_str()) {
            let norm = if orig.starts_with('/') {
                orig.to_owned()
            } else {
                format!("/{orig}")
            };
            let sha = sha256_file(&out_dir.join(rel));
            if let Some(msha) = entry["content_sha256"].as_str() {
                assert_eq!(msha, sha, "manifest sha mismatch for {norm} in {tag}");
            }
            map.insert(norm, sha);
        }
    }
    map
}

fn escape_necrofs_path(path: &str) -> String {
    let mut escaped = String::new();
    for b in path.as_bytes() {
        if (0x20..0x7f).contains(b) && *b != b'%' {
            escaped.push(char::from(*b));
        } else {
            escaped.push_str(&format!("%{b:02X}"));
        }
    }
    escaped
}

use unicode_normalization::UnicodeNormalization;

fn assert_expected_hashes(
    actual: &BTreeMap<String, String>,
    expected: &BTreeMap<String, Vec<u8>>,
    label: &str,
) {
    for (path, data) in expected {
        let want = sha256_bytes(data);
        let escaped = escape_necrofs_path(path);
        let nfd: String = path.nfd().collect();
        let nfd_escaped = escape_necrofs_path(&nfd);
        let got = actual
            .get(path)
            .or_else(|| actual.get(&escaped))
            .or_else(|| actual.get(&nfd))
            .or_else(|| actual.get(&nfd_escaped))
            .unwrap_or_else(|| {
                panic!(
                    "{label}: missing file {path} (escaped {escaped}); actual keys={:?}",
                    actual.keys().collect::<Vec<_>>()
                )
            });
        assert_eq!(got, &want, "{label}: SHA-256 mismatch for {path}");
    }
}

fn assert_scan_only(
    img: &Path,
    partition: Option<&str>,
    only_pat: &str,
    expected_path: &str,
    label: &str,
) {
    let mut args = vec![
        "scan",
        "--source",
        img.to_str().unwrap(),
        "--only",
        only_pat,
        "--json",
    ];
    if let Some(p) = partition {
        args.extend(["--partition", p]);
    }
    let rep = run_necrofs_json(&args, label);
    let hits = rep["files"]
        .as_array()
        .or_else(|| rep["candidates"].as_array())
        .or_else(|| rep["records"].as_array())
        .unwrap_or_else(|| panic!("{label}: no files array in scan --only JSON: {rep}"));
    assert!(
        hits.iter().any(|e| {
            e["path"].as_str().is_some_and(|p| {
                p == expected_path
                    || p.trim_start_matches('/') == expected_path.trim_start_matches('/')
            })
        }),
        "{label}: expected {expected_path} in scan --only {only_pat} output: {rep}"
    );
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut c = flate2::Crc::new();
    c.update(bytes);
    c.sum()
}

fn write_gpt_disk(
    path: &Path,
    disk_size: u64,
    part_start: u64,
    part_bytes: &[u8],
    type_guid: [u8; 16],
    name: &str,
) {
    let mut f = File::create(path).expect("create gpt disk");
    f.set_len(disk_size).expect("set gpt disk size");
    f.seek(SeekFrom::Start(part_start)).unwrap();
    f.write_all(part_bytes).unwrap();

    let last_lba = disk_size / 512 - 1;
    let mut mbr = [0u8; 512];
    mbr[510..512].copy_from_slice(&[0x55, 0xaa]);
    mbr[446 + 4] = 0xee;
    mbr[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    mbr[446 + 12..446 + 16].copy_from_slice(&(last_lba.min(u32::MAX as u64) as u32).to_le_bytes());
    f.seek(SeekFrom::Start(0)).unwrap();
    f.write_all(&mbr).unwrap();

    let mut entries = vec![0u8; 128 * 128];
    let e = &mut entries[0..128];
    e[0..16].copy_from_slice(&type_guid);
    e[16] = 1;
    let start_lba = part_start / 512;
    let len_secs = (part_bytes.len() as u64).div_ceil(512);
    let end_lba = start_lba + len_secs - 1;
    e[32..40].copy_from_slice(&start_lba.to_le_bytes());
    e[40..48].copy_from_slice(&end_lba.to_le_bytes());
    for (j, unit) in name.encode_utf16().take(36).enumerate() {
        e[56 + j * 2..58 + j * 2].copy_from_slice(&unit.to_le_bytes());
    }
    let entries_crc = crc32(&entries);
    for (hdr_lba, alt_lba, table_lba) in [(1u64, last_lba, 2u64), (last_lba, 1u64, last_lba - 32)] {
        let mut h = [0u8; 512];
        h[0..8].copy_from_slice(b"EFI PART");
        h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        h[12..16].copy_from_slice(&92u32.to_le_bytes());
        h[24..32].copy_from_slice(&hdr_lba.to_le_bytes());
        h[32..40].copy_from_slice(&alt_lba.to_le_bytes());
        h[40..48].copy_from_slice(&34u64.to_le_bytes());
        h[48..56].copy_from_slice(&(last_lba - 33).to_le_bytes());
        h[56..72].copy_from_slice(&[0x33; 16]);
        h[72..80].copy_from_slice(&table_lba.to_le_bytes());
        h[80..84].copy_from_slice(&128u32.to_le_bytes());
        h[84..88].copy_from_slice(&128u32.to_le_bytes());
        h[88..92].copy_from_slice(&entries_crc.to_le_bytes());
        let sum = crc32(&h[..92]);
        h[16..20].copy_from_slice(&sum.to_le_bytes());
        f.seek(SeekFrom::Start(hdr_lba * 512)).unwrap();
        f.write_all(&h).unwrap();
        f.seek(SeekFrom::Start(table_lba * 512)).unwrap();
        f.write_all(&entries).unwrap();
    }
    f.sync_all().unwrap();
}

fn read_gpt_part_bounds(path: &Path, part_num: usize) -> (u64, u64) {
    let mut f = File::open(path).unwrap();
    let mut entry = [0u8; 128];
    f.seek(SeekFrom::Start(2 * 512 + ((part_num - 1) as u64) * 128))
        .unwrap();
    f.read_exact(&mut entry).unwrap();
    let start_lba = u64::from_le_bytes(entry[32..40].try_into().unwrap());
    let end_lba = u64::from_le_bytes(entry[40..48].try_into().unwrap());
    (start_lba * 512, (end_lba - start_lba + 1) * 512)
}

fn extract_partition_slice(disk: &Path, part_num: usize, out_img: &Path) {
    let (start, len) = read_gpt_part_bounds(disk, part_num);
    let mut src = File::open(disk).unwrap();
    src.seek(SeekFrom::Start(start)).unwrap();
    let mut dst = File::create(out_img).unwrap();
    let mut limited = src.take(len);
    std::io::copy(&mut limited, &mut dst).unwrap();
    dst.sync_all().unwrap();
}

fn verify_ext_family(
    fs_type: &str,
    mke2fs: &Path,
    e2fsck: &Path,
    debugfs: Option<&Path>,
    size_mib: u64,
    extra_mke2fs_args: &[&str],
    label: &str,
) {
    let dir = tempfile::tempdir().unwrap();
    let seed = dir.path().join("seed");
    let mut expected = populate_seed_dir(&seed, true);
    let img = dir.path().join(format!("{label}.img"));
    create_sparse_image(&img, size_mib * MIB);

    let mut mk_args = vec!["-t", fs_type, "-F", "-q", "-b", "4096"];
    mk_args.extend_from_slice(extra_mke2fs_args);
    mk_args.extend(["-d", seed.to_str().unwrap(), img.to_str().unwrap()]);
    run_tool(mke2fs, &mk_args, &format!("{label} mke2fs"));
    run_tool(
        e2fsck,
        &["-fn", img.to_str().unwrap()],
        &format!("{label} initial e2fsck"),
    );

    if let Some(dbg) = debugfs {
        let out = run_tool(
            dbg,
            &["-R", "ls -l /", img.to_str().unwrap()],
            &format!("{label} debugfs"),
        );
        let ls_text = String::from_utf8_lossy(&out.stdout);
        assert!(
            ls_text.contains("hello.txt"),
            "{label} debugfs missing hello.txt:\n{ls_text}"
        );
    }

    let dev = devices_json(&img, &format!("{label} devices"));
    let dev_s = dev.to_string();
    assert!(
        dev_s.to_ascii_lowercase().contains(fs_type),
        "{label}: devices did not report {fs_type}: {dev}"
    );

    let insp = inspect_json(&img, None, true, &format!("{label} inspect"));
    assert!(
        insp["block_size"].as_u64() == Some(4096) && insp["live_tree"].is_array(),
        "{label}: inspect missing expected ext geometry/live_tree: {insp}"
    );
    let has_journal = insp["features"]
        .as_array()
        .is_some_and(|a| a.iter().any(|v| v == "has_journal"));
    let has_extent = insp["features"]
        .as_array()
        .is_some_and(|a| a.iter().any(|v| v == "extent"));
    match fs_type {
        "ext4" => assert!(
            has_journal && has_extent,
            "{label}: expected journal+extent: {insp}"
        ),
        "ext3" => assert!(
            has_journal && !has_extent,
            "{label}: expected journal without extent: {insp}"
        ),
        "ext2" => assert!(
            !has_journal && !has_extent,
            "{label}: expected no journal/extent: {insp}"
        ),
        _ => {}
    }

    let _ = check_ok(&img, None, &format!("{label} initial check"));
    let hashes = scan_dump_live_hashes(dir.path(), &img, None, &format!("{label}_init"));
    assert_expected_hashes(&hashes, &expected, &format!("{label} initial dump"));
    assert_scan_only(
        &img,
        None,
        "*large.bin",
        "/sub/nested/large.bin",
        &format!("{label} scan --only"),
    );

    // Mount-free fs put / mkdir / nested put / rm
    let put_ascii = dir.path().join("added.txt");
    let put_ascii_bytes = b"injected into real mke2fs volume\n".to_vec();
    fs::write(&put_ascii, &put_ascii_bytes).unwrap();

    let put_ko = dir.path().join("ko.bin");
    let put_ko_bytes = pattern(19, 96 * 1024);
    fs::write(&put_ko, &put_ko_bytes).unwrap();

    let put_nested = dir.path().join("nested.txt");
    let put_nested_bytes = b"inside created dir\n".to_vec();
    fs::write(&put_nested, &put_nested_bytes).unwrap();

    let img_s = img.to_str().unwrap();
    let _ = run_necrofs_json(
        &[
            "fs",
            "put",
            "--source",
            img_s,
            "--file",
            put_ascii.to_str().unwrap(),
            "--dest",
            "/added.txt",
            "--allow-write",
            "--i-understand-this-erases",
            img_s,
            "--json",
        ],
        &format!("{label} fs put ascii"),
    );
    let _ = run_necrofs_json(
        &[
            "fs",
            "put",
            "--source",
            img_s,
            "--file",
            put_ko.to_str().unwrap(),
            "--dest",
            "/새파일_테스트.bin",
            "--allow-write",
            "--i-understand-this-erases",
            img_s,
            "--json",
        ],
        &format!("{label} fs put korean"),
    );
    let _ = run_necrofs_json(
        &[
            "fs",
            "mkdir",
            "--source",
            img_s,
            "--path",
            "/newdir",
            "--allow-write",
            "--i-understand-this-erases",
            img_s,
            "--json",
        ],
        &format!("{label} fs mkdir"),
    );
    let _ = run_necrofs_json(
        &[
            "fs",
            "put",
            "--source",
            img_s,
            "--file",
            put_nested.to_str().unwrap(),
            "--dest",
            "/newdir/nested.txt",
            "--allow-write",
            "--i-understand-this-erases",
            img_s,
            "--json",
        ],
        &format!("{label} fs put nested"),
    );
    let _ = run_necrofs_json(
        &[
            "fs",
            "rm",
            "--source",
            img_s,
            "--path",
            "/small.bin",
            "--allow-write",
            "--i-understand-this-erases",
            img_s,
            "--json",
        ],
        &format!("{label} fs rm"),
    );
    expected.remove("/small.bin");
    expected.insert("/added.txt".into(), put_ascii_bytes);
    expected.insert("/새파일_테스트.bin".into(), put_ko_bytes);
    expected.insert("/newdir/nested.txt".into(), put_nested_bytes);

    run_tool(
        e2fsck,
        &["-fn", img_s],
        &format!("{label} post-write e2fsck"),
    );
    if let Some(dbg) = debugfs {
        let out = run_tool(
            dbg,
            &["-R", "cat /added.txt", img_s],
            &format!("{label} debugfs cat"),
        );
        assert_eq!(
            out.stdout, b"injected into real mke2fs volume\n",
            "{label} debugfs cat /added.txt mismatch"
        );
    }
    let _ = check_ok(&img, None, &format!("{label} post-write check"));
    let hashes = scan_dump_live_hashes(dir.path(), &img, None, &format!("{label}_post_write"));
    assert_expected_hashes(&hashes, &expected, &format!("{label} post-write dump"));
    assert!(
        !hashes.contains_key("/small.bin"),
        "{label}: removed /small.bin still present"
    );

    // Wrap in GPT and test shrink + grow + clone --smart --auto-expand
    let part_bytes = fs::read(&img).unwrap();
    let gpt_src = dir.path().join(format!("{label}_gpt.img"));
    let init_disk_size = (size_mib + 16) * MIB;
    write_gpt_disk(
        &gpt_src,
        init_disk_size,
        MIB,
        &part_bytes,
        LINUX_GUID,
        label,
    );
    let gpt_s = gpt_src.to_str().unwrap();

    // Shrink partition
    let shrunk_mib = size_mib - 16;
    let shrunk_arg = format!("{shrunk_mib}MiB");
    let _ = run_necrofs_json(
        &[
            "part",
            "resize",
            "--source",
            gpt_s,
            "--partition",
            "1",
            "--size",
            &shrunk_arg,
            "--allow-write",
            "--i-understand-this-erases",
            gpt_s,
            "--json",
        ],
        &format!("{label} part resize shrink"),
    );
    let shrunk_slice = dir.path().join(format!("{label}_shrunk_slice.img"));
    extract_partition_slice(&gpt_src, 1, &shrunk_slice);
    run_tool(
        e2fsck,
        &["-fn", shrunk_slice.to_str().unwrap()],
        &format!("{label} post-shrink e2fsck"),
    );
    let _ = check_ok(&gpt_src, Some("1"), &format!("{label} post-shrink check"));
    let hashes = scan_dump_live_hashes(dir.path(), &gpt_src, Some("1"), &format!("{label}_shrunk"));
    assert_expected_hashes(&hashes, &expected, &format!("{label} post-shrink dump"));

    // Grow partition back to larger size
    let grown_mib = size_mib + 8;
    let grown_arg = format!("{grown_mib}MiB");
    let _ = run_necrofs_json(
        &[
            "part",
            "resize",
            "--source",
            gpt_s,
            "--partition",
            "1",
            "--size",
            &grown_arg,
            "--allow-write",
            "--i-understand-this-erases",
            gpt_s,
            "--json",
        ],
        &format!("{label} part resize grow"),
    );
    let grown_slice = dir.path().join(format!("{label}_grown_slice.img"));
    extract_partition_slice(&gpt_src, 1, &grown_slice);
    run_tool(
        e2fsck,
        &["-fn", grown_slice.to_str().unwrap()],
        &format!("{label} post-grow e2fsck"),
    );
    let _ = check_ok(&gpt_src, Some("1"), &format!("{label} post-grow check"));
    let hashes = scan_dump_live_hashes(dir.path(), &gpt_src, Some("1"), &format!("{label}_grown"));
    assert_expected_hashes(&hashes, &expected, &format!("{label} post-grow dump"));

    // Smart clone with --auto-expand onto larger target
    let clone_dst = dir.path().join(format!("{label}_clone.img"));
    create_sparse_image(&clone_dst, (size_mib + 48) * MIB);
    let dst_s = clone_dst.to_str().unwrap();
    let _ = run_necrofs_json(
        &[
            "clone",
            "--source",
            gpt_s,
            "--target",
            dst_s,
            "--smart",
            "--auto-expand",
            "--allow-write",
            "--i-understand-this-erases",
            dst_s,
            "--json",
        ],
        &format!("{label} clone --smart --auto-expand"),
    );
    let clone_slice = dir.path().join(format!("{label}_clone_slice.img"));
    extract_partition_slice(&clone_dst, 1, &clone_slice);
    run_tool(
        e2fsck,
        &["-fn", clone_slice.to_str().unwrap()],
        &format!("{label} post-clone e2fsck"),
    );
    let _ = check_ok(&clone_dst, Some("1"), &format!("{label} post-clone check"));
    let hashes =
        scan_dump_live_hashes(dir.path(), &clone_dst, Some("1"), &format!("{label}_clone"));
    assert_expected_hashes(&hashes, &expected, &format!("{label} post-clone dump"));
}

#[test]
fn real_ext4_default_mke2fs_interop() {
    let Some(mke2fs) = require_tool("real_ext4_default", "mke2fs") else {
        return;
    };
    let Some(e2fsck) = require_tool("real_ext4_default", "e2fsck") else {
        return;
    };
    let debugfs = find_tool("debugfs");
    verify_ext_family(
        "ext4",
        &mke2fs,
        &e2fsck,
        debugfs.as_deref(),
        64,
        &[],
        "ext4_default",
    );
}

#[test]
fn real_ext3_and_ext2_mke2fs_interop() {
    let Some(mke2fs) = require_tool("real_ext3_ext2", "mke2fs") else {
        return;
    };
    let Some(e2fsck) = require_tool("real_ext3_ext2", "e2fsck") else {
        return;
    };
    let debugfs = find_tool("debugfs");
    verify_ext_family(
        "ext3",
        &mke2fs,
        &e2fsck,
        debugfs.as_deref(),
        64,
        &[],
        "ext3_default",
    );
    verify_ext_family(
        "ext2",
        &mke2fs,
        &e2fsck,
        debugfs.as_deref(),
        64,
        &[],
        "ext2_default",
    );
}

#[allow(clippy::too_many_arguments)]
fn verify_fat_or_exfat(
    label: &str,
    mkfs: &Path,
    mkfs_args_prefix: &[&str],
    fsck: &Path,
    init_mib: u64,
    shrink_mib: u64,
    grow_beyond_mib: u64,
    expected_fs: &str,
) {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join(format!("{label}.img"));
    create_sparse_image(&img, init_mib * MIB);
    let img_s = img.to_str().unwrap();

    let mut mk_args: Vec<&str> = mkfs_args_prefix.to_vec();
    mk_args.push(img_s);
    run_tool(mkfs, &mk_args, &format!("{label} mkfs"));
    run_tool(fsck, &["-n", img_s], &format!("{label} initial fsck"));

    let dev = devices_json(&img, &format!("{label} devices"));
    assert!(
        dev.to_string().to_ascii_lowercase().contains(expected_fs),
        "{label}: devices did not report {expected_fs}: {dev}"
    );
    let _ = inspect_json(&img, None, true, &format!("{label} inspect"));
    let _ = check_ok(&img, None, &format!("{label} initial check"));

    let f_ascii = dir.path().join("hello.txt");
    let ascii_bytes = b"hello real fat/exfat interop\n".to_vec();
    fs::write(&f_ascii, &ascii_bytes).unwrap();

    let f_ko = dir.path().join("ko.txt");
    let ko_bytes = "한글 파일명 및 내용 테스트\n".as_bytes().to_vec();
    fs::write(&f_ko, &ko_bytes).unwrap();

    let f_big = dir.path().join("big.bin");
    let big_bytes = pattern(23, 128 * 1024);
    fs::write(&f_big, &big_bytes).unwrap();

    let f_nested = dir.path().join("nested.txt");
    let nested_bytes = b"nested file in created directory\n".to_vec();
    fs::write(&f_nested, &nested_bytes).unwrap();

    let _ = run_necrofs_json(
        &[
            "fs",
            "put",
            "--source",
            img_s,
            "--file",
            f_ascii.to_str().unwrap(),
            "--dest",
            "/hello.txt",
            "--allow-write",
            "--i-understand-this-erases",
            img_s,
            "--json",
        ],
        &format!("{label} put ascii"),
    );
    let _ = run_necrofs_json(
        &[
            "fs",
            "put",
            "--source",
            img_s,
            "--file",
            f_ko.to_str().unwrap(),
            "--dest",
            "/보고서_최종.txt",
            "--allow-write",
            "--i-understand-this-erases",
            img_s,
            "--json",
        ],
        &format!("{label} put korean"),
    );
    let _ = run_necrofs_json(
        &[
            "fs",
            "put",
            "--source",
            img_s,
            "--file",
            f_big.to_str().unwrap(),
            "--dest",
            "/big.bin",
            "--allow-write",
            "--i-understand-this-erases",
            img_s,
            "--json",
        ],
        &format!("{label} put big"),
    );
    let _ = run_necrofs_json(
        &[
            "fs",
            "mkdir",
            "--source",
            img_s,
            "--path",
            "/notes",
            "--allow-write",
            "--i-understand-this-erases",
            img_s,
            "--json",
        ],
        &format!("{label} mkdir"),
    );
    let _ = run_necrofs_json(
        &[
            "fs",
            "put",
            "--source",
            img_s,
            "--file",
            f_nested.to_str().unwrap(),
            "--dest",
            "/notes/nested.txt",
            "--allow-write",
            "--i-understand-this-erases",
            img_s,
            "--json",
        ],
        &format!("{label} put nested"),
    );
    let _ = run_necrofs_json(
        &[
            "fs",
            "rm",
            "--source",
            img_s,
            "--path",
            "/hello.txt",
            "--allow-write",
            "--i-understand-this-erases",
            img_s,
            "--json",
        ],
        &format!("{label} rm"),
    );

    let mut expected = BTreeMap::new();
    expected.insert("/보고서_최종.txt".into(), ko_bytes);
    expected.insert("/big.bin".into(), big_bytes);
    expected.insert("/notes/nested.txt".into(), nested_bytes);

    run_tool(fsck, &["-n", img_s], &format!("{label} post-write fsck"));
    let _ = check_ok(&img, None, &format!("{label} post-write check"));
    let hashes = scan_dump_live_hashes(dir.path(), &img, None, &format!("{label}_post_write"));
    assert_expected_hashes(&hashes, &expected, &format!("{label} post-write dump"));
    assert_scan_only(
        &img,
        None,
        "*big.bin",
        "/big.bin",
        &format!("{label} scan --only"),
    );

    // Wrap in GPT and test shrink + grow within existing FAT table capacity + honest refusal past it
    let part_bytes = fs::read(&img).unwrap();
    let gpt = dir.path().join(format!("{label}_gpt.img"));
    write_gpt_disk(
        &gpt,
        (grow_beyond_mib + 16) * MIB,
        MIB,
        &part_bytes,
        MSDATA_GUID,
        label,
    );
    let gpt_s = gpt.to_str().unwrap();

    let shrink_arg = format!("{shrink_mib}MiB");
    let _ = run_necrofs_json(
        &[
            "part",
            "resize",
            "--source",
            gpt_s,
            "--partition",
            "1",
            "--size",
            &shrink_arg,
            "--allow-write",
            "--i-understand-this-erases",
            gpt_s,
            "--json",
        ],
        &format!("{label} shrink"),
    );
    let shrink_slice = dir.path().join(format!("{label}_shrink.img"));
    extract_partition_slice(&gpt, 1, &shrink_slice);
    run_tool(
        fsck,
        &["-n", shrink_slice.to_str().unwrap()],
        &format!("{label} post-shrink fsck"),
    );
    let _ = check_ok(&gpt, Some("1"), &format!("{label} post-shrink check"));
    let hashes = scan_dump_live_hashes(dir.path(), &gpt, Some("1"), &format!("{label}_shrink"));
    assert_expected_hashes(&hashes, &expected, &format!("{label} post-shrink dump"));

    let grow_arg = format!("{init_mib}MiB");
    let _ = run_necrofs_json(
        &[
            "part",
            "resize",
            "--source",
            gpt_s,
            "--partition",
            "1",
            "--size",
            &grow_arg,
            "--allow-write",
            "--i-understand-this-erases",
            gpt_s,
            "--json",
        ],
        &format!("{label} grow within FAT capacity"),
    );
    let grow_slice = dir.path().join(format!("{label}_grow.img"));
    extract_partition_slice(&gpt, 1, &grow_slice);
    run_tool(
        fsck,
        &["-n", grow_slice.to_str().unwrap()],
        &format!("{label} post-grow fsck"),
    );
    let _ = check_ok(&gpt, Some("1"), &format!("{label} post-grow check"));
    let hashes = scan_dump_live_hashes(dir.path(), &gpt, Some("1"), &format!("{label}_grow"));
    assert_expected_hashes(&hashes, &expected, &format!("{label} post-grow dump"));

    let before_refusal = sha256_file(&gpt);
    let beyond_arg = format!("{grow_beyond_mib}MiB");
    let (code, _out, err) = run_necrofs(&[
        "part",
        "resize",
        "--source",
        gpt_s,
        "--partition",
        "1",
        "--size",
        &beyond_arg,
        "--allow-write",
        "--i-understand-this-erases",
        gpt_s,
        "--json",
    ]);
    assert_eq!(
        code, 20,
        "{label} grow beyond FAT limit should refuse with exit 20, got {code}: {err}"
    );
    assert!(
        err.contains("FAT_TABLE_LIMIT"),
        "{label} expected FAT_TABLE_LIMIT, got: {err}"
    );
    assert_eq!(
        sha256_file(&gpt),
        before_refusal,
        "{label} refused grow modified disk"
    );
}

#[test]
fn real_fat16_fat32_interop() {
    let Some(mkfs) = require_tool("real_fat", "mkfs.vfat") else {
        return;
    };
    let Some(fsck) = require_tool("real_fat", "fsck.vfat") else {
        return;
    };
    verify_fat_or_exfat(
        "fat16",
        &mkfs,
        &["-F", "16", "-n", "REAL16"],
        &fsck,
        16,
        10,
        24,
        "fat16",
    );
    verify_fat_or_exfat(
        "fat32",
        &mkfs,
        &["-F", "32", "-n", "REAL32"],
        &fsck,
        48,
        40,
        64,
        "fat32",
    );
}

#[test]
fn real_exfat_interop() {
    let Some(mkfs) = require_tool("real_exfat", "mkfs.exfat") else {
        return;
    };
    let Some(fsck) = require_tool("real_exfat", "fsck.exfat") else {
        return;
    };
    verify_fat_or_exfat(
        "exfat",
        &mkfs,
        &["-L", "REALEX"],
        &fsck,
        32,
        20,
        48,
        "exfat",
    );
}

#[test]
fn real_ntfs_interop() {
    let Some(mkntfs) = require_tool("real_ntfs", "mkntfs") else {
        return;
    };
    let Some(ntfsfix) = require_tool("real_ntfs", "ntfsfix") else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("ntfs.img");
    create_sparse_image(&img, 48 * MIB);
    let img_s = img.to_str().unwrap();

    run_tool(
        &mkntfs,
        &["-F", "-Q", "-L", "REALNTFS", img_s],
        "ntfs mkntfs",
    );
    run_tool(&ntfsfix, &["-n", img_s], "ntfs initial ntfsfix");

    let dev = devices_json(&img, "ntfs devices");
    assert!(
        dev.to_string().to_ascii_lowercase().contains("ntfs"),
        "ntfs devices: {dev}"
    );
    let _ = inspect_json(&img, None, true, "ntfs inspect");
    let _ = check_ok(&img, None, "ntfs initial check");

    let f_res = dir.path().join("resident.txt");
    let res_bytes = b"small resident ntfs payload\n".to_vec();
    fs::write(&f_res, &res_bytes).unwrap();

    let f_nonres = dir.path().join("nonres.bin");
    let nonres_bytes = pattern(31, 160 * 1024);
    fs::write(&f_nonres, &nonres_bytes).unwrap();

    let f_ko = dir.path().join("ko.txt");
    let ko_bytes = "NTFS 한글 파일 이름 테스트\n".as_bytes().to_vec();
    fs::write(&f_ko, &ko_bytes).unwrap();

    let f_del = dir.path().join("del.txt");
    fs::write(&f_del, b"to be deleted\n").unwrap();

    let _ = run_necrofs_json(
        &[
            "fs",
            "put",
            "--source",
            img_s,
            "--file",
            f_res.to_str().unwrap(),
            "--dest",
            "/resident.txt",
            "--allow-write",
            "--i-understand-this-erases",
            img_s,
            "--json",
        ],
        "ntfs put resident",
    );
    let _ = run_necrofs_json(
        &[
            "fs",
            "put",
            "--source",
            img_s,
            "--file",
            f_nonres.to_str().unwrap(),
            "--dest",
            "/nonres.bin",
            "--allow-write",
            "--i-understand-this-erases",
            img_s,
            "--json",
        ],
        "ntfs put non-resident",
    );
    let _ = run_necrofs_json(
        &[
            "fs",
            "put",
            "--source",
            img_s,
            "--file",
            f_ko.to_str().unwrap(),
            "--dest",
            "/한글문서.txt",
            "--allow-write",
            "--i-understand-this-erases",
            img_s,
            "--json",
        ],
        "ntfs put korean",
    );
    let _ = run_necrofs_json(
        &[
            "fs",
            "put",
            "--source",
            img_s,
            "--file",
            f_del.to_str().unwrap(),
            "--dest",
            "/del.txt",
            "--allow-write",
            "--i-understand-this-erases",
            img_s,
            "--json",
        ],
        "ntfs put temp",
    );
    let _ = run_necrofs_json(
        &[
            "fs",
            "mkdir",
            "--source",
            img_s,
            "--path",
            "/docs",
            "--allow-write",
            "--i-understand-this-erases",
            img_s,
            "--json",
        ],
        "ntfs mkdir",
    );
    let _ = run_necrofs_json(
        &[
            "fs",
            "put",
            "--source",
            img_s,
            "--file",
            f_res.to_str().unwrap(),
            "--dest",
            "/docs/copy.txt",
            "--allow-write",
            "--i-understand-this-erases",
            img_s,
            "--json",
        ],
        "ntfs put nested",
    );
    let _ = run_necrofs_json(
        &[
            "fs",
            "rm",
            "--source",
            img_s,
            "--path",
            "/del.txt",
            "--allow-write",
            "--i-understand-this-erases",
            img_s,
            "--json",
        ],
        "ntfs rm",
    );

    let mut expected = BTreeMap::new();
    expected.insert("/resident.txt".into(), res_bytes.clone());
    expected.insert("/nonres.bin".into(), nonres_bytes);
    expected.insert("/한글문서.txt".into(), ko_bytes);
    expected.insert("/docs/copy.txt".into(), res_bytes.clone());

    run_tool(&ntfsfix, &["-n", img_s], "ntfs post-write ntfsfix");
    let _ = check_ok(&img, None, "ntfs post-write check");
    let hashes = scan_dump_live_hashes(dir.path(), &img, None, "ntfs_post_write");
    assert_expected_hashes(&hashes, &expected, "ntfs post-write dump");
    assert!(
        !hashes.contains_key("/del.txt"),
        "ntfs: removed /del.txt still present"
    );

    // Push past 64 MFT records across two dirs to exercise $MFT:$BITMAP growth (8 -> 16 bytes)
    for dname in ["/bulk_a", "/bulk_b"] {
        let _ = run_necrofs_json(
            &[
                "fs",
                "mkdir",
                "--source",
                img_s,
                "--path",
                dname,
                "--allow-write",
                "--i-understand-this-erases",
                img_s,
                "--json",
            ],
            &format!("ntfs mkdir {dname}"),
        );
        for i in 0..20 {
            let dest = format!("{dname}/f{i:02}.txt");
            let _ = run_necrofs_json(
                &[
                    "fs",
                    "put",
                    "--source",
                    img_s,
                    "--file",
                    f_res.to_str().unwrap(),
                    "--dest",
                    &dest,
                    "--allow-write",
                    "--i-understand-this-erases",
                    img_s,
                    "--json",
                ],
                &format!("ntfs put {dest}"),
            );
            expected.insert(dest, res_bytes.clone());
        }
    }
    run_tool(&ntfsfix, &["-n", img_s], "ntfs post-mftbm-grow ntfsfix");
    let _ = check_ok(&img, None, "ntfs post-mftbm-grow check");
    let hashes = scan_dump_live_hashes(dir.path(), &img, None, "ntfs_mftbm_grow");
    assert_expected_hashes(&hashes, &expected, "ntfs post-mftbm-grow dump");

    // Wrap in GPT and test grow + shrink
    let part_bytes = fs::read(&img).unwrap();
    let gpt = dir.path().join("ntfs_gpt.img");
    write_gpt_disk(&gpt, 80 * MIB, MIB, &part_bytes, MSDATA_GUID, "ntfs");
    let gpt_s = gpt.to_str().unwrap();

    let _ = run_necrofs_json(
        &[
            "part",
            "resize",
            "--source",
            gpt_s,
            "--partition",
            "1",
            "--size",
            "64MiB",
            "--allow-write",
            "--i-understand-this-erases",
            gpt_s,
            "--json",
        ],
        "ntfs grow",
    );
    let grow_slice = dir.path().join("ntfs_grow.img");
    extract_partition_slice(&gpt, 1, &grow_slice);
    run_tool(
        &ntfsfix,
        &["-n", grow_slice.to_str().unwrap()],
        "ntfs post-grow ntfsfix",
    );
    let _ = check_ok(&gpt, Some("1"), "ntfs post-grow check");
    let hashes = scan_dump_live_hashes(dir.path(), &gpt, Some("1"), "ntfs_grow");
    assert_expected_hashes(&hashes, &expected, "ntfs post-grow dump");

    let _ = run_necrofs_json(
        &[
            "part",
            "resize",
            "--source",
            gpt_s,
            "--partition",
            "1",
            "--size",
            "36MiB",
            "--allow-write",
            "--i-understand-this-erases",
            gpt_s,
            "--json",
        ],
        "ntfs shrink",
    );
    let shrink_slice = dir.path().join("ntfs_shrink.img");
    extract_partition_slice(&gpt, 1, &shrink_slice);
    run_tool(
        &ntfsfix,
        &["-n", shrink_slice.to_str().unwrap()],
        "ntfs post-shrink ntfsfix",
    );
    let _ = check_ok(&gpt, Some("1"), "ntfs post-shrink check");
    let hashes = scan_dump_live_hashes(dir.path(), &gpt, Some("1"), "ntfs_shrink");
    assert_expected_hashes(&hashes, &expected, "ntfs post-shrink dump");
}

#[test]
fn real_xfs_interop() {
    let Some(mkfs_xfs) = require_tool("real_xfs", "mkfs.xfs") else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("xfs.img");
    // Modern mkfs.xfs (xfsprogs >= 5.19) enforces a minimum filesystem size > 300 MB.
    create_sparse_image(&img, 320 * MIB);
    let seed_file = dir.path().join("hello.txt");
    let seed_bytes = b"hello real mkfs.xfs protofile\n".to_vec();
    fs::write(&seed_file, &seed_bytes).unwrap();
    let proto = dir.path().join("xfs.proto");
    fs::write(
        &proto,
        format!(
            "dummy\n0 0\nd--755 0 0\nhello.txt ---644 0 0 {}\n$\n",
            seed_file.display()
        ),
    )
    .unwrap();

    let img_s = img.to_str().unwrap();
    let proto_out = Command::new(&mkfs_xfs)
        .args(["-f", "-L", "REALXFS", "-p", proto.to_str().unwrap(), img_s])
        .output()
        .expect("run mkfs.xfs");
    let populated = proto_out.status.success();
    if !populated {
        println!(
            "[os-interop] real_xfs: protofile failed, retrying plain mkfs.xfs: {}",
            String::from_utf8_lossy(&proto_out.stderr)
        );
        run_tool(
            &mkfs_xfs,
            &["-f", "-L", "REALXFS", img_s],
            "xfs plain mkfs.xfs",
        );
    }

    let dev = devices_json(&img, "xfs devices");
    assert!(
        dev["regions"]
            .as_array()
            .is_some_and(|rs| rs.iter().any(|r| r["fs"]
                .as_str()
                .is_some_and(|fs| fs.to_ascii_lowercase().contains("xfs")))),
        "xfs devices did not report an xfs region: {dev}"
    );
    let _ = inspect_json(&img, None, populated, "xfs inspect");
    let _ = check_ok(&img, None, "xfs check");
    let hashes = scan_dump_live_hashes(dir.path(), &img, None, "xfs");
    if populated {
        let mut expected = BTreeMap::new();
        expected.insert("/hello.txt".into(), seed_bytes);
        assert_expected_hashes(&hashes, &expected, "xfs protofile dump");
    }
}

#[test]
fn real_btrfs_interop() {
    let Some(mkfs_btrfs) = require_tool("real_btrfs", "mkfs.btrfs") else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let seed = dir.path().join("seed");
    let expected = populate_seed_dir(&seed, true);
    let img = dir.path().join("btrfs.img");
    create_sparse_image(&img, 128 * MIB);
    let img_s = img.to_str().unwrap();

    run_tool(
        &mkfs_btrfs,
        &["-f", "-L", "REALBTRFS", "-r", seed.to_str().unwrap(), img_s],
        "btrfs mkfs.btrfs",
    );

    let dev = devices_json(&img, "btrfs devices");
    assert!(
        dev["regions"]
            .as_array()
            .is_some_and(|rs| rs.iter().any(|r| r["fs"]
                .as_str()
                .is_some_and(|fs| fs.to_ascii_lowercase().contains("btrfs")))),
        "btrfs devices did not report a btrfs region: {dev}"
    );
    let _ = inspect_json(&img, None, true, "btrfs inspect");
    let _ = check_ok(&img, None, "btrfs check");
    let hashes = scan_dump_live_hashes(dir.path(), &img, None, "btrfs");
    assert_expected_hashes(&hashes, &expected, "btrfs dump");
}

#[test]
fn real_f2fs_interop() {
    let Some(mkfs_f2fs) = require_tool("real_f2fs", "mkfs.f2fs") else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("f2fs.img");
    create_sparse_image(&img, 128 * MIB);
    let img_s = img.to_str().unwrap();

    run_tool(
        &mkfs_f2fs,
        &["-f", "-l", "REALF2FS", img_s],
        "f2fs mkfs.f2fs",
    );

    let dev = devices_json(&img, "f2fs devices");
    assert!(
        dev["regions"]
            .as_array()
            .is_some_and(|rs| rs.iter().any(|r| r["fs"]
                .as_str()
                .is_some_and(|fs| fs.to_ascii_lowercase().contains("f2fs")))),
        "f2fs devices did not report an f2fs region: {dev}"
    );
    let _ = inspect_json(&img, None, false, "f2fs inspect");
    let _ = check_ok(&img, None, "f2fs check");
    let _ = scan_dump_live_hashes(dir.path(), &img, None, "f2fs");
}

#[test]
fn real_qemu_img_all_containers_interop() {
    let Some(qemu_img) = require_tool("real_qemu_img", "qemu-img") else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let raw = dir.path().join("source.raw");
    let mut expected = BTreeMap::new();

    if let Some(mke2fs) = find_tool("mke2fs") {
        let seed = dir.path().join("seed");
        expected = populate_seed_dir(&seed, true);
        create_sparse_image(&raw, 32 * MIB);
        run_tool(
            &mke2fs,
            &[
                "-t",
                "ext4",
                "-F",
                "-q",
                "-b",
                "4096",
                "-d",
                seed.to_str().unwrap(),
                raw.to_str().unwrap(),
            ],
            "qemu source ext4 mke2fs",
        );
    } else if let Some(mkfs_vfat) = find_tool("mkfs.vfat") {
        create_sparse_image(&raw, 48 * MIB);
        run_tool(
            &mkfs_vfat,
            &["-F", "32", "-n", "QEMUFAT", raw.to_str().unwrap()],
            "qemu source fat32",
        );
        let f = dir.path().join("hello.txt");
        let bytes = b"qemu-img fat32 container payload\n".to_vec();
        fs::write(&f, &bytes).unwrap();
        let _ = run_necrofs_json(
            &[
                "fs",
                "put",
                "--source",
                raw.to_str().unwrap(),
                "--file",
                f.to_str().unwrap(),
                "--dest",
                "/hello.txt",
                "--allow-write",
                "--i-understand-this-erases",
                raw.to_str().unwrap(),
                "--json",
            ],
            "qemu source fat32 put",
        );
        expected.insert("/hello.txt".into(), bytes);
    } else {
        println!("[os-interop] real_qemu_img: skipping (neither mke2fs nor mkfs.vfat available)");
        return;
    }

    let specs: &[(&str, &str, &str, &[&str])] = &[
        ("qcow2", "qcow2", "qcow2", &[]),
        ("qcow2", "z.qcow2", "qcow2_compressed", &["-c"]),
        ("vpc", "dyn.vhd", "vpc_vhd_dynamic", &[]),
        (
            "vpc",
            "fix.vhd",
            "vpc_vhd_fixed",
            &["-o", "subformat=fixed"],
        ),
        ("vhdx", "dyn.vhdx", "vhdx_dynamic", &[]),
        ("vhdx", "fix.vhdx", "vhdx_fixed", &["-o", "subformat=fixed"]),
        ("vmdk", "sparse.vmdk", "vmdk_sparse", &[]),
        (
            "vmdk",
            "stream.vmdk",
            "vmdk_stream_optimized",
            &["-o", "subformat=streamOptimized"],
        ),
        (
            "vmdk",
            "flat.vmdk",
            "vmdk_monolithic_flat",
            &["-o", "subformat=monolithicFlat"],
        ),
        ("vdi", "dyn.vdi", "vdi_dynamic", &[]),
        ("vdi", "fix.vdi", "vdi_fixed", &["-o", "static=on"]),
    ];
    for (qemu_fmt, file_name, label, extra) in specs {
        let out = dir.path().join(file_name);
        let mut args = vec!["convert"];
        args.extend_from_slice(extra);
        args.extend([
            "-f",
            "raw",
            "-O",
            qemu_fmt,
            raw.to_str().unwrap(),
            out.to_str().unwrap(),
        ]);
        run_tool(&qemu_img, &args, &format!("qemu-img convert {label}"));
        let dev = devices_json(&out, &format!("qemu {label} devices"));
        assert!(
            !dev.to_string().is_empty(),
            "qemu {label}: empty devices output"
        );
        let hashes = scan_dump_live_hashes(dir.path(), &out, None, &format!("qemu_{label}"));
        assert_expected_hashes(&hashes, &expected, &format!("qemu {label} dump"));
        println!(
            "[os-interop] real_qemu_img: verified {label} ({} files)",
            expected.len()
        );
    }
}

#[cfg(target_os = "macos")]
#[test]
fn real_macos_hdiutil_hfs_and_dmg_interop() {
    let Some(hdiutil) = require_tool("real_macos_hdiutil", "hdiutil") else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let seed = dir.path().join("seed");
    let expected = populate_seed_dir(&seed, true);

    let raw_dmg = dir.path().join("hfs_raw.dmg");
    run_tool(
        &hdiutil,
        &[
            "create",
            "-fs",
            "HFS+",
            "-volname",
            "REALHFS",
            "-srcfolder",
            seed.to_str().unwrap(),
            "-format",
            "UDRW",
            "-ov",
            raw_dmg.to_str().unwrap(),
        ],
        "hdiutil create HFS+ UDRW",
    );

    let udzo_dmg = dir.path().join("hfs_udzo.dmg");
    run_tool(
        &hdiutil,
        &[
            "convert",
            raw_dmg.to_str().unwrap(),
            "-format",
            "UDZO",
            "-o",
            udzo_dmg.to_str().unwrap(),
        ],
        "hdiutil convert UDZO",
    );

    let ulfo_dmg = dir.path().join("hfs_ulfo.dmg");
    run_tool(
        &hdiutil,
        &[
            "convert",
            raw_dmg.to_str().unwrap(),
            "-format",
            "ULFO",
            "-o",
            ulfo_dmg.to_str().unwrap(),
        ],
        "hdiutil convert ULFO",
    );

    for (label, path) in [
        ("hfs_udrw", &raw_dmg),
        ("hfs_udzo", &udzo_dmg),
        ("hfs_ulfo", &ulfo_dmg),
    ] {
        let dev = devices_json(path, &format!("{label} devices"));
        let regions = dev["regions"]
            .as_array()
            .unwrap_or_else(|| panic!("{label}: missing regions in {dev}"));
        let hfs_region = regions
            .iter()
            .find(|r| {
                r["fs"]
                    .as_str()
                    .is_some_and(|fs| fs.to_ascii_lowercase().starts_with("hfs"))
            })
            .unwrap_or_else(|| panic!("{label}: no HFS+ region in {dev}"));
        let select: Vec<String> = hfs_region["select"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        let path_s = path.to_str().unwrap();

        let mut insp_args = vec!["inspect", "--source", path_s, "--live-tree", "--json"];
        insp_args.extend(select.iter().map(String::as_str));
        let _ = run_necrofs_json(&insp_args, &format!("{label} inspect"));

        let mut check_args = vec!["check", "--source", path_s, "--json"];
        check_args.extend(select.iter().map(String::as_str));
        let rep = run_necrofs_json(&check_args, &format!("{label} check"));
        assert_eq!(rep["ok"], true, "check not ok for {label}: {rep}");

        let catalog = dir.path().join(format!("{label}.sqlite"));
        let out_dir = dir.path().join(format!("{label}_dump"));
        let mut scan_args = vec![
            "scan",
            "--source",
            path_s,
            "--catalog",
            catalog.to_str().unwrap(),
            "--full",
            "--json",
        ];
        scan_args.extend(select.iter().map(String::as_str));
        let _ = run_necrofs_json(&scan_args, &format!("{label} scan"));

        let mut dump_args = vec![
            "dump",
            "--source",
            path_s,
            "--catalog",
            catalog.to_str().unwrap(),
            "--target",
            out_dir.to_str().unwrap(),
            "--json",
        ];
        dump_args.extend(select.iter().map(String::as_str));
        let _ = run_necrofs_json(&dump_args, &format!("{label} dump"));

        let manifest: Value =
            serde_json::from_slice(&fs::read(out_dir.join("manifest.json")).unwrap()).unwrap();
        let mut hashes = BTreeMap::new();
        for entry in manifest["files"].as_array().expect("manifest files array") {
            if entry["kind"].as_str() != Some("LIVE") {
                continue;
            }
            if let (Some(orig), Some(rel)) = (entry["path"].as_str(), entry["output"].as_str()) {
                let norm = if orig.starts_with('/') {
                    orig.to_owned()
                } else {
                    format!("/{orig}")
                };
                hashes.insert(norm, sha256_file(&out_dir.join(rel)));
            }
        }
        assert_expected_hashes(&hashes, &expected, &format!("{label} dump"));
        println!("[os-interop] real_macos_hdiutil: verified {label}");
    }
}

#[test]
fn real_squashfs_interop() {
    let Some(mksquashfs) = require_tool("real_squashfs", "mksquashfs") else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let seed = dir.path().join("seed");
    let expected = populate_seed_dir(&seed, true);

    for comp in ["gzip", "lz4", "zstd"] {
        let img = dir.path().join(format!("sq_{comp}.img"));
        let img_s = img.to_str().unwrap();
        run_tool(
            &mksquashfs,
            &[
                seed.to_str().unwrap(),
                img_s,
                "-comp",
                comp,
                "-noappend",
                "-quiet",
            ],
            &format!("mksquashfs {comp}"),
        );

        let dev = devices_json(&img, &format!("squashfs {comp} devices"));
        assert!(
            dev["regions"]
                .as_array()
                .is_some_and(|rs| rs.iter().any(|r| r["fs"]
                    .as_str()
                    .is_some_and(|fs| fs.to_ascii_lowercase().contains("squashfs")))),
            "squashfs {comp}: devices did not report a squashfs region: {dev}"
        );

        let insp = inspect_json(&img, None, true, &format!("squashfs {comp} inspect"));
        assert!(
            insp["compression"].as_str() == Some(comp) && insp["live_tree"].is_array(),
            "squashfs {comp}: unexpected inspect report: {insp}"
        );
        let _ = check_ok(&img, None, &format!("squashfs {comp} check"));
        let hashes = scan_dump_live_hashes(dir.path(), &img, None, &format!("squashfs_{comp}"));
        assert_expected_hashes(&hashes, &expected, &format!("squashfs {comp} dump"));
        assert_scan_only(
            &img,
            None,
            "*large.bin",
            "/sub/nested/large.bin",
            &format!("squashfs {comp} scan --only"),
        );
        println!(
            "[os-interop] real_squashfs: verified {comp} ({} files)",
            expected.len()
        );
    }
}

#[test]
fn real_iso9660_interop() {
    let (tool_name, tool_path, is_xorriso) = if let Some(p) = find_tool("xorriso") {
        ("xorriso", p, true)
    } else if let Some(p) = find_tool("genisoimage") {
        ("genisoimage", p, false)
    } else if let Some(p) = find_tool("mkisofs") {
        ("mkisofs", p, false)
    } else {
        println!(
            "[os-interop] real_iso9660: skipping (none of xorriso/genisoimage/mkisofs installed)"
        );
        return;
    };
    println!(
        "[os-interop] real_iso9660: using real tool {tool_name} -> {}",
        tool_path.display()
    );

    let dir = tempfile::tempdir().unwrap();
    let seed = dir.path().join("seed");
    let mut expected = populate_seed_dir(&seed, true);
    // Multiple 0-byte files share a dummy extent LBA in xorriso; verify none are dropped.
    for empty in ["empty1.txt", "empty2.txt"] {
        fs::write(seed.join(empty), []).unwrap();
        expected.insert(format!("/{empty}"), Vec::new());
    }

    let iso = dir.path().join("real_jr.iso");
    let iso_s = iso.to_str().unwrap();
    let mut args = Vec::new();
    if is_xorriso {
        args.extend(["-as", "mkisofs"]);
    }
    args.extend([
        "-J",
        "-R",
        "-V",
        "REALISO",
        "-o",
        iso_s,
        seed.to_str().unwrap(),
    ]);
    run_tool(&tool_path, &args, &format!("{tool_name} -J -R"));

    let dev = devices_json(&iso, "iso9660 devices");
    assert!(
        dev["regions"]
            .as_array()
            .is_some_and(|rs| rs.iter().any(|r| r["fs"]
                .as_str()
                .is_some_and(|fs| fs.to_ascii_lowercase().contains("iso")))),
        "iso9660: devices did not report an iso region: {dev}"
    );
    let insp = inspect_json(&iso, None, true, "iso9660 inspect");
    assert!(
        insp["joliet"] == true && insp["live_tree"].is_array(),
        "iso9660: unexpected inspect report: {insp}"
    );
    let _ = check_ok(&iso, None, "iso9660 check");
    let hashes = scan_dump_live_hashes(dir.path(), &iso, None, "iso9660_jr");
    assert_expected_hashes(&hashes, &expected, "iso9660 -J -R dump");
    assert_scan_only(
        &iso,
        None,
        "*large.bin",
        "/sub/nested/large.bin",
        "iso9660 scan --only",
    );
    println!(
        "[os-interop] real_iso9660: verified {tool_name} -J -R ({} files)",
        expected.len()
    );

    if is_xorriso {
        // Also verify pure Joliet (UTF-16BE, Rock Ridge disabled) including multiple empty files.
        let j_iso = dir.path().join("real_joliet_only.iso");
        run_tool(
            &tool_path,
            &[
                "-rockridge",
                "off",
                "-joliet",
                "on",
                "-volid",
                "JOLPURE",
                "-outdev",
                j_iso.to_str().unwrap(),
                "-map",
                seed.to_str().unwrap(),
                "/",
            ],
            "xorriso pure Joliet",
        );
        let j_dev = devices_json(&j_iso, "iso9660 pure Joliet devices");
        assert!(
            j_dev["regions"]
                .as_array()
                .is_some_and(|rs| rs.iter().any(|r| r["fs"]
                    .as_str()
                    .is_some_and(|fs| fs.to_ascii_lowercase().contains("iso")))),
            "iso9660 pure Joliet: devices did not report an iso region: {j_dev}"
        );
        let j_insp = inspect_json(&j_iso, None, true, "iso9660 pure Joliet inspect");
        assert!(
            j_insp["joliet"] == true
                && j_insp["rock_ridge"] == false
                && j_insp["live_tree"].is_array(),
            "iso9660 pure Joliet: unexpected inspect report: {j_insp}"
        );
        let _ = check_ok(&j_iso, None, "iso9660 pure Joliet check");
        let j_hashes = scan_dump_live_hashes(dir.path(), &j_iso, None, "iso9660_joliet_only");
        assert_expected_hashes(&j_hashes, &expected, "iso9660 pure Joliet dump");
        println!(
            "[os-interop] real_iso9660: verified xorriso pure Joliet ({} files)",
            expected.len()
        );
    }
}

#[test]
fn real_udf_interop() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("real.udf");
    let img_s = img.to_str().unwrap();
    let pure_udf = if let Some(mkudffs) = find_tool("mkudffs") {
        println!(
            "[os-interop] real_udf: using real tool mkudffs -> {}",
            mkudffs.display()
        );
        create_sparse_image(&img, 16 * MIB);
        // mkudffs requires encoding flags such as --utf8 before other options.
        run_tool(
            &mkudffs,
            &["--utf8", "--media-type=hd", "-l", "REALUDF", img_s],
            "udf mkudffs",
        );
        true
    } else if let Some(genisoimage) = find_tool("genisoimage") {
        println!(
            "[os-interop] real_udf: using real tool genisoimage -udf -> {}",
            genisoimage.display()
        );
        let seed = dir.path().join("seed");
        let _ = populate_seed_dir(&seed, true);
        run_tool(
            &genisoimage,
            &["-udf", "-V", "REALUDF", "-o", img_s, seed.to_str().unwrap()],
            "udf genisoimage -udf",
        );
        false
    } else {
        println!("[os-interop] real_udf: skipping (neither mkudffs nor genisoimage installed)");
        return;
    };

    let dev = devices_json(&img, "udf devices");
    assert!(
        dev["regions"]
            .as_array()
            .is_some_and(|rs| rs.iter().any(|r| {
                r["fs"].as_str().is_some_and(|fs| {
                    let low = fs.to_ascii_lowercase();
                    if pure_udf {
                        low.contains("udf")
                    } else {
                        low.contains("udf") || low.contains("iso")
                    }
                })
            })),
        "udf: devices did not report expected region (pure_udf={pure_udf}): {dev}"
    );
    let _ = inspect_json(&img, None, true, "udf inspect");
    let _ = check_ok(&img, None, "udf check");
    let _ = scan_dump_live_hashes(dir.path(), &img, None, "udf");
    println!("[os-interop] real_udf: verified (pure_udf={pure_udf})");
}

#[cfg(target_os = "macos")]
#[test]
fn real_macos_apfs_hdiutil_interop() {
    let Some(hdiutil) = require_tool("real_macos_apfs_hdiutil", "hdiutil") else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let seed = dir.path().join("seed");
    let expected = populate_seed_dir(&seed, true);

    let raw_dmg = dir.path().join("apfs_raw.dmg");
    run_tool(
        &hdiutil,
        &[
            "create",
            "-fs",
            "APFS",
            "-volname",
            "REALAPFS",
            "-srcfolder",
            seed.to_str().unwrap(),
            "-format",
            "UDRW",
            "-ov",
            raw_dmg.to_str().unwrap(),
        ],
        "hdiutil create APFS UDRW",
    );

    let udzo_dmg = dir.path().join("apfs_udzo.dmg");
    run_tool(
        &hdiutil,
        &[
            "convert",
            raw_dmg.to_str().unwrap(),
            "-format",
            "UDZO",
            "-o",
            udzo_dmg.to_str().unwrap(),
        ],
        "hdiutil convert APFS UDZO",
    );

    for (label, path) in [("apfs_udrw", &raw_dmg), ("apfs_udzo", &udzo_dmg)] {
        let dev = devices_json(path, &format!("{label} devices"));
        let regions = dev["regions"]
            .as_array()
            .unwrap_or_else(|| panic!("{label}: missing regions in {dev}"));
        let apfs_region = regions
            .iter()
            .find(|r| {
                r["fs"]
                    .as_str()
                    .is_some_and(|fs| fs.to_ascii_lowercase().starts_with("apfs"))
            })
            .unwrap_or_else(|| panic!("{label}: no APFS region in {dev}"));
        let select: Vec<String> = apfs_region["select"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        let path_s = path.to_str().unwrap();

        let mut insp_args = vec!["inspect", "--source", path_s, "--live-tree", "--json"];
        insp_args.extend(select.iter().map(String::as_str));
        let _ = run_necrofs_json(&insp_args, &format!("{label} inspect"));

        let mut check_args = vec!["check", "--source", path_s, "--json"];
        check_args.extend(select.iter().map(String::as_str));
        let rep = run_necrofs_json(&check_args, &format!("{label} check"));
        assert_eq!(rep["ok"], true, "check not ok for {label}: {rep}");

        let catalog = dir.path().join(format!("{label}.sqlite"));
        let out_dir = dir.path().join(format!("{label}_dump"));
        let mut scan_args = vec![
            "scan",
            "--source",
            path_s,
            "--catalog",
            catalog.to_str().unwrap(),
            "--full",
            "--json",
        ];
        scan_args.extend(select.iter().map(String::as_str));
        let _ = run_necrofs_json(&scan_args, &format!("{label} scan"));

        let mut dump_args = vec![
            "dump",
            "--source",
            path_s,
            "--catalog",
            catalog.to_str().unwrap(),
            "--target",
            out_dir.to_str().unwrap(),
            "--json",
        ];
        dump_args.extend(select.iter().map(String::as_str));
        let _ = run_necrofs_json(&dump_args, &format!("{label} dump"));

        let manifest: Value =
            serde_json::from_slice(&fs::read(out_dir.join("manifest.json")).unwrap()).unwrap();
        let mut hashes = BTreeMap::new();
        for entry in manifest["files"].as_array().expect("manifest files array") {
            if entry["kind"].as_str() != Some("LIVE") {
                continue;
            }
            if let (Some(orig), Some(rel)) = (entry["path"].as_str(), entry["output"].as_str()) {
                let norm = if orig.starts_with('/') {
                    orig.to_owned()
                } else {
                    format!("/{orig}")
                };
                hashes.insert(norm, sha256_file(&out_dir.join(rel)));
            }
        }
        assert_expected_hashes(&hashes, &expected, &format!("{label} dump"));
        println!("[os-interop] real_macos_apfs_hdiutil: verified {label}");
    }
}

#[test]
fn real_zfs_interop() {
    let Some(zpool) = require_tool("real_zfs", "zpool") else {
        return;
    };
    if !Path::new("/dev/zfs").exists() {
        println!("[os-interop] real_zfs: skipping (/dev/zfs kernel module not present)");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("zfs.img");
    create_sparse_image(&img, 64 * MIB);
    let img_s = img.to_str().unwrap();
    let pool_name = format!("necrofs_interop_{}", std::process::id());

    let created = Command::new(&zpool)
        .args([
            "create",
            "-f",
            "-m",
            "none",
            "-o",
            "cachefile=none",
            &pool_name,
            img_s,
        ])
        .output()
        .expect("run zpool create");
    if !created.status.success() {
        println!(
            "[os-interop] real_zfs: skipping (zpool create unavailable without ZFS privileges/module: {})",
            String::from_utf8_lossy(&created.stderr).trim()
        );
        return;
    }
    run_tool(&zpool, &["export", &pool_name], "zfs export");

    let dev = devices_json(&img, "zfs devices");
    assert!(
        dev["regions"]
            .as_array()
            .is_some_and(|rs| rs.iter().any(|r| r["fs"]
                .as_str()
                .is_some_and(|fs| fs.to_ascii_lowercase().contains("zfs")))),
        "zfs: devices did not report a zfs region: {dev}"
    );
    let _ = inspect_json(&img, None, false, "zfs inspect");
    let _ = check_ok(&img, None, "zfs check");
    let _ = scan_dump_live_hashes(dir.path(), &img, None, "zfs");
    println!("[os-interop] real_zfs: verified pool {pool_name}");
}
