//! End-to-end integration tests for Task 19C:
//! - Single-pass multi-hash (SHA-256, SHA-1, pure-Rust MD5), `--hashset`, `--exclude-hashset`
//! - Full MACB timestamps (`atime`, `mtime`, `ctime`, `crtime`), rich `--filter` predicates
//! - `timeline --format text|json|csv|bodyfile` (11-field Sleuth Kit mactime bodyfile)
//! - NTFS `TIMESTOMP_SUSPECT`, Shannon entropy `HIGH_ENTROPY_MISMATCH`, `EXT_MIME_MISMATCH`
//! - Streaming content `--grep` and `--grep-ignore-case`
//! - `dump --archive out.tar.zst|out.tar.gz|out.tar` (quarantined streaming archive + SHA256SUMS)
//! - `image create --compress zst|gzip [--split 64KiB]` (dual SHA-256s + split reassembly)

#[path = "common/ntfs.rs"]
mod ntfs;

use flate2::read::GzDecoder;
use serde_json::Value;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    path::{Path, PathBuf},
    process::Command,
};

fn workdir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("forensics-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn sha1_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha1::digest(bytes))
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

fn write_readonly(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    let mut perms = fs::metadata(path).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(path, perms).unwrap();
}

fn std_info_macb(created: i64, modified: i64, changed: i64, accessed: i64, attrs: u32) -> Vec<u8> {
    let mut b = vec![0u8; 48];
    b[0x00..0x08].copy_from_slice(&ntfs::unix_to_filetime(created).to_le_bytes());
    b[0x08..0x10].copy_from_slice(&ntfs::unix_to_filetime(modified).to_le_bytes());
    b[0x10..0x18].copy_from_slice(&ntfs::unix_to_filetime(changed).to_le_bytes());
    b[0x18..0x20].copy_from_slice(&ntfs::unix_to_filetime(accessed).to_le_bytes());
    b[0x20..0x24].copy_from_slice(&attrs.to_le_bytes());
    b
}

fn add_custom_resident(
    b: &mut ntfs::NtfsBuilder,
    parent_rec: u64,
    name: &str,
    data: &[u8],
    si_macb: (i64, i64, i64, i64),
    fn_time: i64,
) -> u64 {
    let rec = b.add_resident_file(parent_rec, name, data);
    let fn_val = ntfs::file_name_bytes(parent_rec, 1, name, 1, data.len() as u64, 0x20, fn_time);
    let attrs = vec![
        ntfs::attr_resident(
            0x10,
            "",
            0,
            0,
            &std_info_macb(si_macb.0, si_macb.1, si_macb.2, si_macb.3, 0x20),
        ),
        ntfs::attr_resident(0x30, "", 0, 1, &fn_val),
        ntfs::attr_resident(0x80, "", 0, 2, data),
    ];
    b.write_mft_record(rec, 1, 0x0001, None, 250, &attrs);
    rec
}

fn build_forensics_ntfs() -> (Vec<u8>, BTreeMap<&'static str, Vec<u8>>) {
    let mut b = ntfs::NtfsBuilder::new("DFIR");
    let dir = b.add_dir(5, 5, "Case");
    let base = ntfs::SAMPLE_UNIX_TIME;

    // 1. Plain searchable text with distinct MACB timestamps.
    let notes = b"Case memo: Operation ALPHA-Needle-42 confirmed.\n".to_vec();
    add_custom_resident(
        &mut b,
        dir,
        "notes.txt",
        &notes,
        (base - 1000, base - 500, base - 200, base - 50),
        base - 1000,
    );

    // 2. Timestomped PDF: $SI created & modified predate $FN created by 3600s.
    let stomp_pdf = b"%PDF-1.7\n1 0 obj<<>>endobj\n%%EOF\n".to_vec();
    add_custom_resident(
        &mut b,
        dir,
        "stomp.pdf",
        &stomp_pdf,
        (base - 3600, base - 3600, base, base),
        base,
    );

    // 3. Disguised ELF executable masquerading as a JPEG.
    let mut fake_jpg = b"\x7fELF\x02\x01\x01\x00".to_vec();
    fake_jpg.extend_from_slice(&[0u8; 40]);
    add_custom_resident(
        &mut b,
        dir,
        "photo.jpg",
        &fake_jpg,
        (base, base, base, base),
        base,
    );

    // 4. Disguised PE executable masquerading as a PNG (used for --exclude-hashset).
    let mut fake_png = b"MZ\x90\x00\x03\x00\x00\x00".to_vec();
    fake_png.extend_from_slice(&[0u8; 40]);
    add_custom_resident(
        &mut b,
        dir,
        "icon.png",
        &fake_png,
        (base, base, base, base),
        base,
    );

    // 5. High-entropy 2048-byte .txt file (all 256 byte values evenly distributed -> entropy = 8.0).
    let mut high_ent = Vec::with_capacity(2048);
    for _ in 0..8 {
        for v in 0u8..=255 {
            high_ent.push(v);
        }
    }
    b.add_non_resident_file(dir, "ransom.txt", &high_ent, 1);

    // 6. Deleted resident file corroborated by $UsnJrnl:$J for bodyfile/CSV timeline checks.
    let deleted_body = b"abc".to_vec();
    b.add_deleted_resident(dir, "gone.txt", &deleted_body, None, Some(base + 500));

    let mut payloads = BTreeMap::new();
    payloads.insert("/Case/notes.txt", notes);
    payloads.insert("/Case/stomp.pdf", stomp_pdf);
    payloads.insert("/Case/photo.jpg", fake_jpg);
    payloads.insert("/Case/icon.png", fake_png);
    payloads.insert("/Case/ransom.txt", high_ent);
    payloads.insert("/Case/gone.txt", deleted_body);
    (b.finish(), payloads)
}

fn by_path<'a>(files: &'a [Value], path: &str) -> &'a Value {
    files
        .iter()
        .find(|f| f["path"] == path)
        .unwrap_or_else(|| panic!("missing {path} in {files:?}"))
}

fn has_flag(entry: &Value, flag: &str) -> bool {
    entry["flags"]
        .as_array()
        .is_some_and(|flags| flags.iter().any(|f| f == flag))
}

#[test]
fn multi_hash_hashsets_macb_anomalies_grep_and_bodyfile() {
    let dir = workdir("suite");
    let img = dir.join("case.img");
    let (raw_img, payloads) = build_forensics_ntfs();
    write_readonly(&img, &raw_img);
    let img_sha_before = sha256(&raw_img);
    let img_s = img.to_str().unwrap();
    let catalog = dir.join("case.sqlite");
    let cat_s = catalog.to_str().unwrap();
    let base = ntfs::SAMPLE_UNIX_TIME;

    // Full scan populates catalog with multi-hashes, entropy, MIME, MACB, and anomaly flags.
    let scan_summary = run_json(&["scan", "--source", img_s, "--catalog", cat_s, "--json"]);
    assert!(scan_summary["candidates"].as_u64().unwrap() >= 6);

    let all = run_json(&["filter", "--source", img_s, "--catalog", cat_s]);
    let files = all["files"].as_array().unwrap();

    // Verify exact multi-hash digests on deleted "abc" record.
    let gone = by_path(files, "/Case/gone.txt");
    assert_eq!(gone["content_sha256"], sha256(b"abc"));
    assert_eq!(gone["content_sha1"], sha1_hex(b"abc"));
    assert_eq!(gone["content_md5"], "900150983cd24fb0d6963f7d28e17f72");

    // Verify MACB fields on /Case/notes.txt.
    let notes = by_path(files, "/Case/notes.txt");
    assert_eq!(notes["crtime"], base - 1000);
    assert_eq!(notes["mtime"], base - 500);
    assert_eq!(notes["ctime"], base - 200);
    assert_eq!(notes["atime"], base - 50);
    assert!(!has_flag(notes, "TIMESTOMP_SUSPECT"));
    assert!(!has_flag(notes, "HIGH_ENTROPY_MISMATCH"));
    assert!(!has_flag(notes, "EXT_MIME_MISMATCH"));

    // Verify NTFS timestomping flag only triggers on stomp.pdf.
    let stomp = by_path(files, "/Case/stomp.pdf");
    assert!(has_flag(stomp, "TIMESTOMP_SUSPECT"), "{stomp}");
    assert!(!has_flag(stomp, "EXT_MIME_MISMATCH"), "{stomp}");

    // Verify Shannon entropy mismatch triggers on ransom.txt (entropy == 8.0).
    let ransom = by_path(files, "/Case/ransom.txt");
    assert!((ransom["entropy"].as_f64().unwrap() - 8.0).abs() < 1e-6);
    assert!(has_flag(ransom, "HIGH_ENTROPY_MISMATCH"), "{ransom}");

    // Verify extension/magic mismatch triggers on disguised ELF and PE.
    let photo = by_path(files, "/Case/photo.jpg");
    assert!(has_flag(photo, "EXT_MIME_MISMATCH"), "{photo}");
    assert_eq!(photo["mime"], "application/x-elf");
    let icon = by_path(files, "/Case/icon.png");
    assert!(has_flag(icon, "EXT_MIME_MISMATCH"), "{icon}");
    assert_eq!(icon["mime"], "application/x-dosexec");

    // --hashset (mixed SHA-1 + uppercase MD5 + comments) and --exclude-hashset (SHA-256).
    let iocs = dir.join("iocs.txt");
    fs::write(
        &iocs,
        format!(
            "# IoC list\n\n{}\n{}\n",
            sha1_hex(&payloads["/Case/photo.jpg"]).to_ascii_uppercase(),
            sha256(&payloads["/Case/icon.png"])
        ),
    )
    .unwrap();
    let wl = dir.join("nsrl.txt");
    fs::write(&wl, format!("{}\n", sha256(&payloads["/Case/icon.png"]))).unwrap();
    let matched = run_json(&[
        "filter",
        "--source",
        img_s,
        "--catalog",
        cat_s,
        "--hashset",
        iocs.to_str().unwrap(),
        "--exclude-hashset",
        wl.to_str().unwrap(),
    ]);
    let mfiles = matched["files"].as_array().unwrap();
    assert_eq!(mfiles.len(), 1, "{matched}");
    assert_eq!(mfiles[0]["path"], "/Case/photo.jpg");
    assert!(has_flag(&mfiles[0], "HASHSET_MATCH"));

    // Rich --filter predicates: MACB, size>=/size<=, ext:, mime:, flag:.
    let macb = run_json(&[
        "filter",
        "--source",
        img_s,
        "--catalog",
        cat_s,
        "--filter",
        &format!("created>={}", base - 1000),
        "--filter",
        &format!("created<{}", base - 999),
        "--filter",
        &format!("mtime>={}", base - 500),
        "--filter",
        &format!("ctime>={}", base - 200),
        "--filter",
        &format!("atime>={}", base - 50),
    ]);
    assert_eq!(macb["files"].as_array().unwrap().len(), 1);
    assert_eq!(macb["files"][0]["path"], "/Case/notes.txt");

    let by_size = run_json(&[
        "filter",
        "--source",
        img_s,
        "--catalog",
        cat_s,
        "--filter",
        "size>=2KiB",
        "--filter",
        "size<=2KiB",
    ]);
    assert_eq!(by_size["files"].as_array().unwrap().len(), 1);
    assert_eq!(by_size["files"][0]["path"], "/Case/ransom.txt");

    let by_ext = run_json(&[
        "filter",
        "--source",
        img_s,
        "--catalog",
        cat_s,
        "--filter",
        "ext:PDF,JPG",
    ]);
    let ext_paths: Vec<_> = by_ext["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap())
        .collect();
    assert!(ext_paths.contains(&"/Case/stomp.pdf"));
    assert!(ext_paths.contains(&"/Case/photo.jpg"));
    assert_eq!(ext_paths.len(), 2);

    let by_mime = run_json(&[
        "filter",
        "--source",
        img_s,
        "--catalog",
        cat_s,
        "--filter",
        "mime:application/*",
    ]);
    let mime_paths: Vec<_> = by_mime["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap())
        .collect();
    assert!(mime_paths.contains(&"/Case/stomp.pdf"));
    assert!(mime_paths.contains(&"/Case/photo.jpg"));
    assert!(mime_paths.contains(&"/Case/icon.png"));

    for flag in [
        "TIMESTOMP_SUSPECT",
        "HIGH_ENTROPY_MISMATCH",
        "EXT_MIME_MISMATCH",
    ] {
        let res = run_json(&[
            "filter",
            "--source",
            img_s,
            "--catalog",
            cat_s,
            "--filter",
            &format!("flag:{flag}"),
        ]);
        assert!(
            !res["files"].as_array().unwrap().is_empty(),
            "{flag}: {res}"
        );
    }

    // Streaming --grep (case-sensitive and case-insensitive) without writing files.
    let g_miss = run_json(&[
        "filter",
        "--source",
        img_s,
        "--catalog",
        cat_s,
        "--grep",
        "alpha-needle-42",
    ]);
    assert_eq!(g_miss["files"].as_array().unwrap().len(), 0);

    let g_hit = run_json(&[
        "filter",
        "--source",
        img_s,
        "--catalog",
        cat_s,
        "--grep",
        "alpha-needle-42",
        "--grep-ignore-case",
    ]);
    assert_eq!(g_hit["files"].as_array().unwrap().len(), 1);
    assert_eq!(g_hit["files"][0]["path"], "/Case/notes.txt");

    // timeline --format bodyfile (11 pipe-separated Sleuth Kit mactime fields + exact MD5).
    let (code, bf_out, bf_err) = run(&["timeline", "--source", img_s, "--format", "bodyfile"]);
    assert_eq!(code, 0, "stderr={bf_err}");
    let bf_line = bf_out
        .lines()
        .find(|l| l.contains("/Case/gone.txt"))
        .unwrap_or_else(|| panic!("missing gone.txt in bodyfile:\n{bf_out}"));
    let cols: Vec<&str> = bf_line.split('|').collect();
    assert_eq!(cols.len(), 11, "{bf_line}");
    assert_eq!(cols[0], "900150983cd24fb0d6963f7d28e17f72");
    assert_eq!(cols[1], "/Case/gone.txt");
    assert_eq!(cols[6], "3");
    assert_eq!(cols[8], base.to_string());

    // timeline --format csv includes MACB columns and preserves trailing name_status.
    let (code, csv_out, csv_err) = run(&["timeline", "--source", img_s, "--format", "csv"]);
    assert_eq!(code, 0, "stderr={csv_err}");
    let mut csv_lines = csv_out.lines();
    assert_eq!(
        csv_lines.next().unwrap(),
        "commit_time,seq,inode,name,path,uid,size,atime,mtime,ctime,crtime,status,name_status"
    );
    assert!(csv_lines.any(|l| l.contains("/Case/gone.txt") && l.ends_with(",verified")));

    // timeline --format text.
    let (code, txt_out, txt_err) = run(&["timeline", "--source", img_s, "--format", "text"]);
    assert_eq!(code, 0, "stderr={txt_err}");
    assert!(txt_out.contains("/Case/gone.txt") && txt_out.contains("M="));

    // Read-only invariant: source image bytes completely unchanged.
    assert_eq!(sha256(&fs::read(&img).unwrap()), img_sha_before);
}

fn parse_octal(field: &[u8]) -> usize {
    let text = std::str::from_utf8(field)
        .unwrap()
        .trim_matches(|c: char| c == '\0' || c == ' ');
    if text.is_empty() {
        0
    } else {
        usize::from_str_radix(text, 8).unwrap()
    }
}

fn cstr(field: &[u8]) -> &str {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    std::str::from_utf8(&field[..end]).unwrap()
}

fn read_tar_entries(bytes: &[u8]) -> BTreeMap<String, Vec<u8>> {
    let mut map = BTreeMap::new();
    let mut off = 0usize;
    let mut pax_path: Option<String> = None;
    while off + 512 <= bytes.len() {
        let hdr = &bytes[off..off + 512];
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        let size = parse_octal(&hdr[124..136]);
        let typeflag = hdr[156];
        let data_start = off + 512;
        let data_end = data_start + size;
        let data = &bytes[data_start..data_end];
        if typeflag == b'x' {
            let text = std::str::from_utf8(data).unwrap();
            for line in text.lines() {
                if let Some((_, kv)) = line.split_once(' ')
                    && let Some(val) = kv.strip_prefix("path=")
                {
                    pax_path = Some(val.to_owned());
                }
            }
        } else {
            let name = if let Some(p) = pax_path.take() {
                p
            } else {
                let prefix = cstr(&hdr[345..500]);
                let base = cstr(&hdr[0..100]);
                if prefix.is_empty() {
                    base.to_owned()
                } else {
                    format!("{prefix}/{base}")
                }
            };
            map.insert(name, data.to_vec());
        }
        off = data_start + size.next_multiple_of(512);
    }
    map
}

#[test]
fn dump_archive_streams_tar_zst_gz_and_plain_tar_with_sha256sums() {
    let dir = workdir("archive");
    let img = dir.join("case.img");
    let (raw_img, payloads) = build_forensics_ntfs();
    write_readonly(&img, &raw_img);
    let img_s = img.to_str().unwrap();
    let catalog = dir.join("case.sqlite");
    let cat_s = catalog.to_str().unwrap();

    for ext in ["tar.zst", "tar.gz", "tar"] {
        let arc_path = dir.join(format!("quarantine.{ext}"));
        let report = run_json(&[
            "dump",
            "--source",
            img_s,
            "--catalog",
            cat_s,
            "--archive",
            arc_path.to_str().unwrap(),
            "--json",
        ]);
        let raw_archive = fs::read(&arc_path).unwrap();
        assert_eq!(report["archive_sha256"], sha256(&raw_archive));
        assert_eq!(report["archive_format"], ext);

        let tar_bytes = match ext {
            "tar.zst" => {
                let mut dec =
                    ruzstd::decoding::StreamingDecoder::new(raw_archive.as_slice()).unwrap();
                let mut out = Vec::new();
                dec.read_to_end(&mut out).unwrap();
                out
            }
            "tar.gz" => {
                let mut dec = GzDecoder::new(raw_archive.as_slice());
                let mut out = Vec::new();
                dec.read_to_end(&mut out).unwrap();
                out
            }
            _ => raw_archive,
        };

        let entries = read_tar_entries(&tar_bytes);
        assert!(
            entries.contains_key("manifest.json"),
            "{ext}: {:?}",
            entries.keys()
        );
        assert!(entries.contains_key("recovery.log"), "{ext}");
        assert!(entries.contains_key("SHA256SUMS"), "{ext}");

        let sums = String::from_utf8(entries["SHA256SUMS"].clone()).unwrap();
        let mut verified = 0usize;
        for line in sums.lines() {
            let (expected_sha, rel) = line.split_once("  ").unwrap();
            let content = entries
                .get(rel)
                .unwrap_or_else(|| panic!("{ext}: missing {rel} from archive"));
            assert_eq!(sha256(content), expected_sha, "{ext}: mismatch on {rel}");
            verified += 1;
        }
        assert!(verified >= payloads.len() + 2);

        // Spot-check original payloads byte-for-byte.
        for (orig_path, orig_bytes) in &payloads {
            let rel_match = entries
                .iter()
                .find(|(k, _)| k.ends_with(orig_path))
                .unwrap_or_else(|| panic!("{ext}: missing {orig_path} in {:?}", entries.keys()));
            assert_eq!(
                rel_match.1, orig_bytes,
                "{ext}: payload mismatch {orig_path}"
            );
        }
    }
}

#[test]
fn image_create_streams_zst_gzip_and_split_with_dual_sha256s() {
    let dir = workdir("image-compress");
    let img = dir.join("disk.img");
    let (raw_img, _) = build_forensics_ntfs();
    write_readonly(&img, &raw_img);
    let raw_sha = sha256(&raw_img);
    let img_s = img.to_str().unwrap();

    // 1. --compress zst (unsplit)
    let out_zst = dir.join("backup.img.zst");
    let rep_zst = run_json(&[
        "image",
        "create",
        "--source",
        img_s,
        "--out",
        out_zst.to_str().unwrap(),
        "--compress",
        "zst",
        "--json",
    ]);
    let zst_bytes = fs::read(&out_zst).unwrap();
    assert_eq!(rep_zst["compression"], "zst");
    assert_eq!(rep_zst["raw_sha256"], raw_sha);
    assert_eq!(rep_zst["sha256"], raw_sha);
    assert_eq!(rep_zst["compressed_sha256"], sha256(&zst_bytes));
    let mut dec = ruzstd::decoding::StreamingDecoder::new(zst_bytes.as_slice()).unwrap();
    let mut restored = Vec::new();
    dec.read_to_end(&mut restored).unwrap();
    assert_eq!(restored, raw_img);

    // Sidecar JSON persisted next to compressed image.
    let sidecar: Value =
        serde_json::from_slice(&fs::read(dir.join("backup.img.zst.json")).unwrap()).unwrap();
    assert_eq!(sidecar["raw_sha256"], raw_sha);
    assert_eq!(sidecar["compressed_sha256"], sha256(&zst_bytes));

    // image write refuses compressed sidecars cleanly.
    let restore_tgt = dir.join("target.img");
    fs::write(&restore_tgt, vec![0u8; raw_img.len()]).unwrap();
    let (wcode, _wout, werr) = run(&[
        "image",
        "write",
        "--source",
        out_zst.to_str().unwrap(),
        "--target",
        restore_tgt.to_str().unwrap(),
        "--dry-run",
    ]);
    assert_ne!(wcode, 0);
    assert!(werr.contains("compressed"), "{werr}");

    // 2. --compress gzip (unsplit)
    let out_gz = dir.join("backup.img.gz");
    let rep_gz = run_json(&[
        "image",
        "create",
        "--source",
        img_s,
        "--out",
        out_gz.to_str().unwrap(),
        "--compress",
        "gzip",
        "--json",
    ]);
    let gz_bytes = fs::read(&out_gz).unwrap();
    assert_eq!(rep_gz["compression"], "gzip");
    assert_eq!(rep_gz["raw_sha256"], raw_sha);
    assert_eq!(rep_gz["compressed_sha256"], sha256(&gz_bytes));
    let mut gz_dec = GzDecoder::new(gz_bytes.as_slice());
    let mut gz_restored = Vec::new();
    gz_dec.read_to_end(&mut gz_restored).unwrap();
    assert_eq!(gz_restored, raw_img);

    // 3. --compress zst --split 64KiB (note: make source large enough or use smaller split!).
    let split_out = dir.join("split.img.zst");
    let split_limit = 8 * 1024u64; // NTFS image compresses very tightly; 8KiB ensures multiple parts!
    let rep_split = run_json(&[
        "image",
        "create",
        "--source",
        img_s,
        "--out",
        split_out.to_str().unwrap(),
        "--compress",
        "zst",
        "--split",
        &format!("{}KiB", split_limit / 1024),
        "--json",
    ]);
    assert_eq!(rep_split["raw_sha256"], raw_sha);
    let parts = rep_split["parts"].as_array().unwrap();
    assert!(!parts.is_empty());
    let mut reassembled = Vec::new();
    for (idx, part) in parts.iter().enumerate() {
        let ppath = PathBuf::from(part["path"].as_str().unwrap());
        assert!(
            ppath
                .file_name()
                .unwrap()
                .to_string_lossy()
                .ends_with(&format!(".part{:03}", idx + 1)),
            "{ppath:?}"
        );
        let pbytes = fs::read(&ppath).unwrap();
        assert_eq!(pbytes.len() as u64, part["size_bytes"].as_u64().unwrap());
        assert!(pbytes.len() as u64 <= split_limit);
        assert_eq!(sha256(&pbytes), part["sha256"].as_str().unwrap());
        reassembled.extend_from_slice(&pbytes);
    }
    assert_eq!(rep_split["compressed_sha256"], sha256(&reassembled));
    let mut sdec = ruzstd::decoding::StreamingDecoder::new(reassembled.as_slice()).unwrap();
    let mut srestored = Vec::new();
    sdec.read_to_end(&mut srestored).unwrap();
    assert_eq!(srestored, raw_img);

    // Also confirm external `zstd -t` validates our stream when available.
    if Path::new("/usr/bin/zstd").exists() {
        let st = Command::new("/usr/bin/zstd")
            .args(["-tq"])
            .arg(&out_zst)
            .status()
            .unwrap();
        assert!(st.success(), "zstd -tq rejected our zstd stream");
    }

    // 4. --compress zst --split 64KiB with high-entropy source verifies multi-part (> 2 parts).
    let noisy_img = dir.join("noisy.bin");
    let mut noisy = Vec::with_capacity(200 * 1024);
    let mut state = 0x1234_5678_9abc_def0u64;
    for _ in 0..(200 * 1024) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        noisy.push((state & 0xFF) as u8);
    }
    write_readonly(&noisy_img, &noisy);
    let noisy_out = dir.join("noisy.img.zst");
    let rep_noisy = run_json(&[
        "image",
        "create",
        "--source",
        noisy_img.to_str().unwrap(),
        "--out",
        noisy_out.to_str().unwrap(),
        "--compress",
        "zst",
        "--split",
        "64KiB",
        "--json",
    ]);
    let nparts = rep_noisy["parts"].as_array().unwrap();
    assert!(
        nparts.len() >= 3,
        "expected >=3 parts, got {}",
        nparts.len()
    );
    let mut nstream = Vec::new();
    for p in nparts {
        let bytes = fs::read(p["path"].as_str().unwrap()).unwrap();
        assert_eq!(sha256(&bytes), p["sha256"].as_str().unwrap());
        nstream.extend_from_slice(&bytes);
    }
    assert_eq!(rep_noisy["compressed_sha256"], sha256(&nstream));
    let mut ndec = ruzstd::decoding::StreamingDecoder::new(nstream.as_slice()).unwrap();
    let mut nrestored = Vec::new();
    ndec.read_to_end(&mut nrestored).unwrap();
    assert_eq!(nrestored, noisy);
    assert_eq!(rep_noisy["raw_sha256"], sha256(&noisy));
}
