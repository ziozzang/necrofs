//! End-to-end integration tests for Task 22D:
//! - YARA-lite rule engine (`--rules`, `YARA_MATCH`, `yara_matches`, `--filter flag:YARA_MATCH`)
//! - Universal unallocated file carving (`necrofs carve`, skipping allocated ranges via
//!   `allocated_ranges`, `--include-allocated`, `--types`, `--max-files`, `--out` + `manifest.json`)
//! - Offline single-file HTML & Markdown forensic report (`necrofs report`, `--before`, `--rules`,
//!   `--include-artifacts`, `--include-check`, `--include-smart`, strict XSS/HTML escaping)

#[path = "common/fat.rs"]
mod fat;
#[path = "common/ntfs.rs"]
mod ntfs;

use flate2::{Compression, write::DeflateEncoder};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
};

fn workdir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("rcy-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn write_readonly(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    let mut perms = fs::metadata(path).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(path, perms).unwrap();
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

fn ieee_crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

// --- Synthetic validated format payload builders ---

fn sample_pdf() -> Vec<u8> {
    b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n".to_vec()
}

fn sample_png() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    let ihdr_data: [u8; 13] = [0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0];
    let mut chunk = Vec::new();
    chunk.extend_from_slice(b"IHDR");
    chunk.extend_from_slice(&ihdr_data);
    out.extend_from_slice(&13u32.to_be_bytes());
    out.extend_from_slice(&chunk);
    out.extend_from_slice(&ieee_crc32(&chunk).to_be_bytes());

    let idat_data = [0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01];
    let mut idat = Vec::new();
    idat.extend_from_slice(b"IDAT");
    idat.extend_from_slice(&idat_data);
    out.extend_from_slice(&(idat_data.len() as u32).to_be_bytes());
    out.extend_from_slice(&idat);
    out.extend_from_slice(&ieee_crc32(&idat).to_be_bytes());

    let iend = b"IEND";
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(iend);
    out.extend_from_slice(&ieee_crc32(iend).to_be_bytes());
    out
}

fn sample_jpeg() -> Vec<u8> {
    let mut out = Vec::new();
    // SOI
    out.extend_from_slice(&[0xFF, 0xD8]);
    // APP0 segment (length = 16)
    out.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x10]);
    out.extend_from_slice(b"JFIF\0\x01\x01\x00\x00\x01\x00\x01\x00\x00");
    // SOS segment (length = 8) + byte-stuffed scan data containing 0xFF 0x00 + EOI
    out.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00]);
    out.extend_from_slice(&[0x12, 0xFF, 0x00, 0x34, 0x56, 0xFF, 0xD0, 0x78]);
    // EOI
    out.extend_from_slice(&[0xFF, 0xD9]);
    out
}

fn sample_gif() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"GIF89a");
    out.extend_from_slice(&1u16.to_le_bytes()); // width
    out.extend_from_slice(&1u16.to_le_bytes()); // height
    out.push(0x80); // GCT flag, size 2 entries (6 bytes)
    out.push(0); // bg
    out.push(0); // aspect
    out.extend_from_slice(&[0, 0, 0, 255, 255, 255]); // GCT
    out.extend_from_slice(&[0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0]); // Image descriptor
    out.extend_from_slice(&[0x02, 0x02, 0x44, 0x01, 0x00]); // LZW + subblock + terminator
    out.push(0x3B); // Trailer
    out
}

fn sample_bmp() -> Vec<u8> {
    let mut out = vec![0u8; 58];
    out[0..2].copy_from_slice(b"BM");
    out[2..6].copy_from_slice(&58u32.to_le_bytes());
    out[10..14].copy_from_slice(&54u32.to_le_bytes());
    out[14..18].copy_from_slice(&40u32.to_le_bytes()); // BITMAPINFOHEADER
    out[18..22].copy_from_slice(&1u32.to_le_bytes());
    out[22..26].copy_from_slice(&1u32.to_le_bytes());
    out[26..28].copy_from_slice(&1u16.to_le_bytes());
    out[28..30].copy_from_slice(&24u16.to_le_bytes());
    out[54..58].copy_from_slice(&[0x00, 0x80, 0xFF, 0x00]);
    out
}

fn sample_mp4() -> Vec<u8> {
    let mut out = Vec::new();
    // ftyp box (20 bytes)
    out.extend_from_slice(&20u32.to_be_bytes());
    out.extend_from_slice(b"ftypisom");
    out.extend_from_slice(&0x0000_0200u32.to_be_bytes());
    out.extend_from_slice(b"isom");
    // moov box (16 bytes)
    out.extend_from_slice(&16u32.to_be_bytes());
    out.extend_from_slice(b"moov");
    out.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    // mdat box (12 bytes)
    out.extend_from_slice(&12u32.to_be_bytes());
    out.extend_from_slice(b"mdat");
    out.extend_from_slice(b"AVID");
    out
}

fn sample_zip(entry_name: &str, body: &[u8]) -> Vec<u8> {
    let crc = ieee_crc32(body);
    let name = entry_name.as_bytes();
    let mut out = Vec::new();
    // Local file header
    out.extend_from_slice(b"PK\x03\x04");
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&0u16.to_le_bytes()); // stored
    out.extend_from_slice(&0u16.to_le_bytes()); // mod time
    out.extend_from_slice(&0u16.to_le_bytes()); // mod date
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra len
    out.extend_from_slice(name);
    out.extend_from_slice(body);
    let cd_off = out.len() as u32;
    // Central directory header
    out.extend_from_slice(b"PK\x01\x02");
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // local offset
    out.extend_from_slice(name);
    let cd_size = out.len() as u32 - cd_off;
    // EOCD
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn sample_7z() -> Vec<u8> {
    let payload = b"7z-packed-body-bytes";
    let next_hdr = b"\x01\x04\x06\x00\x00";
    let mut start = [0u8; 20];
    start[0..8].copy_from_slice(&(payload.len() as u64).to_le_bytes());
    start[8..16].copy_from_slice(&(next_hdr.len() as u64).to_le_bytes());
    start[16..20].copy_from_slice(&ieee_crc32(next_hdr).to_le_bytes());
    let mut out = Vec::new();
    out.extend_from_slice(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0x00, 0x04]);
    out.extend_from_slice(&ieee_crc32(&start).to_le_bytes());
    out.extend_from_slice(&start);
    out.extend_from_slice(payload);
    out.extend_from_slice(next_hdr);
    out
}

fn sample_gzip() -> Vec<u8> {
    let plain = b"hello gzip carve verification payload!";
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
    enc.write_all(plain).unwrap();
    let deflated = enc.finish().unwrap();
    let mut out = Vec::new();
    out.extend_from_slice(&[0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0, 0x03]);
    out.extend_from_slice(&deflated);
    out.extend_from_slice(&ieee_crc32(plain).to_le_bytes());
    out.extend_from_slice(&(plain.len() as u32).to_le_bytes());
    out
}

fn sample_zstd() -> Vec<u8> {
    zstd::encode_all(&b"hello zstd carve verification payload!"[..], 3).unwrap()
}

fn sample_sqlite(dir: &Path, name: &str, deleted_note: &str) -> Vec<u8> {
    let db_path = dir.join(name);
    let _ = fs::remove_file(&db_path);
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    conn.execute_batch(
        "PRAGMA page_size=4096; PRAGMA auto_vacuum=NONE; PRAGMA journal_mode=DELETE;
         CREATE TABLE notes(id INTEGER PRIMARY KEY, body TEXT);
         INSERT INTO notes(id, body) VALUES (1, 'live-entry');
         INSERT INTO notes(id, body) VALUES (2, 'temp');",
    )
    .unwrap();
    conn.execute("UPDATE notes SET body=?1 WHERE id=2", [deleted_note])
        .unwrap();
    conn.execute("DELETE FROM notes WHERE id=2", []).unwrap();
    conn.close().unwrap();
    fs::read(&db_path).unwrap()
}

fn sample_elf() -> Vec<u8> {
    let mut out = vec![0u8; 128];
    out[0..4].copy_from_slice(b"\x7FELF");
    out[4] = 2; // 64-bit
    out[5] = 1; // LE
    out[6] = 1; // version
    out[40..48].copy_from_slice(&64u64.to_le_bytes()); // e_shoff
    out[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    out[60..62].copy_from_slice(&1u16.to_le_bytes()); // e_shnum
    out
}

fn sample_pe() -> Vec<u8> {
    let mut out = vec![0u8; 0x300];
    out[0..2].copy_from_slice(b"MZ");
    out[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    out[0x80..0x84].copy_from_slice(b"PE\0\0");
    let coff = 0x84;
    out[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes()); // 1 section
    out[coff + 16..coff + 18].copy_from_slice(&0u16.to_le_bytes()); // opt header 0
    let sec = coff + 20;
    out[sec..sec + 5].copy_from_slice(b".text");
    out[sec + 16..sec + 20].copy_from_slice(&0x100u32.to_le_bytes()); // raw size
    out[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes()); // raw ptr
    out
}

fn sample_ole2_hwp() -> Vec<u8> {
    let mut out = vec![0u8; 512 * 3]; // header + FAT sector 0 + dir sector 1
    out[0..8].copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
    out[28..30].copy_from_slice(&[0xFE, 0xFF]);
    out[30..32].copy_from_slice(&9u16.to_le_bytes()); // 512-byte sectors
    out[32..34].copy_from_slice(&6u16.to_le_bytes()); // 64-byte mini sectors
    out[44..48].copy_from_slice(&1u32.to_le_bytes()); // 1 FAT sector
    out[48..52].copy_from_slice(&1u32.to_le_bytes()); // dir at sector 1
    out[60..64].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
    out[68..72].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
    for i in 0..109 {
        out[76 + i * 4..80 + i * 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    }
    out[76..80].copy_from_slice(&0u32.to_le_bytes()); // FAT sector 0
    // FAT sector 0 entries: sector 0 = FATSECT, sector 1 = ENDOFCHAIN, rest free
    let fat = 512;
    for i in 0..128 {
        out[fat + i * 4..fat + i * 4 + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    }
    out[fat..fat + 4].copy_from_slice(&0xFFFF_FFFDu32.to_le_bytes());
    out[fat + 4..fat + 8].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
    // Directory sector 1 containing UTF-16LE "FileHeader"
    let dir = 1024;
    let marker: Vec<u8> = "FileHeader"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    out[dir..dir + marker.len()].copy_from_slice(&marker);
    out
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
    in_use: bool,
) -> u64 {
    let rec = if in_use {
        b.add_resident_file(parent_rec, name, data)
    } else {
        b.next_rec()
    };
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
    b.write_mft_record(
        rec,
        1,
        if in_use { 0x0001 } else { 0x0000 },
        None,
        250,
        &attrs,
    );
    rec
}

#[test]
fn yara_lite_matches_live_and_deleted_files_and_filters() {
    let dir = workdir("yara-cli");
    let mut b = ntfs::NtfsBuilder::new("YARA");
    let case_dir = b.add_dir(5, 5, "Case");
    let base = ntfs::SAMPLE_UNIX_TIME;

    // Live match: ascii nocase + UTF-16LE wide + hex wildcard + 2 of ($k*)
    let mut live_hit = Vec::new();
    live_hit.extend_from_slice(b"report with CaSeMarker and ");
    for ch in "WideBeacon".encode_utf16() {
        live_hit.extend_from_slice(&ch.to_le_bytes());
    }
    live_hit.extend_from_slice(&[0x4D, 0x5A, 0xAB, 0x00, 0x42]);
    live_hit.extend_from_slice(b" k_alpha k_gamma");
    add_custom_resident(
        &mut b,
        case_dir,
        "live_hit.bin",
        &live_hit,
        (base, base, base, base),
        base,
        true,
    );

    // Deleted match via second --rules file
    let del_hit = b"deleted payload containing SHADOW_TOKEN_99";
    add_custom_resident(
        &mut b,
        case_dir,
        "deleted_hit.txt",
        del_hit,
        (base, base, base, base),
        base,
        false,
    );

    // Benign file that should NOT match
    add_custom_resident(
        &mut b,
        case_dir,
        "clean.txt",
        b"nothing suspicious here",
        (base, base, base, base),
        base,
        true,
    );

    let img = dir.join("yara.img");
    write_readonly(&img, &b.finish());

    let rule1 = dir.join("r1.yar");
    fs::write(
        &rule1,
        r#"
        rule MultiSignalRule : malware test {
            meta:
                description = "ASCII + wide + hex + quantifier"
                severity = "high"
            strings:
                $a = "casemarker" nocase ascii
                $w = "widebeacon" wide nocase
                $h = { 4D 5A ?? 00 4? }
                $k1 = "k_alpha"
                $k2 = "k_beta"
                $k3 = "k_gamma"
            condition:
                ($a and $w and $h) and 2 of ($k*) and not false
        }
        "#,
    )
    .unwrap();

    let rule2 = dir.join("r2.yar");
    fs::write(
        &rule2,
        r#"
        rule DeletedMarker {
            meta:
                author = "dfir"
            strings:
                $s = "SHADOW_TOKEN_99"
            condition:
                any of them
        }
        "#,
    )
    .unwrap();

    let cat = dir.join("cat.sqlite");
    let img_s = img.to_str().unwrap();
    let cat_s = cat.to_str().unwrap();
    let r1_s = rule1.to_str().unwrap();
    let r2_s = rule2.to_str().unwrap();

    // Invalid rule exits 2 cleanly before opening the disk.
    let bad_rule = dir.join("bad.yar");
    fs::write(&bad_rule, "rule Broken { condition: $undef }").unwrap();
    let (code, _, _) = run(&[
        "scan",
        "--source",
        img_s,
        "--rules",
        bad_rule.to_str().unwrap(),
    ]);
    assert_eq!(code, 2);

    // scan --rules --json records yara_matched & yara_hits without dropping non-matches.
    let scan_json = run_json(&[
        "scan",
        "--source",
        img_s,
        "--catalog",
        cat_s,
        "--rules",
        r1_s,
        "--rules",
        r2_s,
        "--json",
    ]);
    assert_eq!(scan_json["yara_matched"], 2, "scan_json={scan_json}");

    // filter --rules --filter flag:YARA_MATCH returns only the 2 hits with yara_matches populated.
    let hits_json = run_json(&[
        "filter",
        "--source",
        img_s,
        "--catalog",
        cat_s,
        "--rules",
        r1_s,
        "--rules",
        r2_s,
        "--filter",
        "flag:YARA_MATCH",
    ]);
    let files = hits_json["files"].as_array().unwrap();
    assert_eq!(files.len(), 2, "files={files:?}");
    let live = files
        .iter()
        .find(|f| f["path"] == "/Case/live_hit.bin")
        .unwrap();
    assert_eq!(live["yara_matches"], serde_json::json!(["MultiSignalRule"]));
    assert!(
        live["flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "YARA_MATCH")
    );
    let del = files
        .iter()
        .find(|f| f["path"] == "/Case/deleted_hit.txt")
        .unwrap();
    assert_eq!(del["kind"], "DELETED");
    assert_eq!(del["yara_matches"], serde_json::json!(["DeletedMarker"]));

    // dump --rules --filter flag:YARA_MATCH extracts only the 2 matched files.
    let out_dir = dir.join("dump_yara");
    let manifest = run_json(&[
        "dump",
        "--source",
        img_s,
        "--catalog",
        cat_s,
        "--target",
        out_dir.to_str().unwrap(),
        "--rules",
        r1_s,
        "--rules",
        r2_s,
        "--filter",
        "flag:YARA_MATCH",
        "--json",
    ]);
    assert_eq!(manifest["files"].as_array().unwrap().len(), 2);

    // Library API check
    let rs = necrofs::api::yara::RuleSet::from_paths(&[rule1, rule2]).unwrap();
    assert_eq!(rs.match_names(&live_hit), vec!["MultiSignalRule"]);
    assert_eq!(rs.match_names(del_hit), vec!["DeletedMarker"]);
}

#[test]
fn universal_carve_raw_image_all_formats_and_extract() {
    let dir = workdir("carve-raw");
    let pdf = sample_pdf();
    let png = sample_png();
    let jpg = sample_jpeg();
    let gif = sample_gif();
    let bmp = sample_bmp();
    let mp4 = sample_mp4();
    let zip = sample_zip("hello.txt", b"zipped-evidence");
    let sz = sample_7z();
    let gz = sample_gzip();
    let zst = sample_zstd();
    let sqlite = sample_sqlite(&dir, "raw.sqlite", "carve-me");
    let elf = sample_elf();
    let pe = sample_pe();
    let hwp = sample_ole2_hwp();

    let expected: Vec<(&str, &Vec<u8>)> = vec![
        ("pdf", &pdf),
        ("png", &png),
        ("jpg", &jpg),
        ("gif", &gif),
        ("bmp", &bmp),
        ("mp4", &mp4),
        ("zip", &zip),
        ("7z", &sz),
        ("gz", &gz),
        ("zst", &zst),
        ("sqlite", &sqlite),
        ("elf", &elf),
        ("pe", &pe),
        ("hwp", &hwp),
    ];

    let mut raw = vec![0u8; 4096];
    for (_, data) in &expected {
        raw.extend_from_slice(data);
        raw.extend(std::iter::repeat_n(0xAA, 512));
    }
    let img = dir.join("raw.img");
    write_readonly(&img, &raw);

    let out_dir = dir.join("carved_out");
    let rep = run_json(&[
        "carve",
        "--source",
        img.to_str().unwrap(),
        "--out",
        out_dir.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(rep["unallocated_only"], false);
    let carved = rep["files"].as_array().unwrap();
    assert_eq!(carved.len(), expected.len(), "carved={carved:?}");

    for (idx, (want_type, want_bytes)) in expected.iter().enumerate() {
        let row = &carved[idx];
        assert_eq!(row["file_type"], *want_type, "row={row}");
        assert_eq!(row["confidence"], "CARVED");
        assert_eq!(row["status"], "UNVERIFIED");
        assert_eq!(
            row["size"].as_u64().unwrap(),
            want_bytes.len() as u64,
            "type={want_type}"
        );
        assert_eq!(
            row["sha256"].as_str().unwrap(),
            sha256(want_bytes),
            "type={want_type}"
        );
        let name = row["output"].as_str().unwrap();
        let disk_bytes = fs::read(out_dir.join(name)).unwrap();
        assert_eq!(
            &disk_bytes, *want_bytes,
            "extracted bytes mismatch for {want_type}"
        );
    }
    assert!(out_dir.join("manifest.json").is_file());
    assert!(out_dir.join("SHA256SUMS").is_file());

    // --types filter and --max-files limit
    let filtered = run_json(&[
        "carve",
        "--source",
        img.to_str().unwrap(),
        "--types",
        "pdf,png,sqlite",
        "--json",
    ]);
    assert_eq!(filtered["files_carved"], 3);

    let capped = run_json(&[
        "carve",
        "--source",
        img.to_str().unwrap(),
        "--max-files",
        "2",
        "--json",
    ]);
    assert_eq!(capped["files_carved"], 2);
    assert_eq!(capped["truncated"], true);

    // --agent mode allowed (strictly read-only)
    let (code, stdout, _) = run(&["--agent", "carve", "--source", img.to_str().unwrap()]);
    assert_eq!(code, 0, "stdout={stdout}");
    assert!(stdout.contains("\"event\":\"result\""));
}

#[test]
fn universal_carve_fat32_and_ntfs_skip_live_allocated_by_default() {
    let dir = workdir("carve-fs");
    let live_png = sample_png();
    let del_pdf = sample_pdf();
    let del_jpg = sample_jpeg();
    let del_zip = sample_zip("doc.txt", b"deleted-zip");
    let del_sqlite = sample_sqlite(&dir, "fat.sqlite", "gone");

    // 1. FAT32 with 1 live PNG + deleted PDF/JPEG/ZIP/SQLite in free space
    let mut f = fat::Fat::new(32);
    let _live_entry = f.file(
        fat::Dir::Root,
        Some("live.png"),
        b"LIVE    PNG",
        &live_png,
        false,
    );
    let e_pdf = f.file(
        fat::Dir::Root,
        Some("gone.pdf"),
        b"GONE    PDF",
        &del_pdf,
        false,
    );
    f.skip(2);
    let e_jpg = f.file(
        fat::Dir::Root,
        Some("gone.jpg"),
        b"GONE    JPG",
        &del_jpg,
        false,
    );
    f.skip(2);
    let e_zip = f.file(
        fat::Dir::Root,
        Some("gone.zip"),
        b"GONE    ZIP",
        &del_zip,
        false,
    );
    f.skip(2);
    let e_sql = f.file(
        fat::Dir::Root,
        Some("gone.db"),
        b"GONE    DB ",
        &del_sqlite,
        false,
    );
    f.delete(&e_pdf);
    f.delete(&e_jpg);
    f.delete(&e_zip);
    f.delete(&e_sql);

    let fat_img = dir.join("fat32.img");
    write_readonly(&fat_img, &f.img);

    let fat_free = run_json(&["carve", "--source", fat_img.to_str().unwrap(), "--json"]);
    assert_eq!(fat_free["unallocated_only"], true, "fat_free={fat_free}");
    assert!(fat_free["allocated_bytes_skipped"].as_u64().unwrap() > 0);
    let free_hashes: Vec<&str> = fat_free["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["sha256"].as_str().unwrap())
        .collect();
    assert!(
        !free_hashes.contains(&sha256(&live_png).as_str()),
        "live PNG must be skipped"
    );
    assert!(free_hashes.contains(&sha256(&del_pdf).as_str()));
    assert!(free_hashes.contains(&sha256(&del_jpg).as_str()));
    assert!(free_hashes.contains(&sha256(&del_zip).as_str()));
    assert!(free_hashes.contains(&sha256(&del_sqlite).as_str()));

    let fat_all = run_json(&[
        "carve",
        "--source",
        fat_img.to_str().unwrap(),
        "--include-allocated",
        "--json",
    ]);
    assert_eq!(fat_all["unallocated_only"], false);
    let all_hashes: Vec<&str> = fat_all["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["sha256"].as_str().unwrap())
        .collect();
    assert!(all_hashes.contains(&sha256(&live_png).as_str()));

    // 2. NTFS with 1 live allocated PDF + 1 deleted PNG sitting in free clusters
    let mut nb = ntfs::NtfsBuilder::new("CARVE");
    let root = nb.add_dir(5, 5, "Files");
    let _ = nb.add_non_resident_file(root, "live.pdf", &del_pdf, 1);
    let free_lcn = nb.alloc_clusters(2);
    nb.write_cluster(free_lcn, &live_png);
    nb.mark_range(free_lcn, 2, false); // unallocated free space holding deleted PNG bytes
    let ntfs_img = dir.join("ntfs.img");
    write_readonly(&ntfs_img, &nb.finish());

    let ntfs_free =
        necrofs::api::carve::carve_image(&ntfs_img, &necrofs::api::carve::CarveOptions::default())
            .unwrap();
    assert!(ntfs_free.unallocated_only);
    assert!(ntfs_free.allocated_bytes_skipped > 0);
    assert!(ntfs_free.files.iter().all(|r| r.sha256 != sha256(&del_pdf)));
    assert!(
        ntfs_free
            .files
            .iter()
            .any(|r| r.sha256 == sha256(&live_png))
    );
}

#[test]
fn offline_html_and_markdown_reports_escape_hostile_input() {
    let dir = workdir("report");
    let base = ntfs::SAMPLE_UNIX_TIME;

    // Plain baseline ("before") image
    let mut before_b = ntfs::NtfsBuilder::new("CASE");
    let b_dir = before_b.add_dir(5, 5, "Docs");
    let plain_txt = vec![b'A'; 2048];
    before_b.add_non_resident_file(b_dir, "budget.txt", &plain_txt, 1);
    let before_img = dir.join("before.img");
    write_readonly(&before_img, &before_b.finish());

    // After image: encrypted replacement (ransomware suspect), timestomped PDF, SQLite deleted row,
    // YARA hit, and hostile filename + metadata containing XSS payloads.
    let mut after_b = ntfs::NtfsBuilder::new("CASE");
    let a_dir = after_b.add_dir(5, 5, "Docs");
    let encrypted: Vec<u8> = (0..2048).map(|i| (i % 256) as u8).collect();
    after_b.add_non_resident_file(a_dir, "budget.txt.locked", &encrypted, 1);

    let stomp_pdf = sample_pdf();
    add_custom_resident(
        &mut after_b,
        a_dir,
        "stomp.pdf",
        &stomp_pdf,
        (base - 3600, base - 3600, base, base),
        base,
        true,
    );

    // Hostile filename containing literal <script>alert(1)</script> (note: valid in synthetic NTFS MFT entry)
    let xss_name = "<script>alert(1)</script>.txt";
    add_custom_resident(
        &mut after_b,
        a_dir,
        xss_name,
        b"marker IOC_REPORT_HIT payload",
        (base, base, base, base),
        base,
        true,
    );

    // SQLite DB with a deleted row containing a hostile <script> payload
    let sqlite_bytes = sample_sqlite(&dir, "browser.sqlite", "<script>alert(2)</script>");
    after_b.add_non_resident_file(a_dir, "history.sqlite", &sqlite_bytes, 1);

    let after_img = dir.join("after.img");
    write_readonly(&after_img, &after_b.finish());

    let rule_path = dir.join("report.yar");
    fs::write(
        &rule_path,
        r#"
        rule ReportIoc {
            meta:
                note = "<script>alert(3)</script>"
            strings:
                $m = "IOC_REPORT_HIT"
            condition:
                $m
        }
        "#,
    )
    .unwrap();

    let html_out = dir.join("case.html");
    let summary = run_json(&[
        "report",
        "--source",
        after_img.to_str().unwrap(),
        "--before",
        before_img.to_str().unwrap(),
        "--out",
        html_out.to_str().unwrap(),
        "--case-number",
        "2026-<script>alert(4)</script>",
        "--examiner",
        "Analyst <b>One</b>",
        "--rules",
        rule_path.to_str().unwrap(),
        "--include-artifacts",
        "--include-check",
        "--include-smart",
        "--json",
    ]);
    assert_eq!(summary["format"], "html");
    assert_eq!(summary["diff_included"], true);
    assert!(summary["ransomware_suspect_count"].as_u64().unwrap() >= 1);
    assert_eq!(summary["check_included"], true);
    assert_eq!(summary["artifacts_included"], true);
    assert!(summary["artifacts_count"].as_u64().unwrap() >= 1);
    assert_eq!(summary["smart_included"], true);
    assert_eq!(summary["yara_match_count"], 1);

    let html = fs::read_to_string(&html_out).unwrap();
    let lower = html.to_ascii_lowercase();
    assert!(
        !lower.contains("<script"),
        "unescaped <script found in HTML!"
    );
    assert!(
        !lower.contains("</script>"),
        "unescaped </script> found in HTML!"
    );
    assert!(
        !lower.contains("http://"),
        "external http:// asset reference found!"
    );
    assert!(
        !lower.contains("https://"),
        "external https:// asset reference found!"
    );
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;.txt"));
    assert!(html.contains("&lt;script&gt;alert(2)&lt;/script&gt;"));
    assert!(html.contains("&lt;script&gt;alert(3)&lt;/script&gt;"));
    assert!(html.contains("&lt;script&gt;alert(4)&lt;/script&gt;"));
    assert!(html.contains("TIMESTOMP_SUSPECT"));
    assert!(html.contains("YARA_MATCH"));
    assert!(html.contains("ReportIoc"));
    assert!(html.contains("SHA256SUMS"));
    assert!(html.contains("Ransomware Suspects"));

    // Markdown output
    let md_out = dir.join("case.md");
    let md_summary = run_json(&[
        "report",
        "--source",
        after_img.to_str().unwrap(),
        "--before",
        before_img.to_str().unwrap(),
        "--out",
        md_out.to_str().unwrap(),
        "--format",
        "markdown",
        "--rules",
        rule_path.to_str().unwrap(),
        "--include-artifacts",
        "--include-check",
        "--json",
    ]);
    assert_eq!(md_summary["format"], "markdown");
    let md = fs::read_to_string(&md_out).unwrap();
    assert!(!md.contains("<script>"));
    assert!(md.contains("## 1. Executive Summary"));
    assert!(md.contains("## 4. Before / After Diff"));
    assert!(md.contains("YARA_MATCH"));
    assert!(md.contains("SHA256SUMS"));

    // --agent mode allowed (strictly read-only)
    let agent_html = dir.join("agent.html");
    let (code, stdout, _) = run(&[
        "--agent",
        "report",
        "--source",
        after_img.to_str().unwrap(),
        "--out",
        agent_html.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "stdout={stdout}");
    assert!(stdout.contains("\"event\":\"result\""));
    assert!(agent_html.is_file());
}
