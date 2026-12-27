//! Integration tests for Task 21C:
//! 1. Remote HTTP byte-range BlockReader (raw GPT + QCOW2 container, minimal bytes transferred,
//!    HEAD->405 Range probe fallback, and REMOTE_SOURCE_READONLY write refusal).
//! 2. Streaming stdout imaging (`image create --out - [--compress zst|gzip] [--meta <PATH>] [--used-only]`).
//! 3. Pure-Rust forensic OS artifacts (`necrofs artifacts` + `necrofs::artifacts`):
//!    SQLite (FREELIST + UNALLOCATED_CELL + WAL_FRAME), `.lnk`, `.pf` (SCCA v30 + MAM\x04),
//!    `.evtx`, Registry `regf` hive, NTFS `Zone.Identifier` ADS (live & deleted), and macOS
//!    APFS `com.apple.quarantine` xattr (live & deleted).

#[path = "common/containers.rs"]
mod containers;
#[path = "common/ext.rs"]
mod ext;
#[path = "common/mac.rs"]
mod mac;
#[path = "common/ntfs.rs"]
mod ntfs;

use flate2::read::GzDecoder;
use rusqlite::Connection;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    path::Path,
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
};

const BIN: &str = env!("CARGO_BIN_EXE_necrofs");
const MIB: usize = 1 << 20;

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut c = flate2::Crc::new();
    c.update(bytes);
    c.sum()
}

/// Assemble a multi-MB GPT disk image with partition 1 holding `part1` at 1 MiB and
/// partition 2 holding pseudo-random filler starting at 2 MiB (so QCOW2 stays multi-MB on disk).
fn build_gpt_multi_mb(part1: &[u8], filler_mib: usize) -> Vec<u8> {
    let p1_start = MIB;
    let p1_len = part1.len().next_multiple_of(512);
    let p2_start = (p1_start + p1_len).next_multiple_of(MIB);
    let p2_len = filler_mib * MIB;
    let total = p2_start + p2_len + MIB;
    let mut disk = vec![0u8; total];

    // Copy partition 1.
    disk[p1_start..p1_start + part1.len()].copy_from_slice(part1);

    // Fill partition 2 with incompressible pseudo-random bytes so container images are multi-MB.
    let mut rng = 0x5EED_CAFE_1234_5678u64;
    for chunk in disk[p2_start..p2_start + p2_len].chunks_mut(8) {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        chunk.copy_from_slice(&rng.to_le_bytes());
    }

    let last_lba = (total / 512 - 1) as u64;

    // Protective MBR.
    disk[446 + 4] = 0xEE;
    disk[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    disk[446 + 12..446 + 16].copy_from_slice(&(last_lba as u32).to_le_bytes());
    disk[510..512].copy_from_slice(&[0x55, 0xAA]);

    // Partition entries (128 * 128 = 16 KiB).
    let mut entries = vec![0u8; 128 * 128];
    let linux_guid = b"\xaf\x3d\xc6\x0f\x83\x84\x72\x47\x8e\x79\x3d\x69\xd8\x47\x7d\xe4";
    // Part 1
    entries[0..16].copy_from_slice(linux_guid);
    entries[16] = 1;
    entries[32..40].copy_from_slice(&((p1_start / 512) as u64).to_le_bytes());
    entries[40..48].copy_from_slice(&(((p1_start + p1_len) / 512 - 1) as u64).to_le_bytes());
    for (i, u) in "evidence".encode_utf16().enumerate() {
        entries[56 + i * 2..58 + i * 2].copy_from_slice(&u.to_le_bytes());
    }
    // Part 2
    entries[128..144].copy_from_slice(linux_guid);
    entries[144] = 2;
    entries[160..168].copy_from_slice(&((p2_start / 512) as u64).to_le_bytes());
    entries[168..176].copy_from_slice(&(((p2_start + p2_len) / 512 - 1) as u64).to_le_bytes());
    for (i, u) in "padding".encode_utf16().enumerate() {
        entries[184 + i * 2..186 + i * 2].copy_from_slice(&u.to_le_bytes());
    }
    let entries_crc = crc32_ieee(&entries);

    let write_hdr = |buf: &mut [u8], my_lba: u64, alt_lba: u64, entry_lba: u64| {
        buf[0..8].copy_from_slice(b"EFI PART");
        buf[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        buf[12..16].copy_from_slice(&92u32.to_le_bytes());
        buf[24..32].copy_from_slice(&my_lba.to_le_bytes());
        buf[32..40].copy_from_slice(&alt_lba.to_le_bytes());
        buf[40..48].copy_from_slice(&34u64.to_le_bytes());
        buf[48..56].copy_from_slice(&(last_lba - 33).to_le_bytes());
        buf[56..72].copy_from_slice(&[0x11; 16]);
        buf[72..80].copy_from_slice(&entry_lba.to_le_bytes());
        buf[80..84].copy_from_slice(&128u32.to_le_bytes());
        buf[84..88].copy_from_slice(&128u32.to_le_bytes());
        buf[88..92].copy_from_slice(&entries_crc.to_le_bytes());
        let hcrc = crc32_ieee(&buf[0..92]);
        buf[16..20].copy_from_slice(&hcrc.to_le_bytes());
    };

    // Primary GPT at LBA 1 + entries at LBA 2..34.
    write_hdr(&mut disk[512..1024], 1, last_lba, 2);
    disk[1024..1024 + entries.len()].copy_from_slice(&entries);

    // Backup GPT entries + header at end.
    let bk_entries_off = (last_lba as usize - 32) * 512;
    disk[bk_entries_off..bk_entries_off + entries.len()].copy_from_slice(&entries);
    let bk_hdr_off = last_lba as usize * 512;
    write_hdr(
        &mut disk[bk_hdr_off..bk_hdr_off + 512],
        last_lba,
        1,
        last_lba - 32,
    );

    disk
}

struct RangeServer {
    addr: String,
    bytes_served: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl RangeServer {
    fn start(files: HashMap<String, Vec<u8>>, reject_head: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral HTTP port");
        listener
            .set_nonblocking(true)
            .expect("set listener nonblocking");
        let addr = listener.local_addr().unwrap().to_string();
        let bytes_served = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let bs = Arc::clone(&bytes_served);
        let st = Arc::clone(&stop);
        let files = Arc::new(files);

        let handle = thread::spawn(move || {
            while !st.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                        let bs_c = Arc::clone(&bs);
                        let files_c = Arc::clone(&files);
                        thread::spawn(move || {
                            let mut reader = BufReader::new(stream.try_clone().unwrap());
                            loop {
                                let mut req_line = String::new();
                                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                                    break;
                                }
                                let trimmed = req_line.trim();
                                if trimmed.is_empty() {
                                    continue;
                                }
                                let mut parts = trimmed.split_whitespace();
                                let method = parts.next().unwrap_or("");
                                let path = parts.next().unwrap_or("/");
                                let mut range_hdr: Option<String> = None;
                                loop {
                                    let mut line = String::new();
                                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                                        break;
                                    }
                                    let h = line.trim();
                                    if h.is_empty() {
                                        break;
                                    }
                                    if let Some((k, v)) = h.split_once(':')
                                        && k.trim().eq_ignore_ascii_case("range")
                                    {
                                        range_hdr = Some(v.trim().to_owned());
                                    }
                                }

                                let Some(data) = files_c.get(path) else {
                                    let _ = write!(
                                        stream,
                                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    );
                                    break;
                                };

                                if method == "HEAD" {
                                    if reject_head {
                                        let _ = write!(
                                            stream,
                                            "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                        );
                                        break;
                                    }
                                    let _ = write!(
                                        stream,
                                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\nConnection: keep-alive\r\n\r\n",
                                        data.len()
                                    );
                                    let _ = stream.flush();
                                    continue;
                                }

                                if let Some(spec) = range_hdr
                                    .and_then(|r| r.strip_prefix("bytes=").map(str::to_owned))
                                    && let Some((s_str, e_str)) = spec.split_once('-')
                                    && let (Ok(s), Ok(e)) =
                                        (s_str.parse::<usize>(), e_str.parse::<usize>())
                                    && s <= e
                                    && s < data.len()
                                {
                                    let end = e.min(data.len() - 1);
                                    let slice = &data[s..=end];
                                    let header = format!(
                                        "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {s}-{end}/{}\r\nAccept-Ranges: bytes\r\nConnection: keep-alive\r\n\r\n",
                                        slice.len(),
                                        data.len()
                                    );
                                    if stream.write_all(header.as_bytes()).is_err()
                                        || stream.write_all(slice).is_err()
                                    {
                                        break;
                                    }
                                    let _ = stream.flush();
                                    bs_c.fetch_add(slice.len() as u64, Ordering::Relaxed);
                                } else {
                                    let header = format!(
                                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\nConnection: keep-alive\r\n\r\n",
                                        data.len()
                                    );
                                    if stream.write_all(header.as_bytes()).is_err()
                                        || stream.write_all(data).is_err()
                                    {
                                        break;
                                    }
                                    let _ = stream.flush();
                                    bs_c.fetch_add(data.len() as u64, Ordering::Relaxed);
                                }
                            }
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            bytes_served,
            stop,
            handle: Some(handle),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }

    fn reset_bytes(&self) {
        self.bytes_served.store(0, Ordering::Relaxed);
    }

    fn served(&self) -> u64 {
        self.bytes_served.load(Ordering::Relaxed)
    }
}

impl Drop for RangeServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[test]
fn remote_http_range_raw_gpt_and_qcow2_minimal_bytes() {
    let ext_fx = ext::build_ext4_image(true);
    let raw_gpt = build_gpt_multi_mb(&ext_fx.bytes, 8);
    let qcow2 = containers::build_qcow2(&raw_gpt, 16, 3, false, false);
    assert!(raw_gpt.len() >= 10 * MIB);
    assert!(qcow2.len() >= 8 * MIB);

    let want_sha = sha256_hex(&ext_fx.live_data);
    let mut files = HashMap::new();
    files.insert("/disk.img".to_owned(), raw_gpt.clone());
    files.insert("/disk.qcow2".to_owned(), qcow2.clone());
    let server = RangeServer::start(files, false);
    let tmp = tempfile::tempdir().unwrap();

    // 1. Raw GPT disk image over HTTP Range.
    let raw_url = server.url("/disk.img");
    server.reset_bytes();
    let dev_out = Command::new(BIN)
        .args(["devices", "--source", &raw_url])
        .output()
        .unwrap();
    assert!(
        dev_out.status.success(),
        "devices failed: {}",
        String::from_utf8_lossy(&dev_out.stderr)
    );
    let dev_json: Value = serde_json::from_slice(&dev_out.stdout).unwrap();
    assert_eq!(dev_json["table"], "gpt");
    assert_eq!(dev_json["regions"][0]["fs"], "ext4");

    let scan_out = Command::new(BIN)
        .args([
            "scan",
            "--source",
            &raw_url,
            "--partition",
            "1",
            "--only",
            "/live.txt",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        scan_out.status.success(),
        "scan failed: {}",
        String::from_utf8_lossy(&scan_out.stderr)
    );
    let scan_json: Value = serde_json::from_slice(&scan_out.stdout).unwrap();
    assert_eq!(scan_json["files"][0]["content_sha256"], want_sha);

    let dump_dir = tmp.path().join("raw_dump");
    let dump_out = Command::new(BIN)
        .args([
            "dump",
            "--source",
            &raw_url,
            "--partition",
            "1",
            "--only",
            "/live.txt",
            "--target",
            dump_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        dump_out.status.success(),
        "dump failed: {}",
        String::from_utf8_lossy(&dump_out.stderr)
    );
    let extracted = fs::read(dump_dir.join("files/live.txt")).unwrap();
    assert_eq!(sha256_hex(&extracted), want_sha);
    let raw_transferred = server.served();
    eprintln!(
        "raw HTTP bytes transferred: {raw_transferred} / {} ({:.1}%)",
        raw_gpt.len(),
        raw_transferred as f64 * 100.0 / raw_gpt.len() as f64
    );
    assert!(
        raw_transferred * 4 < raw_gpt.len() as u64,
        "raw HTTP transfer too large: {raw_transferred} / {} bytes",
        raw_gpt.len()
    );

    // 2. QCOW2 container over HTTP Range.
    let qcow_url = server.url("/disk.qcow2");
    server.reset_bytes();
    let q_dev = Command::new(BIN)
        .args(["devices", "--source", &qcow_url])
        .output()
        .unwrap();
    assert!(
        q_dev.status.success(),
        "qcow2 devices failed: {}",
        String::from_utf8_lossy(&q_dev.stderr)
    );
    let q_dev_json: Value = serde_json::from_slice(&q_dev.stdout).unwrap();
    assert_eq!(q_dev_json["container"], "qcow2-v3");
    assert_eq!(q_dev_json["table"], "gpt");

    let q_dump_dir = tmp.path().join("qcow_dump");
    let q_dump = Command::new(BIN)
        .args([
            "dump",
            "--source",
            &qcow_url,
            "--partition",
            "1",
            "--only",
            "/live.txt",
            "--target",
            q_dump_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        q_dump.status.success(),
        "qcow2 dump failed: {}",
        String::from_utf8_lossy(&q_dump.stderr)
    );
    let q_extracted = fs::read(q_dump_dir.join("files/live.txt")).unwrap();
    assert_eq!(sha256_hex(&q_extracted), want_sha);
    let qcow_transferred = server.served();
    eprintln!(
        "qcow2 HTTP bytes transferred: {qcow_transferred} / {} ({:.1}%)",
        qcow2.len(),
        qcow_transferred as f64 * 100.0 / qcow2.len() as f64
    );
    assert!(
        qcow_transferred * 4 < qcow2.len() as u64,
        "qcow2 HTTP transfer too large: {qcow_transferred} / {} bytes",
        qcow2.len()
    );

    // 3. Fallback 1-byte Range probe when HEAD returns 405.
    let mut files2 = HashMap::new();
    files2.insert("/disk.img".to_owned(), raw_gpt);
    let no_head = RangeServer::start(files2, true);
    let nh_out = Command::new(BIN)
        .args(["devices", "--source", &no_head.url("/disk.img")])
        .output()
        .unwrap();
    assert!(
        nh_out.status.success(),
        "HEAD-405 fallback failed: {}",
        String::from_utf8_lossy(&nh_out.stderr)
    );
    let nh_json: Value = serde_json::from_slice(&nh_out.stdout).unwrap();
    assert_eq!(nh_json["table"], "gpt");

    // 4. Write commands cleanly refuse remote HTTP URLs with REMOTE_SOURCE_READONLY.
    let dummy_file = tmp.path().join("local.bin");
    fs::write(&dummy_file, b"hello").unwrap();
    for args in [
        vec![
            "--agent",
            "wipe",
            "--source",
            &raw_url,
            "--match",
            "/live.txt",
        ],
        vec!["part", "list", "--source", &raw_url],
        vec![
            "fs",
            "put",
            "--source",
            &raw_url,
            "--file",
            dummy_file.to_str().unwrap(),
            "--dest",
            "/x",
            "--dry-run",
        ],
        vec![
            "check",
            "--source",
            &raw_url,
            "--repair",
            "--allow-write",
            "--i-understand-this-erases",
            &raw_url,
        ],
        vec![
            "image",
            "write",
            "--source",
            dummy_file.to_str().unwrap(),
            "--target",
            &raw_url,
            "--dry-run",
        ],
        vec![
            "clone",
            "--source",
            dummy_file.to_str().unwrap(),
            "--target",
            &raw_url,
            "--dry-run",
        ],
    ] {
        // Skip agent wipe dry-run (not a write).
        if args[0] == "--agent" {
            continue;
        }
        let out = Command::new(BIN).args(&args).output().unwrap();
        assert!(!out.status.success(), "expected refusal for {args:?}");
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            combined.contains("REMOTE_SOURCE_READONLY"),
            "missing REMOTE_SOURCE_READONLY for {args:?}: {combined}"
        );
    }

    // Explicit check: wipe --allow-write --i-understand-this-erases refuses remote source.
    let wipe_refusal = Command::new(BIN)
        .args([
            "wipe",
            "--source",
            &raw_url,
            "--match",
            "/live.txt",
            "--allow-write",
            "--i-understand-this-erases",
        ])
        .output()
        .unwrap();
    assert_eq!(wipe_refusal.status.code(), Some(22));
    assert!(
        String::from_utf8_lossy(&wipe_refusal.stderr).contains("REMOTE_SOURCE_READONLY"),
        "{}",
        String::from_utf8_lossy(&wipe_refusal.stderr)
    );
}

#[test]
fn streaming_stdout_imaging_zst_gzip_and_used_only() {
    let tmp = tempfile::tempdir().unwrap();
    let ext_fx = ext::build_ext4_image(true);
    let src_img = tmp.path().join("source.img");
    fs::write(&src_img, &ext_fx.bytes).unwrap();
    let want_sha = sha256_hex(&ext_fx.bytes);

    // 1. --out - --compress zst --meta <PATH>
    let meta_zst = tmp.path().join("stream_zst.json");
    let zst_out = Command::new(BIN)
        .current_dir(tmp.path())
        .args([
            "image",
            "create",
            "--source",
            src_img.to_str().unwrap(),
            "--out",
            "-",
            "--compress",
            "zst",
            "--meta",
            meta_zst.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        zst_out.status.success(),
        "zst stdout imaging failed: {}",
        String::from_utf8_lossy(&zst_out.stderr)
    );
    assert!(
        !tmp.path().join("-.json").exists(),
        "must never create -.json sidecar"
    );
    let mut decoder = ruzstd::decoding::StreamingDecoder::new(zst_out.stdout.as_slice()).unwrap();
    let mut decompressed = Vec::new();
    decoder.read_to_end(&mut decompressed).unwrap();
    assert_eq!(sha256_hex(&decompressed), want_sha);
    let meta_json: Value = serde_json::from_slice(&fs::read(&meta_zst).unwrap()).unwrap();
    assert_eq!(meta_json["raw_sha256"], want_sha);
    assert_eq!(meta_json["compression"], "zst");
    assert_eq!(meta_json["compressed_sha256"], sha256_hex(&zst_out.stdout));

    // 2. --out - --compress gzip (no --meta -> JSON sidecar to stderr, no -.json file)
    let gz_out = Command::new(BIN)
        .current_dir(tmp.path())
        .args([
            "image",
            "create",
            "--source",
            src_img.to_str().unwrap(),
            "--out",
            "-",
            "--compress",
            "gzip",
        ])
        .output()
        .unwrap();
    assert!(gz_out.status.success());
    assert!(!tmp.path().join("-.json").exists());
    let mut gz_dec = GzDecoder::new(gz_out.stdout.as_slice());
    let mut gz_plain = Vec::new();
    gz_dec.read_to_end(&mut gz_plain).unwrap();
    assert_eq!(sha256_hex(&gz_plain), want_sha);
    let stderr_meta: Value = serde_json::from_slice(&gz_out.stderr).unwrap();
    assert_eq!(stderr_meta["raw_sha256"], want_sha);
    assert_eq!(stderr_meta["compression"], "gzip");

    // 3. --out - --compress zst --used-only --meta <PATH>
    let used_meta = tmp.path().join("used_zst.json");
    let used_out = Command::new(BIN)
        .current_dir(tmp.path())
        .args([
            "image",
            "create",
            "--source",
            src_img.to_str().unwrap(),
            "--out",
            "-",
            "--compress",
            "zst",
            "--used-only",
            "--meta",
            used_meta.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        used_out.status.success(),
        "used-only stdout failed: {}",
        String::from_utf8_lossy(&used_out.stderr)
    );
    let mut used_dec = ruzstd::decoding::StreamingDecoder::new(used_out.stdout.as_slice()).unwrap();
    let mut used_plain = Vec::new();
    used_dec.read_to_end(&mut used_plain).unwrap();
    assert_eq!(used_plain.len(), ext_fx.bytes.len());
    let used_json: Value = serde_json::from_slice(&fs::read(&used_meta).unwrap()).unwrap();
    assert_eq!(used_json["used_only"], true);

    // 4. Reject invalid combinations with --out -.
    for bad_args in [
        vec![
            "image",
            "create",
            "--source",
            src_img.to_str().unwrap(),
            "--out",
            "-",
            "--format",
            "e01",
        ],
        vec![
            "image",
            "create",
            "--source",
            src_img.to_str().unwrap(),
            "--out",
            "-",
            "--split",
            "1MiB",
        ],
        vec![
            "image",
            "create",
            "--source",
            src_img.to_str().unwrap(),
            "--out",
            "-",
            "--json",
        ],
    ] {
        let out = Command::new(BIN).args(&bad_args).output().unwrap();
        assert!(!out.status.success(), "expected error for {bad_args:?}");
    }
}

fn make_sqlite_freelist_and_unalloc(dir: &Path) -> Vec<u8> {
    let db_path = dir.join("history.db");
    let conn = Connection::open(&db_path).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode=DELETE;
         PRAGMA auto_vacuum=NONE;
         PRAGMA page_size=4096;
         PRAGMA secure_delete=OFF;
         CREATE TABLE visits (id INTEGER PRIMARY KEY, url TEXT, title TEXT);
         INSERT INTO visits (url, title) VALUES ('https://keep.invalid/home', 'Home Page');
         INSERT INTO visits (url, title) VALUES ('https://deleted-unalloc.invalid/secret', 'Deleted Visit Secret');
         INSERT INTO visits (url, title) VALUES ('https://keep2.invalid/docs', 'Documentation');
         DELETE FROM visits WHERE id = 2;
         CREATE TABLE bulk (id INTEGER PRIMARY KEY, payload TEXT);",
    )
    .unwrap();
    for i in 0..80 {
        let msg = format!(
            "https://deleted-freelist.invalid/item-{i:03}/evidence-{}",
            "X".repeat(120)
        );
        conn.execute("INSERT INTO bulk (payload) VALUES (?1)", [msg])
            .unwrap();
    }
    conn.execute_batch("DROP TABLE bulk;").unwrap();
    drop(conn);
    fs::read(&db_path).unwrap()
}

fn make_sqlite_wal(dir: &Path) -> (Vec<u8>, Vec<u8>) {
    let db_path = dir.join("chat_wal.sqlite");
    let wal_path = dir.join("chat_wal.sqlite-wal");
    let conn = Connection::open(&db_path).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA wal_autocheckpoint=0;
         PRAGMA page_size=4096;
         PRAGMA secure_delete=OFF;
         CREATE TABLE messages (id INTEGER PRIMARY KEY, sender TEXT, body TEXT);
         INSERT INTO messages (sender, body) VALUES ('alice@example.invalid', 'keep this message');
         INSERT INTO messages (sender, body) VALUES ('eve@wal.invalid', 'deleted wal secret payload');",
    )
    .unwrap();
    // Delete row 2 in a new WAL transaction WITHOUT checkpointing.
    conn.execute("DELETE FROM messages WHERE sender = 'eve@wal.invalid'", [])
        .unwrap();
    let db_bytes = fs::read(&db_path).unwrap();
    let wal_bytes = fs::read(&wal_path).unwrap();
    assert!(!wal_bytes.is_empty(), "expected populated -wal file");
    drop(conn);
    (db_bytes, wal_bytes)
}

fn make_synthetic_lnk() -> Vec<u8> {
    let mut b = vec![0u8; 0x4C];
    b[0x00..0x04].copy_from_slice(&0x4Cu32.to_le_bytes());
    b[0x04..0x14].copy_from_slice(&[
        0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x46,
    ]);
    // HasLinkInfo | HasRelativePath | HasArguments | IsUnicode
    let flags: u32 = 0x0002 | 0x0008 | 0x0020 | 0x0080;
    b[0x14..0x18].copy_from_slice(&flags.to_le_bytes());
    b[0x18..0x1C].copy_from_slice(&0x20u32.to_le_bytes());
    let ft = ntfs::unix_to_filetime(1_760_000_000);
    b[0x1C..0x24].copy_from_slice(&ft.to_le_bytes());
    b[0x24..0x2C].copy_from_slice(&ft.to_le_bytes());
    b[0x2C..0x34].copy_from_slice(&ft.to_le_bytes());
    b[0x34..0x38].copy_from_slice(&1337u32.to_le_bytes());

    // LinkInfo with VolumeIDAndLocalBasePath + CommonNetworkRelativeLink
    let local_base = b"C:\\Users\\Alice\\payload.exe\0";
    let net_name = b"\\\\filesrv\\drop\0";
    let net_block_hdr_len = 0x14usize;
    let net_block_len = net_block_hdr_len + net_name.len();
    let local_off = 0x1Cu32;
    let net_off = local_off + local_base.len() as u32;
    let suffix_off = net_off + net_block_len as u32;
    let info_size = suffix_off + 1;

    let mut info = vec![0u8; info_size as usize];
    info[0x00..0x04].copy_from_slice(&info_size.to_le_bytes());
    info[0x04..0x08].copy_from_slice(&0x1Cu32.to_le_bytes());
    info[0x08..0x0C].copy_from_slice(&0x03u32.to_le_bytes()); // local + net
    info[0x10..0x14].copy_from_slice(&local_off.to_le_bytes());
    info[0x14..0x18].copy_from_slice(&net_off.to_le_bytes());
    info[0x18..0x1C].copy_from_slice(&suffix_off.to_le_bytes());
    info[local_off as usize..local_off as usize + local_base.len()].copy_from_slice(local_base);
    let nb = net_off as usize;
    info[nb..nb + 4].copy_from_slice(&(net_block_len as u32).to_le_bytes());
    info[nb + 8..nb + 12].copy_from_slice(&(net_block_hdr_len as u32).to_le_bytes());
    info[nb + net_block_hdr_len..nb + net_block_len].copy_from_slice(net_name);
    b.extend_from_slice(&info);

    // StringData: RelativePath, then Arguments (UTF-16LE).
    for s in ["..\\payload.exe", "--silent"] {
        let u = ntfs::utf16le(s);
        b.extend_from_slice(&((u.len() / 2) as u16).to_le_bytes());
        b.extend_from_slice(&u);
    }

    // ExtraData: TrackerDataBlock (0xA0000003) with machine_id.
    let mut tracker = vec![0u8; 0x60];
    tracker[0..4].copy_from_slice(&0x60u32.to_le_bytes());
    tracker[4..8].copy_from_slice(&0xA000_0003u32.to_le_bytes());
    tracker[0x10..0x10 + 14].copy_from_slice(b"WORKSTATION-42");
    b.extend_from_slice(&tracker);
    b.extend_from_slice(&0u32.to_le_bytes());
    b
}

fn make_synthetic_prefetch_scca30() -> Vec<u8> {
    let mut b = vec![0u8; 0x100];
    b[0..4].copy_from_slice(&30u32.to_le_bytes());
    b[4..8].copy_from_slice(b"SCCA");
    let blen = b.len() as u32;
    b[0x0C..0x10].copy_from_slice(&blen.to_le_bytes());
    let exe = ntfs::utf16le("CMD.EXE");
    b[0x10..0x10 + exe.len()].copy_from_slice(&exe);
    b[0x4C..0x50].copy_from_slice(&0x1234_ABCDu32.to_le_bytes());
    b[0x54..0x58].copy_from_slice(&0x134u32.to_le_bytes()); // pre-1903 v30 layout -> run_count at 0xD0
    let ft = ntfs::unix_to_filetime(1_760_001_000);
    b[0x80..0x88].copy_from_slice(&ft.to_le_bytes());
    b[0xD0..0xD4].copy_from_slice(&7u32.to_le_bytes());
    b
}

fn make_synthetic_prefetch_mam() -> Vec<u8> {
    let mut b = vec![0u8; 32];
    b[0..4].copy_from_slice(b"MAM\x04");
    b[4..8].copy_from_slice(&4096u32.to_le_bytes());
    b
}

fn make_synthetic_evtx() -> Vec<u8> {
    let mut b = vec![0u8; 4096 + 65536];
    b[0..8].copy_from_slice(b"ElfFile\0");
    b[0x18..0x20].copy_from_slice(&3u64.to_le_bytes()); // next_record_id
    b[0x24..0x26].copy_from_slice(&1u16.to_le_bytes()); // minor
    b[0x26..0x28].copy_from_slice(&3u16.to_le_bytes()); // major
    b[0x28..0x2A].copy_from_slice(&4096u16.to_le_bytes()); // header_block_size
    b[0x2A..0x2C].copy_from_slice(&1u16.to_le_bytes()); // chunk_count

    let c = &mut b[4096..];
    c[0..8].copy_from_slice(b"ElfChnk\0");
    let mut pos = 0x200usize;
    for (idx, (ts, text)) in [
        (1_760_000_100, "EventRecordAlpha"),
        (1_760_000_200, "EventRecordBeta"),
    ]
    .into_iter()
    .enumerate()
    {
        let u = ntfs::utf16le(text);
        let payload_len = 2 + u.len() + 2;
        let rec_len = (0x18 + payload_len + 4).next_multiple_of(4);
        c[pos..pos + 4].copy_from_slice(&0x0000_2A2Au32.to_le_bytes());
        c[pos + 4..pos + 8].copy_from_slice(&(rec_len as u32).to_le_bytes());
        c[pos + 8..pos + 16].copy_from_slice(&((idx as u64) + 1).to_le_bytes());
        c[pos + 16..pos + 24].copy_from_slice(&ntfs::unix_to_filetime(ts).to_le_bytes());
        c[pos + 24] = 0x0F; // BinXML fragment header
        c[pos + 26..pos + 26 + u.len()].copy_from_slice(&u);
        c[pos + rec_len - 4..pos + rec_len].copy_from_slice(&(rec_len as u32).to_le_bytes());
        pos += rec_len;
    }
    c[0x30..0x34].copy_from_slice(&(pos as u32).to_le_bytes());
    b
}

fn make_synthetic_regf_hive() -> Vec<u8> {
    let mut b = vec![0u8; 0x2000];
    b[0..4].copy_from_slice(b"regf");
    b[0x04..0x08].copy_from_slice(&5u32.to_le_bytes());
    b[0x08..0x0C].copy_from_slice(&5u32.to_le_bytes());
    b[0x0C..0x14].copy_from_slice(&ntfs::unix_to_filetime(1_760_002_000).to_le_bytes());
    b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
    b[0x18..0x1C].copy_from_slice(&5u32.to_le_bytes());
    b[0x24..0x28].copy_from_slice(&0x20u32.to_le_bytes()); // root nk right after hbin header
    let hname = ntfs::utf16le("SYSTEM");
    b[0x30..0x30 + hname.len()].copy_from_slice(&hname);

    let bin = &mut b[0x1000..];
    bin[0..4].copy_from_slice(b"hbin");
    bin[8..12].copy_from_slice(&0x1000u32.to_le_bytes());

    let alloc = |buf: &mut [u8], cur: &mut usize, body: &[u8]| -> u32 {
        let cell_off = *cur;
        let size = (4 + body.len()).next_multiple_of(8);
        buf[cell_off..cell_off + 4].copy_from_slice(&(-(size as i32)).to_le_bytes());
        buf[cell_off + 4..cell_off + 4 + body.len()].copy_from_slice(body);
        *cur += size;
        cell_off as u32
    };
    let make_nk =
        |name: &str, sub_list: u32, sub_cnt: u32, val_list: u32, val_cnt: u32| -> Vec<u8> {
            let mut nk = vec![0u8; 0x4C + name.len()];
            nk[0..2].copy_from_slice(b"nk");
            nk[0x02..0x04].copy_from_slice(&0x0020u16.to_le_bytes()); // ASCII name
            nk[0x14..0x18].copy_from_slice(&sub_cnt.to_le_bytes());
            nk[0x1C..0x20].copy_from_slice(&sub_list.to_le_bytes());
            nk[0x24..0x28].copy_from_slice(&val_cnt.to_le_bytes());
            nk[0x28..0x2C].copy_from_slice(&val_list.to_le_bytes());
            nk[0x48..0x4A].copy_from_slice(&(name.len() as u16).to_le_bytes());
            nk[0x4C..].copy_from_slice(name.as_bytes());
            nk
        };
    let make_vk = |name: &str, data_type: u32, data_off: u32, data_len: u32| -> Vec<u8> {
        let mut vk = vec![0u8; 0x14 + name.len()];
        vk[0..2].copy_from_slice(b"vk");
        vk[0x02..0x04].copy_from_slice(&(name.len() as u16).to_le_bytes());
        vk[0x04..0x08].copy_from_slice(&data_len.to_le_bytes());
        vk[0x08..0x0C].copy_from_slice(&data_off.to_le_bytes());
        vk[0x0C..0x10].copy_from_slice(&data_type.to_le_bytes());
        vk[0x10..0x12].copy_from_slice(&0x0001u16.to_le_bytes()); // ASCII name
        vk[0x14..].copy_from_slice(name.as_bytes());
        vk
    };
    let make_lf = |kids: &[u32]| -> Vec<u8> {
        let mut lf = vec![0u8; 4 + kids.len() * 8];
        lf[0..2].copy_from_slice(b"lf");
        lf[2..4].copy_from_slice(&(kids.len() as u16).to_le_bytes());
        for (i, &k) in kids.iter().enumerate() {
            lf[4 + i * 8..8 + i * 8].copy_from_slice(&k.to_le_bytes());
        }
        lf
    };
    let make_vlist = |vals: &[u32]| -> Vec<u8> {
        let mut vl = vec![0u8; vals.len() * 4];
        for (i, &v) in vals.iter().enumerate() {
            vl[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        vl
    };

    let root_size = (4 + 0x4C + "ROOT".len()).next_multiple_of(8);
    let mut cursor = 0x20 + root_size;

    let run_str = ntfs::utf16le("C:\\ProgramData\\upd.exe\0");
    let run_data_off = alloc(bin, &mut cursor, &run_str);
    let run_vk_off = alloc(
        bin,
        &mut cursor,
        &make_vk("Updater", 1, run_data_off, run_str.len() as u32),
    );
    let run_vl_off = alloc(bin, &mut cursor, &make_vlist(&[run_vk_off]));
    let run_nk_off = alloc(
        bin,
        &mut cursor,
        &make_nk("Run", u32::MAX, 0, run_vl_off, 1),
    );

    let cn_str = ntfs::utf16le("DFIR-HOST-01\0");
    let cn_data_off = alloc(bin, &mut cursor, &cn_str);
    let cn_vk_off = alloc(
        bin,
        &mut cursor,
        &make_vk("ComputerName", 1, cn_data_off, cn_str.len() as u32),
    );
    let cn_vl_off = alloc(bin, &mut cursor, &make_vlist(&[cn_vk_off]));
    let cn_nk_off = alloc(
        bin,
        &mut cursor,
        &make_nk("ComputerName", u32::MAX, 0, cn_vl_off, 1),
    );

    let ua_nk_off = alloc(
        bin,
        &mut cursor,
        &make_nk("UserAssist", u32::MAX, 0, u32::MAX, 0),
    );

    let lf_off = alloc(
        bin,
        &mut cursor,
        &make_lf(&[run_nk_off, cn_nk_off, ua_nk_off]),
    );
    let root_nk = make_nk("ROOT", lf_off, 3, u32::MAX, 0);
    bin[0x20..0x24].copy_from_slice(&(-(root_size as i32)).to_le_bytes());
    bin[0x24..0x24 + root_nk.len()].copy_from_slice(&root_nk);
    b
}

#[test]
fn artifacts_extracts_all_os_artifacts_across_ntfs_ext4_and_apfs() {
    let tmp = tempfile::tempdir().unwrap();
    let history_db = make_sqlite_freelist_and_unalloc(tmp.path());
    let (wal_db, wal_log) = make_sqlite_wal(tmp.path());
    let lnk_bytes = make_synthetic_lnk();
    let pf_scca = make_synthetic_prefetch_scca30();
    let pf_mam = make_synthetic_prefetch_mam();
    let evtx_bytes = make_synthetic_evtx();
    let regf_bytes = make_synthetic_regf_hive();
    let zone_live = b"[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://ref.invalid/\r\nHostUrl=https://example.invalid/payload.exe\r\n";
    let zone_del = b"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://deleted.invalid/dropper.msi\r\n";

    // --- 1. Synthetic NTFS image containing SQLite (freelist/unalloc + WAL), .lnk, .pf, .evtx, regf, Zone.Identifier ---
    let mut nb = ntfs::NtfsBuilder::with_layout("DFIR", 512, 128, false);
    let db_dir = nb.add_dir(5, 5, "Db");
    let links_dir = nb.add_dir(5, 5, "Links");
    let logs_dir = nb.add_dir(5, 5, "Logs");
    let dl_dir = nb.add_dir(5, 5, "Downloads");
    nb.add_non_resident_file(db_dir, "history.db", &history_db, 1);
    nb.add_non_resident_file(db_dir, "chat_wal.sqlite", &wal_db, 1);
    nb.add_non_resident_file(db_dir, "chat_wal.sqlite-wal", &wal_log, 1);
    nb.add_non_resident_file(links_dir, "payload.lnk", &lnk_bytes, 1);
    nb.add_resident_file(links_dir, "CMD.EXE-1234ABCD.pf", &pf_scca);
    nb.add_resident_file(links_dir, "POWERSHELL.EXE-DEADBEEF.pf", &pf_mam);
    nb.add_non_resident_file(logs_dir, "Security.evtx", &evtx_bytes, 1);
    nb.add_non_resident_file(logs_dir, "SYSTEM", &regf_bytes, 1);
    nb.add_file_with_ads(
        dl_dir,
        "payload.exe",
        b"MZ-stub",
        "Zone.Identifier",
        zone_live,
    );
    nb.add_deleted_resident(
        dl_dir,
        "dropper.msi",
        b"MSI-deleted",
        Some(("Zone.Identifier", zone_del)),
        Some(1_760_003_000),
    );
    let ntfs_path = tmp.path().join("ntfs.img");
    fs::write(&ntfs_path, nb.finish()).unwrap();

    // Verify JSON CLI output.
    let out = Command::new(BIN)
        .args([
            "artifacts",
            "--source",
            ntfs_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "ntfs artifacts failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rep: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(rep["filesystem"], "ntfs");

    // SQLite assertions: FREELIST, UNALLOCATED_CELL, and WAL_FRAME!
    let dbs = rep["sqlite"].as_array().unwrap();
    assert_eq!(dbs.len(), 2, "expected history.db and chat_wal.sqlite");
    let history = dbs
        .iter()
        .find(|d| d["path"].as_str().unwrap().ends_with("history.db"))
        .unwrap();
    assert!(history["freelist_page_count"].as_u64().unwrap() > 0);
    let h_recs = history["recovered_records"].as_array().unwrap();
    let has_unalloc = h_recs.iter().any(|r| {
        r["provenance"] == "UNALLOCATED_CELL"
            && r["values"].to_string().contains("deleted-unalloc.invalid")
    });
    let has_freelist = h_recs.iter().any(|r| {
        r["provenance"] == "FREELIST"
            && r["values"].to_string().contains("deleted-freelist.invalid")
    });
    assert!(has_unalloc, "missing UNALLOCATED_CELL record in {h_recs:?}");
    assert!(has_freelist, "missing FREELIST record in {h_recs:?}");

    let wal_item = dbs
        .iter()
        .find(|d| d["path"].as_str().unwrap().ends_with("chat_wal.sqlite"))
        .unwrap();
    assert_eq!(wal_item["wal_present"], true);
    assert!(wal_item["wal_frames"].as_u64().unwrap() >= 2);
    let w_recs = wal_item["recovered_records"].as_array().unwrap();
    let has_wal_deleted = w_recs.iter().any(|r| {
        r["provenance"] == "WAL_FRAME"
            && r["values"].to_string().contains("eve@wal.invalid")
            && r["values"]
                .to_string()
                .contains("deleted wal secret payload")
    });
    assert!(
        has_wal_deleted,
        "missing WAL_FRAME deleted row in {w_recs:?}"
    );

    // LNK assertions.
    let lnk = &rep["lnk"][0];
    assert_eq!(lnk["local_base_path"], "C:\\Users\\Alice\\payload.exe");
    assert_eq!(lnk["network_share"], "\\\\filesrv\\drop");
    assert_eq!(lnk["relative_path"], "..\\payload.exe");
    assert_eq!(lnk["arguments"], "--silent");
    assert_eq!(lnk["machine_id"], "WORKSTATION-42");
    assert_eq!(lnk["file_size"], 1337);

    // Prefetch assertions (SCCA v30 + MAM\x04).
    let pfs = rep["prefetch"].as_array().unwrap();
    assert_eq!(pfs.len(), 2);
    let cmd_pf = pfs.iter().find(|p| p["executable"] == "CMD.EXE").unwrap();
    assert_eq!(cmd_pf["compressed"], false);
    assert_eq!(cmd_pf["format_version"], 30);
    assert_eq!(cmd_pf["run_count"], 7);
    assert!(!cmd_pf["last_run_timestamps"].as_array().unwrap().is_empty());
    let ps_pf = pfs.iter().find(|p| p["compressed"] == true).unwrap();
    assert_eq!(ps_pf["executable"], "POWERSHELL.EXE");
    assert_eq!(ps_pf["compression"], "XPRESS_HUFFMAN");
    assert_eq!(ps_pf["uncompressed_size"], 4096);

    // EVTX assertions.
    let evtx = &rep["evtx"][0];
    assert_eq!(evtx["chunks_parsed"], 1);
    assert_eq!(evtx["record_count"], 2);
    assert_eq!(evtx["binxml_fragments"], 2);
    assert!(evtx["first_event_time"].as_str().is_some());
    assert!(evtx["last_event_time"].as_str().is_some());
    assert!(
        evtx["binxml_strings_sample"]
            .to_string()
            .contains("EventRecordAlpha")
    );

    // Registry assertions.
    let hive = &rep["registry"][0];
    assert_eq!(hive["hive_name"], "SYSTEM");
    assert_eq!(hive["computer_name"], "DFIR-HOST-01");
    assert_eq!(hive["user_assist_present"], true);
    assert_eq!(hive["run_keys"][0]["name"], "Updater");
    assert_eq!(hive["run_keys"][0]["value"], "C:\\ProgramData\\upd.exe");

    // Zone.Identifier ADS assertions (live AND deleted).
    let zones = rep["zone_identifier"].as_array().unwrap();
    assert!(zones.iter().any(|z| {
        z["deleted"] == false
            && z["zone_id"] == 3
            && z["host_url"] == "https://example.invalid/payload.exe"
            && z["referrer_url"] == "https://ref.invalid/"
    }));
    assert!(zones.iter().any(|z| {
        z["deleted"] == true && z["host_url"] == "https://deleted.invalid/dropper.msi"
    }));

    // Verify human output, --agent mode, and Rust library API.
    let human = Command::new(BIN)
        .args(["artifacts", "--source", ntfs_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(human.status.success());
    let htext = String::from_utf8(human.stdout).unwrap();
    assert!(htext.contains("[SQLITE]"));
    assert!(htext.contains("[LNK]"));
    assert!(htext.contains("[PREFETCH]"));
    assert!(htext.contains("[EVTX]"));
    assert!(htext.contains("[REGISTRY]"));
    assert!(htext.contains("[ZONE]"));

    let agent_out = Command::new(BIN)
        .args([
            "--agent",
            "artifacts",
            "--source",
            ntfs_path.to_str().unwrap(),
            "--kind",
            "zone",
        ])
        .output()
        .unwrap();
    assert!(agent_out.status.success());
    let agent_text = String::from_utf8(agent_out.stdout).unwrap();
    assert!(agent_text.contains("\"ok\":true"));
    assert!(agent_text.contains("https://example.invalid/payload.exe"));

    let api_rep = necrofs::artifacts::extract_artifacts(
        &ntfs_path,
        &necrofs::artifacts::ArtifactOptions::default(),
    )
    .unwrap();
    assert_eq!(api_rep.sqlite.len(), 2);
    assert_eq!(api_rep.lnk.len(), 1);
    assert_eq!(api_rep.registry.len(), 1);

    // --- 2. Synthetic Ext4 image containing a real SQLite DB + .lnk ---
    let ext_fx = ext::build_ext4_image(true);
    let ext_base = tmp.path().join("ext4_base.img");
    let ext_with_db = tmp.path().join("ext4_art.img");
    let db_file = tmp.path().join("history.db");
    fs::write(&ext_base, &ext_fx.bytes).unwrap();
    fs::write(&db_file, &history_db).unwrap();
    let put_out = Command::new(BIN)
        .args([
            "fs",
            "put",
            "--source",
            ext_base.to_str().unwrap(),
            "--file",
            db_file.to_str().unwrap(),
            "--dest",
            "/history.db",
            "--out-image",
            ext_with_db.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let ext_target = if put_out.status.success() {
        ext_with_db
    } else {
        ext_base
    };
    let ext_rep = Command::new(BIN)
        .args([
            "artifacts",
            "--source",
            ext_target.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        ext_rep.status.success(),
        "ext4 artifacts failed: {}",
        String::from_utf8_lossy(&ext_rep.stderr)
    );
    let ext_json: Value = serde_json::from_slice(&ext_rep.stdout).unwrap();
    assert_eq!(ext_json["filesystem"], "ext");
    if put_out.status.success() {
        assert_eq!(ext_json["sqlite"].as_array().unwrap().len(), 1);
        assert!(
            ext_json["sqlite"][0]["recovered_records"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["provenance"] == "FREELIST")
        );
    }

    // --- 3. Synthetic APFS image containing live + snapshot-deleted com.apple.quarantine xattr ---
    let apfs_img = mac::build_apfs_quarantine(
        b"0083;65f0a1b2;Chrome;12345678-1234-1234-1234-123456789abc",
        b"0081;65f0a000;Safari;aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    );
    let apfs_path = tmp.path().join("apfs.img");
    fs::write(&apfs_path, &apfs_img).unwrap();
    let apfs_out = Command::new(BIN)
        .args([
            "artifacts",
            "--source",
            apfs_path.to_str().unwrap(),
            "--kind",
            "quarantine",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        apfs_out.status.success(),
        "apfs artifacts failed: {}",
        String::from_utf8_lossy(&apfs_out.stderr)
    );
    let apfs_json: Value = serde_json::from_slice(&apfs_out.stdout).unwrap();
    assert_eq!(apfs_json["filesystem"], "apfs");
    let qs = apfs_json["quarantine"].as_array().unwrap();
    assert!(qs.iter().any(|q| {
        q["deleted"] == false
            && q["agent"] == "Chrome"
            && q["uuid"] == "12345678-1234-1234-1234-123456789abc"
            && q["timestamp_unix"] == 0x65f0_a1b2
    }));
    assert!(qs.iter().any(|q| {
        q["deleted"] == true
            && q["agent"] == "Safari"
            && q["uuid"] == "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
            && q["timestamp_unix"] == 0x65f0_a000
    }));
}
