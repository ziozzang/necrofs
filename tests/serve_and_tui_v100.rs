//! Integration tests for Task 22E:
//! - `necrofs serve --read-only` (ephemeral port announcement, HEAD/GET/Range/405/401/416,
//!   non-loopback unauthenticated refusal, `--max-requests`, secret never logged).
//! - HTTP authentication headers (`--http-token-file`, `--http-header`, `NECROFS_HTTP_TOKEN`)
//!   across `devices --source`, `inspect`, `scan --only`, `dump --only`, `diff`, `artifacts`,
//!   and read-only `check`, with 100% SHA-256 match and minimal byte transfer.

#[path = "common/ext.rs"]
mod ext;

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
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

/// Build a multi-MB GPT image with Ext4 in partition 1 and incompressible padding in partition 2.
fn build_gpt_multi_mb(part1: &[u8], filler_mib: usize) -> Vec<u8> {
    let p1_start = MIB;
    let p1_len = part1.len().next_multiple_of(512);
    let p2_start = (p1_start + p1_len).next_multiple_of(MIB);
    let p2_len = filler_mib * MIB;
    let total = p2_start + p2_len + MIB;
    let mut disk = vec![0u8; total];

    disk[p1_start..p1_start + part1.len()].copy_from_slice(part1);

    let mut rng = 0x5EED_CAFE_9988_7766u64;
    for chunk in disk[p2_start..p2_start + p2_len].chunks_mut(8) {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        chunk.copy_from_slice(&rng.to_le_bytes());
    }

    let last_lba = (total / 512 - 1) as u64;
    disk[446 + 4] = 0xEE;
    disk[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    disk[446 + 12..446 + 16].copy_from_slice(&(last_lba as u32).to_le_bytes());
    disk[510..512].copy_from_slice(&[0x55, 0xAA]);

    let mut entries = vec![0u8; 128 * 128];
    let linux_guid = b"\xaf\x3d\xc6\x0f\x83\x84\x72\x47\x8e\x79\x3d\x69\xd8\x47\x7d\xe4";
    entries[0..16].copy_from_slice(linux_guid);
    entries[16] = 1;
    entries[32..40].copy_from_slice(&((p1_start / 512) as u64).to_le_bytes());
    entries[40..48].copy_from_slice(&(((p1_start + p1_len) / 512 - 1) as u64).to_le_bytes());
    for (i, u) in "evidence".encode_utf16().enumerate() {
        entries[56 + i * 2..58 + i * 2].copy_from_slice(&u.to_le_bytes());
    }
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
        buf[56..72].copy_from_slice(&[0x22; 16]);
        buf[72..80].copy_from_slice(&entry_lba.to_le_bytes());
        buf[80..84].copy_from_slice(&128u32.to_le_bytes());
        buf[84..88].copy_from_slice(&128u32.to_le_bytes());
        buf[88..92].copy_from_slice(&entries_crc.to_le_bytes());
        let hcrc = crc32_ieee(&buf[0..92]);
        buf[16..20].copy_from_slice(&hcrc.to_le_bytes());
    };

    write_hdr(&mut disk[512..1024], 1, last_lba, 2);
    disk[1024..1024 + entries.len()].copy_from_slice(&entries);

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

struct RunningServer {
    child: Child,
    bind: String,
    url: String,
    announce: String,
}

impl RunningServer {
    fn spawn(source: &Path, extra_args: &[&str]) -> Self {
        let mut cmd = Command::new(BIN);
        cmd.arg("serve")
            .arg("--source")
            .arg(source)
            .args(["--bind", "127.0.0.1:0", "--read-only", "--json"])
            .args(extra_args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn necrofs serve");
        let stdout = child.stdout.take().expect("stdout pipe");
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).expect("read listening JSON");
        if line.is_empty() {
            let mut err = String::new();
            if let Some(mut se) = child.stderr.take() {
                let _ = se.read_to_string(&mut err);
            }
            panic!("necrofs serve exited before printing listening JSON; stderr: {err}");
        }
        let info: Value = serde_json::from_str(&line)
            .unwrap_or_else(|e| panic!("bad listening JSON {line:?}: {e}"));
        let bind = info["bind"].as_str().expect("bind field").to_owned();
        let url = info["url"].as_str().expect("url field").to_owned();
        assert_eq!(info["read_only"], true);
        Self {
            child,
            bind,
            url,
            announce: line,
        }
    }
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn raw_http(bind: &str, request: &str) -> (String, Vec<u8>) {
    let mut stream = TcpStream::connect(bind).expect("connect to serve");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).unwrap();
    let split = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(resp.len(), |p| p + 4);
    let head = String::from_utf8_lossy(&resp[..split]).into_owned();
    (head, resp[split..].to_vec())
}

#[test]
fn serve_refuses_non_loopback_without_authentication() {
    let tmp = tempfile::tempdir().unwrap();
    let ext_fx = ext::build_ext4_image(false);
    let img = tmp.path().join("disk.img");
    fs::write(&img, &ext_fx.bytes).unwrap();

    let out = Command::new(BIN)
        .args([
            "serve",
            "--source",
            img.to_str().unwrap(),
            "--bind",
            "0.0.0.0:8787",
        ])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "expected non-loopback unauthenticated serve to fail"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("non-loopback") && stderr.contains("authentication"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn serve_enforces_read_only_bearer_auth_and_serves_authenticated_cli() {
    let tmp = tempfile::tempdir().unwrap();
    let ext_fx = ext::build_ext4_image(true);
    let gpt = build_gpt_multi_mb(&ext_fx.bytes, 4);
    let gpt_path = tmp.path().join("gpt.img");
    fs::write(&gpt_path, &gpt).unwrap();

    let secret = "evi-secret-bearer-token-9f8e7d6c";
    let token_file = tmp.path().join("serve.token");
    fs::write(&token_file, format!("{secret}\n")).unwrap();

    let srv = RunningServer::spawn(&gpt_path, &["--token-file", token_file.to_str().unwrap()]);
    // Token must never appear in the listening announcement.
    assert!(
        !srv.announce.contains(secret),
        "token leaked in serve stdout: {}",
        srv.announce
    );

    // 1. Mutating HTTP methods return 405 Method Not Allowed (even with or without auth).
    for method in ["PUT", "POST", "DELETE"] {
        let req = format!(
            "{method} /evidence HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {secret}\r\nConnection: close\r\n\r\n",
            srv.bind
        );
        let (head, _) = raw_http(&srv.bind, &req);
        assert!(
            head.starts_with("HTTP/1.1 405 Method Not Allowed"),
            "{method} got: {head}"
        );
    }

    // 2. Missing/wrong token returns 401 Unauthorized.
    let (head_no_auth, _) = raw_http(
        &srv.bind,
        &format!(
            "GET /evidence HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            srv.bind
        ),
    );
    assert!(
        head_no_auth.starts_with("HTTP/1.1 401 Unauthorized"),
        "{head_no_auth}"
    );
    let (head_bad_auth, _) = raw_http(
        &srv.bind,
        &format!(
            "GET /evidence HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer wrong-token\r\nConnection: close\r\n\r\n",
            srv.bind
        ),
    );
    assert!(
        head_bad_auth.starts_with("HTTP/1.1 401 Unauthorized"),
        "{head_bad_auth}"
    );

    // 3. Valid HEAD + Range 206 + invalid Range 416.
    let (head_ok, body_empty) = raw_http(
        &srv.bind,
        &format!(
            "HEAD /evidence HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {secret}\r\nConnection: close\r\n\r\n",
            srv.bind
        ),
    );
    assert!(head_ok.starts_with("HTTP/1.1 200 OK"), "{head_ok}");
    assert!(head_ok.contains(&format!("Content-Length: {}", gpt.len())));
    assert!(head_ok.contains("Accept-Ranges: bytes"));
    assert!(body_empty.is_empty());

    let (head_range, body_range) = raw_http(
        &srv.bind,
        &format!(
            "GET /evidence HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {secret}\r\nRange: bytes=512-519\r\nConnection: close\r\n\r\n",
            srv.bind
        ),
    );
    assert!(
        head_range.starts_with("HTTP/1.1 206 Partial Content"),
        "{head_range}"
    );
    assert_eq!(&body_range, b"EFI PART");

    let (head_416, _) = raw_http(
        &srv.bind,
        &format!(
            "GET /evidence HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {secret}\r\nRange: bytes=999999999-1000000000\r\nConnection: close\r\n\r\n",
            srv.bind
        ),
    );
    assert!(
        head_416.starts_with("HTTP/1.1 416 Range Not Satisfiable"),
        "{head_416}"
    );

    let mut srv_cmd = Command::new(BIN);
    let _ = &mut srv_cmd;
    let proxy_bytes = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let proxy_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap().to_string();
    let proxy_url = format!("http://{proxy_addr}/evidence");
    let backend = srv.bind.clone();
    let pb = std::sync::Arc::clone(&proxy_bytes);
    let proxy_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let ps = std::sync::Arc::clone(&proxy_stop);
    proxy_listener.set_nonblocking(true).unwrap();
    let proxy_handle = std::thread::spawn(move || {
        while !ps.load(std::sync::atomic::Ordering::Relaxed) {
            match proxy_listener.accept() {
                Ok((mut client, _)) => {
                    let _ = client.set_nonblocking(false);
                    let Ok(mut upstream) = TcpStream::connect(&backend) else {
                        continue;
                    };
                    let mut c_r = client.try_clone().unwrap();
                    let mut u_w = upstream.try_clone().unwrap();
                    let up_t = std::thread::spawn(move || {
                        let _ = std::io::copy(&mut c_r, &mut u_w);
                        let _ = u_w.shutdown(std::net::Shutdown::Write);
                    });
                    let mut buf = [0u8; 8192];
                    while let Ok(n) = upstream.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                        pb.fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
                        if client.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                    let _ = client.shutdown(std::net::Shutdown::Write);
                    let _ = up_t.join();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    // 4. Unauthenticated `necrofs devices --source http://...` fails with HTTP 401.
    let unauth_dev = Command::new(BIN)
        .args(["devices", "--source", &proxy_url])
        .output()
        .unwrap();
    assert!(!unauth_dev.status.success());
    let unauth_err = String::from_utf8_lossy(&unauth_dev.stderr);
    assert!(
        unauth_err.contains("401"),
        "expected HTTP 401 in stderr, got: {unauth_err}"
    );

    // 5. Authenticated `devices --source` via `--http-token-file` succeeds without leaking secret.
    let dev_out = Command::new(BIN)
        .args([
            "devices",
            "--source",
            &proxy_url,
            "--http-token-file",
            token_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        dev_out.status.success(),
        "devices failed: {}",
        String::from_utf8_lossy(&dev_out.stderr)
    );
    let dev_stdout = String::from_utf8_lossy(&dev_out.stdout);
    let dev_stderr = String::from_utf8_lossy(&dev_out.stderr);
    assert!(!dev_stdout.contains(secret) && !dev_stderr.contains(secret));
    let dev_json: Value = serde_json::from_str(&dev_stdout).unwrap();
    assert_eq!(dev_json["table"], "gpt");
    assert_eq!(dev_json["kind"], "RemoteHttp");

    // 6. Authenticated `devices --source` via custom `--http-header` also succeeds and redacts secret.
    let hdr_out = Command::new(BIN)
        .args([
            "devices",
            "--source",
            &proxy_url,
            "--http-header",
            &format!("Authorization: Bearer {secret}"),
        ])
        .output()
        .unwrap();
    assert!(
        hdr_out.status.success(),
        "devices with --http-header failed: {}",
        String::from_utf8_lossy(&hdr_out.stderr)
    );
    assert!(!String::from_utf8_lossy(&hdr_out.stdout).contains(secret));
    assert!(!String::from_utf8_lossy(&hdr_out.stderr).contains(secret));

    // 7. Authenticated `scan --only` via `--http-token-file`.
    let scan_out = Command::new(BIN)
        .args([
            "scan",
            "--source",
            &proxy_url,
            "--partition",
            "1",
            "--http-token-file",
            token_file.to_str().unwrap(),
            "--only",
            "live.txt",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        scan_out.status.success(),
        "scan --only failed: {}",
        String::from_utf8_lossy(&scan_out.stderr)
    );
    let scan_stdout = String::from_utf8_lossy(&scan_out.stdout);
    assert!(!scan_stdout.contains(secret));
    let scan_json: Value = serde_json::from_str(&scan_stdout).unwrap();
    let files = scan_json["files"].as_array().expect("files array");
    assert!(
        files
            .iter()
            .any(|c| c["path"].as_str().unwrap_or("").ends_with("live.txt")),
        "expected live.txt in {scan_json}"
    );

    // Measure sparse wire byte transfer across devices + scan --only + dump --only first.
    let dump_dir = tmp.path().join("dumped");
    let dump_out = Command::new(BIN)
        .env("NECROFS_HTTP_TOKEN", secret)
        .args([
            "dump",
            "--source",
            &proxy_url,
            "--partition",
            "1",
            "--only",
            "live.txt",
            "--target",
            dump_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        dump_out.status.success(),
        "dump --only failed: {}",
        String::from_utf8_lossy(&dump_out.stderr)
    );
    assert!(!String::from_utf8_lossy(&dump_out.stdout).contains(secret));
    assert!(!String::from_utf8_lossy(&dump_out.stderr).contains(secret));

    let manifest_text = fs::read_to_string(dump_dir.join("manifest.json")).unwrap();
    assert!(
        !manifest_text.contains(secret),
        "token leaked into manifest"
    );
    let manifest: Value = serde_json::from_str(&manifest_text).unwrap();
    let entry = manifest["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"].as_str().unwrap_or("").ends_with("live.txt"))
        .expect("live.txt in manifest");
    let rel = entry["output"].as_str().unwrap();
    let dumped_bytes = fs::read(dump_dir.join(rel)).unwrap();
    assert_eq!(sha256_hex(&dumped_bytes), sha256_hex(&ext_fx.live_data));

    let core_transferred = proxy_bytes.load(std::sync::atomic::Ordering::Relaxed);
    assert!(
        core_transferred < gpt.len() as u64 / 2,
        "expected sparse byte-range transfer for devices+scan+dump, got {core_transferred} of {} bytes",
        gpt.len()
    );

    // 7b. Authenticated `inspect`, `diff`, and `artifacts` via `--http-token-file`.
    let inspect_out = Command::new(BIN)
        .args([
            "inspect",
            "--source",
            &proxy_url,
            "--partition",
            "1",
            "--http-token-file",
            token_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        inspect_out.status.success(),
        "inspect failed: {}",
        String::from_utf8_lossy(&inspect_out.stderr)
    );
    assert!(!String::from_utf8_lossy(&inspect_out.stdout).contains(secret));

    let diff_out = Command::new(BIN)
        .args([
            "diff",
            "--before",
            &proxy_url,
            "--after",
            &proxy_url,
            "--partition",
            "1",
            "--http-token-file",
            token_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        diff_out.status.success(),
        "diff failed: {}",
        String::from_utf8_lossy(&diff_out.stderr)
    );
    let diff_json: Value = serde_json::from_slice(&diff_out.stdout).unwrap();
    assert_eq!(diff_json["created"].as_array().unwrap().len(), 0);
    assert_eq!(diff_json["modified"].as_array().unwrap().len(), 0);

    let art_out = Command::new(BIN)
        .args([
            "artifacts",
            "--source",
            &proxy_url,
            "--partition",
            "1",
            "--http-token-file",
            token_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        art_out.status.success(),
        "artifacts failed: {}",
        String::from_utf8_lossy(&art_out.stderr)
    );

    proxy_stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = proxy_handle.join();

    // 9. `plan` with `--http-header` must NEVER echo raw header secret.
    let plan_out = Command::new(BIN)
        .args([
            "plan",
            "--source",
            &srv.url,
            "--partition",
            "1",
            "--http-header",
            &format!("Authorization: Bearer {secret}"),
        ])
        .output()
        .unwrap();
    assert!(
        plan_out.status.success(),
        "plan failed: {}",
        String::from_utf8_lossy(&plan_out.stderr)
    );
    let plan_stdout = String::from_utf8_lossy(&plan_out.stdout);
    let plan_stderr = String::from_utf8_lossy(&plan_out.stderr);
    assert!(
        !plan_stdout.contains(secret) && !plan_stderr.contains(secret),
        "raw --http-header secret leaked in plan output!"
    );

    // 10. Read-only `check --source http://... --http-token-file ...` works.
    let check_out = Command::new(BIN)
        .args([
            "check",
            "--source",
            &srv.url,
            "--partition",
            "1",
            "--http-token-file",
            token_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        check_out.status.success(),
        "check failed: {}",
        String::from_utf8_lossy(&check_out.stderr)
    );
}

#[test]
fn serve_max_requests_exits_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let ext_fx = ext::build_ext4_image(false);
    let img = tmp.path().join("single.img");
    fs::write(&img, &ext_fx.bytes).unwrap();

    let mut srv = RunningServer::spawn(&img, &["--max-requests", "2"]);
    let (h1, _) = raw_http(
        &srv.bind,
        &format!(
            "HEAD /evidence HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            srv.bind
        ),
    );
    assert!(h1.starts_with("HTTP/1.1 200 OK"));
    let (h2, b2) = raw_http(
        &srv.bind,
        &format!(
            "GET /evidence HTTP/1.1\r\nHost: {}\r\nRange: bytes=0-3\r\nConnection: close\r\n\r\n",
            srv.bind
        ),
    );
    assert!(h2.starts_with("HTTP/1.1 206 Partial Content"));
    assert_eq!(b2.len(), 4);

    let status = srv.child.wait().expect("wait for bounded server");
    assert!(status.success(), "server exited abnormally: {status}");
}
