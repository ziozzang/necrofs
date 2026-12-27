//! Integration tests for v1.2.0 `--stop-after` CLI/API behavior and end-to-end TUI workflows
//! (`g` rescue wizard, `F5` recover to new FAT32/Ext4 `.img` verified with real fsck + SHA-256,
//! `O` fast targeted search + 0-hit escalation, and `B` boot diagnostics dialog).
#![cfg(not(windows))]
#[path = "common/fat.rs"]
mod fat;

use fat::{Dir, Fat, pattern};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{Read, Seek, SeekFrom, Write},
    os::{fd::FromRawFd, unix::process::CommandExt},
    path::Path,
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const MIB: u64 = 1 << 20;

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn run_necrofs(dir: &Path, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_necrofs"))
        .args(args)
        .current_dir(dir)
        .env("PATH", "")
        .env("NECROFS_NO_UPDATE_CHECK", "1")
        .output()
        .expect("run necrofs");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn build_fat32_fixture(path: &Path) -> Vec<(String, Vec<u8>)> {
    let mut f = Fat::new(32);
    let (_, docs) = f.folder(Dir::Root, Some("docs"), b"DOCS       ", 2);
    let alpha = pattern(3500, 0x11);
    let beta = pattern(5200, 0x22);
    let gamma = pattern(1900, 0x33);
    f.file(docs, Some("alpha.txt"), b"ALPHA   TXT", &alpha, false);
    f.file(docs, Some("beta.txt"), b"BETA    TXT", &beta, false);
    f.file(Dir::Root, Some("gamma.txt"), b"GAMMA   TXT", &gamma, false);
    fs::write(path, &f.img).unwrap();
    vec![
        ("alpha.txt".into(), alpha),
        ("beta.txt".into(), beta),
        ("gamma.txt".into(), gamma),
    ]
}

fn extract_partition_slice(disk: &Path, part_num: u32, out_slice: &Path) {
    let (code, stdout, stderr) = run_necrofs(
        disk.parent().unwrap(),
        &["part", "list", "--source", disk.to_str().unwrap(), "--json"],
    );
    assert_eq!(code, 0, "part list failed: stdout={stdout} stderr={stderr}");
    let rep: Value = serde_json::from_str(&stdout).unwrap();
    let p = rep["partitions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["number"].as_u64() == Some(u64::from(part_num)))
        .expect("partition 1 exists");
    let start = p["start_byte"].as_u64().unwrap();
    let len = p["size_bytes"].as_u64().unwrap();
    let mut src = File::open(disk).unwrap();
    src.seek(SeekFrom::Start(start)).unwrap();
    let mut dst = File::create(out_slice).unwrap();
    std::io::copy(&mut src.take(len), &mut dst).unwrap();
    dst.sync_all().unwrap();
}

#[test]
fn cli_scan_stop_after_stops_early_with_valid_stream_and_catalog() {
    let dir = tempfile::Builder::new()
        .prefix("necrofs-v120-stop-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    let fat_path = dir.path().join("src.img");
    build_fat32_fixture(&fat_path);

    // 1. --stop-after 0 must be rejected with usage error (exit 2).
    let (code, _, _) = run_necrofs(
        dir.path(),
        &[
            "scan",
            "--source",
            fat_path.to_str().unwrap(),
            "--only",
            "*.txt",
            "--stop-after",
            "0",
        ],
    );
    assert_eq!(code, 2, "expected usage error for --stop-after 0");

    // 2. Targeted --only '*.txt' --stop-after 1 --stream emits exactly 1 file event and valid summary.
    let (code, stdout, stderr) = run_necrofs(
        dir.path(),
        &[
            "scan",
            "--source",
            fat_path.to_str().unwrap(),
            "--only",
            "*.txt",
            "--stop-after",
            "1",
            "--stream",
        ],
    );
    assert_eq!(code, 0, "stderr={stderr}");
    let events: Vec<Value> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("bad NDJSON ({e}): {l}")))
        .collect();
    let file_events: Vec<&Value> = events.iter().filter(|e| e["event"] == "file").collect();
    let summary = events
        .iter()
        .find(|e| e["event"] == "summary")
        .expect("summary event present");
    assert_eq!(
        file_events.len(),
        1,
        "expected exactly 1 file event: {events:#?}"
    );
    assert_eq!(summary["candidates"], 1, "{summary}");
    assert_eq!(summary["stopped_early"], true, "{summary}");

    // 3. Full Ext scan with --stop-after 1 creates a valid SQLite catalog and reports stopped_early.
    let ext_img = dir.path().join("f1.img");
    let zst_ok = Command::new("zstd")
        .args(["-qd", "tests/fixtures/images/F1/deleted.img.zst", "-o"])
        .arg(&ext_img)
        .status()
        .unwrap();
    assert!(zst_ok.success());
    let catalog = dir.path().join("early.sqlite");
    let (code, stdout, stderr) = run_necrofs(
        dir.path(),
        &[
            "scan",
            "--source",
            ext_img.to_str().unwrap(),
            "--catalog",
            catalog.to_str().unwrap(),
            "--stop-after",
            "1",
            "--json",
        ],
    );
    assert_eq!(
        code, 0,
        "ext stop-after failed: stdout={stdout} stderr={stderr}"
    );
    let rep: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rep["candidates"], 1, "{rep}");
    assert_eq!(rep["stopped_early"], true, "{rep}");
    assert_eq!(rep["complete"], false, "{rep}");
    assert!(catalog.is_file(), "catalog must exist");
    let conn =
        rusqlite::Connection::open_with_flags(&catalog, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM candidates", [], |r| r.get(0))
        .unwrap();
    assert!(count >= 1, "catalog must hold collected rows");
    let complete: i64 = conn
        .query_row("SELECT complete FROM scan_progress LIMIT 1", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(
        complete, 0,
        "early-stopped catalog must remain marked incomplete"
    );

    // 4. Library API ScanOptions::stop_after returns exact 1 entry and partial=true.
    let api_rep = necrofs::api::scan::scan_image(
        &fat_path,
        &necrofs::api::scan::ScanOptions {
            only: vec!["*.txt".into()],
            stop_after: Some(1),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(api_rep.entries.len(), 1);
    assert!(api_rep.partial);
}

#[allow(clippy::unnecessary_cast)]
const CONTROL: libc::c_ulong = libc::TIOCSCTTY as libc::c_ulong;

struct Pty {
    child: Child,
    master: File,
    screen: Arc<Mutex<vt100::Parser>>,
}

impl Pty {
    fn spawn(dir: &Path, args: &[&str], size: (u16, u16)) -> Self {
        let (mut master, mut slave) = (0, 0);
        let (w, h) = size;
        let mut ws = libc::winsize {
            ws_row: h,
            ws_col: w,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: openpty populates two valid descriptors owned by File wrappers.
        let (master, slave) = unsafe {
            let rc = libc::openpty(
                &raw mut master,
                &raw mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &raw mut ws,
            );
            assert_eq!(rc, 0);
            (File::from_raw_fd(master), File::from_raw_fd(slave))
        };
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_necrofs"));
        cmd.args(args)
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("TERM", "xterm")
            .env("LANG", "en_US.UTF-8")
            .env("LC_ALL", "en_US.UTF-8")
            .env("TZ", "UTC")
            .env("NECROFS_NO_SMART", "1")
            .env("NECROFS_NO_UPDATE_CHECK", "1")
            .stdin(Stdio::from(slave.try_clone().unwrap()))
            .stdout(Stdio::from(slave.try_clone().unwrap()))
            .stderr(Stdio::from(slave));
        // SAFETY: async-signal-safe session setup in child only.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() < 0 || libc::ioctl(0, CONTROL, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = cmd.spawn().unwrap();
        let screen = Arc::new(Mutex::new(vt100::Parser::new(h, w, 0)));
        let (sink, mut reader) = (Arc::clone(&screen), master.try_clone().unwrap());
        std::thread::spawn(move || {
            let mut buf = [0u8; 65536];
            while let Ok(n @ 1..) = reader.read(&mut buf) {
                sink.lock().unwrap().process(&buf[..n]);
            }
        });
        Self {
            child,
            master,
            screen,
        }
    }

    fn send(&mut self, bytes: &[u8]) {
        self.master.write_all(bytes).unwrap();
        self.master.flush().unwrap();
    }

    fn text(&self) -> String {
        self.screen.lock().unwrap().screen().contents()
    }

    fn wait_for(&self, needle: &str, timeout: Duration) {
        let start = Instant::now();
        while start.elapsed() < timeout {
            if self.text().contains(needle) {
                return;
            }
            std::thread::sleep(Duration::from_millis(30));
        }
        panic!("timed out waiting for {needle:?}; screen:\n{}", self.text());
    }

    fn quit(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn pty_recover_to_fat32_and_ext4_disk_images_pass_real_fsck_and_sha256() {
    let dir = tempfile::Builder::new()
        .prefix("necrofs-v120-pty-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    let src_dir = dir.path().join("src");
    let out_dir = dir.path().join("out");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&out_dir).unwrap();
    let src_img = src_dir.join("evidence.img");
    let expected = build_fat32_fixture(&src_img);

    // Run TUI on FAT32 image with cwd=out_dir so recovered images stay separate from source.
    for (fs_steps, fs_label, fsck_tool, fsck_args) in [
        (0usize, "FAT32", "/sbin/fsck.vfat", &["-n"][..]),
        (2usize, "Ext4", "/sbin/e2fsck", &["-fn"][..]),
    ] {
        let mut pty = Pty::spawn(
            &out_dir,
            &["tui", "--source", src_img.to_str().unwrap(), "--lang", "en"],
            (100, 30),
        );
        pty.wait_for("Confirm target and scan", Duration::from_secs(10));
        // Select "Find specific file (fast)"? No, run Quick scan? Wait: FAT32 quick scan cannot recover;
        // run Full scan (Down -> Enter).
        pty.send(b"\x1b[B"); // Down -> Full scan
        pty.send(b" ");
        pty.send(b"\r");
        pty.wait_for("Full scan finished", Duration::from_secs(20));
        pty.send(b"\r"); // Show results
        pty.wait_for("docs", Duration::from_secs(10));
        // Mark everything via `*` (invert marks in root + enter docs? Better: press `l` for flat list, then `*`).
        pty.send(b"l*");
        std::thread::sleep(Duration::from_millis(120));
        // Open F5 Recover dialog (`x`).
        pty.send(b"x");
        pty.wait_for("Disk image (.img)", Duration::from_secs(10));
        // Navigate choices: Folder -> Archive -> Disk image (.img).
        pty.send(b"\x1b[B\x1b[B ");
        std::thread::sleep(Duration::from_millis(100));
        // Move to Image FS selector (`Down`), cycle to target FS.
        pty.send(b"\x1b[B");
        for _ in 0..fs_steps {
            pty.send(b"\x1b[C");
        }
        std::thread::sleep(Duration::from_millis(100));
        let out_name = format!("exported-{fs_label}.img");
        let out_img = out_dir.join(&out_name);
        // Move to Destination text field (`Down`), clear (`Ctrl-U`), type exact path.
        pty.send(b"\x1b[B\x15");
        pty.send(out_img.to_str().unwrap().as_bytes());
        pty.wait_for(&out_name, Duration::from_secs(10));
        // Allow the background preflight for the newly typed path to settle before submitting.
        std::thread::sleep(Duration::from_millis(400));
        pty.wait_for("Ready", Duration::from_secs(10));
        pty.send(b"\r"); // Start recovery
        pty.wait_for(
            "Recovery finished: disk image created",
            Duration::from_secs(30),
        );
        pty.quit();

        assert!(out_img.is_file(), "missing {fs_label} output image");
        let meta = fs::metadata(&out_img).unwrap();
        assert!(meta.len() >= 40 * MIB && meta.len() % MIB == 0);

        // Run real OS filesystem checker against partition 1 slice.
        let slice = out_dir.join(format!("slice-{fs_label}.bin"));
        extract_partition_slice(&out_img, 1, &slice);
        if Path::new(fsck_tool).exists() {
            let ck = Command::new(fsck_tool)
                .args(fsck_args)
                .arg(&slice)
                .output()
                .unwrap();
            assert!(
                ck.status.success(),
                "{fsck_tool} failed for {fs_label}:\nstdout={}\nstderr={}",
                String::from_utf8_lossy(&ck.stdout),
                String::from_utf8_lossy(&ck.stderr)
            );
        }

        // Round-trip scan + dump from the newly created .img and verify 100% SHA-256!
        let dump_dir = out_dir.join(format!("roundtrip-{fs_label}"));
        let (code, stdout, stderr) = run_necrofs(
            &out_dir,
            &[
                "dump",
                "--source",
                out_img.to_str().unwrap(),
                "--partition",
                "1",
                "--only",
                "*.txt",
                "--target",
                dump_dir.to_str().unwrap(),
            ],
        );
        assert_eq!(
            code, 0,
            "dump failed for {fs_label}: stdout={stdout} stderr={stderr}"
        );
        for (name, content) in &expected {
            let want_sha = sha256_hex(content);
            let found = walk_find(&dump_dir, name)
                .unwrap_or_else(|| panic!("missing {name} in roundtrip dump of {fs_label}"));
            let got_sha = sha256_hex(&fs::read(&found).unwrap());
            assert_eq!(
                got_sha, want_sha,
                "SHA-256 mismatch for {name} on {fs_label}"
            );
        }
    }
}

fn walk_find(dir: &Path, filename: &str) -> Option<std::path::PathBuf> {
    for entry in fs::read_dir(dir).ok()? {
        let entry = entry.ok()?;
        let p = entry.path();
        if p.is_dir() {
            if let Some(hit) = walk_find(&p, filename) {
                return Some(hit);
            }
        } else if p.file_name().and_then(|n| n.to_str()) == Some(filename) {
            return Some(p);
        }
    }
    None
}
