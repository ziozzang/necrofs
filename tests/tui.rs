//! Drive the real program through a pseudo-terminal, from a whole-disk image to recovered files.
//! No device is opened: the tests only choose image files, and the disk list reads kernel text.
#![cfg(unix)]
#[path = "common/disk.rs"]
mod disk;

use disk::{MIB, Part};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const PARTS: [Part; 2] = [
    Part {
        start: MIB,
        name: "study",
        fixture: "images/F1/deleted.img.zst",
    },
    Part {
        start: 70 * MIB,
        name: "archive",
        fixture: "images/F4/deleted.img.zst",
    },
];
const SIZE: u64 = 140 * MIB;

// The request number has a different width on macOS.
#[allow(clippy::unnecessary_cast)]
const CONTROL: libc::c_ulong = libc::TIOCSCTTY as libc::c_ulong;

struct Session {
    child: Child,
    master: File,
    screen: Arc<Mutex<vt100::Parser>>,
    before: libc::termios,
    size: (u16, u16),
}

fn attributes(fd: &File) -> libc::termios {
    let mut t = std::mem::MaybeUninit::uninit();
    // SAFETY: the descriptor is an open terminal and tcgetattr fills the structure on success.
    unsafe {
        assert_eq!(libc::tcgetattr(fd.as_raw_fd(), t.as_mut_ptr()), 0);
        t.assume_init()
    }
}

impl Session {
    fn start(dir: &Path, args: &[&str], size: (u16, u16), env: &[(&str, &str)]) -> Self {
        let (mut master, mut slave) = (0, 0);
        let (w, h) = size;
        let mut window = libc::winsize {
            ws_row: h,
            ws_col: w,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: openpty writes two new descriptors. They are owned by the Files created here.
        let (master, slave) = unsafe {
            let status = libc::openpty(
                &raw mut master,
                &raw mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &raw mut window,
            );
            assert_eq!(status, 0);
            (File::from_raw_fd(master), File::from_raw_fd(slave))
        };
        let before = attributes(&master);
        let mut command = Command::new(env!("CARGO_BIN_EXE_necrofs"));
        command
            .args(args)
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("TERM", "xterm")
            .env("LANG", "ko_KR.UTF-8")
            .env("TZ", "UTC")
            .envs(env.iter().copied())
            .stdin(Stdio::from(slave.try_clone().unwrap()))
            .stdout(Stdio::from(slave.try_clone().unwrap()))
            .stderr(Stdio::from(slave));
        // On macOS the language chosen in the system comes before LANG, but not before LC_ALL.
        if !env
            .iter()
            .any(|(name, _)| ["LANG", "LC_ALL"].contains(name))
        {
            command.env("LC_ALL", "ko_KR.UTF-8");
        }
        // SAFETY: both calls are async-signal-safe and only change the new child.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() < 0 || libc::ioctl(0, CONTROL, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command.spawn().unwrap();
        drop(command);
        let screen = Arc::new(Mutex::new(vt100::Parser::new(h, w, 0)));
        let (sink, mut source) = (Arc::clone(&screen), master.try_clone().unwrap());
        std::thread::spawn(move || {
            let mut buf = [0; 65536];
            while let Ok(n @ 1..) = source.read(&mut buf) {
                sink.lock().unwrap().process(&buf[..n]);
            }
        });
        Self {
            child,
            master,
            screen,
            before,
            size,
        }
    }

    fn text(&self) -> String {
        self.screen.lock().unwrap().screen().contents()
    }

    /// Wait until the screen shows every phrase, then return it.
    fn see(&self, wanted: &[&str]) -> String {
        let start = Instant::now();
        loop {
            let text = self.text();
            if wanted.iter().all(|w| text.contains(w)) {
                return text;
            }
            assert!(
                start.elapsed() < Duration::from_secs(120),
                "waited for {wanted:?}, screen:\n{text}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn send(&mut self, keys: &str) {
        self.master.write_all(keys.as_bytes()).unwrap();
    }

    /// Save the screen as text and with colors when a folder is named in NECROFS_SHOTS.
    fn shot(&self, name: &str) {
        if let Some(dir) = std::env::var_os("NECROFS_SHOTS") {
            let dir = PathBuf::from(dir);
            let screen = self.screen.lock().unwrap();
            fs::write(dir.join(format!("{name}.txt")), screen.screen().contents()).unwrap();
            let mut colored = Vec::new();
            for row in screen.screen().rows_formatted(0, self.size.0) {
                colored.extend(b"\x1b[0m");
                colored.extend(row);
                colored.push(b'\n');
            }
            fs::write(dir.join(format!("{name}.ansi")), colored).unwrap();
        }
    }

    /// Wait for the end and check that the terminal is as it was before.
    fn finish(mut self) -> (i32, String) {
        let start = Instant::now();
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(
                start.elapsed() < Duration::from_secs(60),
                "still running:\n{}",
                self.text()
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        std::thread::sleep(Duration::from_millis(100));
        let after = attributes(&self.master);
        assert_eq!(
            (after.c_iflag, after.c_oflag, after.c_lflag),
            (
                self.before.c_iflag,
                self.before.c_oflag,
                self.before.c_lflag
            ),
            "terminal mode was not restored"
        );
        let parser = self.screen.lock().unwrap();
        let screen = parser.screen();
        assert!(!screen.alternate_screen(), "still on the alternate screen");
        assert!(!screen.hide_cursor(), "cursor is still hidden");
        assert!(!screen.bracketed_paste());
        assert_eq!(screen.mouse_protocol_mode(), vt100::MouseProtocolMode::None);
        (status.code().unwrap_or(-1), screen.contents())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn sha(path: &Path) -> String {
    let mut hash = Sha256::new();
    std::io::copy(&mut File::open(path).unwrap(), &mut hash).unwrap();
    format!("{:x}", hash.finalize())
}

fn oracle(fixture: &str) -> Vec<(String, String)> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/images")
        .join(fixture)
        .join("expected.json");
    let json: serde_json::Value = serde_json::from_reader(File::open(path).unwrap()).unwrap();
    json["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["path"].as_str().unwrap().to_owned(),
                f["sha256"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

const F: [&str; 11] = [
    "", "\x1bOP", "\x1bOQ", "\x1bOR", "\x1bOS", "\x1b[15~", "\x1b[17~", "\x1b[18~", "\x1b[19~",
    "\x1b[20~", "\x1b[21~",
];
const DOWN: &str = "\x1b[B";

/// A folder holding only the image, so the first file in the browser is the image.
fn workspace(table: fn(&Path, u64, &[Part])) -> (tempfile::TempDir, PathBuf, String) {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("disk.img");
    table(&image, SIZE, &PARTS);
    let mut mode = image.metadata().unwrap().permissions();
    mode.set_readonly(true);
    fs::set_permissions(&image, mode).unwrap();
    let before = sha(&image);
    (dir, image, before)
}

#[test]
fn a_file_is_recovered_from_a_partition_of_a_whole_disk_image() {
    let (dir, image, before) = workspace(disk::gpt);
    let mut t = Session::start(dir.path(), &[], (100, 30), &[]);

    // The first screen is always the choice of a target.
    let first = t.see(&[
        "연결된 디스크",
        "이미지 파일 열기",
        "아직 고르지 않았습니다",
    ]);
    assert!(!first.contains("마운트됨"), "{first}");
    t.send("\r");
    t.see(&["disk.img"]);
    t.send("\x1b[F\r");
    let picked = t.see(&[
        "study",
        "archive",
        "ext4",
        "ext3",
        "빈 공간",
        "Enter로 이 구간을 고릅니다",
    ]);
    assert!(!picked.contains("쓰는중"));
    t.shot("01-pick");

    // The second partition, to prove that the chosen range is the one being read.
    t.send(DOWN);
    t.send(DOWN);
    t.see(&["73,400,320"]);
    t.send("\r");
    t.see(&[
        "대상 확인과 검사",
        "disk.img ► 파티션 2 \"archive\"",
        "빠른 검사",
        "읽기 전용으로 열림",
    ]);
    t.shot("02-scan-choice");
    t.send("\r");
    t.see(&["빠른 검사 끝", "찾은 파일 9", "저널만 본 어림"]);
    t.shot("03-quick-done");
    assert!(
        fs::read_dir(dir.path()).unwrap().count() == 1,
        "a quick scan writes nothing"
    );
    t.send("\r");
    t.see(&["빠른 검사(어림)", "파일: /study", "복구할 곳"]);

    // Mark in the quick result, then move on to the full scan from the recovery key.
    t.see(&["analyze.py", "signal.m"]);
    t.send(" ");
    t.see(&["표시 1", "*analyze.py"]);
    t.send(F[5]);
    t.see(&["전체 검사가 필요합니다"]);
    t.send("\r");
    t.see(&["전체 검사 끝", "이어진 표시 1 / 1"]);
    t.shot("04-full-done");
    t.send("\r");
    t.see(&["전체 검사 · 파일 9", "*analyze.py", "검증됨"]);

    // Pattern marking adds one more file.
    t.send("+");
    t.see(&["이름 무늬로 표시"]);
    t.send("\x15sig*\r");
    t.see(&["새로 표시한 파일 1", "표시 2"]);
    t.shot("05-files");

    // Preview, as text and as hexadecimal.
    t.send("/");
    t.see(&["이름 찾기"]);
    t.send("ANALYZE\r");
    t.see(&["/study/analyze.py"]);
    t.send(F[3]);
    t.see(&["검사 때와 같은 내용", "7,040 B"]);
    t.shot("06-preview-text");
    t.send("\t");
    t.see(&["00000010  "]);
    t.shot("07-preview-hex");
    t.send("\x1b");
    t.see(&["복구할 곳"]);

    // The same file stays selected in the timeline, with its evidence.
    t.send(F[6]);
    t.see(&[
        "지워진 순서",
        "삭제 기록",
        "검증됨: 삭제 기록",
        "끝까지 기록됨",
        "/study/analyze.py",
    ]);
    t.shot("08-timeline");
    t.send("6");
    t.send("\x1b6");
    t.see(&["복구할 곳", "/study/analyze.py"]);

    t.send(F[5]);
    t.see(&[
        "파일 2 (생존 0, 지워짐 2) · 12,480 바이트",
        "쓸 수 있음",
        "recovered",
    ]);
    t.shot("09-recover");
    t.send("\r");
    // The path of the manifest wraps where the temporary folder's name is long. The file
    // itself is read below.
    t.see(&["복구 끝: 모두 검증됨", "검증됨 2", "manifest:"]);
    t.shot("10-recovered");
    t.send("\r");
    t.see(&["recovered"]);
    t.send(F[10]);
    t.see(&["끝낼까요"]);
    t.send("\r");
    assert_eq!(t.finish().0, 0);

    let expected = oracle("F4");
    let mut seen = Vec::new();
    for name in ["analyze.py", "signal.m"] {
        let output = dir.path().join("recovered/files/study").join(name);
        let path = format!("/study/{name}");
        let (_, hash) = expected.iter().find(|(p, _)| *p == path).unwrap();
        assert_eq!(&sha(&output), hash, "{name}");
        seen.push(name);
    }
    let folder: Vec<_> = fs::read_dir(dir.path().join("recovered/files/study"))
        .unwrap()
        .collect();
    assert_eq!(folder.len(), seen.len(), "only marked files are written");
    assert!(!dir.path().join("recovered/files_partial").exists());
    let manifest: serde_json::Value =
        serde_json::from_reader(File::open(dir.path().join("recovered/manifest.json")).unwrap())
            .unwrap();
    assert!(
        manifest["files"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f["ok"] == true)
    );
    assert_eq!(sha(&image), before, "the source image changed");
}

fn tree(root: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    let mut out = std::collections::BTreeMap::new();
    let mut pending = vec![root.to_owned()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else {
                out.insert(
                    path.strip_prefix(root).unwrap().to_owned(),
                    fs::read(&path).unwrap(),
                );
            }
        }
    }
    out
}

#[test]
fn english_is_the_default_and_results_do_not_depend_on_the_language() {
    let mut results = Vec::new();
    // A Japanese system has no translation and gets English. --lang wins over the system.
    for (args, lang, english) in [
        (&["tui", "--source", "disk.img"][..], "ja_JP.UTF-8", true),
        (
            &["tui", "--lang", "ko", "--source", "disk.img"],
            "en_US.UTF-8",
            false,
        ),
    ] {
        let (dir, _, _) = workspace(disk::gpt);
        let mut t = Session::start(dir.path(), args, (100, 30), &[("LC_ALL", lang)]);
        let mut step = |keys: &str, en: &str, ko: &str, name: &str| {
            t.send(keys);
            t.see(&[if english { en } else { ko }]);
            if !name.is_empty() {
                let code = if english { "en" } else { "ko" };
                t.shot(&format!("run-{code}-{name}"));
            }
        };
        step(
            "",
            "Enter chooses this range",
            "Enter로 이 구간을 고릅니다",
            "01-pick",
        );
        step(
            "\r",
            "Confirm target and scan",
            "대상 확인과 검사",
            "02-scan-choice",
        );
        step("\r", "Quick scan finished", "빠른 검사 끝", "03-quick-done");
        step("\t\r", "Full scan finished", "전체 검사 끝", "04-full-done");
        step("\r", "Files: /study", "파일: /study", "");
        step("+", "Mark by pattern", "이름 무늬로 표시", "");
        step("\x15*.py\r", "marked 1", "표시 1", "05-files");
        step(
            F[3],
            "same bytes as the scan",
            "검사 때와 같은 내용",
            "06-preview",
        );
        step("q", "Recover to:", "복구할 곳:", "");
        step(F[6], "Name evidence", "이름의 출처", "07-timeline");
        step(F[6], "Recover to:", "복구할 곳:", "");
        step(
            F[1],
            "Do not use or mount the source disk",
            "원본 디스크를 쓰거나 마운트하지 마세요",
            "08-help",
        );
        step("\x1b", "Recover to:", "복구할 곳:", "");
        step(F[5], "Ready", "쓸 수 있음", "09-recover");
        step(
            "\r",
            "Recovery finished: all verified",
            "복구 끝: 모두 검증됨",
            "10-recovered",
        );
        step("\r", "Recover to:", "복구할 곳:", "");
        t.send("\x03\x03");
        assert_eq!(t.finish().0, 0);
        results.push(tree(&dir.path().join("recovered")));
    }
    assert!(results[0].len() >= 3);
    assert_eq!(results[0], results[1]);
}

#[test]
fn a_lost_partition_table_still_leads_to_the_filesystems() {
    let (dir, image, _) = workspace(|path, size, parts| {
        disk::mbr(path, size, parts);
        disk::wipe_tables(path);
    });
    let before = sha(&image);
    // Naming a source skips the disk list. Two usable ranges still need a choice.
    let mut t = Session::start(dir.path(), &["tui", "--source", "disk.img"], (80, 24), &[]);
    // The first look reads only the beginning. The last row searches the whole disk.
    t.see(&["찾음", "ext4", "앞부분만 살폈습니다"]);
    t.send("\x1b[F\r");
    t.see(&["찾음", "ext4", "ext3", "빈 공간"]);
    t.shot("11-lost-table-80x24");
    t.send("\r");
    t.see(&["대상 확인과 검사", "찾아낸 구간"]);
    t.send(DOWN);
    t.send("\r"); // the full scan, chosen directly
    t.see(&["전체 검사 끝", "찾은 파일 9"]);
    t.send("\r");
    t.send("l");
    t.see(&["전체 목록", "/study/large.npy"]);
    t.shot("12-flat-80x24");
    // Back to the choice of target and forward again without losing the result.
    t.send("c");
    t.see(&["디스크 안의 구간".trim(), "c 결과로 돌아가기"].map(|s| {
        if s.starts_with("디스크") {
            "찾음"
        } else {
            s
        }
    }));
    t.send("c");
    t.see(&["전체 목록"]);
    t.send("\x03");
    t.see(&["끝낼까요"]);
    t.send("\x03");
    assert_eq!(t.finish().0, 0);
    assert_eq!(sha(&image), before);
}

#[test]
fn narrow_screens_resizing_and_plain_terminals_keep_working() {
    let (dir, _, _) = workspace(disk::mbr);
    let env = [("NO_COLOR", "1"), ("LANG", "C")];
    let mut t = Session::start(dir.path(), &["tui", "--source", "disk.img"], (50, 15), &env);
    let text = t.see(&["Ranges", "ext4"].map(|s| if s == "Ranges" { "disk.img" } else { s }));
    assert!(text.is_ascii(), "{text}");
    let colored = t.screen.lock().unwrap().screen().contents_formatted();
    let colored = String::from_utf8_lossy(&colored).into_owned();
    assert!(
        !colored.contains("[3") && !colored.contains(";4") && !colored.contains("[9"),
        "{colored}"
    );
    t.shot("13-narrow-ascii");
    // Grow, shrink below the minimum, and return.
    for (w, h, wanted) in [
        (120u16, 40u16, "Connected disks"),
        (30, 8, "Enlarge"),
        (80, 24, "Connected disks"),
    ] {
        t.screen.lock().unwrap().screen_mut().set_size(h, w);
        let size = libc::winsize {
            ws_row: h,
            ws_col: w,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: TIOCSWINSZ reads one winsize from a live reference.
        assert_eq!(
            unsafe { libc::ioctl(t.master.as_raw_fd(), libc::TIOCSWINSZ, &raw const size) },
            0
        );
        t.see(&[wanted]);
    }
    t.send("q\r");
    assert_eq!(t.finish().0, 0);
}

#[test]
fn a_stopped_scan_leaves_nothing_behind() {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("disk.img");
    // A large sparse range keeps the full scan busy long enough to stop it.
    disk::mbr(
        &image,
        40 << 30,
        &[Part {
            start: MIB,
            name: "",
            fixture: "images/F1/deleted.img.zst",
        }],
    );
    let out = File::options().write(true).open(&image).unwrap();
    disk::put(&out, &((40u32 << 21) - 2048).to_le_bytes(), 446 + 12);
    drop(out);
    let mut t = Session::start(dir.path(), &["tui", "--source", "disk.img"], (80, 24), &[]);
    t.see(&["대상 확인과 검사"]);
    t.send(DOWN);
    t.send("\r");
    t.see(&["원본 전체 해시 계산", "Esc 멈춤"]);
    t.shot("14-progress");
    t.send("\x1b");
    t.see(&["지금 하는 일을 멈출까요"]);
    t.send("\x1b[D\r"); // the safe answer is preselected
    t.see(&["검사를 멈췄습니다"]);
    // Ending during another scan also cleans up.
    t.send(F[2]);
    t.see(&["대상 확인과 검사"]);
    t.send(DOWN);
    t.send("\r");
    t.see(&["원본 전체 해시 계산"]);
    // SAFETY: the process group belongs to the child started above.
    assert_eq!(unsafe { libc::kill(t.child.id() as i32, libc::SIGTERM) }, 0);
    let (code, _) = t.finish();
    assert_eq!(code, 1);
    let left: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(left, ["disk.img"]);
}

#[cfg(debug_assertions)]
#[test]
fn a_crash_returns_the_terminal_and_shows_the_message() {
    let dir = tempfile::tempdir().unwrap();
    let t = Session::start(
        dir.path(),
        &["tui"],
        (80, 24),
        &[("NECROFS_TEST_PANIC", "1")],
    );
    let (code, text) = t.finish();
    assert_eq!(code, 101);
    assert!(text.contains("requested by the terminal test"), "{text}");
}

#[test]
fn the_screen_stays_out_of_scripts_and_agents() {
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_necrofs"))
            .args(args)
            .output()
            .unwrap();
        (
            out.status.code(),
            String::from_utf8(out.stdout).unwrap(),
            String::from_utf8(out.stderr).unwrap(),
        )
    };
    let (code, out, err) = run(&["tui"]);
    assert_eq!((code, out.as_str()), (Some(2), ""));
    assert!(err.contains("interactive terminal"), "{err}");
    let (code, out, _) = run(&["--agent", "tui"]);
    assert_eq!(code, Some(2));
    let last: serde_json::Value = serde_json::from_str(out.lines().last().unwrap()).unwrap();
    assert_eq!(last["error"]["code"], "USAGE");
    let (code, _, err) = run(&[]);
    assert_eq!(code, Some(2));
    assert!(err.contains("necrofs agent-guide"));
    // Even on a terminal, agent mode never opens the screen.
    let dir = tempfile::tempdir().unwrap();
    let t = Session::start(dir.path(), &["--agent", "tui"], (80, 24), &[]);
    let (code, text) = t.finish();
    assert_eq!(code, 2);
    assert!(text.contains("USAGE"), "{text}");
}
