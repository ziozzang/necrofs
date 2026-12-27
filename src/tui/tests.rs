//! Drawing and keys without a terminal, so that they run on every system. Rows are made up.
use super::{
    app::{Action, App, Place, Side},
    engine::{Disk, Exported, Preflight, Probe, Reply, Slice, Target, Task, Trouble},
    lang::Lang,
    link::{DiskRow, Match, Opened, Seen},
    model::{Depth, Entry, Findings, Item, Listing, SortKey, Trace, Transaction, Version},
    preview::Preview,
    region::{FsKind, Origin, Region},
    screen::{CUT, Charset, Screen},
    view,
};
use crate::{error::Error, fs_ext::recovery::Candidate};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use std::path::{Path, PathBuf};

const MIB: u64 = 1 << 20;

fn candidate(i: u32, path: &str, size: u64, status: &str, seq: Option<u32>) -> Candidate {
    serde_json::from_value(serde_json::json!({
        "ino": 12 + i, "generation": 7, "size": size, "mtime": 1_700_000_000, "uid": 1000 + i % 2,
        "deleted_at": seq.map(|s| 1_700_000_000 + s * 60), "deleted_seq": seq,
        "name": "x", "path": path, "name_evidence": [path],
        "runs": [{"logical": 0, "physical": 500 + i, "length": size.div_ceil(4096), "unwritten": false}],
        "kind": "DELETED", "status": status, "trusted": status == "VERIFIED",
        "engine": "journal", "name_status": "verified", "free_block_ratio": 1.0,
        "damaged_ranges": if status == "PARTIAL" { vec![[4096, 8192]] } else { vec![] },
        "content_sha256": format!("{i:064x}")
    }))
    .unwrap()
}

fn sample() -> Vec<Candidate> {
    vec![
        candidate(
            0,
            "/photos/2023/%EC%A0%9C%EC%A3%BC.jpg",
            3 * MIB,
            "VERIFIED",
            Some(4),
        ),
        candidate(1, "/photos/2023/beach.jpg", 5 * MIB, "PARTIAL", Some(4)),
        candidate(2, "/photos/notes.txt", 812, "VERIFIED", Some(2)),
        candidate(3, "/work/report.docx", 48_000, "UNVERIFIED", Some(9)),
        candidate(4, "/work/%1B[2J.csv", 100, "TRIMMED_SUSPECT", None),
    ]
}

fn findings(rows: Vec<Candidate>, depth: Depth) -> Findings {
    let transactions = [2, 4, 9]
        .map(|seq| Transaction {
            seq,
            block: seq * 10,
            time: Some(1_700_000_000 + u64::from(seq) * 60),
            committed: true,
            copies: 3,
            bad_copies: 0,
        })
        .into();
    let trace = Trace {
        transactions,
        ..Trace::default()
    };
    Findings::new(depth, rows, vec!["OLDER_INODE_COPY 13 seq 4".into()], trace)
}

fn disk(name: &str, model: &str, bus: &str, size: u64) -> DiskRow {
    DiskRow {
        path: PathBuf::from(name),
        model: Some(model.into()),
        serial: None,
        bus: bus.into(),
        external: bus == "USB",
        size,
        readable: Some(true),
        in_use: Some(false),
        problem: None,
    }
}

fn app(lang: Lang) -> App {
    // An empty folder, so that nothing on this machine reaches the snapshots.
    let mut app = App::new(lang, true, Path::new("no-such-folder"));
    app.letters = false;
    settle(&mut app);
    app
}

/// Show an empty folder that does not depend on this machine.
fn settle(app: &mut App) {
    for folder in [&mut app.folder, &mut app.images] {
        folder.path = PathBuf::from("/recovery");
        folder.error = None;
        folder.free = Some(200 << 30);
    }
}

/// Two disks, with the USB one opened to show its ranges.
fn picking(lang: Lang) -> App {
    let mut app = app(lang);
    let mut system = disk("/dev/nvme0n1", "Fast SSD 1TB", "", 1000 << 30);
    system.in_use = Some(true);
    app.reply(Reply::Disks(Ok(vec![
        system,
        disk("/dev/sdb", "Portable T7 Touch", "USB", 500 << 30),
    ])));
    press(&mut app, KeyCode::End);
    let region = |start: u64, len: u64, n, label: Option<&str>, fs| Region {
        start: start * MIB,
        len: len * MIB,
        origin: Origin::Gpt(n),
        label: label.map(Into::into),
        fs,
    };
    app.reply(Reply::Opened(
        PathBuf::from("/dev/sdb"),
        Ok(Disk {
            path: PathBuf::from("/dev/sdb"),
            size: 500 << 30,
            regions: vec![
                region(1, 512, 1, Some("EFI"), FsKind::Other("fat")),
                region(513, 400 << 10, 2, Some("사진"), FsKind::Ext4),
                region(513 + (400 << 10), 50 << 10, 3, None, FsKind::Encrypted),
            ],
            refused: vec![None, None, None],
            notes: Vec::new(),
            deep: false,
        }),
    ));
    app
}

fn browsing(lang: Lang) -> App {
    let mut app = app(lang);
    app.reply(Reply::Scanned(Box::new(Ok(findings(
        sample(),
        Depth::Full,
    )))));
    press(&mut app, KeyCode::Enter);
    app
}

/// A chosen partition of a stand-in file. Nothing reads its contents.
fn probe(path: &Path, partition: u32) -> Probe {
    Probe {
        target: Target::new(
            path.into(),
            Region {
                start: 513 * MIB,
                len: 400 << 30,
                origin: Origin::Gpt(partition),
                label: Some("Photos".into()),
                fs: FsKind::Ext4,
            },
        ),
        seen: Seen {
            model: None,
            serial: None,
            size_bytes: 500 << 30,
            sector_size: 512,
            content: None,
        },
        opened: Opened {
            block_size: 4096,
            warnings: Vec::new(),
        },
    }
}

fn press(app: &mut App, code: KeyCode) {
    app.key(KeyEvent::from(code));
}

fn show(app: &mut App, w: usize, h: usize) -> String {
    let mut s = Screen::new(w, h, app.charset);
    view::draw(app, &mut s);
    s.text()
}

fn snapshot(name: &str, text: &str) {
    let mut settings = insta::Settings::clone_current();
    settings.set_snapshot_path("snapshots");
    settings.set_prepend_module_to_snapshot(false);
    settings.set_omit_expression(true);
    settings.bind(|| insta::assert_snapshot!(name, text));
}

/// Times are shown in local time, which differs between machines.
fn without_times(text: &str) -> String {
    let mut out = String::new();
    for word in text.split_inclusive(' ') {
        let bare = word.trim_end();
        let date = bare.len() == 10 && bare.starts_with("2023-11-");
        let time = bare.len() >= 5
            && bare.bytes().all(|b| b.is_ascii_digit() || b == b':')
            && bare.contains(':');
        if date || time {
            out.push_str(&"_".repeat(bare.len()));
            out.push_str(&word[bare.len()..]);
        } else {
            out.push_str(word);
        }
    }
    out
}

#[test]
fn main_screens_look_as_recorded() {
    snapshot("pick-en", &show(&mut picking(Lang::EN), 80, 24));
    snapshot("pick-ko", &show(&mut picking(Lang::KO), 80, 24));
    let mut app = browsing(Lang::KO);
    press(&mut app, KeyCode::Enter);
    snapshot("files-ko", &without_times(&show(&mut app, 80, 24)));
    let mut app = browsing(Lang::EN);
    app.act(Action::Shape);
    snapshot("flat-en", &without_times(&show(&mut app, 130, 24)));
    app.act(Action::Help);
    snapshot("help-en", &without_times(&show(&mut app, 80, 40)));
    press(&mut app, KeyCode::Esc);
    app.act(Action::Menu);
    snapshot("menu-en", &without_times(&show(&mut app, 80, 17)));
    press(&mut app, KeyCode::Esc);
    app.act(Action::Filter);
    snapshot("filter-en", &without_times(&show(&mut app, 80, 24)));
}

#[test]
fn names_are_readable_and_cannot_control_the_terminal() {
    let mut app = browsing(Lang::KO);
    app.act(Action::Shape);
    let text = show(&mut app, 100, 24);
    assert!(text.contains("/photos/2023/제주.jpg"));
    assert!(text.contains("␛[2J.csv") && !text.contains('\x1b'));
}

#[test]
fn every_function_key_has_a_letter_and_an_escape_digit() {
    use super::{app::KEYS, view::LETTERS};
    for (i, letter) in LETTERS.iter().enumerate() {
        let state = |prepare: &dyn Fn(&mut App)| {
            let mut app = browsing(Lang::EN);
            prepare(&mut app);
            show(&mut app, 90, 30)
        };
        let function = state(&|a| press(a, KeyCode::F(i as u8 + 1)));
        let by_letter = state(&|a| press(a, KeyCode::Char(letter.chars().next().unwrap())));
        assert_eq!(function, by_letter, "{:?}", KEYS[i].0);
        let digit = char::from_digit((i as u32 + 1) % 10, 10).unwrap();
        let escaped = state(&|a| {
            press(a, KeyCode::Esc);
            press(a, KeyCode::Char(digit));
        });
        assert_eq!(function, escaped, "{:?}", KEYS[i].0);
        // Some terminals send Escape and the digit as one Alt key.
        let alt = state(&|a| a.key(KeyEvent::new(KeyCode::Char(digit), KeyModifiers::ALT)));
        assert_eq!(function, alt, "{:?}", KEYS[i].0);
    }
    let mut app = browsing(Lang::EN);
    app.letters = true;
    let last = show(&mut app, 80, 24).lines().last().unwrap().to_owned();
    assert!(
        last.starts_with("?Help") && last.contains("xRescue"),
        "{last}"
    );
}

#[test]
fn the_selected_file_and_marks_survive_every_view() {
    let mut app = browsing(Lang::EN);
    let found = |app: &App| app.found.as_ref().unwrap().path(app.current().unwrap());
    press(&mut app, KeyCode::Char('/'));
    for c in "beach".chars() {
        press(&mut app, KeyCode::Char(c));
    }
    press(&mut app, KeyCode::Enter);
    assert_eq!(found(&app), "/photos/2023/beach.jpg");
    press(&mut app, KeyCode::Char(' '));
    press(&mut app, KeyCode::Up);
    for action in [
        Action::Times,
        Action::Times,
        Action::Shape,
        Action::Shape,
        Action::Language,
    ] {
        app.act(action);
        assert_eq!(found(&app), "/photos/2023/beach.jpg", "{action:?}");
        assert_eq!(app.list.as_ref().unwrap().marked, 1);
    }
    // A full scan replaces a quick one without losing the marks or the place.
    app.reply(Reply::Scanned(Box::new(Ok(findings(
        sample(),
        Depth::Full,
    )))));
    press(&mut app, KeyCode::Enter);
    assert_eq!(found(&app), "/photos/2023/beach.jpg");
    assert_eq!(app.list.as_ref().unwrap().marked_bytes, 5 * MIB);
}

#[test]
fn folders_filters_and_order() {
    let mut app = browsing(Lang::EN);
    // Marking a folder marks everything below it.
    press(&mut app, KeyCode::Char(' '));
    let list = |a: &App| -> Vec<String> {
        let (f, l) = (a.found.as_ref().unwrap(), a.list.as_ref().unwrap());
        l.items
            .iter()
            .map(|i| match i {
                Item::Folder(n) => format!(
                    "{}/ {} {}",
                    f.folders[*n].name, f.folders[*n].count, f.folders[*n].marked
                ),
                Item::File(n) => f.names[*n].clone(),
                _ => "..".into(),
            })
            .collect()
    };
    assert_eq!(list(&app), ["photos/ 3 3", "work/ 2 0"]);
    // Damaged files only: folders that show nothing disappear, marks stay.
    press(&mut app, KeyCode::F(4));
    for code in [
        KeyCode::Down,
        KeyCode::Down,
        KeyCode::Down,
        KeyCode::Down,
        KeyCode::Down,
        KeyCode::Char(' '),
        KeyCode::Right,
        KeyCode::Char(' '),
        KeyCode::Right,
        KeyCode::Right,
        KeyCode::Char(' '),
        KeyCode::Right,
        KeyCode::Char(' '),
        KeyCode::Enter,
    ] {
        press(&mut app, code);
    }
    assert_eq!(list(&app), ["photos/ 1 1"]);
    assert_eq!(app.list.as_ref().unwrap().marked, 3);
    press(&mut app, KeyCode::F(8));
    assert_eq!(app.list.as_ref().unwrap().marked, 0);

    let mut found = findings(sample(), Depth::Full);
    let mut l = Listing::new(&mut found);
    (l.flat, l.sort, l.descending) = (true, SortKey::Size, true);
    l.arrange(&found);
    let sizes: Vec<u64> = l
        .items
        .iter()
        .filter_map(|i| match i {
            Item::File(n) => Some(found.rows[*n].event.size),
            _ => None,
        })
        .collect();
    assert!(sizes.windows(2).all(|w| w[0] >= w[1]) && sizes.len() == 5);
    // Oldest deletion first, and an unknown time last in either direction.
    let order = |l: &Listing| -> Vec<usize> {
        l.times
            .iter()
            .filter_map(|i| {
                if let Item::File(n) = i {
                    Some(*n)
                } else {
                    None
                }
            })
            .collect()
    };
    assert_eq!(order(&l), [2, 0, 1, 3, 4]);
    l.newest_first = true;
    l.arrange_times(&found);
    assert_eq!(order(&l), [3, 0, 1, 2, 4]);
}

#[test]
fn a_bad_date_keeps_the_filter_dialog_open() {
    let mut app = browsing(Lang::EN);
    press(&mut app, KeyCode::F(4));
    press(&mut app, KeyCode::Char('x'));
    press(&mut app, KeyCode::Enter);
    let text = show(&mut app, 80, 24);
    assert!(text.contains("write a date like 2026-01-31"), "{text}");
    assert!(!app.list.as_ref().unwrap().filter.active());
}

#[test]
fn only_visible_rows_are_formatted() {
    let rows = (0..100_000)
        .map(|i| {
            candidate(
                i,
                &format!("/d{}/f{i}.dat", i % 100),
                10,
                "VERIFIED",
                Some(i % 50),
            )
        })
        .collect();
    let mut app = app(Lang::EN);
    app.reply(Reply::Scanned(Box::new(Ok(findings(rows, Depth::Full)))));
    press(&mut app, KeyCode::Enter);
    app.act(Action::Shape);
    press(&mut app, KeyCode::End);
    view::FORMATTED.set(0);
    let text = show(&mut app, 100, 40);
    assert!(view::FORMATTED.get() < 80, "{} rows", view::FORMATTED.get());
    assert!(
        text.contains("f99999.dat") || text.contains("f99"),
        "{text}"
    );
}

#[test]
fn plugging_a_disk_in_keeps_the_cursor_on_the_same_disk() {
    let mut app = picking(Lang::KO);
    app.side = Side::Left;
    let at = app.disk_cursor.at;
    let mut rows = app.disks.as_ref().unwrap().as_ref().unwrap().clone();
    rows.insert(1, disk("/dev/sda", "Stick", "USB", 32 << 30));
    app.reply(Reply::Disks(Ok(rows.clone())));
    assert_eq!(app.disk_cursor.at, at + 1);
    let text = show(&mut app, 100, 24);
    assert!(text.contains("새 디스크가 연결되었습니다: sda"), "{text}");
    assert!(
        text.lines()
            .any(|l| l.contains("Stick") && l.contains("새로")),
        "{text}"
    );
    // Unplugging the opened disk closes its ranges.
    rows.retain(|r| r.path != Path::new("/dev/sdb"));
    app.reply(Reply::Disks(Ok(rows)));
    assert!(app.disk.is_none());
    assert!(show(&mut app, 100, 24).contains("디스크가 빠졌습니다: sdb"));
}

#[test]
fn a_disk_without_permission_stays_listed_with_the_command_to_run() {
    let mut app = picking(Lang::KO);
    let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
    let trouble = Trouble::from(Error::Io(denied));
    app.reply(Reply::Opened(PathBuf::from("/dev/sdb"), Err(trouble)));
    let text = show(&mut app, 120, 30);
    assert!(
        text.contains("관리자 권한이 필요합니다") && text.contains("sdb"),
        "{text}"
    );
    let steps = app.permission_steps(Path::new("/dev/sdb"));
    assert!(steps[1].ends_with(" tui --lang ko --source /dev/sdb"));
    assert_eq!(steps[1].starts_with("sudo "), cfg!(unix));
}

#[test]
fn windows_disk_paths_are_shown_as_numbers() {
    let mut app = app(Lang::KO);
    app.reply(Reply::Disks(Ok(vec![disk(
        r"\\.\PhysicalDrive1",
        "Portable",
        "USB",
        1 << 40,
    )])));
    let text = show(&mut app, 100, 24);
    assert!(
        text.contains("디스크 1") && text.contains("Portable") && text.contains("USB"),
        "{text}"
    );
}

#[test]
fn an_older_console_gets_plain_lines_but_keeps_hangul() {
    let mut app = browsing(Lang::KO);
    app.charset = Charset::PlainLines;
    let text = show(&mut app, 80, 24);
    assert!(text.contains("파일: /") && text.contains("+---"));
    assert!(
        !text.contains(['═', '║', '╔', '─', '·', '►', '█']),
        "{text}"
    );
}

#[test]
fn every_size_can_be_drawn() {
    for (w, h) in (1..150)
        .step_by(13)
        .flat_map(|w| (1..50).step_by(7).map(move |h| (w, h)))
    {
        let mut a = picking(Lang::KO);
        show(&mut a, w, h);
        let mut b = browsing(Lang::EN);
        for action in [Action::Times, Action::Filter, Action::Help, Action::Menu] {
            b.act(action);
            show(&mut b, w, h);
        }
    }
}

#[test]
fn the_mouse_reaches_rows_keys_and_menus() {
    let mut app = browsing(Lang::EN);
    let click = |app: &mut App, needle: &str| {
        let text = show(app, 100, 24);
        let (y, line) = text
            .lines()
            .enumerate()
            .find(|(_, l)| l.contains(needle))
            .unwrap();
        let x = super::text::width(&line[..line.find(needle).unwrap()]);
        app.mouse(MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: x as u16,
            row: y as u16,
            modifiers: KeyModifiers::NONE,
        });
    };
    click(&mut app, "work");
    click(&mut app, "work");
    assert!(show(&mut app, 100, 24).contains("Files: /work"));
    click(&mut app, "Time");
    assert_eq!(app.place, Place::Times);
    click(&mut app, "View");
    click(&mut app, "Tree / flat");
    assert!(show(&mut app, 100, 24).contains("all files"));
}

#[test]
fn a_different_disk_never_continues_the_work() {
    // Without a lost disk an answer about recognition changes nothing.
    let mut app = browsing(Lang::EN);
    app.reply(Reply::Recognized(
        PathBuf::from("/dev/sdc"),
        Ok(Match::Same),
    ));
    assert!(app.lost.is_none() && app.task().is_none() && app.dialogs.is_empty());
}

#[test]
fn no_wording_is_cut_on_a_standard_screen() {
    let found = std::cell::RefCell::new(std::collections::BTreeSet::new());
    for l in Lang::all() {
        let check = |app: &mut App, what: &str| {
            CUT.with_borrow_mut(Vec::clear);
            show(app, 80, 24);
            let cut = CUT.with_borrow(Clone::clone);
            let line = |text| format!("{} {what}: {text}", l.name());
            found.borrow_mut().extend(cut.into_iter().map(line));
        };
        let mut empty = app(l);
        check(&mut empty, "start");
        let mut p = picking(l);
        check(&mut p, "ranges");
        for code in [KeyCode::Up, KeyCode::End] {
            press(&mut p, code);
            check(&mut p, "range notes");
        }
        p.side = Side::Left;
        for _ in 0..4 {
            check(&mut p, "disk");
            press(&mut p, KeyCode::Up);
        }
        press(&mut p, KeyCode::Down);
        press(&mut p, KeyCode::Enter);
        check(&mut p, "path");
        let mut denied = picking(l);
        let error = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        denied.reply(Reply::Opened(
            PathBuf::from("/dev/sdb"),
            Err(Error::Io(error).into()),
        ));
        check(&mut denied, "permission");
        for error in [
            Error::Live("/dev/sdb1 is mounted at /media/disk and can be written to. Run: umount /media/disk".into()),
            Error::Output("x".into()),
            Error::Invalid("catalog belongs to different source bytes".into()),
            Error::Invalid("missing Ext signature at 0x438".into()),
            Error::ResourceLimit("x"),
        ] {
            let mut a = browsing(l);
            a.reply(Reply::Probed(Box::new(Err(error.into()))));
            check(&mut a, "refusal");
        }
        for depth in [Depth::Quick, Depth::Full] {
            let mut a = app(l);
            a.reply(Reply::Scanned(Box::new(Ok(findings(sample(), depth)))));
            check(&mut a, "scan finished");
            press(&mut a, KeyCode::Enter);
            for action in [
                Action::Shape,
                Action::Times,
                Action::Help,
                Action::Filter,
                Action::Sort,
                Action::Find,
                Action::MarkSome,
                Action::UnmarkSome,
                Action::Quit,
                Action::Warnings,
            ] {
                a.act(action);
                check(&mut a, &format!("{action:?}"));
                a.dialogs.clear();
            }
            press(&mut a, KeyCode::Tab);
            check(&mut a, "trace");
            press(&mut a, KeyCode::Esc);
            check(&mut a, "escape hint");
            a.act(Action::Menu);
            for _ in 0..4 {
                check(&mut a, "menu");
                press(&mut a, KeyCode::Right);
            }
        }
    }
    assert!(found.borrow().is_empty(), "{:#?}", found.borrow());
}

/// A result worth looking at: one folder with files in every state, and their history.
fn showcase(depth: Depth) -> Findings {
    let rows = [
        ("budget-2026.xlsx", 48_211, "VERIFIED"),
        ("field-notes.txt", 7_040, "VERIFIED"),
        ("interview-03.wav", 41 * MIB, "PARTIAL"),
        ("map.png", 2_310_004, "VERIFIED"),
        ("measurements.csv", 912_377, "VERIFIED"),
        ("measurements-old.csv", 640_112, "UNVERIFIED"),
        ("slides.pdf", 6_120_448, "VERIFIED"),
        ("thesis-draft.docx", 1_204_551, "VERIFIED"),
    ];
    let candidates = (0..).zip(rows).map(|(i, (name, size, status))| {
        let seq = Some(if i % 3 == 0 { 4 } else { 9 });
        candidate(i, &format!("/research/2026/{name}"), size, status, seq)
    });
    let mut found = findings(candidates.collect(), depth);
    found.warnings.clear();
    for ino in 12..20 {
        let version = |seq, size, links, dtime| Version {
            seq,
            generation: 7,
            size,
            mtime: 1_700_000_000,
            links,
            dtime,
            checksum: Some(true),
            trusted: true,
        };
        let versions = vec![
            version(2, 5_200, 1, 0),
            version(4, 48_211, 1, 0),
            version(4, 0, 0, 1_700_000_240),
        ];
        found.trace.versions.insert(ino, versions);
        let entry = Entry {
            seq: 2,
            directory: 2049,
            name: found.names[ino as usize - 12].clone(),
            checksum: Some(true),
        };
        found.trace.names.insert(ino, vec![entry]);
    }
    found
}

/// Save every screen in every language, with colors, for people to look at. Runs only when
/// NECROFS_SHOTS names a directory. The README pictures are not from here: they show the
/// real program on the stored test images.
#[test]
fn pictures_of_every_screen() {
    use KeyCode::{Char, Down, Enter, Up};
    let Some(root) = std::env::var_os("NECROFS_SHOTS").map(PathBuf::from) else {
        return;
    };
    let folder = tempfile::tempdir().unwrap();
    let stand_in = folder.path().join("sdb");
    std::fs::write(&stand_in, b"stands in for a disk").unwrap();
    for l in Lang::all() {
        let dir = root.join(l.code());
        std::fs::create_dir_all(&dir).unwrap();
        let save = |app: &mut App, name: &str, w: usize, h: usize| {
            let mut s = Screen::new(w, h, app.charset);
            view::draw(app, &mut s);
            let mut bytes = Vec::new();
            s.flush(&mut bytes, None).unwrap();
            let mut terminal = vt100::Parser::new(h as u16, w as u16, 0);
            terminal.process(&bytes);
            let mut colored = Vec::new();
            for row in terminal.screen().rows_formatted(0, w as u16) {
                colored.extend(b"\x1b[0m");
                colored.extend(row);
                colored.push(b'\n');
            }
            std::fs::write(dir.join(format!("{name}.ansi")), colored).unwrap();
            std::fs::write(dir.join(format!("{name}.txt")), s.text()).unwrap();
        };
        let ready = |color: bool| {
            let mut a = picking(l);
            a.theme = super::theme::Theme::new(color);
            a.probe = Some(probe(&stand_in, 2));
            a
        };
        let with_result = |color: bool| {
            let mut a = ready(color);
            a.reply(Reply::Scanned(Box::new(Ok(showcase(Depth::Full)))));
            press(&mut a, Enter);
            let mark = Char(' ');
            for key in [mark, mark, Down, mark, Up, Up] {
                press(&mut a, key);
            }
            a
        };

        save(&mut picking(l), "01-target", 100, 28);
        let mut a = picking(l);
        let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let denied = Trouble::from(Error::Io(denied));
        a.reply(Reply::Opened(PathBuf::from("/dev/sdb"), Err(denied)));
        save(&mut a, "02-permission", 100, 28);
        let mut a = picking(l);
        a.reply(Reply::Probed(Box::new(Err(Error::Live(
            "/dev/sdb1 is mounted at /media/disk and can be written to. Run: umount /media/disk"
                .into(),
        )
        .into()))));
        save(&mut a, "03-in-use", 100, 28);

        let mut a = ready(true);
        // Only the wording is drawn here. Nothing opens this path.
        a.probe.as_mut().unwrap().target.path = PathBuf::from("/dev/sdb");
        a.catalog = PathBuf::from("/recovery/sdb-p2.necrofs.sqlite");
        a.act(Action::Scan);
        save(&mut a, "04-confirm", 80, 24);
        a.dialogs.clear();
        a.probe = Some(probe(&stand_in, 2));
        a.engine.pretend(Task::Scan(Depth::Full), |progress| {
            for name in ["journal_blocks", "metadata_groups"] {
                progress.phase(name, "", 1).unwrap().advance().unwrap();
            }
            progress.found(8);
            progress.unreadable(2);
            let mut phase = progress.phase("free_block_sweep", "", 100_000).unwrap();
            for step in 0..15 {
                phase.set(50_000 + step * 800).unwrap();
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        });
        for _ in 0..12 {
            a.tick();
            std::thread::sleep(std::time::Duration::from_millis(110));
        }
        save(&mut a, "05-progress", 80, 24);
        a.engine.job = None;
        for (depth, name) in [
            (Depth::Quick, "06-quick-finished"),
            (Depth::Full, "07-full-finished"),
        ] {
            let mut a = ready(true);
            a.reply(Reply::Scanned(Box::new(Ok(showcase(depth)))));
            save(&mut a, name, 80, 24);
        }

        let mut a = with_result(true);
        save(&mut a, "08-files", 100, 28);
        save(&mut a, "09-files-80x24", 80, 24);
        save(&mut a, "10-files-wide", 140, 30);
        save(&mut a, "11-files-narrow", 50, 16);
        press(&mut a, KeyCode::Tab);
        save(&mut a, "12-folder-narrow", 50, 16);
        press(&mut a, KeyCode::Tab);
        for (action, name) in [
            (Action::Filter, "13-filter"),
            (Action::Sort, "14-sort"),
            (Action::Find, "15-find"),
            (Action::Menu, "16-menu"),
            (Action::Help, "17-help"),
            (Action::Quit, "18-quit"),
        ] {
            a.act(action);
            save(&mut a, name, 80, 24);
            a.dialogs.clear();
        }
        let page = "Station 7, 14:20\nwater level 1.42 m, clear\n\tsample A\u{2} kept cold\n";
        for (hex, name) in [(false, "19-preview-text"), (true, "20-preview-hex")] {
            let path = "/research/2026/interview-03.wav".to_owned();
            let mut p = Preview::new(2, path, l.state("PARTIAL").to_owned());
            p.hex = Some(hex);
            a.preview = Some(p);
            let bytes = page.repeat(400).into_bytes();
            a.reply(Reply::Read(Ok(Slice {
                row: 2,
                start: 0,
                size: bytes.len() as u64,
                bytes,
                damaged: vec![[96, 200]],
                holes: vec![[320, 400]],
                matches: Some(true),
            })));
            save(&mut a, name, 80, 24);
        }
        a.preview = None;
        a.act(Action::Times);
        save(&mut a, "21-timeline", 100, 28);
        save(&mut a, "22-timeline-80x24", 80, 24);
        press(&mut a, KeyCode::Tab);
        save(&mut a, "23-trace-narrow", 50, 16);
        press(&mut a, KeyCode::Tab);
        a.act(Action::Times);
        a.act(Action::Recover);
        let answer = Preflight {
            required: 9_800_000,
            available: 200 << 30,
        };
        a.reply(Reply::Checked(a.check.ticket, Ok(answer)));
        save(&mut a, "24-recover", 80, 24);
        a.dialogs.clear();
        let manifest = serde_json::json!({"files": [
            {"status": "VERIFIED", "ok": true},
            {"status": "VERIFIED", "ok": true},
            {"status": "PARTIAL", "ok": false},
        ]});
        a.reply(Reply::Exported(Ok(Exported::Folder {
            folder: PathBuf::from("/recovery/recovered"),
            manifest,
        })));
        settle(&mut a);
        save(&mut a, "25-recovered", 80, 24);

        let mut a = ready(true);
        a.lose_with(Some(Depth::Full));
        save(&mut a, "26-disconnected", 80, 24);
        a.reply(Reply::Recognized(
            PathBuf::from("/dev/sdc"),
            Ok(Match::Unsure),
        ));
        save(&mut a, "27-same-disk", 80, 24);
        save(&mut with_result(false), "28-no-color", 80, 24);
        let mut a = with_result(true);
        a.charset = Charset::PlainLines;
        save(&mut a, "29-plain-lines", 80, 24);
        let mut a = ready(true);
        a.reply(Reply::Scanned(Box::new(Ok(findings(
            Vec::new(),
            Depth::Full,
        )))));
        save(&mut a, "30-nothing-found", 80, 24);
    }
}

/// Hand replies to the screen until no job is left.
fn wait(app: &mut App) {
    while app.task().is_some() {
        let reply = app
            .engine
            .replies
            .recv_timeout(std::time::Duration::from_secs(120));
        app.reply(reply.expect("the job answers"));
    }
}

#[test]
fn an_unplugged_disk_stops_the_scan_and_continues_only_after_a_check() {
    use super::region::images::unpack;
    let dir = tempfile::tempdir().unwrap();
    // Image files play the disks. Their names change as real ones do when plugged in again.
    let path = |name: &str| dir.path().join(name);
    unpack("images/F1/deleted.img.zst", &path("first"));
    let row = |name: &str| disk(path(name).to_str().unwrap(), "Portable", "USB", 64 * MIB);
    let mut app = App::new(Lang::EN, true, dir.path());
    app.reply(Reply::Disks(Ok(vec![row("first")])));
    app.engine.open(path("first"), false);
    wait(&mut app);
    press(&mut app, KeyCode::Enter);
    wait(&mut app);
    assert!(show(&mut app, 80, 24).contains("Confirm target and scan"));
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Enter);
    assert_eq!(app.task(), Some(Task::Scan(Depth::Full)));

    app.reply(Reply::Disks(Ok(Vec::new())));
    let text = show(&mut app, 80, 24);
    assert!(
        text.contains("disconnected") && app.lost.is_some(),
        "{text}"
    );
    wait(&mut app);
    assert!(
        app.found.is_none(),
        "an interrupted scan must not show results"
    );
    assert!(show(&mut app, 80, 24).contains("Plug it in again to continue"));

    // Another disk of the same size is refused, and the wait goes on.
    unpack("images/F2/deleted.img.zst", &path("other"));
    app.reply(Reply::Disks(Ok(vec![row("other")])));
    wait(&mut app);
    assert!(show(&mut app, 80, 24).contains("A different disk"));
    press(&mut app, KeyCode::Enter);
    assert!(app.lost.is_some());
    app.reply(Reply::Disks(Ok(vec![row("other")])));
    assert!(
        app.task().is_none(),
        "the same wrong disk is not examined again"
    );

    // The right contents under a new name: no serial number proves it, so the user decides.
    std::fs::copy(path("first"), path("second")).unwrap();
    app.reply(Reply::Disks(Ok(vec![row("other"), row("second")])));
    wait(&mut app);
    assert!(show(&mut app, 80, 24).contains("Is this the same disk?"));
    press(&mut app, KeyCode::Left);
    press(&mut app, KeyCode::Enter);
    wait(&mut app);
    assert!(show(&mut app, 80, 24).contains("Full scan finished"));
    assert_eq!(app.found.as_ref().unwrap().rows.len(), 9);
    assert_eq!(app.probe.as_ref().unwrap().target.path, path("second"));
    assert!(app.lost.is_none());
}

#[test]
fn a_stopped_full_scan_is_offered_again_and_goes_on() {
    use super::region::images::unpack;
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("disk.img");
    unpack("images/F1/deleted.img.zst", &image);
    let mut app = App::new(Lang::EN, true, dir.path());
    app.engine.open(image.clone(), false);
    wait(&mut app);
    press(&mut app, KeyCode::Enter);
    wait(&mut app);
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Enter);
    // The journal has been read and saved when the search of free space begins.
    let monitor = std::sync::Arc::clone(&app.engine.scan_job.as_ref().unwrap().monitor);
    *monitor.stop_at.lock().unwrap() = Some("orphan_map_blocks");
    wait(&mut app);
    let text = show(&mut app, 80, 24);
    assert!(
        text.contains("Progress is kept") && app.found.is_none(),
        "{text}"
    );
    // The next dialog says so and offers the full scan first.
    press(&mut app, KeyCode::F(2));
    let text = show(&mut app, 80, 30);
    assert!(
        text.contains("An earlier full scan was interrupted"),
        "{text}"
    );
    assert!(text.contains("(*) Full scan"), "{text}");
    press(&mut app, KeyCode::Enter);
    wait(&mut app);
    let text = show(&mut app, 80, 24);
    assert!(
        text.contains("Continued from the interrupted scan"),
        "{text}"
    );
    assert_eq!(app.found.as_ref().unwrap().rows.len(), 9);
    assert!(!super::link::unfinished(&app.catalog));
}

#[test]
fn progress_shows_speed_and_unreadable_ranges() {
    let mut app = browsing(Lang::EN);
    let folder = tempfile::tempdir().unwrap();
    std::fs::write(folder.path().join("disk"), b"x").unwrap();
    app.probe = Some(probe(&folder.path().join("disk"), 1));
    app.engine.pretend(Task::Scan(Depth::Full), |progress| {
        progress.unreadable(3);
        let mut phase = progress.phase("source_hash_bytes", "", 100 * MIB).unwrap();
        for done in 0..12 {
            phase.set(done * MIB).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(150));
        }
    });
    let mut text = String::new();
    for _ in 0..15 {
        app.tick();
        text = show(&mut app, 80, 24);
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let speed = app.speed().expect("a measured speed");
    assert!((MIB..20 * MIB).contains(&speed), "{speed}");
    assert!(
        text.contains("Speed ") && text.contains("Unreadable ranges 3"),
        "{text}"
    );
}

use crate::fs_fat::tests::image as fat_image;

/// A FAT or exFAT range goes through the same door as Ext: open, scan, preview and the
/// trace panel, which says how the file was found and that it is not verified.
#[test]
fn an_exfat_volume_is_scanned_previewed_and_explained() {
    let dir = tempfile::tempdir().unwrap();
    let mut x = fat_image::ExFat::new();
    let data = fat_image::pattern(9000, 1);
    let e = x.file(x.root, "old photo.jpg", &data, false, false);
    x.delete(&e);
    let image = dir.path().join("stick.img");
    std::fs::write(&image, &x.img).unwrap();
    let mut permissions = std::fs::metadata(&image).unwrap().permissions();
    permissions.set_readonly(true);
    std::fs::set_permissions(&image, permissions).unwrap();
    let opened = super::link::open(&image, None, None).unwrap();
    assert_eq!(opened.block_size, 4096);
    assert!(opened.warnings.iter().any(|w| w.starts_with("NO_JOURNAL")));
    let progress = crate::progress::Progress::new(false);
    let catalog = dir.path().join("c.sqlite");
    for depth in [Depth::Quick, Depth::Full] {
        let scanned =
            super::link::scan(&image, None, &catalog, depth, &[], None, &progress).unwrap();
        assert_eq!(scanned.rows.len(), 1);
        let row = &scanned.rows[0];
        assert_eq!(row.event.status, "UNVERIFIED");
        let mut bytes = Vec::new();
        let hash =
            super::link::stream(&image, None, row.event.clone(), &mut bytes, None, &progress)
                .unwrap();
        assert_eq!(bytes, data);
        assert_eq!(hash, row.content_sha256);
        let found = Findings::new(depth, scanned.rows, scanned.warnings, scanned.trace);
        for (lang, heading, flag) in [
            (
                Lang::EN,
                "■ How the file was found",
                "cluster chain left in the FAT",
            ),
            (Lang::KO, "■ 찾은 방법", "FAT에 남은 클러스터 연결"),
        ] {
            let text: Vec<String> = super::trace::describe(&found, 0, 4096, lang, 200)
                .into_iter()
                .map(|l| l.text)
                .collect();
            assert!(text.iter().any(|t| t.contains(heading)), "{text:#?}");
            assert!(text.iter().any(|t| t.contains(flag)), "{text:#?}");
        }
    }
    assert!(catalog.exists());
}

#[test]
fn an_ntfs_volume_is_scanned_previewed_and_explained() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = crate::fs_ntfs::tests::image::NtfsBuilder::new("TUI");
    let data = b"resident NTFS preview bytes";
    b.add_deleted_resident(5, "memo.txt", data, None, Some(1_781_525_000));
    let image = dir.path().join("win.img");
    std::fs::write(&image, b.finish()).unwrap();
    let mut permissions = std::fs::metadata(&image).unwrap().permissions();
    permissions.set_readonly(true);
    std::fs::set_permissions(&image, permissions).unwrap();
    let opened = super::link::open(&image, None, None).unwrap();
    assert_eq!(opened.block_size, 4096);
    assert!(
        opened
            .warnings
            .iter()
            .any(|w| w.starts_with("NTFS_EVIDENCE"))
    );
    let progress = crate::progress::Progress::new(false);
    let catalog = dir.path().join("ntfs.sqlite");
    for depth in [Depth::Quick, Depth::Full] {
        let scanned =
            super::link::scan(&image, None, &catalog, depth, &[], None, &progress).unwrap();
        assert_eq!(scanned.rows.len(), 1);
        let row = &scanned.rows[0];
        assert_eq!(row.event.evidence.confidence, "MFT_RESIDENT");
        let mut bytes = Vec::new();
        let hash =
            super::link::stream(&image, None, row.event.clone(), &mut bytes, None, &progress)
                .unwrap();
        assert_eq!(bytes, data);
        assert_eq!(hash, row.content_sha256);
        let found = Findings::new(depth, scanned.rows, scanned.warnings, scanned.trace);
        for (lang, heading, flag) in [
            (
                Lang::EN,
                "■ How the file was found",
                "stored inline inside the MFT record",
            ),
            (Lang::KO, "■ 찾은 방법", "MFT 기록 안에 직접 저장됨"),
        ] {
            let text: Vec<String> = super::trace::describe(&found, 0, 4096, lang, 200)
                .into_iter()
                .map(|l| l.text)
                .collect();
            assert!(text.iter().any(|t| t.contains(heading)), "{text:#?}");
            assert!(text.iter().any(|t| t.contains(flag)), "{text:#?}");
        }
    }
    assert!(catalog.exists());
}

#[test]
fn partition_editor_stages_undos_discards_and_writes_with_confirmation() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("tui_part.img");
    let size = 32 * MIB;
    {
        let f = std::fs::File::create(&img).unwrap();
        f.set_len(size).unwrap();
    }
    let orig = std::fs::read(&img).unwrap();

    let open_app = |lang: Lang| {
        let mut a = app(lang);
        a.reply(Reply::Opened(
            img.clone(),
            Ok(Disk {
                path: img.clone(),
                size,
                regions: Vec::new(),
                refused: Vec::new(),
                notes: Vec::new(),
                deep: false,
            }),
        ));
        a.side = Side::Right;
        a
    };

    // 1. Open with `p`, stage init GPT, press Esc -> DiscardConfirm -> discard leaves .img untouched.
    let mut a = open_app(Lang::EN);
    press(&mut a, KeyCode::Char('p'));
    assert!(a.part_editor.is_some());
    press(&mut a, KeyCode::Char('i'));
    press(&mut a, KeyCode::Enter);
    assert_eq!(a.part_editor.as_ref().unwrap().plan.pending(), 1);
    press(&mut a, KeyCode::Esc); // opens DiscardConfirm (default button is Stay)
    press(&mut a, KeyCode::Enter); // Stay keeps staged changes
    assert!(a.part_editor.is_some());
    assert_eq!(a.part_editor.as_ref().unwrap().plan.pending(), 1);
    press(&mut a, KeyCode::Esc); // reopen DiscardConfirm
    press(&mut a, KeyCode::Left); // select Discard
    press(&mut a, KeyCode::Enter); // confirms Discard
    assert!(a.part_editor.is_none());
    assert_eq!(std::fs::read(&img).unwrap(), orig);

    // 2. Stage init GPT -> add -> delete -> undo delete -> wrong confirm writes 0 bytes -> right confirm writes GPT + disk-only notice.
    let mut a = open_app(Lang::EN);
    press(&mut a, KeyCode::Char('p'));
    press(&mut a, KeyCode::Char('i'));
    press(&mut a, KeyCode::Enter); // init GPT
    press(&mut a, KeyCode::Char('a'));
    press(&mut a, KeyCode::Enter); // add default linux partition
    assert_eq!(a.part_editor.as_ref().unwrap().plan.pending(), 2);
    assert_eq!(
        a.part_editor.as_ref().unwrap().plan.after.entries().len(),
        1
    );
    // Row 0 is the 34..=2047 alignment gap; row 1 is the newly added 1 MiB-aligned partition.
    press(&mut a, KeyCode::Home);
    press(&mut a, KeyCode::Down);
    press(&mut a, KeyCode::Char('d')); // stage delete
    assert_eq!(a.part_editor.as_ref().unwrap().plan.pending(), 3);
    assert_eq!(
        a.part_editor.as_ref().unwrap().plan.after.entries().len(),
        0
    );
    press(&mut a, KeyCode::Char('u')); // undo delete
    assert_eq!(a.part_editor.as_ref().unwrap().plan.pending(), 2);
    assert_eq!(
        a.part_editor.as_ref().unwrap().plan.after.entries().len(),
        1
    );

    // Render one frame in English and Korean to ensure clean layout with no panics.
    let mut scr = Screen::new(100, 30, Charset::Full);
    view::draw(&mut a, &mut scr);
    a.lang = Lang::KO;
    let mut scr_ko = Screen::new(100, 30, Charset::Full);
    view::draw(&mut a, &mut scr_ko);
    a.lang = Lang::EN;

    // Wrong confirmation string writes 0 bytes.
    press(&mut a, KeyCode::Char('w'));
    for ch in "wrong.img".chars() {
        press(&mut a, KeyCode::Char(ch));
    }
    press(&mut a, KeyCode::Enter);
    assert_eq!(std::fs::read(&img).unwrap(), orig);
    press(&mut a, KeyCode::Enter); // dismiss error dialog

    // Exact filename confirmation writes valid GPT, shows disk-only notice, and triggers reload.
    press(&mut a, KeyCode::Char('w'));
    for ch in "tui_part.img".chars() {
        press(&mut a, KeyCode::Char(ch));
    }
    press(&mut a, KeyCode::Enter);
    let written_bytes = std::fs::read(&img).unwrap();
    assert_eq!(&written_bytes[510..512], &[0x55, 0xaa]);
    assert_eq!(&written_bytes[512..520], b"EFI PART");
    assert_eq!(
        &written_bytes[written_bytes.len() - 512..written_bytes.len() - 504],
        b"EFI PART"
    );
    // Draw Result dialog and confirm disk-only notice and backup path are shown.
    let shown_en = show(&mut a, 100, 30);
    assert!(
        shown_en.contains("kernel was not") && shown_en.contains("notified; re-plug"),
        "{shown_en}"
    );
    assert!(shown_en.contains(".nfpart"), "{shown_en}");
    // Dismiss Result dialog -> editor closes cleanly and app.engine.job is reloading app.disk.
    press(&mut a, KeyCode::Enter);
    assert!(a.part_editor.is_none());
    assert!(a.engine.job.is_some(), "reload job should have started");
    let reply = a
        .engine
        .replies
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    a.reply(reply);
    assert_eq!(a.disk.as_ref().unwrap().as_ref().unwrap().regions.len(), 1);
}

#[test]
fn partition_editor_resizes_ext4_partition_with_confirmation() {
    use std::io::{Read, Seek, SeekFrom, Write};
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("tui_resize.img");
    let packed = std::fs::File::open(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/images/F2/before.img.zst"),
    )
    .unwrap();
    let mut decoder = ruzstd::decoding::StreamingDecoder::new(packed).unwrap();
    let mut f2_raw = Vec::new();
    decoder.read_to_end(&mut f2_raw).unwrap();
    let orig_part_len = f2_raw.len() as u64; // 64 MiB
    let disk_size = 72 * MIB;

    // Build a minimal valid GPT disk placing Ext4 F2 at offset 1 MiB.
    {
        let mut f = std::fs::File::create(&img).unwrap();
        f.set_len(disk_size).unwrap();
        f.seek(SeekFrom::Start(MIB)).unwrap();
        f.write_all(&f2_raw).unwrap();
        let last_lba = disk_size / 512 - 1;
        let mut mbr = [0u8; 512];
        mbr[510..512].copy_from_slice(&[0x55, 0xaa]);
        mbr[446 + 4] = 0xee;
        mbr[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        mbr[446 + 12..446 + 16].copy_from_slice(&(last_lba as u32).to_le_bytes());
        f.seek(SeekFrom::Start(0)).unwrap();
        f.write_all(&mbr).unwrap();
        let mut entries = vec![0u8; 128 * 128];
        let e = &mut entries[..128];
        e[0..16]
            .copy_from_slice(b"\xaf\x3d\xc6\x0f\x83\x84\x72\x47\x8e\x79\x3d\x69\xd8\x47\x7d\xe4");
        e[16] = 1;
        let start_lba = MIB / 512;
        let end_lba = start_lba + orig_part_len / 512 - 1;
        e[32..40].copy_from_slice(&start_lba.to_le_bytes());
        e[40..48].copy_from_slice(&end_lba.to_le_bytes());
        let crc = |b: &[u8]| {
            let mut c = flate2::Crc::new();
            c.update(b);
            c.sum()
        };
        let ecrc = crc(&entries);
        for (hdr_lba, alt_lba, tbl_lba) in [(1u64, last_lba, 2u64), (last_lba, 1u64, last_lba - 32)]
        {
            let mut h = [0u8; 512];
            h[0..8].copy_from_slice(b"EFI PART");
            h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
            h[12..16].copy_from_slice(&92u32.to_le_bytes());
            h[24..32].copy_from_slice(&hdr_lba.to_le_bytes());
            h[32..40].copy_from_slice(&alt_lba.to_le_bytes());
            h[40..48].copy_from_slice(&34u64.to_le_bytes());
            h[48..56].copy_from_slice(&(last_lba - 33).to_le_bytes());
            h[56..72].copy_from_slice(&[9u8; 16]);
            h[72..80].copy_from_slice(&tbl_lba.to_le_bytes());
            h[80..84].copy_from_slice(&128u32.to_le_bytes());
            h[84..88].copy_from_slice(&128u32.to_le_bytes());
            h[88..92].copy_from_slice(&ecrc.to_le_bytes());
            let hc = crc(&h[..92]);
            h[16..20].copy_from_slice(&hc.to_le_bytes());
            f.seek(SeekFrom::Start(hdr_lba * 512)).unwrap();
            f.write_all(&h).unwrap();
            f.seek(SeekFrom::Start(tbl_lba * 512)).unwrap();
            f.write_all(&entries).unwrap();
        }
        f.sync_all().unwrap();
    }

    let expected_json: serde_json::Value = serde_json::from_slice(
        &std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/images/F2/expected.json"),
        )
        .unwrap(),
    )
    .unwrap();

    let mut a = app(Lang::EN);
    a.reply(Reply::Opened(
        img.clone(),
        Ok(Disk {
            path: img.clone(),
            size: disk_size,
            regions: Vec::new(),
            refused: Vec::new(),
            notes: Vec::new(),
            deep: false,
        }),
    ));
    a.side = Side::Right;

    // Open Partition Editor with `p`, select partition 1 (row 1 after initial alignment gap), press `s`.
    press(&mut a, KeyCode::Char('p'));
    assert!(a.part_editor.is_some());
    press(&mut a, KeyCode::Home);
    press(&mut a, KeyCode::Down);
    press(&mut a, KeyCode::Char('s'));
    // Clear prefilled size and type `32MiB`.
    for _ in 0..20 {
        press(&mut a, KeyCode::Backspace);
    }
    for ch in "32MiB".chars() {
        press(&mut a, KeyCode::Char(ch));
    }
    press(&mut a, KeyCode::Enter);
    let editor = a.part_editor.as_ref().unwrap();
    assert_eq!(editor.plan.pending(), 1);
    assert_eq!(editor.plan.pending_resizes.len(), 1);
    assert_eq!(editor.plan.pending_resizes[0].plan.direction, "shrink");
    assert_eq!(editor.plan.pending_resizes[0].target_len, 32 * MIB);

    // Confirm write with exact filename.
    let shown_stage = show(&mut a, 100, 30);
    assert!(shown_stage.contains("RESIZE"), "{shown_stage}");
    press(&mut a, KeyCode::Char('w'));
    for ch in "tui_resize.img".chars() {
        press(&mut a, KeyCode::Char(ch));
    }
    press(&mut a, KeyCode::Enter);
    let shown_done = show(&mut a, 100, 30);
    assert!(shown_done.contains(".nfpart"), "{shown_done}");

    // Verify GPT partition 1 shrunk to 32 MiB and every live file matches F2 expected SHA-256.
    let plan_after = crate::part::PartPlan::load(&img).unwrap();
    assert_eq!(plan_after.before.entries()[0].len_bytes(512), 32 * MIB);
    let meta = std::fs::metadata(&img).unwrap();
    let mut reader = crate::safety::reader::BlockReader::open_raw(&img, &meta).unwrap();
    reader.narrow(MIB, 32 * MIB).unwrap();
    let sb = crate::fs_ext::superblock::Superblock::read(&mut reader).unwrap();
    assert_eq!(sb.block_count * u64::from(sb.block_size), 32 * MIB);
    let live_entries = crate::fs_ext::live::walk(&mut reader, &sb).unwrap();
    let live_map: std::collections::BTreeMap<_, _> = live_entries
        .into_iter()
        .filter(|e| e.kind == "file")
        .map(|e| (e.path, (e.sha256, e.size)))
        .collect();
    let rows = expected_json["files"]
        .as_array()
        .or_else(|| expected_json.as_array())
        .unwrap();
    for row in rows {
        if row.get("kind").and_then(|v| v.as_str()) == Some("dir") {
            continue;
        }
        if let (Some(p), Some(h)) = (
            row.get("path").and_then(|v| v.as_str()),
            row.get("sha256").and_then(|v| v.as_str()),
        ) {
            let (got_h, _) = live_map.get(p).unwrap_or_else(|| panic!("missing {p}"));
            assert_eq!(got_h.as_deref(), Some(h), "hash mismatch for {p}");
        }
    }
}

#[test]
fn partition_editor_inits_adds_and_formats_ext4_with_confirmation() {
    use std::io::{Read, Seek, SeekFrom};
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("tui_format.img");
    let size = 32 * MIB;
    {
        let f = std::fs::File::create(&img).unwrap();
        f.set_len(size).unwrap();
    }

    let mut a = app(Lang::EN);
    a.reply(Reply::Opened(
        img.clone(),
        Ok(Disk {
            path: img.clone(),
            size,
            regions: Vec::new(),
            refused: Vec::new(),
            notes: Vec::new(),
            deep: false,
        }),
    ));
    a.side = Side::Right;

    // Open Partition Editor with `p`, stage init GPT (`i`), add partition (`a`), then format (`f`).
    press(&mut a, KeyCode::Char('p'));
    press(&mut a, KeyCode::Char('i'));
    press(&mut a, KeyCode::Enter);
    press(&mut a, KeyCode::Char('a'));
    press(&mut a, KeyCode::Enter);

    // Select partition 1 (row 1 after alignment gap) and open Format dialog with `f`.
    press(&mut a, KeyCode::Home);
    press(&mut a, KeyCode::Down);
    press(&mut a, KeyCode::Char('f'));

    // Choices: 0=FAT32 (default), 1=exFAT, 2=Ext4, 3=NTFS, 4=FAT16.
    press(&mut a, KeyCode::Down);
    press(&mut a, KeyCode::Down);
    press(&mut a, KeyCode::Char(' ')); // select Ext4
    // Advance past NTFS, FAT16 to Volume label text field.
    press(&mut a, KeyCode::Down);
    press(&mut a, KeyCode::Down);
    press(&mut a, KeyCode::Down);
    for ch in "TUIFORMAT".chars() {
        press(&mut a, KeyCode::Char(ch));
    }
    press(&mut a, KeyCode::Down); // Stage format button
    press(&mut a, KeyCode::Enter);

    assert_eq!(a.part_editor.as_ref().unwrap().plan.pending(), 3);
    // Render one frame in both English and Korean to ensure clean layout with no panics.
    let mut scr_en = Screen::new(100, 30, Charset::Full);
    view::draw(&mut a, &mut scr_en);
    a.lang = Lang::KO;
    let mut scr_ko = Screen::new(100, 30, Charset::Full);
    view::draw(&mut a, &mut scr_ko);
    a.lang = Lang::EN;

    // Apply via typed confirmation modal (`w`).
    press(&mut a, KeyCode::Char('w'));
    for ch in "tui_format.img".chars() {
        press(&mut a, KeyCode::Char(ch));
    }
    press(&mut a, KeyCode::Enter);
    let shown_done = show(&mut a, 100, 30);
    assert!(shown_done.contains(".nfpart"), "{shown_done}");

    // Verify GPT partition 1 via `crate::check` (necrofs check) and `/sbin/e2fsck -fn`.
    let plan_after = crate::part::PartPlan::load(&img).unwrap();
    let entry = &plan_after.before.entries()[0];
    let start = entry.start_byte(plan_after.sector_size);
    let len = entry.len_bytes(plan_after.sector_size);
    assert_eq!(
        crate::part::gpt::format_guid(&entry.type_guid),
        crate::part::gpt::GUID_LINUX_FS
    );
    let meta = std::fs::metadata(&img).unwrap();
    let mut reader = crate::safety::reader::BlockReader::open_raw(&img, &meta).unwrap();
    reader.narrow(start, len).unwrap();
    let check_out = crate::check::ext::check(&reader);
    assert!(
        check_out.issues.is_empty(),
        "necrofs check issues on TUI-formatted Ext4: {:#?}",
        check_out.issues
    );

    let e2fsck = Path::new("/sbin/e2fsck");
    assert!(e2fsck.exists(), "expected /sbin/e2fsck to be installed");
    let slice_path = dir.path().join("p1.ext4");
    let mut src = std::fs::File::open(&img).unwrap();
    src.seek(SeekFrom::Start(start)).unwrap();
    let mut dst = std::fs::File::create(&slice_path).unwrap();
    std::io::copy(&mut src.take(len), &mut dst).unwrap();
    dst.sync_all().unwrap();
    let out = std::process::Command::new(e2fsck)
        .arg("-fn")
        .arg(&slice_path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "/sbin/e2fsck -fn failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn tui_copy_local_file_to_ext4_requires_typed_confirmation_and_writes() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("f1_tui.img");
    let zst = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/images/F1/before.img.zst");
    let zst_bytes = std::fs::read(&zst).unwrap();
    let mut decoder = ruzstd::decoding::StreamingDecoder::new(zst_bytes.as_slice()).unwrap();
    let mut out = std::fs::File::create(&img).unwrap();
    std::io::copy(&mut decoder, &mut out).unwrap();
    out.sync_all().unwrap();
    let img_len = std::fs::metadata(&img).unwrap().len();

    let local_dir = dir.path().join("local");
    std::fs::create_dir(&local_dir).unwrap();
    let payload = b"tui-mount-free-copy-payload-123456";
    std::fs::write(local_dir.join("note.txt"), payload).unwrap();

    let mut a = app(Lang::EN);
    a.place = Place::Files;
    a.side = Side::Right;
    a.folder = super::files::Folder::open(&local_dir);
    a.folder.select(std::ffi::OsStr::new("note.txt"));
    a.catalog = dir.path().join("tui_copy.sqlite");
    a.probe = Some(Probe {
        target: Target::new(
            img.clone(),
            Region {
                start: 0,
                len: img_len,
                origin: Origin::Whole,
                label: None,
                fs: FsKind::Ext4,
            },
        ),
        seen: Seen {
            model: None,
            serial: None,
            size_bytes: img_len,
            sector_size: 512,
            content: None,
        },
        opened: Opened {
            block_size: 4096,
            warnings: Vec::new(),
        },
    });
    a.writable_fs = crate::fs_write::probe_writable_fs(&img, 0, img_len);
    assert_eq!(a.writable_fs, Some("ext4"));

    // Press `P` to open mandatory typed confirmation modal.
    let before_bytes = std::fs::read(&img).unwrap();
    press(&mut a, KeyCode::Char('P'));
    let shown = show(&mut a, 100, 30);
    assert!(shown.contains("Copy local file to disk"), "{shown}");
    assert!(shown.contains("note.txt"), "{shown}");
    assert!(shown.contains("Disk-only write"), "{shown}");

    // Wrong confirmation name must refuse and leave disk untouched.
    for ch in "wrong.txt".chars() {
        press(&mut a, KeyCode::Char(ch));
    }
    press(&mut a, KeyCode::Enter);
    let shown_err = show(&mut a, 100, 30);
    assert!(shown_err.contains("does not match"), "{shown_err}");
    assert_eq!(std::fs::read(&img).unwrap(), before_bytes);

    // Clear input and type exact filename `note.txt`.
    a.key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
    for ch in "note.txt".chars() {
        press(&mut a, KeyCode::Char(ch));
    }
    press(&mut a, KeyCode::Enter);

    // Verify file was written to disk and is readable via Ext4 live walk.
    let meta = std::fs::metadata(&img).unwrap();
    let mut reader = crate::safety::reader::BlockReader::open_raw(&img, &meta).unwrap();
    let sb = crate::fs_ext::superblock::Superblock::read(&mut reader).unwrap();
    let live = crate::fs_ext::live::walk(&mut reader, &sb).unwrap();
    let entry = live
        .iter()
        .find(|e| e.path == "/note.txt")
        .expect("/note.txt should exist after TUI copy");
    assert_eq!(entry.size, payload.len() as u64);
    let expected_hash = {
        use sha2::{Digest, Sha256};
        format!("{:x}", Sha256::digest(payload))
    };
    assert_eq!(entry.sha256.as_deref(), Some(expected_hash.as_str()));
}

#[test]
fn probe_writable_fs_enables_ntfs_hfs_and_refuses_apfs_bitlocker() {
    let dir = tempfile::tempdir().unwrap();

    // Minimal valid NTFS boot sector header.
    let mut ntfs = vec![0u8; 64 * 1024];
    ntfs[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
    ntfs[3..11].copy_from_slice(b"NTFS    ");
    ntfs[0x0B..0x0D].copy_from_slice(&512u16.to_le_bytes());
    ntfs[0x0D] = 8;
    ntfs[0x15] = 0xF8;
    ntfs[0x28..0x30].copy_from_slice(&127u64.to_le_bytes());
    ntfs[0x30..0x38].copy_from_slice(&4u64.to_le_bytes());
    ntfs[0x38..0x40].copy_from_slice(&2u64.to_le_bytes());
    ntfs[0x40] = 0xF6;
    ntfs[0x44] = 1;
    ntfs[0x1FE..0x200].copy_from_slice(&[0x55, 0xAA]);
    let p_ntfs = dir.path().join("ntfs.img");
    std::fs::write(&p_ntfs, &ntfs).unwrap();
    assert_eq!(
        crate::fs_write::probe_writable_fs(&p_ntfs, 0, ntfs.len() as u64),
        Some("ntfs")
    );

    // Minimal HFS+ and HFSX volume headers.
    for (sig, ver, want, name) in [
        (0x482Bu16, 4u16, Some("hfs+"), "hfsplus.img"),
        (0x4858u16, 5u16, Some("hfsx"), "hfsx.img"),
    ] {
        let mut hfs = vec![0u8; 8192];
        hfs[1024..1026].copy_from_slice(&sig.to_be_bytes());
        hfs[1026..1028].copy_from_slice(&ver.to_be_bytes());
        hfs[1024 + 0x28..1024 + 0x2C].copy_from_slice(&4096u32.to_be_bytes());
        hfs[1024 + 0x2C..1024 + 0x30].copy_from_slice(&2u32.to_be_bytes());
        let p = dir.path().join(name);
        std::fs::write(&p, &hfs).unwrap();
        assert_eq!(
            crate::fs_write::probe_writable_fs(&p, 0, hfs.len() as u64),
            want
        );
    }

    // APFS container header -> None.
    let mut apfs = vec![0u8; 4096];
    apfs[0x20..0x24].copy_from_slice(&0x4253_584Eu32.to_le_bytes());
    apfs[0x24..0x28].copy_from_slice(&4096u32.to_le_bytes());
    apfs[0x28..0x30].copy_from_slice(&1u64.to_le_bytes());
    let p_apfs = dir.path().join("apfs.img");
    std::fs::write(&p_apfs, &apfs).unwrap();
    assert_eq!(
        crate::fs_write::probe_writable_fs(&p_apfs, 0, apfs.len() as u64),
        None
    );

    // BitLocker header -> None.
    let mut bl = vec![0u8; 4096];
    bl[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
    bl[3..11].copy_from_slice(b"-FVE-FS-");
    bl[0x1FE..0x200].copy_from_slice(&[0x55, 0xAA]);
    let p_bl = dir.path().join("bl.img");
    std::fs::write(&p_bl, &bl).unwrap();
    assert_eq!(
        crate::fs_write::probe_writable_fs(&p_bl, 0, bl.len() as u64),
        None
    );
}

fn smart_report(path: &str, status: crate::smart::HealthStatus) -> crate::smart::SmartReport {
    use crate::smart::{
        HealthStatus,
        ata::AtaSmartReport,
        health::{HardwareInfo, SmartReport},
        nvme::{CriticalWarningFlags, NvmeSmartLog},
    };
    let hw = HardwareInfo {
        model: Some("Test Drive".into()),
        serial: Some("SN-1234".into()),
        bus: Some(if status == HealthStatus::CriticalImagingRecommended {
            "NVMe".into()
        } else {
            "SATA".into()
        }),
        media_type: Some("ssd".into()),
        ..HardwareInfo::default()
    };
    let mut r = SmartReport::unsupported(path, "test", "NONE", "", hw);
    r.supported = status != HealthStatus::Unsupported;
    r.status = status;
    r.reason_code = None;
    r.message = None;
    r.warnings.clear();
    if r.supported {
        r.temperature_celsius = Some(42);
        r.power_on_hours = Some(1234);
        r.power_cycles = Some(56);
    }
    match status {
        HealthStatus::Healthy => {
            r.ata = Some(AtaSmartReport {
                data_revision: 1,
                data_checksum_ok: true,
                thresholds_revision: None,
                thresholds_checksum_ok: None,
                attributes: Vec::new(),
                reallocated_sectors: Some(0),
                power_on_hours: Some(1234),
                power_cycle_count: Some(56),
                reported_uncorrect: Some(0),
                temperature_celsius: Some(42),
                current_pending_sectors: Some(0),
                offline_uncorrectable_sectors: Some(0),
                ssd_life_left_percent: Some(98),
                total_lbas_written: Some(1000),
                tbw_tb: Some(12.34),
            });
        }
        HealthStatus::Warning => {
            r.reasons.push("reallocated sectors increased".into());
        }
        HealthStatus::CriticalImagingRecommended => {
            r.reasons
                .push("available spare dropped below threshold".into());
            r.nvme = Some(NvmeSmartLog {
                critical_warning: 0x01,
                critical_warning_flags: CriticalWarningFlags::from_byte(0x01),
                composite_temperature_kelvin: 315,
                temperature_celsius: Some(42),
                available_spare: 3,
                available_spare_threshold: 10,
                percentage_used: 99,
                endurance_group_critical_warning_summary: 0,
                data_units_read: 100,
                data_units_written: 200,
                bytes_read: 51_200_000,
                bytes_written: 102_400_000,
                tbw_tb: 55.5,
                host_read_commands: 10,
                host_write_commands: 20,
                controller_busy_time_minutes: 5,
                power_cycles: 56,
                power_on_hours: 1234,
                unsafe_shutdowns: 7,
                media_errors: 12,
                num_err_log_entries: 12,
                warning_composite_temp_time_minutes: 0,
                critical_composite_temp_time_minutes: 0,
                temperature_sensors_celsius: Vec::new(),
            });
        }
        HealthStatus::Unsupported => {}
    }
    r
}

#[test]
fn smart_health_badges_banner_and_dialog() {
    use crate::smart::HealthStatus;
    let mut a = app(Lang::EN);
    a.reply(Reply::Disks(Ok(vec![
        disk("/dev/sda", "Good SSD", "SATA", 256 << 30),
        disk("/dev/sdb", "Warm HDD", "USB", 512 << 30),
        disk("/dev/nvme0n1", "Dying NVMe", "NVMe", 1000 << 30),
        disk("/dev/sdc", "No Smart", "USB", 64 << 30),
    ])));
    a.reply(Reply::Health(
        PathBuf::from("/dev/sda"),
        Box::new(smart_report("/dev/sda", HealthStatus::Healthy)),
    ));
    a.reply(Reply::Health(
        PathBuf::from("/dev/sdb"),
        Box::new(smart_report("/dev/sdb", HealthStatus::Warning)),
    ));
    a.reply(Reply::Health(
        PathBuf::from("/dev/nvme0n1"),
        Box::new(smart_report(
            "/dev/nvme0n1",
            HealthStatus::CriticalImagingRecommended,
        )),
    ));
    a.reply(Reply::Health(
        PathBuf::from("/dev/sdc"),
        Box::new(smart_report("/dev/sdc", HealthStatus::Unsupported)),
    ));

    // Move cursor to the failing NVMe disk (PICK_ACTIONS + 2).
    for _ in 0..4 {
        press(&mut a, KeyCode::Down);
    }
    CUT.with_borrow_mut(Vec::clear);
    let en = show(&mut a, 80, 24);
    assert!(
        en.contains("OK") && en.contains("WARN") && en.contains("CRIT"),
        "{en}"
    );
    assert!(en.contains("Make an image before scanning (g)"), "{en}");
    let en_cuts = CUT.with_borrow(Clone::clone);
    assert!(
        !en_cuts.iter().any(|s| s.contains("image before scanning")),
        "banner truncated in EN: {en_cuts:?}"
    );

    // Switch to Korean and verify translated badges and banner.
    a.lang = Lang::KO;
    CUT.with_borrow_mut(Vec::clear);
    let ko = show(&mut a, 80, 24);
    assert!(
        ko.contains("정상") && ko.contains("주의") && ko.contains("위험"),
        "{ko}"
    );
    assert!(ko.contains("검사 전 이미지 만들기 권장 (g)"), "{ko}");
    let ko_cuts = CUT.with_borrow(Clone::clone);
    assert!(
        !ko_cuts.iter().any(|s| s.contains("검사 전")),
        "banner truncated in KO: {ko_cuts:?}"
    );

    // Open S.M.A.R.T. detail dialog with `h` on the failing NVMe disk.
    a.lang = Lang::EN;
    press(&mut a, KeyCode::Char('h'));
    let dlg = show(&mut a, 80, 28);
    assert!(dlg.contains("Disk health"), "{dlg}");
    assert!(
        dlg.contains("Failing. Make an image before scanning."),
        "{dlg}"
    );
    assert!(dlg.contains("SN-1234"), "{dlg}");
    assert!(dlg.contains("3% (threshold 10%)"), "{dlg}");
    assert!(dlg.contains("Media errors: 12"), "{dlg}");
    assert!(
        dlg.contains("available spare dropped below threshold"),
        "{dlg}"
    );

    // Button 0 ("Make an image") hands off straight to the imaging wizard.
    press(&mut a, KeyCode::Enter);
    let wiz = show(&mut a, 80, 24);
    assert!(wiz.contains("Export to disk image / Clone"), "{wiz}");
    assert!(wiz.contains("/dev/nvme0n1"), "{wiz}");
    press(&mut a, KeyCode::Esc);

    // Healthy ATA disk shows ATA fields and opens in Korean too.
    press(&mut a, KeyCode::Up);
    press(&mut a, KeyCode::Up);
    a.lang = Lang::KO;
    press(&mut a, KeyCode::Char('h'));
    let ko_dlg = show(&mut a, 80, 28);
    assert!(ko_dlg.contains("디스크 건강"), "{ko_dlg}");
    assert!(ko_dlg.contains("정상입니다."), "{ko_dlg}");
    assert!(ko_dlg.contains("남은 수명: 98%"), "{ko_dlg}");
    assert!(ko_dlg.contains("누적 쓰기 (TBW): 12.34 TB"), "{ko_dlg}");
}

#[test]
fn integrity_check_and_repair_on_temp_fat32() {
    let dir = tempfile::tempdir().unwrap();
    let img_path = dir.path().join("broken_fat32.img");
    let mut fat = fat_image::Fat::new(32);
    // Write a valid FSInfo sector first, then corrupt its lead signature so repair can fix it.
    fat.img[512..516].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    std::fs::write(&img_path, &fat.img).unwrap();
    let orig = std::fs::read(&img_path).unwrap();

    let mut a = app(Lang::EN);
    a.home = dir.path().to_path_buf();
    a.engine.open(img_path.clone(), false);
    wait(&mut a);
    assert_eq!(a.side, Side::Right);

    // Press `k` to run read-only integrity check.
    press(&mut a, KeyCode::Char('k'));
    wait(&mut a);
    let report = show(&mut a, 80, 28);
    assert!(report.contains("Integrity check"), "{report}");
    assert!(report.contains("FAT_FSINFO_DAMAGED"), "{report}");
    assert!(report.contains("repairable"), "{report}");
    assert_eq!(
        std::fs::read(&img_path).unwrap(),
        orig,
        "check must be read-only"
    );

    // Press `R` to stage the in-place repair and verify typed confirmation gate.
    press(&mut a, KeyCode::Char('R'));
    let confirm = show(&mut a, 80, 28);
    assert!(confirm.contains("Repair in place"), "{confirm}");
    assert!(confirm.contains("broken_fat32.img"), "{confirm}");
    assert!(confirm.contains("Disk-only write"), "{confirm}");

    // Wrong confirmation name writes nothing.
    for ch in "wrong.img".chars() {
        press(&mut a, KeyCode::Char(ch));
    }
    press(&mut a, KeyCode::Enter);
    let err = show(&mut a, 80, 28);
    assert!(err.contains("Typed filename does not match"), "{err}");
    assert_eq!(std::fs::read(&img_path).unwrap(), orig);

    // Exact filename runs repair and verifies post-check passes.
    a.key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
    for ch in "broken_fat32.img".chars() {
        press(&mut a, KeyCode::Char(ch));
    }
    press(&mut a, KeyCode::Enter);
    wait(&mut a);
    let done = show(&mut a, 80, 28);
    assert!(done.contains("Repair finished"), "{done}");
    assert!(done.contains("A new check found no problems."), "{done}");
    let after = std::fs::read(&img_path).unwrap();
    assert_eq!(&after[512..516], &0x4161_5252u32.to_le_bytes());
    press(&mut a, KeyCode::Enter);

    // Re-running check on the repaired image finds no problems, and R refuses cleanly.
    press(&mut a, KeyCode::Char('k'));
    wait(&mut a);
    let clean = show(&mut a, 80, 28);
    assert!(
        clean.contains("No integrity problems were found."),
        "{clean}"
    );
    press(&mut a, KeyCode::Char('R'));
    let refused = show(&mut a, 80, 28);
    assert!(
        refused.contains("No problem here can be repaired safely."),
        "{refused}"
    );
}

#[test]
fn imaging_wizard_creates_zst_image_and_clone_requires_confirmation() {
    use std::io::Read;
    let dir = tempfile::tempdir().unwrap();
    let src_path = dir.path().join("source.img");
    let mut fat = fat_image::Fat::new(16);
    let data = fat_image::pattern(4096, 7);
    let _ = fat.file(
        fat_image::Dir::Root,
        Some("hello.bin"),
        b"HELLO   BIN",
        &data,
        false,
    );
    std::fs::write(&src_path, &fat.img).unwrap();

    // 1. Imaging wizard (`g`) producing raw+zst (.img.zst) image.
    let mut a = app(Lang::EN);
    a.home = dir.path().to_path_buf();
    a.engine.open(src_path.clone(), false);
    wait(&mut a);
    assert_eq!(a.side, Side::Right);

    press(&mut a, KeyCode::Char('g'));
    let wiz = show(&mut a, 80, 24);
    assert!(wiz.contains("Export to disk image / Clone"), "{wiz}");
    press(&mut a, KeyCode::Enter); // Next -> ImageSetup (Make an image file)

    let setup = show(&mut a, 80, 30);
    assert!(setup.contains("Raw + zstd (.img.zst)"), "{setup}");
    // Focus starts on Output text input; step down past Raw to Zst and select it.
    press(&mut a, KeyCode::Down); // Raw
    press(&mut a, KeyCode::Down); // Zst
    press(&mut a, KeyCode::Char(' '));
    press(&mut a, KeyCode::Enter); // Start imaging
    wait(&mut a);

    let done = show(&mut a, 80, 28);
    assert!(done.contains("Image created"), "{done}");
    assert!(done.contains("SHA-256"), "{done}");
    let zst_path = dir.path().join("source-image.img.zst");
    assert!(zst_path.exists(), "expected {}", zst_path.display());
    let zst_bytes = std::fs::read(&zst_path).unwrap();
    let mut decoder = ruzstd::decoding::StreamingDecoder::new(zst_bytes.as_slice()).unwrap();
    let mut unpacked = Vec::new();
    decoder.read_to_end(&mut unpacked).unwrap();
    assert_eq!(unpacked, fat.img);
    press(&mut a, KeyCode::Enter);

    // 2. Clone wizard (`g` -> Clone) dry-run plan + typed confirmation.
    let dst_path = dir.path().join("target.img");
    std::fs::write(&dst_path, vec![0u8; fat.img.len()]).unwrap();
    let dst_before = std::fs::read(&dst_path).unwrap();

    press(&mut a, KeyCode::Char('g'));
    press(&mut a, KeyCode::Down); // Clone choice
    press(&mut a, KeyCode::Char(' '));
    press(&mut a, KeyCode::Enter); // Next -> CloneSetup
    for ch in dst_path.to_str().unwrap().chars() {
        press(&mut a, KeyCode::Char(ch));
    }
    press(&mut a, KeyCode::Enter); // Plan the clone (dry run)
    wait(&mut a);

    let confirm = show(&mut a, 80, 28);
    assert!(confirm.contains("Confirm the clone"), "{confirm}");
    assert!(
        confirm.contains("Everything on this target is replaced"),
        "{confirm}"
    );
    assert_eq!(
        std::fs::read(&dst_path).unwrap(),
        dst_before,
        "dry run must not write"
    );

    // Wrong typed name must leave target untouched.
    for ch in "wrong.img".chars() {
        press(&mut a, KeyCode::Char(ch));
    }
    press(&mut a, KeyCode::Enter);
    assert!(show(&mut a, 80, 28).contains("Typed filename does not match"));
    assert_eq!(std::fs::read(&dst_path).unwrap(), dst_before);

    // Exact filename performs the clone and verifies SHA-256.
    a.key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
    for ch in "target.img".chars() {
        press(&mut a, KeyCode::Char(ch));
    }
    press(&mut a, KeyCode::Enter);
    wait(&mut a);
    let cloned = show(&mut a, 80, 28);
    assert!(cloned.contains("Clone finished"), "{cloned}");
    assert!(cloned.contains("Verified SHA-256"), "{cloned}");
    assert_eq!(std::fs::read(&dst_path).unwrap(), fat.img);
}

#[test]
fn forensic_columns_multi_hashes_and_f4_flag_and_macb_filters() {
    let mut high = candidate(0, "/docs/secret.txt", 4096, "VERIFIED", Some(4));
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut random_bytes = vec![0u8; 4096];
    for b in &mut random_bytes {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *b = (state & 0xff) as u8;
    }
    let mut hasher = crate::forensics::hashes::MultiHasher::new();
    hasher.update(&random_bytes);
    let digests = hasher.finalize();
    let expected_sha1 = digests.sha1.clone();
    let expected_md5 = digests.md5.clone();
    high.content_sha256 = digests.sha256.clone();
    high.event.mtime = Some(1_720_000_000); // 2024-07-03 UTC
    crate::forensics::enrich_candidate(&mut high, digests);
    assert!(
        high.event
            .evidence
            .flags
            .iter()
            .any(|f| f == crate::forensics::FLAG_HIGH_ENTROPY_MISMATCH)
    );

    let mut plain = candidate(1, "/docs/readme.txt", 1200, "VERIFIED", Some(2));
    let mut plain_hasher = crate::forensics::hashes::MultiHasher::new();
    plain_hasher.update(b"hello world ".repeat(100).as_slice());
    let plain_digests = plain_hasher.finalize();
    plain.content_sha256 = plain_digests.sha256.clone();
    plain.event.mtime = Some(1_700_000_000); // 2023-11-14 UTC
    crate::forensics::enrich_candidate(&mut plain, plain_digests);

    let mut a = app(Lang::EN);
    a.reply(Reply::Scanned(Box::new(Ok(findings(
        vec![high, plain],
        Depth::Full,
    )))));
    press(&mut a, KeyCode::Enter); // dismiss FullDone; descend() already opens /docs
    // SortKey::Name puts readme.txt before secret.txt; move down to secret.txt.
    press(&mut a, KeyCode::Down);

    // Toggle forensic columns on with `i`.
    press(&mut a, KeyCode::Char('i'));
    assert!(a.forensic);
    let wide = show(&mut a, 130, 24);
    assert!(
        wide.contains("Ent.") && wide.contains("MIME") && wide.contains("Flags"),
        "{wide}"
    );
    assert!(wide.contains("ENT!"), "{wide}");
    assert!(wide.contains("text/plain"), "{wide}");
    assert!(wide.contains(&format!("SHA-1 {expected_sha1}")), "{wide}");
    assert!(wide.contains(&format!("MD5 {expected_md5}")), "{wide}");

    // Narrow view hides MIME column and keeps entropy + flags.
    let narrow = show(&mut a, 80, 24);
    let narrow_header = narrow.lines().find(|l| l.contains("Ent.")).unwrap();
    assert!(
        narrow_header.contains("Flags") && !narrow_header.contains("MIME"),
        "{narrow_header}"
    );
    assert!(narrow.contains("ENT!"), "{narrow}");

    // F4 flag filter: tick ENT! (index 1 in Flags checks field).
    press(&mut a, KeyCode::F(4));
    for _ in 0..7 {
        press(&mut a, KeyCode::Down);
    }
    press(&mut a, KeyCode::Right);
    press(&mut a, KeyCode::Char(' '));
    press(&mut a, KeyCode::Enter);
    let filtered = show(&mut a, 130, 24);
    assert!(filtered.contains("secret.txt"), "{filtered}");
    assert!(!filtered.contains("readme.txt"), "{filtered}");

    // Clear filter and filter by Modified date range (MACB input).
    press(&mut a, KeyCode::F(4));
    for _ in 0..12 {
        press(&mut a, KeyCode::Down);
    }
    press(&mut a, KeyCode::Right); // "Show all"
    press(&mut a, KeyCode::Enter);
    let both = show(&mut a, 130, 24);
    assert!(
        both.contains("secret.txt") && both.contains("readme.txt"),
        "{both}"
    );

    press(&mut a, KeyCode::F(4));
    for _ in 0..9 {
        press(&mut a, KeyCode::Down); // Modified input
    }
    for ch in "2024-01-01..2025-01-01".chars() {
        press(&mut a, KeyCode::Char(ch));
    }
    press(&mut a, KeyCode::Enter);
    let by_date = show(&mut a, 130, 24);
    assert!(by_date.contains("secret.txt"), "{by_date}");
    assert!(!by_date.contains("readme.txt"), "{by_date}");

    // Toggle forensic columns off restores standard columns.
    press(&mut a, KeyCode::Char('i'));
    assert!(!a.forensic);
    let normal = show(&mut a, 130, 24);
    assert!(!normal.contains("Ent."), "{normal}");
}

mod v100_fx {
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;

    const BS: usize = 4096;
    const TOTAL_BLOCKS: u64 = 256;
    const INODE_SIZE: u16 = 256;
    const INODES_PER_GROUP: u32 = 64;
    const ROOT_INO: u32 = 2;
    const GDT_BLK: u64 = 1;
    const BLOCK_BITMAP_BLK: u64 = 2;
    const INODE_BITMAP_BLK: u64 = 3;
    const INODE_TABLE_BLK: u64 = 4;
    const FIRST_FREE_BLK: u64 = 8;
    const S_EXTENTS: u32 = 0x0008_0000;
    const S_IFREG: u16 = 0x8000;
    const S_IFDIR: u16 = 0x4000;
    const UUID: [u8; 16] = [
        0x42, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
        0xFF,
    ];

    fn kernel_crc32c(previous: u32, data: &[u8]) -> u32 {
        !crc32c::crc32c_append(!previous, data)
    }

    fn put_le16(b: &mut [u8], at: usize, v: u16) {
        b[at..at + 2].copy_from_slice(&v.to_le_bytes());
    }

    fn put_le32(b: &mut [u8], at: usize, v: u32) {
        b[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn set_bit(bitmap: &mut [u8], idx: usize) {
        bitmap[idx / 8] |= 1 << (idx % 8);
    }

    pub fn high_entropy_bytes(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.push((state >> 32) as u8);
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn write_extent_inode(
        buf: &mut [u8],
        mode: u16,
        size: u64,
        links: u16,
        mtime: u32,
        generation: u32,
        phys_start: u64,
        len_blocks: u16,
    ) {
        put_le16(buf, 0x00, mode);
        put_le32(buf, 0x04, size as u32);
        put_le32(buf, 0x08, mtime);
        put_le32(buf, 0x0c, mtime);
        put_le32(buf, 0x10, mtime);
        put_le16(buf, 0x1a, links);
        put_le32(buf, 0x1c, u32::from(len_blocks) * (BS as u32 / 512));
        put_le32(buf, 0x20, S_EXTENTS);
        put_le16(buf, 0x28, 0xf30a);
        put_le16(buf, 0x2a, if len_blocks > 0 { 1 } else { 0 });
        put_le16(buf, 0x2c, 4);
        put_le16(buf, 0x2e, 0);
        if len_blocks > 0 {
            put_le32(buf, 0x34, 0);
            put_le16(buf, 0x38, len_blocks);
            put_le16(buf, 0x3a, (phys_start >> 32) as u16);
            put_le32(buf, 0x3c, phys_start as u32);
        }
        put_le32(buf, 0x64, generation);
        put_le32(buf, 0x6c, (size >> 32) as u32);
        put_le16(buf, 0x80, 32);
    }

    fn dir_block(seed: u32, dir_ino: u32, dir_gen: u32, entries: &[(u32, &str, u8)]) -> Vec<u8> {
        let mut blk = vec![0u8; BS];
        let limit = BS - 12;
        let mut pos = 0usize;
        for (idx, &(ino, name, ftype)) in entries.iter().enumerate() {
            let nb = name.as_bytes();
            let min_len = (8 + nb.len()).next_multiple_of(4);
            let rec_len = if idx + 1 == entries.len() {
                limit - pos
            } else {
                min_len
            };
            put_le32(&mut blk, pos, ino);
            put_le16(&mut blk, pos + 4, rec_len as u16);
            blk[pos + 6] = nb.len() as u8;
            blk[pos + 7] = ftype;
            blk[pos + 8..pos + 8 + nb.len()].copy_from_slice(nb);
            pos += rec_len;
        }
        let tail = BS - 12;
        put_le32(&mut blk, tail, 0);
        put_le16(&mut blk, tail + 4, 12);
        blk[tail + 6] = 0;
        blk[tail + 7] = 0xDE;
        let mut sum = kernel_crc32c(seed, &dir_ino.to_le_bytes());
        sum = kernel_crc32c(sum, &dir_gen.to_le_bytes());
        sum = kernel_crc32c(sum, &blk[..BS - 4]);
        put_le32(&mut blk, BS - 4, sum);
        blk
    }

    pub fn build_ext4_tree(files: &[(&str, &[u8], u32)]) -> Vec<u8> {
        let mut img = vec![0u8; TOTAL_BLOCKS as usize * BS];
        let seed = kernel_crc32c(u32::MAX, &UUID);
        let mut dir_inos: BTreeMap<String, u32> = BTreeMap::new();
        dir_inos.insert("/".to_owned(), ROOT_INO);
        let mut dir_children: BTreeMap<String, Vec<(u32, String, u8)>> = BTreeMap::new();
        dir_children.insert("/".to_owned(), Vec::new());

        let mut next_ino = 12u32;
        let mut next_blk = FIRST_FREE_BLK;
        let mut allocated_blocks: Vec<u64> = (0..FIRST_FREE_BLK).collect();
        let mut allocated_inos: Vec<u32> = (1..=11).collect();

        let mut parent_dirs = Vec::new();
        for &(path, _, _) in files {
            let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
            let mut cur = String::new();
            for dir in &parts[..parts.len().saturating_sub(1)] {
                cur.push('/');
                cur.push_str(dir);
                if !dir_inos.contains_key(&cur) {
                    parent_dirs.push(cur.clone());
                    dir_inos.insert(cur.clone(), next_ino);
                    dir_children.insert(cur.clone(), Vec::new());
                    allocated_inos.push(next_ino);
                    next_ino += 1;
                }
            }
        }
        for dir_path in &parent_dirs {
            let ino = dir_inos[dir_path];
            let (parent, name) = match dir_path.rsplit_once('/') {
                Some(("", n)) => ("/", n),
                Some((p, n)) => (p, n),
                None => ("/", dir_path.as_str()),
            };
            dir_children
                .get_mut(parent)
                .unwrap()
                .push((ino, name.to_owned(), 2));
        }

        let itable_base = INODE_TABLE_BLK as usize * BS;
        for &(path, data, mtime) in files {
            let (parent, name) = match path.rsplit_once('/') {
                Some(("", n)) => ("/", n),
                Some((p, n)) => (p, n),
                None => ("/", path),
            };
            let ino = next_ino;
            next_ino += 1;
            allocated_inos.push(ino);
            dir_children
                .get_mut(parent)
                .unwrap()
                .push((ino, name.to_owned(), 1));

            let nblocks = data.len().div_ceil(BS);
            let phys_start = if nblocks > 0 { next_blk } else { 0 };
            for i in 0..nblocks {
                let blk = next_blk;
                next_blk += 1;
                allocated_blocks.push(blk);
                let start = i * BS;
                let end = (start + BS).min(data.len());
                let dst = blk as usize * BS;
                img[dst..dst + (end - start)].copy_from_slice(&data[start..end]);
            }
            let mut inode = [0u8; INODE_SIZE as usize];
            write_extent_inode(
                &mut inode,
                S_IFREG | 0o644,
                data.len() as u64,
                1,
                mtime,
                100 + ino,
                phys_start,
                nblocks as u16,
            );
            let off = itable_base + (ino as usize - 1) * INODE_SIZE as usize;
            img[off..off + INODE_SIZE as usize].copy_from_slice(&inode);
        }

        for (dir_path, ino) in &dir_inos {
            let blk = next_blk;
            next_blk += 1;
            allocated_blocks.push(blk);
            let parent_path = match dir_path.rsplit_once('/') {
                Some(("", _)) | None => "/",
                Some((p, _)) => p,
            };
            let parent_ino = dir_inos[parent_path];
            let mut entries_owned = vec![
                (*ino, ".".to_owned(), 2u8),
                (parent_ino, "..".to_owned(), 2u8),
            ];
            entries_owned.extend(dir_children[dir_path].iter().cloned());
            let entries_ref: Vec<(u32, &str, u8)> = entries_owned
                .iter()
                .map(|(i, n, t)| (*i, n.as_str(), *t))
                .collect();
            let dir_gen = 10 + *ino;
            let dblk = dir_block(seed, *ino, dir_gen, &entries_ref);
            img[blk as usize * BS..blk as usize * BS + BS].copy_from_slice(&dblk);

            let mut inode = [0u8; INODE_SIZE as usize];
            write_extent_inode(
                &mut inode,
                S_IFDIR | 0o755,
                BS as u64,
                2,
                1_700_000_000,
                dir_gen,
                blk,
                1,
            );
            let off = itable_base + (*ino as usize - 1) * INODE_SIZE as usize;
            img[off..off + INODE_SIZE as usize].copy_from_slice(&inode);
        }

        let bmap = &mut img[BLOCK_BITMAP_BLK as usize * BS..(BLOCK_BITMAP_BLK as usize + 1) * BS];
        for &b in &allocated_blocks {
            set_bit(bmap, b as usize);
        }
        let imap = &mut img[INODE_BITMAP_BLK as usize * BS..(INODE_BITMAP_BLK as usize + 1) * BS];
        for &ino in &allocated_inos {
            set_bit(imap, ino as usize - 1);
        }

        let gdt = &mut img[GDT_BLK as usize * BS..(GDT_BLK as usize + 1) * BS];
        put_le32(gdt, 0x00, BLOCK_BITMAP_BLK as u32);
        put_le32(gdt, 0x04, INODE_BITMAP_BLK as u32);
        put_le32(gdt, 0x08, INODE_TABLE_BLK as u32);
        let mut gd_crc = kernel_crc32c(seed, &0u32.to_le_bytes());
        gd_crc = kernel_crc32c(gd_crc, &gdt[..0x1e]);
        gd_crc = kernel_crc32c(gd_crc, &[0, 0]);
        gd_crc = kernel_crc32c(gd_crc, &gdt[0x20..64]);
        put_le16(gdt, 0x1e, gd_crc as u16);

        let sb = &mut img[1024..2048];
        put_le32(sb, 0x00, INODES_PER_GROUP);
        put_le32(sb, 0x04, TOTAL_BLOCKS as u32);
        put_le32(
            sb,
            0x0c,
            (TOTAL_BLOCKS as usize - allocated_blocks.len()) as u32,
        );
        put_le32(sb, 0x10, INODES_PER_GROUP - allocated_inos.len() as u32);
        put_le32(sb, 0x14, 0);
        put_le32(sb, 0x18, 2);
        put_le32(sb, 0x1c, 2);
        put_le32(sb, 0x20, TOTAL_BLOCKS as u32);
        put_le32(sb, 0x28, INODES_PER_GROUP);
        put_le16(sb, 0x38, 0xef53);
        put_le16(sb, 0x3a, 1);
        put_le32(sb, 0x4c, 1);
        put_le16(sb, 0x58, INODE_SIZE);
        put_le32(sb, 0x5c, 0);
        put_le32(sb, 0x60, 2 | 64 | 128);
        put_le32(sb, 0x64, 0x400 | 64);
        sb[0x68..0x78].copy_from_slice(&UUID);
        put_le16(sb, 0xfe, 64);
        let sb_csum = kernel_crc32c(u32::MAX, &sb[..0x3fc]);
        put_le32(sb, 0x3fc, sb_csum);
        img
    }

    fn base64_encode(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = u32::from(chunk[0]);
            let b1 = chunk.get(1).copied().map_or(0, u32::from);
            let b2 = chunk.get(2).copied().map_or(0, u32::from);
            let triple = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
            out.push(if chunk.len() > 1 {
                TABLE[((triple >> 6) & 0x3f) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                TABLE[(triple & 0x3f) as usize] as char
            } else {
                '='
            });
        }
        out
    }

    pub fn build_luks2_ext4(passphrase: &[u8], payload_plain: &[u8]) -> Vec<u8> {
        use crate::disk::volmgr::crypto::{HashAlg, XtsKey, af_split, pbkdf2};

        let hdr_size: usize = 16384;
        let slot0_off: usize = 32768;
        let stripes: usize = 4000;
        let mat_len: usize = 64 * stripes;
        let payload_off: usize = 1024 * 1024;
        let sector_size: usize = 512;
        let aligned_len = payload_plain.len().div_ceil(sector_size) * sector_size;
        let master_key = [0x5Au8; 64];

        let mut img = vec![0u8; payload_off + aligned_len];

        let salt0 = [0x12u8; 32];
        let iter0 = 20u64;
        let dk0 = pbkdf2(HashAlg::Sha256, passphrase, &salt0, iter0, 64).unwrap();
        let mut mat0 = af_split(&master_key, stripes, HashAlg::Sha256, b"tui-luks2").unwrap();
        let xts0 = XtsKey::new(dk0.as_slice()).unwrap();
        for (idx, sec) in mat0.chunks_exact_mut(sector_size).enumerate() {
            xts0.encrypt_sector(idx as u128, sec).unwrap();
        }
        img[slot0_off..slot0_off + mat_len].copy_from_slice(&mat0);

        let d_salt = [0x78u8; 32];
        let d_iter = 20u64;
        let digest = pbkdf2(HashAlg::Sha256, &master_key, &d_salt, d_iter, 32).unwrap();

        let json = serde_json::json!({
            "keyslots": {
                "0": {
                    "type": "luks2",
                    "key_size": 64,
                    "area": {
                        "type": "raw",
                        "offset": slot0_off.to_string(),
                        "size": mat_len.to_string(),
                        "encryption": "aes-xts-plain64",
                        "key_size": 64
                    },
                    "kdf": {
                        "type": "pbkdf2",
                        "hash": "sha256",
                        "salt": base64_encode(&salt0),
                        "iterations": iter0
                    },
                    "af": {
                        "type": "luks1",
                        "stripes": stripes,
                        "hash": "sha256"
                    }
                }
            },
            "tokens": {},
            "segments": {
                "0": {
                    "type": "crypt",
                    "offset": payload_off.to_string(),
                    "size": "dynamic",
                    "iv_tweak": "0",
                    "encryption": "aes-xts-plain64",
                    "sector_size": sector_size
                }
            },
            "digests": {
                "0": {
                    "type": "pbkdf2",
                    "keyslots": ["0"],
                    "segments": ["0"],
                    "hash": "sha256",
                    "salt": base64_encode(&d_salt),
                    "iterations": d_iter,
                    "digest": base64_encode(digest.as_slice())
                }
            },
            "config": {
                "json_size": "12288",
                "keyslots_size": "983040"
            }
        });
        let json_bytes = serde_json::to_vec(&json).unwrap();
        let write_hdr = |buf: &mut [u8], magic: &[u8; 6], hdr_offset: u64| {
            let h = &mut buf[hdr_offset as usize..hdr_offset as usize + hdr_size];
            h[0..6].copy_from_slice(magic);
            h[6..8].copy_from_slice(&2u16.to_be_bytes());
            h[8..16].copy_from_slice(&(hdr_size as u64).to_be_bytes());
            h[0x10..0x18].copy_from_slice(&1u64.to_be_bytes());
            h[0x18..0x1e].copy_from_slice(b"LABENC");
            h[0x48..0x4e].copy_from_slice(b"sha256");
            h[0x68..0xa8].fill(if hdr_offset == 0 { 0xaa } else { 0xbb });
            let uuid = b"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
            h[0xa8..0xa8 + uuid.len()].copy_from_slice(uuid);
            h[0x100..0x108].copy_from_slice(&hdr_offset.to_be_bytes());
            h[4096..4096 + json_bytes.len()].copy_from_slice(&json_bytes);
            let csum = Sha256::digest(&*h);
            h[0x1c0..0x1e0].copy_from_slice(&csum);
        };
        write_hdr(&mut img, b"LUKS\xba\xbe", 0);
        write_hdr(&mut img, b"SKUL\xba\xbe", hdr_size as u64);

        let mut enc_payload = vec![0u8; aligned_len];
        enc_payload[..payload_plain.len()].copy_from_slice(payload_plain);
        let vol_xts = XtsKey::new(&master_key).unwrap();
        for (idx, sec) in enc_payload.chunks_exact_mut(sector_size).enumerate() {
            vol_xts.encrypt_sector(idx as u128, sec).unwrap();
        }
        img[payload_off..].copy_from_slice(&enc_payload);
        img
    }
}

#[test]
fn u_unlock_dialog_masks_passphrase_rejects_wrong_key_and_opens_luks2_ext4() {
    let dir = tempfile::tempdir().unwrap();
    let inner = v100_fx::build_ext4_tree(&[(
        "/docs/secret.txt",
        b"inside encrypted luks2 volume!",
        1_700_000_000,
    )]);
    let pass = "correct-horse-battery";
    let luks_img = v100_fx::build_luks2_ext4(pass.as_bytes(), &inner);
    let path = dir.path().join("encrypted.img");
    std::fs::write(&path, luks_img).unwrap();

    let mut a = app(Lang::EN);
    a.home = dir.path().to_path_buf();
    a.engine.open(path.clone(), false);
    wait(&mut a);

    // Pick screen shows encrypted region with U hint.
    let pick_screen = show(&mut a, 80, 24);
    assert!(pick_screen.contains("encrypt"), "{pick_screen}");
    assert!(pick_screen.contains("Press U to unlock"), "{pick_screen}");

    // Open unlock form with U, type wrong passphrase, check masking.
    press(&mut a, KeyCode::Char('U'));
    let wrong = "wrong-pass";
    for ch in wrong.chars() {
        press(&mut a, KeyCode::Char(ch));
    }
    let masked = show(&mut a, 80, 24);
    assert!(masked.contains("Unlock encrypted volume"), "{masked}");
    assert!(masked.contains(&"*".repeat(wrong.len())), "{masked}");
    assert!(
        !masked.contains(wrong),
        "passphrase leaked on screen: {masked}"
    );
    press(&mut a, KeyCode::Enter);
    wait(&mut a);

    // Wrong passphrase reopens unlock form with error.
    let retry = show(&mut a, 80, 24);
    assert!(retry.contains("Unlock failed"), "{retry}");
    assert!(!retry.contains(wrong), "wrong passphrase echoed: {retry}");

    // Enter correct passphrase (masked) and verify unlock transitions to Ext4 scan form.
    for ch in pass.chars() {
        press(&mut a, KeyCode::Char(ch));
    }
    let masked_ok = show(&mut a, 80, 24);
    assert!(masked_ok.contains(&"*".repeat(pass.len())), "{masked_ok}");
    assert!(
        !masked_ok.contains(pass),
        "passphrase leaked on screen: {masked_ok}"
    );
    press(&mut a, KeyCode::Enter);
    wait(&mut a);

    let scan_dialog = show(&mut a, 80, 26);
    assert!(
        scan_dialog.contains("ext4") && scan_dialog.contains("Confirm target and scan"),
        "{scan_dialog}"
    );
    assert!(
        !scan_dialog.contains(pass),
        "passphrase leaked after unlock"
    );

    // Run targeted/full/quick scan — choose Find specific file? Wait: Quick scan on journal-less ext4
    // still lists live files? Let's use Full scan (Down once, then Enter).
    press(&mut a, KeyCode::Down);
    press(&mut a, KeyCode::Char(' '));
    press(&mut a, KeyCode::Enter);
    wait(&mut a);
    // Dismiss FullDone dialog.
    press(&mut a, KeyCode::Enter);
    let files_screen = show(&mut a, 100, 24);
    assert!(
        files_screen.contains("secret.txt"),
        "unlocked file not listed: {files_screen}"
    );
    assert!(
        !files_screen.contains(pass),
        "passphrase leaked into file list"
    );
}

#[test]
fn d_diff_dialog_reports_ransomware_suspect_modified_and_deleted() {
    let dir = tempfile::tempdir().unwrap();
    let prose = "quarterly financial summary and team notes.\n".repeat(120);
    let encrypted_a = v100_fx::high_entropy_bytes(4096, 1);
    let encrypted_b = v100_fx::high_entropy_bytes(4096, 2);

    let before_bytes = v100_fx::build_ext4_tree(&[
        ("/docs/report.txt", prose.as_bytes(), 1_700_000_000),
        ("/docs/config.ini", prose.as_bytes(), 1_700_000_000),
        ("/docs/notes.txt", prose.as_bytes(), 1_700_000_000),
    ]);
    let after_bytes = v100_fx::build_ext4_tree(&[
        ("/docs/report.txt.locked", &encrypted_a, 1_700_000_500),
        ("/docs/config.ini", &encrypted_b, 1_700_000_500),
    ]);
    let before_path = dir.path().join("before.img");
    let after_path = dir.path().join("after.img");
    std::fs::write(&before_path, before_bytes).unwrap();
    std::fs::write(&after_path, after_bytes).unwrap();

    let mut a = app(Lang::EN);
    a.home = dir.path().to_path_buf();
    a.engine.open(after_path, false);
    wait(&mut a);

    press(&mut a, KeyCode::Char('D'));
    let prompt = show(&mut a, 80, 24);
    assert!(prompt.contains("Diff against earlier image"), "{prompt}");
    for ch in before_path.to_str().unwrap().chars() {
        press(&mut a, KeyCode::Char(ch));
    }
    press(&mut a, KeyCode::Enter);
    wait(&mut a);

    let report = show(&mut a, 100, 36);
    assert!(report.contains("Diff report"), "{report}");
    assert!(report.contains("Ransomware suspect"), "{report}");
    assert!(report.contains("report.txt.locked"), "{report}");
    assert!(report.contains("config.ini"), "{report}");
    assert!(report.contains("Modified"), "{report}");
    assert!(report.contains("Deleted"), "{report}");
    assert!(report.contains("notes.txt"), "{report}");
}

#[test]
fn a_artifacts_dialog_shows_sqlite_deleted_row_and_zone_identifier() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("history.db");
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode=DELETE;
         PRAGMA auto_vacuum=NONE;
         PRAGMA page_size=4096;
         PRAGMA secure_delete=OFF;
         CREATE TABLE visits (id INTEGER PRIMARY KEY, url TEXT, title TEXT);
         INSERT INTO visits (url, title) VALUES ('https://keep.invalid/home', 'Home');
         INSERT INTO visits (url, title) VALUES ('https://deleted-tui.invalid/secret', 'Secret Visit');
         INSERT INTO visits (url, title) VALUES ('https://keep2.invalid/docs', 'Docs');
         DELETE FROM visits WHERE id = 2;",
    )
    .unwrap();
    drop(conn);
    let history_db = std::fs::read(&db_path).unwrap();
    let zone = b"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://dl.example.invalid/drop.exe\r\n";

    let mut nb = crate::fs_ntfs::tests::image::NtfsBuilder::new("DFIR");
    let db_dir = nb.add_dir(5, 5, "Db");
    let dl_dir = nb.add_dir(5, 5, "Downloads");
    nb.add_non_resident_file(db_dir, "history.db", &history_db, 1);
    nb.add_file_with_ads(dl_dir, "drop.exe", b"MZ-stub", "Zone.Identifier", zone);
    let ntfs_path = dir.path().join("ntfs.img");
    std::fs::write(&ntfs_path, nb.finish()).unwrap();

    let mut a = app(Lang::EN);
    a.home = dir.path().to_path_buf();
    a.engine.open(ntfs_path, false);
    wait(&mut a);

    press(&mut a, KeyCode::Char('A'));
    wait(&mut a);

    let dialog = show(&mut a, 100, 36);
    assert!(dialog.contains("Forensic artifacts"), "{dialog}");
    assert!(dialog.contains("SQLite databases"), "{dialog}");
    assert!(dialog.contains("history.db"), "{dialog}");
    assert!(dialog.contains("UNALLOCATED_CELL"), "{dialog}");
    assert!(dialog.contains("deleted-tui.invalid"), "{dialog}");
    assert!(dialog.contains("Zone.Identifier"), "{dialog}");
    assert!(dialog.contains("dl.example.invalid"), "{dialog}");
}

#[test]
fn language_key_cycles_all_languages_and_reports_active_name() {
    let mut a = picking(Lang::EN);
    let mut seen = Vec::new();
    for _ in 0..8 {
        press(&mut a, KeyCode::Char('L'));
        seen.push(a.lang.name());
        assert_eq!(a.message.as_deref(), Some(a.lang.name()));
    }
    assert_eq!(
        seen,
        [
            "한국어",
            "简体中文",
            "日本語",
            "Français",
            "Deutsch",
            "Português",
            "Español",
            "English"
        ]
    );
}

#[test]
fn live_stream_bar_renders_without_clipping_at_80_and_120_cols_across_all_languages() {
    use crate::progress::{SPARK_CHARS, SPARK_IDLE};
    use std::time::{Duration, Instant};

    let t0 = Instant::now();
    for lang in Lang::all() {
        let mut a = app(lang);
        let dir = tempfile::tempdir().unwrap();
        let disk_path = dir.path().join("disk.img");
        std::fs::write(&disk_path, b"x").unwrap();
        a.probe = Some(probe(&disk_path, 1));
        a.place = Place::Files;
        let mut empty_found = Findings::empty(Depth::Full, Vec::new());
        let list = Listing::new(&mut empty_found);
        a.found = Some(empty_found);
        a.list = Some(list);

        // Start a parked background scan job so we can deterministically inspect the docked bar.
        let monitor = std::sync::Arc::new(crate::progress::Monitor::default());
        monitor.set_total_bytes(10 * MIB);
        monitor.set_block_size(4096);
        monitor
            .bytes_read_counter()
            .store(5 * MIB, std::sync::atomic::Ordering::Relaxed);
        monitor
            .current_offset_counter()
            .store(5 * MIB, std::sync::atomic::Ordering::Relaxed);
        monitor.set_found(42);
        a.engine.scan_job = Some(super::engine::Job::parked(
            Task::Scan(Depth::Full),
            std::sync::Arc::clone(&monitor),
            t0,
        ));
        a.telemetry = crate::progress::Telemetry::new_at(10 * MIB, t0);
        a.telemetry.record_with_position_at(
            MIB,
            10 * MIB,
            MIB,
            4096,
            t0 + Duration::from_millis(500),
        );
        a.telemetry.record_with_position_at(
            3 * MIB,
            10 * MIB,
            3 * MIB,
            4096,
            t0 + Duration::from_millis(1000),
        );
        a.telemetry.record_with_position_at(
            5 * MIB,
            10 * MIB,
            5 * MIB,
            4096,
            t0 + Duration::from_millis(1500),
        );

        a.reply(Reply::ScanBatch(sample()));
        for (w, h) in [(80, 24), (120, 30)] {
            let rendered = show(&mut a, w, h);
            let lines: Vec<&str> = rendered.lines().collect();
            assert_eq!(lines.len(), h, "{}: wrong height {w}x{h}", lang.code());
            for line in &lines {
                assert!(
                    super::text::width(line) <= w,
                    "{}: line overflow at {w}x{h}: {line}",
                    lang.code()
                );
            }
            let bar_line = lines[h - 2];
            assert!(
                bar_line.contains('%'),
                "{}: missing %: {bar_line}",
                lang.code()
            );
            assert!(
                bar_line.contains("B/s"),
                "{}: missing rate: {bar_line}",
                lang.code()
            );
            assert!(
                bar_line.contains("4K"),
                "{}: missing block size: {bar_line}",
                lang.code()
            );
            if w >= 120 {
                assert!(
                    bar_line.contains("blk 1,280/2,560 (4K)"),
                    "{}: missing wide block telemetry: {bar_line}",
                    lang.code()
                );
            } else {
                assert!(
                    bar_line.contains("1.3k/2.6k(4K)"),
                    "{}: missing compact block telemetry: {bar_line}",
                    lang.code()
                );
            }
            assert!(
                bar_line
                    .chars()
                    .any(|c| c == SPARK_IDLE || SPARK_CHARS.contains(&c)),
                "{}: missing sparkline: {bar_line}",
                lang.code()
            );
            assert!(
                bar_line.contains(lang.t("ETA")),
                "{}: missing ETA label: {bar_line}",
                lang.code()
            );
            assert!(
                bar_line.contains("42"),
                "{}: missing found count: {bar_line}",
                lang.code()
            );
        }

        // Verify PAUSED badge renders cleanly in every language.
        monitor.set_paused(true);
        a.telemetry.set_paused(true);
        let paused_screen = show(&mut a, 80, 24);
        let paused_bar = paused_screen.lines().nth(22).unwrap();
        assert!(
            paused_bar.contains(lang.t("PAUSED")),
            "{}: missing PAUSED badge: {paused_bar}",
            lang.code()
        );
        a.engine.scan_job = None;
    }
}

#[test]
fn live_stream_supports_browsing_filtering_marking_pause_stop_and_concurrent_dump() {
    use super::region::images::unpack;
    use sha2::{Digest, Sha256};

    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("disk.img");
    let out_dir = dir.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    unpack("images/F1/deleted.img.zst", &image);

    // Prepare a real target and verify immediate browsing, filtering, marking, pause/resume,
    // and immediate dump while the background scan is held paused.
    let mut a = App::new(Lang::EN, true, dir.path());
    a.engine.open(image.clone(), false);
    wait(&mut a);
    press(&mut a, KeyCode::Enter);
    wait(&mut a);
    let real_probe = a.probe.as_ref().unwrap();
    let target = real_probe.target.clone();
    let expected_rows = super::link::scan(
        &target.path,
        target.range(),
        &dir.path().join("oracle.sqlite"),
        Depth::Full,
        &[],
        None,
        &crate::progress::Progress::new(false),
    )
    .unwrap()
    .rows;
    let first_live_or_verified = expected_rows
        .iter()
        .find(|c| matches!(c.event.status.as_str(), "VERIFIED" | "LIVE"))
        .cloned()
        .expect("fixture has verified or live file");

    // Enter Files immediately with a live background scan job parked in the background.
    a.dialogs.clear();
    a.place = Place::Files;
    a.side = Side::Left;
    a.folder = super::files::Folder::open(&out_dir);
    let mut empty_found = Findings::empty(Depth::Full, Vec::new());
    let list = Listing::new(&mut empty_found);
    a.found = Some(empty_found);
    a.list = Some(list);
    let monitor = std::sync::Arc::new(crate::progress::Monitor::default());
    monitor.set_total_bytes(target.region.len);
    a.engine.scan_job = Some(super::engine::Job::parked(
        Task::Scan(Depth::Full),
        std::sync::Arc::clone(&monitor),
        std::time::Instant::now(),
    ));

    // Stream first batch of rows, select and mark one file, verify cursor stability on next batch.
    a.reply(Reply::ScanBatch(vec![first_live_or_verified.clone()]));
    let file_row = 0usize;
    let chosen_path = a.found.as_ref().unwrap().path(file_row);
    a.act(Action::Shape); // Flat view so the file is visible immediately.
    assert_eq!(a.current(), Some(file_row));
    press(&mut a, KeyCode::Char(' '));
    assert_eq!(a.list.as_ref().unwrap().marked, 1);

    // Stream more rows (including ones that sort alphabetically around our marked file).
    let rest: Vec<_> = expected_rows
        .iter()
        .filter(|c| c.content_sha256 != first_live_or_verified.content_sha256)
        .cloned()
        .collect();
    a.reply(Reply::ScanBatch(rest));
    assert!(a.found.as_ref().unwrap().rows.len() >= 2);
    assert_eq!(a.list.as_ref().unwrap().marked, 1);
    assert_eq!(
        a.found
            .as_ref()
            .unwrap()
            .path(a.list.as_ref().unwrap().marked_rows()[0]),
        chosen_path
    );

    // Manual pause/resume toggle with `z`.
    assert!(!a.scan_paused());
    press(&mut a, KeyCode::Char('z'));
    assert!(a.scan_paused());
    assert!(show(&mut a, 80, 24).contains("PAUSED"));
    press(&mut a, KeyCode::Char('z'));
    assert!(!a.scan_paused());

    // Filter while scanning keeps marks and matches target file.
    press(&mut a, KeyCode::Char('/'));
    let base_name = first_live_or_verified
        .event
        .path
        .rsplit('/')
        .next()
        .unwrap();
    for ch in base_name.chars() {
        press(&mut a, KeyCode::Char(ch));
    }
    press(&mut a, KeyCode::Enter);
    assert_eq!(
        a.found.as_ref().unwrap().path(a.current().unwrap()),
        chosen_path
    );

    // Trigger immediate recovery while background scan is still running.
    // Must auto-pause background scan, export with matching SHA-256, and auto-resume afterward!
    let dest = out_dir.join("mid-scan-rescue");
    a.act(Action::Recover);
    // Replace destination path field cleanly inside the Recover form.
    if let Some(super::app::Dialog::Form(f)) = a.dialogs.last_mut() {
        for field in &mut f.fields {
            if let super::form::Field::Text { input, .. } = field {
                *input = super::form::Input::new(&dest.to_string_lossy());
            }
        }
    }
    a.outcome(super::form::Outcome::Changed);
    let wanted_ticket = a.check.ticket;
    loop {
        let reply = a
            .engine
            .replies
            .recv_timeout(std::time::Duration::from_secs(10))
            .unwrap();
        let done = matches!(reply, Reply::Checked(t, _) if t == wanted_ticket);
        a.reply(reply);
        if done {
            break;
        }
    }
    press(&mut a, KeyCode::Enter);
    assert!(
        monitor.is_paused(),
        "background scan must auto-pause for HDD head protection during dump"
    );
    while a.engine.job.is_some() {
        let reply = a
            .engine
            .replies
            .recv_timeout(std::time::Duration::from_secs(30))
            .unwrap();
        a.reply(reply);
    }
    assert!(
        !monitor.is_paused(),
        "background scan must auto-resume after dump completes"
    );
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dest.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["scan_in_progress"], true);
    let entry = &manifest["files"][0];
    let rel = entry["output"].as_str().unwrap();
    let recovered = rel.split('/').fold(dest.clone(), |p, part| p.join(part));
    let actual_sha = format!("{:x}", Sha256::digest(std::fs::read(&recovered).unwrap()));
    assert_eq!(actual_sha, first_live_or_verified.content_sha256);

    // Dismiss the recovery summary notice, then test early stop (`Z`) keeping discovered files.
    press(&mut a, KeyCode::Enter);
    press(&mut a, KeyCode::Char('Z'));
    assert!(monitor.stopped());
    a.reply(Reply::Scanned(Box::new(Err(Trouble::from(Error::Io(
        std::io::Error::other("stopped at the user's request"),
    ))))));
    assert!(a.scan_partial);
    assert!(!a.scan_running());
    assert!(a.found.as_ref().unwrap().rows.len() >= 2);
}

#[test]
fn sector_map_opens_navigates_zooms_hex_and_fits_all_languages() {
    use super::screen::CUT;

    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("ndd_tui.img");
    let size = 2 * MIB;
    let mut raw = vec![0u8; size as usize];
    // Protective MBR at LBA 0.
    raw[510] = 0x55;
    raw[511] = 0xaa;
    raw[446 + 4] = 0xee;
    raw[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    let last_lba = size / 512 - 1;
    raw[446 + 12..446 + 16].copy_from_slice(&(last_lba as u32).to_le_bytes());
    // Primary GPT header at LBA 1.
    let mut entries = vec![0u8; 128 * 128];
    let guid: [u8; 16] = [
        0xa2, 0xa0, 0xd0, 0xeb, 0xe5, 0xb9, 0x33, 0x44, 0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99,
        0xc7,
    ];
    entries[0..16].copy_from_slice(&guid);
    entries[16] = 1;
    entries[32..40].copy_from_slice(&2048u64.to_le_bytes());
    entries[40..48].copy_from_slice(&(last_lba - 64).to_le_bytes());
    let entries_crc = {
        let mut c = flate2::Crc::new();
        c.update(&entries);
        c.sum()
    };
    for (hdr_lba, alt_lba, tbl_lba) in [(1u64, last_lba, 2u64), (last_lba, 1u64, last_lba - 32)] {
        let h_off = (hdr_lba * 512) as usize;
        raw[h_off..h_off + 8].copy_from_slice(b"EFI PART");
        raw[h_off + 8..h_off + 12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        raw[h_off + 12..h_off + 16].copy_from_slice(&92u32.to_le_bytes());
        raw[h_off + 24..h_off + 32].copy_from_slice(&hdr_lba.to_le_bytes());
        raw[h_off + 32..h_off + 40].copy_from_slice(&alt_lba.to_le_bytes());
        raw[h_off + 40..h_off + 48].copy_from_slice(&34u64.to_le_bytes());
        raw[h_off + 48..h_off + 56].copy_from_slice(&(last_lba - 33).to_le_bytes());
        raw[h_off + 56..h_off + 72].copy_from_slice(&[0x33; 16]);
        raw[h_off + 72..h_off + 80].copy_from_slice(&tbl_lba.to_le_bytes());
        raw[h_off + 80..h_off + 84].copy_from_slice(&128u32.to_le_bytes());
        raw[h_off + 84..h_off + 88].copy_from_slice(&128u32.to_le_bytes());
        raw[h_off + 88..h_off + 92].copy_from_slice(&entries_crc.to_le_bytes());
        let h_crc = {
            let mut c = flate2::Crc::new();
            c.update(&raw[h_off..h_off + 92]);
            c.sum()
        };
        raw[h_off + 16..h_off + 20].copy_from_slice(&h_crc.to_le_bytes());
        let t_off = (tbl_lba * 512) as usize;
        raw[t_off..t_off + entries.len()].copy_from_slice(&entries);
    }
    std::fs::write(&img, &raw).unwrap();

    for lang in Lang::all() {
        let mut a = app(lang);
        a.reply(Reply::Opened(
            img.clone(),
            Ok(Disk {
                path: img.clone(),
                size,
                regions: vec![Region {
                    start: MIB,
                    len: size - MIB - 64 * 512,
                    origin: Origin::Gpt(1),
                    label: Some("Data".into()),
                    fs: FsKind::Unknown,
                }],
                refused: vec![None],
                notes: Vec::new(),
                deep: false,
            }),
        ));
        a.side = Side::Left;

        // Open via `M` from Pick screen.
        press(&mut a, KeyCode::Char('M'));
        assert!(
            a.sector_map.is_some(),
            "{}: M must open sector map",
            lang.code()
        );

        CUT.with_borrow_mut(Vec::clear);
        let screen_txt = show(&mut a, 80, 24);
        let cuts = CUT.with_borrow(std::clone::Clone::clone);
        assert!(
            cuts.is_empty(),
            "{}: clipped map text: {cuts:?}\n{screen_txt}",
            lang.code()
        );
        assert!(screen_txt.contains(lang.t("Disk sector map")));
        assert!(screen_txt.contains("0x00000000"));

        // Move cursor.
        press(&mut a, KeyCode::Right);
        assert_eq!(a.sector_map.as_ref().unwrap().cursor, 1);
        press(&mut a, KeyCode::Down);
        assert!(a.sector_map.as_ref().unwrap().cursor > 1);
        press(&mut a, KeyCode::Up);
        press(&mut a, KeyCode::Left);
        assert_eq!(a.sector_map.as_ref().unwrap().cursor, 0);

        // Zoom in (+) / zoom out (-) / reset (0).
        let full_len = a.sector_map.as_ref().unwrap().report.view_len;
        press(&mut a, KeyCode::Char('+'));
        let zoomed_len = a.sector_map.as_ref().unwrap().report.view_len;
        assert!(
            zoomed_len < full_len,
            "{}: + must shrink view_len",
            lang.code()
        );
        press(&mut a, KeyCode::Char('-'));
        assert_eq!(a.sector_map.as_ref().unwrap().report.view_len, full_len);
        press(&mut a, KeyCode::Char('+'));
        press(&mut a, KeyCode::Char('0'));
        assert_eq!(a.sector_map.as_ref().unwrap().report.view_len, full_len);

        // Open Hex+ASCII modal via Enter and check zero clipping across all 8 languages.
        press(&mut a, KeyCode::Enter);
        assert!(a.sector_map.as_ref().unwrap().hex_modal.is_some());
        CUT.with_borrow_mut(Vec::clear);
        let hex_txt = show(&mut a, 80, 24);
        let hex_cuts = CUT.with_borrow(std::clone::Clone::clone);
        assert!(
            hex_cuts.is_empty(),
            "{}: clipped hex modal text: {hex_cuts:?}\n{hex_txt}",
            lang.code()
        );
        assert!(hex_txt.contains("Protective MBR"), "{hex_txt}");

        // Scroll inside Hex viewer, Esc closes modal, Esc closes sector map.
        press(&mut a, KeyCode::Down);
        assert_eq!(
            a.sector_map
                .as_ref()
                .unwrap()
                .hex_modal
                .as_ref()
                .unwrap()
                .offset,
            16
        );
        press(&mut a, KeyCode::Up);
        assert_eq!(
            a.sector_map
                .as_ref()
                .unwrap()
                .hex_modal
                .as_ref()
                .unwrap()
                .offset,
            0
        );
        press(&mut a, KeyCode::Esc);
        assert!(a.sector_map.as_ref().unwrap().hex_modal.is_none());
        assert!(a.sector_map.is_some());
        press(&mut a, KeyCode::Esc);
        assert!(a.sector_map.is_none());
    }

    // Also verify `M` works from Files screen and `x` opens the Hex viewer.
    let mut a = browsing(Lang::EN);
    a.place = Place::Files;
    a.probe = Some(probe(&img, 1));
    a.probe.as_mut().unwrap().target.region.start = 0;
    a.probe.as_mut().unwrap().target.region.len = size;
    a.probe.as_mut().unwrap().target.region.origin = Origin::Whole;
    press(&mut a, KeyCode::Char('M'));
    assert!(
        a.sector_map.is_some(),
        "M must open sector map on Files screen"
    );
    press(&mut a, KeyCode::Char('x'));
    assert!(
        a.sector_map.as_ref().unwrap().hex_modal.is_some(),
        "x must open hex modal"
    );
    press(&mut a, KeyCode::Esc);
    press(&mut a, KeyCode::Esc);
    assert!(a.sector_map.is_none());

    // Source image strictly untouched.
    assert_eq!(std::fs::read(&img).unwrap(), raw);
}

#[test]
fn v120_rescue_wizard_runs_multipass_and_reports_summary() {
    let dir = tempfile::tempdir().unwrap();
    let src_dir = dir.path().join("src");
    let out_dir = dir.path().join("out");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::create_dir_all(&out_dir).unwrap();
    let src_path = src_dir.join("failing.img");
    let mut fat = fat_image::Fat::new(32);
    fat.file(
        fat_image::Dir::Root,
        Some("note.txt"),
        b"NOTE    TXT",
        &fat_image::pattern(2048, 0x77),
        false,
    );
    std::fs::write(&src_path, &fat.img).unwrap();

    let mut a = app(Lang::EN);
    a.home = out_dir.clone();
    a.engine.open(src_path.clone(), false);
    wait(&mut a);

    press(&mut a, KeyCode::Char('g'));
    let wiz = show(&mut a, 80, 28);
    assert!(
        wiz.contains("Rescue failing disk to image (multi-pass)"),
        "{wiz}"
    );
    // Select 3rd choice: Make image (0) -> Clone (1) -> Rescue (2).
    press(&mut a, KeyCode::Down);
    press(&mut a, KeyCode::Down);
    press(&mut a, KeyCode::Char(' '));
    press(&mut a, KeyCode::Enter); // Next -> RescueSetup

    let setup = show(&mut a, 80, 28);
    assert!(setup.contains("Mapfile"), "{setup}");
    assert!(setup.contains("resume from mapfile"), "{setup}");
    press(&mut a, KeyCode::Enter); // Start rescue
    wait(&mut a);

    let done = show(&mut a, 80, 28);
    assert!(done.contains("Rescue finished"), "{done}");
    assert!(done.contains("Rescued:"), "{done}");
    assert!(done.contains("Bad sectors:"), "{done}");
    assert!(done.contains("Passes:"), "{done}");
    let out_img = out_dir.join("failing-image-rescue.img");
    let out_map = out_dir.join("failing-image-rescue.map");
    assert!(out_img.is_file());
    assert!(out_map.is_file());
    assert_eq!(std::fs::read(&out_img).unwrap(), fat.img);

    // Starting again without resume must refuse existing mapfile / output cleanly.
    press(&mut a, KeyCode::Enter);
    press(&mut a, KeyCode::Char('g'));
    press(&mut a, KeyCode::Down);
    press(&mut a, KeyCode::Down);
    press(&mut a, KeyCode::Char(' '));
    press(&mut a, KeyCode::Enter);
    press(&mut a, KeyCode::Enter);
    let refused = show(&mut a, 80, 28);
    assert!(refused.contains("already exists"), "{refused}");
}

#[test]
fn v120_quick_find_o_key_hits_and_zero_hit_escalation() {
    let dir = tempfile::tempdir().unwrap();
    let img_path = dir.path().join("quick.img");
    let mut fat = fat_image::Fat::new(32);
    let payload = fat_image::pattern(1500, 0x42);
    fat.file(
        fat_image::Dir::Root,
        Some("report.txt"),
        b"REPORT  TXT",
        &payload,
        false,
    );
    std::fs::write(&img_path, &fat.img).unwrap();

    let mut a = app(Lang::EN);
    a.home = dir.path().to_path_buf();
    a.engine.open(img_path, false);
    wait(&mut a);
    assert_eq!(a.place, Place::Pick);
    assert_eq!(a.side, Side::Right);

    // 1. Press `O` -> enter "report.txt" -> hit appears immediately in Files.
    press(&mut a, KeyCode::Char('O'));
    let prompt = show(&mut a, 80, 24);
    assert!(prompt.contains("Find specific file (fast)"), "{prompt}");
    for ch in "report.txt".chars() {
        press(&mut a, KeyCode::Char(ch));
    }
    press(&mut a, KeyCode::Enter);
    wait(&mut a);
    assert_eq!(a.place, Place::Files);
    assert_eq!(a.found.as_ref().unwrap().rows.len(), 1);
    assert!(
        a.found.as_ref().unwrap().rows[0]
            .event
            .path
            .ends_with("report.txt")
    );
    press(&mut a, KeyCode::Enter); // close Targeted scan finished notice

    // 2. Return to Pick (`c`), press `O` with non-matching pattern -> 0-hit notice offers F2 full scan.
    press(&mut a, KeyCode::Char('c'));
    assert_eq!(a.place, Place::Pick);
    press(&mut a, KeyCode::Char('O'));
    for ch in "missing-file-xyz.pdf".chars() {
        press(&mut a, KeyCode::Char(ch));
    }
    press(&mut a, KeyCode::Enter);
    wait(&mut a);
    let zero = show(&mut a, 80, 28);
    assert!(
        zero.contains("F2"),
        "expected F2 hint in 0-hit notice: {zero}"
    );
    assert!(zero.contains("Start full scan"), "{zero}");
}

#[test]
fn v120_boot_check_b_key_and_menu_show_scrollable_report() {
    let dir = tempfile::tempdir().unwrap();
    let img_path = dir.path().join("fat_boot.img");
    let fat = fat_image::Fat::new(32);
    std::fs::write(&img_path, &fat.img).unwrap();

    let mut a = app(Lang::EN);
    a.home = dir.path().to_path_buf();
    a.engine.open(img_path, false);
    wait(&mut a);

    // Trigger via `B` on Pick screen.
    press(&mut a, KeyCode::Char('B'));
    wait(&mut a);
    let report = show(&mut a, 80, 28);
    assert!(report.contains("Boot diagnostics"), "{report}");
    assert!(report.contains("UEFI ESP"), "{report}");
    assert!(report.contains("Table:"), "{report}");
    press(&mut a, KeyCode::Esc);

    // Also accessible via F9 File menu -> Boot diagnostics.
    press(&mut a, KeyCode::F(9));
    let menu = show(&mut a, 80, 24);
    assert!(menu.contains("Boot diagnostics"), "{menu}");
    press(&mut a, KeyCode::Down); // Partition editor
    press(&mut a, KeyCode::Down); // Disk sector map
    press(&mut a, KeyCode::Down); // Edit volume metadata
    press(&mut a, KeyCode::Down); // Disk health
    press(&mut a, KeyCode::Down); // Check integrity
    press(&mut a, KeyCode::Down); // Boot diagnostics
    press(&mut a, KeyCode::Enter);
    wait(&mut a);
    let report2 = show(&mut a, 80, 28);
    assert!(report2.contains("Boot diagnostics"), "{report2}");
}

#[test]
fn v120_recover_form_switches_to_disk_image_and_selects_fs() {
    let dir = tempfile::tempdir().unwrap();
    let src_dir = dir.path().join("src");
    let out_dir = dir.path().join("out");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::create_dir_all(&out_dir).unwrap();
    let src_path = src_dir.join("src.img");
    let mut fat = fat_image::Fat::new(32);
    let data = fat_image::pattern(2000, 0x19);
    fat.file(
        fat_image::Dir::Root,
        Some("hello.txt"),
        b"HELLO   TXT",
        &data,
        false,
    );
    std::fs::write(&src_path, &fat.img).unwrap();

    let mut a = app(Lang::EN);
    a.home = out_dir.clone();
    a.folder = super::files::Folder::open(&out_dir);
    a.engine.open(src_path, false);
    wait(&mut a);
    // Start targeted scan via `O` for hello.txt.
    press(&mut a, KeyCode::Char('O'));
    for ch in "hello.txt".chars() {
        press(&mut a, KeyCode::Char(ch));
    }
    press(&mut a, KeyCode::Enter);
    wait(&mut a);
    press(&mut a, KeyCode::Enter); // dismiss Targeted scan finished

    // Open F5 Recover dialog, pick Disk image (.img) + Ext4.
    press(&mut a, KeyCode::F(5));
    let form_view = show(&mut a, 80, 30);
    assert!(form_view.contains("Disk image (.img)"), "{form_view}");
    assert!(form_view.contains("Archive (.tar.zst)"), "{form_view}");
    press(&mut a, KeyCode::Down); // Archive
    press(&mut a, KeyCode::Down); // Disk image (.img)
    press(&mut a, KeyCode::Char(' '));
    // Move to Image FS select, cycle FAT32 -> exFAT -> Ext4.
    press(&mut a, KeyCode::Down);
    press(&mut a, KeyCode::Right);
    press(&mut a, KeyCode::Right);
    let ext4_view = show(&mut a, 80, 30);
    assert!(ext4_view.contains("< Ext4 >"), "{ext4_view}");
    assert!(ext4_view.contains("recovered.img"), "{ext4_view}");

    // Wait for preflight Checked reply.
    while !show(&mut a, 80, 30).contains("Ready") {
        let reply = a
            .engine
            .replies
            .recv_timeout(std::time::Duration::from_secs(10))
            .unwrap();
        a.reply(reply);
    }
    press(&mut a, KeyCode::Enter); // Start recovery
    wait(&mut a);

    let done = show(&mut a, 80, 28);
    assert!(
        done.contains("Recovery finished: disk image created"),
        "{done}"
    );
    let out_img = out_dir.join("recovered.img");
    assert!(out_img.is_file());
    assert_eq!(std::fs::metadata(&out_img).unwrap().len(), 40 * MIB);
}
