//! Draw the current state. Lists format only the rows that fit on the screen.
use super::{
    app::{
        Action, App, Cursor, Dialog, Hit, KEYS, MENUS, PICK_ACTIONS, Page, Place, Side, Slot,
        target_line,
    },
    engine::Task,
    files::Kind,
    form,
    lang::Lang,
    link::{self, DiskRow},
    model::{Depth, Findings, Item, Listing, badges, deleted},
    region,
    screen::{Rect, Screen, Style},
    text::{self, grouped, short},
    tools,
    trace::Tone,
};
use crate::progress::Reading;
use std::time::Duration;

#[cfg(test)]
thread_local! {
    pub(super) static FORMATTED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

const NARROW: usize = 72;

/// Letters that do the same as the function keys, in the same order.
pub(super) const LETTERS: [&str; 10] = ["?", "s", "v", "f", "x", "t", "/", "u", "m", "q"];

pub(super) fn draw(app: &mut App, s: &mut Screen) {
    app.hits.clear();
    if s.w < 40 || s.h < 12 {
        let note = app.lang.t("Enlarge the window to 40x12 or more.");
        for (y, line) in text::wrap(note, s.w).iter().enumerate() {
            s.put(0, y, s.w, line, Style::default());
        }
        return;
    }
    let loading = app.task() == Some(Task::Read);
    if let Some(p) = &mut app.preview {
        p.draw(s, app.lang, app.theme, loading);
        target_bar(app, s);
        preview_keys(app, s);
    } else if app.part_editor.is_some() {
        menu_bar(app, s);
        target_bar(app, s);
        if let Some(editor) = &mut app.part_editor {
            editor.draw(s, app.lang, app.theme);
        }
    } else if app.sector_map.is_some() {
        menu_bar(app, s);
        target_bar(app, s);
        if let Some(map) = &mut app.sector_map {
            map.draw(s, app.lang, app.theme);
        }
    } else {
        menu_bar(app, s);
        target_bar(app, s);
        let streaming = app.scan_running();
        let body = Rect::new(0, 2, s.w, s.h - if streaming { 5 } else { 4 });
        panels(app, s, body);
        status(app, s, if streaming { s.h - 3 } else { s.h - 2 });
        if streaming {
            scan_bar(app, s, s.h - 2);
        }
        key_bar(app, s);
    }
    if app
        .engine
        .job
        .as_ref()
        .is_some_and(|j| j.task != Task::Read)
    {
        progress(app, s);
    }
    let count = app.dialogs.len();
    for i in 0..count {
        dialog(app, s, i, i + 1 == count);
    }
}

fn menu_bar(app: &mut App, s: &mut Screen) {
    let t = app.theme;
    s.fill(Rect::new(0, 0, s.w, 1), " ", t.menu());
    let open = match app.dialogs.last() {
        Some(Dialog::Menu(column, _)) => Some(*column),
        _ => None,
    };
    let mut x = 2;
    for (i, (label, _)) in MENUS.iter().enumerate() {
        let label = format!(" {} ", app.lang.t(label));
        let style = if open == Some(i) {
            t.menu_open()
        } else {
            t.menu()
        };
        let used = s.put(x, 0, s.w, &label, style);
        app.hits.push((Rect::new(x, 0, used, 1), Hit::Title(i)));
        x += used + 2;
    }
    let name = concat!("necrofs ", env!("CARGO_PKG_VERSION"), " ");
    if x + name.len() < s.w {
        s.put(s.w - name.len(), 0, name.len(), name, t.menu_key());
    }
}

/// The disk and range every action applies to, visible on every screen.
fn target_bar(app: &App, s: &mut Screen) {
    let l = app.lang;
    let t = app.theme;
    let y = usize::from(app.preview.is_none());
    s.fill(Rect::new(0, y, s.w, 1), " ", t.status());
    let label = format!(" {} ", l.t("Target"));
    let x = s.put(0, y, s.w, &label, t.alert());
    match &app.probe {
        Some(p) => {
            let state = if app.lost.is_some() {
                l.t("disconnected ")
            } else {
                l.t("opened read-only ")
            };
            let room = (s.w - x).saturating_sub(text::width(state) + 1);
            s.put(
                x,
                y,
                room,
                &text::head(&target_line(&p.target, l), room),
                t.key(),
            );
            s.put(s.w - text::width(state), y, s.w, state, t.status());
        }
        None => {
            let note = l.t("none yet. Choose a disk or an image file.");
            s.put(x, y, s.w - x, note, t.status());
        }
    }
}

fn panels(app: &mut App, s: &mut Screen, r: Rect) {
    let single = s.w < NARROW;
    let left_w = if single {
        r.w
    } else {
        match app.place {
            Place::Pick => r.w / 2,
            _ if r.w >= 120 => r.w * 3 / 5,
            _ => r.w / 2,
        }
    };
    let left = Rect::new(r.x, r.y, left_w, r.h);
    let right = Rect::new(
        r.x + if single { 0 } else { left_w },
        r.y,
        if single { r.w } else { r.w - left_w },
        r.h,
    );
    if app.place == Place::Times {
        app.trace_for(right.w.saturating_sub(4));
    }
    for (side, area) in [(Side::Left, left), (Side::Right, right)] {
        if single && app.side != side {
            continue;
        }
        app.hits.push((area, Hit::Panel(side)));
        s.frame(area, app.theme.panel());
        match (app.place, side) {
            (Place::Pick, Side::Left) if app.browsing => images(app, s, area),
            (Place::Pick, Side::Left) => disks(app, s, area),
            (Place::Pick, Side::Right) => regions(app, s, area),
            (Place::Files, Side::Left) => files(app, s, area),
            (Place::Files, Side::Right) => folder(app, s, area),
            (Place::Times, Side::Left) => times(app, s, area),
            (Place::Times, Side::Right) => evidence(app, s, area),
        }
    }
}

/// Center a heading on the border. A long path keeps its end, after the whole heading.
fn title(app: &App, s: &mut Screen, r: Rect, side: Side, heading: &str, path: &str) {
    let room = r.w.saturating_sub(6);
    let path = text::tail(path, room.saturating_sub(text::width(heading) + 1));
    let gap = if heading.is_empty() || path.is_empty() {
        ""
    } else {
        " "
    };
    let name = format!(" {heading}{gap}{path} ");
    let style = if app.side == side {
        app.theme.title()
    } else {
        app.theme.folder()
    };
    s.put(r.x + (r.w - text::width(&name)) / 2, r.y, r.w, &name, style);
}

/// One list row: its cells left to right, each with a width, and its color away from the cursor.
struct Row {
    cells: Vec<(String, usize)>,
    style: Style,
    kind: Option<Style>,
    state: Option<Style>,
    marked: bool,
}

/// Draw the visible part of a list with a column header and return the area below it.
#[allow(clippy::too_many_arguments)]
fn list(
    app: &mut App,
    s: &mut Screen,
    r: Rect,
    side: Side,
    header: Option<&[(String, usize)]>,
    footer: usize,
    len: usize,
    mut cursor: Cursor,
    row: impl Fn(&App, usize) -> Row,
) -> (Cursor, usize) {
    let t = app.theme;
    let mut y = r.y + 1;
    if let Some(cells) = header {
        cells_at(s, r.x + 1, y, cells, t.heading(), None, None);
        y += 1;
    }
    let bottom = r.y + r.h - 1 - footer;
    let height = bottom.saturating_sub(y);
    cursor.fit(len, height);
    app.heights[usize::from(side == Side::Right)] = height;
    let width = r.w.saturating_sub(2);
    for i in cursor.top..(cursor.top + height).min(len) {
        #[cfg(test)]
        FORMATTED.set(FORMATTED.get() + 1);
        let line = row(app, i);
        let here = i == cursor.at;
        let style = match (here, app.side == side) {
            (true, true) if line.marked => t.cursor_marked(),
            (true, true) => t.cursor(),
            (true, false) => t.idle_cursor(),
            _ if line.marked => t.marked(),
            _ => line.style,
        };
        s.fill(Rect::new(r.x + 1, y, width, 1), " ", style);
        let state = line.state.filter(|_| !here && !line.marked);
        let kind = line.kind.filter(|_| !here && !line.marked);
        cells_at(s, r.x + 1, y, &line.cells, style, kind, state);
        app.hits
            .push((Rect::new(r.x + 1, y, width, 1), Hit::Row(side, i)));
        y += 1;
    }
    // A thumb on the right border shows the place in a long list.
    if len > height && height > 0 {
        let span = len - height;
        let at = (cursor.top * (height - 1)).checked_div(span).unwrap_or(0);
        s.put(r.x + r.w - 1, bottom - height + at, 1, "█", t.panel());
    }
    (cursor, bottom)
}

fn cells_at(
    s: &mut Screen,
    mut x: usize,
    y: usize,
    cells: &[(String, usize)],
    style: Style,
    kind: Option<Style>,
    last: Option<Style>,
) {
    for (i, (cell, width)) in cells.iter().enumerate() {
        let style = if i + 1 == cells.len() {
            last.unwrap_or(style)
        } else if i + 2 == cells.len() {
            kind.unwrap_or(style)
        } else {
            style
        };
        s.put(x, y, *width, cell, style);
        x += width + 1;
    }
}

/// Text lines in the lower part of a panel.
fn footer(s: &mut Screen, r: Rect, y: usize, lines: &[(String, Style)], frame: Style) {
    s.divider(r, y, frame);
    for (i, (line, style)) in lines.iter().enumerate() {
        s.put(r.x + 2, y + 1 + i, r.w.saturating_sub(4), line, *style);
    }
}

// ---- choosing a target ----

fn disk_row(app: &App, d: &DiskRow, width: usize) -> Row {
    let l = app.lang;
    let fresh = app.fresh.contains_key(&d.path);
    let state = if fresh {
        l.t("new")
    } else if d.in_use == Some(true) {
        l.t("in use")
    } else if d.readable == Some(false) {
        l.t("denied")
    } else {
        ""
    };
    let name = 10;
    let model = width.saturating_sub(name + 5 + 4 + 4 + 6 + 5);
    let health = app.health.get(&d.path);
    let t = app.theme;
    let tone = match health {
        Some(Some(r)) => match r.status {
            crate::smart::HealthStatus::Healthy => Some(t.good()),
            crate::smart::HealthStatus::Warning => Some(t.marked()),
            crate::smart::HealthStatus::CriticalImagingRecommended => Some(t.damaged()),
            crate::smart::HealthStatus::Unsupported => None,
        },
        _ => None,
    };
    Row {
        cells: vec![
            (
                format!(" {}", text::head(&link::name(&d.path, l), name - 1)),
                name,
            ),
            (text::head(d.model.as_deref().unwrap_or("-"), model), model),
            (text::right(&short(d.size), 5), 5),
            (text::head(&d.bus, 4), 4),
            (tools::badge(l, health).to_owned(), 4),
            (state.to_owned(), 6),
        ],
        style: if fresh {
            app.theme.heading()
        } else {
            app.theme.panel()
        },
        state: None,
        kind: tone,
        marked: false,
    }
}

fn disks(app: &mut App, s: &mut Screen, r: Rect) {
    let l = app.lang;
    let t = app.theme;
    title(app, s, r, Side::Left, l.t("Connected disks"), "");
    let len = PICK_ACTIONS
        + match &app.disks {
            Some(Ok(rows)) => rows.len(),
            _ => 0,
        };
    let width = r.w - 2;
    let (cursor, bottom) = list(
        app,
        s,
        r,
        Side::Left,
        None,
        4,
        len,
        app.disk_cursor,
        |app, i| {
            let action = [
                l.t(" [ Open an image file... ]"),
                l.t(" [ Type a path... ]"),
            ];
            match (action.get(i), &app.disks) {
                (None, Some(Ok(rows))) => disk_row(app, &rows[i - PICK_ACTIONS], width),
                (label, _) => Row {
                    cells: vec![(label.copied().unwrap_or("").to_owned(), width)],
                    style: t.folder(),
                    kind: None,
                    state: None,
                    marked: false,
                },
            }
        },
    );
    app.disk_cursor = cursor;
    let chosen = match &app.disks {
        Some(Ok(rows)) => cursor
            .at
            .checked_sub(PICK_ACTIONS)
            .and_then(|i| rows.get(i)),
        _ => None,
    };
    let room = r.w.saturating_sub(4);
    let mut lines: Vec<(String, Style)> = Vec::new();
    if let Some(d) = chosen
        && tools::failing(app.health.get(&d.path))
    {
        let banner = format!("! {} (g)", l.t("Make an image before scanning"));
        lines.push((text::head(&banner, room), t.damaged()));
    }
    let note = match (&app.disks, chosen) {
        (None, _) => l.t("Reading the disk list..."),
        (Some(Err(e)), _) => &e.detail,
        (_, Some(d)) => {
            // The whole model name, which the list may have cut.
            let mut parts = vec![
                d.model
                    .clone()
                    .unwrap_or_else(|| l.t("unknown model").into()),
            ];
            parts.extend((!d.bus.is_empty()).then(|| d.bus.clone()));
            parts.push(short(d.size));
            // USB says it already.
            parts.extend((d.external && d.bus != "USB").then(|| l.t("external").to_owned()));
            parts.extend(d.problem.clone());
            lines.push((text::head(&parts.join(" · "), room), t.folder()));
            if d.readable == Some(false) {
                l.t("Reading it needs administrator rights. Enter shows how.")
            } else if d.in_use == Some(true) {
                l.t("Part of it is in use. Enter lists its ranges.")
            } else {
                l.t("Enter opens it read-only and lists its ranges.")
            }
        }
        (Some(Ok(rows)), None) if rows.is_empty() => {
            l.t("No disks found. A disk appears here when you plug it in.")
        }
        _ if cursor.at == 0 => l.t("Open an image of a whole disk or of one partition."),
        _ => l.t("Open a disk that is not listed by its path."),
    };
    lines.extend(
        text::wrap(note, room)
            .into_iter()
            .map(|line| (line, t.panel())),
    );
    lines.truncate(3);
    footer(s, r, bottom, &lines, t.panel());
}

fn images(app: &mut App, s: &mut Screen, r: Rect) {
    let l = app.lang;
    let t = app.theme;
    let name = app.images.label();
    title(app, s, r, Side::Left, l.t("Image:"), &name);
    let len = app.images.entries.len() + 1;
    let width = r.w - 2;
    let (cursor, bottom) = list(
        app,
        s,
        r,
        Side::Left,
        None,
        3,
        len,
        app.images.cursor,
        |app, i| match i {
            0 => Row {
                cells: vec![(l.t(" [ Back to disks ]").to_owned(), width)],
                style: t.folder(),
                kind: None,
                state: None,
                marked: false,
            },
            _ => local_row(app, &app.images.entries[i - 1], width),
        },
    );
    app.images.cursor = cursor;
    let line = match (
        &app.images.error,
        cursor
            .at
            .checked_sub(1)
            .and_then(|i| app.images.entries.get(i)),
    ) {
        (Some(e), _) => (text::head(e, r.w.saturating_sub(4)), t.damaged()),
        (_, Some(e)) => (text::tail(&e.label, r.w.saturating_sub(4)), t.panel()),
        _ => (String::new(), t.panel()),
    };
    let hint = l.t("Enter opens, Backspace goes up");
    footer(
        s,
        r,
        bottom,
        &[line, (hint.to_owned(), t.faint())],
        t.panel(),
    );
}

fn local_row(app: &App, e: &super::files::LocalFile, width: usize) -> Row {
    let t = app.theme;
    let size = match e.kind {
        Kind::Up => app.lang.t("up").to_owned(),
        Kind::Folder => app.lang.t("folder").to_owned(),
        Kind::File => short(e.size),
        Kind::Other => "-".into(),
    };
    let slash = if e.kind == Kind::Folder { "/" } else { " " };
    let name = width.saturating_sub(7);
    Row {
        cells: vec![
            (format!("{slash}{}", text::head(&e.label, name - 1)), name),
            (text::right(&size, 6), 6),
        ],
        style: if matches!(e.kind, Kind::File | Kind::Other) {
            t.panel()
        } else {
            t.folder()
        },
        state: None,
        kind: None,
        marked: false,
    }
}

fn regions(app: &mut App, s: &mut Screen, r: Rect) {
    let l = app.lang;
    let t = app.theme;
    let lines_at = |s: &mut Screen, lines: &[(String, Style)]| {
        for (i, (line, style)) in lines.iter().enumerate().take(r.h.saturating_sub(3)) {
            s.put(r.x + 2, r.y + 2 + i, r.w.saturating_sub(4), line, *style);
        }
    };
    let room = r.w.saturating_sub(4);
    let paragraph = |text: &str, style: Style| {
        text::wrap(text, room)
            .into_iter()
            .map(move |t| (t, style))
            .collect::<Vec<_>>()
    };
    let shown = |p: &std::path::Path| text::show(p.as_os_str().as_encoded_bytes());
    let path = match &app.disk {
        None => {
            title(app, s, r, Side::Right, l.t("Ranges on the disk"), "");
            let mut lines = paragraph(
                l.t("Open a disk or image on the left to list its partitions and free space here."),
                t.panel(),
            );
            lines.push((String::new(), t.panel()));
            lines.extend(paragraph(
                l.t("The disk is read directly, so nothing needs to be mounted. Leave the disk unmounted.",
                ),
                t.faint(),
            ));
            return lines_at(s, &lines);
        }
        Some(Err((path, trouble))) => {
            title(app, s, r, Side::Right, "", &shown(path));
            let (what, next) = trouble.explain(l);
            let mut lines = paragraph(what, t.heading());
            lines.push((String::new(), t.panel()));
            lines.extend(paragraph(next, t.panel()));
            if trouble.needs_permission() {
                let steps = app.permission_steps(path);
                for (i, step) in steps.iter().enumerate() {
                    let last = i + 1 == steps.len();
                    if last {
                        lines.push((String::new(), t.panel()));
                    }
                    lines.extend(paragraph(step, if last { t.folder() } else { t.panel() }));
                }
            }
            lines.push((String::new(), t.panel()));
            lines.extend(paragraph(&trouble.detail, t.faint()));
            return lines_at(s, &lines);
        }
        Some(Ok(d)) => format!("{} · {}", shown(&d.path), short(d.size)),
    };
    title(app, s, r, Side::Right, "", &path);
    let slots = app.slots();
    let width = r.w - 2;
    let name = width.saturating_sub(6 + 5 + 8 + 6 + 4);
    let header = [
        (l.t(" No.").to_owned(), 6),
        (l.t("Name").to_owned(), name),
        (text::right(l.t("Size"), 5), 5),
        (l.t("Kind").to_owned(), 8),
        (l.t("State").to_owned(), 6),
    ];
    let (cursor, bottom) = list(
        app,
        s,
        r,
        Side::Right,
        Some(&header),
        4,
        slots.len(),
        app.slot_cursor,
        |app, i| {
            let Some(Ok(disk)) = &app.disk else {
                return Row {
                    cells: Vec::new(),
                    style: t.panel(),
                    kind: None,
                    state: None,
                    marked: false,
                };
            };
            match slots[i] {
                Slot::Search => Row {
                    cells: vec![(l.t(" [ Search for unlisted ext ranges... ]").into(), width)],
                    style: t.folder(),
                    kind: None,
                    state: None,
                    marked: false,
                },
                Slot::Gap(_, len) => Row {
                    cells: vec![
                        (" -".into(), 6),
                        (l.t("unused").into(), name),
                        (text::right(&short(len), 5), 5),
                        (String::new(), 8),
                        (String::new(), 6),
                    ],
                    style: t.faint(),
                    kind: None,
                    state: None,
                    marked: false,
                },
                Slot::Region(n) => {
                    let region = &disk.regions[n];
                    let (kind, supported) = region::describe(region.fs, l);
                    let in_use = disk.refused[n].as_ref();
                    let state = match in_use {
                        Some(t) if t.in_use() => l.t("in use"),
                        Some(_) => l.t("no"),
                        None => "",
                    };
                    Row {
                        cells: vec![
                            (format!(" {}", region::origin(region.origin, l)), 6),
                            (
                                text::head(region.label.as_deref().unwrap_or("-"), name),
                                name,
                            ),
                            (text::right(&short(region.len), 5), 5),
                            (kind.to_owned(), 8),
                            (state.to_owned(), 6),
                        ],
                        style: if supported && in_use.is_none() {
                            t.folder()
                        } else {
                            t.faint()
                        },
                        kind: None,
                        state: None,
                        marked: false,
                    }
                }
            }
        },
    );
    app.slot_cursor = cursor;
    let mut lines = Vec::new();
    match (slots.get(cursor.at), &app.disk) {
        (Some(Slot::Region(n)), Some(Ok(d))) => {
            let region = &d.regions[*n];
            lines.push((
                format!("{} {} · {}", l.t("start"), grouped(region.start), short(region.len)),
                t.panel(),
            ));
            let (note, style) = if let Some(trouble) = &d.refused[*n] {
                (trouble.explain(l).1, t.marked())
            } else if region::describe(region.fs, l).1 {
                (l.t("Enter chooses this range."), t.folder())
            } else if region.fs == region::FsKind::Encrypted {
                (
                    l.t("Encrypted volume. Press U to unlock read-only."),
                    t.marked(),
                )
            } else {
                (l.t("This kind cannot be scanned yet."), t.faint())
            };
            lines.extend(paragraph(note, style));
        }
        (Some(Slot::Search), _) => lines.extend(paragraph(
            l.t("Reads the whole disk for filesystems its table does not list. Large disks take long.",
            ),
            t.panel(),
        )),
        (Some(Slot::Gap(start, len)), _) => lines.push((
            format!("{} {} · {}", l.t("start"), grouped(*start), short(*len)),
            t.panel(),
        )),
        _ => lines.extend(paragraph(
            l.t("No partition table and no ext filesystem were found.",
            ),
            t.panel(),
        )),
    }
    lines.truncate(3);
    footer(s, r, bottom, &lines, t.panel());
}

// ---- results ----

fn state_style(app: &App, status: &str) -> Style {
    match status {
        "LIVE" | "VERIFIED" => app.theme.good(),
        "PARTIAL" | "TRIMMED_SUSPECT" => app.theme.damaged(),
        _ => app.theme.faint(),
    }
}

fn kind_style(app: &App, kind: &str) -> Style {
    match kind {
        "LIVE" => app.theme.good(),
        "PREV_VERSION" => app.theme.folder(),
        _ => app.theme.damaged(),
    }
}

/// Date and time without the year for narrow columns.
fn moment(seconds: Option<i64>, wide: bool) -> String {
    let Some(full) = seconds.map(text::when) else {
        return "-".into();
    };
    if wide {
        full.get(..16).unwrap_or(&full).to_owned()
    } else {
        full.get(5..16).unwrap_or(&full).to_owned()
    }
}

fn file_row(
    app: &App,
    found: &Findings,
    listing: &Listing,
    row: usize,
    width: usize,
    full_path: bool,
) -> Row {
    let c = &found.rows[row];
    let l = app.lang;
    let marked = listing.is_marked(row);
    let label = if full_path {
        found.path(row)
    } else {
        found.names[row].clone()
    };
    let status = c.event.status.as_str();
    let kind = c.event.kind.as_str();
    let mut cells = Vec::new();
    let wide = width >= 60;
    if app.forensic {
        let (mime, flags) = forensic_widths(width);
        let mut name = width.saturating_sub(5 + 4 + flags + 3);
        if mime > 0 {
            name = name.saturating_sub(mime + 1);
        }
        let mark = if marked { "*" } else { " " };
        let room = name.saturating_sub(1);
        let label = if full_path {
            text::tail(&label, room)
        } else {
            text::head(&label, room)
        };
        cells.push((format!("{mark}{label}"), name));
        cells.push((text::right(&short(c.event.size), 5), 5));
        let entropy = c
            .entropy
            .map_or_else(|| "-".to_owned(), |e| format!("{e:.2}"));
        cells.push((text::right(&entropy, 4), 4));
        if mime > 0 {
            let shown = c.mime.as_deref().unwrap_or("-");
            cells.push((text::head(shown, mime), mime));
        }
        let found = badges(c);
        cells.push((text::head(&found.join(" "), flags), flags));
        return Row {
            cells,
            style: app.theme.panel(),
            kind: None,
            state: Some(if found.is_empty() {
                app.theme.faint()
            } else {
                app.theme.damaged()
            }),
            marked,
        };
    }
    let mut name = width.saturating_sub(5 + 4 + 6 + 3);
    if wide {
        name = name.saturating_sub(17);
    }
    let mark = if marked { "*" } else { " " };
    let label = if full_path {
        text::tail(&label, name - 1)
    } else {
        text::head(&label, name - 1)
    };
    cells.push((format!("{mark}{label}"), name));
    cells.push((text::right(&short(c.event.size), 5), 5));
    if wide {
        let ts = if c.event.is_live() {
            c.event.mtime
        } else {
            deleted(c)
        };
        cells.push((moment(ts, true), 16));
    }
    cells.push((l.kind_short(kind).to_owned(), 4));
    cells.push((l.state(status).to_owned(), 6));
    Row {
        cells,
        style: app.theme.panel(),
        kind: Some(kind_style(app, kind)),
        state: Some(state_style(app, status)),
        marked,
    }
}

/// Widths of the MIME and flag columns in the forensic view. A narrow list has no MIME column.
fn forensic_widths(width: usize) -> (usize, usize) {
    if width >= 60 { (12, 21) } else { (0, 11) }
}

/// Rows under a file list: the divider and its lines. The forensic view adds three hashes.
fn footer_rows(app: &App) -> usize {
    if app.forensic { 5 } else { 3 }
}

/// Details of the file under the cursor, and the marked total when there is one.
fn file_footer(app: &App, s: &mut Screen, r: Rect, y: usize) {
    let t = app.theme;
    let l = app.lang;
    let (Some(found), Some(listing)) = (&app.found, &app.list) else {
        return;
    };
    let room = r.w.saturating_sub(4);
    let mut lines = Vec::new();
    let item = match app.place {
        Place::Times => listing.times.get(app.time_cursor.at),
        _ => listing.items.get(app.file_cursor.at),
    };
    match item {
        Some(Item::File(row) | Item::Moment(row, _)) if app.forensic => {
            let c = &found.rows[*row];
            lines.push((text::tail(&found.path(*row), room), t.folder()));
            for (label, hash) in [
                ("SHA-256", Some(c.content_sha256.as_str())),
                ("SHA-1", c.content_sha1.as_deref()),
                ("MD5", c.content_md5.as_deref()),
            ] {
                let hash = hash.filter(|h| !h.is_empty()).unwrap_or("-");
                lines.push((text::head(&format!("{label} {hash}"), room), t.panel()));
            }
        }
        Some(Item::File(row) | Item::Moment(row, _)) => {
            let c = &found.rows[*row];
            lines.push((text::tail(&found.path(*row), room), t.folder()));
            let (role, when) = match c.event.kind.as_str() {
                "LIVE" => {
                    let role = l.t("live file (not deleted)");
                    let when = c.event.mtime.map(|m| {
                        let time = text::when(m);
                        format!("{} {}", l.t("modified"), time.get(..16).unwrap_or(""))
                    });
                    (role, when)
                }
                "PREV_VERSION" => {
                    let role = l.t("earlier version of existing file");
                    let when = deleted(c).map(|d| {
                        let time = text::when(d);
                        time.get(..16).unwrap_or("").to_owned()
                    });
                    (role, when)
                }
                _ => {
                    let role = l.t("deleted file (recovery)");
                    let when = deleted(c).map_or_else(
                        || l.t("deletion time unknown").to_owned(),
                        |d| {
                            let time = text::when(d);
                            format!("{} {}", time.get(..16).unwrap_or(""), l.t("deleted"))
                        },
                    );
                    (role, Some(when))
                }
            };
            let mut line = match when.as_deref() {
                Some(w) => format!("{} B · {role} · {w}", grouped(c.event.size)),
                None => format!("{} B · {role}", grouped(c.event.size)),
            };
            if text::width(&line) > room {
                line = match when.as_deref() {
                    Some(w) => format!("{} · {role} · {w}", short(c.event.size)),
                    None => format!("{} · {role}", short(c.event.size)),
                };
            }
            if text::width(&line) > room {
                line = format!("{} · {role}", short(c.event.size));
            }
            lines.push((line, t.panel()));
        }
        Some(Item::Folder(f)) => {
            let f = &found.folders[*f];
            lines.push((f.name.clone(), t.folder()));
            lines.push((
                format!("{} {} · {}", l.t("files"), f.count, short(f.bytes)),
                t.panel(),
            ));
        }
        _ => {
            let f = &found.folders[listing.folder];
            lines.push((found.folder_path(listing.folder), t.folder()));
            lines.push((
                format!("{} {} · {}", l.t("files"), f.count, short(f.bytes)),
                t.panel(),
            ));
        }
    }
    footer(s, r, y, &lines, t.panel());
    if listing.marked > 0 {
        let note = format!(
            " {} {} · {} ",
            l.t("marked"),
            listing.marked,
            short(listing.marked_bytes)
        );
        s.put(
            r.x + (r.w.saturating_sub(text::width(&note))) / 2,
            y,
            r.w,
            &note,
            t.marked(),
        );
    }
}

fn empty(app: &App, s: &mut Screen, r: Rect) {
    let l = app.lang;
    let note = match &app.list {
        None => l.t("Not scanned yet. Press F2 to scan."),
        Some(_) if app.scan_running() => {
            l.t("Scanning... found files will appear here as they are discovered.")
        }
        Some(list) if list.filter.active() => l.t("No file matches the filter. Change it with F4."),
        Some(_) => l.t("No deleted files were found."),
    };
    for (i, line) in text::wrap(note, r.w.saturating_sub(4)).iter().enumerate() {
        s.put(r.x + 2, r.y + 3 + i, r.w - 4, line, app.theme.panel());
    }
}

fn file_header(app: &App, width: usize, sort: &Listing) -> Vec<(String, usize)> {
    use super::model::SortKey;
    let l = app.lang;
    let arrow = |key: SortKey| match (sort.sort == key, sort.descending) {
        (false, _) => "",
        (true, false) => "▼",
        (true, true) => "▲",
    };
    let size = format!("{}{}", l.t("Size"), arrow(SortKey::Size));
    if app.forensic {
        let (mime, flags) = forensic_widths(width);
        let mut name = width.saturating_sub(5 + 4 + flags + 3);
        if mime > 0 {
            name = name.saturating_sub(mime + 1);
        }
        let mut cells = vec![
            (format!(" {}{}", l.t("Name"), arrow(SortKey::Name)), name),
            (text::right(&size, 5), 5),
            (text::right(l.t("Ent."), 4), 4),
        ];
        if mime > 0 {
            cells.push(("MIME".to_owned(), mime));
        }
        cells.push((l.t("Flags").to_owned(), flags));
        return cells;
    }
    let wide = width >= 60;
    let name = width.saturating_sub(5 + 4 + 6 + 3 + if wide { 17 } else { 0 });
    let mut cells = vec![
        (format!(" {}{}", l.t("Name"), arrow(SortKey::Name)), name),
        (text::right(&size, 5), 5),
    ];
    if wide {
        cells.push((format!("{}{}", l.t("Time"), arrow(SortKey::Deleted)), 16));
    }
    cells.push((l.file_kind_header().to_owned(), 4));
    cells.push((format!("{}{}", l.t("State"), arrow(SortKey::State)), 6));
    cells
}

fn files(app: &mut App, s: &mut Screen, r: Rect) {
    let l = app.lang;
    let t = app.theme;
    let (Some(found), Some(listing)) = (app.found.take(), app.list.take()) else {
        title(app, s, r, Side::Left, l.t("Files"), "");
        return empty(app, s, r);
    };
    let place = if listing.flat {
        l.t("all files").to_owned()
    } else {
        found.folder_path(listing.folder)
    };
    title(app, s, r, Side::Left, l.t("Files:"), &place);
    let width = r.w - 2;
    let header = file_header(app, width, &listing);
    let (cursor, bottom) = list(
        app,
        s,
        r,
        Side::Left,
        Some(&header),
        footer_rows(app),
        listing.items.len(),
        app.file_cursor,
        |app, i| {
            match listing.items[i] {
                Item::File(row) => file_row(app, &found, &listing, row, width, listing.flat),
                Item::Folder(f) => {
                    let f = &found.folders[f];
                    let name = width.saturating_sub(5 + 6 + 2);
                    // A folder is marked when every file in it is.
                    let marked = f.marked == f.count;
                    let mark = if marked {
                        "*"
                    } else if f.marked > 0 {
                        "+"
                    } else {
                        "/"
                    };
                    Row {
                        cells: vec![
                            (format!("{mark}{}", text::head(&f.name, name - 1)), name),
                            (text::right(&short(f.bytes), 5), 5),
                            (text::right(&f.count.to_string(), 6), 6),
                        ],
                        style: t.folder(),
                        kind: None,
                        state: None,
                        marked,
                    }
                }
                Item::Up | Item::Moment(..) => Row {
                    cells: vec![(format!(" .. {}", l.t("up")), width)],
                    style: t.folder(),
                    kind: None,
                    state: None,
                    marked: false,
                },
            }
        },
    );
    app.file_cursor = cursor;
    let none = listing.items.is_empty();
    (app.found, app.list) = (Some(found), Some(listing));
    if none {
        empty(app, s, r);
    }
    file_footer(app, s, r, bottom);
}

fn times(app: &mut App, s: &mut Screen, r: Rect) {
    let l = app.lang;
    let t = app.theme;
    let (Some(found), Some(listing)) = (app.found.take(), app.list.take()) else {
        title(app, s, r, Side::Left, l.t("Timeline"), "");
        return empty(app, s, r);
    };
    let zone = listing.times.iter().find_map(|i| match i {
        Item::File(row) => deleted(&found.rows[*row]),
        _ => None,
    });
    let zone = zone.map(text::zone).unwrap_or_default();
    title(app, s, r, Side::Left, l.t("Timeline"), &zone);
    let width = r.w - 2;
    let (cursor, bottom) = list(
        app,
        s,
        r,
        Side::Left,
        None,
        footer_rows(app),
        listing.times.len(),
        app.time_cursor,
        |app, i| {
            match listing.times[i] {
                Item::Moment(first, count) => {
                    let c = &found.rows[first];
                    let mut line = deleted(c)
                        .map_or_else(|| l.t("Deletion time unknown").to_owned(), text::when);
                    if let Some(seq) = c.event.deleted_seq {
                        line.push_str(&format!(" · {} {seq}", l.t("tx")));
                    }
                    line.push_str(&format!(" · {count}{}", l.t(" files")));
                    Row {
                        cells: vec![(line, width)],
                        style: t.heading(),
                        kind: None,
                        state: None,
                        marked: false,
                    }
                }
                Item::File(row) => {
                    let mut line = file_row(app, &found, &listing, row, width, true);
                    if width >= 60 && !app.forensic {
                        // The time is already in the heading. Show the owner instead.
                        let uid = found.rows[row].event.uid;
                        line.cells[2].0 = uid.map_or_else(String::new, |u| format!("uid {u}"));
                    }
                    line
                }
                Item::Up | Item::Folder(_) => Row {
                    cells: Vec::new(),
                    style: t.panel(),
                    kind: None,
                    state: None,
                    marked: false,
                },
            }
        },
    );
    app.time_cursor = cursor;
    let none = listing.times.is_empty();
    (app.found, app.list) = (Some(found), Some(listing));
    if none {
        empty(app, s, r);
    }
    file_footer(app, s, r, bottom);
}

fn evidence(app: &mut App, s: &mut Screen, r: Rect) {
    let l = app.lang;
    let t = app.theme;
    title(app, s, r, Side::Right, l.t("Trace: where it came from"), "");
    let lines = std::mem::take(&mut app.trace);
    let (cursor, _) = list(
        app,
        s,
        r,
        Side::Right,
        None,
        0,
        lines.len(),
        app.trace_cursor,
        |_, i| Row {
            cells: vec![(format!(" {}", lines[i].text), r.w - 2)],
            style: match lines[i].tone {
                Tone::Heading => t.heading(),
                Tone::Plain => t.panel(),
                Tone::Good => t.good(),
                Tone::Bad => t.damaged(),
                Tone::Link(_) => t.folder(),
            },
            kind: None,
            state: None,
            marked: false,
        },
    );
    app.trace = lines;
    app.trace_cursor = cursor;
}

fn folder(app: &mut App, s: &mut Screen, r: Rect) {
    let l = app.lang;
    let t = app.theme;
    let name = app.folder.label();
    title(app, s, r, Side::Right, l.t("Recover to:"), &name);
    let width = r.w - 2;
    let len = app.folder.entries.len();
    let (cursor, bottom) = list(
        app,
        s,
        r,
        Side::Right,
        None,
        3,
        len,
        app.folder.cursor,
        |app, i| local_row(app, &app.folder.entries[i], width),
    );
    app.folder.cursor = cursor;
    // The engine decides whether this folder shares storage with the source.
    let refused = app
        .storage
        .as_ref()
        .is_some_and(|s| !s.accepts(&app.folder.path.join("recovered")));
    let first = if let Some(e) = &app.folder.error {
        (text::head(e, r.w.saturating_sub(4)), t.damaged())
    } else if refused {
        (
            l.t("Refused: same storage as the source").to_owned(),
            t.damaged(),
        )
    } else if app.writable_fs.is_some() {
        (
            l.t("F5 recover · P copy file to disk").to_owned(),
            t.panel(),
        )
    } else {
        (l.t("F5 creates a new folder here").to_owned(), t.panel())
    };
    let free = app.folder.free.map_or_else(
        || "?".to_owned(),
        |n| format!("{} {} ({} B)", l.t("Free"), short(n), grouped(n)),
    );
    footer(s, r, bottom, &[first, (free, t.panel())], t.panel());
}

// ---- bottom rows ----

fn scan_bar(app: &App, s: &mut Screen, y: usize) {
    let Some(job) = &app.engine.scan_job else {
        return;
    };
    let l = app.lang;
    let t = app.theme;
    s.fill(Rect::new(0, y, s.w, 1), " ", t.status());
    let reading = job.monitor.read();
    let snap = app.telemetry.snapshot();
    let pct = if snap.total_bytes > 0 {
        snap.percent
    } else if let Some(phase) = reading.phases.last() {
        if phase.total > 0 {
            ((reading.done as f64 * 100.0) / phase.total as f64).min(100.0)
        } else {
            0.0
        }
    } else {
        0.0
    };
    let (bar_w, spark_w) = if s.w >= 120 {
        (16, 14)
    } else if s.w >= 76 {
        (6, 8)
    } else {
        (6, 6)
    };
    let bar = crate::progress::render_bar(pct, bar_w);
    let spark = snap.sparkline(spark_w);
    let rate = crate::progress::format_rate(snap.rate_bps);
    let elapsed = crate::progress::format_duration(snap.elapsed_secs);
    let eta = crate::progress::format_eta(snap.eta_secs);
    let bs = crate::progress::format_block_size(snap.block_size);
    let found = reading.found;
    let badge = if reading.paused {
        format!(" {}", l.t("PAUSED"))
    } else if snap.stalled {
        format!(" {}", l.t("STALLED"))
    } else {
        String::new()
    };
    let line = if s.w >= 120 {
        format!(
            " [{bar}] {pct:5.1}%  {rate}  {spark}  blk {}/{} ({bs})  {elapsed} / {} {eta}  {} {found}{badge}",
            crate::progress::format_block_grouped(snap.current_block),
            crate::progress::format_block_grouped(snap.total_blocks),
            l.t("ETA"),
            l.t("Found"),
        )
    } else if s.w >= 76 {
        format!(
            " [{bar}] {pct:3.0}% {rate} {spark} {}/{}({bs}) {elapsed}/{} {eta} {found}{badge}",
            crate::progress::format_block_count(snap.current_block),
            crate::progress::format_block_count(snap.total_blocks),
            l.t("ETA"),
        )
    } else {
        format!(
            " [{bar}] {pct:3.0}% {rate} {spark} {}/{}({bs}) {elapsed}{badge}",
            crate::progress::format_block_count(snap.current_block),
            crate::progress::format_block_count(snap.total_blocks),
        )
    };
    let style = if reading.paused {
        t.marked()
    } else if snap.stalled {
        t.damaged()
    } else {
        t.key()
    };
    let room = s.w.saturating_sub(1);
    s.put(0, y, room, &text::head(&line, room), style);
}

fn status(app: &App, s: &mut Screen, y: usize) {
    let l = app.lang;
    let t = app.theme;
    s.fill(Rect::new(0, y, s.w, 1), " ", t.status());
    if app.escape {
        s.put(1, y, s.w, l.t("Esc: press 1-9 or 0 for F1-F10"), t.alert());
        return;
    }
    if let Some(m) = &app.message {
        s.put(1, y, s.w - 2, m, t.alert());
        return;
    }
    let mut line = match (app.place, &app.found, &app.list) {
        (Place::Pick, None, _) | (_, None, _) | (_, _, None) => l
            .t("Tab other panel · Enter choose · F1 help · F10 quit")
            .to_owned(),
        (Place::Pick, Some(_), _) => l.t("c back to results · Enter choose").to_owned(),
        (_, Some(found), Some(list)) => {
            let tally = super::model::Tally::of_rows(found.rows.iter());
            let mut parts = vec![
                match found.depth {
                    Depth::Quick => l.t("Quick scan (estimate)"),
                    Depth::Full => l.t("Full scan"),
                    Depth::Targeted => l.t("Targeted scan"),
                }
                .to_owned(),
                format!(
                    "{} {} ({})",
                    l.t("files"),
                    found.rows.len(),
                    tally.kind_line(l)
                ),
            ];
            if list.filter.active() {
                parts.push(format!(
                    "{} {}",
                    l.t("filter on, shown"),
                    list.accepted_count
                ));
            }
            if !found.warnings.is_empty() {
                parts.push(format!("{} {} (w)", l.t("warnings"), found.warnings.len()));
            }
            parts.join(" · ")
        }
    };
    if app.place == Place::Pick
        && let Some(Ok(disk)) = &app.disk
        && !disk.notes.is_empty()
    {
        line = format!("{line} · {} {} (w)", l.t("layout notes"), disk.notes.len());
    }
    s.put(1, y, s.w - 2, &line, t.status());
}

fn key_bar(app: &mut App, s: &mut Screen) {
    let t = app.theme;
    let y = s.h - 1;
    s.fill(Rect::new(0, y, s.w, 1), " ", t.key());
    // Whole words for the most needed keys are better than ten cut ones.
    let shown: &[usize] = match s.w {
        80.. => &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        64.. => &[0, 1, 2, 3, 4, 5, 8, 9],
        48.. => &[0, 1, 2, 4, 8, 9],
        _ => &[0, 2, 4, 8, 9],
    };
    for (at, &i) in shown.iter().enumerate() {
        let (action, label) = KEYS[i];
        let (from, to) = (s.w * at / shown.len(), s.w * (at + 1) / shown.len());
        let digits = if app.letters {
            LETTERS[i].to_owned()
        } else {
            (i + 1).to_string()
        };
        let used = s.put(from, y, to - from, &digits, t.key());
        let room = (to - from).saturating_sub(used + 1);
        s.field(from + used, y, room, app.lang.t(label), t.key_label());
        app.hits
            .push((Rect::new(from, y, to - from, 1), Hit::Act(action)));
    }
}

fn preview_keys(app: &App, s: &mut Screen) {
    let t = app.theme;
    let y = s.h - 1;
    s.fill(Rect::new(0, y, s.w, 1), " ", t.key());
    let l = app.lang;
    let mut x = 0;
    for (key, label) in [
        ("Esc", l.t("Close")),
        ("Tab", l.t("Text/hex")),
        ("d", l.t("Next damage")),
        ("PgDn", l.t("Down")),
        ("Home", l.t("First")),
        ("End", l.t("Last")),
    ] {
        if x + text::width(key) + text::width(label) + 4 > s.w {
            break;
        }
        x += s.put(x, y, s.w.saturating_sub(x), &format!(" {key} "), t.key());
        x += s.put(
            x,
            y,
            s.w.saturating_sub(x),
            &format!(" {label} "),
            t.key_label(),
        );
    }
}

// ---- dialogs ----

fn dialog(app: &mut App, s: &mut Screen, i: usize, top: bool) {
    let t = app.theme;
    match &app.dialogs[i] {
        Dialog::Form(f) => {
            s.cursor = None;
            let spots = f.draw(s, t);
            if top {
                app.hits
                    .extend(spots.into_iter().map(|(r, spot)| (r, Hit::Field(spot))));
            }
        }
        Dialog::Page(p) => page(p, s, app.lang, t),
        Dialog::Menu(column, row) => {
            let (column, row) = (*column, *row);
            let l = app.lang;
            let entries = MENUS[column].1;
            let label = |e: &(Action, &'static str, &'static str)| match e.0 {
                // Named in the language it switches to, for whoever cannot read this one.
                Action::Language => l.next().name(),
                _ => l.t(e.1),
            };
            let width = entries
                .iter()
                .map(|e| text::width(label(e)))
                .max()
                .unwrap_or(0)
                + 10;
            let x = 2 + MENUS[..column]
                .iter()
                .map(|(label, _)| text::width(l.t(label)) + 4)
                .sum::<usize>();
            let max_visible = s.h.saturating_sub(4).max(1);
            let visible = entries.len().min(max_visible);
            let scroll = row.saturating_add(1).saturating_sub(visible);
            let r = Rect::new(x.min(s.w.saturating_sub(width + 2)), 1, width, visible + 2);
            form::shadowed(s, r, t.menu(), t);
            for (v, n) in (scroll..(scroll + visible)).enumerate() {
                let e = &entries[n];
                let style = if n == row { t.menu_open() } else { t.menu() };
                let line = format!(
                    " {}{} ",
                    text::left(label(e), width - 8),
                    text::right(e.2, 4)
                );
                s.field(r.x + 1, r.y + 1 + v, width - 2, &line, style);
                app.hits
                    .push((Rect::new(r.x + 1, r.y + 1 + v, width - 2, 1), Hit::Entry(n)));
            }
        }
    }
}

fn page(p: &Page, s: &mut Screen, l: Lang, t: super::theme::Theme) {
    let w = 78.min(s.w.saturating_sub(2));
    let h = (p.lines.len() + 4).min(s.h.saturating_sub(2));
    let r = Rect::new((s.w - w) / 2, (s.h - h) / 2, w, h);
    form::shadowed(s, r, t.dialog(), t);
    let name = format!(" {} ", p.title);
    s.put(
        r.x + (w - text::width(&name)) / 2,
        r.y,
        w,
        &name,
        t.dialog_title(),
    );
    let shown = h.saturating_sub(3);
    let top = p.top.min(p.lines.len().saturating_sub(shown));
    for (i, line) in p.lines.iter().skip(top).take(shown).enumerate() {
        let style = if line.starts_with(' ') || line.is_empty() {
            t.dialog()
        } else {
            t.dialog_strong()
        };
        s.put(r.x + 2, r.y + 1 + i, w - 4, line, style);
    }
    let hint = if shown < p.lines.len() {
        l.t(" Up/Down scroll, Esc close ")
    } else {
        l.t(" Esc close ")
    };
    s.put(
        r.x + (w - text::width(hint)) / 2,
        r.y + h - 1,
        w,
        hint,
        t.dialog_title(),
    );
}

/// Seconds left in the current phase. Only sequential reads are steady enough to predict.
fn remaining(r: &Reading, elapsed: Duration) -> Option<u64> {
    let phase = r.phases.last()?;
    if !matches!(
        phase.name,
        "source_hash_bytes" | "journal_blocks" | "superblock_search" | "image_bytes"
    ) || elapsed.as_secs() < 3
    {
        return None;
    }
    let left = phase.total.checked_sub(r.done)?;
    if r.done == 0 || r.done < phase.total / 50 {
        return None;
    }
    let seconds = elapsed.as_secs_f64() * left as f64 / r.done as f64;
    Some(seconds.ceil() as u64)
}

fn progress(app: &App, s: &mut Screen) {
    let Some(job) = &app.engine.job else {
        return;
    };
    let l = app.lang;
    let t = app.theme;
    let reading = job.monitor.read();
    let label = match job.task {
        Task::Open => l.t("Reading the disk layout"),
        Task::Search => l.t("Searching the disk"),
        Task::Recognize => l.t("Checking the reconnected disk"),
        Task::Probe => l.t("Checking the range"),
        Task::Unlock => l.t("Unlocking encrypted volume"),
        Task::Scan(Depth::Quick) => l.t("Quick scan"),
        Task::Scan(Depth::Full) => l.t("Full scan"),
        Task::Scan(Depth::Targeted) => l.t("Targeted scan"),
        Task::Export => l.t("Recovering"),
        Task::Check => l.t("Checking integrity"),
        Task::Repair => l.t("Repairing"),
        Task::BootCheck => l.t("Checking boot configuration"),
        Task::Image => l.t("Making an image"),
        Task::Rescue => l.t("Rescuing disk"),
        Task::Clone(false) => l.t("Planning the clone"),
        Task::Clone(true) => l.t("Cloning"),
        Task::Diff => l.t("Comparing images"),
        Task::Artifacts => l.t("Extracting OS artifacts"),
        Task::Read => return,
    };
    let long = matches!(
        job.task,
        Task::Scan(_) | Task::Export | Task::Search | Task::Image | Task::Rescue
    );
    let w = 66.min(s.w.saturating_sub(4));
    let past = reading.phases.len().saturating_sub(1).min(8);
    let h = if long {
        (9 + past).min(s.h.saturating_sub(4))
    } else {
        5
    };
    let r = Rect::new((s.w - w) / 2, (s.h.saturating_sub(h)) / 2, w, h);
    form::shadowed(s, r, t.dialog(), t);
    let name = format!(" {label} ");
    s.put(
        r.x + (w - text::width(&name)) / 2,
        r.y,
        w,
        &name,
        t.dialog_title(),
    );
    let (x, room) = (r.x + 3, w.saturating_sub(6));
    let mut y = r.y + 2;
    if job.monitor.stopped() {
        s.put(
            x,
            y,
            room,
            l.t("Stopping and cleaning up..."),
            t.dialog_strong(),
        );
        return;
    }
    if !long {
        let note = if matches!(job.task, Task::Repair | Task::Clone(true)) {
            l.t("Writing. Do not unplug the disk.")
        } else {
            l.t("Reading, read-only...")
        };
        s.put(x, y, room, note, t.dialog());
        return;
    }
    // Finished phases above the current one, oldest dropped first.
    let fit = h.saturating_sub(9).min(past);
    let done = &reading.phases[..reading.phases.len().saturating_sub(1)];
    for phase in &done[done.len() - fit..] {
        s.put(
            x,
            y,
            room,
            &format!("√ {}", l.phase(phase.name)),
            t.dialog(),
        );
        y += 1;
    }
    let Some(phase) = reading.phases.last() else {
        s.put(x, y, room, l.t("Starting..."), t.dialog());
        return;
    };
    let percent = (u128::from(reading.done) * 100)
        .checked_div(phase.total.into())
        .unwrap_or(100)
        .min(100) as usize;
    s.put(
        x,
        y,
        room,
        &format!("► {}", l.phase(phase.name)),
        t.dialog_strong(),
    );
    let bar = room.saturating_sub(6);
    let filled = bar * percent / 100;
    s.put(x, y + 1, bar, &"█".repeat(filled), t.bar_full());
    s.put(
        x + filled,
        y + 1,
        bar - filled,
        &"░".repeat(bar - filled),
        t.bar_full(),
    );
    s.put(x + bar + 1, y + 1, 5, &format!("{percent:3}%"), t.dialog());
    let mut parts = Vec::new();
    if job.task == Task::Export {
        if phase.name == "dump_files" || phase.name == "verify_files" {
            parts.push(format!("{} {}/{}", l.t("files"), reading.done, phase.total));
            parts.push(format!("{} {}", l.t("processed"), short(reading.bytes)));
        }
    } else if job.task == Task::Rescue {
        parts.push(format!(
            "{} / {}",
            short(reading.bytes_read),
            short(reading.total_bytes)
        ));
    } else if !matches!(job.task, Task::Search | Task::Image) {
        parts.push(format!("{} {}", l.t("Found"), reading.found));
    }
    if let Some(speed) = app.speed() {
        parts.push(format!("{} {}/s", l.t("Speed"), short(speed)));
    }
    s.put(x, y + 3, room, &parts.join(" · "), t.dialog());
    let mut time = vec![format!(
        "{} {}",
        l.t("Elapsed"),
        text::clock(job.started.elapsed().as_secs())
    )];
    if let Some(left) = remaining(&reading, phase.at.elapsed()) {
        time.push(format!("{} {}", l.t("This step about"), text::clock(left)));
    }
    s.put(x, y + 2, room, &time.join(" · "), t.dialog());
    let mut last = l.t("Esc stops").to_owned();
    if reading.unreadable > 0 {
        last.push_str(&format!(
            " · {} {}",
            l.t("Unreadable ranges"),
            reading.unreadable
        ));
    }
    s.put(x, y + 5, room, &last, t.dialog());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::progress::Started;
    use std::time::Instant;

    #[test]
    fn remaining_time_needs_a_steady_measured_phase() {
        let reading = |name, done| Reading {
            phases: vec![Started {
                name,
                total: 1000,
                at: Instant::now(),
            }],
            done,
            bytes: 0,
            bytes_read: 0,
            current_offset: 0,
            block_size: 512,
            total_bytes: 0,
            paused: false,
            found: 0,
            unreadable: 0,
        };
        let ten = Duration::from_secs(10);
        assert_eq!(remaining(&reading("source_hash_bytes", 500), ten), Some(10));
        assert_eq!(remaining(&reading("source_hash_bytes", 5), ten), None);
        assert_eq!(
            remaining(&reading("source_hash_bytes", 500), Duration::from_secs(1)),
            None
        );
        // Free-space work depends on what is found, so no estimate is honest.
        assert_eq!(remaining(&reading("free_block_sweep", 500), ten), None);
    }
}
