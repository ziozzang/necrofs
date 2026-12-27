//! Two-panel terminal screen for choosing a disk, scanning it, tracing files and recovering them.
mod app;
mod engine;
mod files;
mod form;
mod help;
mod lang;
mod link;
mod map_ui;
mod meta_ui;
mod model;
mod part_ui;
mod preview;
mod region;
mod screen;
#[cfg(test)]
mod tests;
mod text;
mod theme;
mod tools;
mod trace;
mod view;

pub(crate) use lang::choices as languages;

use crate::error::{Error, Result};
use app::App;
use crossterm::{cursor, event, execute, terminal, tty::IsTty};
use screen::{Charset, Screen};
use std::{
    io::{self, Write},
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering::SeqCst},
    time::Duration,
};

/// Whether both ends are a terminal that understands cursor movement.
pub(crate) fn available() -> bool {
    #[cfg(windows)]
    if !crossterm::ansi_support::supports_ansi() {
        return false;
    }
    io::stdin().is_tty()
        && io::stdout().is_tty()
        && std::env::var_os("TERM").is_none_or(|t| !t.is_empty() && t != "dumb")
}

/// Set while the terminal is in raw mode on the alternate screen.
static ACTIVE: AtomicBool = AtomicBool::new(false);

/// Return the terminal to its previous state. Safe to call more than once and from a panic hook.
fn restore() {
    if ACTIVE.swap(false, SeqCst) {
        // Keep going after an error: the terminal may already be gone.
        let mut out = io::stdout();
        let _ = out.write_all(b"\x1b[0m");
        let _ = execute!(out, event::DisableBracketedPaste);
        let _ = execute!(out, event::DisableMouseCapture);
        let _ = execute!(out, terminal::EnableLineWrap);
        let _ = execute!(out, cursor::Show, terminal::LeaveAlternateScreen);
        let _ = terminal::disable_raw_mode();
    }
}

struct Restore;
impl Drop for Restore {
    fn drop(&mut self) {
        restore();
    }
}

fn prepare() -> io::Result<Restore> {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        // A worker's panic is reported in a dialog. Printing it would tear the screen.
        if std::thread::current().name() == Some(engine::WORKER) {
            return;
        }
        restore();
        previous(info);
    }));
    ACTIVE.store(true, SeqCst);
    let guard = Restore;
    terminal::enable_raw_mode()?;
    execute!(io::stdout(), terminal::EnterAlternateScreen)?;
    // The screen works without these. Older Windows consoles have no bracketed paste.
    let _ = execute!(io::stdout(), terminal::DisableLineWrap);
    let _ = execute!(io::stdout(), event::EnableMouseCapture);
    let _ = execute!(io::stdout(), event::EnableBracketedPaste);
    Ok(guard)
}

/// Run the screen until the user quits. Requires a terminal on standard input and output.
/// `lang` is one of `languages()`. Reports and files are the same in every language.
pub(crate) fn run(source: Option<PathBuf>, lang: &str) -> Result<()> {
    if !available() {
        return Err(Error::Usage(
            "the screen needs an interactive terminal. Use scan, filter and dump in scripts".into(),
        ));
    }
    let system = lang::locale(
        |key| std::env::var(key).ok(),
        &link::preferred_languages(),
        link::UNICODE,
    );
    let chosen = lang::Lang::chosen(lang);
    let color = std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty());
    let home = std::env::current_dir()?;
    let stop = link::stop_requests()?;
    let guard = prepare()?;
    let mut app = App::new(chosen.unwrap_or(system.lang), color, &home);
    app.charset = if system.unicode && !link::plain_lines() {
        Charset::Full
    } else if system.unicode || chosen.is_some_and(|l| l != lang::Lang::EN) {
        // Whoever names a language says that the terminal can show it.
        Charset::PlainLines
    } else {
        Charset::Ascii
    };
    app.begin(source);
    let result = event_loop(&mut app, &stop);
    drop(guard);
    if app.task().is_some() {
        eprintln!("necrofs: {}", app.lang.t("stopping the current job"));
    }
    // Joins the worker, which removes an unfinished output folder.
    drop(app);
    result
}

fn event_loop(app: &mut App, stop: &AtomicBool) -> Result<()> {
    let mut shown: Option<Screen> = None;
    let mut out = io::BufWriter::new(io::stdout());
    while !app.quit {
        if stop.load(SeqCst) {
            return Err(Error::Io(io::Error::other("stopped by a signal")));
        }
        while let Ok(reply) = app.engine.replies.try_recv() {
            app.reply(reply);
        }
        app.tick();
        // Asked every time, because not every console reports a new size as an event.
        let (w, h) = terminal::size()?;
        let mut next = Screen::new(w.into(), h.into(), app.charset);
        view::draw(app, &mut next);
        next.flush(&mut out, shown.as_ref())?;
        shown = Some(next);
        #[cfg(debug_assertions)]
        if std::env::var_os("NECROFS_TEST_PANIC").is_some() {
            panic!("requested by the terminal test");
        }
        // Wake often enough to show progress and notice signals, then drain what was typed.
        let mut wait = Duration::from_millis(if app.task().is_some() { 100 } else { 200 });
        while !app.quit && event::poll(wait)? {
            wait = Duration::ZERO;
            match event::read()? {
                event::Event::Key(key) if key.kind != event::KeyEventKind::Release => app.key(key),
                event::Event::Mouse(mouse) => app.mouse(mouse),
                event::Event::Paste(text) => app.paste(&text),
                event::Event::Resize(..) => shown = None,
                _ => {}
            }
            // A finished job must be seen before the next key acts on it.
            if app.task().is_some() {
                break;
            }
        }
    }
    Ok(())
}
