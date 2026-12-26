//! Windows Terminal and the older console window.
use super::Elevation;
use std::{
    io,
    path::Path,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
    time::Duration,
};
use windows_sys::{
    Win32::{
        Globalization::{GetUserPreferredUILanguages, MUI_LANGUAGE_NAME},
        System::Console::{
            CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT, SetConsoleCtrlHandler,
        },
    },
    core::BOOL,
};

pub(super) const ELEVATION: Elevation = Elevation::AdministratorTerminal;

static REQUESTED: OnceLock<Arc<AtomicBool>> = OnceLock::new();

unsafe extern "system" fn asked_to_end(event: u32) -> BOOL {
    if let Some(flag) = REQUESTED.get() {
        flag.store(true, SeqCst);
    }
    if matches!(
        event,
        CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT
    ) {
        // Windows ends the process as soon as this returns, or after about five seconds.
        // Wait here so that the main thread can remove an unfinished recovery folder.
        std::thread::sleep(Duration::from_secs(4));
    }
    1
}

/// Set once Ctrl+C, closing the window or a shutdown asks the process to end.
pub(crate) fn stop_requests() -> io::Result<Arc<AtomicBool>> {
    let flag = REQUESTED.get_or_init(|| Arc::new(AtomicBool::new(false)));
    // SAFETY: the handler is a function with static lifetime. It only sets an atomic and sleeps.
    if unsafe { SetConsoleCtrlHandler(Some(asked_to_end), 1) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Arc::clone(flag))
}

/// Display languages of the user in order, such as ko-KR. This is the language of menus, not the
/// region that formats dates and numbers. Empty when it cannot be read.
pub(crate) fn preferred_languages() -> Vec<String> {
    let (mut count, mut length) = (0u32, 0u32);
    // SAFETY: a null buffer with length zero asks only for the needed length.
    let known = unsafe {
        GetUserPreferredUILanguages(
            MUI_LANGUAGE_NAME,
            &mut count,
            std::ptr::null_mut(),
            &mut length,
        )
    };
    let mut names = vec![0u16; length.min(4096) as usize];
    length = names.len() as u32;
    if known == 0 || names.is_empty() {
        return Vec::new();
    }
    // SAFETY: the buffer is writable and its length is given in UTF-16 units.
    let read = unsafe {
        GetUserPreferredUILanguages(
            MUI_LANGUAGE_NAME,
            &mut count,
            names.as_mut_ptr(),
            &mut length,
        )
    };
    if read == 0 {
        return Vec::new();
    }
    names
        .split(|unit| *unit == 0)
        .filter(|name| !name.is_empty())
        .map(String::from_utf16_lossy)
        .collect()
}

/// Windows decides only when a handle is opened, and listing disks must not open them.
pub(crate) fn can_read(_: &Path) -> Option<bool> {
    None
}

/// Quote one word so that both cmd and PowerShell pass it on unchanged. A Windows path has no quotes.
pub(super) fn quoted(word: &str) -> String {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"_./\\-+:".contains(&b);
    if !word.is_empty() && word.bytes().all(plain) {
        return word.to_owned();
    }
    format!("\"{word}\"")
}

/// Windows Terminal draws every line character itself. The older window depends on its font, and
/// Korean fonts there lack double lines or draw them two columns wide.
pub(super) fn plain_lines() -> bool {
    ["WT_SESSION", "TERM_PROGRAM", "TERM"]
        .iter()
        .all(|name| std::env::var_os(name).is_none())
}
