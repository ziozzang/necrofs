//! Linux and macOS.
use super::Elevation;
use std::{
    io,
    path::Path,
    sync::{Arc, atomic::AtomicBool},
};

pub(super) const ELEVATION: Elevation = Elevation::Sudo;

/// Set once a signal asks the process to end, so that it can put the terminal back first.
pub(crate) fn stop_requests() -> io::Result<Arc<AtomicBool>> {
    use signal_hook::consts::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};
    let flag = Arc::new(AtomicBool::new(false));
    for signal in [SIGINT, SIGTERM, SIGHUP, SIGQUIT] {
        signal_hook::flag::register(signal, Arc::clone(&flag))?;
    }
    Ok(flag)
}

#[cfg(target_os = "macos")]
pub(crate) use super::macos::preferred_languages;

/// Linux has no setting besides the locale variables.
#[cfg(not(target_os = "macos"))]
pub(crate) fn preferred_languages() -> Vec<String> {
    Vec::new()
}

/// Whether the file or device may be read, without opening it.
pub(crate) fn can_read(path: &Path) -> Option<bool> {
    super::super::output::can_read(path).ok()
}

/// Quote one word for a POSIX shell.
pub(super) fn quoted(word: &str) -> String {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"_./-+:@".contains(&b);
    if !word.is_empty() && word.bytes().all(plain) {
        return word.to_owned();
    }
    format!("'{}'", word.replace('\'', "'\"'\"'"))
}

pub(super) fn plain_lines() -> bool {
    false
}

#[cfg(test)]
mod tests {
    #[test]
    fn shell_words_are_quoted_only_when_needed() {
        assert_eq!(super::quoted("/dev/sdb"), "/dev/sdb");
        assert_eq!(super::quoted("/a b/it's"), "'/a b/it'\"'\"'s'");
        assert_eq!(super::quoted(""), "''");
    }
}
