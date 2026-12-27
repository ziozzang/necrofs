//! What the terminal screen needs from the operating system besides disks: end requests,
//! how to run with more rights, and names people know a disk by.
#[cfg(target_os = "macos")]
mod macos;
#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix as os;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as os;

#[cfg(feature = "tui")]
pub(crate) use os::{can_read, preferred_languages, stop_requests};
use std::path::Path;

/// Whether text outside ASCII can be printed when the locale variables do not promise it.
#[allow(dead_code)] // Each system uses its own variant.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Unicode {
    /// The console takes Unicode whatever the variables say.
    Always,
    /// Terminals are UTF-8 unless a variable names another character set.
    UnlessDenied,
    /// Only a variable can tell.
    IfDeclared,
}

pub(crate) const UNICODE: Unicode = if cfg!(windows) {
    Unicode::Always
} else if cfg!(target_os = "macos") {
    Unicode::UnlessDenied
} else {
    Unicode::IfDeclared
};

/// How the user gets permission to read disks. The program never raises its own.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[allow(dead_code)] // Each system constructs its own variant.
pub(crate) enum Elevation {
    /// Run the given command, which asks for a password.
    Sudo,
    /// Open a terminal as administrator, then run the given command there.
    AdministratorTerminal,
}

/// The exact command that opens the same source again with enough rights.
/// `lang` is repeated because the other account may have another language setting.
pub(crate) fn elevated(program: &str, source: &str, lang: Option<&str>) -> (Elevation, String) {
    let lang = lang
        .map(|code| format!(" --lang {code}"))
        .unwrap_or_default();
    let command = format!(
        "{} tui{lang} --source {}",
        os::quoted(program),
        os::quoted(source)
    );
    match os::ELEVATION {
        Elevation::Sudo => (Elevation::Sudo, format!("sudo {command}")),
        other => (other, command),
    }
}

/// The number Windows tools show for a physical disk, from its device path.
pub(crate) fn drive_number(path: &str) -> Option<u32> {
    const PREFIX: &str = r"\\.\PhysicalDrive";
    let (head, number) = path.split_at_checked(PREFIX.len())?;
    head.eq_ignore_ascii_case(PREFIX)
        .then(|| number.parse().ok())
        .flatten()
}

/// Short device name: sdb on Linux, disk2 on macOS even for its raw node /dev/rdisk2.
pub(crate) fn short_name(path: &Path) -> String {
    let name = path.file_name().unwrap_or(path.as_os_str());
    let name = name.to_string_lossy();
    match name.strip_prefix('r') {
        Some(rest) if cfg!(target_os = "macos") && rest.starts_with("disk") => rest.to_owned(),
        _ => name.into_owned(),
    }
}

/// Whether the terminal may lack line-drawing characters or print them two columns wide.
pub(crate) fn plain_lines() -> bool {
    os::plain_lines()
}

/// Whether function keys usually control the machine, so that letters should be shown instead.
pub(crate) fn letter_keys() -> bool {
    cfg!(target_os = "macos")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_disks_are_known_by_number() {
        assert_eq!(drive_number(r"\\.\PhysicalDrive1"), Some(1));
        assert_eq!(drive_number(r"\\.\physicaldrive12"), Some(12));
        for other in [
            "/dev/sdb",
            r"\\.\E:",
            r"\\.\PhysicalDrive",
            "디스크 하나 있음",
        ] {
            assert_eq!(drive_number(other), None);
        }
    }

    #[test]
    fn suggested_command_names_the_same_source() {
        let (how, command) = elevated("necrofs", "disk one.img", Some("ko"));
        assert_eq!(how == Elevation::Sudo, cfg!(unix));
        assert_eq!(command.starts_with("sudo "), cfg!(unix));
        assert!(command.contains("necrofs tui --lang ko --source "));
        assert!(
            command.ends_with('\'') || command.ends_with('"'),
            "{command}"
        );
    }
}
