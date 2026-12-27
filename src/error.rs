use std::{fmt, io};

/// Error returned by `necrofs` operations.
#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Invalid(String),
    Output(String),
    /// Source storage is writable, or its state cannot be established. Says where, why and what to do.
    Live(String),
    AgentOverride,
    Usage(String),
    ResourceLimit(&'static str),
    /// The source device went away in the middle of a read (for example an unplugged USB disk).
    /// Nothing is recorded as unreadable. A full scan keeps its last checkpoint.
    Gone(String),
    /// The source holds several regions and one has to be chosen.
    Region(String),
    /// The target belongs to the running operating system's system/boot disk.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    SystemDisk(String),
    /// User-supplied passphrase, raw key, or recovery password was missing, invalid, or unsupported.
    Unlock(String),
    /// A write operation targeted a strictly read-only remote HTTP/HTTPS source.
    RemoteReadOnly(String),
}

/// Convenience result alias using [`Error`].
pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    /// Stable machine-readable error key (e.g. `LIVE_SOURCE`, `UNSAFE_OUTPUT`, `INVALID_INPUT`).
    pub fn key(&self) -> &'static str {
        match self {
            Self::Live(_) => "LIVE_SOURCE",
            Self::SystemDisk(_) => "SYSTEM_DISK",
            Self::RemoteReadOnly(_) => "REMOTE_SOURCE_READONLY",
            Self::AgentOverride => "HUMAN_REQUIRED",
            Self::Output(_) => "UNSAFE_OUTPUT",
            Self::Usage(_) => "USAGE",
            Self::Io(_) => "IO_ERROR",
            Self::Invalid(_) => "INVALID_INPUT",
            Self::ResourceLimit(_) => "RESOURCE_LIMIT",
            Self::Gone(_) => "SOURCE_GONE",
            Self::Region(_) => "REGION_REQUIRED",
            Self::Unlock(_) => "UNLOCK_FAILED",
        }
    }
    /// Conventional CLI exit code corresponding to this error.
    pub fn code(&self) -> u8 {
        match self {
            Self::Output(_) | Self::Unlock(_) => 20,
            Self::Live(_) | Self::SystemDisk(_) | Self::RemoteReadOnly(_) | Self::AgentOverride => {
                22
            }
            Self::Usage(_) | Self::Region(_) => 2,
            Self::Gone(_) => 23,
            _ => 1,
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(s) => f.write_str(s),
            Self::AgentOverride => f.write_str("Agent safety overrides require a human decision. Use an unmounted disk or image and separate storage."),
            Self::Io(e) => write!(f, "{e}"),
            Self::Invalid(s) => write!(f, "{s}"),
            Self::Output(s) => write!(f, "unsafe output: {s}"),
            Self::ResourceLimit(message) => f.write_str(message),
            Self::Gone(detail) => write!(
                f,
                "the source device is no longer connected ({detail}). Nothing was recorded as unreadable and nothing was written as recovered from the missing part. Reconnect the same disk and run the command again; an interrupted full scan continues from its last checkpoint when the bytes are the same."
            ),
            Self::Region(s) => f.write_str(s),
            Self::Live(detail)
            | Self::SystemDisk(detail)
            | Self::Unlock(detail)
            | Self::RemoteReadOnly(detail) => {
                f.write_str(detail)
            }
        }
    }
}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Self::Invalid(format!("catalog: {e}"))
    }
}
impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Self::Invalid(format!("JSON: {e}"))
    }
}
