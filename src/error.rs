use std::{fmt, io};

#[derive(Debug)]
pub(crate) enum Error {
    Io(io::Error),
    Invalid(String),
    Output(String),
    Live,
    AgentOverride,
    Usage(String),
    ResourceLimit(&'static str),
}

pub(crate) type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub(crate) fn key(&self) -> &'static str {
        match self {
            Self::Live => "LIVE_SOURCE",
            Self::AgentOverride => "HUMAN_REQUIRED",
            Self::Output(_) => "UNSAFE_OUTPUT",
            Self::Usage(_) => "USAGE",
            Self::Io(_) => "IO_ERROR",
            Self::Invalid(_) => "INVALID_INPUT",
            Self::ResourceLimit(_) => "RESOURCE_LIMIT",
        }
    }
    pub(crate) fn code(&self) -> u8 {
        match self {
            Self::Output(_) => 20,
            Self::Live | Self::AgentOverride => 22,
            Self::Usage(_) => 2,
            _ => 1,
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
            Self::AgentOverride => f.write_str("Agent safety overrides require a human decision. Use an unmounted copy and separate storage."),
            Self::Io(e) => write!(f, "{e}"),
            Self::Invalid(s) => write!(f, "{s}"),
            Self::Output(s) => write!(f, "unsafe output: {s}"),
            Self::ResourceLimit(message) => f.write_str(message),
            Self::Live => write!(
                f,
                "source is mounted. Even a read-only mount can replay the Ext journal and overwrite deleted metadata. Use an unmounted source."
            ),
        }
    }
}

#[cfg(target_os = "linux")]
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
