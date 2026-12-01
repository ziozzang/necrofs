use std::{fmt, io};

#[derive(Debug)]
pub(crate) enum Error {
    Io(io::Error),
    Invalid(String),
    Output(String),
    Live,
    ResourceLimit(&'static str),
}

pub(crate) type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub(crate) fn code(&self) -> u8 {
        match self {
            Self::Output(_) => 20,
            Self::Live => 22,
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
            Self::Io(e) => write!(f, "{e}"),
            Self::Invalid(s) => write!(f, "{s}"),
            Self::Output(s) => write!(f, "unsafe output: {s}"),
            Self::ResourceLimit(message) => f.write_str(message),
            Self::Live => write!(
                f,
                "source is mounted read-write; inspect an unmounted copy or explicitly use --force-live"
            ),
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
