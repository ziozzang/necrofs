//! Source handles expose only bounded, positional reads to the recovery engines.
use crate::error::Result;
use serde::Serialize;
use std::{
    io,
    path::{Path, PathBuf},
};

#[derive(Debug, Serialize)]
pub(crate) struct Device {
    pub source: PathBuf,
    pub kind: &'static str,
    pub usb: bool,
    pub size_bytes: u64,
}

pub(crate) trait ReadOnlyInput: Sized {
    /// Identity established by this platform's resolver before opening evidence.
    type Identity;
    /// Open an identified source read-only. Reject a different object at the same path.
    fn open(path: &Path, expected: &Self::Identity) -> Result<(Self, u64)>;
    /// Read the entire buffer at the byte offset, or return the native read error.
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()>;
}

#[cfg(target_os = "linux")]
pub(crate) mod linux;
#[cfg(target_os = "linux")]
pub(crate) use linux::{Input, devices, is_media_error};

#[cfg(not(target_os = "linux"))]
mod unsupported;
#[cfg(not(target_os = "linux"))]
pub(crate) use unsupported::*;
