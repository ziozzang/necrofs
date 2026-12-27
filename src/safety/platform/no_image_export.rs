//! Image and block-device output on systems without the Linux Ext tools.
//!
//! Writing a new Ext filesystem needs mke2fs and debugfs. Rather than pretend, both
//! target kinds are refused by name before any work starts. Directory output is
//! complete on its own and does not come through here.
use crate::safety::guard::Source;
use crate::{
    cli::{Dump, TargetKind},
    error::{Error, Result},
    export::{Destination, Expected},
};
use std::{convert::Infallible, io, path::Path};
use tempfile::NamedTempFile;

fn unavailable() -> Error {
    Error::Output(format!(
        "image and block-device output create a new Ext filesystem with the Linux tools mke2fs and debugfs, and are not available on {}. Recover to a folder instead: --target-kind directory",
        std::env::consts::OS
    ))
}

/// Refuse the two target kinds that need the Linux tools.
pub(crate) fn supported(kind: TargetKind) -> Result<()> {
    if kind == TargetKind::Directory {
        Ok(())
    } else {
        Err(unavailable())
    }
}

/// The tools are never present here. Reported so `doctor` tells the same story everywhere.
pub(crate) fn tools() -> Result<serde_json::Map<String, serde_json::Value>> {
    let mut tools = serde_json::Map::new();
    for name in ["mke2fs", "debugfs"] {
        tools.insert(name.into(), serde_json::json!(false));
    }
    Ok(tools)
}

pub(crate) fn exclusive_capacity(_target: &Source) -> Result<u64> {
    Err(unavailable())
}

pub(crate) fn publish(
    _destination: &Destination,
    _source: &Source,
    _image: NamedTempFile,
    _files: &Expected,
    _progress: &crate::progress::Progress,
) -> Result<()> {
    Err(unavailable())
}

/// Cannot be constructed: `start` always refuses.
pub(crate) struct Formatter(Infallible);

impl Formatter {
    pub fn start(_: &Destination, _: &Dump, _: &Path, _: u64) -> Result<Self> {
        Err(unavailable())
    }

    pub fn file<T>(
        &mut self,
        _path: &Path,
        _size: u64,
        _fill: impl FnOnce(&mut io::Sink) -> Result<T>,
    ) -> Result<T> {
        match self.0 {}
    }

    pub fn finish(self, _stage: &Path) -> Result<NamedTempFile> {
        match self.0 {}
    }
}
