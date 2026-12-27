//! Unified source safety guard wrapping local OS sources and strictly read-only remote HTTP/HTTPS URLs.

use super::{
    access::{Access, Use},
    platform::{self, ReadOnlyInput},
};
use crate::error::{Error, Result};
use std::path::{Path, PathBuf};

enum Inner {
    Local(Box<platform::guard::Source>),
    Remote {
        url: String,
        region: Option<(u64, u64)>,
    },
}

/// Resolved evidence source: either a local disk/image/directory checked by the OS safety layer,
/// or a strictly read-only HTTP/HTTPS byte-range URL.
pub(crate) struct Source {
    pub(crate) kind: &'static str,
    pub(crate) path: PathBuf,
    pub(crate) mounted_rw: bool,
    pub(crate) discard: Option<bool>,
    inner: Inner,
}

impl From<platform::guard::Source> for Source {
    fn from(local: platform::guard::Source) -> Self {
        Self {
            kind: local.kind,
            path: local.path.clone(),
            mounted_rw: local.mounted_rw,
            discard: local.discard,
            inner: Inner::Local(Box::new(local)),
        }
    }
}

impl Source {
    /// Resolve a local disk, partition, image, mounted directory, or remote HTTP/HTTPS URL.
    pub(crate) fn resolve(path: &Path) -> Result<Self> {
        if crate::disk::remote::is_remote_url(path) {
            let url = path
                .to_str()
                .ok_or_else(|| Error::Usage("remote URL must be valid UTF-8".into()))?;
            return Ok(Self::resolve_remote(url));
        }
        let local = platform::guard::Source::resolve(path)?;
        Ok(Self {
            kind: local.kind,
            path: local.path.clone(),
            mounted_rw: local.mounted_rw,
            discard: local.discard,
            inner: Inner::Local(Box::new(local)),
        })
    }

    /// Construct a strictly read-only guard descriptor for an HTTP/HTTPS URL.
    pub(crate) fn resolve_remote(url: &str) -> Self {
        Self {
            kind: "RemoteHttp",
            path: PathBuf::from(url),
            mounted_rw: false,
            discard: None,
            inner: Inner::Remote {
                url: url.to_owned(),
                region: None,
            },
        }
    }

    /// Return the local platform metadata identity, refusing remote HTTP/HTTPS sources with
    /// `REMOTE_SOURCE_READONLY`.
    pub(crate) fn local_metadata(&self) -> Result<&<platform::Input as ReadOnlyInput>::Identity> {
        match &self.inner {
            Inner::Local(local) => Ok(&local.metadata),
            Inner::Remote { url, .. } => Err(Error::RemoteReadOnly(format!(
                "REMOTE_SOURCE_READONLY: {url} is a remote HTTP/HTTPS source and cannot be accessed as a local file or written to"
            ))),
        }
    }

    /// Borrow the underlying local OS guard, refusing remote HTTP/HTTPS sources cleanly.
    pub(crate) fn require_local(&self, op: &str) -> Result<&platform::guard::Source> {
        match &self.inner {
            Inner::Local(local) => Ok(local),
            Inner::Remote { url, .. } => Err(Error::RemoteReadOnly(format!(
                "REMOTE_SOURCE_READONLY: {op} cannot operate on remote HTTP/HTTPS source {url}; remote sources are strictly read-only"
            ))),
        }
    }

    /// Narrow safety checks to one byte range of the source.
    pub(crate) fn select(&mut self, start: u64, len: u64) -> Result<()> {
        match &mut self.inner {
            Inner::Local(local) => {
                local.select(start, len)?;
                self.mounted_rw = local.mounted_rw;
                Ok(())
            }
            Inner::Remote { region, .. } => {
                *region = Some((start, len));
                Ok(())
            }
        }
    }

    /// Selected byte range, if narrowed.
    pub(crate) fn region(&self) -> Option<(u64, u64)> {
        match &self.inner {
            Inner::Local(local) => local.region(),
            Inner::Remote { region, .. } => *region,
        }
    }

    /// Byte range implied by the path itself (e.g. a Windows volume handle).
    pub(crate) fn implied_region(&self) -> Option<(u64, u64)> {
        match &self.inner {
            Inner::Local(local) => local.implied_region(),
            Inner::Remote { .. } => None,
        }
    }

    /// True when any overlapping local storage is mounted. Always false for remote HTTP sources.
    pub(crate) fn mounted(&self) -> bool {
        match &self.inner {
            Inner::Local(local) => local.mounted(),
            Inner::Remote { .. } => false,
        }
    }

    /// Active OS uses of this source. Always empty for remote HTTP sources.
    #[allow(dead_code)]
    pub(crate) fn uses(&self) -> Vec<Use> {
        match &self.inner {
            Inner::Local(local) => local.uses(),
            Inner::Remote { .. } => Vec::new(),
        }
    }

    /// Decide whether reading the selected bytes is safe.
    pub(crate) fn access(&self) -> Result<Access> {
        match &self.inner {
            Inner::Local(local) => local.access(),
            Inner::Remote { .. } => Ok(Access::Unmounted),
        }
    }

    /// Warnings describing how the accepted source is attached.
    pub(crate) fn warnings(&self) -> Vec<String> {
        match &self.inner {
            Inner::Local(local) => local.warnings(),
            Inner::Remote { .. } => Vec::new(),
        }
    }

    /// JSON description of source mount/access state.
    pub(crate) fn state(&self) -> serde_json::Value {
        match &self.inner {
            Inner::Local(local) => local.state(),
            Inner::Remote { url, region } => serde_json::json!({
                "access": "remote_read_only",
                "remote": true,
                "url": url,
                "region": region.map(|(start, length)| serde_json::json!({"start": start, "length": length})),
                "mounts": [],
                "active_elsewhere": [],
            }),
        }
    }

    /// Re-check source identity and mount state. Remote sources are immutable read-only endpoints.
    pub(crate) fn recheck(&self) -> Result<()> {
        match &self.inner {
            Inner::Local(local) => local.recheck(),
            Inner::Remote { .. } => Ok(()),
        }
    }

    /// Check that an output path does not lie on the source storage.
    pub(crate) fn assert_not_on_source(&self, output: &Path) -> Result<()> {
        match &self.inner {
            Inner::Local(local) => local.assert_not_on_source(output),
            Inner::Remote { .. } => Ok(()),
        }
    }

    /// Verify where a private staging directory will be created.
    pub(crate) fn guard_staging_parent(&self, parent: &Path) -> Result<()> {
        match &self.inner {
            Inner::Local(local) => local.guard_staging_parent(parent),
            Inner::Remote { .. } => Ok(()),
        }
    }

    /// Validate that two sources refer to the same underlying storage.
    pub(crate) fn same_storage(&self, other: &Self) -> bool {
        match (&self.inner, &other.inner) {
            (Inner::Local(a), Inner::Local(b)) => a.same_storage(b),
            (
                Inner::Remote {
                    url: ua,
                    region: ra,
                },
                Inner::Remote {
                    url: ub,
                    region: rb,
                },
            ) => ua == ub && ra == rb,
            _ => false,
        }
    }

    /// Guard a block target for writing, refusing remote sources cleanly.
    pub(crate) fn guard_block(&self, path: &Path) -> Result<Self> {
        let local = self.require_local("block write")?.guard_block(path)?;
        Ok(Self {
            kind: local.kind,
            path: local.path.clone(),
            mounted_rw: local.mounted_rw,
            discard: local.discard,
            inner: Inner::Local(Box::new(local)),
        })
    }

    /// Check the filesystem containing a new image or private working directory.
    pub(crate) fn guard_image_parent(&self, path: &Path) -> Result<()> {
        match &self.inner {
            Inner::Local(local) => local.guard_image_parent(path),
            Inner::Remote { .. } => Ok(()),
        }
    }

    /// Validate a SQLite catalog and all of its sidecar files.
    pub(crate) fn guard_catalog(&self, catalog: &Path) -> Result<()> {
        match &self.inner {
            Inner::Local(local) => local.guard_catalog(catalog),
            Inner::Remote { .. } => Ok(()),
        }
    }
}
