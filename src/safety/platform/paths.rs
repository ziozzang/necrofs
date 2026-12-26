//! Path reasoning shared by the macOS and Windows guards.
// The Linux guard has its own, older copy of the path walk.
#![cfg_attr(target_os = "linux", allow(dead_code))]
use crate::error::{Error, Result};
use std::{
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};

/// An output path split at the deepest part that already exists.
pub(crate) struct Existing {
    /// The existing part with every link resolved.
    pub existing: PathBuf,
    /// The whole path as it would be once created: `existing` plus the missing tail.
    #[cfg_attr(windows, allow(dead_code))]
    pub resolved: PathBuf,
}

/// Find the nearest existing ancestor of an output path without creating anything.
///
/// Refuses, as an unsafe output, a path that climbs through a missing directory with
/// `..` or through a dangling link, because where it would land cannot be known.
pub(crate) fn nearest_existing(output: &Path) -> Result<Existing> {
    let refused = || Error::Output(output.display().to_string());
    let absolute: PathBuf = std::path::absolute(output)?.components().collect();
    let mut current = absolute.as_path();
    loop {
        match fs::symlink_metadata(current) {
            Ok(_) => break,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                // Only peel ordinary missing names. A missing prefix before
                // ".." cannot be resolved safely by lexical cancellation.
                if current.file_name().is_none() {
                    return Err(refused());
                }
                current = current.parent().ok_or_else(refused)?;
            }
            Err(e) => return Err(e.into()),
        }
    }
    let existing = fs::canonicalize(current).map_err(|_| refused())?;
    let meta = fs::metadata(&existing)?;
    if !(meta.is_file() || meta.is_dir()) {
        return Err(refused());
    }
    let tail = absolute.strip_prefix(current).map_err(|_| refused())?;
    let resolved = existing.join(tail);
    Ok(Existing { existing, resolved })
}

/// True when the two half-open byte ranges share at least one byte.
pub(crate) fn overlaps(a: (u64, u64), b: (u64, u64)) -> bool {
    a.0 < b.0.saturating_add(b.1) && b.0 < a.0.saturating_add(a.1)
}

/// The catalog, its scan progress file and every sidecar SQLite can create beside either.
pub(crate) fn with_sidecars(catalog: &Path) -> Vec<PathBuf> {
    let mut all = Vec::new();
    for path in [
        catalog.to_path_buf(),
        fs::canonicalize(catalog).unwrap_or_else(|_| catalog.into()),
    ] {
        for suffix in [
            "",
            "-wal",
            "-shm",
            "-journal",
            ".progress",
            ".progress-wal",
            ".progress-shm",
            ".progress-journal",
        ] {
            let mut name = path.as_os_str().to_owned();
            name.push(suffix);
            all.push(PathBuf::from(name));
        }
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_a_new_path_at_its_existing_parent() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        fs::create_dir(root.join("sub")).unwrap();
        let found = nearest_existing(&root.join("sub").join("new").join("deeper")).unwrap();
        assert_eq!(found.existing, root.join("sub"));
        assert_eq!(found.resolved, root.join("sub").join("new").join("deeper"));
    }

    /// Unix resolves `..` in the filesystem, so a missing directory before it leaves the
    /// destination unknown. Windows cancels `..` in the path text before any lookup.
    #[cfg(unix)]
    #[test]
    fn a_parent_step_through_a_missing_directory_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        fs::create_dir(root.join("sub")).unwrap();
        let found = nearest_existing(&root.join("sub").join("..").join("new")).unwrap();
        assert_eq!(found.resolved, root.join("new"));
        assert!(matches!(
            nearest_existing(&root.join("absent").join("..").join("new")),
            Err(Error::Output(_))
        ));
    }

    #[test]
    fn ranges_overlap_only_when_they_share_a_byte() {
        assert!(overlaps((0, 10), (9, 5)));
        assert!(!overlaps((0, 10), (10, 5)));
        assert!(overlaps((5, 1), (0, u64::MAX)));
        assert!(!overlaps((0, 0), (0, 10)));
    }

    #[test]
    fn a_catalog_is_checked_with_every_file_sqlite_may_create() {
        let names: Vec<_> = with_sidecars(Path::new("case.sqlite"))
            .into_iter()
            .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .collect();
        for suffix in ["", "-wal", "-shm", "-journal", ".progress", ".progress-wal"] {
            assert!(names.contains(&format!("case.sqlite{suffix}")));
        }
    }
}
