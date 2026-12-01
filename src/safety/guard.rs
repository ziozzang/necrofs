use crate::error::{Error, Result};
use std::{
    collections::HashSet,
    ffi::OsString,
    fs::{self, Metadata},
    io::ErrorKind,
    os::unix::{
        ffi::OsStringExt,
        fs::{FileTypeExt, MetadataExt},
    },
    path::{Path, PathBuf},
};

pub(crate) struct Source {
    pub(crate) kind: &'static str,
    pub(crate) path: PathBuf,
    pub(crate) metadata: Metadata,
    devices: HashSet<u64>,
    image_id: Option<(u64, u64)>,
    pub(crate) mounted_rw: bool,
    pub(crate) discard: Option<bool>,
}

fn device_id(s: &str) -> Result<u64> {
    let invalid = || Error::Invalid("invalid kernel major:minor device number".into());
    let (major, minor) = s.trim().split_once(':').ok_or_else(invalid)?;
    Ok(libc::makedev(
        major.parse().map_err(|_| invalid())?,
        minor.parse().map_err(|_| invalid())?,
    ))
}

fn sys_device(dev: u64) -> PathBuf {
    PathBuf::from(format!(
        "/sys/dev/block/{}:{}",
        libc::major(dev),
        libc::minor(dev)
    ))
}

fn backing_identity(sys: &Path) -> Result<Option<(u64, u64)>> {
    let file = match fs::read(sys.join("loop/backing_file")) {
        Ok(name) => name,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let name = file.strip_suffix(b"\n").unwrap_or(&file);
    let meta = fs::metadata(PathBuf::from(OsString::from_vec(name.to_vec())))
        .map_err(|e| Error::Invalid(format!("cannot identify active loop backing file: {e}")))?;
    Ok(Some((meta.dev(), meta.ino())))
}

impl Source {
    /// Resolve a regular image, block node or mounted directory and inventory active mounts.
    pub(crate) fn resolve(path: &Path) -> Result<Self> {
        let mut path = fs::canonicalize(path)?;
        let mut metadata = fs::metadata(&path)?;
        let kind = if metadata.is_dir() {
            let dev = metadata.dev();
            path = fs::canonicalize(format!(
                "/dev/block/{}:{}",
                libc::major(dev),
                libc::minor(dev)
            ))
            .map_err(|e| Error::Invalid(format!("mount has no accessible block device: {e}")))?;
            metadata = fs::metadata(&path)?;
            if !metadata.file_type().is_block_device() || metadata.rdev() != dev {
                return Err(Error::Invalid("mount device identity mismatch".into()));
            }
            "MountedPath"
        } else if metadata.is_file() {
            "ImageFile"
        } else if metadata.file_type().is_block_device() {
            "BlockDevice"
        } else {
            return Err(Error::Invalid(
                "expected a regular image, block device or mounted directory".into(),
            ));
        };

        let mut devices = HashSet::new();
        let mut discard = None;
        let image_id = if metadata.is_file() {
            Some((metadata.dev(), metadata.ino()))
        } else {
            let dev = metadata.rdev();
            devices.insert(dev);
            let sys = fs::canonicalize(sys_device(dev))?;
            let disk = if sys.join("partition").exists() {
                sys.parent().unwrap_or(&sys)
            } else {
                &sys
            };
            discard = fs::read_to_string(disk.join("queue/discard_max_bytes"))
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .map(|n| n > 0);
            backing_identity(disk)?
        };
        if let Some(id) = image_id {
            for entry in fs::read_dir("/sys/class/block")? {
                let entry = entry?;
                if entry.file_name().as_encoded_bytes().starts_with(b"loop")
                    && backing_identity(&entry.path())? == Some(id)
                {
                    devices.insert(device_id(&fs::read_to_string(entry.path().join("dev"))?)?);
                }
            }
        }
        // Include partitions and holders (e.g. device-mapper) of the evidence device.
        let mut work: Vec<_> = devices.iter().copied().collect();
        while let Some(dev) = work.pop() {
            let sys = sys_device(dev);
            for entry in fs::read_dir(&sys)? {
                let p = entry?.path();
                if p.join("partition").is_file() {
                    let child = device_id(&fs::read_to_string(p.join("dev"))?)?;
                    if devices.insert(child) {
                        work.push(child);
                    }
                }
            }
            for entry in fs::read_dir(sys.join("holders"))? {
                let held = device_id(&fs::read_to_string(entry?.path().join("dev"))?)?;
                if devices.insert(held) {
                    work.push(held);
                }
            }
        }

        let mut mounted_rw = false;
        // Paths may contain non-UTF-8 bytes. Only the numeric ID and ASCII options matter.
        for line in fs::read("/proc/self/mountinfo")?
            .split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
        {
            let mut fields = line.split(|b| *b == b' ');
            let id = fields
                .nth(2)
                .and_then(|s| std::str::from_utf8(s).ok())
                .ok_or_else(|| Error::Invalid("invalid mountinfo device".into()))?;
            let opts = fields
                .nth(2)
                .ok_or_else(|| Error::Invalid("invalid mountinfo options".into()))?;
            mounted_rw |=
                devices.contains(&device_id(id)?) && opts.split(|b| *b == b',').any(|s| s == b"rw");
        }
        Ok(Self {
            path,
            metadata,
            kind,
            devices,
            image_id,
            mounted_rw,
            discard,
        })
    }

    /// Check the existing output or its nearest existing ancestor, without creating anything.
    pub(crate) fn assert_not_on_source(&self, output: &Path) -> Result<()> {
        let absolute = std::path::absolute(output)?;
        let mut current = absolute.as_path();
        loop {
            match fs::metadata(current) {
                Ok(m) => {
                    if self.devices.contains(&m.dev())
                        || self.image_id == Some((m.dev(), m.ino()))
                        || !(m.is_file() || m.is_dir())
                    {
                        return Err(Error::Output(output.display().to_string()));
                    }
                    return Ok(());
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    if fs::symlink_metadata(current).is_ok()
                        || current
                            .components()
                            .any(|c| c == std::path::Component::ParentDir)
                    {
                        return Err(Error::Output(format!(
                            "unresolved output {}",
                            output.display()
                        )));
                    }
                    current = current
                        .parent()
                        .ok_or_else(|| Error::Output(output.display().to_string()))?;
                }
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// Validate the SQLite file and every companion SQLite can create beside it.
    pub(crate) fn guard_catalog(&self, catalog: &Path) -> Result<()> {
        for path in [
            catalog.to_path_buf(),
            fs::canonicalize(catalog).unwrap_or_else(|_| catalog.into()),
        ] {
            self.assert_not_on_source(&path)?;
            for suffix in ["-wal", "-shm", "-journal"] {
                let mut sidecar = path.as_os_str().to_owned();
                sidecar.push(suffix);
                self.assert_not_on_source(Path::new(&sidecar))?;
            }
        }
        Ok(())
    }
}
