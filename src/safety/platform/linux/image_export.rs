//! Build an unmounted Ext filesystem privately, verify it, then publish it to a new
//! image file or an unmounted block device. Uses the e2fsprogs tools mke2fs and debugfs
//! at their fixed system paths. Nothing here is needed for directory output.
use crate::safety::guard::Source;
use crate::{
    cli::{Dump, TargetKind},
    error::{Error, Result},
    export::{Destination, Expected, ExpectedFile, read_tree, verify},
    safety::reader::BlockReader,
};
use std::{
    collections::BTreeSet,
    fs::{File, OpenOptions},
    io::{self, Seek, SeekFrom, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
            net::UnixStream,
        },
    },
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, Stdio},
};
use tar::{Builder, EntryType, Header};
use tempfile::NamedTempFile;

const MKE2FS: &str = "/usr/sbin/mke2fs";
const DEBUGFS: &str = "/usr/sbin/debugfs";

/// Every target kind can be written on Linux. The tools are checked when they are run.
pub(crate) fn supported(_kind: TargetKind) -> Result<()> {
    Ok(())
}

/// Report whether the tools needed only for image and block output are installed.
pub(crate) fn tools() -> Result<serde_json::Map<String, serde_json::Value>> {
    let mut tools = serde_json::Map::new();
    for path in [MKE2FS, DEBUGFS] {
        let path = Path::new(path);
        let found = path.is_file() && crate::safety::platform::unix::access(path, libc::X_OK)?;
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            tools.insert(name.into(), serde_json::json!(found));
        }
    }
    Ok(tools)
}

/// Say which tool is missing instead of a bare "No such file or directory".
fn tool_error(program: &str, error: io::Error) -> Error {
    if error.kind() == io::ErrorKind::NotFound {
        Error::Output(format!(
            "image and block output need {program} from e2fsprogs, which is not installed. Directory output needs no extra tools: use --target-kind directory"
        ))
    } else {
        error.into()
    }
}

/// Claim the block target read-only for preflight and return its capacity in bytes.
pub(crate) fn exclusive_capacity(target: &Source) -> Result<u64> {
    super::exclusive_capacity(&target.path, target.local_metadata()?)
}

fn image_tool(program: &str, image: &File) -> (Command, String) {
    use std::os::{fd::AsRawFd, unix::process::CommandExt};
    let fd = image.as_raw_fd();
    let mut cmd = Command::new(program);
    // SAFETY: only the child clears close-on-exec on this live, private image fd.
    // fcntl is async-signal-safe. Callers retain the File across spawn.
    unsafe {
        cmd.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    (cmd, format!("/proc/self/fd/{fd}"))
}

/// Format only a private file. An exclusive device handle is acquired only after the image passes verification.
pub(crate) fn publish(
    this: &Destination,
    src: &Source,
    mut image: NamedTempFile,
    files: &Expected,
    progress: &crate::progress::Progress,
) -> Result<()> {
    let size = image.as_file().metadata()?.len();
    let entries = read_tree(image.path(), &image.as_file().metadata()?, false, None)?;
    let mut script = tempfile::tempfile_in(&this.parent)?;
    for e in entries {
        if let Some(ExpectedFile {
            attributes: Some(a),
            ..
        }) = files.get(&e.path)
        {
            let ino = e.inode;
            for (key, value) in [("mode", u32::from(a.mode)), ("uid", a.uid), ("gid", a.gid)] {
                writeln!(script, "sif <{ino}> {key} {value}")?;
            }
            for (key, stamp) in [
                ("atime", Some(&a.atime)),
                ("mtime", Some(&a.mtime)),
                ("ctime", Some(&a.ctime)),
                ("crtime", a.crtime.as_ref()),
            ] {
                if let Some(t) = stamp {
                    writeln!(script, "sif <{ino}> {key} @{}", t.seconds_low)?;
                    writeln!(script, "sif <{ino}> {key}_extra {}", t.extra)?;
                }
            }
        }
    }
    script.rewind()?;
    let (mut debugfs, pinned) = image_tool(DEBUGFS, image.as_file());
    let output = debugfs
        .args(["-w", "-f", "-"])
        .arg(pinned)
        .stdin(script)
        .stdout(Stdio::null())
        .output()
        .map_err(|e| tool_error(DEBUGFS, e))?;
    if !output.status.success() {
        return Err(Error::Invalid(format!(
            "debugfs: {}",
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    image.as_file().sync_all()?;
    verify(image.path(), &image.as_file().metadata()?, files, progress)?;
    src.recheck()?;
    let mut fresh = Source::resolve(&src.path)?;
    if let Some((start, len)) = src.region() {
        fresh.select(start, len)?;
    }
    fresh.access()?;
    if !src.same_storage(&fresh) {
        return Err(Error::Output(
            "source identity or mount state changed during dump".into(),
        ));
    }
    if let Some(planned) = &this.block {
        let current = fresh.guard_block(&this.path)?;
        if !current.same_storage(planned) || current.path != planned.path {
            return Err(Error::Output("block target changed".into()));
        }
        let mut device = OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_EXCL | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&current.path)
            .map_err(|e| Error::Output(format!("cannot claim exclusive block target: {e}")))?;
        let meta = device.metadata()?;
        if !meta.file_type().is_block_device()
            || meta.rdev() != planned.local_metadata()?.rdev()
            || meta.ino() != planned.local_metadata()?.ino()
            || device.seek(SeekFrom::End(0))? < size
        {
            return Err(Error::Output("block identity or capacity changed".into()));
        }
        if !fresh.guard_block(&this.path)?.same_storage(planned) {
            return Err(Error::Output(
                "block backing store changed before writing".into(),
            ));
        }
        device.rewind()?;
        image.as_file_mut().rewind()?;
        if io::copy(image.as_file_mut(), &mut device)? != size {
            return Err(Error::Invalid("incomplete filesystem transfer".into()));
        }
        device.sync_all()?;
        // SAFETY: BLKFLSBUF has no pointer argument. This exclusive descriptor
        // still identifies the checked output device, never the source.
        if unsafe {
            libc::ioctl(
                device.as_raw_fd(),
                super::request(linux_raw_sys::ioctl::BLKFLSBUF),
                0,
            )
        } < 0
        {
            return Err(Error::Invalid(format!(
                "cannot invalidate block target cache before readback: {}",
                io::Error::last_os_error()
            )));
        }
        verify(&current.path, &meta, files, progress)?;
    } else {
        src.assert_not_on_source(&this.path)?;
        src.guard_image_parent(&this.parent)?;
        let parent = this
            .path
            .parent()
            .ok_or_else(|| Error::Output("missing image parent".into()))?;
        if !this.anchor.is(parent)? {
            return Err(Error::Output("image parent changed".into()));
        }
        let name = this
            .path
            .file_name()
            .ok_or_else(|| Error::Output("missing image filename".into()))?;
        let published = image
            .persist_noclobber(this.parent.join(name))
            .map_err(|e| Error::Output(e.error.to_string()))?;
        BlockReader::open(&this.path, &published.metadata()?)?;
        this.anchor.sync()?;
    }
    Ok(())
}

pub(crate) struct Formatter {
    child: Child,
    archive: Option<Builder<ChildStdin>>,
    dirs: BTreeSet<PathBuf>,
    image: Option<NamedTempFile>,
}

impl Formatter {
    /// Create and populate a private image. Every mke2fs argument is generated or validated.
    pub fn start(destination: &Destination, opts: &Dump, stage: &Path, size: u64) -> Result<Self> {
        let image = NamedTempFile::new_in(stage)?;
        image.as_file().set_len(size)?;
        let (mut cmd, path) = image_tool(MKE2FS, image.as_file());
        let mut child = cmd
            .args([
                "-q",
                "-F",
                "-t",
                opts.fs_type.as_deref().unwrap_or("ext4"),
                "-I",
                "256",
            ])
            .args(&destination.mkfs_args)
            .args(["-d", "-"])
            .arg(path)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .map_err(|e| tool_error(MKE2FS, e))?;
        let pipe = child
            .stdin
            .take()
            .ok_or_else(|| Error::Invalid("missing mke2fs input pipe".into()))?;
        Ok(Self {
            child,
            archive: Some(Builder::new(pipe)),
            dirs: BTreeSet::new(),
            image: Some(image),
        })
    }

    fn archive(&mut self) -> Result<&mut Builder<ChildStdin>> {
        self.archive
            .as_mut()
            .ok_or_else(|| Error::Invalid("filesystem formatter has finished".into()))
    }

    /// Feed a validated regular-file path and logical byte stream to the formatter.
    pub fn file<T>(
        &mut self,
        path: &Path,
        size: u64,
        fill: impl FnOnce(&mut UnixStream) -> Result<T>,
    ) -> Result<T> {
        let mut parents: Vec<_> = path
            .ancestors()
            .skip(1)
            .take_while(|p| !p.as_os_str().is_empty())
            .collect();
        while let Some(dir) = parents.pop() {
            if self.dirs.insert(dir.to_owned()) {
                self.archive()?.append_data(
                    &mut header(EntryType::Directory, 0),
                    dir,
                    io::empty(),
                )?;
            }
        }
        let (mut writer, reader) = UnixStream::pair()?;
        let archive = self.archive()?;
        // Recovery produces bytes via Write. tar consumes a Read, with bounded
        // backpressure from the socket and the formatter, even for a multi-TB file.
        std::thread::scope(|scope| {
            let copying = scope.spawn(move || {
                archive.append_data(&mut header(EntryType::Regular, size), path, reader)
            });
            let result = fill(&mut writer);
            drop(writer);
            copying
                .join()
                .map_err(|_| Error::Invalid("filesystem stream interrupted".into()))??;
            result
        })
    }

    /// Append generated reports and return the image only after mke2fs exits successfully.
    pub fn finish(mut self, stage: &Path) -> Result<NamedTempFile> {
        for name in ["manifest.json", "recovery.log"] {
            let f = File::open(stage.join(name))?;
            self.archive()?.append_data(
                &mut header(EntryType::Regular, f.metadata()?.len()),
                name,
                f,
            )?;
        }
        self.archive()?.finish()?;
        drop(self.archive.take());
        let status = self.child.wait()?;
        if !status.success() {
            return Err(Error::Invalid(format!("mke2fs exited with {status}")));
        }
        self.image
            .take()
            .ok_or_else(|| Error::Invalid("missing formatted image".into()))
    }
}

impl Drop for Formatter {
    fn drop(&mut self) {
        // Reap the formatter on every failure, including a source read error.
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            drop(self.archive.take());
            let _ = self.child.wait();
        }
    }
}

fn header(kind: EntryType, size: u64) -> Header {
    let mut h = Header::new_gnu();
    h.set_entry_type(kind);
    h.set_mode(if kind.is_dir() { 0o755 } else { 0o600 });
    h.set_size(size);
    h.set_uid(0);
    h.set_gid(0);
    h.set_mtime(0);
    h
}
