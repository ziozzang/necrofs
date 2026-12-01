//! Stream the recovered tree to mke2fs without storing another copy of its data.
use super::*;
use std::{
    collections::BTreeSet,
    os::unix::net::UnixStream,
    process::{Child, ChildStdin},
};
use tar::{Builder, EntryType, Header};

pub(super) fn image_tool(program: &str, image: &File) -> (Command, String) {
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
        let (mut cmd, path) = image_tool("/usr/sbin/mke2fs", image.as_file());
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
            .spawn()?;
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
