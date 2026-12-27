//! Pure-Rust streaming USTAR/PAX TAR writer, compression wrappers (`none`/`zst`/`gzip`),
//! and chunk-splitting writer with per-part SHA-256 digests.

use crate::error::{Error, Result};
use flate2::{Compression, write::GzEncoder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

const BLOCK: usize = 512;
const USTAR_MAX_SIZE: u64 = 0o77_777_777_777;
const ZSTD_LEVEL: i32 = 3;

/// Supported streaming archive formats for `necrofs dump --archive`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ArchiveKind {
    Tar,
    TarGz,
    TarZst,
}

impl ArchiveKind {
    /// Detect archive format from filename extension.
    pub(crate) fn from_path(path: &Path) -> Option<Self> {
        let name = path.file_name()?.to_string_lossy().to_ascii_lowercase();
        if name.ends_with(".tar.zst") || name.ends_with(".tzst") {
            Some(Self::TarZst)
        } else if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
            Some(Self::TarGz)
        } else if name.ends_with(".tar") {
            Some(Self::Tar)
        } else {
            None
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Tar => "tar",
            Self::TarGz => "tar.gz",
            Self::TarZst => "tar.zst",
        }
    }
}

/// Real-time compression mode for `dump --archive` and `image create --compress`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CompressMode {
    None,
    Zst,
    Gzip,
}

impl From<ArchiveKind> for CompressMode {
    fn from(kind: ArchiveKind) -> Self {
        match kind {
            ArchiveKind::Tar => Self::None,
            ArchiveKind::TarGz => Self::Gzip,
            ArchiveKind::TarZst => Self::Zst,
        }
    }
}

/// Streaming writer that optionally compresses bytes with `zstd` or `gzip`.
pub(crate) enum StreamEncoder<W: Write> {
    Plain(W),
    Gzip(Box<GzEncoder<W>>),
    Zstd(Box<zstd::stream::write::Encoder<'static, W>>),
}

impl<W: Write> StreamEncoder<W> {
    /// Wrap `writer` with the requested real-time compression mode.
    pub(crate) fn new(writer: W, mode: CompressMode) -> Result<Self> {
        match mode {
            CompressMode::None => Ok(Self::Plain(writer)),
            CompressMode::Gzip => Ok(Self::Gzip(Box::new(GzEncoder::new(
                writer,
                Compression::default(),
            )))),
            CompressMode::Zst => {
                let encoder = zstd::stream::write::Encoder::new(writer, ZSTD_LEVEL)
                    .map_err(|e| Error::Io(io::Error::other(format!("zstd init failed: {e}"))))?;
                Ok(Self::Zstd(Box::new(encoder)))
            }
        }
    }

    /// Flush compression trailers and return the inner writer.
    pub(crate) fn finish(self) -> io::Result<W> {
        match self {
            Self::Plain(mut w) => {
                w.flush()?;
                Ok(w)
            }
            Self::Gzip(enc) => enc.finish(),
            Self::Zstd(enc) => enc.finish(),
        }
    }
}

impl<W: Write> Write for StreamEncoder<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(w) => w.write(buf),
            Self::Gzip(enc) => enc.write(buf),
            Self::Zstd(enc) => enc.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(w) => w.flush(),
            Self::Gzip(enc) => enc.flush(),
            Self::Zstd(enc) => enc.flush(),
        }
    }
}

/// Sanitize a relative member path so archive entries can never escape extraction directories.
fn sanitize_member_path(path: &str) -> String {
    let mut parts = Vec::new();
    for part in path.split(['/', '\\']) {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            parts.push("_");
        } else {
            parts.push(part);
        }
    }
    if parts.is_empty() {
        "unnamed".into()
    } else {
        parts.join("/")
    }
}

fn write_octal(field: &mut [u8], val: u64) {
    let width = field.len() - 1;
    let text = format!("{val:0width$o}");
    let bytes = text.as_bytes();
    let start = bytes.len().saturating_sub(width);
    let slice = &bytes[start..];
    field[..width - slice.len()].fill(b'0');
    field[width - slice.len()..width].copy_from_slice(slice);
    field[width] = 0;
}

/// Metadata stored in a USTAR/PAX header for one archived file.
#[derive(Clone, Copy)]
pub(crate) struct TarEntryMeta {
    pub size: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime: i64,
}

fn write_ustar_header(
    out: &mut impl Write,
    name: &str,
    prefix: &str,
    meta: TarEntryMeta,
    typeflag: u8,
) -> io::Result<()> {
    let safe_mtime = u64::try_from(meta.mtime.max(0)).unwrap_or(0);
    let mut hdr = [0u8; BLOCK];
    let nb = name.as_bytes();
    hdr[..nb.len().min(100)].copy_from_slice(&nb[..nb.len().min(100)]);
    write_octal(&mut hdr[100..108], u64::from(meta.mode & 0o7777));
    write_octal(&mut hdr[108..116], u64::from(meta.uid.min(0o7_777_777)));
    write_octal(&mut hdr[116..124], u64::from(meta.gid.min(0o7_777_777)));
    write_octal(&mut hdr[124..136], meta.size);
    write_octal(&mut hdr[136..148], safe_mtime.min(USTAR_MAX_SIZE));
    hdr[148..156].fill(b' ');
    hdr[156] = typeflag;
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    if !prefix.is_empty() {
        let pb = prefix.as_bytes();
        hdr[345..345 + pb.len().min(155)].copy_from_slice(&pb[..pb.len().min(155)]);
    }
    let checksum: u64 = hdr.iter().map(|&b| u64::from(b)).sum();
    let csum_text = format!("{checksum:06o}\0 ");
    hdr[148..156].copy_from_slice(csum_text.as_bytes());
    out.write_all(&hdr)
}

fn pax_record(key: &str, value: &str) -> Vec<u8> {
    let body = format!(" {key}={value}\n");
    let mut len = body.len() + 1;
    loop {
        let total = len.to_string().len() + body.len();
        if total == len {
            break;
        }
        len = total;
    }
    let mut rec = Vec::with_capacity(len);
    rec.extend_from_slice(len.to_string().as_bytes());
    rec.extend_from_slice(body.as_bytes());
    rec
}

fn split_ustar_name(name: &str) -> Option<(&str, &str)> {
    if !name.is_ascii() {
        return None;
    }
    if name.len() <= 100 {
        return Some(("", name));
    }
    let start = name.len().saturating_sub(100);
    for (idx, ch) in name.char_indices() {
        if idx >= start && ch == '/' && idx <= 155 && (name.len() - idx - 1) <= 100 {
            return Some((&name[..idx], &name[idx + 1..]));
        }
    }
    None
}

fn write_padding(out: &mut impl Write, len: u64) -> io::Result<()> {
    let rem = (len % BLOCK as u64) as usize;
    if rem != 0 {
        let pad = [0u8; BLOCK];
        out.write_all(&pad[..BLOCK - rem])?;
    }
    Ok(())
}

/// Pure-Rust streaming USTAR/PAX TAR writer.
pub(crate) struct TarWriter<W: Write> {
    inner: W,
}

impl<W: Write> TarWriter<W> {
    /// Start a new streaming TAR archive over `inner`.
    pub(crate) fn new(inner: W) -> Self {
        Self { inner }
    }

    /// Append a regular file whose bytes are produced via `write_body` without touching disk.
    pub(crate) fn add_streamed<T>(
        &mut self,
        raw_path: &str,
        meta: TarEntryMeta,
        write_body: impl FnOnce(&mut dyn Write) -> Result<T>,
    ) -> Result<T> {
        let clean = sanitize_member_path(raw_path);
        let mut pax = Vec::new();
        let (prefix, short_name) = match split_ustar_name(&clean) {
            Some(pair)
                if meta.size <= USTAR_MAX_SIZE
                    && meta.uid <= 0o7_777_777
                    && meta.gid <= 0o7_777_777 =>
            {
                pair
            }
            _ => {
                pax.extend_from_slice(&pax_record("path", &clean));
                if meta.size > USTAR_MAX_SIZE {
                    pax.extend_from_slice(&pax_record("size", &meta.size.to_string()));
                }
                if meta.uid > 0o7_777_777 {
                    pax.extend_from_slice(&pax_record("uid", &meta.uid.to_string()));
                }
                if meta.gid > 0o7_777_777 {
                    pax.extend_from_slice(&pax_record("gid", &meta.gid.to_string()));
                }
                let fallback = if clean.len() > 100 {
                    // Use an ASCII-safe fixed placeholder; PAX `path` carries the real name.
                    "pax-entry"
                } else if clean.is_ascii() {
                    &clean
                } else {
                    "pax-entry"
                };
                ("", fallback)
            }
        };
        if !pax.is_empty() {
            write_ustar_header(
                &mut self.inner,
                "PaxHeader/entry",
                "",
                TarEntryMeta {
                    size: pax.len() as u64,
                    mode: 0o644,
                    uid: 0,
                    gid: 0,
                    mtime: meta.mtime,
                },
                b'x',
            )?;
            self.inner.write_all(&pax)?;
            write_padding(&mut self.inner, pax.len() as u64)?;
        }
        let header_meta = TarEntryMeta {
            size: meta.size.min(USTAR_MAX_SIZE),
            ..meta
        };
        write_ustar_header(&mut self.inner, short_name, prefix, header_meta, b'0')?;
        let mut counter = CountingWriter {
            inner: &mut self.inner,
            written: 0,
        };
        let value = write_body(&mut counter)?;
        let written = counter.written;
        if written != meta.size {
            return Err(Error::Invalid(format!(
                "archive member {clean} wrote {written} bytes, expected {}",
                meta.size
            )));
        }
        write_padding(&mut self.inner, written)?;
        Ok(value)
    }

    /// Append an in-memory regular file (e.g., `manifest.json`, `recovery.log`, `SHA256SUMS`).
    pub(crate) fn add_bytes(&mut self, path: &str, bytes: &[u8]) -> Result<()> {
        let meta = TarEntryMeta {
            size: bytes.len() as u64,
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime: 0,
        };
        self.add_streamed(path, meta, |out| {
            out.write_all(bytes)?;
            Ok(())
        })
    }

    /// Write the two terminating 512-byte zero blocks and return the inner writer.
    pub(crate) fn finish(mut self) -> io::Result<W> {
        let zeros = [0u8; BLOCK * 2];
        self.inner.write_all(&zeros)?;
        self.inner.flush()?;
        Ok(self.inner)
    }
}

struct CountingWriter<'a, W: Write> {
    inner: &'a mut W,
    written: u64,
}

impl<W: Write> Write for CountingWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.written = self.written.saturating_add(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Metadata recorded for one chunk of a split image (`<out>.part001`, ...).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct PartMeta {
    pub path: String,
    pub size_bytes: u64,
    pub sha256: String,
}

/// Path for 1-based split chunk `<base>.part001`, `<base>.part002`, ...
pub(crate) fn part_path(base: &Path, index: usize) -> PathBuf {
    let mut name = base.as_os_str().to_os_string();
    name.push(format!(".part{index:03}"));
    PathBuf::from(name)
}

/// Streaming writer that splits output across fixed-size `.partNNN` files and hashes both
/// each individual part and the concatenated compressed stream.
pub(crate) struct SplitWriter {
    base: PathBuf,
    chunk_limit: u64,
    current_index: usize,
    current_file: Option<File>,
    current_len: u64,
    current_hash: Sha256,
    total_hash: Sha256,
    total_bytes: u64,
    parts: Vec<PartMeta>,
}

impl SplitWriter {
    /// Prepare a new split output sequence rooted at `base`.
    pub(crate) fn new(base: PathBuf, chunk_limit: u64) -> Result<Self> {
        if chunk_limit == 0 {
            return Err(Error::Usage("--split size must be positive".into()));
        }
        let first = part_path(&base, 1);
        if first.exists() {
            return Err(Error::Output(format!(
                "split output {} already exists; pick a new --out path",
                first.display()
            )));
        }
        Ok(Self {
            base,
            chunk_limit,
            current_index: 0,
            current_file: None,
            current_len: 0,
            current_hash: Sha256::new(),
            total_hash: Sha256::new(),
            total_bytes: 0,
            parts: Vec::new(),
        })
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.close_current()?;
        self.current_index += 1;
        let path = part_path(&self.base, self.current_index);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
        }
        let file = opts.open(&path)?;
        self.current_file = Some(file);
        self.current_len = 0;
        self.current_hash = Sha256::new();
        Ok(())
    }

    fn close_current(&mut self) -> io::Result<()> {
        if let Some(file) = self.current_file.take() {
            file.sync_all()?;
            let digest = format!("{:x}", self.current_hash.clone().finalize());
            let path = part_path(&self.base, self.current_index);
            self.parts.push(PartMeta {
                path: path.to_string_lossy().into_owned(),
                size_bytes: self.current_len,
                sha256: digest,
            });
        }
        Ok(())
    }

    /// Sync and finalize the active part, returning `(total_bytes, stream_sha256, parts)`.
    pub(crate) fn finish(mut self) -> io::Result<(u64, String, Vec<PartMeta>)> {
        if self.current_file.is_none() && self.parts.is_empty() {
            self.rotate()?;
        }
        self.close_current()?;
        Ok((
            self.total_bytes,
            format!("{:x}", self.total_hash.finalize()),
            self.parts,
        ))
    }

    /// Remove any partially created split files on failure.
    pub(crate) fn cleanup_on_error(&mut self) {
        self.current_file.take();
        for idx in 1..=self.current_index {
            let _ = fs::remove_file(part_path(&self.base, idx));
        }
    }
}

impl Write for SplitWriter {
    fn write(&mut self, mut buf: &[u8]) -> io::Result<usize> {
        let initial = buf.len();
        while !buf.is_empty() {
            if self.current_file.is_none() || self.current_len >= self.chunk_limit {
                self.rotate()?;
            }
            let room = (self.chunk_limit - self.current_len) as usize;
            let take = buf.len().min(room);
            let slice = &buf[..take];
            let file = self.current_file.as_mut().expect("opened by rotate");
            file.write_all(slice)?;
            self.current_hash.update(slice);
            self.total_hash.update(slice);
            self.current_len += take as u64;
            self.total_bytes += take as u64;
            buf = &buf[take..];
        }
        Ok(initial)
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(file) = self.current_file.as_mut() {
            file.flush()?;
        }
        Ok(())
    }
}

/// Output sink hashing all bytes written to any underlying writer (file or stdout).
pub(crate) struct HashingWriter<W: Write> {
    inner: W,
    hasher: Sha256,
    written: u64,
}

impl<W: Write> HashingWriter<W> {
    pub(crate) fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            written: 0,
        }
    }

    pub(crate) fn finish_stream(mut self) -> io::Result<(W, u64, String)> {
        self.inner.flush()?;
        Ok((
            self.inner,
            self.written,
            format!("{:x}", self.hasher.finalize()),
        ))
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Output sink hashing all compressed bytes written to a single file.
pub(crate) struct HashingFileWriter {
    file: File,
    hasher: Sha256,
    written: u64,
}

impl HashingFileWriter {
    pub(crate) fn new(file: File) -> Self {
        Self {
            file,
            hasher: Sha256::new(),
            written: 0,
        }
    }

    pub(crate) fn finish(self) -> io::Result<(File, u64, String)> {
        self.file.sync_all()?;
        Ok((
            self.file,
            self.written,
            format!("{:x}", self.hasher.finalize()),
        ))
    }
}

impl Write for HashingFileWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.file.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}
