//! Choose which part of a disk to recover from: `--partition`, or `--offset` with `--length`.
use super::{FsKind, Layout, Options, Origin, Region, layout};
use crate::{
    error::{Error, Result},
    fs_ext::layout as ext,
    safety::{guard::Source, reader::BlockReader},
};
use std::path::Path;

fn bytes(value: &str) -> std::result::Result<u64, String> {
    for (suffix, factor) in [
        ("TiB", 1u64 << 40),
        ("GiB", 1 << 30),
        ("MiB", 1 << 20),
        ("KiB", 1 << 10),
        ("", 1),
    ] {
        if let Some(number) = value.strip_suffix(suffix) {
            return number
                .parse::<u64>()
                .ok()
                .and_then(|n| n.checked_mul(factor))
                .ok_or_else(|| {
                    "expected a byte count, optionally followed by KiB, MiB, GiB or TiB".into()
                });
        }
    }
    Err("invalid byte count".into())
}

/// The part of the source to read. With nothing set, the source is read from its first byte.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "cli", derive(clap::Args))]
pub struct Selection {
    /// Read the partition with this number from the disk's own partition table (see devices --source).
    #[cfg_attr(feature = "cli", arg(
        long,
        value_name = "NUMBER",
        conflicts_with_all = ["offset", "length"],
        long_help = "Read only this partition of a whole disk or whole-disk image. The number is the one shown by necrofs devices --source, taken from the MBR or GPT on the disk itself. The operating system does not need to know the partition or the filesystem."
    ))]
    pub partition: Option<u32>,
    /// Read a filesystem that starts at this byte of the source. Accepts KiB, MiB, GiB, TiB.
    #[cfg_attr(feature = "cli", arg(
        long,
        value_name = "BYTES",
        value_parser = bytes,
        long_help = "Read a filesystem that starts at this byte of a whole disk or whole-disk image. Use it for a filesystem found by its superblock when the partition table is missing or damaged. Bytes, or a number followed by KiB, MiB, GiB or TiB."
    ))]
    pub offset: Option<u64>,
    /// Number of bytes to read from --offset. Defaults to the end of the filesystem found there.
    #[cfg_attr(feature = "cli", arg(long, value_name = "BYTES", value_parser = bytes, requires = "offset"))]
    pub length: Option<u64>,
    /// Read through an NFOVL001 shadow repair overlay without modifying --source.
    #[cfg_attr(
        feature = "cli",
        arg(
            long,
            value_name = "PATH",
            long_help = "Attach a verified NFOVL001 Copy-on-Write shadow overlay file read-only so this command previews repaired sectors without changing a single byte of --source."
        )
    )]
    pub overlay: Option<std::path::PathBuf>,
    /// Optional volume-manager (LVM2/mdadm) and user-key decryption (LUKS1/2, BitLocker) options.
    #[cfg_attr(feature = "cli", command(flatten))]
    pub unlock: super::volmgr::UnlockOptions,
    /// Extra HTTP header for remote evidence URLs (repeatable, "Name: Value"). Never echoed.
    #[cfg_attr(
        feature = "cli",
        arg(
            long = "http-header",
            value_name = "NAME:VALUE",
            hide_short_help = true
        )
    )]
    pub http_headers: Vec<super::remote::SecretHeader>,
    /// Read a Bearer token for remote HTTP/HTTPS evidence URLs from this file (strips one trailing newline).
    #[cfg_attr(
        feature = "cli",
        arg(long = "http-token-file", value_name = "FILE", hide_short_help = true)
    )]
    pub http_token_file: Option<std::path::PathBuf>,
}

fn describe(region: &Region) -> String {
    let what = match region.origin {
        Origin::Whole => "the whole source".to_owned(),
        Origin::Mbr(n) | Origin::Gpt(n) => format!("partition {n}"),
        Origin::Found => "a filesystem found by its superblock".to_owned(),
    };
    let choose = match region.origin {
        Origin::Mbr(n) | Origin::Gpt(n) => format!("--partition {n}"),
        _ => format!("--offset {}", region.start),
    };
    format!(
        "{what}: {} of {} bytes at byte {} ({choose})",
        region.fs.name(),
        region.len,
        region.start
    )
}

fn not_readable(what: &str, fs: FsKind) -> Error {
    Error::Region(format!(
        "{what} holds {} content, which necrofs cannot read yet. Only Ext2, Ext3, Ext4, FAT/exFAT, HFS+/APFS, NTFS, XFS, Btrfs, F2FS, ZFS, ISO 9660, UDF and SquashFS v4 filesystems can be recovered.",
        fs.name()
    ))
}

impl Selection {
    /// True when the caller explicitly selected a partition or byte range inside the source.
    pub fn has_region(&self) -> bool {
        self.partition.is_some() || self.offset.is_some()
    }

    /// True when the caller asked for a part of the source, overlay, unlock, or remote HTTP auth options.
    pub fn is_set(&self) -> bool {
        self.partition.is_some()
            || self.offset.is_some()
            || self.overlay.is_some()
            || self.unlock.is_set()
            || !self.http_headers.is_empty()
            || self.http_token_file.is_some()
    }

    /// The same choice as command-line arguments, for commands suggested to the user.
    /// Secret `--http-header` values are NEVER emitted.
    pub fn args(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (flag, value) in [
            ("--partition", self.partition.map(u64::from)),
            ("--offset", self.offset),
            ("--length", self.length),
        ] {
            if let Some(value) = value {
                out.extend([flag.to_owned(), value.to_string()]);
            }
        }
        if let Some(p) = &self.overlay {
            out.extend(["--overlay".to_owned(), p.to_string_lossy().into_owned()]);
        }
        out.extend(self.unlock.safe_args());
        if let Some(p) = &self.http_token_file {
            out.extend([
                "--http-token-file".to_owned(),
                p.to_string_lossy().into_owned(),
            ]);
        }
        out
    }

    /// Work out the byte range to read, from the bytes of the opened source alone.
    ///
    /// Returns `None` when nothing was chosen and an Ext superblock sits at the usual
    /// place, or when nothing at all was recognized (the caller's own superblock check
    /// then reports it). Fails with `REGION_REQUIRED` when the source is a disk with
    /// several regions and none was chosen, when the partition number is not in the
    /// table, or when the chosen region holds something that cannot be read yet.
    pub fn locate(&self, reader: &BlockReader) -> Result<Option<(u64, u64)>> {
        let quiet = &mut |_, _| Ok(());
        let tables_only = Options {
            search_bytes: 0,
            ..Options::default()
        };
        if let Some(number) = self.partition {
            let target_only = Options {
                only_partition: Some(number),
                ..tables_only
            };
            let found = layout(reader, &target_only, quiet)?;
            let Some(region) = found.partition(number) else {
                // Say what is there instead, including filesystems found without a table.
                let all = layout(reader, &Options::default(), quiet)?;
                return Err(Error::Region(format!(
                    "the source has no partition {number}. {}",
                    listing(&all)
                )));
            };
            if !region.fs.readable()
                && !matches!(
                    region.fs,
                    FsKind::Unknown | FsKind::Lvm | FsKind::Raid | FsKind::Encrypted
                )
            {
                return Err(not_readable(&format!("partition {number}"), region.fs));
            }
            return Ok(Some((region.start, region.len)));
        }
        if let Some(start) = self.offset {
            let rest = reader.length.checked_sub(start).filter(|&rest| rest > 0);
            let Some(rest) = rest else {
                return Err(Error::Region(format!(
                    "--offset {start} is beyond the {}-byte source",
                    reader.length
                )));
            };
            let len = match self.length {
                Some(len) => len,
                // Stop at the end of the filesystem or table entry that starts here, so
                // the source hash does not also cover whatever follows it on the disk.
                None => layout(reader, &tables_only, quiet)?
                    .regions
                    .iter()
                    .find(|r| r.start == start && r.origin != Origin::Whole)
                    .map(|r| r.len)
                    .or_else(|| filesystem_bytes(reader, start))
                    .map_or(rest, |len| len.min(rest)),
            };
            return Ok(Some((start, len)));
        }
        // Nothing chosen. The common case, an image of one filesystem, costs two bytes.
        let mut magic = [0u8; 2];
        let at = ext::SUPER_OFFSET + ext::MAGIC as u64;
        if reader.read_shared(at, &mut magic).is_ok() && magic == [0x53, 0xef] {
            return Ok(None);
        }
        let found = layout(reader, &Options::default(), quiet)?;
        // A superblock whose backup copy disagrees is listed by `devices --source` and
        // can be chosen there. It is not a reason to ask: the source may simply be a
        // filesystem whose superblocks are all gone, with a stray copy left in its journal.
        let choices: Vec<_> = found
            .regions
            .iter()
            .filter(|r| r.origin != Origin::Whole)
            .filter(|r| r.origin != Origin::Found || !found.unconfirmed.contains(&r.start))
            .collect();
        // One filesystem that starts at the first byte, found only through its backup
        // superblocks: the source is that filesystem with a damaged primary superblock.
        // The reader continues from a backup copy and says so.
        if let [only] = choices.as_slice()
            && only.start == 0
            && only.origin == Origin::Found
        {
            return Ok(None);
        }
        if choices.is_empty() {
            return match found.regions.first() {
                Some(whole)
                    if !whole.fs.readable()
                        && !matches!(
                            whole.fs,
                            FsKind::Unknown | FsKind::Lvm | FsKind::Raid | FsKind::Encrypted
                        ) =>
                {
                    Err(not_readable("the source", whole.fs))
                }
                _ => Ok(None),
            };
        }
        Err(Error::Region(format!(
            "this source is a whole disk and no Ext filesystem starts at its first byte. Choose the part to read. {}",
            listing(&found)
        )))
    }

    /// Resolve the source and open all of what its path names for reading only, without
    /// choosing a region. A drive letter or volume name stands for a part of its disk:
    /// the reader is narrowed to that part, so offsets found by looking at it are the
    /// offsets [`Selection::open`] takes for the same path.
    pub fn open_all(path: &Path) -> Result<(Source, BlockReader)> {
        Self::open_all_remote(path, &[], None)
    }

    /// Same as [`Selection::open_all`], passing optional HTTP custom headers or Bearer token file
    /// (plus `NECROFS_HTTP_TOKEN` env fallback) when `path` is an HTTP/HTTPS URL.
    pub fn open_all_remote(
        path: &Path,
        http_headers: &[super::remote::SecretHeader],
        http_token_file: Option<&Path>,
    ) -> Result<(Source, BlockReader)> {
        if super::remote::is_remote_url(path) {
            let url = path
                .to_str()
                .ok_or_else(|| Error::Usage("remote URL must be valid UTF-8".into()))?;
            let headers = super::remote::build_http_headers(http_headers, http_token_file)?;
            let source = Source::resolve_remote(url);
            let reader = BlockReader::open_remote_with_headers(url, &headers)?;
            return Ok((source, reader));
        }
        let source = Source::resolve(path)?;
        let mut reader = BlockReader::open(&source.path, source.local_metadata()?)?;
        if let Some((start, len)) = source.implied_region() {
            reader.narrow(start, len)?;
        }
        Ok((source, reader))
    }

    /// Same as [`Selection::open_all_remote`], optionally attaching a verified `NFOVL001` overlay.
    pub fn open_all_remote_with_overlay(
        path: &Path,
        http_headers: &[super::remote::SecretHeader],
        http_token_file: Option<&Path>,
        overlay: Option<&Path>,
    ) -> Result<(Source, BlockReader)> {
        let (source, mut reader) = Self::open_all_remote(path, http_headers, http_token_file)?;
        if let Some(ov_path) = overlay {
            reader.attach_overlay(ov_path)?;
        }
        Ok((source, reader))
    }

    /// Resolve the source, open it for reading only and narrow both the reader and the
    /// safety checks to the chosen region. Fails as `Source::resolve`,
    /// `BlockReader::open` and [`Selection::locate`] do.
    pub fn open(&self, path: &Path) -> Result<(Source, BlockReader)> {
        if super::remote::is_remote_url(path) {
            let (mut source, mut reader) =
                Self::open_all_remote(path, &self.http_headers, self.http_token_file.as_deref())?;
            if let Some(ov_path) = self.overlay.as_deref() {
                reader.attach_overlay(ov_path)?;
            }
            if let Some((start, len)) = self.locate(&reader)? {
                source.select(start, len)?;
                reader.narrow(start, len)?;
            }
            return Ok((source, reader));
        }
        let raw_window = self.offset.is_some()
            && self.length.is_some()
            && !super::container::has_container_extension(path);
        let (mut source, mut reader) = if raw_window {
            let source = Source::resolve(path)?;
            let mut reader = BlockReader::open_raw(&source.path, source.local_metadata()?)?;
            if let Some(ov_path) = self.overlay.as_deref() {
                reader.attach_overlay(ov_path)?;
            }
            if let Some((start, len)) = source.implied_region() {
                reader.narrow(start, len)?;
            }
            (source, reader)
        } else {
            let (source, mut reader) = Self::open_all(path)?;
            if let Some(ov_path) = self.overlay.as_deref() {
                reader.attach_overlay(ov_path)?;
            }
            (source, reader)
        };
        if let Some((start, len)) = self.locate(&reader)? {
            source.select(start, len)?;
            reader.narrow(start, len)?;
        }
        let reader = super::volmgr::try_open_layers(reader, &self.unlock)?;
        Ok((source, reader))
    }
}

/// Size of the Ext filesystem that starts at `start`, if one is there: from its primary
/// superblock 1024 bytes in, or, when that is gone, from a backup copy at one of the
/// places the recovery code itself tries (default group size, groups 1, 3, 5, ...).
fn filesystem_bytes(reader: &BlockReader, start: u64) -> Option<u64> {
    let copy_at = |at: u64| {
        let mut block = [0u8; ext::SUPER_SIZE];
        reader.read_shared(at, &mut block).ok()?;
        super::probe::ext_super(&block)
    };
    if let Some(primary) = copy_at(start.checked_add(ext::SUPER_OFFSET)?) {
        return primary.bytes();
    }
    for log in 0..=6u32 {
        let size = 1024u64 << log;
        for group in crate::fs_ext::superblock::BACKUP_PROBE_GROUPS {
            let distance = group
                .checked_mul(8 * size)?
                .checked_add(u64::from(log == 0))?
                .checked_mul(size)?;
            let Some(at) = start.checked_add(distance) else {
                continue;
            };
            if let Some(copy) = copy_at(at)
                && copy.group == group
                && copy.copy_offset(group) == Some(distance)
            {
                return copy.bytes();
            }
        }
    }
    None
}

fn listing(found: &Layout) -> String {
    let rows: Vec<_> = found
        .regions
        .iter()
        .filter(|r| r.origin != Origin::Whole)
        .map(describe)
        .collect();
    if rows.is_empty() {
        "No partition table or Ext filesystem was recognized on it.".into()
    } else {
        format!("It holds: {}.", rows.join("; "))
    }
}
