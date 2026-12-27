//! Pure-Rust offline filesystem resizers for FAT16/FAT32, exFAT, Ext2/Ext3/Ext4, NTFS, and
//! HFS+/HFSX partitions, plus honest refusal for APFS.

pub use crate::api::part_resize::{ResizePlan, plan_resize};

pub(crate) mod exfat;
pub(crate) mod ext;
pub(crate) mod fat;
pub(crate) mod hfs;
pub(crate) mod ntfs;
pub(crate) mod types;

#[cfg(test)]
mod tests_ext;
#[cfg(test)]
mod tests_fat;
#[cfg(test)]
mod tests_ntfs_hfs;

pub(crate) use hfs::refuse_apfs;

use crate::error::{Error, Result};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
};

const REFUSAL_PREFIXES: &[&str] = &[
    "READONLY_CONTAINER",
    "DIRTY_FILESYSTEM",
    "INSUFFICIENT_SPACE",
    "OVERLAPPING_PARTITION",
    "APFS_RESIZE_UNSUPPORTED",
    "ENCRYPTED_FILESYSTEM",
    "UNSUPPORTED_RESIZE",
    "UNSUPPORTED_FEATURE",
    "FAT_TABLE_LIMIT",
    "FAT_TYPE_BOUNDARY",
    "EXT_GDT_LIMIT",
    "EXT_JOURNAL_IN_TAIL",
    "EXT_METADATA_IN_TAIL",
    "NTFS_FIXED_METADATA_IN_TAIL",
    "HFS_METADATA_IN_TAIL",
];

/// Map known offline-resize refusal errors to `Error::Output` (exit code 20).
pub(crate) fn map_refusal(err: Error) -> Error {
    match err {
        Error::Invalid(msg) if REFUSAL_PREFIXES.iter().any(|p| msg.starts_with(p)) => {
            Error::Output(msg)
        }
        other => other,
    }
}

/// Detect the filesystem signature located at `[offset, offset + len)` without writing.
pub(crate) fn detect_fs_at(path: &Path, offset: u64, len: u64) -> Result<Option<String>> {
    let head_len = usize::try_from(len.min(8192)).unwrap_or(8192);
    let mut io = SliceIo::open_ro(path, offset, len)?;
    let head = io.read_vec(0, head_len)?;
    Ok(detect_fs_head(&head))
}

/// Detect a supported filesystem name from the leading bytes of a partition slice.
pub(crate) fn detect_fs_head(head: &[u8]) -> Option<String> {
    if head.len() >= 2048
        && let Some(ext_info) = crate::disk::probe::ext_super(&head[1024..2048])
    {
        return Some(ext_info.kind.name().into());
    }
    if let Some((fat_kind, _)) = crate::fs_fat::probe_head(head) {
        return Some(fat_kind.name().into());
    }
    if let Some((mac_kind, _)) = crate::fs_mac::probe_head(head) {
        return Some(mac_kind.name().into());
    }
    if head.len() >= 512 && crate::fs_ntfs::probe(&head[..512]).is_some() {
        return Some("ntfs".into());
    }
    None
}

/// Plan an offline filesystem resize at `[offset, offset + current_len)` without writing any bytes.
pub(crate) fn plan_resize_internal(
    path: &Path,
    offset: u64,
    current_len: u64,
    target_len: u64,
) -> Result<ResizePlan> {
    let fs = detect_fs_at(path, offset, current_len)?;
    let res = match fs.as_deref() {
        Some("fat16" | "fat32") => fat::plan_fat(path, offset, current_len, target_len),
        Some("exfat") => exfat::plan_exfat(path, offset, current_len, target_len),
        Some("ext2" | "ext3" | "ext4") => ext::plan_ext(path, offset, current_len, target_len),
        Some("ntfs") => ntfs::plan_ntfs(path, offset, current_len, target_len),
        Some("hfs+" | "hfsx") => hfs::plan_hfs(path, offset, current_len, target_len),
        Some("apfs") => Err(refuse_apfs()),
        Some(other) => Err(Error::Invalid(format!(
            "UNSUPPORTED_RESIZE: offline resizing is not supported for '{other}'"
        ))),
        None => Err(Error::Invalid(
            "UNSUPPORTED_RESIZE: no supported filesystem signature found in partition".into(),
        )),
    };
    res.map_err(map_refusal)
}

/// Apply an offline filesystem resize at `[offset, offset + current_len)` after read-only checks.
///
/// For grows, the backing image/partition table must already cover `[offset, offset + target_len)`.
pub(crate) fn apply_resize(
    path: &Path,
    offset: u64,
    current_len: u64,
    target_len: u64,
) -> Result<ResizePlan> {
    let fs = detect_fs_at(path, offset, current_len)?;
    let res = match fs.as_deref() {
        Some("fat16" | "fat32") => fat::apply_fat(path, offset, current_len, target_len),
        Some("exfat") => exfat::apply_exfat(path, offset, current_len, target_len),
        Some("ext2" | "ext3" | "ext4") => ext::apply_ext(path, offset, current_len, target_len),
        Some("ntfs") => ntfs::apply_ntfs(path, offset, current_len, target_len),
        Some("hfs+" | "hfsx") => hfs::apply_hfs(path, offset, current_len, target_len),
        Some("apfs") => Err(refuse_apfs()),
        Some(other) => Err(Error::Invalid(format!(
            "UNSUPPORTED_RESIZE: offline resizing is not supported for '{other}'"
        ))),
        None => Err(Error::Invalid(
            "UNSUPPORTED_RESIZE: no supported filesystem signature found in partition".into(),
        )),
    };
    res.map_err(map_refusal)
}

/// Bounds-checked positional I/O over a `[offset, offset + len)` slice of an image file.
pub(crate) struct SliceIo {
    file: File,
    base: u64,
    len: u64,
}

impl SliceIo {
    pub(crate) fn open_ro(path: &Path, offset: u64, len: u64) -> Result<Self> {
        let file = OpenOptions::new().read(true).open(path)?;
        let file_len = file.metadata()?.len();
        let end = offset
            .checked_add(len)
            .ok_or_else(|| Error::Invalid("partition slice offset + length overflows".into()))?;
        if end > file_len {
            return Err(Error::Invalid(format!(
                "partition slice [{offset}, {end}) exceeds file length {file_len}"
            )));
        }
        Ok(Self {
            file,
            base: offset,
            len,
        })
    }

    pub(crate) fn open_rw(path: &Path, offset: u64, len: u64) -> Result<Self> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        let file_len = file.metadata()?.len();
        let end = offset
            .checked_add(len)
            .ok_or_else(|| Error::Invalid("partition slice offset + length overflows".into()))?;
        if end > file_len {
            return Err(Error::Invalid(format!(
                "partition slice [{offset}, {end}) exceeds file length {file_len}"
            )));
        }
        Ok(Self {
            file,
            base: offset,
            len,
        })
    }

    pub(super) fn file_len(path: &Path) -> Result<u64> {
        Ok(std::fs::metadata(path)?.len())
    }

    pub(crate) fn read_at(&mut self, rel: u64, out: &mut [u8]) -> Result<()> {
        let end = rel
            .checked_add(out.len() as u64)
            .ok_or_else(|| Error::Invalid("read offset overflows".into()))?;
        if end > self.len {
            return Err(Error::Invalid(format!(
                "read at {rel} ({} bytes) exceeds partition slice length {}",
                out.len(),
                self.len
            )));
        }
        let abs = self
            .base
            .checked_add(rel)
            .ok_or_else(|| Error::Invalid("absolute read offset overflows".into()))?;
        self.file.seek(SeekFrom::Start(abs))?;
        self.file.read_exact(out)?;
        Ok(())
    }

    pub(crate) fn read_vec(&mut self, rel: u64, len: usize) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; len];
        self.read_at(rel, &mut buf)?;
        Ok(buf)
    }

    pub(crate) fn write_at(&mut self, rel: u64, data: &[u8]) -> Result<()> {
        let end = rel
            .checked_add(data.len() as u64)
            .ok_or_else(|| Error::Invalid("write offset overflows".into()))?;
        if end > self.len {
            return Err(Error::Invalid(format!(
                "write at {rel} ({} bytes) exceeds partition slice length {}",
                data.len(),
                self.len
            )));
        }
        let abs = self
            .base
            .checked_add(rel)
            .ok_or_else(|| Error::Invalid("absolute write offset overflows".into()))?;
        self.file.seek(SeekFrom::Start(abs))?;
        self.file.write_all(data)?;
        Ok(())
    }

    pub(crate) fn sync(&mut self) -> Result<()> {
        self.file.sync_all()?;
        Ok(())
    }
}

pub(crate) fn le16(b: &[u8], at: usize) -> Option<u16> {
    b.get(at..at.checked_add(2)?)
        .and_then(|s| s.try_into().ok())
        .map(u16::from_le_bytes)
}

pub(crate) fn le32(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at.checked_add(4)?)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_le_bytes)
}

pub(crate) fn le64(b: &[u8], at: usize) -> Option<u64> {
    b.get(at..at.checked_add(8)?)
        .and_then(|s| s.try_into().ok())
        .map(u64::from_le_bytes)
}

pub(crate) fn put_le16(b: &mut [u8], at: usize, v: u16) -> Result<()> {
    let dst = b
        .get_mut(
            at..at
                .checked_add(2)
                .ok_or_else(|| Error::Invalid("offset overflow".into()))?,
        )
        .ok_or_else(|| Error::Invalid("write out of buffer bounds".into()))?;
    dst.copy_from_slice(&v.to_le_bytes());
    Ok(())
}

pub(crate) fn put_le32(b: &mut [u8], at: usize, v: u32) -> Result<()> {
    let dst = b
        .get_mut(
            at..at
                .checked_add(4)
                .ok_or_else(|| Error::Invalid("offset overflow".into()))?,
        )
        .ok_or_else(|| Error::Invalid("write out of buffer bounds".into()))?;
    dst.copy_from_slice(&v.to_le_bytes());
    Ok(())
}

pub(crate) fn put_le64(b: &mut [u8], at: usize, v: u64) -> Result<()> {
    let dst = b
        .get_mut(
            at..at
                .checked_add(8)
                .ok_or_else(|| Error::Invalid("offset overflow".into()))?,
        )
        .ok_or_else(|| Error::Invalid("write out of buffer bounds".into()))?;
    dst.copy_from_slice(&v.to_le_bytes());
    Ok(())
}

/// Escape non-printable bytes as `%XX` so reported paths stay valid UTF-8.
pub(super) fn format_name_bytes(bytes: &[u8]) -> String {
    let mut out = String::new();
    for &b in bytes {
        if (0x20..0x7f).contains(&b) && b != b'%' && b != b'/' {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub(super) fn format_utf16_name(units: &[u16]) -> String {
    let s = String::from_utf16_lossy(units);
    format_name_bytes(s.as_bytes())
}

/// Read `len` bytes at `stream_off` from a cluster list (returns error if out of bounds).
pub(crate) fn read_stream_slice(
    io: &mut SliceIo,
    heap_offset: u64,
    cluster_bytes: u64,
    clusters: &[u32],
    stream_off: u64,
    len: usize,
) -> Result<Vec<u8>> {
    let mut out = vec![0u8; len];
    let mut done = 0usize;
    let mut cur = stream_off;
    while done < len {
        let idx = usize::try_from(cur / cluster_bytes)
            .map_err(|_| Error::Invalid("stream cluster index overflows".into()))?;
        let in_c = cur % cluster_bytes;
        let &cluster = clusters
            .get(idx)
            .ok_or_else(|| Error::Invalid("stream read past cluster list".into()))?;
        if cluster < 2 {
            return Err(Error::Invalid("invalid cluster number in stream".into()));
        }
        let avail = usize::try_from(cluster_bytes - in_c).unwrap_or(usize::MAX);
        let take = avail.min(len - done);
        let off = u64::from(cluster - 2)
            .checked_mul(cluster_bytes)
            .and_then(|o| o.checked_add(heap_offset))
            .and_then(|o| o.checked_add(in_c))
            .ok_or_else(|| Error::Invalid("cluster offset overflows".into()))?;
        let dst = out
            .get_mut(done..done + take)
            .ok_or_else(|| Error::Invalid("stream buffer bounds error".into()))?;
        io.read_at(off, dst)?;
        done += take;
        cur = cur
            .checked_add(take as u64)
            .ok_or_else(|| Error::Invalid("stream offset overflows".into()))?;
    }
    Ok(out)
}

/// Write `data` at `stream_off` inside a cluster list (handles entries straddling boundaries).
pub(crate) fn write_stream_slice(
    io: &mut SliceIo,
    heap_offset: u64,
    cluster_bytes: u64,
    clusters: &[u32],
    stream_off: u64,
    data: &[u8],
) -> Result<()> {
    let mut done = 0usize;
    let mut cur = stream_off;
    while done < data.len() {
        let idx = usize::try_from(cur / cluster_bytes)
            .map_err(|_| Error::Invalid("stream cluster index overflows".into()))?;
        let in_c = cur % cluster_bytes;
        let &cluster = clusters
            .get(idx)
            .ok_or_else(|| Error::Invalid("stream write past cluster list".into()))?;
        if cluster < 2 {
            return Err(Error::Invalid("invalid cluster number in stream".into()));
        }
        let avail = usize::try_from(cluster_bytes - in_c).unwrap_or(usize::MAX);
        let take = avail.min(data.len() - done);
        let off = u64::from(cluster - 2)
            .checked_mul(cluster_bytes)
            .and_then(|o| o.checked_add(heap_offset))
            .and_then(|o| o.checked_add(in_c))
            .ok_or_else(|| Error::Invalid("cluster offset overflows".into()))?;
        let src = data
            .get(done..done + take)
            .ok_or_else(|| Error::Invalid("stream slice bounds error".into()))?;
        io.write_at(off, src)?;
        done += take;
        cur = cur
            .checked_add(take as u64)
            .ok_or_else(|| Error::Invalid("stream offset overflows".into()))?;
    }
    Ok(())
}
