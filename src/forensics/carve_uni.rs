//! Universal read-only unallocated-space file carving (`necrofs carve`).
//!
//! Works across Ext2/3/4, FAT12/16/32, exFAT, NTFS, HFS+/HFSX, XFS, Btrfs, F2FS, and raw
//! unformatted or corrupted disk/container images without mounting volumes.
//!
//! When `--include-allocated` is omitted, clean filesystems with supported allocation bitmaps
//! (via [`crate::clone::allocated_ranges`]) automatically skip live allocated ranges so only
//! unallocated free space is carved. Every carved file is honestly emitted with
//! `confidence: "CARVED"` and `status: "UNVERIFIED"`, exact offset, validated byte length,
//! SHA-256, SHA-1, MD5, and Shannon entropy.

use crate::{
    clone::{self, ByteRange},
    disk::{self, Selection, TableKind},
    error::{Error, Result},
    forensics::hashes::MultiHasher,
    safety::reader::BlockReader,
};
#[cfg(feature = "cli")]
use clap::Args;
use flate2::bufread::DeflateDecoder;
use serde::Serialize;
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

/// Default maximum number of files carved per invocation.
pub const DEFAULT_MAX_FILES: usize = 4096;
/// Default maximum validated size of a single carved file (128 MiB).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 128 * 1024 * 1024;
/// Scan buffer chunk size (1 MiB).
const SCAN_CHUNK_BYTES: usize = 1024 * 1024;
/// Overlap retained across chunk boundaries so headers are never split.
const HEADER_OVERLAP_BYTES: usize = 64;
/// Maximum probe window loaded from disk when validating a single candidate header.
const PROBE_WINDOW_BYTES: usize = 8 * 1024 * 1024;
/// Streaming copy buffer size when extracting or hashing carved files.
const STREAM_BUF_BYTES: usize = 64 * 1024;
/// Minimum unallocated interval length worth scanning.
const MIN_RANGE_BYTES: u64 = 16;
/// Maximum forward gap distance scanned when bridging fragmented files (4 MiB).
const FRAG_SEARCH_WINDOW: usize = 4 * 1024 * 1024;
/// Maximum number of fragments stitched into a single carved file.
const MAX_FRAGMENTS: usize = 64;

/// All supported carved format tokens accepted by `--types`.
pub const SUPPORTED_TYPES: &[&str] = &[
    "pdf", "png", "jpg", "gif", "bmp", "mp4", "zip", "docx", "xlsx", "pptx", "7z", "gz", "zst",
    "sqlite", "elf", "pe", "ole2", "hwp",
];

/// CLI arguments for `necrofs carve`.
#[cfg_attr(feature = "cli", derive(Args))]
pub(crate) struct CarveArgs {
    /// Disk, partition, raw image, or supported container image (opened strictly read-only).
    #[cfg_attr(feature = "cli", arg(long))]
    pub source: PathBuf,
    #[cfg_attr(feature = "cli", command(flatten))]
    pub region: Selection,
    /// Comma-separated file types to carve (e.g. pdf,png,jpg,zip,sqlite). Defaults to all supported types.
    #[cfg_attr(feature = "cli", arg(long, value_name = "LIST"))]
    pub types: Option<String>,
    /// Maximum number of carved files to emit (default: 4096).
    #[cfg_attr(feature = "cli", arg(long, default_value_t = DEFAULT_MAX_FILES))]
    pub max_files: usize,
    /// Maximum validated size of any single carved file (default: 128MiB).
    #[cfg_attr(
        feature = "cli",
        arg(
            long,
            value_name = "BYTES",
            default_value = "128MiB",
            value_parser = crate::cli::capacity
        )
    )]
    pub max_file_size: u64,
    /// Scan all bytes including live allocated blocks/clusters instead of skipping allocated space.
    #[cfg_attr(feature = "cli", arg(long))]
    pub include_allocated: bool,
    /// Enable structured gap-bridging recovery for fragmented PNG, JPEG, and SQLite files.
    #[cfg_attr(feature = "cli", arg(long))]
    pub fragmented: bool,
    /// Optional directory (on separate storage from --source) to extract carved files, manifest.json, and SHA256SUMS.
    #[cfg_attr(feature = "cli", arg(long, value_name = "DIR"))]
    pub out: Option<PathBuf>,
    /// Emit machine-readable JSON.
    #[cfg_attr(feature = "cli", arg(long))]
    pub json: bool,
}

/// Library options controlling [`carve_image`].
#[derive(Clone, Debug)]
pub struct CarveOptions {
    pub partition: Option<u32>,
    pub offset: Option<u64>,
    pub length: Option<u64>,
    /// Optional allowlist of file type names (empty means all supported formats).
    pub types: Vec<String>,
    pub max_files: usize,
    pub max_file_size: u64,
    pub include_allocated: bool,
    /// Enable structured gap-bridging carving for fragmented PNG, JPEG, and SQLite files.
    pub fragmented: bool,
    pub out_dir: Option<PathBuf>,
}

impl Default for CarveOptions {
    fn default() -> Self {
        Self {
            partition: None,
            offset: None,
            length: None,
            types: Vec::new(),
            max_files: DEFAULT_MAX_FILES,
            max_file_size: DEFAULT_MAX_FILE_BYTES,
            include_allocated: false,
            fragmented: false,
            out_dir: None,
        }
    }
}

/// One validated carved file discovered in unallocated (or raw) disk space.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct CarvedFile {
    pub index: usize,
    pub file_type: String,
    pub extension: String,
    pub mime: String,
    /// Byte offset relative to the selected region (or whole image if no region specified).
    pub offset: u64,
    /// Absolute byte offset within `--source` (`region_start + offset`).
    pub source_offset: u64,
    pub size: u64,
    pub sha256: String,
    pub sha1: String,
    pub md5: String,
    pub entropy: f64,
    /// Always `"CARVED"` for signature-based carving.
    pub confidence: String,
    /// Always `"UNVERIFIED"` because filesystem metadata is absent.
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
    /// True when the file was reassembled across two or more non-contiguous fragments.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fragmented: bool,
    /// Region-relative `(offset, length)` spans for stitched fragmented recoveries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fragments: Vec<(u64, u64)>,
    /// Additional carving flags (e.g. `"FRAGMENTED_CARVE"`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flags: Vec<String>,
}

/// Full summary returned by [`carve_image`] and `necrofs carve`.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct CarveReport {
    pub source: String,
    pub region_start: u64,
    pub region_length: u64,
    pub filesystem: String,
    pub unallocated_only: bool,
    pub allocated_bytes_skipped: u64,
    pub scanned_bytes: u64,
    pub files_carved: usize,
    pub bytes_carved: u64,
    pub truncated: bool,
    pub files: Vec<CarvedFile>,
    pub warnings: Vec<String>,
}

/// Canonical family filter compiled from `--types`.
#[derive(Clone, Debug)]
struct TypeFilter {
    raw: BTreeSet<String>,
    all: bool,
}

impl TypeFilter {
    fn parse(names: &[String]) -> Result<Self> {
        if names.is_empty() {
            return Ok(Self {
                raw: BTreeSet::new(),
                all: true,
            });
        }
        let mut set = BTreeSet::new();
        for name in names {
            let norm = normalize_type(name).ok_or_else(|| {
                Error::Usage(format!(
                    "unsupported carve type {name:?} (supported: {})",
                    SUPPORTED_TYPES.join(", ")
                ))
            })?;
            set.insert(norm.to_owned());
        }
        Ok(Self {
            raw: set,
            all: false,
        })
    }

    fn parse_csv(spec: Option<&str>) -> Result<Self> {
        let Some(spec) = spec else {
            return Ok(Self {
                raw: BTreeSet::new(),
                all: true,
            });
        };
        let parts: Vec<String> = spec
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        if parts.is_empty() {
            return Err(Error::Usage(
                "--types requires at least one file type".into(),
            ));
        }
        Self::parse(&parts)
    }

    fn wants_family(&self, family: &str) -> bool {
        if self.all {
            return true;
        }
        match family {
            "zip" => {
                self.raw.contains("zip")
                    || self.raw.contains("docx")
                    || self.raw.contains("xlsx")
                    || self.raw.contains("pptx")
            }
            "ole2" => self.raw.contains("ole2") || self.raw.contains("hwp"),
            other => self.raw.contains(other),
        }
    }

    fn accepts_detected(&self, detected: &str) -> bool {
        if self.all {
            return true;
        }
        if self.raw.contains(detected) {
            return true;
        }
        // Selecting `zip` also accepts OOXML archives; selecting `ole2` also accepts HWP.
        if self.raw.contains("zip") && matches!(detected, "docx" | "xlsx" | "pptx") {
            return true;
        }
        if self.raw.contains("ole2") && detected == "hwp" {
            return true;
        }
        false
    }
}

fn normalize_type(input: &str) -> Option<&'static str> {
    match input
        .trim()
        .trim_start_matches('.')
        .to_ascii_lowercase()
        .as_str()
    {
        "pdf" => Some("pdf"),
        "png" => Some("png"),
        "jpg" | "jpeg" => Some("jpg"),
        "gif" => Some("gif"),
        "bmp" => Some("bmp"),
        "mp4" | "mov" => Some("mp4"),
        "zip" => Some("zip"),
        "docx" => Some("docx"),
        "xlsx" => Some("xlsx"),
        "pptx" => Some("pptx"),
        "7z" => Some("7z"),
        "gz" | "gzip" => Some("gz"),
        "zst" | "zstd" => Some("zst"),
        "sqlite" | "sqlite3" | "db" => Some("sqlite"),
        "elf" => Some("elf"),
        "pe" | "exe" | "dll" => Some("pe"),
        "ole2" | "ole" | "doc" | "xls" | "ppt" => Some("ole2"),
        "hwp" => Some("hwp"),
        _ => None,
    }
}

#[derive(Clone, Debug)]
struct CarvedHit {
    file_type: &'static str,
    extension: &'static str,
    mime: &'static str,
    size: u64,
    /// Non-empty (2+ entries) when reassembled across non-contiguous gaps: region-relative `(off, len)`.
    fragments: Vec<(u64, u64)>,
}

impl CarvedHit {
    fn contiguous(
        file_type: &'static str,
        extension: &'static str,
        mime: &'static str,
        size: u64,
    ) -> Self {
        Self {
            file_type,
            extension,
            mime,
            size,
            fragments: Vec::new(),
        }
    }
}

fn invert_ranges(allocated: &[ByteRange], total_len: u64) -> Vec<ByteRange> {
    let merged = clone::merge_and_clamp(allocated.iter().cloned(), 0, total_len);
    let mut out = Vec::new();
    let mut cursor = 0u64;
    for r in merged {
        if r.offset > cursor {
            let gap = r.offset - cursor;
            if gap >= MIN_RANGE_BYTES {
                out.push(ByteRange {
                    offset: cursor,
                    length: gap,
                });
            }
        }
        let end = r.offset.saturating_add(r.length);
        cursor = cursor.max(end);
    }
    if total_len > cursor {
        let gap = total_len - cursor;
        if gap >= MIN_RANGE_BYTES {
            out.push(ByteRange {
                offset: cursor,
                length: gap,
            });
        }
    }
    out
}

fn plan_scan_ranges(
    reader: &BlockReader,
    explicit_region: bool,
    include_allocated: bool,
) -> (String, bool, u64, Vec<ByteRange>, Vec<String>) {
    let total = reader.length;
    if total == 0 {
        return ("unknown".into(), false, 0, Vec::new(), Vec::new());
    }
    if include_allocated {
        let fs_name = clone::allocated_ranges(reader, 0, total).filesystem;
        return (
            fs_name,
            false,
            0,
            vec![ByteRange {
                offset: 0,
                length: total,
            }],
            Vec::new(),
        );
    }

    if explicit_region {
        let map = clone::allocated_ranges(reader, 0, total);
        if map.exact_bitmap {
            let free = invert_ranges(&map.ranges, total);
            return (
                map.filesystem,
                true,
                map.allocated_bytes,
                free,
                map.warnings,
            );
        }
        let mut warnings = map.warnings;
        warnings.push(
            "CARVE_FULL_SCAN allocation bitmap unavailable; scanning full region read-only.".into(),
        );
        return (
            map.filesystem,
            false,
            0,
            vec![ByteRange {
                offset: 0,
                length: total,
            }],
            warnings,
        );
    }

    // Whole input: check direct filesystem first; if partitioned MBR/GPT, skip allocated space
    // inside each clean supported partition while leaving unpartitioned slack scannable.
    let direct = clone::allocated_ranges(reader, 0, total);
    if direct.exact_bitmap {
        let free = invert_ranges(&direct.ranges, total);
        return (
            direct.filesystem,
            true,
            direct.allocated_bytes,
            free,
            direct.warnings,
        );
    }

    let opts = disk::Options {
        search_bytes: 0,
        ..disk::Options::default()
    };
    if let Ok(layout) = disk::layout(reader, &opts, &mut |_, _| Ok(()))
        && layout.table != TableKind::None
    {
        let mut alloc_ranges = Vec::new();
        let mut skipped = 0u64;
        let mut any_exact = false;
        let mut warnings = Vec::new();
        let mut fs_names = BTreeSet::new();
        for reg in &layout.regions {
            if reg.start >= total || reg.len == 0 {
                continue;
            }
            let len = reg.len.min(total - reg.start);
            let m = clone::allocated_ranges(reader, reg.start, len);
            fs_names.insert(m.filesystem);
            if m.exact_bitmap {
                any_exact = true;
                skipped = skipped.saturating_add(m.allocated_bytes);
                alloc_ranges.extend(m.ranges);
            } else {
                warnings.extend(m.warnings);
            }
        }
        if any_exact {
            let free = invert_ranges(&alloc_ranges, total);
            let label = if fs_names.is_empty() {
                "partitioned".to_owned()
            } else {
                let mut parts: Vec<String> = fs_names.into_iter().collect();
                parts.sort();
                format!("partitioned({})", parts.join(","))
            };
            return (label, true, skipped, free, warnings);
        }
    }

    let mut warnings = direct.warnings;
    warnings.push(
        "CARVE_FULL_SCAN allocation bitmap unavailable or raw image; scanning all bytes read-only."
            .into(),
    );
    (
        direct.filesystem,
        false,
        0,
        vec![ByteRange {
            offset: 0,
            length: total,
        }],
        warnings,
    )
}

fn push_unique_warning(warnings: &mut Vec<String>, msg: String) {
    if !warnings.contains(&msg) {
        warnings.push(msg);
    }
}

fn load_window(
    reader: &mut BlockReader,
    offset: u64,
    range_end: u64,
    max_file_size: u64,
) -> Result<Vec<u8>> {
    let avail = range_end.saturating_sub(offset).min(max_file_size);
    let len = avail.min(PROBE_WINDOW_BYTES as u64) as usize;
    let mut buf = vec![0u8; len];
    reader.read(offset, &mut buf)?;
    Ok(buf)
}

struct CarveParams<'a> {
    source_label: &'a str,
    explicit_region: bool,
    types: &'a TypeFilter,
    max_files: usize,
    max_file_size: u64,
    include_allocated: bool,
    fragmented: bool,
    out_dir: Option<&'a Path>,
}

/// Carve files from an already opened read-only [`BlockReader`] without writing to source.
fn carve_reader(reader: &mut BlockReader, params: &CarveParams<'_>) -> Result<CarveReport> {
    let CarveParams {
        source_label,
        explicit_region,
        types,
        max_files,
        max_file_size,
        include_allocated,
        fragmented,
        out_dir,
    } = *params;
    let region_start = reader.base();
    let region_length = reader.length;
    let (filesystem, unallocated_only, allocated_bytes_skipped, scan_ranges, mut warnings) =
        plan_scan_ranges(reader, explicit_region, include_allocated);
    for w in reader.container_warnings() {
        push_unique_warning(&mut warnings, w.clone());
    }

    if let Some(dir) = out_dir {
        prepare_out_dir(dir)?;
    }

    let bad_before = reader.bad_ranges.len();
    let mut files = Vec::new();
    let mut scanned_bytes = 0u64;
    let mut bytes_carved = 0u64;
    let mut truncated = false;
    let mut chunk_buf = Vec::new();

    'ranges: for range in scan_ranges {
        let range_end = range.offset.saturating_add(range.length).min(region_length);
        let mut pos = range.offset;
        let mut overlap_len = 0usize;

        while pos < range_end {
            if files.len() >= max_files {
                truncated = true;
                push_unique_warning(
                    &mut warnings,
                    format!(
                        "CARVE_LIMIT_REACHED stopped after --max-files {max_files}; more carved files may exist."
                    ),
                );
                break 'ranges;
            }
            let read_len = (range_end - pos).min(SCAN_CHUNK_BYTES as u64) as usize;
            let base_offset = pos - overlap_len as u64;
            let mut next_buf = vec![0u8; overlap_len + read_len];
            if overlap_len > 0 {
                let tail_start = chunk_buf.len() - overlap_len;
                next_buf[..overlap_len].copy_from_slice(&chunk_buf[tail_start..]);
            }
            reader.read(pos, &mut next_buf[overlap_len..])?;
            chunk_buf = next_buf;
            scanned_bytes = scanned_bytes.saturating_add(read_len as u64);

            // Only emit matches whose start byte falls in the newly covered region (avoid duplicates),
            // except on the first chunk where `overlap_len == 0`.
            let scan_limit = chunk_buf.len();
            let mut i = 0usize;
            while i < scan_limit {
                let abs_off = base_offset + i as u64;
                if abs_off >= range_end {
                    break;
                }
                if !might_be_header(&chunk_buf[i..], types) {
                    i += 1;
                    continue;
                }
                let max_avail = range_end.saturating_sub(abs_off).min(max_file_size);
                // When `--fragmented` is active, inspect SQLite pages and JPEG entropy streams
                // first so contiguous scanners do not blindly swallow junk sitting in gaps.
                let frag_first = fragmented
                    && ((chunk_buf[i..].starts_with(b"SQLite format 3\0")
                        && types.wants_family("sqlite"))
                        || (chunk_buf[i..].starts_with(&[0xFF, 0xD8, 0xFF])
                            && types.wants_family("jpg")));
                // Fast path: if the rest of the current chunk already holds enough or we need a window.
                let hit = if (chunk_buf.len() - i) as u64 >= max_avail {
                    if frag_first {
                        try_carve_fragmented(&chunk_buf[i..], abs_off, max_avail, types)
                            .or_else(|| try_carve_at(&chunk_buf[i..], max_avail, types))
                    } else {
                        try_carve_at(&chunk_buf[i..], max_avail, types).or_else(|| {
                            if fragmented && might_be_fragmented_header(&chunk_buf[i..], types) {
                                try_carve_fragmented(&chunk_buf[i..], abs_off, max_avail, types)
                            } else {
                                None
                            }
                        })
                    }
                } else {
                    let win = load_window(reader, abs_off, range_end, max_file_size)?;
                    if frag_first {
                        try_carve_fragmented(&win, abs_off, max_avail, types)
                            .or_else(|| try_carve_at(&win, max_avail, types))
                            .or_else(|| try_carve_header_sized(&win, max_avail, types))
                    } else {
                        try_carve_at(&win, max_avail, types)
                            .or_else(|| {
                                // Some formats (large SQLite/7z/BMP/ELF/PE/OLE2) may exceed PROBE_WINDOW_BYTES
                                // while still being fully validated by header length alone.
                                try_carve_header_sized(&win, max_avail, types)
                            })
                            .or_else(|| {
                                if fragmented && might_be_fragmented_header(&win, types) {
                                    try_carve_fragmented(&win, abs_off, max_avail, types)
                                } else {
                                    None
                                }
                            })
                    }
                };

                if let Some(hit) = hit
                    && hit.size > 0
                    && hit.size <= max_avail
                    && types.accepts_detected(hit.file_type)
                {
                    if files.len() >= max_files {
                        truncated = true;
                        push_unique_warning(
                            &mut warnings,
                            format!(
                                "CARVE_LIMIT_REACHED stopped after --max-files {max_files}; more carved files may exist."
                            ),
                        );
                        break 'ranges;
                    }
                    let index = files.len() + 1;
                    let output_name =
                        out_dir.map(|_| format!("carved_{index:04}.{}", hit.extension));
                    let out_path = match (out_dir, output_name.as_deref()) {
                        (Some(dir), Some(name)) => Some(dir.join(name)),
                        _ => None,
                    };
                    let is_fragmented = hit.fragments.len() >= 2;
                    let digests = if is_fragmented {
                        stream_fragments_hash_and_maybe_write(
                            reader,
                            &hit.fragments,
                            out_path.as_deref(),
                        )?
                    } else {
                        stream_hash_and_maybe_write(reader, abs_off, hit.size, out_path.as_deref())?
                    };
                    let flags = if is_fragmented {
                        vec!["FRAGMENTED_CARVE".to_owned()]
                    } else {
                        Vec::new()
                    };
                    bytes_carved = bytes_carved.saturating_add(hit.size);
                    files.push(CarvedFile {
                        index,
                        file_type: hit.file_type.to_owned(),
                        extension: hit.extension.to_owned(),
                        mime: hit.mime.to_owned(),
                        offset: abs_off,
                        source_offset: region_start.saturating_add(abs_off),
                        size: hit.size,
                        sha256: digests.sha256,
                        sha1: digests.sha1,
                        md5: digests.md5,
                        entropy: digests.entropy,
                        confidence: "CARVED".to_owned(),
                        status: "UNVERIFIED".to_owned(),
                        output: output_name,
                        fragmented: is_fragmented,
                        fragments: if is_fragmented {
                            hit.fragments.clone()
                        } else {
                            Vec::new()
                        },
                        flags,
                    });

                    // Advance past fragment 0 when fragmented so files residing in gaps stay discoverable.
                    let end_off = if is_fragmented {
                        hit.fragments[0].0.saturating_add(hit.fragments[0].1)
                    } else {
                        abs_off.saturating_add(hit.size)
                    };
                    if end_off >= base_offset + chunk_buf.len() as u64 {
                        pos = end_off;
                        overlap_len = 0;
                        chunk_buf.clear();
                        break;
                    } else {
                        i = (end_off - base_offset) as usize;
                        continue;
                    }
                }
                i += 1;
            }

            if !chunk_buf.is_empty() {
                pos = pos.saturating_add(read_len as u64);
                overlap_len = chunk_buf.len().min(HEADER_OVERLAP_BYTES);
            }
        }
    }

    if reader.bad_ranges.len() > bad_before {
        push_unique_warning(
            &mut warnings,
            "BAD_RANGES unreadable sectors encountered during carving and substituted with zeros."
                .into(),
        );
    }

    let report = CarveReport {
        source: source_label.to_owned(),
        region_start,
        region_length,
        filesystem,
        unallocated_only,
        allocated_bytes_skipped,
        scanned_bytes,
        files_carved: files.len(),
        bytes_carved,
        truncated,
        files,
        warnings,
    };

    if let Some(dir) = out_dir {
        write_carve_metadata(dir, &report)?;
    }

    Ok(report)
}

fn prepare_out_dir(dir: &Path) -> Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(m) if m.is_dir() => {
            if fs::read_dir(dir)?.next().is_some() {
                return Err(Error::Output(format!(
                    "carve --out directory {} must be new or empty",
                    dir.display()
                )));
            }
            Ok(())
        }
        Ok(_) => Err(Error::Output(format!(
            "carve --out path {} already exists and is not a directory",
            dir.display()
        ))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

fn write_carve_metadata(dir: &Path, report: &CarveReport) -> Result<()> {
    let manifest_bytes = serde_json::to_vec_pretty(report)?;
    fs::write(dir.join("manifest.json"), manifest_bytes)?;
    let mut sums = String::new();
    for f in &report.files {
        if let Some(name) = &f.output {
            use std::fmt::Write as _;
            let _ = writeln!(sums, "{}  {name}", f.sha256);
        }
    }
    fs::write(dir.join("SHA256SUMS"), sums)?;
    Ok(())
}

fn stream_hash_and_maybe_write(
    reader: &mut BlockReader,
    offset: u64,
    size: u64,
    out_path: Option<&Path>,
) -> Result<crate::forensics::hashes::HashDigests> {
    let mut out_file: Option<File> = match out_path {
        Some(p) => Some(
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(p)
                .map_err(|e| Error::Output(format!("cannot create {}: {e}", p.display())))?,
        ),
        None => None,
    };
    let mut hasher = MultiHasher::new();
    let mut buf = vec![0u8; STREAM_BUF_BYTES];
    let mut rem = size;
    let mut pos = offset;
    while rem > 0 {
        let take = rem.min(buf.len() as u64) as usize;
        reader.read(pos, &mut buf[..take])?;
        hasher.update(&buf[..take]);
        if let Some(f) = out_file.as_mut() {
            f.write_all(&buf[..take])?;
        }
        pos = pos.saturating_add(take as u64);
        rem -= take as u64;
    }
    if let Some(mut f) = out_file {
        f.flush()?;
    }
    Ok(hasher.finalize())
}

fn stream_fragments_hash_and_maybe_write(
    reader: &mut BlockReader,
    fragments: &[(u64, u64)],
    out_path: Option<&Path>,
) -> Result<crate::forensics::hashes::HashDigests> {
    let mut out_file: Option<File> = match out_path {
        Some(p) => Some(
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(p)
                .map_err(|e| Error::Output(format!("cannot create {}: {e}", p.display())))?,
        ),
        None => None,
    };
    let mut hasher = MultiHasher::new();
    let mut buf = vec![0u8; STREAM_BUF_BYTES];
    for &(offset, size) in fragments {
        let mut rem = size;
        let mut pos = offset;
        while rem > 0 {
            let take = rem.min(buf.len() as u64) as usize;
            reader.read(pos, &mut buf[..take])?;
            hasher.update(&buf[..take]);
            if let Some(f) = out_file.as_mut() {
                f.write_all(&buf[..take])?;
            }
            pos = pos.saturating_add(take as u64);
            rem -= take as u64;
        }
    }
    if let Some(mut f) = out_file {
        f.flush()?;
    }
    Ok(hasher.finalize())
}

/// Public library entry point for universal unallocated file carving.
pub fn carve_image(path: impl AsRef<Path>, opts: &CarveOptions) -> Result<CarveReport> {
    let types = TypeFilter::parse(&opts.types)?;
    let explicit_region =
        opts.partition.is_some() || opts.offset.is_some() || opts.length.is_some();
    let region = Selection {
        partition: opts.partition,
        offset: opts.offset,
        length: opts.length,
        overlay: None,
        unlock: Default::default(),
        http_headers: Vec::new(),
        http_token_file: None,
    };
    let (src, mut reader) = region.open(path.as_ref())?;
    src.access()?;
    if let Some(out_dir) = opts.out_dir.as_deref() {
        src.assert_not_on_source(out_dir)?;
    }
    let source_label = path.as_ref().display().to_string();
    let mut report = carve_reader(
        &mut reader,
        &CarveParams {
            source_label: &source_label,
            explicit_region,
            types: &types,
            max_files: opts.max_files,
            max_file_size: opts.max_file_size,
            include_allocated: opts.include_allocated,
            fragmented: opts.fragmented,
            out_dir: opts.out_dir.as_deref(),
        },
    )?;
    for w in src.warnings() {
        push_unique_warning(&mut report.warnings, w);
    }
    Ok(report)
}

/// CLI handler for `necrofs carve`. Strictly read-only and permitted in `--agent` mode.
#[cfg(feature = "cli")]
pub(crate) fn run(args: CarveArgs, output: crate::agent::Output) -> Result<()> {
    let types = TypeFilter::parse_csv(args.types.as_deref())?;
    let explicit_region = args.region.partition.is_some()
        || args.region.offset.is_some()
        || args.region.length.is_some();
    let (src, mut reader) = args.region.open(&args.source)?;
    src.access()?;
    if let Some(out_dir) = args.out.as_deref() {
        src.assert_not_on_source(out_dir)?;
    }
    let source_label = args.source.display().to_string();
    let mut report = carve_reader(
        &mut reader,
        &CarveParams {
            source_label: &source_label,
            explicit_region,
            types: &types,
            max_files: args.max_files,
            max_file_size: args.max_file_size,
            include_allocated: args.include_allocated,
            fragmented: args.fragmented,
            out_dir: args.out.as_deref(),
        },
    )?;
    for w in src.warnings() {
        push_unique_warning(&mut report.warnings, w);
    }
    if args.json || output.agent {
        return output.report(&report);
    }
    for w in &report.warnings {
        output.warning(w)?;
    }
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "Carve ({}, {}): {} files ({} bytes carved, {} bytes scanned, {} allocated bytes skipped)",
        report.filesystem,
        if report.unallocated_only {
            "unallocated only"
        } else {
            "full scan"
        },
        report.files_carved,
        report.bytes_carved,
        report.scanned_bytes,
        report.allocated_bytes_skipped
    )?;
    for f in &report.files {
        let frag_note = if f.fragmented {
            format!("  [FRAGMENTED: {} frags]", f.fragments.len())
        } else {
            String::new()
        };
        writeln!(
            out,
            "  #{:04}  {:<6}  offset={:<10}  size={:<10}  {}  {}  {}{}",
            f.index,
            f.file_type,
            f.source_offset,
            f.size,
            f.status,
            f.confidence,
            &f.sha256[..16],
            frag_note
        )?;
    }
    Ok(())
}

/// Cheap first-byte/prefix filter before invoking structured format validators.
fn might_be_header(buf: &[u8], types: &TypeFilter) -> bool {
    let Some(&b0) = buf.first() else {
        return false;
    };
    match b0 {
        b'%' => types.wants_family("pdf") && buf.starts_with(b"%PDF-"),
        0x89 => types.wants_family("png") && buf.starts_with(b"\x89PNG"),
        0xFF => types.wants_family("jpg") && buf.starts_with(&[0xFF, 0xD8, 0xFF]),
        b'G' => {
            types.wants_family("gif") && (buf.starts_with(b"GIF87a") || buf.starts_with(b"GIF89a"))
        }
        b'B' => types.wants_family("bmp") && buf.starts_with(b"BM"),
        b'P' => types.wants_family("zip") && buf.starts_with(b"PK\x03\x04"),
        0x37 => types.wants_family("7z") && buf.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]),
        0x1F => types.wants_family("gz") && buf.starts_with(&[0x1F, 0x8B, 0x08]),
        0x28 => types.wants_family("zst") && buf.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]),
        b'S' => types.wants_family("sqlite") && buf.starts_with(b"SQLite format 3\0"),
        0x7F => types.wants_family("elf") && buf.starts_with(b"\x7FELF"),
        b'M' => types.wants_family("pe") && buf.starts_with(b"MZ"),
        0xD0 => {
            types.wants_family("ole2")
                && buf.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1])
        }
        _ => types.wants_family("mp4") && buf.len() >= 12 && &buf[4..8] == b"ftyp",
    }
}

fn try_carve_at(data: &[u8], max_avail: u64, types: &TypeFilter) -> Option<CarvedHit> {
    if data.starts_with(b"%PDF-") && types.wants_family("pdf") {
        return validate_pdf(data, max_avail);
    }
    if data.starts_with(b"\x89PNG\r\n\x1a\n") && types.wants_family("png") {
        return validate_png(data, max_avail);
    }
    if data.starts_with(&[0xFF, 0xD8, 0xFF]) && types.wants_family("jpg") {
        return validate_jpeg(data, max_avail);
    }
    if (data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a")) && types.wants_family("gif") {
        return validate_gif(data, max_avail);
    }
    if data.starts_with(b"BM") && types.wants_family("bmp") {
        return validate_bmp(data, max_avail);
    }
    if data.len() >= 12 && &data[4..8] == b"ftyp" && types.wants_family("mp4") {
        return validate_mp4(data, max_avail);
    }
    if data.starts_with(b"PK\x03\x04") && types.wants_family("zip") {
        return validate_zip(data, max_avail);
    }
    if data.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) && types.wants_family("7z") {
        return validate_7z(data, max_avail);
    }
    if data.starts_with(&[0x1F, 0x8B, 0x08]) && types.wants_family("gz") {
        return validate_gzip(data, max_avail);
    }
    if data.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) && types.wants_family("zst") {
        return validate_zstd(data, max_avail);
    }
    if data.starts_with(b"SQLite format 3\0") && types.wants_family("sqlite") {
        return validate_sqlite(data, max_avail);
    }
    if data.starts_with(b"\x7FELF") && types.wants_family("elf") {
        return validate_elf(data, max_avail);
    }
    if data.starts_with(b"MZ") && types.wants_family("pe") {
        return validate_pe(data, max_avail);
    }
    if data.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1])
        && types.wants_family("ole2")
    {
        return validate_ole2(data, max_avail);
    }
    None
}

/// Header-length-only fallback for formats whose validated total size exceeds `PROBE_WINDOW_BYTES`.
fn try_carve_header_sized(data: &[u8], max_avail: u64, types: &TypeFilter) -> Option<CarvedHit> {
    if data.starts_with(b"SQLite format 3\0") && types.wants_family("sqlite") {
        return validate_sqlite(data, max_avail);
    }
    if data.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) && types.wants_family("7z") {
        return validate_7z(data, max_avail);
    }
    if data.starts_with(b"BM") && types.wants_family("bmp") {
        return validate_bmp(data, max_avail);
    }
    if data.starts_with(b"\x7FELF") && types.wants_family("elf") {
        return validate_elf(data, max_avail);
    }
    if data.starts_with(b"MZ") && types.wants_family("pe") {
        return validate_pe(data, max_avail);
    }
    None
}

fn validate_pdf(data: &[u8], max_avail: u64) -> Option<CarvedHit> {
    if data.len() < 16 {
        return None;
    }
    let maj = data.get(5).copied()?;
    let dot = data.get(6).copied()?;
    let min = data.get(7).copied()?;
    if !matches!(maj, b'1' | b'2') || dot != b'.' || !min.is_ascii_digit() {
        return None;
    }
    let eof_marker = b"%%EOF";
    let limit = (data.len() as u64).min(max_avail) as usize;
    let slice = &data[..limit];
    let mut pos = 8usize;
    while pos + eof_marker.len() <= slice.len() {
        if &slice[pos..pos + eof_marker.len()] == eof_marker {
            let mut end = pos + eof_marker.len();
            if slice.get(end..end + 2) == Some(b"\r\n") {
                end += 2;
            } else if matches!(slice.get(end), Some(b'\n' | b'\r')) {
                end += 1;
            }
            return Some(CarvedHit::contiguous(
                "pdf",
                "pdf",
                "application/pdf",
                end as u64,
            ));
        }
        pos += 1;
    }
    None
}

fn validate_png(data: &[u8], max_avail: u64) -> Option<CarvedHit> {
    if data.len() < 8 + 12 + 13 + 12 {
        return None;
    }
    let limit = (data.len() as u64).min(max_avail) as usize;
    let mut pos = 8usize;
    let mut first = true;
    while pos + 12 <= limit {
        let len = be32(data, pos)? as usize;
        let ctype = data.get(pos + 4..pos + 8)?;
        if !ctype.iter().all(|b| b.is_ascii_alphabetic()) {
            return None;
        }
        if first {
            if ctype != b"IHDR" || len != 13 {
                return None;
            }
            first = false;
        }
        let end = pos.checked_add(12)?.checked_add(len)?;
        if end > limit {
            return None;
        }
        if ctype == b"IEND" {
            if len != 0 {
                return None;
            }
            return Some(CarvedHit::contiguous("png", "png", "image/png", end as u64));
        }
        pos = end;
    }
    None
}

fn validate_jpeg(data: &[u8], max_avail: u64) -> Option<CarvedHit> {
    let limit = (data.len() as u64).min(max_avail) as usize;
    if limit < 4 {
        return None;
    }
    let fourth = data[3];
    if !matches!(fourth, 0xE0..=0xEF | 0xDB | 0xC0..=0xC4 | 0xDD | 0xFE) {
        return None;
    }
    let mut pos = 2usize;
    let mut saw_sos = false;
    while pos + 1 < limit {
        if data[pos] != 0xFF {
            return None;
        }
        while pos < limit && data[pos] == 0xFF {
            pos += 1;
        }
        if pos >= limit {
            return None;
        }
        let marker = data[pos];
        pos += 1;
        if marker == 0xD9 {
            if saw_sos || pos >= 4 {
                return Some(CarvedHit::contiguous(
                    "jpg",
                    "jpg",
                    "image/jpeg",
                    pos as u64,
                ));
            }
            return None;
        }
        if matches!(marker, 0x01 | 0xD0..=0xD8) {
            continue;
        }
        let seg_len = usize::from(be16(data, pos)?);
        if seg_len < 2 {
            return None;
        }
        let seg_end = pos.checked_add(seg_len)?;
        if seg_end > limit {
            return None;
        }
        pos = seg_end;
        if marker == 0xDA {
            saw_sos = true;
            // Scan entropy-coded scan stream respecting 0xFF 0x00 stuffing and RST0..RST7.
            while pos < limit {
                if data[pos] != 0xFF {
                    pos += 1;
                    continue;
                }
                let mut next = pos + 1;
                while next < limit && data[next] == 0xFF {
                    next += 1;
                }
                if next >= limit {
                    return None;
                }
                let m = data[next];
                if m == 0x00 || (0xD0..=0xD7).contains(&m) {
                    pos = next + 1;
                    continue;
                }
                if m == 0xD9 {
                    return Some(CarvedHit::contiguous(
                        "jpg",
                        "jpg",
                        "image/jpeg",
                        (next + 1) as u64,
                    ));
                }
                // Another marker (e.g. progressive JPEG next SOS/DHT).
                pos = next - 1;
                break;
            }
        }
    }
    None
}

fn validate_gif(data: &[u8], max_avail: u64) -> Option<CarvedHit> {
    let limit = (data.len() as u64).min(max_avail) as usize;
    if limit < 14 {
        return None;
    }
    let width = le16(data, 6)?;
    let height = le16(data, 8)?;
    if width == 0 || height == 0 {
        return None;
    }
    let packed = data[10];
    let mut pos = 13usize;
    if packed & 0x80 != 0 {
        let gct_len = 3usize << ((packed & 0x07) + 1);
        pos = pos.checked_add(gct_len)?;
        if pos >= limit {
            return None;
        }
    }
    let mut saw_block = false;
    while pos < limit {
        match data[pos] {
            0x3B => {
                if !saw_block {
                    return None;
                }
                return Some(CarvedHit::contiguous(
                    "gif",
                    "gif",
                    "image/gif",
                    (pos + 1) as u64,
                ));
            }
            0x21 => {
                // Extension block: introducer + label + sub-blocks.
                pos = pos.checked_add(2)?;
                pos = skip_gif_subblocks(data, pos, limit)?;
                saw_block = true;
            }
            0x2C => {
                // Image descriptor: 10 bytes + optional LCT + LZW min code size + sub-blocks.
                if pos + 10 > limit {
                    return None;
                }
                let img_packed = data[pos + 9];
                pos += 10;
                if img_packed & 0x80 != 0 {
                    let lct_len = 3usize << ((img_packed & 0x07) + 1);
                    pos = pos.checked_add(lct_len)?;
                }
                if pos >= limit {
                    return None;
                }
                pos += 1; // LZW minimum code size.
                pos = skip_gif_subblocks(data, pos, limit)?;
                saw_block = true;
            }
            _ => return None,
        }
    }
    None
}

fn skip_gif_subblocks(data: &[u8], mut pos: usize, limit: usize) -> Option<usize> {
    loop {
        if pos >= limit {
            return None;
        }
        let len = usize::from(data[pos]);
        pos += 1;
        if len == 0 {
            return Some(pos);
        }
        pos = pos.checked_add(len)?;
        if pos > limit {
            return None;
        }
    }
}

fn validate_bmp(data: &[u8], max_avail: u64) -> Option<CarvedHit> {
    if data.len() < 26 {
        return None;
    }
    let file_size = u64::from(le32(data, 2)?);
    let reserved1 = le16(data, 6)?;
    let reserved2 = le16(data, 8)?;
    let pixel_offset = u64::from(le32(data, 10)?);
    let dib_size = le32(data, 14)?;
    if reserved1 != 0 || reserved2 != 0 {
        return None;
    }
    if !matches!(dib_size, 12 | 40 | 52 | 56 | 64 | 108 | 124) {
        return None;
    }
    if file_size < 26 || pixel_offset < 14 + u64::from(dib_size) || pixel_offset > file_size {
        return None;
    }
    if file_size > max_avail {
        return None;
    }
    Some(CarvedHit::contiguous("bmp", "bmp", "image/bmp", file_size))
}

fn validate_mp4(data: &[u8], max_avail: u64) -> Option<CarvedHit> {
    const BRANDS: &[&[u8; 4]] = &[
        b"isom", b"iso2", b"mp41", b"mp42", b"avc1", b"qt  ", b"M4V ", b"M4A ", b"f4v ", b"3gp4",
        b"3gp5", b"heic", b"mif1", b"MSNV", b"dash",
    ];
    let limit = (data.len() as u64).min(max_avail);
    if limit < 16 {
        return None;
    }
    let ftyp_size = u64::from(be32(data, 0)?);
    if !(16..=4096).contains(&ftyp_size) || ftyp_size > limit {
        return None;
    }
    let brand: &[u8; 4] = data.get(8..12)?.try_into().ok()?;
    if !BRANDS.contains(&brand) {
        return None;
    }
    let is_qt = brand == b"qt  ";
    let mut pos = ftyp_size;
    let mut saw_payload = false;
    let mut box_count = 1usize;
    while pos + 8 <= limit {
        let p = pos as usize;
        let sz32 = u64::from(be32(data, p)?);
        let btype = data.get(p + 4..p + 8)?;
        if !btype.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
            break;
        }
        let known = matches!(
            btype,
            b"moov"
                | b"mdat"
                | b"free"
                | b"wide"
                | b"skip"
                | b"meta"
                | b"uuid"
                | b"moof"
                | b"mfra"
                | b"pdin"
                | b"sidx"
        );
        if !known {
            break;
        }
        let box_len = if sz32 == 1 {
            if pos + 16 > limit {
                break;
            }
            be64(data, p + 8)?
        } else if sz32 == 0 {
            if saw_payload {
                pos = limit;
            }
            break;
        } else {
            sz32
        };
        if box_len < 8 || pos.checked_add(box_len).is_none_or(|end| end > limit) {
            break;
        }
        if btype == b"moov" || btype == b"mdat" {
            saw_payload = true;
        }
        pos += box_len;
        box_count += 1;
    }
    if !saw_payload || box_count < 2 {
        return None;
    }
    Some(CarvedHit::contiguous(
        "mp4",
        if is_qt { "mov" } else { "mp4" },
        if is_qt {
            "video/quicktime"
        } else {
            "video/mp4"
        },
        pos,
    ))
}

fn validate_zip(data: &[u8], max_avail: u64) -> Option<CarvedHit> {
    let limit = (data.len() as u64).min(max_avail) as usize;
    if limit < 22 {
        return None;
    }
    let version = le16(data, 4)?;
    if version == 0 || version > 100 {
        return None;
    }
    let mut pos = 0usize;
    let mut saw_docx = false;
    let mut saw_xlsx = false;
    let mut saw_pptx = false;
    let mut local_count = 0usize;
    let mut used_descriptor = false;

    while pos + 30 <= limit && &data[pos..pos + 4] == b"PK\x03\x04" {
        let flags = le16(data, pos + 6)?;
        let comp_size = u64::from(le32(data, pos + 18)?);
        let name_len = usize::from(le16(data, pos + 26)?);
        let extra_len = usize::from(le16(data, pos + 28)?);
        if name_len > 4096 {
            return None;
        }
        let name_start = pos + 30;
        let name_end = name_start.checked_add(name_len)?;
        let hdr_end = name_end.checked_add(extra_len)?;
        if hdr_end > limit {
            return None;
        }
        if let Ok(name) = std::str::from_utf8(&data[name_start..name_end]) {
            if name == "word/document.xml" {
                saw_docx = true;
            } else if name == "xl/workbook.xml" {
                saw_xlsx = true;
            } else if name == "ppt/presentation.xml" {
                saw_pptx = true;
            }
        }
        local_count += 1;
        if flags & 0x08 != 0 && comp_size == 0 {
            used_descriptor = true;
            break;
        }
        let next = (hdr_end as u64).checked_add(comp_size)?;
        if next > limit as u64 {
            return None;
        }
        pos = next as usize;
    }
    if local_count == 0 {
        return None;
    }

    let eocd_pos = if used_descriptor {
        find_subslice(&data[pos..limit], b"PK\x05\x06").map(|rel| pos + rel)?
    } else {
        // Walk central directory records.
        let cd_start = pos;
        let mut cd_count = 0usize;
        while pos + 46 <= limit && &data[pos..pos + 4] == b"PK\x01\x02" {
            let name_len = usize::from(le16(data, pos + 28)?);
            let extra_len = usize::from(le16(data, pos + 30)?);
            let comment_len = usize::from(le16(data, pos + 32)?);
            let name_start = pos + 46;
            let name_end = name_start.checked_add(name_len)?;
            let next = name_end.checked_add(extra_len)?.checked_add(comment_len)?;
            if next > limit {
                return None;
            }
            if let Ok(name) = std::str::from_utf8(&data[name_start..name_end]) {
                if name == "word/document.xml" {
                    saw_docx = true;
                } else if name == "xl/workbook.xml" {
                    saw_xlsx = true;
                } else if name == "ppt/presentation.xml" {
                    saw_pptx = true;
                }
            }
            cd_count += 1;
            pos = next;
        }
        if cd_count == 0 || pos + 22 > limit || &data[pos..pos + 4] != b"PK\x05\x06" {
            return None;
        }
        let eocd_cd_off = u64::from(le32(data, pos + 16)?);
        if eocd_cd_off != cd_start as u64 {
            return None;
        }
        pos
    };

    if eocd_pos + 22 > limit {
        return None;
    }
    let comment_len = usize::from(le16(data, eocd_pos + 20)?);
    let end = eocd_pos.checked_add(22)?.checked_add(comment_len)?;
    if end > limit {
        return None;
    }
    let (file_type, extension, mime) = if saw_docx {
        (
            "docx",
            "docx",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        )
    } else if saw_xlsx {
        (
            "xlsx",
            "xlsx",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )
    } else if saw_pptx {
        (
            "pptx",
            "pptx",
            "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        )
    } else {
        ("zip", "zip", "application/zip")
    };
    Some(CarvedHit::contiguous(
        file_type, extension, mime, end as u64,
    ))
}

fn validate_7z(data: &[u8], max_avail: u64) -> Option<CarvedHit> {
    if data.len() < 32 {
        return None;
    }
    if data[6] != 0 {
        return None;
    }
    let stored_start_crc = le32(data, 8)?;
    if crc32_ieee(&data[12..32]) != stored_start_crc {
        return None;
    }
    let next_off = le64(data, 12)?;
    let next_size = le64(data, 20)?;
    if next_size == 0 {
        return None;
    }
    let total = 32u64.checked_add(next_off)?.checked_add(next_size)?;
    if total > max_avail {
        return None;
    }
    Some(CarvedHit::contiguous(
        "7z",
        "7z",
        "application/x-7z-compressed",
        total,
    ))
}

fn validate_gzip(data: &[u8], max_avail: u64) -> Option<CarvedHit> {
    let limit = (data.len() as u64).min(max_avail) as usize;
    if limit < 18 {
        return None;
    }
    let flags = data[3];
    if flags & 0xE0 != 0 {
        return None;
    }
    let mut pos = 10usize;
    if flags & 0x04 != 0 {
        let xlen = usize::from(le16(data, pos)?);
        pos = pos.checked_add(2)?.checked_add(xlen)?;
    }
    if flags & 0x08 != 0 {
        while pos < limit && data[pos] != 0 {
            pos += 1;
        }
        pos = pos.checked_add(1)?;
    }
    if flags & 0x10 != 0 {
        while pos < limit && data[pos] != 0 {
            pos += 1;
        }
        pos = pos.checked_add(1)?;
    }
    if flags & 0x02 != 0 {
        pos = pos.checked_add(2)?;
    }
    if pos + 8 > limit {
        return None;
    }
    let deflate_slice = &data[pos..limit];
    let mut decoder = DeflateDecoder::new(deflate_slice);
    let mut crc = Crc32::new();
    let mut isize_total = 0u64;
    let mut tmp = [0u8; 8192];
    loop {
        match decoder.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                crc.update(&tmp[..n]);
                isize_total = isize_total.saturating_add(n as u64);
                if isize_total > max_avail.saturating_mul(8).max(64 * 1024 * 1024) {
                    return None;
                }
            }
            Err(_) => return None,
        }
    }
    let consumed = usize::try_from(decoder.total_in()).ok()?;
    let trailer_pos = pos.checked_add(consumed)?;
    let end = trailer_pos.checked_add(8)?;
    if end > limit {
        return None;
    }
    let stored_crc = le32(data, trailer_pos)?;
    let stored_isize = le32(data, trailer_pos + 4)?;
    if crc.finalize() != stored_crc || (isize_total as u32) != stored_isize {
        return None;
    }
    Some(CarvedHit::contiguous(
        "gz",
        "gz",
        "application/gzip",
        end as u64,
    ))
}

fn validate_zstd(data: &[u8], max_avail: u64) -> Option<CarvedHit> {
    let limit = (data.len() as u64).min(max_avail) as usize;
    let mut pos = 0usize;
    let mut frames = 0usize;
    while pos + 4 <= limit && data[pos..pos + 4] == [0x28, 0xB5, 0x2F, 0xFD] {
        pos += 4;
        if pos >= limit {
            return None;
        }
        let fhd = data[pos];
        pos += 1;
        let fcs_flag = fhd >> 6;
        let single_segment = (fhd >> 5) & 1 != 0;
        let reserved = (fhd >> 3) & 1;
        let content_csum = (fhd >> 2) & 1 != 0;
        let dict_flag = fhd & 3;
        if reserved != 0 {
            return None;
        }
        if !single_segment {
            pos = pos.checked_add(1)?; // Window descriptor
        }
        let dict_bytes = match dict_flag {
            0 => 0,
            1 => 1,
            2 => 2,
            3 => 4,
            _ => unreachable!(),
        };
        let fcs_bytes = match fcs_flag {
            0 => usize::from(single_segment),
            1 => 2,
            2 => 4,
            3 => 8,
            _ => unreachable!(),
        };
        pos = pos.checked_add(dict_bytes)?.checked_add(fcs_bytes)?;
        if pos > limit {
            return None;
        }
        loop {
            if pos + 3 > limit {
                return None;
            }
            let h = u32::from(data[pos])
                | (u32::from(data[pos + 1]) << 8)
                | (u32::from(data[pos + 2]) << 16);
            pos += 3;
            let last_block = h & 1 != 0;
            let block_type = (h >> 1) & 3;
            let block_size = (h >> 3) as usize;
            let body = match block_type {
                0 | 2 => block_size, // Raw or Compressed
                1 => 1,              // RLE
                _ => return None,    // Reserved
            };
            pos = pos.checked_add(body)?;
            if pos > limit {
                return None;
            }
            if last_block {
                break;
            }
        }
        if content_csum {
            pos = pos.checked_add(4)?;
            if pos > limit {
                return None;
            }
        }
        frames += 1;
    }
    if frames == 0 {
        return None;
    }
    Some(CarvedHit::contiguous(
        "zst",
        "zst",
        "application/zstd",
        pos as u64,
    ))
}

fn validate_sqlite(data: &[u8], max_avail: u64) -> Option<CarvedHit> {
    if data.len() < 100 {
        return None;
    }
    let raw_page_size = be16(data, 16)?;
    let page_size: u64 = if raw_page_size == 1 {
        65536
    } else if (512..=32768).contains(&raw_page_size) && raw_page_size.is_power_of_two() {
        u64::from(raw_page_size)
    } else {
        return None;
    };
    let write_ver = data[18];
    let read_ver = data[19];
    if !matches!(write_ver, 1 | 2) || !matches!(read_ver, 1 | 2) {
        return None;
    }
    if !data[72..92].iter().all(|&b| b == 0) {
        return None;
    }
    let page_count = u64::from(be32(data, 28)?);
    if page_count == 0 {
        return None;
    }
    let total = page_size.checked_mul(page_count)?;
    if total > max_avail {
        return None;
    }
    Some(CarvedHit::contiguous(
        "sqlite",
        "sqlite",
        "application/x-sqlite3",
        total,
    ))
}

fn validate_elf(data: &[u8], max_avail: u64) -> Option<CarvedHit> {
    if data.len() < 64 {
        return None;
    }
    let class = data[4];
    let endian = data[5];
    let ident_ver = data[6];
    if ident_ver != 1 || !matches!(class, 1 | 2) || !matches!(endian, 1 | 2) {
        return None;
    }
    let le = endian == 1;
    let r16 = |off: usize| -> Option<u16> {
        let s: [u8; 2] = data.get(off..off + 2)?.try_into().ok()?;
        Some(if le {
            u16::from_le_bytes(s)
        } else {
            u16::from_be_bytes(s)
        })
    };
    let r32 = |off: usize| -> Option<u32> {
        let s: [u8; 4] = data.get(off..off + 4)?.try_into().ok()?;
        Some(if le {
            u32::from_le_bytes(s)
        } else {
            u32::from_be_bytes(s)
        })
    };
    let r64 = |off: usize| -> Option<u64> {
        let s: [u8; 8] = data.get(off..off + 8)?.try_into().ok()?;
        Some(if le {
            u64::from_le_bytes(s)
        } else {
            u64::from_be_bytes(s)
        })
    };
    let (hdr_len, e_phoff, e_shoff, e_phentsize, e_phnum, e_shentsize, e_shnum) = if class == 1 {
        (
            52u64,
            u64::from(r32(28)?),
            u64::from(r32(32)?),
            u64::from(r16(42)?),
            u64::from(r16(44)?),
            u64::from(r16(46)?),
            u64::from(r16(48)?),
        )
    } else {
        (
            64u64,
            r64(32)?,
            r64(40)?,
            u64::from(r16(54)?),
            u64::from(r16(56)?),
            u64::from(r16(58)?),
            u64::from(r16(60)?),
        )
    };
    if e_phnum > 512 || e_shnum > 4096 {
        return None;
    }
    let mut max_end = hdr_len;
    if e_shoff > 0 && e_shnum > 0 {
        if e_shentsize < if class == 1 { 40 } else { 64 } {
            return None;
        }
        let sh_end = e_shoff.checked_add(e_shnum.checked_mul(e_shentsize)?)?;
        max_end = max_end.max(sh_end);
    }
    if e_phoff > 0 && e_phnum > 0 {
        let min_ph = if class == 1 { 32 } else { 56 };
        if e_phentsize < min_ph {
            return None;
        }
        let ph_table_end = e_phoff.checked_add(e_phnum.checked_mul(e_phentsize)?)?;
        max_end = max_end.max(ph_table_end);
        for idx in 0..e_phnum {
            let off = usize::try_from(e_phoff.checked_add(idx.checked_mul(e_phentsize)?)?).ok()?;
            if off + (min_ph as usize) > data.len() {
                break;
            }
            let (p_offset, p_filesz) = if class == 1 {
                (u64::from(r32(off + 4)?), u64::from(r32(off + 16)?))
            } else {
                (r64(off + 8)?, r64(off + 32)?)
            };
            if p_filesz > 0 {
                let seg_end = p_offset.checked_add(p_filesz)?;
                max_end = max_end.max(seg_end);
            }
        }
    }
    if max_end <= hdr_len || max_end > max_avail {
        return None;
    }
    Some(CarvedHit::contiguous(
        "elf",
        "elf",
        "application/x-elf",
        max_end,
    ))
}

fn validate_pe(data: &[u8], max_avail: u64) -> Option<CarvedHit> {
    if data.len() < 0x40 {
        return None;
    }
    let e_lfanew = usize::try_from(le32(data, 0x3C)?).ok()?;
    if !(0x40..=4096).contains(&e_lfanew) {
        return None;
    }
    if data.get(e_lfanew..e_lfanew + 4)? != b"PE\0\0" {
        return None;
    }
    let coff = e_lfanew + 4;
    if coff + 20 > data.len() {
        return None;
    }
    let num_sections = usize::from(le16(data, coff + 2)?);
    let opt_hdr_size = usize::from(le16(data, coff + 16)?);
    if num_sections == 0 || num_sections > 96 {
        return None;
    }
    let sec_table = coff.checked_add(20)?.checked_add(opt_hdr_size)?;
    let sec_table_end = sec_table.checked_add(num_sections.checked_mul(40)?)?;
    if sec_table_end > data.len() {
        return None;
    }
    let mut max_end = sec_table_end as u64;
    if opt_hdr_size >= 64
        && let Some(size_of_headers) = le32(data, coff + 20 + 60)
    {
        max_end = max_end.max(u64::from(size_of_headers));
    }
    for i in 0..num_sections {
        let s = sec_table + i * 40;
        let raw_size = u64::from(le32(data, s + 16)?);
        let raw_ptr = u64::from(le32(data, s + 20)?);
        if raw_size > 0 {
            let end = raw_ptr.checked_add(raw_size)?;
            max_end = max_end.max(end);
        }
    }
    if max_end > max_avail {
        return None;
    }
    Some(CarvedHit::contiguous(
        "pe",
        "exe",
        "application/x-dosexec",
        max_end,
    ))
}

fn validate_ole2(data: &[u8], max_avail: u64) -> Option<CarvedHit> {
    if data.len() < 512 {
        return None;
    }
    if data.get(28..30)? != [0xFE, 0xFF] {
        return None;
    }
    let sector_shift = le16(data, 30)?;
    let sector_size = match sector_shift {
        9 => 512u64,
        12 => 4096u64,
        _ => return None,
    };
    if le16(data, 32)? != 6 {
        return None;
    }
    let num_fat_sectors = le32(data, 44)?;
    let first_dir_sector = le32(data, 48)?;
    let first_minifat = le32(data, 60)?;
    let first_difat = le32(data, 68)?;
    let num_difat = le32(data, 72)?;
    if num_fat_sectors == 0 || num_fat_sectors > 100_000 {
        return None;
    }
    let free_sec = 0xFFFF_FFFFu32;
    let mut max_sec = 0u32;
    let mut fat_sectors = Vec::new();
    for i in 0..109usize {
        let s = le32(data, 76 + i * 4)?;
        if s < 0xFFFF_FFFC {
            max_sec = max_sec.max(s);
            fat_sectors.push(s);
        }
    }
    if first_dir_sector < 0xFFFF_FFFC {
        max_sec = max_sec.max(first_dir_sector);
    }
    if first_minifat < 0xFFFF_FFFC {
        max_sec = max_sec.max(first_minifat);
    }
    let mut difat_cur = first_difat;
    let mut difat_seen = 0u32;
    while difat_cur < 0xFFFF_FFFC && difat_seen < num_difat && difat_seen < 1024 {
        max_sec = max_sec.max(difat_cur);
        let off = usize::try_from((u64::from(difat_cur) + 1).checked_mul(sector_size)?).ok()?;
        let sec_len = sector_size as usize;
        if off + sec_len > data.len() {
            break;
        }
        let entries = sec_len / 4 - 1;
        for i in 0..entries {
            let s = le32(data, off + i * 4)?;
            if s < 0xFFFF_FFFC {
                max_sec = max_sec.max(s);
                fat_sectors.push(s);
            }
        }
        difat_cur = le32(data, off + entries * 4)?;
        difat_seen += 1;
    }
    for (fat_idx, &fs_idx) in fat_sectors.iter().enumerate() {
        let off = usize::try_from((u64::from(fs_idx) + 1).checked_mul(sector_size)?).ok()?;
        let sec_len = sector_size as usize;
        if off + sec_len > data.len() {
            break;
        }
        for i in 0..(sec_len / 4) {
            let entry = le32(data, off + i * 4)?;
            if entry != free_sec {
                let sec_no = u32::try_from(fat_idx * (sec_len / 4) + i).ok()?;
                max_sec = max_sec.max(sec_no);
                if entry < 0xFFFF_FFFC {
                    max_sec = max_sec.max(entry);
                }
            }
        }
    }
    let total = (u64::from(max_sec) + 2).checked_mul(sector_size)?;
    if total > max_avail {
        return None;
    }
    let mut is_hwp = false;
    if first_dir_sector < 0xFFFF_FFFC
        && let Ok(dir_off) = usize::try_from((u64::from(first_dir_sector) + 1) * sector_size)
        && dir_off + (sector_size as usize) <= data.len()
    {
        let dir_bytes = &data[dir_off..dir_off + sector_size as usize];
        let hwp_marker = "FileHeader"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        is_hwp = find_subslice(dir_bytes, &hwp_marker).is_some();
    }
    Some(CarvedHit::contiguous(
        if is_hwp { "hwp" } else { "ole2" },
        if is_hwp { "hwp" } else { "ole2" },
        if is_hwp {
            "application/x-hwp"
        } else {
            "application/x-ole-storage"
        },
        total,
    ))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let first = needle[0];
    let limit = haystack.len() - needle.len();
    for i in 0..=limit {
        if haystack[i] == first && &haystack[i..i + needle.len()] == needle {
            return Some(i);
        }
    }
    None
}

fn le16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(*b.get(at..)?.first_chunk()?))
}
fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*b.get(at..)?.first_chunk()?))
}
fn le64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(*b.get(at..)?.first_chunk()?))
}
fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(*b.get(at..)?.first_chunk()?))
}
fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(*b.get(at..)?.first_chunk()?))
}
fn be64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_be_bytes(*b.get(at..)?.first_chunk()?))
}

struct Crc32(u32);

impl Crc32 {
    fn new() -> Self {
        Self(0xFFFF_FFFF)
    }

    fn update(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 ^= u32::from(b);
            for _ in 0..8 {
                let mask = 0u32.wrapping_sub(self.0 & 1);
                self.0 = (self.0 >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
    }

    fn finalize(self) -> u32 {
        !self.0
    }
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut c = Crc32::new();
    c.update(bytes);
    c.finalize()
}

// ---- Fragmented file carving (`--fragmented`) ----

fn might_be_fragmented_header(buf: &[u8], types: &TypeFilter) -> bool {
    (buf.starts_with(b"\x89PNG\r\n\x1a\n") && types.wants_family("png"))
        || (buf.starts_with(&[0xFF, 0xD8, 0xFF]) && types.wants_family("jpg"))
        || (buf.starts_with(b"SQLite format 3\0") && types.wants_family("sqlite"))
}

fn try_carve_fragmented(
    data: &[u8],
    abs_off: u64,
    max_avail: u64,
    types: &TypeFilter,
) -> Option<CarvedHit> {
    if data.starts_with(b"\x89PNG\r\n\x1a\n") && types.wants_family("png") {
        return carve_png_fragmented(data, abs_off, max_avail);
    }
    if data.starts_with(&[0xFF, 0xD8, 0xFF]) && types.wants_family("jpg") {
        return carve_jpeg_fragmented(data, abs_off, max_avail);
    }
    if data.starts_with(b"SQLite format 3\0") && types.wants_family("sqlite") {
        return carve_sqlite_fragmented(data, abs_off, max_avail);
    }
    None
}

fn coalesce_fragments(raw: &[(usize, usize)], abs_off: u64) -> Vec<(u64, u64)> {
    let mut out: Vec<(u64, u64)> = Vec::new();
    for &(rel, len) in raw {
        if len == 0 {
            continue;
        }
        let off = abs_off.saturating_add(rel as u64);
        let l = len as u64;
        if let Some(last) = out.last_mut()
            && last.0.saturating_add(last.1) == off
        {
            last.1 = last.1.saturating_add(l);
        } else {
            out.push((off, l));
        }
    }
    out
}

/// Produce sorted unique candidate offsets aligned to `align` relative to `0` and `abs_off`.
fn aligned_offsets_in(
    start: usize,
    end: usize,
    abs_off: u64,
    align: usize,
    max_candidates: usize,
) -> Vec<usize> {
    let mut out = Vec::new();
    if start >= end || align == 0 {
        return out;
    }
    let a = align as u64;
    let first_rel = start.div_ceil(align) * align;
    let first_abs = {
        let g_start = abs_off.saturating_add(start as u64);
        let g_aligned = g_start.div_ceil(a).saturating_mul(a);
        g_aligned.saturating_sub(abs_off) as usize
    };
    let mut push_aligned = |base: usize| {
        let mut p = base;
        while p < end && out.len() < max_candidates {
            out.push(p);
            match p.checked_add(align) {
                Some(next) => p = next,
                None => break,
            }
        }
    };
    push_aligned(first_rel);
    if first_abs != first_rel {
        push_aligned(first_abs);
    }
    out.sort_unstable();
    out.dedup();
    out
}

fn is_known_png_chunk(t: &[u8]) -> bool {
    matches!(
        t,
        b"IHDR"
            | b"PLTE"
            | b"IDAT"
            | b"IEND"
            | b"tRNS"
            | b"cHRM"
            | b"gAMA"
            | b"iCCP"
            | b"sBIT"
            | b"sRGB"
            | b"tEXt"
            | b"zTXt"
            | b"iTXt"
            | b"bKGD"
            | b"hIST"
            | b"pHYs"
            | b"sPLT"
            | b"tIME"
            | b"eXIf"
            | b"acTL"
            | b"fcTL"
            | b"fdAT"
            | b"pCAL"
            | b"sCAL"
            | b"oFFs"
            | b"sTER"
            | b"vpAg"
    )
}

fn png_chunk_valid_at(data: &[u8], pos: usize, limit: usize) -> Option<(&[u8], usize, usize)> {
    if pos.checked_add(12)? > limit {
        return None;
    }
    let len = be32(data, pos)? as usize;
    let ctype = data.get(pos + 4..pos + 8)?;
    if !is_known_png_chunk(ctype) {
        return None;
    }
    if ctype == b"IEND" && len != 0 {
        return None;
    }
    let end = pos.checked_add(12)?.checked_add(len)?;
    if end > limit {
        return None;
    }
    let payload = data.get(pos + 8..pos + 8 + len)?;
    let stored = be32(data, pos + 8 + len)?;
    let mut crc = Crc32::new();
    crc.update(ctype);
    crc.update(payload);
    if crc.finalize() != stored {
        return None;
    }
    Some((ctype, len, end))
}

fn is_valid_png_chunk_or_iend(data: &[u8], pos: usize, limit: usize) -> bool {
    png_chunk_valid_at(data, pos, limit).is_some()
}

fn find_next_png_chunk(
    data: &[u8],
    search_start: usize,
    limit: usize,
    abs_off: u64,
) -> Option<usize> {
    let search_end = limit.min(search_start.saturating_add(FRAG_SEARCH_WINDOW));
    for align in [4096usize, 512] {
        for cand in aligned_offsets_in(search_start, search_end, abs_off, align, 8192) {
            if let Some((ctype, _len, _end)) = png_chunk_valid_at(data, cand, limit)
                && ctype != b"IHDR"
            {
                return Some(cand);
            }
        }
    }
    None
}

fn bridge_mid_png_chunk(
    data: &[u8],
    chunk_pos: usize,
    limit: usize,
    abs_off: u64,
) -> Option<Vec<(usize, usize)>> {
    if chunk_pos.checked_add(12)? > limit {
        return None;
    }
    let chunk_len = be32(data, chunk_pos)? as usize;
    let ctype = data.get(chunk_pos + 4..chunk_pos + 8)?;
    if chunk_len == 0 || chunk_len > FRAG_SEARCH_WINDOW || !is_known_png_chunk(ctype) {
        return None;
    }
    let data_start = chunk_pos + 8;
    let chunk_total_end = chunk_pos.checked_add(12)?.checked_add(chunk_len)?;
    let max_cut = chunk_total_end.min(limit);

    // 2-fragment mid-chunk bridge: try aligned cut boundaries (4096 then 512).
    for align in [4096usize, 512] {
        let cuts = aligned_offsets_in(data_start + 1, max_cut, abs_off, align, 256);
        for cut in cuts {
            let have_data_end = cut.min(data_start + chunk_len);
            let mut base_crc = Crc32::new();
            base_crc.update(ctype);
            base_crc.update(&data[data_start..have_data_end]);
            let rem_total = chunk_total_end - cut;
            let rem_data = (data_start + chunk_len).saturating_sub(cut);
            let search_end = limit
                .saturating_sub(rem_total)
                .saturating_add(1)
                .min(cut.saturating_add(FRAG_SEARCH_WINDOW));
            let cands = aligned_offsets_in(cut + 1, search_end, abs_off, align, 4096);
            for cand in cands {
                if cand + rem_total > limit {
                    break;
                }
                let stored = be32(data, cand + rem_data)?;
                let mut c = Crc32(base_crc.0);
                c.update(&data[cand..cand + rem_data]);
                if c.finalize() != stored {
                    continue;
                }
                let after = cand + rem_total;
                let next_ok = after == limit
                    || is_valid_png_chunk_or_iend(data, after, limit)
                    || (after.saturating_add(12) <= limit
                        && data
                            .get(after + 4..after + 8)
                            .is_some_and(is_known_png_chunk)
                        && be32(data, after).is_some_and(|l| l as usize <= FRAG_SEARCH_WINDOW));
                if next_ok {
                    return Some(vec![(cut, cand)]);
                }
            }
        }
    }

    // 3-fragment single-chunk bridge: anchor on the next CRC32-verified IEND chunk.
    const IEND_SIG: &[u8] = b"\x00\x00\x00\x00IEND\xAE\x42\x60\x82";
    let search_end = limit.min(chunk_pos.saturating_add(FRAG_SEARCH_WINDOW));
    let iend_rel = find_subslice(&data[data_start..search_end], IEND_SIG)?;
    let iend_off = data_start + iend_rel;
    for align in [4096usize, 512] {
        let cut1_list = aligned_offsets_in(data_start + 1, max_cut, abs_off, align, 64);
        let Some(&cut1) = cut1_list.first() else {
            continue;
        };
        if iend_off <= cut1 {
            continue;
        }
        let rem_total = chunk_total_end.checked_sub(cut1)?;
        if rem_total <= align {
            continue;
        }
        // Tail segment begins at an aligned boundary before IEND.
        let tail_starts = aligned_offsets_in(cut1 + 1, iend_off, abs_off, align, 64);
        let Some(&frag2_start) = tail_starts.last() else {
            continue;
        };
        let tail_len = iend_off - frag2_start;
        if tail_len == 0 || tail_len >= rem_total {
            continue;
        }
        let mid_len = rem_total - tail_len;
        if mid_len > 4 * 4096 || !mid_len.is_multiple_of(align) {
            continue;
        }
        let mut base_crc = Crc32::new();
        base_crc.update(ctype);
        base_crc.update(&data[data_start..cut1]);
        let tail_data_len = tail_len.saturating_sub(4);
        let stored = be32(data, frag2_start + tail_data_len)?;
        let mids = aligned_offsets_in(
            cut1 + 1,
            frag2_start.saturating_sub(mid_len).saturating_add(1),
            abs_off,
            align,
            2048,
        );
        for mid in mids {
            if mid + mid_len > frag2_start {
                break;
            }
            let mut c = Crc32(base_crc.0);
            c.update(&data[mid..mid + mid_len]);
            c.update(&data[frag2_start..frag2_start + tail_data_len]);
            if c.finalize() == stored {
                return Some(vec![(cut1, mid), (mid + mid_len, frag2_start)]);
            }
        }
    }
    None
}

fn carve_png_fragmented(data: &[u8], abs_off: u64, max_avail: u64) -> Option<CarvedHit> {
    let limit = (data.len() as u64).min(max_avail) as usize;
    if limit < 8 + 12 + 13 + 12 {
        return None;
    }
    // Require CRC32-verified IHDR first to suppress false positives.
    let (first_type, first_len, ihdr_end) = png_chunk_valid_at(data, 8, limit)?;
    if first_type != b"IHDR" || first_len != 13 {
        return None;
    }
    let mut raw_frags: Vec<(usize, usize)> = Vec::new();
    let mut frag_start = 0usize;
    let mut pos = ihdr_end;
    let mut last_valid_end = ihdr_end;

    loop {
        if raw_frags.len() >= MAX_FRAGMENTS {
            return None;
        }
        if let Some((ctype, len, end)) = png_chunk_valid_at(data, pos, limit) {
            last_valid_end = end;
            pos = end;
            if ctype == b"IEND" && len == 0 {
                raw_frags.push((frag_start, end - frag_start));
                break;
            }
            continue;
        }
        // Strategy A: mid-chunk cluster bridge first when current header looks like a known chunk
        // whose length exceeds the current contiguous fragment.
        if let Some(bridges) = bridge_mid_png_chunk(data, pos, limit, abs_off) {
            let chunk_len = be32(data, pos)? as usize;
            let chunk_total_end = pos.checked_add(12)?.checked_add(chunk_len)?;
            let mut cur_start = frag_start;
            let mut consumed = 0usize;
            let mut next_pos = pos;
            for (cut, cand) in bridges {
                raw_frags.push((cur_start, cut - cur_start));
                consumed += cut - pos.max(cur_start);
                cur_start = cand;
                next_pos = cand;
            }
            let remaining = chunk_total_end.saturating_sub(pos + consumed);
            let chunk_tail_end = next_pos.checked_add(remaining)?;
            if chunk_tail_end > limit {
                return None;
            }
            frag_start = cur_start;
            last_valid_end = chunk_tail_end;
            pos = chunk_tail_end;
            continue;
        }
        // Strategy B: chunk-boundary gap bridge scanning for next CRC32-verified chunk.
        if let Some(cand) = find_next_png_chunk(data, last_valid_end + 1, limit, abs_off) {
            if last_valid_end > frag_start {
                raw_frags.push((frag_start, last_valid_end - frag_start));
            }
            frag_start = cand;
            pos = cand;
            last_valid_end = cand;
            continue;
        }
        return None;
    }

    let frags = coalesce_fragments(&raw_frags, abs_off);
    if frags.len() < 2 {
        return None;
    }
    let total: u64 = frags.iter().map(|&(_, l)| l).sum();
    if total == 0 || total > max_avail {
        return None;
    }
    Some(CarvedHit {
        file_type: "png",
        extension: "png",
        mime: "image/png",
        size: total,
        fragments: frags,
    })
}

fn is_valid_sqlite_btree_header(
    page: &[u8],
    hdr_off: usize,
    page_size: usize,
    page_count: u32,
) -> bool {
    let Some(&ptype) = page.get(hdr_off) else {
        return false;
    };
    let hdr_len = match ptype {
        0x02 | 0x05 => 12usize,
        0x0A | 0x0D => 8usize,
        _ => return false,
    };
    if hdr_off + hdr_len > page_size || page.len() < page_size {
        return false;
    }
    let Some(first_freeblock) = be16(page, hdr_off + 1).map(usize::from) else {
        return false;
    };
    let Some(cell_count) = be16(page, hdr_off + 3).map(usize::from) else {
        return false;
    };
    let Some(raw_content_start) = be16(page, hdr_off + 5).map(usize::from) else {
        return false;
    };
    let content_start = if raw_content_start == 0 {
        65536
    } else {
        raw_content_start
    };
    let frag_bytes = page[hdr_off + 7];
    if frag_bytes > 60 {
        return false;
    }
    let ptrs_end = hdr_off + hdr_len + cell_count.saturating_mul(2);
    if content_start > page_size || ptrs_end > content_start {
        return false;
    }
    if first_freeblock != 0
        && (first_freeblock < hdr_off + hdr_len || first_freeblock + 4 > page_size)
    {
        return false;
    }
    if hdr_len == 12 {
        let Some(right_ptr) = be32(page, hdr_off + 8) else {
            return false;
        };
        if right_ptr == 0 || right_ptr > page_count {
            return false;
        }
    }
    for c in 0..cell_count {
        let Some(cell_off) = be16(page, hdr_off + hdr_len + c * 2).map(usize::from) else {
            return false;
        };
        if cell_off < content_start || cell_off >= page_size {
            return false;
        }
    }
    // Reject degenerate filler pages with zero cells and non-zero garbage in header gap.
    !(cell_count == 0
        && content_start == page_size
        && !page[hdr_off + hdr_len..page_size.min(hdr_off + hdr_len + 64)]
            .iter()
            .all(|&b| b == 0))
}

fn is_valid_sqlite_freelist_trunk(
    page: &[u8],
    page_size: usize,
    page_count: u32,
) -> Option<Vec<u32>> {
    if page.len() < page_size || page_size < 8 {
        return None;
    }
    let next_trunk = be32(page, 0)?;
    let leaf_count = be32(page, 4)? as usize;
    let max_leaves = (page_size - 8) / 4;
    if next_trunk > page_count || leaf_count > max_leaves {
        return None;
    }
    let mut leaves = Vec::with_capacity(leaf_count);
    for i in 0..leaf_count {
        let pno = be32(page, 8 + i * 4)?;
        if pno == 0 || pno > page_count {
            return None;
        }
        leaves.push(pno);
    }
    Some(leaves)
}

fn is_valid_sqlite_cont_page(
    page: &[u8],
    page_size: usize,
    page_count: u32,
    is_freelist_trunk: bool,
    is_freelist_leaf: bool,
    strict_gap_scan: bool,
) -> bool {
    if page.len() < page_size {
        return false;
    }
    if is_valid_sqlite_btree_header(page, 0, page_size, page_count) {
        if strict_gap_scan {
            let cell_count = be16(page, 3).unwrap_or(0);
            if cell_count == 0 {
                // Only accept empty B-tree page across a gap when unused body is strictly zero.
                let hdr_len = if matches!(page[0], 0x02 | 0x05) {
                    12
                } else {
                    8
                };
                return page[hdr_len..page_size].iter().all(|&b| b == 0);
            }
        }
        return true;
    }
    if is_freelist_trunk && is_valid_sqlite_freelist_trunk(page, page_size, page_count).is_some() {
        return true;
    }
    if is_freelist_leaf && !is_uniform_filler(page) {
        return true;
    }
    false
}

fn is_uniform_filler(bytes: &[u8]) -> bool {
    let Some(&first) = bytes.first() else {
        return true;
    };
    let sample = &bytes[..bytes.len().min(64)];
    sample.iter().all(|&b| b == first)
}

fn carve_sqlite_fragmented(data: &[u8], abs_off: u64, max_avail: u64) -> Option<CarvedHit> {
    if data.len() < 100 {
        return None;
    }
    let raw_page_size = be16(data, 16)?;
    let page_size: usize = if raw_page_size == 1 {
        65536
    } else if (512..=32768).contains(&raw_page_size) && raw_page_size.is_power_of_two() {
        usize::from(raw_page_size)
    } else {
        return None;
    };
    if !matches!(data[18], 1 | 2) || !matches!(data[19], 1 | 2) {
        return None;
    }
    if !data[72..92].iter().all(|&b| b == 0) {
        return None;
    }
    let page_count = be32(data, 28)?;
    if page_count < 2 {
        return None;
    }
    let total = (page_size as u64).checked_mul(u64::from(page_count))?;
    if total > max_avail {
        return None;
    }
    let limit = data.len();
    if page_size > limit
        || !is_valid_sqlite_btree_header(&data[..page_size], 100, page_size, page_count)
    {
        return None;
    }

    let mut freelist_trunks = BTreeSet::new();
    let mut freelist_leaves = BTreeSet::new();
    let first_trunk = be32(data, 32).unwrap_or(0);
    if first_trunk != 0 && first_trunk <= page_count {
        freelist_trunks.insert(first_trunk);
    }

    let mut raw_frags: Vec<(usize, usize)> = vec![(0, page_size)];
    let mut used = BTreeSet::new();
    used.insert(0usize);
    let mut cur_pos = page_size;
    let mut bridged_any = false;

    for pno in 2..=page_count {
        let is_trunk = freelist_trunks.contains(&pno);
        let is_leaf = freelist_leaves.contains(&pno);
        // 1. Check contiguous next page.
        if cur_pos + page_size <= limit
            && !used.contains(&cur_pos)
            && is_valid_sqlite_cont_page(
                &data[cur_pos..cur_pos + page_size],
                page_size,
                page_count,
                is_trunk,
                is_leaf,
                false,
            )
        {
            if is_trunk
                && let Some(leaves) = is_valid_sqlite_freelist_trunk(
                    &data[cur_pos..cur_pos + page_size],
                    page_size,
                    page_count,
                )
            {
                let next_trunk = be32(&data[cur_pos..], 0).unwrap_or(0);
                if next_trunk != 0 && next_trunk <= page_count {
                    freelist_trunks.insert(next_trunk);
                }
                freelist_leaves.extend(leaves);
            }
            used.insert(cur_pos);
            raw_frags.push((cur_pos, page_size));
            cur_pos += page_size;
            continue;
        }
        // 2. Scan forward across gap for matching valid SQLite page.
        let search_end = limit
            .saturating_sub(page_size)
            .saturating_add(1)
            .min(cur_pos.saturating_add(FRAG_SEARCH_WINDOW));
        let mut found = None;
        for align in [page_size, 512] {
            for cand in aligned_offsets_in(cur_pos + 1, search_end, abs_off, align, 8192) {
                if used.contains(&cand) || cand + page_size > limit {
                    continue;
                }
                if is_valid_sqlite_cont_page(
                    &data[cand..cand + page_size],
                    page_size,
                    page_count,
                    is_trunk,
                    is_leaf,
                    true,
                ) {
                    found = Some(cand);
                    break;
                }
            }
            if found.is_some() {
                break;
            }
        }
        let cand = found?;
        if is_trunk
            && let Some(leaves) =
                is_valid_sqlite_freelist_trunk(&data[cand..cand + page_size], page_size, page_count)
        {
            let next_trunk = be32(&data[cand..], 0).unwrap_or(0);
            if next_trunk != 0 && next_trunk <= page_count {
                freelist_trunks.insert(next_trunk);
            }
            freelist_leaves.extend(leaves);
        }
        used.insert(cand);
        raw_frags.push((cand, page_size));
        cur_pos = cand + page_size;
        bridged_any = true;
    }

    if !bridged_any {
        return None;
    }
    let frags = coalesce_fragments(&raw_frags, abs_off);
    if frags.len() < 2 || frags.len() > MAX_FRAGMENTS {
        return None;
    }
    Some(CarvedHit {
        file_type: "sqlite",
        extension: "sqlite",
        mime: "application/x-sqlite3",
        size: total,
        fragments: frags,
    })
}

fn has_foreign_magic(slice: &[u8]) -> bool {
    slice.starts_with(b"%PDF-")
        || slice.starts_with(b"\x89PNG\r\n\x1a\n")
        || slice.starts_with(b"SQLite format 3\0")
        || slice.starts_with(b"\x7FELF")
        || slice.starts_with(b"PK\x03\x04")
        || slice.starts_with(b"GIF87a")
        || slice.starts_with(b"GIF89a")
        || slice.starts_with(b"JUNK")
}

fn is_valid_jpeg_marker_byte(m: u8) -> bool {
    matches!(m, 0xC0..=0xC4 | 0xDA..=0xDF | 0xE0..=0xEF | 0xFE | 0xD0..=0xD9 | 0x01)
}

/// Scan JPEG SOS entropy bytes from `start`, stopping at EOI or returning the offset of an interruption.
enum ScanOutcome {
    Eoi(usize),
    Marker(usize),
    Interrupt(usize),
}

fn scan_jpeg_entropy(data: &[u8], start: usize, limit: usize) -> ScanOutcome {
    let mut pos = start;
    let mut ascii_run = 0usize;
    let mut same_run = 1usize;
    let mut prev = data.get(start).copied();
    while pos < limit {
        let b = data[pos];
        if pos > start && has_foreign_magic(&data[pos..limit]) {
            return ScanOutcome::Interrupt(pos);
        }
        if b.is_ascii_graphic() || b == b' ' {
            ascii_run += 1;
            if ascii_run >= 64 {
                return ScanOutcome::Interrupt(pos + 1 - ascii_run);
            }
        } else {
            ascii_run = 0;
        }
        if pos > start && Some(b) == prev {
            same_run += 1;
            if same_run >= 64 {
                return ScanOutcome::Interrupt(pos + 1 - same_run);
            }
        } else {
            same_run = 1;
            prev = Some(b);
        }
        if b != 0xFF {
            pos += 1;
            continue;
        }
        let mut next = pos + 1;
        while next < limit && data[next] == 0xFF {
            next += 1;
        }
        if next >= limit {
            return ScanOutcome::Interrupt(pos);
        }
        let m = data[next];
        if m == 0x00 || (0xD0..=0xD7).contains(&m) {
            ascii_run = 0;
            same_run = 1;
            prev = Some(m);
            pos = next + 1;
            continue;
        }
        if m == 0xD9 {
            return ScanOutcome::Eoi(next + 1);
        }
        if is_valid_jpeg_marker_byte(m) {
            return ScanOutcome::Marker(next - 1);
        }
        return ScanOutcome::Interrupt(pos);
    }
    ScanOutcome::Interrupt(limit)
}

fn carve_jpeg_fragmented(data: &[u8], abs_off: u64, max_avail: u64) -> Option<CarvedHit> {
    let limit = (data.len() as u64).min(max_avail) as usize;
    if limit < 6 || !matches!(data[3], 0xE0..=0xEF | 0xDB | 0xC0..=0xC4 | 0xDD | 0xFE) {
        return None;
    }
    let mut pos = 2usize;
    let mut last_good_end = 2usize;
    let mut in_sos = false;
    let mut saw_sos = false;
    let mut interrupt_pos = None;

    while pos + 1 < limit {
        if data[pos] != 0xFF {
            interrupt_pos = Some(pos);
            break;
        }
        let marker_start = pos;
        while pos < limit && data[pos] == 0xFF {
            pos += 1;
        }
        if pos >= limit {
            interrupt_pos = Some(marker_start);
            break;
        }
        let marker = data[pos];
        pos += 1;
        if marker == 0xD9 {
            return None; // Already contiguous; handled by validate_jpeg.
        }
        if !is_valid_jpeg_marker_byte(marker) {
            interrupt_pos = Some(marker_start);
            break;
        }
        if matches!(marker, 0x01 | 0xD0..=0xD8) {
            last_good_end = pos;
            continue;
        }
        let Some(seg_len) = be16(data, pos).map(usize::from) else {
            interrupt_pos = Some(marker_start);
            break;
        };
        if seg_len < 2 || pos.checked_add(seg_len).is_none_or(|e| e > limit) {
            interrupt_pos = Some(marker_start);
            break;
        }
        pos += seg_len;
        last_good_end = pos;
        if marker == 0xDA {
            saw_sos = true;
            in_sos = true;
            match scan_jpeg_entropy(data, pos, limit) {
                ScanOutcome::Eoi(_) => return None, // Contiguous.
                ScanOutcome::Marker(next) => {
                    in_sos = false;
                    pos = next;
                    last_good_end = next;
                }
                ScanOutcome::Interrupt(at) => {
                    interrupt_pos = Some(at);
                    break;
                }
            }
        }
    }

    let intr = interrupt_pos?;
    // Choose aligned cut point at or before the interruption.
    let mut cut_candidates = Vec::new();
    if in_sos {
        for align in [4096usize, 512] {
            let aligned = (intr / align) * align;
            if aligned > last_good_end {
                cut_candidates.push(aligned);
            }
            let g_intr = abs_off.saturating_add(intr as u64);
            let g_aligned =
                ((g_intr / align as u64) * align as u64).saturating_sub(abs_off) as usize;
            if g_aligned > last_good_end {
                cut_candidates.push(g_aligned);
            }
        }
    }
    if last_good_end > 2 {
        cut_candidates.push(last_good_end);
    }
    cut_candidates.dedup();

    for cut in cut_candidates {
        let mut raw_frags = vec![(0usize, cut)];
        let mut search_from = cut + 1;
        let mut expect_entropy = in_sos;
        let mut matched_eoi = false;

        while raw_frags.len() < MAX_FRAGMENTS {
            let search_end = limit.min(search_from.saturating_add(FRAG_SEARCH_WINDOW));
            let mut next_frag: Option<(usize, usize, bool)> = None;
            for align in [4096usize, 512] {
                for cand in aligned_offsets_in(search_from, search_end, abs_off, align, 4096) {
                    let slice = &data[cand..limit];
                    if slice.len() < 2 || is_uniform_filler(slice) || has_foreign_magic(slice) {
                        continue;
                    }
                    if expect_entropy {
                        // Reject pure printable-ASCII junk segments when hunting binary scan entropy.
                        let sample = &slice[..slice.len().min(32)];
                        if sample.len() >= 16
                            && sample.iter().all(|&b| b.is_ascii_graphic() || b == b' ')
                        {
                            continue;
                        }
                        match scan_jpeg_entropy(data, cand, limit) {
                            ScanOutcome::Eoi(end) if end > cand + 1 => {
                                next_frag = Some((cand, end, true));
                                break;
                            }
                            ScanOutcome::Interrupt(at) if at >= cand + 512 => {
                                let sub_cut = (at / align) * align;
                                if sub_cut > cand {
                                    next_frag = Some((cand, sub_cut, false));
                                    break;
                                }
                            }
                            _ => {}
                        }
                    } else if slice[0] == 0xFF && is_valid_jpeg_marker_byte(slice[1]) {
                        // Try walking from header marker segment to EOI.
                        if let Some(end) = walk_jpeg_continuation(data, cand, limit) {
                            next_frag = Some((cand, end, true));
                            break;
                        }
                    }
                }
                if next_frag.is_some() {
                    break;
                }
            }
            let Some((cand, end, done)) = next_frag else {
                break;
            };
            raw_frags.push((cand, end - cand));
            if done {
                matched_eoi = true;
                break;
            }
            search_from = end + 1;
            expect_entropy = true;
        }

        if matched_eoi && saw_sos {
            let frags = coalesce_fragments(&raw_frags, abs_off);
            if frags.len() >= 2 {
                let total: u64 = frags.iter().map(|&(_, l)| l).sum();
                if total > 0 && total <= max_avail {
                    return Some(CarvedHit {
                        file_type: "jpg",
                        extension: "jpg",
                        mime: "image/jpeg",
                        size: total,
                        fragments: frags,
                    });
                }
            }
        }
        // If we started before SOS, allow header-marker bridge to find SOS -> EOI.
        if !saw_sos {
            let search_end = limit.min(cut.saturating_add(1).saturating_add(FRAG_SEARCH_WINDOW));
            for align in [4096usize, 512] {
                for cand in aligned_offsets_in(cut + 1, search_end, abs_off, align, 4096) {
                    if let Some(end) = walk_jpeg_continuation(data, cand, limit) {
                        let frags = coalesce_fragments(&[(0, cut), (cand, end - cand)], abs_off);
                        if frags.len() >= 2 {
                            let total: u64 = frags.iter().map(|&(_, l)| l).sum();
                            if total > 0 && total <= max_avail {
                                return Some(CarvedHit {
                                    file_type: "jpg",
                                    extension: "jpg",
                                    mime: "image/jpeg",
                                    size: total,
                                    fragments: frags,
                                });
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

fn walk_jpeg_continuation(data: &[u8], start: usize, limit: usize) -> Option<usize> {
    let mut pos = start;
    let mut saw_sos = false;
    while pos + 1 < limit {
        if data[pos] != 0xFF {
            return None;
        }
        while pos < limit && data[pos] == 0xFF {
            pos += 1;
        }
        if pos >= limit {
            return None;
        }
        let marker = data[pos];
        pos += 1;
        if marker == 0xD9 {
            return saw_sos.then_some(pos);
        }
        if !is_valid_jpeg_marker_byte(marker) {
            return None;
        }
        if matches!(marker, 0x01 | 0xD0..=0xD8) {
            continue;
        }
        let seg_len = usize::from(be16(data, pos)?);
        if seg_len < 2 || pos.checked_add(seg_len).is_none_or(|e| e > limit) {
            return None;
        }
        pos += seg_len;
        if marker == 0xDA {
            saw_sos = true;
            match scan_jpeg_entropy(data, pos, limit) {
                ScanOutcome::Eoi(end) => return Some(end),
                ScanOutcome::Marker(next) => pos = next,
                ScanOutcome::Interrupt(_) => return None,
            }
        }
    }
    None
}
