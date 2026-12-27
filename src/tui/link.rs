//! The screen's only door to the rest of the program and to the operating system. Reading a
//! source, judging it, scanning, exporting and every platform function are called from here and
//! nowhere else in `tui`, so a change on the other side is followed by changing this file alone.
use super::{
    lang::Lang,
    model::{Depth, Trace},
    text,
};
use crate::{
    catalog,
    cli::{Dump, Scan},
    disk::{self, Selection},
    error::{Error, Result},
    export::Destination,
    fs_ext::{
        history::{self, Event},
        recovery::{Candidate, Recovery},
    },
    progress::Progress,
    recover::{self, Evidence, Pick},
    safety::{
        guard::Source,
        platform::{self, console, identity},
    },
};
use std::{
    cmp::Ordering,
    collections::BTreeSet,
    io::{self, Write},
    path::{Path, PathBuf},
};

pub(super) use console::{
    Elevation, UNICODE, letter_keys, plain_lines, preferred_languages, stop_requests,
};
pub(super) use disk::{FsKind, Origin, Region};
/// What a disk looked like when it was chosen, to recognize it after it was unplugged. Names
/// change when a disk is plugged in again, so they take no part.
pub(super) use identity::{DiskIdentity as Seen, Sameness as Match, same_disk as compare};
pub(super) use platform::{output::available_bytes, watch::INTERVAL};

/// Start and length of the chosen part of a source. None reads the whole source.
pub(super) type Range = Option<(u64, u64)>;

/// An interrupted full scan of the same bytes goes on where it stopped.
pub(super) const RESUMES: bool = true;

/// A connected disk as the system describes the hardware. It is not opened for this list.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(super) struct DiskRow {
    pub path: PathBuf,
    pub model: Option<String>,
    pub serial: Option<String>,
    /// How it is attached, in capitals. Empty when the system does not say.
    pub bus: String,
    pub external: bool,
    pub size: u64,
    /// Whether this process may read it. None when only opening it would tell.
    pub readable: Option<bool>,
    /// Whether some part of it is mounted. None until checked.
    pub in_use: Option<bool>,
    /// Why the system could not describe it completely, such as an empty card reader.
    pub problem: Option<String>,
}

/// List whole disks. A disk that cannot be read or fully described is still listed.
pub(super) fn disks() -> Result<Vec<DiskRow>> {
    let shown = |s: String| text::show(s.trim().as_bytes());
    let mut rows: Vec<DiskRow> = platform::devices(false)?
        .into_iter()
        .filter(|d| d.kind == "disk")
        // Compressed memory never held a filesystem to recover.
        .filter(|d| d.class != "memory")
        .map(|d| DiskRow {
            model: d.model.map(shown).filter(|m| !m.is_empty()),
            serial: d.serial,
            bus: match d.bus {
                "unknown" => String::new(),
                bus => bus.to_uppercase(),
            },
            external: d.external == Some(true),
            size: d.size_bytes,
            readable: console::can_read(&d.source),
            in_use: None,
            problem: d.problem.map(shown),
            path: d.source,
        })
        .collect();
    rows.sort_by(|a, b| natural(&a.path.to_string_lossy(), &b.path.to_string_lossy()));
    Ok(rows)
}

/// Whether some part of a disk is mounted in a way that forbids scanning it.
pub(super) fn in_use(disk: &Path) -> bool {
    matches!(allowed(disk, None), Err(Error::Live(_)))
}

/// Open a disk or raw image read-only and load its partition table into a staged [`crate::part::PartPlan`].
pub(super) fn load_part_plan(path: &Path) -> Result<crate::part::PartPlan> {
    crate::part::PartPlan::load(path)
}

/// Open a strictly read-only [`BlockReader`] for the TUI sector map, optionally narrowed to a
/// partition/region byte range and/or layered through already-entered unlock credentials.
pub(super) fn open_sector_reader(
    path: &Path,
    range: Option<(u64, u64)>,
    unlock: Option<&crate::disk::volmgr::UnlockOptions>,
) -> Result<std::sync::Arc<crate::BlockReader>> {
    let (_source, mut reader) = crate::disk::Selection::open_all(path)?;
    if let Some((start, len)) = range {
        reader.narrow(start, len)?;
    }
    let reader = if let Some(u) = unlock {
        crate::disk::volmgr::try_open_layers(reader, u)?
    } else {
        reader
    };
    Ok(std::sync::Arc::new(reader))
}

/// Ask the engine whether a range is free to scan, looking at every use of the whole disk.
fn allowed(disk: &Path, range: Range) -> Result<()> {
    let mut source = Source::resolve(disk)?;
    if let Some((start, length)) = range {
        source.select(start, length)?;
    }
    source.access().map(|_| ())
}

pub(super) fn selection(
    range: Range,
    unlock: Option<&crate::disk::volmgr::UnlockOptions>,
) -> Selection {
    Selection {
        partition: None,
        offset: range.map(|r| r.0),
        length: range.map(|r| r.1),
        overlay: None,
        unlock: unlock.cloned().unwrap_or_default(),
        http_headers: Vec::new(),
        http_token_file: None,
    }
}

/// Detect whether an encrypted region is `"luks1"`, `"luks2"`, or `"bitlocker"` without requiring keys.
pub(super) fn encrypted_kind(path: &Path, range: Range) -> Option<&'static str> {
    let (_, mut reader) = Selection::open_all(path).ok()?;
    if let Some((start, len)) = range {
        reader.narrow(start, len).ok()?;
    }
    if let Some(ver) = crate::disk::volmgr::luks::probe(&reader) {
        return Some(match ver {
            crate::disk::volmgr::luks::LuksVersion::V1 => "luks1",
            crate::disk::volmgr::luks::LuksVersion::V2 => "luks2",
        });
    }
    if crate::disk::volmgr::bitlocker::probe(&reader).is_some() {
        return Some("bitlocker");
    }
    None
}

/// Options that select every candidate in one range of a source.
pub(super) fn everything(source: &Path, range: Range, catalog: &Path) -> Scan {
    everything_only(source, range, catalog, Vec::new(), None)
}

/// Options that select candidates matching `only` (or all when `only` is empty).
pub(super) fn everything_only(
    source: &Path,
    range: Range,
    catalog: &Path,
    only: Vec<String>,
    unlock: Option<&crate::disk::volmgr::UnlockOptions>,
) -> Scan {
    Scan {
        source: source.into(),
        catalog: catalog.into(),
        json: false,
        deleted_after: None,
        deleted_before: None,
        uid: None,
        path_prefix: None,
        only,
        hashset: None,
        exclude_hashset: None,
        grep: None,
        grep_ignore_case: false,
        rules: Vec::new(),
        predicates: Vec::new(),
        region: selection(range, unlock),
        max_inferred_files: None,
        max_inferred_bytes: None,
    }
}

/// The ranges a disk or image describes in its own bytes.
pub(super) struct Layout {
    pub size: u64,
    pub regions: Vec<Region>,
    /// Why a range cannot be chosen, in the same order.
    pub refused: Vec<Option<Error>>,
    pub notes: Vec<String>,
}

/// Read the tables of a disk or image, or search all of it for filesystems no table lists.
pub(super) fn layout(path: &Path, deep: bool, progress: &Progress) -> Result<Layout> {
    let (_, reader) = Selection::open_all(path)?;
    let mut options = disk::Options::default();
    if deep {
        options.search_bytes = u64::MAX;
        options.always_search = true;
    }
    let mut phase = progress.phase(
        "superblock_search",
        "Searching for filesystems",
        reader.length,
    )?;
    let layout = disk::layout(&reader, &options, &mut |done, _| phase.set(done))?;
    let range = |r: &Region| Some((r.start, r.len));
    Ok(Layout {
        size: reader.length,
        refused: layout
            .regions
            .iter()
            .map(|r| allowed(path, range(r)).err())
            .collect(),
        regions: layout.regions,
        notes: layout.notes,
    })
}

/// Describe a disk or image by its hardware and its first bytes. Reads about a mebibyte.
pub(super) fn look(path: &Path, range: Range) -> Result<Seen> {
    let (source, reader) = Selection::open_all(path)?;
    let content = identity::content(&reader, Some(range.map_or(0, |r| r.0)))?;
    Ok(identity::describe(
        &source.path,
        reader.source_length(),
        reader.sector_size(),
        Some(content),
    ))
}

/// Open a range for reading only, through the same door as the commands.
fn evidence(
    path: &Path,
    range: Range,
    unlock: Option<&crate::disk::volmgr::UnlockOptions>,
) -> Result<Evidence> {
    let (source, reader) = selection(range, unlock).open(path)?;
    Evidence::open(source, reader)
}

/// A range that passed the engine's checks.
pub(super) struct Opened {
    pub block_size: u32,
    pub warnings: Vec<String>,
}

/// Where the source is stored, to tell at once whether a folder can take recovered files.
pub(super) struct Storage(Source);

impl Storage {
    /// Reads mounts and device relations only.
    pub(super) fn of(path: &Path, range: Range) -> Result<Self> {
        let mut source = Source::resolve(path)?;
        if let Some((start, length)) = range {
            source.select(start, length)?;
        }
        Ok(Self(source))
    }

    /// Whether a file may be written there without touching the source's storage.
    pub(super) fn accepts(&self, output: &Path) -> bool {
        self.0.assert_not_on_source(output).is_ok()
    }
}

pub(super) fn open(
    path: &Path,
    range: Range,
    unlock: Option<&crate::disk::volmgr::UnlockOptions>,
) -> Result<Opened> {
    allowed(path, range)?;
    let (source, reader) = selection(range, unlock).open(path)?;
    open_inner(source, reader)
}

/// Unlock an encrypted range read-only, classify the inner filesystem, and verify it can be opened.
pub(super) fn open_unlocked(
    path: &Path,
    range: Range,
    unlock: &crate::disk::volmgr::UnlockOptions,
    orig_region: &Region,
) -> Result<(Opened, Region)> {
    allowed(path, range)?;
    let (source, reader) = selection(range, Some(unlock)).open(path)?;
    let tables_only = disk::Options {
        search_bytes: 0,
        ..disk::Options::default()
    };
    let inner_layout = disk::layout(&reader, &tables_only, &mut |_, _| Ok(()))?;
    let whole = inner_layout
        .regions
        .iter()
        .find(|r| r.origin == Origin::Whole)
        .or_else(|| inner_layout.regions.first());
    let (fs, label) = match whole {
        Some(r) => (r.fs, r.label.clone()),
        None => (FsKind::Unknown, None),
    };
    let unlocked_region = Region {
        start: orig_region.start,
        len: orig_region.len,
        origin: orig_region.origin,
        label: label.or_else(|| orig_region.label.clone()),
        fs,
    };
    let opened = open_inner(source, reader)?;
    Ok((opened, unlocked_region))
}

fn open_inner(source: Source, mut reader: crate::safety::reader::BlockReader) -> Result<Opened> {
    if crate::fs_fat::app::is_fat(&reader) {
        let (block_size, mut warnings) = crate::fs_fat::app::opened(&source, &mut reader)?;
        warnings.extend(source.warnings());
        if !reader.bad_ranges.is_empty() {
            warnings.push("BAD_RANGES".into());
        }
        return Ok(Opened {
            block_size,
            warnings,
        });
    }
    if crate::fs_mac::app::is_mac(&reader) {
        let (block_size, mut warnings) = crate::fs_mac::app::opened(&source, &mut reader)?;
        warnings.extend(source.warnings());
        if !reader.bad_ranges.is_empty() {
            warnings.push("BAD_RANGES".into());
        }
        return Ok(Opened {
            block_size,
            warnings,
        });
    }
    if crate::fs_ntfs::app::is_ntfs(&reader) {
        let (block_size, mut warnings) = crate::fs_ntfs::app::opened(&source, &mut reader)?;
        warnings.extend(source.warnings());
        if !reader.bad_ranges.is_empty() {
            warnings.push("BAD_RANGES".into());
        }
        return Ok(Opened {
            block_size,
            warnings,
        });
    }
    if crate::fs_xfs::app::is_xfs(&reader) {
        let (block_size, mut warnings) = crate::fs_xfs::app::opened(&source, &mut reader)?;
        warnings.extend(source.warnings());
        if !reader.bad_ranges.is_empty() {
            warnings.push("BAD_RANGES".into());
        }
        return Ok(Opened {
            block_size,
            warnings,
        });
    }
    if crate::fs_btrfs::app::is_btrfs(&reader) {
        let (block_size, mut warnings) = crate::fs_btrfs::app::opened(&source, &mut reader)?;
        warnings.extend(source.warnings());
        if !reader.bad_ranges.is_empty() {
            warnings.push("BAD_RANGES".into());
        }
        return Ok(Opened {
            block_size,
            warnings,
        });
    }
    if crate::fs_f2fs::app::is_f2fs(&reader) {
        let (block_size, mut warnings) = crate::fs_f2fs::app::opened(&source, &mut reader)?;
        warnings.extend(source.warnings());
        if !reader.bad_ranges.is_empty() {
            warnings.push("BAD_RANGES".into());
        }
        return Ok(Opened {
            block_size,
            warnings,
        });
    }
    if !crate::disk::probe::is_ext_primary(&reader) {
        if crate::fs_squashfs::app::is_squashfs(&reader) {
            let (block_size, mut warnings) = crate::fs_squashfs::app::opened(&source, &mut reader)?;
            warnings.extend(source.warnings());
            if !reader.bad_ranges.is_empty() {
                warnings.push("BAD_RANGES".into());
            }
            return Ok(Opened {
                block_size,
                warnings,
            });
        }
        if let Some(k) = crate::fs_iso::app::kind(&reader) {
            let (block_size, mut warnings) = crate::fs_iso::app::opened(k, &source, &mut reader)?;
            warnings.extend(source.warnings());
            if !reader.bad_ranges.is_empty() {
                warnings.push("BAD_RANGES".into());
            }
            return Ok(Opened {
                block_size,
                warnings,
            });
        }
        if crate::fs_zfs::app::is_zfs(&reader) {
            let (block_size, mut warnings) = crate::fs_zfs::app::opened(&source, &mut reader)?;
            warnings.extend(source.warnings());
            if !reader.bad_ranges.is_empty() {
                warnings.push("BAD_RANGES".into());
            }
            return Ok(Opened {
                block_size,
                warnings,
            });
        }
    }
    let e = Evidence::open(source, reader)?;
    let mut warnings: Vec<String> = e.fs.warnings().into_iter().map(Into::into).collect();
    warnings.extend(e.source.warnings());
    if e.source.discard == Some(true) {
        warnings.push("DISCARD_SUPPORTED".into());
    }
    if !e.reader.bad_ranges.is_empty() {
        warnings.push("BAD_RANGES".into());
    }
    Ok(Opened {
        block_size: e.fs.block_size,
        warnings,
    })
}

/// Everything one scan found.
pub(super) struct Scanned {
    pub rows: Vec<Candidate>,
    pub warnings: Vec<String>,
    pub trace: Trace,
    /// The scan went on from an interrupted one.
    pub resumed: bool,
    /// Options to raise because the free-space search stopped at them.
    pub limits: Vec<String>,
}

pub(super) fn scan(
    path: &Path,
    range: Range,
    catalog: &Path,
    depth: Depth,
    only: &[String],
    unlock: Option<&crate::disk::volmgr::UnlockOptions>,
    progress: &Progress,
) -> Result<Scanned> {
    let options = everything_only(path, range, catalog, only.to_vec(), unlock);
    let (source, mut reader) = options.region.open(path)?;
    progress.attach_reader(&mut reader);
    progress.set_total_bytes(reader.length);
    if depth == Depth::Targeted {
        if crate::fs_fat::app::is_fat(&reader) {
            source.access()?;
            let volume = crate::fs_fat::Volume::open(&mut reader, progress)?;
            let mut rows = volume.candidates_filtered(&mut reader, progress, only)?;
            let mut warnings = vec![crate::fs_fat::app::NO_JOURNAL.to_owned()];
            warnings.extend(volume.warnings);
            warnings.extend(source.warnings());
            recover::push_no_match(&rows, &mut warnings);
            if reader.impaired() {
                for r in &mut rows {
                    r.event.mark_read_error();
                }
            }
            return Ok(Scanned {
                rows,
                warnings,
                trace: Trace::default(),
                resumed: false,
                limits: Vec::new(),
            });
        }
        if crate::fs_mac::app::is_mac(&reader) {
            source.access()?;
            let (rows, warnings) =
                crate::fs_mac::app::targeted_rows(&source, &mut reader, only, progress)?;
            return Ok(Scanned {
                rows,
                warnings,
                trace: Trace::default(),
                resumed: false,
                limits: Vec::new(),
            });
        }
        if crate::fs_ntfs::app::is_ntfs(&reader) {
            source.access()?;
            let volume = crate::fs_ntfs::Volume::open(&mut reader, progress)?;
            let mut rows = volume.candidates_filtered(&mut reader, progress, only)?;
            let mut warnings = vec![crate::fs_ntfs::app::NTFS_NOTICE.to_owned()];
            warnings.extend(volume.warnings);
            warnings.extend(source.warnings());
            recover::push_no_match(&rows, &mut warnings);
            if reader.impaired() {
                for r in &mut rows {
                    r.event.mark_read_error();
                }
            }
            return Ok(Scanned {
                rows,
                warnings,
                trace: Trace::default(),
                resumed: false,
                limits: Vec::new(),
            });
        }
        if crate::fs_xfs::app::is_xfs(&reader) {
            source.access()?;
            let (rows, warnings) =
                crate::fs_xfs::app::targeted_rows(&source, &mut reader, only, progress)?;
            return Ok(Scanned {
                rows,
                warnings,
                trace: Trace::default(),
                resumed: false,
                limits: Vec::new(),
            });
        }
        if crate::fs_btrfs::app::is_btrfs(&reader) {
            source.access()?;
            let (rows, warnings) =
                crate::fs_btrfs::app::targeted_rows(&source, &mut reader, only, progress)?;
            return Ok(Scanned {
                rows,
                warnings,
                trace: Trace::default(),
                resumed: false,
                limits: Vec::new(),
            });
        }
        if crate::fs_f2fs::app::is_f2fs(&reader) {
            source.access()?;
            let (rows, warnings) =
                crate::fs_f2fs::app::targeted_rows(&source, &mut reader, only, progress)?;
            return Ok(Scanned {
                rows,
                warnings,
                trace: Trace::default(),
                resumed: false,
                limits: Vec::new(),
            });
        }
        if !crate::disk::probe::is_ext_primary(&reader) {
            if crate::fs_squashfs::app::is_squashfs(&reader) {
                source.access()?;
                let (rows, warnings) =
                    crate::fs_squashfs::app::targeted_rows(&source, &mut reader, only, progress)?;
                return Ok(Scanned {
                    rows,
                    warnings,
                    trace: Trace::default(),
                    resumed: false,
                    limits: Vec::new(),
                });
            }
            if let Some(k) = crate::fs_iso::app::kind(&reader) {
                source.access()?;
                let (rows, warnings) =
                    crate::fs_iso::app::targeted_rows(k, &source, &mut reader, only, progress)?;
                return Ok(Scanned {
                    rows,
                    warnings,
                    trace: Trace::default(),
                    resumed: false,
                    limits: Vec::new(),
                });
            }
            if crate::fs_zfs::app::is_zfs(&reader) {
                source.access()?;
                let (rows, warnings) =
                    crate::fs_zfs::app::targeted_rows(&source, &mut reader, only, progress)?;
                return Ok(Scanned {
                    rows,
                    warnings,
                    trace: Trace::default(),
                    resumed: false,
                    limits: Vec::new(),
                });
            }
        }
        let mut quick = recover::targeted_evidence(source, reader, only, progress)?;
        recover::push_no_match(&quick.rows, &mut quick.history.journal.warnings);
        return Ok(Scanned {
            trace: Trace::collect(&quick.history),
            rows: quick.rows,
            warnings: quick.history.journal.warnings,
            resumed: false,
            limits: Vec::new(),
        });
    }
    if crate::fs_fat::app::is_fat(&reader) {
        // No journal: the trace panel has no transactions to show.
        if depth == Depth::Quick {
            let (rows, warnings, _) =
                crate::fs_fat::app::quick_rows(&source, &mut reader, progress)?;
            return Ok(Scanned {
                rows,
                warnings,
                trace: Trace::default(),
                resumed: false,
                limits: Vec::new(),
            });
        }
        let full = crate::fs_fat::app::inventory(&options, false, progress, (source, reader))?;
        return Ok(Scanned {
            rows: full.view.rows,
            warnings: full.view.warnings,
            trace: Trace::default(),
            resumed: false,
            limits: Vec::new(),
        });
    }
    if crate::fs_mac::app::is_mac(&reader) {
        if depth == Depth::Quick {
            let (rows, warnings, _) =
                crate::fs_mac::app::quick_rows(&source, &mut reader, progress)?;
            return Ok(Scanned {
                rows,
                warnings,
                trace: Trace::default(),
                resumed: false,
                limits: Vec::new(),
            });
        }
        let full = crate::fs_mac::app::inventory(&options, false, progress, (source, reader))?;
        return Ok(Scanned {
            rows: full.view.rows,
            warnings: full.view.warnings,
            trace: Trace::default(),
            resumed: false,
            limits: Vec::new(),
        });
    }
    if crate::fs_ntfs::app::is_ntfs(&reader) {
        if depth == Depth::Quick {
            let (rows, warnings) = crate::fs_ntfs::app::quick_rows(&source, &mut reader, progress)?;
            return Ok(Scanned {
                rows,
                warnings,
                trace: Trace::default(),
                resumed: false,
                limits: Vec::new(),
            });
        }
        let full = crate::fs_ntfs::app::inventory(&options, false, progress, (source, reader))?;
        return Ok(Scanned {
            rows: full.view.rows,
            warnings: full.view.warnings,
            trace: Trace::default(),
            resumed: false,
            limits: Vec::new(),
        });
    }
    if crate::fs_xfs::app::is_xfs(&reader) {
        if depth == Depth::Quick {
            let (rows, warnings) = crate::fs_xfs::app::quick_rows(&source, &mut reader, progress)?;
            return Ok(Scanned {
                rows,
                warnings,
                trace: Trace::default(),
                resumed: false,
                limits: Vec::new(),
            });
        }
        let full = crate::fs_xfs::app::inventory(&options, false, progress, (source, reader))?;
        return Ok(Scanned {
            rows: full.view.rows,
            warnings: full.view.warnings,
            trace: Trace::default(),
            resumed: false,
            limits: Vec::new(),
        });
    }
    if crate::fs_btrfs::app::is_btrfs(&reader) {
        if depth == Depth::Quick {
            let (rows, warnings) =
                crate::fs_btrfs::app::quick_rows(&source, &mut reader, progress)?;
            return Ok(Scanned {
                rows,
                warnings,
                trace: Trace::default(),
                resumed: false,
                limits: Vec::new(),
            });
        }
        let full = crate::fs_btrfs::app::inventory(&options, false, progress, (source, reader))?;
        return Ok(Scanned {
            rows: full.view.rows,
            warnings: full.view.warnings,
            trace: Trace::default(),
            resumed: false,
            limits: Vec::new(),
        });
    }
    if crate::fs_f2fs::app::is_f2fs(&reader) {
        if depth == Depth::Quick {
            let (rows, warnings) = crate::fs_f2fs::app::quick_rows(&source, &mut reader, progress)?;
            return Ok(Scanned {
                rows,
                warnings,
                trace: Trace::default(),
                resumed: false,
                limits: Vec::new(),
            });
        }
        let full = crate::fs_f2fs::app::inventory(&options, false, progress, (source, reader))?;
        return Ok(Scanned {
            rows: full.view.rows,
            warnings: full.view.warnings,
            trace: Trace::default(),
            resumed: false,
            limits: Vec::new(),
        });
    }
    if !crate::disk::probe::is_ext_primary(&reader) {
        if crate::fs_squashfs::app::is_squashfs(&reader) {
            if depth == Depth::Quick {
                let (rows, warnings) =
                    crate::fs_squashfs::app::quick_rows(&source, &mut reader, progress)?;
                return Ok(Scanned {
                    rows,
                    warnings,
                    trace: Trace::default(),
                    resumed: false,
                    limits: Vec::new(),
                });
            }
            let full =
                crate::fs_squashfs::app::inventory(&options, false, progress, (source, reader))?;
            return Ok(Scanned {
                rows: full.view.rows,
                warnings: full.view.warnings,
                trace: Trace::default(),
                resumed: false,
                limits: Vec::new(),
            });
        }
        if let Some(k) = crate::fs_iso::app::kind(&reader) {
            if depth == Depth::Quick {
                let (rows, warnings) =
                    crate::fs_iso::app::quick_rows(k, &source, &mut reader, progress)?;
                return Ok(Scanned {
                    rows,
                    warnings,
                    trace: Trace::default(),
                    resumed: false,
                    limits: Vec::new(),
                });
            }
            let full =
                crate::fs_iso::app::inventory(k, &options, false, progress, (source, reader))?;
            return Ok(Scanned {
                rows: full.view.rows,
                warnings: full.view.warnings,
                trace: Trace::default(),
                resumed: false,
                limits: Vec::new(),
            });
        }
        if crate::fs_zfs::app::is_zfs(&reader) {
            if depth == Depth::Quick {
                let (rows, warnings) =
                    crate::fs_zfs::app::quick_rows(&source, &mut reader, progress)?;
                return Ok(Scanned {
                    rows,
                    warnings,
                    trace: Trace::default(),
                    resumed: false,
                    limits: Vec::new(),
                });
            }
            let full = crate::fs_zfs::app::inventory(&options, false, progress, (source, reader))?;
            return Ok(Scanned {
                rows: full.view.rows,
                warnings: full.view.warnings,
                trace: Trace::default(),
                resumed: false,
                limits: Vec::new(),
            });
        }
    }
    drop((source, reader));
    if depth == Depth::Quick {
        let (source, reader) = options.region.open(path)?;
        let quick = recover::quick_evidence(source, reader, progress)?;
        return Ok(Scanned {
            trace: Trace::collect(&quick.history),
            rows: quick.rows,
            warnings: quick.history.journal.warnings,
            resumed: false,
            limits: Vec::new(),
        });
    }
    let full = recover::full_inventory(&options, false, progress, |h| h.map(Trace::collect))?;
    // A reopened catalog holds the files. Read the journal again for their history.
    let trace = match full.note {
        Some(trace) => trace,
        None => {
            let mut e = evidence(path, range, unlock)?;
            Trace::collect(&history::read(&mut e.reader, &e.fs, progress)?)
        }
    };
    Ok(Scanned {
        rows: full.view.rows,
        warnings: full.view.warnings,
        trace,
        resumed: full.resumed,
        limits: full
            .limits_reached
            .iter()
            .map(|l| format!("{} {}", l.option, l.value))
            .collect(),
    })
}

/// Whether an interrupted full scan left its progress beside this catalog.
pub(super) fn unfinished(catalog: &Path) -> bool {
    catalog::progress_path(catalog)
        .try_exists()
        .unwrap_or(false)
}

/// Write one file as an export would, into `out`. Returns the hash of the whole file once every
/// byte was accepted.
pub(super) fn stream(
    path: &Path,
    range: Range,
    event: Event,
    out: &mut impl Write,
    unlock: Option<&crate::disk::volmgr::UnlockOptions>,
    progress: &Progress,
) -> Result<String> {
    let (source, mut reader) = selection(range, unlock).open(path)?;
    if crate::fs_fat::app::is_fat(&reader) {
        return crate::fs_fat::app::stream(&mut reader, event, &mut progress.watch(out), progress);
    }
    if crate::fs_mac::app::is_mac(&reader) {
        return crate::fs_mac::app::stream(&mut reader, event, &mut progress.watch(out), progress);
    }
    if crate::fs_ntfs::app::is_ntfs(&reader) {
        return crate::fs_ntfs::app::stream(&mut reader, event, &mut progress.watch(out), progress);
    }
    if crate::fs_xfs::app::is_xfs(&reader) {
        return crate::fs_xfs::app::stream(&mut reader, event, &mut progress.watch(out), progress);
    }
    if crate::fs_btrfs::app::is_btrfs(&reader) {
        return crate::fs_btrfs::app::stream(
            &mut reader,
            event,
            &mut progress.watch(out),
            progress,
        );
    }
    if crate::fs_f2fs::app::is_f2fs(&reader) {
        return crate::fs_f2fs::app::stream(&mut reader, event, &mut progress.watch(out), progress);
    }
    if !crate::disk::probe::is_ext_primary(&reader) {
        if crate::fs_squashfs::app::is_squashfs(&reader) {
            return crate::fs_squashfs::app::stream(
                &mut reader,
                event,
                &mut progress.watch(out),
                progress,
            );
        }
        if let Some(k) = crate::fs_iso::app::kind(&reader) {
            return crate::fs_iso::app::stream(
                k,
                &mut reader,
                event,
                &mut progress.watch(out),
                progress,
            );
        }
        if crate::fs_zfs::app::is_zfs(&reader) {
            return crate::fs_zfs::app::stream(
                &mut reader,
                event,
                &mut progress.watch(out),
                progress,
            );
        }
    }
    let mut e = Evidence::open(source, reader)?;
    let mut recovery = Recovery::for_dump(&mut e.reader, &e.fs, progress)?;
    Ok(recovery
        .stream(event, &mut progress.watch(out))?
        .content_sha256)
}

/// Compare a "before" image against the selected "after" target strictly read-only.
pub(super) fn diff(
    before: &Path,
    after: &Path,
    after_origin: Origin,
    range: Range,
    unlock: Option<&crate::disk::volmgr::UnlockOptions>,
) -> Result<crate::diff::DiffReport> {
    let (partition, offset, length) = match (after_origin, range) {
        (Origin::Mbr(n) | Origin::Gpt(n), _) => (Some(n), None, None),
        (_, Some((start, len))) => (None, Some(start), Some(len)),
        _ => (None, None, None),
    };
    let region = Selection {
        partition,
        offset,
        length,
        overlay: None,
        unlock: unlock.cloned().unwrap_or_default(),
        http_headers: Vec::new(),
        http_token_file: None,
    };
    crate::api::diff::diff_images_with_selection(
        before,
        after,
        &region,
        false,
        crate::diff::DEFAULT_BLOCK_SIZE,
    )
}

/// Extract forensic OS artifacts strictly read-only from the selected target.
pub(super) fn artifacts(
    path: &Path,
    range: Range,
    unlock: Option<&crate::disk::volmgr::UnlockOptions>,
) -> Result<crate::artifacts::ArtifactsReport> {
    let region = selection(range, unlock);
    crate::artifacts::extract_artifacts_with_selection(
        path,
        &region,
        crate::artifacts::ArtifactKind::All,
    )
}

/// Bytes an export needs and bytes free at its destination. Creates nothing.
pub(super) fn preflight(
    options: &Dump,
    rows: &mut dyn Iterator<Item = &Candidate>,
) -> Result<(u64, u64)> {
    let (source, _) = options.scan.region.open(&options.scan.source)?;
    source.access()?;
    if !options.scan.is_targeted() {
        source.guard_catalog(&options.scan.catalog)?;
    }
    let destination = Destination::check(options, &source)?;
    if !platform::output::can_write_dir(&destination.parent)? {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied).into());
    }
    let available = available_bytes(&destination.parent)?;
    let plan = destination.plan(options, rows, &[], 0)?;
    Ok((plan.required_bytes, available))
}

/// Bytes a partial mid-scan export needs and bytes free at its destination. Skips catalog lock checks.
pub(super) fn preflight_partial(
    options: &Dump,
    rows: &mut dyn Iterator<Item = &Candidate>,
) -> Result<(u64, u64)> {
    let (source, _) = options.scan.region.open(&options.scan.source)?;
    source.access()?;
    let destination = Destination::check(options, &source)?;
    if !platform::output::can_write_dir(&destination.parent)? {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied).into());
    }
    let available = available_bytes(&destination.parent)?;
    let plan = destination.plan(options, rows, &[], 0)?;
    Ok((plan.required_bytes, available))
}

/// Immediately export already-discovered candidates strictly read-only while a background scan
/// is paused or stopped early, without touching the scan's catalog or `.progress` files.
pub(super) fn export_partial(
    options: &Dump,
    rows: Vec<Candidate>,
    progress: &Progress,
) -> Result<(PathBuf, serde_json::Value)> {
    let (source, _) = options.scan.region.open(&options.scan.source)?;
    source.access()?;
    let destination = Destination::check(options, &source)?;
    let staging = platform::output::private_dir(&destination.parent, ".necrofs-")?;
    source.assert_not_on_source(staging.path())?;
    let range = options.scan.region.offset.zip(options.scan.region.length);
    let unlock = options.scan.region.unlock.clone();
    let has_unlock = unlock.passphrase.is_some()
        || unlock.passphrase_file.is_some()
        || unlock.key_file.is_some()
        || unlock.recovery_key.is_some()
        || unlock.recovery_key_file.is_some();
    let unlock_ref = has_unlock.then_some(&unlock);
    let mut names = crate::export::names::Mapper::for_output(options.portable_names);
    let mut manifest = Vec::with_capacity(rows.len());
    let mut phase = progress.phase("dump_files", "Writing recovered files", rows.len() as u64)?;
    for c in rows {
        let mapped = names.path(&c, options.no_preserve_tree)?;
        let out_path = staging.path().join(&mapped.relative);
        if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut file = std::fs::File::create_new(&out_path)?;
        let hash = stream(
            &options.scan.source,
            range,
            c.event.clone(),
            &mut file,
            unlock_ref,
            progress,
        )?;
        file.flush()?;
        drop(file);
        if hash != c.content_sha256 {
            return Err(Error::Invalid(format!(
                "recovered output hash mismatch for {}",
                c.event.path
            )));
        }
        let mut row = serde_json::to_value(&c)?;
        row["ok"] = serde_json::json!(matches!(c.event.status.as_str(), "VERIFIED" | "LIVE"));
        mapped.describe(&mut row);
        manifest.push(row);
        phase.advance()?;
    }
    source.recheck()?;
    let mut log = std::fs::File::create_new(staging.path().join("recovery.log"))?;
    writeln!(
        log,
        "necrofs {}\nSource SHA-256: pending (mid-scan recovery)\nCandidates written: {}\nMetadata blocks replayed: 0",
        env!("CARGO_PKG_VERSION"),
        manifest.len()
    )?;
    drop(log);
    let result = serde_json::json!({
        "source_sha256": serde_json::Value::Null,
        "scan_in_progress": true,
        "warnings": ["SCAN_IN_PROGRESS recovered directly from discovered candidates before full scan finished"],
        "replayed_blocks": 0,
        "files": manifest,
    });
    let mut manifest_file = std::fs::File::create_new(staging.path().join("manifest.json"))?;
    serde_json::to_writer_pretty(&mut manifest_file, &result)?;
    writeln!(manifest_file)?;
    drop(manifest_file);
    source.assert_not_on_source(&destination.path)?;
    platform::output::publish_dir(staging.path(), &destination.path)?;
    let _published = staging.keep();
    Ok((destination.path, result))
}

/// Recover exactly these rows. Returns the folder and its manifest.
pub(super) fn export<'a>(
    options: &Dump,
    rows: impl Iterator<Item = &'a Candidate>,
    progress: &Progress,
) -> Result<(PathBuf, serde_json::Value)> {
    let picks: BTreeSet<Pick> = rows.map(Pick::of).collect();
    let done = recover::export_files(options, Some(&picks), progress, |_| Ok(()))?
        .ok_or_else(|| Error::Invalid("nothing was written".into()))?;
    Ok((done.target, done.manifest))
}

/// The name people use for a disk or image: sdb, disk2, "Disk 1" or a file name.
pub(super) fn name(path: &Path, l: Lang) -> String {
    match console::drive_number(&path.to_string_lossy()) {
        Some(n) => format!("{} {n}", l.t("Disk")),
        None => text::show(console::short_name(path).as_bytes()),
    }
}

/// How to get permission, and the command to run.
pub(super) fn elevated(source: &Path, l: Lang) -> (Elevation, String) {
    // Tests run under another name, which would only confuse in recorded screens.
    let program = std::env::current_exe()
        .ok()
        .filter(|_| !cfg!(test))
        .map_or_else(|| "necrofs".into(), |p| p.to_string_lossy().into_owned());
    let (how, command) = console::elevated(
        &program,
        &source.to_string_lossy(),
        (l != Lang::EN).then(|| l.code()),
    );
    (how, text::show(command.as_bytes()))
}

/// Order names so that disk 10 follows disk 9.
fn natural(a: &str, b: &str) -> Ordering {
    let split = |s: &str| {
        let digits = s.len() - s.trim_end_matches(|c: char| c.is_ascii_digit()).len();
        let (head, number) = s.split_at(s.len() - digits);
        (head.to_owned(), number.parse::<u64>().unwrap_or(0))
    };
    split(a).cmp(&split(b)).then_with(|| a.cmp(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disks_are_named_as_their_system_names_them() {
        let drive = Path::new(r"\\.\PhysicalDrive1");
        assert_eq!(name(drive, Lang::KO), "디스크 1");
        assert_eq!(name(drive, Lang::EN), "Disk 1");
        assert_eq!(name(Path::new("/dev/sdb"), Lang::KO), "sdb");
        let raw = name(Path::new("/dev/rdisk2"), Lang::KO);
        assert_eq!(
            raw,
            if cfg!(target_os = "macos") {
                "disk2"
            } else {
                "rdisk2"
            }
        );
        let mut order = vec!["d10", "d9", "a", "d1"];
        order.sort_by(|a, b| natural(a, b));
        assert_eq!(order, ["a", "d1", "d9", "d10"]);
    }
}
