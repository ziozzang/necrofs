//! Filesystem-aware multi-pass bad-sector imaging engine (`necrofs image rescue`).
//!
//! Strictly read-only on `--source` (`O_RDONLY`) and permitted in `--agent` mode.
//! Refuses any destination image or mapfile residing on the same storage as `--source`.

pub mod engine;
pub mod mapfile;
pub mod priority;

pub use engine::{BlockReaderSource, EngineConfig, EngineOutcome, RescueSource, run_engine};
pub use mapfile::{BlockStatus, MAPFILE_MAGIC, MapRange, MapStats, RescueMap};
pub use priority::{PriorityMode, PriorityPlan, PriorityRange, PriorityTier, plan_with_reader};

use crate::{
    agent::Output,
    disk::Selection,
    error::{Error, Result},
    image::{assert_separate_file, open_create_new_nofollow, open_rw_nofollow, parse_split_bytes},
    safety::platform::output,
};
#[cfg(feature = "cli")]
use clap::Args;
use serde::Serialize;
use std::{
    fs,
    io::{self, Write},
    path::PathBuf,
};

const DEFAULT_CLUSTER_SIZE: u64 = 64 * 1024;
const DEFAULT_SKIP_SIZE: u64 = 64 * 1024;
const DEFAULT_MAX_SKIP: u64 = 1024 * 1024;

/// CLI arguments for `necrofs image rescue`.
#[cfg_attr(feature = "cli", derive(Args))]
pub(crate) struct RescueArgs {
    /// Failing disk, partition, raw image, or supported container. Opened strictly read-only.
    #[cfg_attr(feature = "cli", arg(long))]
    pub source: PathBuf,
    #[cfg_attr(feature = "cli", command(flatten))]
    pub region: Selection,
    /// Destination raw image path (must not reside on --source).
    #[cfg_attr(feature = "cli", arg(long))]
    pub out: PathBuf,
    /// GNU-ddrescue-compatible atomic rescue mapfile path (must not reside on --source).
    #[cfg_attr(feature = "cli", arg(long))]
    pub mapfile: PathBuf,
    /// Priority strategy: metadata (default), files (requires --only), allocated, or none.
    #[cfg_attr(feature = "cli", arg(long, value_enum, default_value_t = PriorityMode::Metadata))]
    pub priority: PriorityMode,
    /// File path, basename, or glob pattern to rescue in Tier 2 before bulk sectors (repeatable).
    #[cfg_attr(feature = "cli", arg(long = "only", value_name = "PATH_OR_GLOB"))]
    pub only: Vec<String>,
    /// Also prioritize live allocated blocks/clusters (Tier 3) before remaining free space.
    #[cfg_attr(feature = "cli", arg(long))]
    pub used_only: bool,
    /// Coarse copy chunk size (default 64KiB; accepts KiB, MiB, GiB, TiB).
    #[cfg_attr(feature = "cli", arg(long, value_parser = parse_split_bytes, default_value = "64KiB", value_name = "SIZE"))]
    pub cluster_size: u64,
    /// Initial skip distance after a read error (default 64KiB; accepts 0 or KiB/MiB/GiB).
    #[cfg_attr(feature = "cli", arg(long, value_parser = parse_skip_bytes, default_value = "64KiB", value_name = "SIZE"))]
    pub skip_size: u64,
    /// Maximum skip distance after consecutive failures (default 1MiB).
    #[cfg_attr(feature = "cli", arg(long, value_parser = parse_split_bytes, default_value = "1MiB", value_name = "SIZE"))]
    pub max_skip: u64,
    /// Sector size used for trim, reverse scrape, and retry passes (defaults to source logical sector size).
    #[cfg_attr(feature = "cli", arg(long, value_parser = parse_split_bytes, value_name = "SIZE"))]
    pub sector_size: Option<u64>,
    /// Retry rounds for remaining bad/unscraped sectors (default 1).
    #[cfg_attr(feature = "cli", arg(long, default_value_t = 1))]
    pub retries: u32,
    /// Optional byte budget cap for staged/interrupted rescue runs (accepts KiB, MiB, GiB, TiB).
    #[cfg_attr(feature = "cli", arg(long, value_parser = parse_split_bytes, value_name = "SIZE"))]
    pub max_bytes: Option<u64>,
    /// Resume an interrupted rescue from --mapfile after validating source size.
    #[cfg_attr(feature = "cli", arg(long))]
    pub resume: bool,
    /// Emit machine-readable JSON summary.
    #[cfg_attr(feature = "cli", arg(long))]
    pub json: bool,
}

fn parse_skip_bytes(value: &str) -> std::result::Result<u64, String> {
    if value == "0" {
        return Ok(0);
    }
    parse_split_bytes(value)
}

/// Library-facing rescue options used by `necrofs::api::rescue`.
#[derive(Clone, Debug)]
pub struct RescueConfig {
    pub partition: Option<u32>,
    pub offset: Option<u64>,
    pub length: Option<u64>,
    pub priority: PriorityMode,
    pub only: Vec<String>,
    pub used_only: bool,
    pub cluster_size: u64,
    pub skip_size: u64,
    pub max_skip: u64,
    pub sector_size: Option<u32>,
    pub retries: u32,
    pub max_bytes: Option<u64>,
    pub resume: bool,
}

impl Default for RescueConfig {
    fn default() -> Self {
        Self {
            partition: None,
            offset: None,
            length: None,
            priority: PriorityMode::Metadata,
            only: Vec::new(),
            used_only: false,
            cluster_size: DEFAULT_CLUSTER_SIZE,
            skip_size: DEFAULT_SKIP_SIZE,
            max_skip: DEFAULT_MAX_SKIP,
            sector_size: None,
            retries: 1,
            max_bytes: None,
            resume: false,
        }
    }
}

/// Final summary report emitted by `necrofs image rescue` and `necrofs::api::rescue::rescue_image`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RescueReport {
    pub source_bytes: u64,
    pub sector_size: u32,
    pub output_path: String,
    pub mapfile_path: String,
    pub priority: PriorityMode,
    pub table_kind: String,
    pub filesystems: Vec<String>,
    pub matched_files: Vec<String>,
    pub rescued_bytes: u64,
    pub bad_bytes: u64,
    pub non_tried_bytes: u64,
    pub non_trimmed_bytes: u64,
    pub non_scraped_bytes: u64,
    pub bad_areas: u64,
    pub passes_completed: u32,
    pub priority_ranges_rescued: u64,
    pub bytes_processed_this_run: u64,
    pub phase: String,
    pub resumed: bool,
    pub complete: bool,
    pub budget_exhausted: bool,
    pub warnings: Vec<String>,
}

fn validate_sector_size(raw: u64) -> Result<u32> {
    let s = u32::try_from(raw).map_err(|_| Error::Usage("sector size out of range".into()))?;
    if !(512..=65_536).contains(&s) || !s.is_power_of_two() {
        return Err(Error::Usage(
            "sector size must be a power of two between 512 and 65536 bytes".into(),
        ));
    }
    Ok(s)
}

/// Execute `necrofs image rescue` end-to-end on real paths (read-only on source).
pub fn execute_rescue(
    source_path: &std::path::Path,
    out_path_raw: &std::path::Path,
    map_path_raw: &std::path::Path,
    region: &Selection,
    cfg: &RescueConfig,
) -> Result<RescueReport> {
    execute_rescue_with_progress(source_path, out_path_raw, map_path_raw, region, cfg, None)
}

/// Same as [`execute_rescue`], optionally emitting live telemetry and honoring stop requests.
pub(crate) fn execute_rescue_with_progress(
    source_path: &std::path::Path,
    out_path_raw: &std::path::Path,
    map_path_raw: &std::path::Path,
    region: &Selection,
    cfg: &RescueConfig,
    progress: Option<&crate::progress::Progress>,
) -> Result<RescueReport> {
    if cfg.priority == PriorityMode::Files && cfg.only.is_empty() {
        return Err(Error::Usage(
            "--priority files requires at least one --only <PATTERN>".into(),
        ));
    }
    if cfg.priority == PriorityMode::None && !cfg.only.is_empty() {
        return Err(Error::Usage(
            "--only cannot be combined with --priority none".into(),
        ));
    }

    let (src, reader) = if region.is_set() {
        region.open(source_path)?
    } else {
        Selection::open_all(source_path)?
    };
    src.access()?;

    let out_path = std::path::absolute(out_path_raw)?;
    let out_parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| Error::Output("missing --out parent directory".into()))?;
    if !out_parent.is_dir() {
        return Err(Error::Output(format!(
            "output parent directory {} does not exist",
            out_parent.display()
        )));
    }
    assert_separate_file(&src, &out_path)?;

    let map_path = std::path::absolute(map_path_raw)?;
    let map_parent = map_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| Error::Output("missing --mapfile parent directory".into()))?;
    if !map_parent.is_dir() {
        return Err(Error::Output(format!(
            "mapfile parent directory {} does not exist",
            map_parent.display()
        )));
    }
    assert_separate_file(&src, &map_path)?;

    if out_path == map_path {
        return Err(Error::Usage(
            "--out and --mapfile must be distinct paths".into(),
        ));
    }

    let total = reader.length;
    let sector_size = match cfg.sector_size {
        Some(s) => validate_sector_size(u64::from(s))?,
        None => reader.sector_size().clamp(512, 65_536),
    };
    let cluster_size = cfg.cluster_size.max(u64::from(sector_size));
    let skip_size = cfg.skip_size;
    let max_skip = cfg.max_skip.max(skip_size);

    let mut map = if cfg.resume {
        if !map_path.is_file() {
            return Err(Error::Invalid(format!(
                "cannot resume: rescue mapfile {} not found",
                map_path.display()
            )));
        }
        let loaded = RescueMap::load(&map_path, total)?;
        if !out_path.is_file() {
            return Err(Error::Invalid(format!(
                "cannot resume: partial output image {} not found",
                out_path.display()
            )));
        }
        let out_len = fs::metadata(&out_path)?.len();
        let min_needed = loaded.max_finished_end();
        if out_len < min_needed || out_len > total {
            return Err(Error::Invalid(format!(
                "cannot resume: partial image {} length ({out_len}) incompatible with mapfile (source {total}, finished end {min_needed})",
                out_path.display()
            )));
        }
        loaded
    } else {
        if out_path.exists() {
            return Err(Error::Output(format!(
                "output image {} already exists; pass --resume to continue or pick a new path",
                out_path.display()
            )));
        }
        if map_path.exists() {
            return Err(Error::Output(format!(
                "mapfile {} already exists; pass --resume to continue or pick a new path",
                map_path.display()
            )));
        }
        if output::available_bytes(out_parent)? < total {
            return Err(Error::Output(format!(
                "insufficient free space in {} for {total} bytes",
                out_parent.display()
            )));
        }
        RescueMap::new(total, sector_size)
    };

    let mut warnings = reader.container_warnings().to_vec();
    warnings.extend(src.warnings());

    // Skip priority planning when resuming past Phase 0 so already-finished (`+`) metadata
    // sectors are never re-read from the failing source.
    let plan = if cfg.priority != PriorityMode::None && map.current_phase == "priority" {
        let p = plan_with_reader(&reader, cfg.priority, &cfg.only, cfg.used_only, sector_size);
        warnings.extend(p.warnings.iter().cloned());
        p
    } else {
        PriorityPlan::default()
    };

    let mut out_file = if cfg.resume {
        let f = open_rw_nofollow(&out_path)?;
        if f.metadata()?.len() < total {
            f.set_len(total)?;
        }
        f
    } else {
        let f = open_create_new_nofollow(&out_path)?;
        f.set_len(total)?;
        f
    };

    let engine_cfg = EngineConfig {
        sector_size,
        cluster_size,
        skip_size,
        max_skip,
        retries: cfg.retries,
        max_bytes: cfg.max_bytes,
        ..EngineConfig::default()
    };

    let mut rescue_src = BlockReaderSource::new(&reader);
    let outcome = engine::run_engine_with_progress(
        &mut rescue_src,
        &mut out_file,
        &mut map,
        &plan.ranges,
        &engine_cfg,
        Some(&map_path),
        None,
        progress,
    )?;
    out_file.sync_all()?;

    if outcome.bad_bytes > 0 {
        warnings.push("BAD_RANGES".to_owned());
    }

    Ok(RescueReport {
        source_bytes: total,
        sector_size,
        output_path: out_path.to_string_lossy().into_owned(),
        mapfile_path: map_path.to_string_lossy().into_owned(),
        priority: cfg.priority,
        table_kind: plan.table_kind,
        filesystems: plan.filesystems,
        matched_files: plan.matched_files,
        rescued_bytes: outcome.rescued_bytes,
        bad_bytes: outcome.bad_bytes,
        non_tried_bytes: outcome.non_tried_bytes,
        non_trimmed_bytes: outcome.non_trimmed_bytes,
        non_scraped_bytes: outcome.non_scraped_bytes,
        bad_areas: outcome.bad_areas,
        passes_completed: outcome.passes_completed,
        priority_ranges_rescued: outcome.priority_ranges_rescued,
        bytes_processed_this_run: outcome.bytes_processed_this_run,
        phase: outcome.phase,
        resumed: cfg.resume,
        complete: outcome.complete,
        budget_exhausted: outcome.budget_exhausted,
        warnings,
    })
}

/// CLI handler for `necrofs image rescue`.
pub(crate) fn run(args: RescueArgs, output: Output) -> Result<()> {
    let sector_size = match args.sector_size {
        Some(s) => Some(validate_sector_size(s)?),
        None => None,
    };
    let cfg = RescueConfig {
        partition: args.region.partition,
        offset: args.region.offset,
        length: args.region.length,
        priority: args.priority,
        only: args.only,
        used_only: args.used_only,
        cluster_size: args.cluster_size,
        skip_size: args.skip_size,
        max_skip: args.max_skip,
        sector_size,
        retries: args.retries,
        max_bytes: args.max_bytes,
        resume: args.resume,
    };
    let report = execute_rescue(&args.source, &args.out, &args.mapfile, &args.region, &cfg)?;
    let json = args.json || output.agent;
    if json {
        return output.report(&report);
    }
    let mut stdout = io::stdout().lock();
    writeln!(
        stdout,
        "Rescued {}/{} bytes to {} (bad: {} bytes in {} areas, non-tried: {} bytes, phase: {}, passes: {})",
        report.rescued_bytes,
        report.source_bytes,
        report.output_path,
        report.bad_bytes,
        report.bad_areas,
        report.non_tried_bytes,
        report.phase,
        report.passes_completed
    )?;
    writeln!(stdout, "Mapfile: {}", report.mapfile_path)?;
    if !report.matched_files.is_empty() {
        writeln!(
            stdout,
            "Priority files: {}",
            report.matched_files.join(", ")
        )?;
    }
    for w in &report.warnings {
        writeln!(stdout, "Warning: {w}")?;
    }
    Ok(())
}
