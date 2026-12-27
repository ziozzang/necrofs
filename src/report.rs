//! Offline single-file HTML and Markdown forensic case report generator (`necrofs report`).
//!
//! Strictly read-only on evidence sources (`O_RDONLY`, 0 bytes written) and permitted in
//! `--agent` mode. Generates a completely self-contained offline HTML document (inline CSS,
//! print-friendly, zero external CDN/JS/fonts/images, zero `<script>` tags) or clean Markdown
//! report. Every dynamic value derived from disk bytes, filenames, paths, OS artifacts, container
//! metadata, or rule metadata is strictly escaped to prevent HTML/XSS injection from hostile media.

use crate::{
    api,
    artifacts::{ArtifactKind, ArtifactOptions, ArtifactsReport, extract_artifacts},
    disk::{Selection, container::ContainerInfo},
    error::{Error, Result},
    forensics::{
        FLAG_EXT_MIME_MISMATCH, FLAG_HASHSET_MATCH, FLAG_HIGH_ENTROPY_MISMATCH,
        FLAG_TIMESTOMP_SUSPECT, FLAG_YARA_MATCH,
        yara::{RuleSet, YaraRuleMeta},
    },
    fs_ext::recovery::Candidate,
    smart::{SmartReport, inspect_source},
};
#[cfg(feature = "cli")]
use clap::{Args, ValueEnum};
use serde::Serialize;
#[cfg(feature = "cli")]
use std::io::{self, Write};
use std::{
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
};

const MAX_ARTIFACTS_TABLE_ROWS: usize = 200;

/// Output format for `necrofs report` and [`generate_report`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "cli", derive(ValueEnum))]
#[serde(rename_all = "lowercase")]
pub enum ReportFormat {
    Html,
    #[cfg_attr(feature = "cli", value(alias = "md"))]
    Markdown,
}

impl ReportFormat {
    /// Lowercase format name (`"html"` or `"markdown"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Html => "html",
            Self::Markdown => "markdown",
        }
    }

    fn resolve(explicit: Option<Self>, out_path: &Path) -> Self {
        if let Some(fmt) = explicit {
            return fmt;
        }
        match out_path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("md" | "markdown") => Self::Markdown,
            _ => Self::Html,
        }
    }
}

/// CLI arguments for `necrofs report`.
#[cfg_attr(feature = "cli", derive(Args))]
pub(crate) struct ReportArgs {
    /// Disk, partition, raw image, or supported container image (opened strictly read-only).
    #[cfg_attr(feature = "cli", arg(long))]
    pub source: PathBuf,
    /// Output path for the generated HTML or Markdown report (must not reside on --source).
    #[cfg_attr(feature = "cli", arg(long))]
    pub out: PathBuf,
    /// Report format: html or markdown (inferred from --out extension when omitted).
    #[cfg_attr(feature = "cli", arg(long, value_enum))]
    pub format: Option<ReportFormat>,
    /// Optional baseline ("before") image for diff and ransomware-suspect analysis.
    #[cfg_attr(feature = "cli", arg(long))]
    pub before: Option<PathBuf>,
    #[cfg_attr(feature = "cli", command(flatten))]
    pub region: Selection,
    /// Optional case number printed in the report header.
    #[cfg_attr(feature = "cli", arg(long))]
    pub case_number: Option<String>,
    /// Optional examiner name printed in the report header.
    #[cfg_attr(feature = "cli", arg(long))]
    pub examiner: Option<String>,
    /// YARA-lite rule file(s) to evaluate across scanned files (repeatable).
    #[cfg_attr(feature = "cli", arg(long = "rules", value_name = "PATH"))]
    pub rules: Vec<PathBuf>,
    /// Include forensic OS artifacts (SQLite deleted rows, Registry Run keys, Zone.Identifier, quarantine, .lnk, .pf, .evtx).
    #[cfg_attr(feature = "cli", arg(long))]
    pub include_artifacts: bool,
    /// Include read-only filesystem/partition integrity check results.
    #[cfg_attr(feature = "cli", arg(long))]
    pub include_check: bool,
    /// Include read-only S.M.A.R.T. health and hardware identity summary.
    #[cfg_attr(feature = "cli", arg(long))]
    pub include_smart: bool,
    /// Emit machine-readable JSON summary to stdout after writing --out.
    #[cfg_attr(feature = "cli", arg(long))]
    pub json: bool,
}

/// Library options controlling [`generate_report`].
#[derive(Clone, Debug)]
pub struct ReportOptions {
    pub out_path: PathBuf,
    pub format: Option<ReportFormat>,
    pub before: Option<PathBuf>,
    pub partition: Option<u32>,
    pub offset: Option<u64>,
    pub length: Option<u64>,
    pub case_number: Option<String>,
    pub examiner: Option<String>,
    pub rules: Vec<PathBuf>,
    pub include_artifacts: bool,
    pub include_check: bool,
    pub include_smart: bool,
}

impl ReportOptions {
    /// Create default HTML/Markdown report options targeting `out_path`.
    pub fn new(out_path: impl Into<PathBuf>) -> Self {
        Self {
            out_path: out_path.into(),
            format: None,
            before: None,
            partition: None,
            offset: None,
            length: None,
            case_number: None,
            examiner: None,
            rules: Vec::new(),
            include_artifacts: false,
            include_check: false,
            include_smart: false,
        }
    }
}

/// Structured summary returned by [`generate_report`] and `necrofs report --json`.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ReportSummary {
    pub output: String,
    pub format: ReportFormat,
    pub source: String,
    pub filesystem: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    pub source_size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub case_number: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub examiner: Option<String>,
    pub generated_at: String,
    pub total_files: usize,
    pub live_files: usize,
    pub deleted_files: usize,
    pub previous_versions: usize,
    pub anomaly_count: usize,
    pub yara_match_count: usize,
    pub diff_included: bool,
    pub ransomware_suspect_count: usize,
    pub check_included: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub check_ok: Option<bool>,
    pub artifacts_included: bool,
    pub artifacts_count: usize,
    pub smart_included: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub smart_status: Option<String>,
    pub warnings: Vec<String>,
}

struct ReportData {
    generated_at: String,
    source: String,
    before_source: Option<String>,
    region_start: u64,
    region_length: u64,
    filesystem: String,
    container: Option<String>,
    container_info: Option<ContainerInfo>,
    case_number: Option<String>,
    examiner: Option<String>,
    rows: Vec<Candidate>,
    rules_meta: Vec<YaraRuleMeta>,
    check: Option<api::check::CheckReport>,
    diff: Option<api::diff::DiffReport>,
    artifacts: Option<ArtifactsReport>,
    smart: Option<SmartReport>,
    warnings: Vec<String>,
}

/// Strictly escape untrusted text for safe insertion into HTML element content or attributes.
pub(crate) fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '\0' => out.push('\u{FFFD}'),
            other => out.push(other),
        }
    }
    out
}

/// Escape untrusted text for safe placement inside a Markdown table cell.
fn escape_md(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '|' => out.push_str("\\|"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' | '\n' => out.push(' '),
            '\0' => out.push('\u{FFFD}'),
            other => out.push(other),
        }
    }
    out
}

fn is_anomaly(c: &Candidate) -> bool {
    c.event.evidence.flags.iter().any(|f| {
        matches!(
            f.as_str(),
            FLAG_TIMESTOMP_SUSPECT
                | FLAG_HIGH_ENTROPY_MISMATCH
                | FLAG_EXT_MIME_MISMATCH
                | FLAG_YARA_MATCH
                | FLAG_HASHSET_MATCH
        )
    }) || !c.yara_matches.is_empty()
}

fn push_unique_warning(warnings: &mut Vec<String>, msg: String) {
    if !warnings.contains(&msg) {
        warnings.push(msg);
    }
}

fn count_artifacts(rep: &ArtifactsReport) -> usize {
    rep.sqlite.len()
        + rep.lnk.len()
        + rep.prefetch.len()
        + rep.evtx.len()
        + rep.registry.len()
        + rep.zone_identifier.len()
        + rep.quarantine.len()
}

fn gather_report_data(
    source: &Path,
    opts: &ReportOptions,
    overlay: Option<&Path>,
) -> Result<ReportData> {
    let rules = if opts.rules.is_empty() {
        None
    } else {
        Some(RuleSet::from_paths(&opts.rules)?)
    };
    let rules_meta = rules.as_ref().map_or_else(Vec::new, RuleSet::metadata);

    let region = Selection {
        partition: opts.partition,
        offset: opts.offset,
        length: opts.length,
        overlay: overlay.map(Path::to_path_buf),
        unlock: Default::default(),
        http_headers: Vec::new(),
        http_token_file: None,
    };
    let before_region = Selection {
        overlay: None,
        ..region.clone()
    };
    let (src, reader) = region.open(source)?;
    src.access()?;
    src.assert_not_on_source(&opts.out_path)?;
    let region_start = reader.base();
    let region_length = reader.length;
    let container_info = reader.container_info().cloned();
    drop(reader);

    if let Some(before_path) = opts.before.as_deref() {
        let (b_src, _) = before_region.open(before_path)?;
        b_src.access()?;
        b_src.assert_not_on_source(&opts.out_path)?;
    }

    let mut warnings = Vec::new();
    let api::ReportScanData {
        filesystem,
        container,
        rows: mut scanned_rows,
        warnings: scan_warnings,
    } = api::scan_for_report_with_overlay(
        source,
        opts.partition,
        opts.offset,
        opts.length,
        overlay,
        rules.as_ref(),
    )?;
    let mut rows = std::mem::take(&mut scanned_rows);
    for w in scan_warnings {
        push_unique_warning(&mut warnings, w);
    }
    rows.sort_by(|a, b| {
        (&a.event.path, &a.content_sha256).cmp(&(&b.event.path, &b.content_sha256))
    });

    let check = if opts.include_check {
        let rep = api::check::check_image_with_selection(source, &region)?;
        for w in &rep.warnings {
            push_unique_warning(&mut warnings, w.clone());
        }
        Some(rep)
    } else {
        None
    };

    let diff = if let Some(before_path) = opts.before.as_deref() {
        let rep = api::diff::diff_images_with_selection(
            before_path,
            source,
            &region,
            false,
            crate::diff::DEFAULT_BLOCK_SIZE,
        )?;
        for w in &rep.warnings {
            push_unique_warning(&mut warnings, w.clone());
        }
        Some(rep)
    } else {
        None
    };

    let artifacts = if opts.include_artifacts {
        let rep = if region.overlay.is_some() {
            crate::artifacts::extract_artifacts_with_selection(source, &region, ArtifactKind::All)?
        } else {
            extract_artifacts(
                source,
                &ArtifactOptions {
                    partition: opts.partition,
                    offset: opts.offset,
                    length: opts.length,
                    kind: ArtifactKind::All,
                },
            )?
        };
        for w in &rep.warnings {
            push_unique_warning(&mut warnings, w.clone());
        }
        Some(rep)
    } else {
        None
    };

    let smart = opts.include_smart.then(|| inspect_source(source));
    if let Some(s) = &smart {
        for w in &s.warnings {
            push_unique_warning(&mut warnings, w.clone());
        }
    }

    let case_number = opts
        .case_number
        .clone()
        .or_else(|| container_info.as_ref().and_then(|c| c.case_number.clone()));
    let examiner = opts
        .examiner
        .clone()
        .or_else(|| container_info.as_ref().and_then(|c| c.examiner.clone()));

    Ok(ReportData {
        generated_at: chrono::Utc::now().to_rfc3339(),
        source: source.display().to_string(),
        before_source: opts.before.as_ref().map(|p| p.display().to_string()),
        region_start,
        region_length,
        filesystem,
        container,
        container_info,
        case_number,
        examiner,
        rows,
        rules_meta,
        check,
        diff,
        artifacts,
        smart,
        warnings,
    })
}

fn summarize(data: &ReportData, out_path: &Path, format: ReportFormat) -> ReportSummary {
    let mut live_files = 0usize;
    let mut deleted_files = 0usize;
    let mut previous_versions = 0usize;
    let mut anomaly_count = 0usize;
    let mut yara_match_count = 0usize;
    for c in &data.rows {
        match c.event.kind.as_str() {
            "LIVE" => live_files += 1,
            "PREV_VERSION" => previous_versions += 1,
            _ => deleted_files += 1,
        }
        if is_anomaly(c) {
            anomaly_count += 1;
        }
        if !c.yara_matches.is_empty() || c.event.evidence.flags.iter().any(|f| f == FLAG_YARA_MATCH)
        {
            yara_match_count += 1;
        }
    }
    ReportSummary {
        output: out_path.display().to_string(),
        format,
        source: data.source.clone(),
        filesystem: data.filesystem.clone(),
        container: data.container.clone(),
        source_size: data.region_length,
        case_number: data.case_number.clone(),
        examiner: data.examiner.clone(),
        generated_at: data.generated_at.clone(),
        total_files: data.rows.len(),
        live_files,
        deleted_files,
        previous_versions,
        anomaly_count,
        yara_match_count,
        diff_included: data.diff.is_some(),
        ransomware_suspect_count: data.diff.as_ref().map_or(0, |d| d.ransomware_suspect.len()),
        check_included: data.check.is_some(),
        check_ok: data.check.as_ref().map(|c| c.ok),
        artifacts_included: data.artifacts.is_some(),
        artifacts_count: data.artifacts.as_ref().map_or(0, count_artifacts),
        smart_included: data.smart.is_some(),
        smart_status: data.smart.as_ref().map(|s| s.status.as_str().to_owned()),
        warnings: data.warnings.clone(),
    }
}

fn write_report_file(path: &Path, content: &str) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, content.as_bytes())
        .map_err(|e| Error::Output(format!("cannot write report {}: {e}", path.display())))
}

/// Public library entry point generating an offline HTML or Markdown forensic report.
pub fn generate_report(source: impl AsRef<Path>, opts: &ReportOptions) -> Result<ReportSummary> {
    generate_report_with_overlay(source.as_ref(), opts, None)
}

fn generate_report_with_overlay(
    source: &Path,
    opts: &ReportOptions,
    overlay: Option<&Path>,
) -> Result<ReportSummary> {
    let format = ReportFormat::resolve(opts.format, &opts.out_path);
    let data = gather_report_data(source, opts, overlay)?;
    let summary = summarize(&data, &opts.out_path, format);
    let rendered = match format {
        ReportFormat::Html => render_html(&data, &summary),
        ReportFormat::Markdown => render_markdown(&data, &summary),
    };
    write_report_file(&opts.out_path, &rendered)?;
    Ok(summary)
}

/// CLI handler for `necrofs report`. Strictly read-only and permitted in `--agent` mode.
#[cfg(feature = "cli")]
pub(crate) fn run(args: ReportArgs, output: crate::agent::Output) -> Result<()> {
    let opts = ReportOptions {
        out_path: args.out,
        format: args.format,
        before: args.before,
        partition: args.region.partition,
        offset: args.region.offset,
        length: args.region.length,
        case_number: args.case_number,
        examiner: args.examiner,
        rules: args.rules,
        include_artifacts: args.include_artifacts,
        include_check: args.include_check,
        include_smart: args.include_smart,
    };
    let summary =
        generate_report_with_overlay(&args.source, &opts, args.region.overlay.as_deref())?;
    if args.json || output.agent {
        return output.report(&summary);
    }
    for w in &summary.warnings {
        output.warning(w)?;
    }
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "Report written ({}): {} — {} files ({} live, {} deleted, {} anomalies, {} YARA matches)",
        summary.format.as_str(),
        summary.output,
        summary.total_files,
        summary.live_files,
        summary.deleted_files,
        summary.anomaly_count,
        summary.yara_match_count
    )?;
    Ok(())
}

const REPORT_CSS: &str = r#"
body{font-family:ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;background:#f7f8fa;color:#1b2430;margin:0;padding:24px;line-height:1.45}
main{max-width:1180px;margin:0 auto;background:#ffffff;border:1px solid #d9e1ea;border-radius:8px;padding:28px 32px;box-shadow:0 1px 4px rgba(15,23,42,.06)}
h1{font-size:1.75rem;margin:0 0 6px;color:#0f172a}
h2{font-size:1.2rem;margin:26px 0 10px;padding-bottom:6px;border-bottom:2px solid #e2e8f0;color:#0f172a}
h3{font-size:1rem;margin:18px 0 6px;color:#334155}
.subtitle{color:#475569;font-size:.92rem;margin-bottom:20px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:10px;margin:14px 0 20px}
.card{background:#f1f5f9;border:1px solid #cbd5e1;border-radius:6px;padding:10px 12px}
.card .label{font-size:.75rem;text-transform:uppercase;letter-spacing:.04em;color:#475569}
.card .value{font-size:1.3rem;font-weight:700;color:#0f172a;margin-top:2px}
.card.alert{background:#fef2f2;border-color:#fca5a5}
.card.alert .value{color:#991b1b}
.warn-box{background:#fffbeb;border:1px solid #fcd34d;border-left:4px solid #d97706;padding:10px 14px;border-radius:4px;margin:12px 0;font-size:.88rem}
.warn-box ul{margin:4px 0 0 18px;padding:0}
table{width:100%;border-collapse:collapse;font-size:.83rem;margin:8px 0 16px;table-layout:fixed}
th,td{border:1px solid #cbd5e1;padding:6px 8px;text-align:left;vertical-align:top;overflow-wrap:anywhere}
th{background:#e2e8f0;font-weight:600;color:#0f172a}
tr:nth-child(even) td{background:#f8fafc}
.badge{display:inline-block;padding:1px 6px;border-radius:999px;font-size:.72rem;font-weight:600;margin:1px 2px 1px 0;background:#e2e8f0;color:#1e293b}
.badge.red{background:#fee2e2;color:#991b1b;border:1px solid #fca5a5}
.badge.amber{background:#fef3c7;color:#92400e;border:1px solid #fcd34d}
.badge.green{background:#dcfce7;color:#166534;border:1px solid #86efac}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.78rem}
pre.sums{background:#0f172a;color:#e2e8f0;padding:12px;border-radius:6px;overflow-x:auto;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.76rem;line-height:1.4}
dl.kv{display:grid;grid-template-columns:190px 1fr;gap:4px 12px;font-size:.88rem;margin:8px 0}
dl.kv dt{font-weight:600;color:#334155}
dl.kv dd{margin:0;overflow-wrap:anywhere}
.empty{color:#64748b;font-style:italic;font-size:.88rem}
footer{margin-top:28px;padding-top:10px;border-top:1px solid #cbd5e1;font-size:.78rem;color:#64748b}
@media print{body{background:#fff;padding:0}main{border:none;box-shadow:none;padding:0;max-width:none}tr{break-inside:avoid}h2{break-after:avoid}.sums{background:#f8fafc;color:#0f172a;border:1px solid #cbd5e1}}
"#;

fn render_html(data: &ReportData, summary: &ReportSummary) -> String {
    let mut h = String::with_capacity(8192);
    let title = data.case_number.as_deref().map_or_else(
        || "Forensic Report".to_owned(),
        |c| format!("Forensic Report — {c}"),
    );
    let _ = writeln!(h, "<!DOCTYPE html>");
    let _ = writeln!(h, "<html lang=\"en\">");
    let _ = writeln!(h, "<head>");
    let _ = writeln!(h, "<meta charset=\"utf-8\">");
    let _ = writeln!(
        h,
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
    );
    let _ = writeln!(h, "<title>{}</title>", escape_html(&title));
    let _ = writeln!(h, "<style>{REPORT_CSS}</style>");
    let _ = writeln!(h, "</head>");
    let _ = writeln!(h, "<body><main>");
    let _ = writeln!(h, "<h1>{}</h1>", escape_html(&title));
    let _ = writeln!(
        h,
        "<p class=\"subtitle\">Generated offline by necrofs {} at {} (strictly read-only analysis; zero external assets).</p>",
        escape_html(env!("CARGO_PKG_VERSION")),
        escape_html(&data.generated_at)
    );

    // 1. Executive Summary
    let _ = writeln!(h, "<h2>1. Executive Summary</h2>");
    let _ = writeln!(h, "<div class=\"cards\">");
    write_card(
        &mut h,
        "Total Files",
        &summary.total_files.to_string(),
        false,
    );
    write_card(&mut h, "Live Files", &summary.live_files.to_string(), false);
    write_card(
        &mut h,
        "Deleted Files",
        &summary.deleted_files.to_string(),
        summary.deleted_files > 0,
    );
    write_card(
        &mut h,
        "Anomalies",
        &summary.anomaly_count.to_string(),
        summary.anomaly_count > 0,
    );
    write_card(
        &mut h,
        "YARA Matches",
        &summary.yara_match_count.to_string(),
        summary.yara_match_count > 0,
    );
    if summary.diff_included {
        write_card(
            &mut h,
            "Ransomware Suspects",
            &summary.ransomware_suspect_count.to_string(),
            summary.ransomware_suspect_count > 0,
        );
    }
    if summary.artifacts_included {
        write_card(
            &mut h,
            "OS Artifacts",
            &summary.artifacts_count.to_string(),
            false,
        );
    }
    let _ = writeln!(h, "</div>");

    if !data.warnings.is_empty() {
        let _ = writeln!(h, "<div class=\"warn-box\"><strong>Warnings</strong><ul>");
        for w in &data.warnings {
            let _ = writeln!(h, "<li>{}</li>", escape_html(w));
        }
        let _ = writeln!(h, "</ul></div>");
    }

    // 2. Case, Container, and S.M.A.R.T. Identity
    let _ = writeln!(h, "<h2>2. Case, Container &amp; Hardware Identity</h2>");
    let _ = writeln!(h, "<dl class=\"kv\">");
    write_kv(&mut h, "Source", &data.source);
    if let Some(before) = &data.before_source {
        write_kv(&mut h, "Baseline (--before)", before);
    }
    if let Some(cn) = &data.case_number {
        write_kv(&mut h, "Case Number", cn);
    }
    if let Some(ex) = &data.examiner {
        write_kv(&mut h, "Examiner", ex);
    }
    write_kv(&mut h, "Filesystem", &data.filesystem);
    write_kv(
        &mut h,
        "Container Format",
        data.container.as_deref().unwrap_or("raw"),
    );
    write_kv(
        &mut h,
        "Region",
        &format!(
            "offset {} bytes, length {} bytes",
            data.region_start, data.region_length
        ),
    );
    if let Some(info) = &data.container_info {
        if let Some(v) = &info.evidence_number {
            write_kv(&mut h, "Evidence Number", v);
        }
        if let Some(v) = &info.description {
            write_kv(&mut h, "Description", v);
        }
        if let Some(v) = &info.acquisition_date {
            write_kv(&mut h, "Acquisition Date", v);
        }
        if let Some(v) = &info.urn {
            write_kv(&mut h, "Container URN", v);
        }
        if let Some(v) = &info.compression {
            write_kv(&mut h, "Compression", v);
        }
        if let Some(v) = info.segment_count {
            write_kv(&mut h, "Segment Count", &v.to_string());
        }
        if let Some(v) = &info.md5 {
            write_kv(&mut h, "Stored MD5", v);
        }
        if let Some(v) = &info.sha1 {
            write_kv(&mut h, "Stored SHA-1", v);
        }
        if let Some(v) = &info.sha256 {
            write_kv(&mut h, "Stored SHA-256", v);
        }
        if let Some(v) = &info.sha512 {
            write_kv(&mut h, "Stored SHA-512", v);
        }
    }
    let _ = writeln!(h, "</dl>");

    if let Some(smart) = &data.smart {
        let _ = writeln!(h, "<h3>S.M.A.R.T. Health Telemetry</h3><dl class=\"kv\">");
        write_kv(&mut h, "Protocol", &smart.protocol);
        write_kv(&mut h, "Health Status", smart.status.as_str());
        if let Some(m) = &smart.hardware.model {
            write_kv(&mut h, "Model", m);
        }
        if let Some(s) = &smart.hardware.serial {
            write_kv(&mut h, "Serial", s);
        }
        if let Some(t) = smart.temperature_celsius {
            write_kv(&mut h, "Temperature", &format!("{t} C"));
        }
        if let Some(poh) = smart.power_on_hours {
            write_kv(&mut h, "Power-On Hours", &poh.to_string());
        }
        if let Some(msg) = &smart.message {
            write_kv(&mut h, "Note", msg);
        }
        if let Some(adv) = &smart.advice {
            write_kv(&mut h, "Advice", adv);
        }
        let _ = writeln!(h, "</dl>");
    }

    // 3. Integrity Check Summary
    if let Some(check) = &data.check {
        let _ = writeln!(h, "<h2>3. Integrity Check Summary</h2>");
        let badge = if check.ok {
            "<span class=\"badge green\">OK</span>"
        } else {
            "<span class=\"badge red\">ISSUES DETECTED</span>"
        };
        let _ = writeln!(
            h,
            "<p>Result: {badge} &nbsp;|&nbsp; Filesystem: <strong>{}</strong> &nbsp;|&nbsp; Safe repair supported: <strong>{}</strong></p>",
            escape_html(&check.filesystem),
            if check.repair_supported { "yes" } else { "no" }
        );
        if check.issues.is_empty() {
            let _ = writeln!(h, "<p class=\"empty\">No integrity issues reported.</p>");
        } else {
            let _ = writeln!(
                h,
                "<table><thead><tr><th>Severity</th><th>Code</th><th>Repairable</th><th>Location</th><th>Detail</th></tr></thead><tbody>"
            );
            for issue in &check.issues {
                let sev_label = match issue.severity {
                    api::check::CheckSeverity::Error => "error",
                    api::check::CheckSeverity::Warning => "warning",
                    api::check::CheckSeverity::Info => "info",
                };
                let sev_cls = match issue.severity {
                    api::check::CheckSeverity::Error => "red",
                    api::check::CheckSeverity::Warning => "amber",
                    api::check::CheckSeverity::Info => "",
                };
                let _ = writeln!(
                    h,
                    "<tr><td><span class=\"badge {sev_cls}\">{sev_label}</span></td><td class=\"mono\">{}</td><td>{}</td><td class=\"mono\">{}</td><td>{}</td></tr>",
                    escape_html(&issue.code),
                    if issue.repairable { "yes" } else { "no" },
                    escape_html(&issue.location),
                    escape_html(&issue.detail)
                );
            }
            let _ = writeln!(h, "</tbody></table>");
        }
    }

    // 4. Before / After Diff & Ransomware Suspects
    if let Some(diff) = &data.diff {
        let _ = writeln!(
            h,
            "<h2>4. Before / After Comparison &amp; Ransomware Suspects</h2>"
        );
        let _ = writeln!(
            h,
            "<p>Baseline: <span class=\"mono\">{}</span> ({} files) &rarr; Current: <span class=\"mono\">{}</span> ({} files) &mdash; Created: <strong>{}</strong>, Deleted: <strong>{}</strong>, Modified: <strong>{}</strong>, Renamed: <strong>{}</strong>, Unchanged: <strong>{}</strong></p>",
            escape_html(&diff.before),
            diff.before_file_count,
            escape_html(&diff.after),
            diff.after_file_count,
            diff.created.len(),
            diff.deleted.len(),
            diff.modified.len(),
            diff.renamed.len(),
            diff.unchanged_count
        );
        if !diff.ransomware_suspect.is_empty() {
            let _ = writeln!(
                h,
                "<h3>Ransomware Suspects</h3><table><thead><tr><th>Reason</th><th>Before Path</th><th>After Path</th><th>Entropy (Before &rarr; After)</th></tr></thead><tbody>"
            );
            for rs in &diff.ransomware_suspect {
                let _ = writeln!(
                    h,
                    "<tr><td><span class=\"badge red\">{}</span></td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td class=\"mono\">{} &rarr; {}</td></tr>",
                    escape_html(&rs.reason),
                    escape_html(&rs.before_path),
                    escape_html(&rs.after_path),
                    fmt_opt_f64(rs.before_entropy),
                    fmt_opt_f64(rs.after_entropy)
                );
            }
            let _ = writeln!(h, "</tbody></table>");
        }
        if !diff.created.is_empty() {
            let _ = writeln!(
                h,
                "<h3>Created Files ({})</h3><table><thead><tr><th>Path</th><th>Size</th><th>SHA-256</th></tr></thead><tbody>",
                diff.created.len()
            );
            for f in &diff.created {
                let _ = writeln!(
                    h,
                    "<tr><td class=\"mono\">{}</td><td>{}</td><td class=\"mono\">{}</td></tr>",
                    escape_html(&f.path),
                    f.size,
                    escape_html(&f.content_sha256)
                );
            }
            let _ = writeln!(h, "</tbody></table>");
        }
        if !diff.deleted.is_empty() {
            let _ = writeln!(
                h,
                "<h3>Deleted Files ({})</h3><table><thead><tr><th>Path</th><th>Size</th><th>SHA-256</th></tr></thead><tbody>",
                diff.deleted.len()
            );
            for f in &diff.deleted {
                let _ = writeln!(
                    h,
                    "<tr><td class=\"mono\">{}</td><td>{}</td><td class=\"mono\">{}</td></tr>",
                    escape_html(&f.path),
                    f.size,
                    escape_html(&f.content_sha256)
                );
            }
            let _ = writeln!(h, "</tbody></table>");
        }
        if !diff.modified.is_empty() {
            let _ = writeln!(
                h,
                "<h3>Modified Files ({})</h3><table><thead><tr><th>Path</th><th>Size (Before &rarr; After)</th><th>Entropy Delta</th><th>Ransomware</th></tr></thead><tbody>",
                diff.modified.len()
            );
            for m in &diff.modified {
                let _ = writeln!(
                    h,
                    "<tr><td class=\"mono\">{}</td><td>{} &rarr; {}</td><td class=\"mono\">{}</td><td>{}</td></tr>",
                    escape_html(&m.path),
                    m.before_size,
                    m.after_size,
                    fmt_opt_f64(m.entropy_delta),
                    if m.ransomware_suspect {
                        "<span class=\"badge red\">SUSPECT</span>"
                    } else {
                        "no"
                    }
                );
            }
            let _ = writeln!(h, "</tbody></table>");
        }
        if !diff.renamed.is_empty() {
            let _ = writeln!(
                h,
                "<h3>Renamed Files ({})</h3><table><thead><tr><th>Before</th><th>After</th><th>Size</th></tr></thead><tbody>",
                diff.renamed.len()
            );
            for r in &diff.renamed {
                let _ = writeln!(
                    h,
                    "<tr><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}</td></tr>",
                    escape_html(&r.before_path),
                    escape_html(&r.after_path),
                    r.size
                );
            }
            let _ = writeln!(h, "</tbody></table>");
        }
    }

    // 5. Anomalies & YARA Matches
    let _ = writeln!(h, "<h2>5. Anomalies &amp; YARA-lite Matches</h2>");
    if !data.rules_meta.is_empty() {
        let _ = writeln!(
            h,
            "<h3>Loaded Rules ({})</h3><table><thead><tr><th>Rule</th><th>Tags</th><th>Metadata</th></tr></thead><tbody>",
            data.rules_meta.len()
        );
        for rule in &data.rules_meta {
            let meta_str = rule
                .meta
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; ");
            let _ = writeln!(
                h,
                "<tr><td class=\"mono\">{}</td><td>{}</td><td>{}</td></tr>",
                escape_html(&rule.name),
                escape_html(&rule.tags.join(", ")),
                escape_html(&meta_str)
            );
        }
        let _ = writeln!(h, "</tbody></table>");
    }
    let anomalies: Vec<&Candidate> = data.rows.iter().filter(|c| is_anomaly(c)).collect();
    if anomalies.is_empty() {
        let _ = writeln!(
            h,
            "<p class=\"empty\">No anomaly flags or YARA matches detected.</p>"
        );
    } else {
        let _ = writeln!(
            h,
            "<table><thead><tr><th>Path</th><th>Kind / Status</th><th>Size</th><th>Entropy / MIME</th><th>Flags</th><th>YARA Rules</th></tr></thead><tbody>"
        );
        for c in anomalies {
            let flags_html = c
                .event
                .evidence
                .flags
                .iter()
                .map(|f| {
                    let cls = if f == FLAG_YARA_MATCH || f == FLAG_TIMESTOMP_SUSPECT {
                        "red"
                    } else {
                        "amber"
                    };
                    format!("<span class=\"badge {cls}\">{}</span>", escape_html(f))
                })
                .collect::<String>();
            let rules_html = c
                .yara_matches
                .iter()
                .map(|r| format!("<span class=\"badge red\">{}</span>", escape_html(r)))
                .collect::<String>();
            let _ = writeln!(
                h,
                "<tr><td class=\"mono\">{}</td><td>{} / {}</td><td>{}</td><td class=\"mono\">{} / {}</td><td>{}</td><td>{}</td></tr>",
                escape_html(&c.event.path),
                escape_html(&c.event.kind),
                escape_html(&c.event.status),
                c.event.size,
                fmt_opt_f64(c.entropy),
                escape_html(c.mime.as_deref().unwrap_or("-")),
                flags_html,
                rules_html
            );
        }
        let _ = writeln!(h, "</tbody></table>");
    }

    // 6. OS Artifacts Summary
    if let Some(art) = &data.artifacts {
        let _ = writeln!(h, "<h2>6. Forensic OS Artifacts</h2>");
        let _ = writeln!(
            h,
            "<p>SQLite DBs: <strong>{}</strong> &nbsp;|&nbsp; Registry hives: <strong>{}</strong> &nbsp;|&nbsp; Zone.Identifier: <strong>{}</strong> &nbsp;|&nbsp; Quarantine: <strong>{}</strong> &nbsp;|&nbsp; .lnk: <strong>{}</strong> &nbsp;|&nbsp; Prefetch .pf: <strong>{}</strong> &nbsp;|&nbsp; Event Logs .evtx: <strong>{}</strong></p>",
            art.sqlite.len(),
            art.registry.len(),
            art.zone_identifier.len(),
            art.quarantine.len(),
            art.lnk.len(),
            art.prefetch.len(),
            art.evtx.len()
        );
        if !art.sqlite.is_empty() {
            let _ = writeln!(
                h,
                "<h3>SQLite Databases &amp; Deleted Rows</h3><table><thead><tr><th>Path</th><th>Table</th><th>Provenance</th><th>Page</th><th>Values Preview</th></tr></thead><tbody>"
            );
            let mut shown = 0usize;
            for db in &art.sqlite {
                if db.recovered_records.is_empty() {
                    let _ = writeln!(
                        h,
                        "<tr><td class=\"mono\">{}</td><td>(schema only: {} tables)</td><td>-</td><td>-</td><td>freelist={} wal={}</td></tr>",
                        escape_html(&db.path),
                        db.tables.len(),
                        db.freelist_page_count,
                        db.wal_present
                    );
                    continue;
                }
                for rec in &db.recovered_records {
                    if shown >= MAX_ARTIFACTS_TABLE_ROWS {
                        break;
                    }
                    shown += 1;
                    let preview = serde_json::to_string(&rec.values).unwrap_or_default();
                    let _ = writeln!(
                        h,
                        "<tr><td class=\"mono\">{}</td><td>{}</td><td><span class=\"badge amber\">{}</span></td><td>{}</td><td class=\"mono\">{}</td></tr>",
                        escape_html(&db.path),
                        escape_html(rec.table.as_deref().unwrap_or("?")),
                        escape_html(rec.provenance.as_str()),
                        rec.page_number,
                        escape_html(&preview)
                    );
                }
            }
            let _ = writeln!(h, "</tbody></table>");
        }
        if !art.registry.is_empty() {
            let _ = writeln!(
                h,
                "<h3>Registry Run / RunOnce Keys</h3><table><thead><tr><th>Hive Path</th><th>Key Path</th><th>Name</th><th>Value</th></tr></thead><tbody>"
            );
            for hive in &art.registry {
                if hive.run_keys.is_empty() {
                    let _ = writeln!(
                        h,
                        "<tr><td class=\"mono\">{}</td><td>(keys={}, values={})</td><td>ComputerName</td><td>{}</td></tr>",
                        escape_html(&hive.path),
                        hive.key_count,
                        hive.value_count,
                        escape_html(hive.computer_name.as_deref().unwrap_or("-"))
                    );
                } else {
                    for rk in &hive.run_keys {
                        let _ = writeln!(
                            h,
                            "<tr><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}</td><td class=\"mono\">{}</td></tr>",
                            escape_html(&hive.path),
                            escape_html(&rk.key_path),
                            escape_html(&rk.name),
                            escape_html(&rk.value)
                        );
                    }
                }
            }
            let _ = writeln!(h, "</tbody></table>");
        }
        if !art.zone_identifier.is_empty() {
            let _ = writeln!(
                h,
                "<h3>NTFS Zone.Identifier Provenance</h3><table><thead><tr><th>Path</th><th>Zone</th><th>Host URL</th><th>Referrer URL</th></tr></thead><tbody>"
            );
            for z in &art.zone_identifier {
                let _ = writeln!(
                    h,
                    "<tr><td class=\"mono\">{}</td><td>{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td></tr>",
                    escape_html(&z.path),
                    escape_html(z.zone_label.as_deref().unwrap_or("-")),
                    escape_html(z.host_url.as_deref().unwrap_or("-")),
                    escape_html(z.referrer_url.as_deref().unwrap_or("-"))
                );
            }
            let _ = writeln!(h, "</tbody></table>");
        }
        if !art.quarantine.is_empty() {
            let _ = writeln!(
                h,
                "<h3>macOS Quarantine Provenance</h3><table><thead><tr><th>Path</th><th>Agent</th><th>Timestamp</th><th>Flags</th></tr></thead><tbody>"
            );
            for q in &art.quarantine {
                let _ = writeln!(
                    h,
                    "<tr><td class=\"mono\">{}</td><td>{}</td><td>{}</td><td class=\"mono\">{}</td></tr>",
                    escape_html(&q.path),
                    escape_html(q.agent.as_deref().unwrap_or("-")),
                    escape_html(q.timestamp.as_deref().unwrap_or("-")),
                    escape_html(&q.flags)
                );
            }
            let _ = writeln!(h, "</tbody></table>");
        }
    }

    // 7. Full SHA256SUMS Evidence Table
    let _ = writeln!(h, "<h2>7. Evidence Inventory &amp; SHA256SUMS</h2>");
    if data.rows.is_empty() {
        let _ = writeln!(h, "<p class=\"empty\">No files inventoried.</p>");
    } else {
        let _ = writeln!(
            h,
            "<table><thead><tr><th>Path</th><th>Kind</th><th>Status</th><th>Size</th><th>SHA-256</th><th>MD5 / SHA-1</th></tr></thead><tbody>"
        );
        for c in &data.rows {
            let _ = writeln!(
                h,
                "<tr><td class=\"mono\">{}</td><td>{}</td><td>{}</td><td>{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}<br>{}</td></tr>",
                escape_html(&c.event.path),
                escape_html(&c.event.kind),
                escape_html(&c.event.status),
                c.event.size,
                escape_html(&c.content_sha256),
                escape_html(c.content_md5.as_deref().unwrap_or("-")),
                escape_html(c.content_sha1.as_deref().unwrap_or("-"))
            );
        }
        let _ = writeln!(h, "</tbody></table>");
        let _ = writeln!(h, "<h3>SHA256SUMS</h3><pre class=\"sums\">");
        for c in &data.rows {
            let _ = writeln!(
                h,
                "{}  {}",
                escape_html(&c.content_sha256),
                escape_html(&c.event.path)
            );
        }
        let _ = writeln!(h, "</pre>");
    }

    let _ = writeln!(
        h,
        "<footer>Self-contained offline report generated by necrofs {}. No external resources referenced.</footer>",
        escape_html(env!("CARGO_PKG_VERSION"))
    );
    let _ = writeln!(h, "</main></body></html>");
    h
}

fn render_markdown(data: &ReportData, summary: &ReportSummary) -> String {
    let mut m = String::with_capacity(4096);
    let title = data.case_number.as_deref().map_or_else(
        || "Forensic Report".to_owned(),
        |c| format!("Forensic Report — {c}"),
    );
    let _ = writeln!(m, "# {}\n", escape_md(&title));
    let _ = writeln!(
        m,
        "_Generated offline by necrofs {} at {} (strictly read-only)._\n",
        env!("CARGO_PKG_VERSION"),
        data.generated_at
    );

    let _ = writeln!(m, "## 1. Executive Summary\n");
    let _ = writeln!(m, "| Metric | Value |\n|---|---|");
    let _ = writeln!(m, "| Total files | {} |", summary.total_files);
    let _ = writeln!(m, "| Live files | {} |", summary.live_files);
    let _ = writeln!(m, "| Deleted files | {} |", summary.deleted_files);
    let _ = writeln!(m, "| Anomalies | {} |", summary.anomaly_count);
    let _ = writeln!(m, "| YARA matches | {} |", summary.yara_match_count);
    if summary.diff_included {
        let _ = writeln!(
            m,
            "| Ransomware suspects | {} |",
            summary.ransomware_suspect_count
        );
    }
    if summary.artifacts_included {
        let _ = writeln!(m, "| OS artifacts | {} |", summary.artifacts_count);
    }
    let _ = writeln!(m);

    if !data.warnings.is_empty() {
        let _ = writeln!(m, "### Warnings\n");
        for w in &data.warnings {
            let _ = writeln!(m, "- {}", escape_md(w));
        }
        let _ = writeln!(m);
    }

    let _ = writeln!(m, "## 2. Case, Container & Hardware Identity\n");
    let _ = writeln!(m, "| Field | Value |\n|---|---|");
    let _ = writeln!(m, "| Source | `{}` |", escape_md(&data.source));
    if let Some(b) = &data.before_source {
        let _ = writeln!(m, "| Baseline (--before) | `{}` |", escape_md(b));
    }
    if let Some(cn) = &data.case_number {
        let _ = writeln!(m, "| Case Number | {} |", escape_md(cn));
    }
    if let Some(ex) = &data.examiner {
        let _ = writeln!(m, "| Examiner | {} |", escape_md(ex));
    }
    let _ = writeln!(m, "| Filesystem | {} |", escape_md(&data.filesystem));
    let _ = writeln!(
        m,
        "| Container | {} |",
        escape_md(data.container.as_deref().unwrap_or("raw"))
    );
    let _ = writeln!(
        m,
        "| Region | offset {} bytes, length {} bytes |",
        data.region_start, data.region_length
    );
    if let Some(smart) = &data.smart {
        let _ = writeln!(
            m,
            "| S.M.A.R.T. Protocol | {} |",
            escape_md(&smart.protocol)
        );
        let _ = writeln!(m, "| S.M.A.R.T. Status | {} |", smart.status.as_str());
        if let Some(model) = &smart.hardware.model {
            let _ = writeln!(m, "| Disk Model | {} |", escape_md(model));
        }
        if let Some(serial) = &smart.hardware.serial {
            let _ = writeln!(m, "| Disk Serial | {} |", escape_md(serial));
        }
    }
    let _ = writeln!(m);

    if let Some(check) = &data.check {
        let _ = writeln!(m, "## 3. Integrity Check Summary\n");
        let _ = writeln!(
            m,
            "Result: **{}** | Filesystem: `{}` | Repair supported: {}\n",
            if check.ok { "OK" } else { "ISSUES DETECTED" },
            escape_md(&check.filesystem),
            if check.repair_supported { "yes" } else { "no" }
        );
        if !check.issues.is_empty() {
            let _ = writeln!(
                m,
                "| Severity | Code | Repairable | Location | Detail |\n|---|---|---|---|---|"
            );
            for issue in &check.issues {
                let sev = match issue.severity {
                    api::check::CheckSeverity::Error => "error",
                    api::check::CheckSeverity::Warning => "warning",
                    api::check::CheckSeverity::Info => "info",
                };
                let _ = writeln!(
                    m,
                    "| {sev} | `{}` | {} | `{}` | {} |",
                    escape_md(&issue.code),
                    if issue.repairable { "yes" } else { "no" },
                    escape_md(&issue.location),
                    escape_md(&issue.detail)
                );
            }
            let _ = writeln!(m);
        }
    }

    if let Some(diff) = &data.diff {
        let _ = writeln!(m, "## 4. Before / After Diff & Ransomware Suspects\n");
        let _ = writeln!(
            m,
            "Created: **{}** | Deleted: **{}** | Modified: **{}** | Renamed: **{}** | Unchanged: **{}**\n",
            diff.created.len(),
            diff.deleted.len(),
            diff.modified.len(),
            diff.renamed.len(),
            diff.unchanged_count
        );
        if !diff.ransomware_suspect.is_empty() {
            let _ = writeln!(
                m,
                "### Ransomware Suspects\n\n| Reason | Before | After | Entropy |\n|---|---|---|---|"
            );
            for rs in &diff.ransomware_suspect {
                let _ = writeln!(
                    m,
                    "| `{}` | `{}` | `{}` | {} -> {} |",
                    escape_md(&rs.reason),
                    escape_md(&rs.before_path),
                    escape_md(&rs.after_path),
                    fmt_opt_f64(rs.before_entropy),
                    fmt_opt_f64(rs.after_entropy)
                );
            }
            let _ = writeln!(m);
        }
    }

    let _ = writeln!(m, "## 5. Anomalies & YARA-lite Matches\n");
    if !data.rules_meta.is_empty() {
        let _ = writeln!(
            m,
            "### Loaded Rules\n\n| Rule | Tags | Metadata |\n|---|---|---|"
        );
        for rule in &data.rules_meta {
            let meta_str = rule
                .meta
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; ");
            let _ = writeln!(
                m,
                "| `{}` | {} | {} |",
                escape_md(&rule.name),
                escape_md(&rule.tags.join(", ")),
                escape_md(&meta_str)
            );
        }
        let _ = writeln!(m);
    }
    let anomalies: Vec<&Candidate> = data.rows.iter().filter(|c| is_anomaly(c)).collect();
    if anomalies.is_empty() {
        let _ = writeln!(m, "_No anomaly flags or YARA matches detected._\n");
    } else {
        let _ = writeln!(
            m,
            "| Path | Kind | Status | Size | Flags | YARA Rules |\n|---|---|---|---|---|---|"
        );
        for c in anomalies {
            let _ = writeln!(
                m,
                "| `{}` | {} | {} | {} | {} | {} |",
                escape_md(&c.event.path),
                escape_md(&c.event.kind),
                escape_md(&c.event.status),
                c.event.size,
                escape_md(&c.event.evidence.flags.join(", ")),
                escape_md(&c.yara_matches.join(", "))
            );
        }
        let _ = writeln!(m);
    }

    if let Some(art) = &data.artifacts {
        let _ = writeln!(m, "## 6. Forensic OS Artifacts\n");
        let _ = writeln!(
            m,
            "SQLite DBs: **{}** | Registry hives: **{}** | Zone.Identifier: **{}** | Quarantine: **{}** | .lnk: **{}** | .pf: **{}** | .evtx: **{}**\n",
            art.sqlite.len(),
            art.registry.len(),
            art.zone_identifier.len(),
            art.quarantine.len(),
            art.lnk.len(),
            art.prefetch.len(),
            art.evtx.len()
        );
        for db in &art.sqlite {
            for rec in db.recovered_records.iter().take(MAX_ARTIFACTS_TABLE_ROWS) {
                let preview = serde_json::to_string(&rec.values).unwrap_or_default();
                let _ = writeln!(
                    m,
                    "- SQLite `{}` table `{}` ({}, page {}): `{}`",
                    escape_md(&db.path),
                    escape_md(rec.table.as_deref().unwrap_or("?")),
                    rec.provenance.as_str(),
                    rec.page_number,
                    escape_md(&preview)
                );
            }
        }
        for hive in &art.registry {
            for rk in &hive.run_keys {
                let _ = writeln!(
                    m,
                    "- Registry `{}` `{}` `{}` = `{}`",
                    escape_md(&hive.path),
                    escape_md(&rk.key_path),
                    escape_md(&rk.name),
                    escape_md(&rk.value)
                );
            }
        }
        for z in &art.zone_identifier {
            let _ = writeln!(
                m,
                "- Zone.Identifier `{}` zone={} host=`{}`",
                escape_md(&z.path),
                escape_md(z.zone_label.as_deref().unwrap_or("-")),
                escape_md(z.host_url.as_deref().unwrap_or("-"))
            );
        }
        for q in &art.quarantine {
            let _ = writeln!(
                m,
                "- Quarantine `{}` agent=`{}` time={}",
                escape_md(&q.path),
                escape_md(q.agent.as_deref().unwrap_or("-")),
                escape_md(q.timestamp.as_deref().unwrap_or("-"))
            );
        }
        let _ = writeln!(m);
    }

    let _ = writeln!(m, "## 7. Evidence Inventory & SHA256SUMS\n");
    if data.rows.is_empty() {
        let _ = writeln!(m, "_No files inventoried._\n");
    } else {
        let _ = writeln!(
            m,
            "| Path | Kind | Status | Size | SHA-256 |\n|---|---|---|---|---|"
        );
        for c in &data.rows {
            let _ = writeln!(
                m,
                "| `{}` | {} | {} | {} | `{}` |",
                escape_md(&c.event.path),
                escape_md(&c.event.kind),
                escape_md(&c.event.status),
                c.event.size,
                escape_md(&c.content_sha256)
            );
        }
        let _ = writeln!(m, "\n```text");
        for c in &data.rows {
            let safe_path = escape_md(&c.event.path).replace("```", "'''");
            let _ = writeln!(m, "{}  {}", c.content_sha256, safe_path);
        }
        let _ = writeln!(m, "```");
    }
    m
}

fn write_card(out: &mut String, label: &str, value: &str, alert: bool) {
    let cls = if alert { "card alert" } else { "card" };
    let _ = writeln!(
        out,
        "<div class=\"{cls}\"><div class=\"label\">{}</div><div class=\"value\">{}</div></div>",
        escape_html(label),
        escape_html(value)
    );
}

fn write_kv(out: &mut String, key: &str, value: &str) {
    let _ = writeln!(
        out,
        "<dt>{}</dt><dd>{}</dd>",
        escape_html(key),
        escape_html(value)
    );
}

fn fmt_opt_f64(val: Option<f64>) -> String {
    val.map_or_else(|| "-".to_owned(), |v| format!("{v:.4}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_escaping_neutralizes_script_injection() {
        let hostile = "<script>alert('xss' & \"1\")</script>";
        let esc = escape_html(hostile);
        assert!(!esc.contains("<script>"));
        assert!(!esc.contains("</script>"));
        assert_eq!(
            esc,
            "&lt;script&gt;alert(&#39;xss&#39; &amp; &quot;1&quot;)&lt;/script&gt;"
        );
    }

    #[test]
    fn markdown_escaping_prevents_table_breakout() {
        let hostile = "a|b\n<script>alert(1)</script>";
        let esc = escape_md(hostile);
        assert!(!esc.contains('\n'));
        assert!(!esc.contains("<script>"));
        assert!(esc.contains("\\|"));
    }
}
