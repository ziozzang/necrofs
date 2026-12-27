//! Self-update from GitHub Releases, integrity-first.
//!
//! Replaces the running `necrofs` executable with a published GitHub release archive
//! after verifying its SHA-256 against the release's `SHA256SUMS` asset. Also provides
//! a non-blocking, 24-hour-cached background version check that prints a one-line notice
//! to an interactive terminal when a newer release exists.

use crate::agent::Output;
use crate::error::{Error, Result};
use flate2::{Crc, read::DeflateDecoder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    env,
    fs::{self, File},
    io::{self, IsTerminal, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// Default GitHub `owner/repo` that `necrofs update` pulls releases from.
pub(crate) const DEFAULT_REPO: &str = "ziozzang/necrofs";
const DEFAULT_API_BASE: &str = "https://api.github.com";
const USER_AGENT: &str = "necrofs-selfupdate";
const CHECK_INTERVAL_SECS: u64 = 24 * 60 * 60;
const NOTIFY_TIMEOUT: Duration = Duration::from_secs(5);
const UPDATE_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const MAX_API_BYTES: u64 = 4 * 1024 * 1024;
const MAX_SUMS_BYTES: u64 = 1024 * 1024;
const MAX_ARCHIVE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_BINARY_BYTES: u64 = 128 * 1024 * 1024;

/// Options for `necrofs update` (and alias `self-update`).
#[derive(clap::Args)]
pub(crate) struct UpdateArgs {
    /// Only report whether a newer release is available without changing anything.
    #[arg(long)]
    pub check: bool,
    /// Reinstall even when already running the latest release.
    #[arg(long)]
    pub force: bool,
    /// Install a specific release tag (for example v0.4.0) instead of the latest.
    #[arg(long, value_name = "TAG")]
    pub version: Option<String>,
    /// GitHub owner/repo to download releases from.
    #[arg(long, default_value = DEFAULT_REPO)]
    pub repo: String,
}

#[derive(Debug, Deserialize)]
struct Release {
    tag_name: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    assets: Vec<Asset>,
}

#[derive(Debug, Clone, Deserialize)]
struct Asset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: u64,
}

impl Release {
    fn version(&self) -> &str {
        self.tag_name.trim().trim_start_matches('v')
    }

    fn find_asset(&self, name: &str) -> Option<&Asset> {
        self.assets.iter().find(|a| a.name == name)
    }
}

#[derive(Debug, Serialize)]
struct UpdateReport<'a> {
    repo: &'a str,
    current: &'a str,
    latest: &'a str,
    tag: &'a str,
    status: &'a str,
    updated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    asset: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    executable: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    release_notes: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct UpdateCache {
    checked_at_unix: u64,
    latest_version: String,
}

/// Runs `necrofs update` (or `necrofs self-update`).
///
/// Queries the GitHub Releases API for the latest or requested tag, compares versions,
/// and unless `--check` is set or already up to date without `--force`, downloads the
/// platform release archive, verifies its SHA-256 against `SHA256SUMS`, unpacks the
/// binary into the executable's directory, and replaces the running executable.
pub(crate) fn run(args: UpdateArgs, output: Output) -> Result<()> {
    validate_repo(&args.repo)?;
    if let Some(tag) = &args.version {
        validate_tag(tag)?;
    }
    let token = env::var("GITHUB_TOKEN").ok().filter(|s| !s.is_empty());
    let current = env!("CARGO_PKG_VERSION");
    let client = build_agent(UPDATE_TIMEOUT, true);
    run_with_client(
        &client,
        DEFAULT_API_BASE,
        &args,
        current,
        token.as_deref(),
        current_target_asset,
        resolve_executable,
        output,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_with_client<FAsset, FExe>(
    client: &ureq::Agent,
    api_base: &str,
    args: &UpdateArgs,
    current: &str,
    token: Option<&str>,
    asset_for_version: FAsset,
    resolve_exe: FExe,
    output: Output,
) -> Result<()>
where
    FAsset: Fn(&str) -> Result<String>,
    FExe: Fn() -> Result<PathBuf>,
{
    let rel = match &args.version {
        Some(tag) => fetch_release_by_tag(client, api_base, &args.repo, tag, token)?,
        None => fetch_latest_release(client, api_base, &args.repo, token)?,
    };
    let latest = rel.version();
    let cmp = compare_versions(latest, current);
    let status = match cmp {
        std::cmp::Ordering::Greater => "update_available",
        std::cmp::Ordering::Equal => "up_to_date",
        std::cmp::Ordering::Less => "ahead_of_release",
    };

    if !output.agent {
        let mut out = io::stdout().lock();
        writeln!(out, "current: {current}")?;
        writeln!(out, "latest:  {latest}")?;
        match cmp {
            std::cmp::Ordering::Greater => {
                writeln!(out, "a newer version is available: {current} -> {latest}")?;
            }
            std::cmp::Ordering::Equal => {
                writeln!(out, "you are on the latest version")?;
            }
            std::cmp::Ordering::Less => {
                writeln!(
                    out,
                    "your version is newer than the published release ({latest})"
                )?;
            }
        }
    }

    let should_install = !args.check && (cmp.is_gt() || args.version.is_some() || args.force);
    if !should_install {
        if output.agent {
            output.report(&UpdateReport {
                repo: &args.repo,
                current,
                latest,
                tag: &rel.tag_name,
                status,
                updated: false,
                asset: None,
                sha256: None,
                executable: None,
                release_notes: None,
            })?;
        }
        return Ok(());
    }

    let asset_name = asset_for_version(latest)?;
    let asset = rel.find_asset(&asset_name).ok_or_else(|| {
        Error::Invalid(format!(
            "release {} has no build for {}/{} (asset {:?})",
            rel.tag_name,
            env::consts::OS,
            env::consts::ARCH,
            asset_name
        ))
    })?;
    let sums = fetch_checksums(client, &rel)?;
    let want_sha = sums.get(&asset_name).ok_or_else(|| {
        Error::Invalid(format!(
            "no checksum recorded for {asset_name} in SHA256SUMS"
        ))
    })?;

    let exe = resolve_exe()?;
    let dir = exe.parent().ok_or_else(|| {
        Error::Invalid(format!("executable {} has no parent folder", exe.display()))
    })?;

    if !output.agent {
        let size_note = if asset.size > 0 {
            format!(" ({})", human_bytes(asset.size))
        } else {
            String::new()
        };
        let _ = writeln!(io::stderr(), "downloading {asset_name}{size_note}...");
    }

    let archive = download_verified(client, asset, want_sha, !output.agent)?;
    let staged = extract_binary_to_temp(archive.path(), &asset_name, dir)
        .map_err(|e| permission_hint(e, dir, &args.repo, "write to"))?;
    let staged_path = staged.into_temp_path();
    let replaced = replace_executable(&exe, &staged_path);
    if let Err(err) = replaced {
        return Err(permission_hint(err, &exe, &args.repo, "replace"));
    }
    // The temp file has been renamed onto `exe`; prevent Drop from removing the target.
    let _ = staged_path.keep();

    let notes = rel.body.trim();
    let notes_opt = (!notes.is_empty()).then(|| notes.to_owned());
    if output.agent {
        output.report(&UpdateReport {
            repo: &args.repo,
            current,
            latest,
            tag: &rel.tag_name,
            status: "updated",
            updated: true,
            asset: Some(asset_name),
            sha256: Some(want_sha.clone()),
            executable: Some(exe.display().to_string()),
            release_notes: notes_opt,
        })?;
    } else {
        let mut out = io::stdout().lock();
        writeln!(out, "updated {}: {current} -> {latest}", exe.display())?;
        if let Some(body) = notes_opt {
            writeln!(out, "\n--- release notes for {} ---\n{body}", rel.tag_name)?;
        }
    }
    Ok(())
}

/// Kicks off a non-blocking background release check when the local cache is older than
/// 24 hours. Does nothing in `--agent` mode, in scripts/pipes, when
/// `NECROFS_NO_UPDATE_CHECK` is set, or for exempt commands (including the TUI).
pub(crate) fn start_background_check(args: &[std::ffi::OsString], agent: bool) {
    if !notify_eligible(args, agent, io::stderr().is_terminal()) {
        return;
    }
    let path = update_cache_path();
    let cached = read_cache(&path);
    let now = unix_now();
    if !cached.latest_version.is_empty()
        && now.saturating_sub(cached.checked_at_unix) < CHECK_INTERVAL_SECS
    {
        return;
    }
    let token = env::var("GITHUB_TOKEN").ok().filter(|s| !s.is_empty());
    let _ = thread::Builder::new()
        .name("necrofs-update-check".into())
        .spawn(move || {
            let client = build_agent(NOTIFY_TIMEOUT, true);
            if let Ok(rel) =
                fetch_latest_release(&client, DEFAULT_API_BASE, DEFAULT_REPO, token.as_deref())
            {
                let _ = write_cache(
                    &path,
                    &UpdateCache {
                        checked_at_unix: unix_now(),
                        latest_version: rel.version().to_owned(),
                    },
                );
            }
        });
}

/// Prints a one-line upgrade notice to stderr from the local cache if a newer release is
/// known. Performs no network I/O and stays silent offline, in `--agent` mode, and in pipes.
pub(crate) fn maybe_notify(args: &[std::ffi::OsString], agent: bool) {
    if !notify_eligible(args, agent, io::stderr().is_terminal()) {
        return;
    }
    let cached = read_cache(&update_cache_path());
    if let Some(line) = notice_text(&cached.latest_version, env!("CARGO_PKG_VERSION")) {
        let _ = writeln!(io::stderr(), "\n{line}");
    }
}

fn notify_eligible(args: &[std::ffi::OsString], agent: bool, stderr_is_tty: bool) -> bool {
    if agent || !stderr_is_tty {
        return false;
    }
    if env::var_os("NECROFS_NO_UPDATE_CHECK").is_some_and(|v| !v.is_empty()) {
        return false;
    }
    let Some(first) = args.get(1).and_then(|s| s.to_str()) else {
        // Bare `necrofs` opens the TUI; never print stderr notices over it.
        return false;
    };
    !matches!(
        first,
        "update"
            | "self-update"
            | "tui"
            | "help"
            | "agent-guide"
            | "schema"
            | "explain"
            | "--version"
            | "-V"
            | "--help"
            | "-h"
    )
}

fn notice_text(latest: &str, current: &str) -> Option<String> {
    if !latest.is_empty() && compare_versions(latest, current).is_gt() {
        Some(format!(
            "necrofs {latest} is available (you have {current}). Run 'necrofs update' to upgrade."
        ))
    } else {
        None
    }
}

fn build_agent(timeout: Duration, https_only: bool) -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .https_only(https_only)
        .user_agent(USER_AGENT)
        .build()
        .into()
}

fn validate_repo(repo: &str) -> Result<()> {
    let mut parts = repo.split('/');
    let (Some(owner), Some(name), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(Error::Usage(format!(
            "invalid --repo {repo:?}: expected OWNER/REPO"
        )));
    };
    let ok = |s: &str| {
        !s.is_empty()
            && s != "."
            && s != ".."
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    if ok(owner) && ok(name) {
        Ok(())
    } else {
        Err(Error::Usage(format!(
            "invalid --repo {repo:?}: expected OWNER/REPO"
        )))
    }
}

fn validate_tag(tag: &str) -> Result<()> {
    let ok = !tag.is_empty()
        && tag != "."
        && tag != ".."
        && tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'));
    if ok {
        Ok(())
    } else {
        Err(Error::Usage(format!("invalid release tag {tag:?}")))
    }
}

fn fetch_latest_release(
    client: &ureq::Agent,
    api_base: &str,
    repo: &str,
    token: Option<&str>,
) -> Result<Release> {
    let url = format!(
        "{}/repos/{repo}/releases/latest",
        api_base.trim_end_matches('/')
    );
    fetch_release(client, &url, token)
}

fn fetch_release_by_tag(
    client: &ureq::Agent,
    api_base: &str,
    repo: &str,
    tag: &str,
    token: Option<&str>,
) -> Result<Release> {
    let url = format!(
        "{}/repos/{repo}/releases/tags/{tag}",
        api_base.trim_end_matches('/')
    );
    fetch_release(client, &url, token)
}

fn fetch_release(client: &ureq::Agent, url: &str, token: Option<&str>) -> Result<Release> {
    let mut req = client
        .get(url)
        .header("Accept", "application/vnd.github+json");
    if let Some(t) = token {
        req = req.header("Authorization", &format!("Bearer {t}"));
    }
    let resp = req
        .call()
        .map_err(|e| Error::Invalid(format!("look up release: {e}")))?;
    let bytes = read_bounded(
        resp.into_body().into_reader(),
        MAX_API_BYTES,
        "release API response",
    )?;
    let rel: Release = serde_json::from_slice(&bytes)
        .map_err(|e| Error::Invalid(format!("decode release: {e}")))?;
    if rel.tag_name.trim().is_empty() {
        return Err(Error::Invalid("release has no tag".into()));
    }
    Ok(rel)
}

fn fetch_checksums(client: &ureq::Agent, rel: &Release) -> Result<BTreeMap<String, String>> {
    let asset = rel.find_asset("SHA256SUMS").ok_or_else(|| {
        Error::Invalid(format!("release {} has no SHA256SUMS asset", rel.tag_name))
    })?;
    let resp = client
        .get(&asset.browser_download_url)
        .call()
        .map_err(|e| Error::Invalid(format!("download SHA256SUMS: {e}")))?;
    let body = read_bounded(resp.into_body().into_reader(), MAX_SUMS_BYTES, "SHA256SUMS")?;
    let text = String::from_utf8(body)
        .map_err(|e| Error::Invalid(format!("SHA256SUMS is not UTF-8: {e}")))?;
    Ok(parse_checksums(&text))
}

fn parse_checksums(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        if let (Some(hash), Some(raw_name), None) = (fields.next(), fields.next(), fields.next()) {
            let clean = raw_name.trim_start_matches('*').trim_start_matches("./");
            if hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) && !clean.is_empty()
            {
                out.insert(clean.to_owned(), hash.to_ascii_lowercase());
            }
        }
    }
    out
}

/// Maps `(os, arch)` to the release archive filename produced by `scripts/package.py`.
fn asset_name_for(version: &str, os: &str, arch: &str) -> Result<String> {
    let (target, ext) = match (os, arch) {
        ("linux", "x86_64") => ("x86_64-unknown-linux-musl", "tar.gz"),
        ("linux", "aarch64") => ("aarch64-unknown-linux-musl", "tar.gz"),
        ("macos", "aarch64") => ("aarch64-apple-darwin", "tar.gz"),
        ("macos", "x86_64") => ("x86_64-apple-darwin", "tar.gz"),
        ("windows", "x86_64") => ("x86_64-pc-windows-msvc", "zip"),
        _ => {
            return Err(Error::Invalid(format!("no release build for {os}/{arch}")));
        }
    };
    Ok(format!("necrofs-{version}-{target}.{ext}"))
}

fn current_target_asset(version: &str) -> Result<String> {
    asset_name_for(version, env::consts::OS, env::consts::ARCH)
}

/// Compares dotted numeric versions (`v` prefix and any `-`/`+` suffix ignored).
fn compare_versions(a: &str, b: &str) -> std::cmp::Ordering {
    let an = version_fields(a);
    let bn = version_fields(b);
    let len = an.len().max(bn.len());
    for i in 0..len {
        let x = an.get(i).copied().unwrap_or(0);
        let y = bn.get(i).copied().unwrap_or(0);
        if x != y {
            return x.cmp(&y);
        }
    }
    std::cmp::Ordering::Equal
}

fn version_fields(v: &str) -> Vec<u64> {
    let trimmed = v.trim().trim_start_matches('v');
    let core = trimmed.split(['-', '+']).next().unwrap_or(trimmed);
    core.split('.')
        .map(|part| part.parse::<u64>().unwrap_or(0))
        .collect()
}

fn download_verified(
    client: &ureq::Agent,
    asset: &Asset,
    want_sha: &str,
    show_progress: bool,
) -> Result<tempfile::NamedTempFile> {
    let resp = client
        .get(&asset.browser_download_url)
        .call()
        .map_err(|e| Error::Invalid(format!("download {}: {e}", asset.name)))?;
    let mut reader = resp.into_body().into_reader();
    let mut tmp = tempfile::Builder::new()
        .prefix(".necrofs-archive-")
        .tempfile()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_ARCHIVE_BYTES {
            return Err(Error::Invalid(format!(
                "download {} exceeds maximum size ({} bytes)",
                asset.name, MAX_ARCHIVE_BYTES
            )));
        }
        let chunk = &buf[..n];
        tmp.write_all(chunk)?;
        hasher.update(chunk);
    }
    tmp.flush()?;
    if show_progress {
        let _ = writeln!(
            io::stderr(),
            "downloaded {} ({})",
            asset.name,
            human_bytes(total)
        );
    }
    let got = hex_lower(&hasher.finalize());
    if !got.eq_ignore_ascii_case(want_sha) {
        return Err(Error::Invalid(format!(
            "checksum mismatch for {}: got {got}, want {want_sha}",
            asset.name
        )));
    }
    Ok(tmp)
}

fn extract_binary_to_temp(
    archive_path: &Path,
    asset_name: &str,
    dest_dir: &Path,
) -> Result<tempfile::NamedTempFile> {
    let mut out = tempfile::Builder::new()
        .prefix(".necrofs-update-")
        .tempfile_in(dest_dir)?;
    if asset_name.ends_with(".zip") {
        extract_from_zip(archive_path, "necrofs.exe", out.as_file_mut())?;
    } else if asset_name.ends_with(".tar.gz") {
        extract_from_tar_gz(archive_path, "necrofs", out.as_file_mut())?;
    } else {
        return Err(Error::Invalid(format!(
            "unsupported release archive format: {asset_name}"
        )));
    }
    out.as_file_mut().flush()?;
    set_executable_mode(out.path())?;
    Ok(out)
}

#[cfg(unix)]
fn extract_from_tar_gz(archive_path: &Path, wanted_file: &str, out: &mut File) -> Result<()> {
    let file = File::open(archive_path)?;
    let gz = flate2::read::GzDecoder::new(file);
    let mut tar = tar::Archive::new(gz);
    for entry in tar.entries()? {
        let mut entry = entry?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path = entry.path()?;
        if archive_entry_matches(&path.to_string_lossy(), wanted_file) {
            copy_bounded(&mut entry, out, MAX_BINARY_BYTES, wanted_file)?;
            return Ok(());
        }
    }
    Err(Error::Invalid(format!(
        "archive does not contain {wanted_file}"
    )))
}

#[cfg(not(unix))]
fn extract_from_tar_gz(_archive_path: &Path, _wanted_file: &str, _out: &mut File) -> Result<()> {
    Err(Error::Invalid(
        "tar.gz release archives are only used on Unix platforms".into(),
    ))
}

/// Extracts `wanted_file` from a standard ZIP archive (STORED or DEFLATE) without external crates.
fn extract_from_zip(archive_path: &Path, wanted_file: &str, out: &mut File) -> Result<()> {
    let mut file = File::open(archive_path)?;
    let file_len = file.metadata()?.len();
    if file_len < 22 {
        return Err(Error::Invalid("zip archive is truncated".into()));
    }
    // Search the trailing <= 65,557 bytes for the End of Central Directory signature (0x06054b50).
    let tail_len = file_len.min(65_557) as usize;
    let tail_start = file_len - tail_len as u64;
    file.seek(SeekFrom::Start(tail_start))?;
    let mut tail = vec![0u8; tail_len];
    file.read_exact(&mut tail)?;

    let eocd_rel = (0..=tail_len.saturating_sub(22))
        .rev()
        .find(|&i| {
            tail.get(i..i + 4) == Some(b"PK\x05\x06") && {
                let comment_len = read_u16_le(&tail, i + 20).unwrap_or(u16::MAX) as usize;
                i + 22 + comment_len == tail_len
            }
        })
        .ok_or_else(|| {
            Error::Invalid("zip archive missing end-of-central-directory record".into())
        })?;

    let entry_count = read_u16_le(&tail, eocd_rel + 10).unwrap_or(0) as usize;
    let cd_size = read_u32_le(&tail, eocd_rel + 12).unwrap_or(0) as u64;
    let cd_offset = read_u32_le(&tail, eocd_rel + 16).unwrap_or(0) as u64;
    if cd_offset.saturating_add(cd_size) > file_len || cd_size > 8 * 1024 * 1024 {
        return Err(Error::Invalid(
            "zip central directory bounds are invalid".into(),
        ));
    }

    file.seek(SeekFrom::Start(cd_offset))?;
    let mut cd = vec![0u8; cd_size as usize];
    file.read_exact(&mut cd)?;

    let mut pos = 0usize;
    for _ in 0..entry_count {
        if cd.get(pos..pos + 4) != Some(b"PK\x01\x02") || pos + 46 > cd.len() {
            return Err(Error::Invalid(
                "zip central directory entry is malformed".into(),
            ));
        }
        let method = read_u16_le(&cd, pos + 10).unwrap_or(u16::MAX);
        let expected_crc = read_u32_le(&cd, pos + 16).unwrap_or(0);
        let comp_size = read_u32_le(&cd, pos + 20).unwrap_or(0) as u64;
        let uncomp_size = read_u32_le(&cd, pos + 24).unwrap_or(0) as u64;
        let name_len = read_u16_le(&cd, pos + 28).unwrap_or(0) as usize;
        let extra_len = read_u16_le(&cd, pos + 30).unwrap_or(0) as usize;
        let comment_len = read_u16_le(&cd, pos + 32).unwrap_or(0) as usize;
        let local_offset = read_u32_le(&cd, pos + 42).unwrap_or(0) as u64;

        let name_end = pos.saturating_add(46).saturating_add(name_len);
        let next_pos = name_end
            .saturating_add(extra_len)
            .saturating_add(comment_len);
        if next_pos > cd.len() {
            return Err(Error::Invalid(
                "zip central directory entry overflows table".into(),
            ));
        }
        let name = String::from_utf8_lossy(&cd[pos + 46..name_end]);
        pos = next_pos;

        if !archive_entry_matches(&name, wanted_file) {
            continue;
        }
        if uncomp_size > MAX_BINARY_BYTES || comp_size > MAX_ARCHIVE_BYTES {
            return Err(Error::Invalid(format!(
                "zip entry {wanted_file} exceeds size limit"
            )));
        }
        if local_offset.saturating_add(30) > file_len {
            return Err(Error::Invalid(
                "zip local header offset is out of range".into(),
            ));
        }
        file.seek(SeekFrom::Start(local_offset))?;
        let mut lfh = [0u8; 30];
        file.read_exact(&mut lfh)?;
        if &lfh[0..4] != b"PK\x03\x04" {
            return Err(Error::Invalid(
                "zip local file header signature mismatch".into(),
            ));
        }
        let lfh_name_len = read_u16_le(&lfh, 26).unwrap_or(0) as u64;
        let lfh_extra_len = read_u16_le(&lfh, 28).unwrap_or(0) as u64;
        let data_offset = local_offset
            .saturating_add(30)
            .saturating_add(lfh_name_len)
            .saturating_add(lfh_extra_len);
        if data_offset.saturating_add(comp_size) > file_len {
            return Err(Error::Invalid("zip entry data overflows archive".into()));
        }
        file.seek(SeekFrom::Start(data_offset))?;
        let mut limited = Read::by_ref(&mut file).take(comp_size);
        let (written, crc) = match method {
            0 => copy_bounded_with_crc(&mut limited, out, MAX_BINARY_BYTES, wanted_file)?,
            8 => {
                let mut decoder = DeflateDecoder::new(limited);
                copy_bounded_with_crc(&mut decoder, out, MAX_BINARY_BYTES, wanted_file)?
            }
            other => {
                return Err(Error::Invalid(format!(
                    "unsupported zip compression method {other}"
                )));
            }
        };
        if written != uncomp_size {
            return Err(Error::Invalid(format!(
                "zip entry {wanted_file} size mismatch: extracted {written}, expected {uncomp_size}"
            )));
        }
        if crc != expected_crc {
            return Err(Error::Invalid(format!(
                "zip entry {wanted_file} CRC-32 mismatch: got {crc:#010x}, expected {expected_crc:#010x}"
            )));
        }
        return Ok(());
    }
    Err(Error::Invalid(format!(
        "archive does not contain {wanted_file}"
    )))
}

fn archive_entry_matches(entry_path: &str, wanted_file: &str) -> bool {
    let clean = entry_path.replace('\\', "/");
    let clean = clean.trim_start_matches("./");
    if clean.starts_with('/') || clean.split('/').any(|p| p == "..") {
        return false;
    }
    let parts: Vec<&str> = clean.split('/').filter(|p| !p.is_empty()).collect();
    matches!(parts.as_slice(), [name] | [_, name] if *name == wanted_file)
}

fn read_u16_le(buf: &[u8], offset: usize) -> Option<u16> {
    let b: [u8; 2] = buf.get(offset..offset + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(b))
}

fn read_u32_le(buf: &[u8], offset: usize) -> Option<u32> {
    let b: [u8; 4] = buf.get(offset..offset + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(b))
}

#[cfg(unix)]
fn copy_bounded<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    max: u64,
    label: &str,
) -> Result<u64> {
    let (n, _) = copy_bounded_with_crc(reader, writer, max, label)?;
    Ok(n)
}

fn copy_bounded_with_crc<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    max: u64,
    label: &str,
) -> Result<(u64, u32)> {
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    let mut crc = Crc::new();
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max {
            return Err(Error::Invalid(format!(
                "{label} exceeds maximum size ({max} bytes)"
            )));
        }
        let chunk = &buf[..n];
        writer.write_all(chunk)?;
        crc.update(chunk);
    }
    Ok((total, crc.sum()))
}

fn read_bounded<R: Read>(mut reader: R, max: u64, label: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if (out.len() as u64).saturating_add(n as u64) > max {
            return Err(Error::Invalid(format!(
                "{label} exceeds maximum size ({max} bytes)"
            )));
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

#[cfg(unix)]
fn set_executable_mode(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_executable_mode(_path: &Path) -> Result<()> {
    Ok(())
}

fn resolve_executable() -> Result<PathBuf> {
    let exe = env::current_exe()?;
    Ok(fs::canonicalize(&exe).unwrap_or(exe))
}

/// Replaces `dest` with `src`. On Unix this is an atomic rename; on Windows the running
/// executable is moved to `<dest>.old` first, with rollback if the second rename fails.
fn replace_executable(dest: &Path, src: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        let mut old_os = dest.as_os_str().to_os_string();
        old_os.push(".old");
        let old = PathBuf::from(old_os);
        let _ = fs::remove_file(&old);
        fs::rename(dest, &old)?;
        if let Err(err) = fs::rename(src, dest) {
            let _ = fs::rename(&old, dest);
            return Err(err.into());
        }
        let _ = fs::remove_file(&old);
        Ok(())
    }
    #[cfg(not(windows))]
    {
        fs::rename(src, dest)?;
        Ok(())
    }
}

fn permission_hint(err: Error, target: &Path, repo: &str, action: &str) -> Error {
    if let Error::Io(io_err) = &err
        && io_err.kind() == io::ErrorKind::PermissionDenied
    {
        return Error::Invalid(format!(
            "cannot {action} {}: {io_err}\nre-run with elevated privileges, or download manually from https://github.com/{repo}/releases",
            target.display()
        ));
    }
    err
}

fn update_cache_path() -> PathBuf {
    user_cache_dir()
        .unwrap_or_else(env::temp_dir)
        .join("necrofs")
        .join("update-check.json")
}

fn user_cache_dir() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        env::var_os("HOME").map(|h| PathBuf::from(h).join("Library").join("Caches"))
    }
    #[cfg(target_os = "windows")]
    {
        env::var_os("LOCALAPPDATA").map(PathBuf::from)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        if let Some(dir) = env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
            return Some(PathBuf::from(dir));
        }
        env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache"))
    }
}

fn read_cache(path: &Path) -> UpdateCache {
    fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn write_cache(path: &Path, cache: &UpdateCache) -> io::Result<()> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    fs::create_dir_all(parent)?;
    let data = serde_json::to_vec(cache).map_err(io::Error::other)?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".update-check-")
        .tempfile_in(parent)?;
    tmp.write_all(&data)?;
    tmp.flush()?;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn human_bytes(n: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    if n >= 1024 * 1024 {
        format!("{:.1} MiB", n as f64 / MIB)
    } else if n >= 1024 {
        format!("{:.1} KiB", n as f64 / KIB)
    } else {
        format!("{n} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use flate2::write::GzEncoder;
    use flate2::{Compression, write::DeflateEncoder};
    use std::cmp::Ordering;
    use std::ffi::OsString;
    use std::net::TcpListener;

    #[test]
    fn compares_versions_like_hftools() {
        assert_eq!(compare_versions("0.4.0", "0.3.0"), Ordering::Greater);
        assert_eq!(compare_versions("v0.4.0", "0.4.0"), Ordering::Equal);
        assert_eq!(compare_versions("0.10.0", "0.9.9"), Ordering::Greater);
        assert_eq!(compare_versions("0.4.0-rc1", "0.4.0"), Ordering::Equal);
        assert_eq!(compare_versions("0.3.9", "0.4.0"), Ordering::Less);
        assert_eq!(compare_versions("1.0", "1.0.0"), Ordering::Equal);
    }

    #[test]
    fn maps_every_release_target_and_rejects_unknown() {
        assert_eq!(
            asset_name_for("0.4.0", "linux", "x86_64").unwrap(),
            "necrofs-0.4.0-x86_64-unknown-linux-musl.tar.gz"
        );
        assert_eq!(
            asset_name_for("0.4.0", "linux", "aarch64").unwrap(),
            "necrofs-0.4.0-aarch64-unknown-linux-musl.tar.gz"
        );
        assert_eq!(
            asset_name_for("0.4.0", "macos", "aarch64").unwrap(),
            "necrofs-0.4.0-aarch64-apple-darwin.tar.gz"
        );
        assert_eq!(
            asset_name_for("0.4.0", "macos", "x86_64").unwrap(),
            "necrofs-0.4.0-x86_64-apple-darwin.tar.gz"
        );
        assert_eq!(
            asset_name_for("0.4.0", "windows", "x86_64").unwrap(),
            "necrofs-0.4.0-x86_64-pc-windows-msvc.zip"
        );
        assert!(asset_name_for("0.4.0", "freebsd", "x86_64").is_err());
    }

    #[test]
    fn parses_sha256sums_lines() {
        let sum_a = "a".repeat(64);
        let sum_b = "B".repeat(64);
        let text = format!(
            "{sum_a}  necrofs-0.4.0-x86_64-unknown-linux-musl.tar.gz\n\
             {sum_b} *./necrofs-0.4.0-x86_64-pc-windows-msvc.zip\n\
             not-a-hash  ignored.bin\n"
        );
        let sums = parse_checksums(&text);
        assert_eq!(sums.len(), 2);
        assert_eq!(
            sums["necrofs-0.4.0-x86_64-unknown-linux-musl.tar.gz"],
            sum_a
        );
        assert_eq!(
            sums["necrofs-0.4.0-x86_64-pc-windows-msvc.zip"],
            "b".repeat(64)
        );
    }

    #[test]
    fn validates_repo_and_tag() {
        assert!(validate_repo("ziozzang/necrofs").is_ok());
        assert!(validate_repo("a-b.c/d_e").is_ok());
        assert!(validate_repo("../evil").is_err());
        assert!(validate_repo("onlyone").is_err());
        assert!(validate_repo("a/b/c").is_err());
        assert!(validate_tag("v0.4.0").is_ok());
        assert!(validate_tag("v0.4.0-rc.1").is_ok());
        assert!(validate_tag("../bad").is_err());
        assert!(validate_tag("v0.4.0?x=1").is_err());
    }

    #[test]
    fn notice_and_eligibility_rules() {
        assert!(
            notice_text("0.5.0", "0.4.0")
                .unwrap()
                .contains("Run 'necrofs update' to upgrade.")
        );
        assert!(notice_text("0.4.0", "0.4.0").is_none());
        assert!(notice_text("0.3.0", "0.4.0").is_none());

        let os = |s: &[&str]| s.iter().map(OsString::from).collect::<Vec<_>>();
        assert!(!notify_eligible(&os(&["necrofs", "scan"]), true, true));
        assert!(!notify_eligible(&os(&["necrofs", "scan"]), false, false));
        assert!(!notify_eligible(&os(&["necrofs"]), false, true));
        assert!(!notify_eligible(&os(&["necrofs", "tui"]), false, true));
        assert!(!notify_eligible(&os(&["necrofs", "update"]), false, true));
        assert!(!notify_eligible(
            &os(&["necrofs", "self-update"]),
            false,
            true
        ));
        assert!(!notify_eligible(
            &os(&["necrofs", "--version"]),
            false,
            true
        ));
        if env::var_os("NECROFS_NO_UPDATE_CHECK").is_none() {
            assert!(notify_eligible(&os(&["necrofs", "devices"]), false, true));
        }
    }

    #[test]
    fn cache_roundtrip_is_atomic() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("necrofs").join("update-check.json");
        let want = UpdateCache {
            checked_at_unix: 1_700_000_000,
            latest_version: "0.4.1".into(),
        };
        write_cache(&path, &want).unwrap();
        let got = read_cache(&path);
        assert_eq!(got.checked_at_unix, want.checked_at_unix);
        assert_eq!(got.latest_version, want.latest_version);
    }

    fn make_zip(entry_name: &str, payload: &[u8], deflate: bool) -> Vec<u8> {
        let mut crc = Crc::new();
        crc.update(payload);
        let crc_val = crc.sum();
        let (method, comp): (u16, Vec<u8>) = if deflate {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
            enc.write_all(payload).unwrap();
            (8, enc.finish().unwrap())
        } else {
            (0, payload.to_vec())
        };
        let mut out = Vec::new();
        let name_bytes = entry_name.as_bytes();
        // Local file header
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc_val.to_le_bytes());
        out.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(&comp);

        let cd_offset = out.len() as u32;
        // Central directory entry
        out.extend_from_slice(b"PK\x01\x02");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc_val.to_le_bytes());
        out.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(name_bytes);

        let cd_size = out.len() as u32 - cd_offset;
        // EOCD
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[cfg(unix)]
    fn make_tar_gz(entry_name: &str, payload: &[u8]) -> Vec<u8> {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut builder = tar::Builder::new(&mut gz);
            let mut header = tar::Header::new_gnu();
            header.set_size(payload.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder
                .append_data(&mut header, entry_name, payload)
                .unwrap();
            builder.finish().unwrap();
        }
        gz.finish().unwrap()
    }

    #[test]
    fn extracts_zip_stored_and_deflated_and_rejects_bad_crc() {
        let dir = tempfile::tempdir().unwrap();
        let payload = b"MZ-fake-necrofs-windows-binary-0123456789".repeat(20);
        for deflate in [false, true] {
            let zip_bytes = make_zip(
                "necrofs-0.4.0-x86_64-pc-windows-msvc/necrofs.exe",
                &payload,
                deflate,
            );
            let zip_path = dir.path().join(format!("test-{deflate}.zip"));
            fs::write(&zip_path, &zip_bytes).unwrap();
            let tmp = extract_binary_to_temp(
                &zip_path,
                "necrofs-0.4.0-x86_64-pc-windows-msvc.zip",
                dir.path(),
            )
            .unwrap();
            assert_eq!(fs::read(tmp.path()).unwrap(), payload);
        }

        // Corrupt a byte in the stored payload and ensure CRC check rejects it.
        let mut bad = make_zip(
            "necrofs-0.4.0-x86_64-pc-windows-msvc/necrofs.exe",
            &payload,
            false,
        );
        let data_pos = 30 + "necrofs-0.4.0-x86_64-pc-windows-msvc/necrofs.exe".len();
        bad[data_pos] ^= 0xff;
        let bad_path = dir.path().join("bad.zip");
        fs::write(&bad_path, &bad).unwrap();
        assert!(
            extract_binary_to_temp(
                &bad_path,
                "necrofs-0.4.0-x86_64-pc-windows-msvc.zip",
                dir.path()
            )
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn extracts_tar_gz_and_blocks_path_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let payload = b"#!/bin/sh\necho necrofs 0.4.1\n";
        let bytes = make_tar_gz("necrofs-0.4.1-x86_64-unknown-linux-musl/necrofs", payload);
        let path = dir.path().join("release.tar.gz");
        fs::write(&path, &bytes).unwrap();
        let tmp = extract_binary_to_temp(
            &path,
            "necrofs-0.4.1-x86_64-unknown-linux-musl.tar.gz",
            dir.path(),
        )
        .unwrap();
        assert_eq!(fs::read(tmp.path()).unwrap(), payload);
        assert!(!archive_entry_matches("../necrofs", "necrofs"));
        assert!(!archive_entry_matches("/etc/necrofs", "necrofs"));
    }

    #[test]
    fn end_to_end_verified_update_and_checksum_mismatch_refusal() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join(if cfg!(windows) {
            "necrofs.exe"
        } else {
            "necrofs"
        });
        fs::write(&exe, b"old-binary").unwrap();

        let new_bin = b"new-necrofs-0.4.1-binary";
        let (asset_name, archive_bytes) = if cfg!(windows) {
            let name = "necrofs-0.4.1-x86_64-pc-windows-msvc.zip".to_owned();
            let data = make_zip(
                "necrofs-0.4.1-x86_64-pc-windows-msvc/necrofs.exe",
                new_bin,
                true,
            );
            (name, data)
        } else {
            #[cfg(unix)]
            {
                let name = "necrofs-0.4.1-x86_64-unknown-linux-musl.tar.gz".to_owned();
                let data = make_tar_gz("necrofs-0.4.1-x86_64-unknown-linux-musl/necrofs", new_bin);
                (name, data)
            }
            #[cfg(not(unix))]
            unreachable!()
        };
        let sha = hex_lower(&Sha256::digest(&archive_bytes));
        let sums = format!("{sha}  {asset_name}\n").into_bytes();

        // 1. Checksum mismatch must fail and leave `exe` untouched.
        let listener_bad = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr_bad = listener_bad.local_addr().unwrap();
        let base_bad = format!("http://{addr_bad}");
        let rel_bad = serde_json::json!({
            "tag_name": "v0.4.1",
            "body": "notes",
            "assets": [
                {"name": &asset_name, "browser_download_url": format!("{base_bad}/dl/{asset_name}"), "size": archive_bytes.len()},
                {"name": "SHA256SUMS", "browser_download_url": format!("{base_bad}/dl/SHA256SUMS"), "size": 90}
            ]
        })
        .to_string()
        .into_bytes();
        let bad_sums2 = format!("{}  {asset_name}\n", "0".repeat(64)).into_bytes();
        let asset_dl_path = format!("/dl/{asset_name}");
        let archive_clone = archive_bytes.clone();
        let t_bad = thread::spawn(move || {
            let routes = [
                (
                    "/repos/ziozzang/necrofs/releases/latest".to_owned(),
                    rel_bad,
                ),
                ("/dl/SHA256SUMS".to_owned(), bad_sums2),
                (asset_dl_path, archive_clone),
            ];
            for _ in 0..3 {
                let (mut stream, _) = listener_bad.accept().unwrap();
                let mut req_buf = [0u8; 4096];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let first = String::from_utf8_lossy(&req_buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_owned();
                let req_path = first.split_whitespace().nth(1).unwrap_or("");
                let (_, body) = routes.iter().find(|(p, _)| p == req_path).unwrap();
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(hdr.as_bytes());
                let _ = stream.write_all(body);
            }
        });
        let client = build_agent(Duration::from_secs(10), false);
        let args = UpdateArgs {
            check: false,
            force: false,
            version: None,
            repo: DEFAULT_REPO.into(),
        };
        let err = run_with_client(
            &client,
            &base_bad,
            &args,
            "0.4.0",
            None,
            |_| Ok(asset_name.clone()),
            || Ok(exe.clone()),
            Output {
                agent: false,
                stream: false,
                stop_after: None,
                command: "update",
            },
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("checksum mismatch"),
            "unexpected error: {err}"
        );
        assert_eq!(fs::read(&exe).unwrap(), b"old-binary");
        t_bad.join().unwrap();

        // 2. Valid SHA256SUMS must verify, unpack, and replace `exe`.
        let listener_ok = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr_ok = listener_ok.local_addr().unwrap();
        let base_ok = format!("http://{addr_ok}");
        let rel_ok = serde_json::json!({
            "tag_name": "v0.4.1",
            "body": "Release 0.4.1 notes",
            "assets": [
                {"name": &asset_name, "browser_download_url": format!("{base_ok}/dl/{asset_name}"), "size": archive_bytes.len()},
                {"name": "SHA256SUMS", "browser_download_url": format!("{base_ok}/dl/SHA256SUMS"), "size": sums.len()}
            ]
        })
        .to_string()
        .into_bytes();
        let asset_dl_path2 = format!("/dl/{asset_name}");
        let t_ok = thread::spawn(move || {
            let routes = [
                ("/repos/ziozzang/necrofs/releases/latest".to_owned(), rel_ok),
                ("/dl/SHA256SUMS".to_owned(), sums),
                (asset_dl_path2, archive_bytes),
            ];
            for _ in 0..3 {
                let (mut stream, _) = listener_ok.accept().unwrap();
                let mut req_buf = [0u8; 4096];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let first = String::from_utf8_lossy(&req_buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_owned();
                let req_path = first.split_whitespace().nth(1).unwrap_or("");
                let (_, body) = routes.iter().find(|(p, _)| p == req_path).unwrap();
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(hdr.as_bytes());
                let _ = stream.write_all(body);
            }
        });
        run_with_client(
            &client,
            &base_ok,
            &args,
            "0.4.0",
            None,
            |_| Ok(asset_name.clone()),
            || Ok(exe.clone()),
            Output {
                agent: false,
                stream: false,
                stop_after: None,
                command: "update",
            },
        )
        .unwrap();
        assert_eq!(fs::read(&exe).unwrap(), new_bin);
        t_ok.join().unwrap();
    }
}
