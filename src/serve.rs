//! Strictly read-only HTTP/1.1 byte-range evidence server (`necrofs serve`).
//!
//! Exposes a disk, partition, raw image, virtual/forensic container, or unlocked volume
//! strictly read-only over HTTP/1.1 `HEAD` and `GET` (with RFC 9110 `Range: bytes=...`
//! support) using only the Rust standard library and zero extra crates.
//!
//! Security rules:
//! - Strictly read-only: any method other than `GET` or `HEAD` (`PUT`, `POST`, `DELETE`, etc.)
//!   immediately receives `405 Method Not Allowed`.
//! - Refuses binding non-loopback addresses without Bearer token authentication unless
//!   `--allow-unauthenticated` is explicitly supplied.
//! - Bearer tokens are compared in constant time via `volmgr::crypto::ct_eq`, zeroized on drop,
//!   and never printed or logged.

#[cfg(feature = "cli")]
use crate::agent::Output;
#[cfg(feature = "cli")]
use crate::disk::Selection;
#[cfg(feature = "cli")]
use crate::disk::volmgr::SecretString;
#[cfg(feature = "cli")]
use crate::disk::volmgr::crypto::ct_eq;
#[cfg(feature = "cli")]
use crate::error::{Error, Result};
#[cfg(feature = "cli")]
use crate::safety::reader::BlockReader;
#[cfg(feature = "cli")]
use clap::Args;
#[cfg(feature = "cli")]
use serde_json::json;
#[cfg(feature = "cli")]
use std::{
    collections::BTreeSet,
    io::{self, BufRead, BufReader, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::PathBuf,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::Duration,
};

#[cfg(feature = "cli")]
const STREAM_CHUNK: usize = 64 * 1024;
#[cfg(feature = "cli")]
const MAX_HEADER_LINE: usize = 8 * 1024;
#[cfg(feature = "cli")]
const MAX_HEADERS: usize = 64;
#[cfg(feature = "cli")]
const MAX_HEADER_BYTES: usize = 64 * 1024;
#[cfg(feature = "cli")]
const MAX_CONCURRENT_CONNS: usize = 32;
#[cfg(feature = "cli")]
const CONN_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// CLI arguments for `necrofs serve`.
#[cfg(feature = "cli")]
#[derive(Args)]
pub(crate) struct ServeArgs {
    /// Disk, partition, raw image, or supported container to serve strictly read-only.
    #[arg(long)]
    pub source: PathBuf,
    #[command(flatten)]
    pub region: Selection,
    /// Socket address to bind (default: 127.0.0.1:8787). Use :0 for an ephemeral port.
    #[arg(long, default_value = "127.0.0.1:8787", value_name = "ADDR")]
    pub bind: String,
    /// Serve strictly read-only (always enforced; accepted explicitly).
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub read_only: bool,
    /// Require this Bearer token (prefer --token-file or NECROFS_SERVE_TOKEN). Never echoed.
    #[arg(long, value_name = "SECRET", conflicts_with = "token_file")]
    pub token: Option<SecretString>,
    /// Read a required Bearer token from this file (strips one trailing newline).
    #[arg(long, value_name = "PATH", conflicts_with = "token")]
    pub token_file: Option<PathBuf>,
    /// Explicitly allow binding a non-loopback address without authentication.
    #[arg(long)]
    pub allow_unauthenticated: bool,
    /// Stop cleanly after handling this many HTTP requests (useful for bounded runs and tests).
    #[arg(long, value_name = "N")]
    pub max_requests: Option<usize>,
    /// Emit the listening announcement as JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RangeOutcome {
    /// No `Range` header present: serve the whole resource (`200 OK`).
    Full,
    /// Inclusive `[start, end]` byte interval (`206 Partial Content`).
    Partial(u64, u64),
    /// Malformed or out-of-bounds byte range (`416 Range Not Satisfiable`).
    Unsatisfiable,
}

/// Parse an RFC 9110 single `bytes=` range header against `total_size`.
pub(crate) fn parse_byte_range(header: Option<&str>, total_size: u64) -> RangeOutcome {
    let Some(raw) = header else {
        return RangeOutcome::Full;
    };
    let trimmed = raw.trim();
    let Some(spec) = trimmed
        .strip_prefix("bytes=")
        .or_else(|| trimmed.strip_prefix("BYTES="))
    else {
        return RangeOutcome::Unsatisfiable;
    };
    let spec = spec.trim();
    // Reject multi-range requests (comma-separated).
    if spec.is_empty() || spec.contains(',') || total_size == 0 {
        return RangeOutcome::Unsatisfiable;
    }
    let Some((s_str, e_str)) = spec.split_once('-') else {
        return RangeOutcome::Unsatisfiable;
    };
    let s_str = s_str.trim();
    let e_str = e_str.trim();
    match (s_str.is_empty(), e_str.is_empty()) {
        (true, true) => RangeOutcome::Unsatisfiable,
        // Suffix range: `-N` (last N bytes).
        (true, false) => {
            let Ok(suffix) = e_str.parse::<u64>() else {
                return RangeOutcome::Unsatisfiable;
            };
            if suffix == 0 {
                return RangeOutcome::Unsatisfiable;
            }
            let start = total_size.saturating_sub(suffix);
            RangeOutcome::Partial(start, total_size - 1)
        }
        // Open-ended range: `start-`.
        (false, true) => {
            let Ok(start) = s_str.parse::<u64>() else {
                return RangeOutcome::Unsatisfiable;
            };
            if start >= total_size {
                return RangeOutcome::Unsatisfiable;
            }
            RangeOutcome::Partial(start, total_size - 1)
        }
        // Bounded range: `start-end`.
        (false, false) => {
            let (Ok(start), Ok(end)) = (s_str.parse::<u64>(), e_str.parse::<u64>()) else {
                return RangeOutcome::Unsatisfiable;
            };
            if start >= total_size || start > end {
                return RangeOutcome::Unsatisfiable;
            }
            RangeOutcome::Partial(start, end.min(total_size - 1))
        }
    }
}

/// Extract a Bearer token from an `Authorization` header value (case-insensitive scheme).
pub(crate) fn extract_bearer_token(header: &str) -> Option<&str> {
    let mut parts = header.trim().split_ascii_whitespace();
    let scheme = parts.next()?;
    let token = parts.next()?;
    if parts.next().is_some() || !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() {
        return None;
    }
    Some(token)
}

#[cfg(feature = "cli")]
struct ConnLimit {
    active: Mutex<usize>,
    ready: Condvar,
    max: usize,
}

#[cfg(feature = "cli")]
impl ConnLimit {
    fn new(max: usize) -> Self {
        Self {
            active: Mutex::new(0),
            ready: Condvar::new(),
            max,
        }
    }

    fn acquire(&self) {
        let mut count = self.active.lock().unwrap_or_else(|e| e.into_inner());
        while *count >= self.max {
            count = self.ready.wait(count).unwrap_or_else(|e| e.into_inner());
        }
        *count += 1;
    }

    fn release(&self) {
        let mut count = self.active.lock().unwrap_or_else(|e| e.into_inner());
        *count = count.saturating_sub(1);
        self.ready.notify_one();
    }

    fn wait_idle(&self) {
        let mut count = self.active.lock().unwrap_or_else(|e| e.into_inner());
        while *count > 0 {
            count = self.ready.wait(count).unwrap_or_else(|e| e.into_inner());
        }
    }
}

#[cfg(feature = "cli")]
struct ServerState {
    reader: Arc<BlockReader>,
    size: u64,
    token: Option<SecretString>,
    allowed_paths: BTreeSet<String>,
    max_requests: Option<usize>,
    handled: AtomicUsize,
    stop: AtomicBool,
    conns: ConnLimit,
}

#[cfg(feature = "cli")]
fn resolve_token(args: &ServeArgs) -> Result<Option<SecretString>> {
    if let Some(path) = &args.token_file {
        return Ok(Some(crate::disk::remote::read_http_token_file(path)?));
    }
    if let Some(tok) = &args.token {
        if tok.as_bytes().is_empty() {
            return Err(Error::Usage("--token must not be empty".into()));
        }
        return Ok(Some(tok.clone()));
    }
    if let Ok(env_val) = std::env::var("NECROFS_SERVE_TOKEN")
        && !env_val.is_empty()
    {
        return Ok(Some(SecretString::from(env_val)));
    }
    Ok(None)
}

#[cfg(feature = "cli")]
fn read_bounded_line(
    reader: &mut BufReader<TcpStream>,
    max_len: usize,
) -> io::Result<Option<String>> {
    let mut buf = Vec::new();
    let mut total = 0usize;
    loop {
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            if total == 0 {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated HTTP header line",
            ));
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            total += take;
            if total > max_len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP header line too long",
                ));
            }
            buf.extend_from_slice(&avail[..take]);
            reader.consume(take);
            break;
        }
        let len = avail.len();
        total += len;
        if total > max_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP header line too long",
            ));
        }
        buf.extend_from_slice(avail);
        reader.consume(len);
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 HTTP header"))
}

#[cfg(feature = "cli")]
fn send_status(
    stream: &mut TcpStream,
    status: &str,
    extra_headers: &[(&str, &str)],
) -> io::Result<()> {
    let mut head = format!("HTTP/1.1 {status}\r\n");
    for &(k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("Content-Length: 0\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n");
    stream.write_all(head.as_bytes())?;
    stream.flush()
}

#[cfg(feature = "cli")]
fn stream_bytes(
    stream: &mut TcpStream,
    reader: &BlockReader,
    start: u64,
    len: u64,
) -> io::Result<()> {
    let mut buf = vec![0u8; STREAM_CHUNK];
    let mut pos = start;
    let mut remaining = len;
    while remaining > 0 {
        let take = remaining.min(STREAM_CHUNK as u64) as usize;
        reader
            .read_shared(pos, &mut buf[..take])
            .map_err(|e| io::Error::other(e.to_string()))?;
        stream.write_all(&buf[..take])?;
        pos += take as u64;
        remaining -= take as u64;
    }
    stream.flush()
}

#[cfg(feature = "cli")]
fn reserve_request(state: &ServerState) -> (bool, bool) {
    let Some(max) = state.max_requests else {
        return (true, false);
    };
    loop {
        let cur = state.handled.load(Ordering::Acquire);
        if cur >= max {
            state.stop.store(true, Ordering::Release);
            return (false, true);
        }
        if state
            .handled
            .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            let is_last = cur + 1 >= max;
            if is_last {
                state.stop.store(true, Ordering::Release);
            }
            return (true, is_last);
        }
    }
}

#[cfg(feature = "cli")]
fn handle_connection(mut stream: TcpStream, state: Arc<ServerState>) {
    let _ = stream.set_read_timeout(Some(CONN_READ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(CONN_READ_TIMEOUT));
    let Ok(cloned) = stream.try_clone() else {
        state.conns.release();
        return;
    };
    let mut reader = BufReader::new(cloned);

    while !state.stop.load(Ordering::Acquire) {
        let Ok(Some(req_line)) = read_bounded_line(&mut reader, MAX_HEADER_LINE) else {
            break;
        };
        let req_trimmed = req_line.trim_end_matches(['\r', '\n']);
        if req_trimmed.is_empty() {
            continue;
        }

        // Read bounded headers before deciding response.
        let mut header_bytes = req_line.len();
        let mut header_count = 0usize;
        let mut range_hdr: Option<String> = None;
        let mut auth_hdr: Option<String> = None;
        let mut conn_close = false;
        let mut bad_headers = false;
        loop {
            let Ok(Some(line)) = read_bounded_line(&mut reader, MAX_HEADER_LINE) else {
                bad_headers = true;
                break;
            };
            header_bytes += line.len();
            if header_bytes > MAX_HEADER_BYTES {
                bad_headers = true;
                break;
            }
            let h = line.trim_end_matches(['\r', '\n']);
            if h.is_empty() {
                break;
            }
            header_count += 1;
            if header_count > MAX_HEADERS {
                bad_headers = true;
                break;
            }
            if let Some((k, v)) = h.split_once(':') {
                let name = k.trim();
                let value = v.trim();
                if name.eq_ignore_ascii_case("range") {
                    range_hdr = Some(value.to_owned());
                } else if name.eq_ignore_ascii_case("authorization") {
                    auth_hdr = Some(value.to_owned());
                } else if name.eq_ignore_ascii_case("connection")
                    && value.to_ascii_lowercase().contains("close")
                {
                    conn_close = true;
                }
            } else {
                bad_headers = true;
                break;
            }
        }

        let (allowed, last_request) = reserve_request(&state);
        if !allowed {
            break;
        }
        if last_request {
            conn_close = true;
        }

        if bad_headers {
            let _ = send_status(&mut stream, "400 Bad Request", &[]);
            break;
        }

        let mut parts = req_trimmed.split_ascii_whitespace();
        let (Some(method), Some(target), Some(version), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            let _ = send_status(&mut stream, "400 Bad Request", &[]);
            break;
        };
        if !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
            let _ = send_status(&mut stream, "400 Bad Request", &[]);
            break;
        }
        if version == "HTTP/1.0" {
            conn_close = true;
        }

        // Strictly read-only: reject PUT/POST/DELETE/PATCH/etc. unconditionally.
        if !matches!(method, "GET" | "HEAD") {
            let _ = send_status(
                &mut stream,
                "405 Method Not Allowed",
                &[("Allow", "GET, HEAD")],
            );
            break;
        }

        // Constant-time Bearer token check when authentication is enabled.
        if let Some(expected) = &state.token {
            let supplied = auth_hdr.as_deref().and_then(extract_bearer_token);
            let ok = supplied.is_some_and(|tok| ct_eq(tok.as_bytes(), expected.as_bytes()));
            if !ok {
                let _ = send_status(
                    &mut stream,
                    "401 Unauthorized",
                    &[("WWW-Authenticate", "Bearer realm=\"necrofs\"")],
                );
                break;
            }
        }

        // Strip query string and disallow traversal sequences.
        let path_part = target.split_once('?').map_or(target, |(p, _)| p);
        if path_part.contains("..")
            || path_part.contains('\\')
            || !state.allowed_paths.contains(path_part)
        {
            let _ = send_status(&mut stream, "404 Not Found", &[]);
            if conn_close {
                break;
            }
            continue;
        }

        let conn_hdr = if conn_close { "close" } else { "keep-alive" };

        if method == "HEAD" {
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\nCache-Control: no-store\r\nConnection: {conn_hdr}\r\n\r\n",
                state.size
            );
            if stream.write_all(head.as_bytes()).is_err() || stream.flush().is_err() {
                break;
            }
            if conn_close {
                break;
            }
            continue;
        }

        match parse_byte_range(range_hdr.as_deref(), state.size) {
            RangeOutcome::Unsatisfiable => {
                let cr = format!("bytes */{}", state.size);
                let _ = send_status(
                    &mut stream,
                    "416 Range Not Satisfiable",
                    &[("Content-Range", &cr)],
                );
                break;
            }
            RangeOutcome::Full => {
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\nCache-Control: no-store\r\nConnection: {conn_hdr}\r\n\r\n",
                    state.size
                );
                if stream.write_all(head.as_bytes()).is_err()
                    || stream_bytes(&mut stream, &state.reader, 0, state.size).is_err()
                {
                    break;
                }
            }
            RangeOutcome::Partial(start, end) => {
                let len = end - start + 1;
                let head = format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\nContent-Length: {len}\r\nContent-Range: bytes {start}-{end}/{}\r\nAccept-Ranges: bytes\r\nCache-Control: no-store\r\nConnection: {conn_hdr}\r\n\r\n",
                    state.size
                );
                if stream.write_all(head.as_bytes()).is_err()
                    || stream_bytes(&mut stream, &state.reader, start, len).is_err()
                {
                    break;
                }
            }
        }

        if conn_close {
            break;
        }
    }

    state.conns.release();
}

/// Start the strictly read-only HTTP/1.1 byte-range evidence server.
#[cfg(feature = "cli")]
pub(crate) fn run(args: ServeArgs, output: Output) -> Result<()> {
    let bind_addr: SocketAddr = args
        .bind
        .parse()
        .map_err(|_| Error::Usage(format!("invalid --bind socket address {:?}", args.bind)))?;
    let token = resolve_token(&args)?;

    // Refuse accidental unauthenticated exposure on any non-loopback address.
    if !bind_addr.ip().is_loopback() && token.is_none() && !args.allow_unauthenticated {
        return Err(Error::Usage(format!(
            "refusing to bind non-loopback address {bind_addr} without authentication; supply --token, --token-file, or NECROFS_SERVE_TOKEN (or pass --allow-unauthenticated to override)"
        )));
    }

    // Serve the whole disk/image/container when no sub-region or unlock layer is requested.
    let (src, reader) = if args.region.partition.is_some()
        || args.region.offset.is_some()
        || args.region.unlock.is_set()
    {
        args.region.open(&args.source)?
    } else {
        Selection::open_all_remote(
            &args.source,
            &args.region.http_headers,
            args.region.http_token_file.as_deref(),
        )?
    };
    src.access()?;
    let size = reader.size();

    let mut allowed_paths = BTreeSet::new();
    allowed_paths.insert("/".to_owned());
    allowed_paths.insert("/evidence".to_owned());
    if let Some(name) = args.source.file_name().and_then(|n| n.to_str())
        && !name.is_empty()
        && !name.contains('/')
        && !name.contains('\\')
    {
        allowed_paths.insert(format!("/{name}"));
    }

    let listener = TcpListener::bind(bind_addr).map_err(|e| {
        Error::Io(io::Error::new(
            e.kind(),
            format!("failed to bind {bind_addr}: {e}"),
        ))
    })?;
    listener.set_nonblocking(true)?;
    let local_addr = listener.local_addr()?;
    let url = format!("http://{local_addr}/evidence");
    let authenticated = token.is_some();

    // Announce bound address immediately and flush so callers using --bind ...:0 never block.
    if args.json || output.agent {
        let info = json!({
            "event": "listening",
            "bind": local_addr.to_string(),
            "url": url,
            "size_bytes": size,
            "read_only": true,
            "authenticated": authenticated,
        });
        crate::with_stdout(|out| {
            serde_json::to_writer(&mut *out, &info).map_err(io::Error::other)?;
            writeln!(out)?;
            out.flush()
        })?;
    } else {
        let auth_label = if authenticated { "bearer" } else { "none" };
        crate::with_stdout(|out| {
            writeln!(
                out,
                "necrofs serve listening on {url} ({size} bytes, read-only, auth={auth_label})"
            )?;
            out.flush()
        })?;
    }

    if args.max_requests == Some(0) {
        return Ok(());
    }

    let state = Arc::new(ServerState {
        reader: Arc::new(reader),
        size,
        token,
        allowed_paths,
        max_requests: args.max_requests,
        handled: AtomicUsize::new(0),
        stop: AtomicBool::new(false),
        conns: ConnLimit::new(MAX_CONCURRENT_CONNS),
    });

    while !state.stop.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _peer)) => {
                if state.stop.load(Ordering::Acquire) {
                    break;
                }
                let _ = stream.set_nonblocking(false);
                state.conns.acquire();
                let st = Arc::clone(&state);
                if thread::Builder::new()
                    .name("necrofs-serve-conn".into())
                    .spawn(move || handle_connection(stream, st))
                    .is_err()
                {
                    state.conns.release();
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(e.into()),
        }
    }

    state.conns.wait_idle();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rfc9110_single_byte_ranges() {
        assert_eq!(parse_byte_range(None, 100), RangeOutcome::Full);
        assert_eq!(
            parse_byte_range(Some("bytes=0-9"), 100),
            RangeOutcome::Partial(0, 9)
        );
        assert_eq!(
            parse_byte_range(Some("bytes=90-500"), 100),
            RangeOutcome::Partial(90, 99)
        );
        assert_eq!(
            parse_byte_range(Some("bytes=95-"), 100),
            RangeOutcome::Partial(95, 99)
        );
        assert_eq!(
            parse_byte_range(Some("bytes=-10"), 100),
            RangeOutcome::Partial(90, 99)
        );
        assert_eq!(
            parse_byte_range(Some("bytes=-500"), 100),
            RangeOutcome::Partial(0, 99)
        );
        assert_eq!(
            parse_byte_range(Some("bytes=100-105"), 100),
            RangeOutcome::Unsatisfiable
        );
        assert_eq!(
            parse_byte_range(Some("bytes=10-5"), 100),
            RangeOutcome::Unsatisfiable
        );
        assert_eq!(
            parse_byte_range(Some("bytes=0-1,2-3"), 100),
            RangeOutcome::Unsatisfiable
        );
        assert_eq!(
            parse_byte_range(Some("bytes=-0"), 100),
            RangeOutcome::Unsatisfiable
        );
        assert_eq!(
            parse_byte_range(Some("bytes=0-0"), 0),
            RangeOutcome::Unsatisfiable
        );
    }

    #[test]
    fn extracts_bearer_token_case_insensitively() {
        assert_eq!(extract_bearer_token("Bearer abc123"), Some("abc123"));
        assert_eq!(extract_bearer_token("bearer   xyz-789"), Some("xyz-789"));
        assert_eq!(extract_bearer_token("Basic abc"), None);
        assert_eq!(extract_bearer_token("Bearer "), None);
        assert_eq!(extract_bearer_token("Bearer a b"), None);
    }
}
