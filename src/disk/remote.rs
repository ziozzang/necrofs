//! Read-only HTTP/HTTPS Range-backed remote evidence reader with a bounded LRU page cache.
//!
//! Uses the existing optional `ureq` client (enabled via the `update` feature) with zero extra
//! dependencies. Supports presigned S3/GCS URLs and plain HTTP range servers (e.g. `http://127.0.0.1:...`).
//! Raw disk images and supported virtual/forensic containers work transparently over byte ranges.

use crate::disk::volmgr::SecretString;
use crate::error::Error;
use crate::error::Result;
use std::{fmt, fs, io, path::Path, str::FromStr};

/// Maximum HTTP Bearer token file size accepted to avoid reading huge unintended files.
const MAX_TOKEN_FILE_BYTES: u64 = 64 * 1024;

/// A custom HTTP request header whose value is redacted from `Debug` and zeroized on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretHeader {
    pub name: String,
    pub value: SecretString,
}

impl SecretHeader {
    /// Construct a validated header pair whose value is never echoed.
    pub(crate) fn new(name: impl Into<String>, value: SecretString) -> Result<Self> {
        let name = name.into();
        validate_header_name(&name)?;
        validate_header_value(value.as_bytes())?;
        Ok(Self { name, value })
    }
}

impl fmt::Debug for SecretHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: [REDACTED]", self.name)
    }
}

impl FromStr for SecretHeader {
    type Err = String;

    fn from_str(raw: &str) -> std::result::Result<Self, Self::Err> {
        let (name, value) = raw
            .split_once(':')
            .ok_or_else(|| "expected HTTP header in 'Name: Value' format".to_owned())?;
        let name = name.trim();
        let value = value.trim();
        validate_header_name(name).map_err(|e| e.to_string())?;
        validate_header_value(value.as_bytes()).map_err(|e| e.to_string())?;
        Ok(Self {
            name: name.to_owned(),
            value: SecretString::from(value.to_owned()),
        })
    }
}

fn validate_header_name(name: &str) -> Result<()> {
    if name.is_empty()
        || !name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
    {
        return Err(Error::Usage("invalid HTTP header name".into()));
    }
    Ok(())
}

fn validate_header_value(value: &[u8]) -> Result<()> {
    if value.iter().any(|&b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(Error::Usage(
            "HTTP header value must not contain control line breaks or NUL bytes".into(),
        ));
    }
    if !value
        .iter()
        .all(|&b| b == b'\t' || (0x20..=0x7e).contains(&b))
    {
        return Err(Error::Usage(
            "HTTP header value must contain visible ASCII characters only".into(),
        ));
    }
    Ok(())
}

/// Read a Bearer token from a small regular file, stripping one trailing `\r\n` or `\n`.
/// Never echoes the token in error messages.
pub(crate) fn read_http_token_file(path: &Path) -> Result<SecretString> {
    let meta =
        fs::metadata(path).map_err(|_| Error::Usage("could not access HTTP token file".into()))?;
    if !meta.is_file() || meta.len() > MAX_TOKEN_FILE_BYTES {
        return Err(Error::Usage(format!(
            "HTTP token file must be a regular file under {MAX_TOKEN_FILE_BYTES} bytes"
        )));
    }
    let mut bytes =
        fs::read(path).map_err(|_| Error::Usage("could not read HTTP token file".into()))?;
    if bytes.ends_with(b"\r\n") {
        bytes.truncate(bytes.len() - 2);
    } else if bytes.ends_with(b"\n") {
        bytes.truncate(bytes.len() - 1);
    }
    if bytes.is_empty() {
        return Err(Error::Usage("HTTP token file is empty".into()));
    }
    validate_header_value(&bytes)?;
    let text = String::from_utf8(bytes)
        .map_err(|_| Error::Usage("HTTP token file must contain valid UTF-8".into()))?;
    Ok(SecretString::from(text))
}

/// Resolve custom HTTP headers plus optional Bearer auth from `--http-token-file` or
/// `NECROFS_HTTP_TOKEN`. Never echoes secret values.
pub(crate) fn build_http_headers(
    extra: &[SecretHeader],
    token_file: Option<&Path>,
) -> Result<Vec<SecretHeader>> {
    let mut out = extra.to_vec();
    let has_auth = out
        .iter()
        .any(|h| h.name.eq_ignore_ascii_case("authorization"));
    if let Some(path) = token_file {
        if has_auth {
            return Err(Error::Usage(
                "cannot combine --http-token-file with an explicit Authorization --http-header"
                    .into(),
            ));
        }
        let token = read_http_token_file(path)?;
        let header_val = format!("Bearer {}", String::from_utf8_lossy(token.as_bytes()));
        out.push(SecretHeader::new(
            "Authorization",
            SecretString::from(header_val),
        )?);
    } else if !has_auth
        && let Ok(env_val) = std::env::var("NECROFS_HTTP_TOKEN")
        && !env_val.is_empty()
    {
        validate_header_value(env_val.as_bytes())?;
        let header_val = format!("Bearer {env_val}");
        out.push(SecretHeader::new(
            "Authorization",
            SecretString::from(header_val),
        )?);
    }
    Ok(out)
}

/// Return `true` when `path` begins with an `http://` or `https://` URL scheme (case-insensitive).
pub(crate) fn is_remote_url(path: &Path) -> bool {
    path.to_str().is_some_and(is_remote_url_str)
}

/// Return `true` when `text` begins with an `http://` or `https://` URL scheme (case-insensitive).
pub(crate) fn is_remote_url_str(text: &str) -> bool {
    (text.len() > 7 && text[..7].eq_ignore_ascii_case("http://"))
        || (text.len() > 8 && text[..8].eq_ignore_ascii_case("https://"))
}

#[cfg(feature = "update")]
mod imp {
    use super::*;
    use std::{collections::HashMap, io::Read, sync::Mutex, time::Duration};

    /// Fixed cache page size (64 KiB).
    const PAGE_SIZE: u64 = 64 * 1024;
    /// Maximum cached pages (256 × 64 KiB = 16 MiB RAM bound).
    const MAX_PAGES: usize = 256;
    /// Maximum contiguous uncached pages coalesced into one HTTP Range request (1 MiB).
    const MAX_COALESCE_PAGES: u64 = 16;
    const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
    const READ_TIMEOUT: Duration = Duration::from_secs(120);
    const USER_AGENT: &str = "necrofs-remote-reader";

    struct PageCache {
        tick: u64,
        pages: HashMap<u64, (u64, Vec<u8>)>,
    }

    impl PageCache {
        fn new() -> Self {
            Self {
                tick: 0,
                pages: HashMap::new(),
            }
        }

        fn get(&mut self, page_idx: u64) -> Option<&[u8]> {
            if let Some((last_used, _)) = self.pages.get_mut(&page_idx) {
                self.tick = self.tick.wrapping_add(1);
                *last_used = self.tick;
                return self.pages.get(&page_idx).map(|(_, data)| data.as_slice());
            }
            None
        }

        fn contains(&self, page_idx: u64) -> bool {
            self.pages.contains_key(&page_idx)
        }

        fn insert(&mut self, page_idx: u64, data: Vec<u8>) {
            if self.pages.len() >= MAX_PAGES
                && !self.pages.contains_key(&page_idx)
                && let Some((&evict_key, _)) = self.pages.iter().min_by_key(|(_, (t, _))| *t)
            {
                self.pages.remove(&evict_key);
            }
            self.tick = self.tick.wrapping_add(1);
            self.pages.insert(page_idx, (self.tick, data));
        }
    }

    /// Read-only HTTP/HTTPS byte-range reader with bounded 64 KiB LRU caching (max 16 MiB RAM).
    pub(crate) struct RemoteReader {
        url: String,
        size: u64,
        agent: ureq::Agent,
        headers: Vec<SecretHeader>,
        cache: Mutex<PageCache>,
    }

    fn apply_headers<B>(
        mut req: ureq::RequestBuilder<B>,
        headers: &[SecretHeader],
    ) -> Result<ureq::RequestBuilder<B>> {
        for h in headers {
            let value = std::str::from_utf8(h.value.as_bytes())
                .map_err(|_| Error::Usage("HTTP header value must be valid ASCII/UTF-8".into()))?;
            req = req.header(h.name.as_str(), value);
        }
        Ok(req)
    }

    impl RemoteReader {
        /// Probe a remote HTTP/HTTPS resource via `HEAD` (with 1-byte `Range` fallback) and verify
        /// that byte-range reads are supported.
        pub(crate) fn open_with_headers(url: &str, headers: &[SecretHeader]) -> Result<Self> {
            let config = ureq::Agent::config_builder()
                .https_only(false)
                .http_status_as_error(false)
                .timeout_connect(Some(CONNECT_TIMEOUT))
                .timeout_recv_body(Some(READ_TIMEOUT))
                .user_agent(USER_AGENT)
                .build();
            let agent: ureq::Agent = config.into();
            let headers = headers.to_vec();

            let mut total_size: Option<u64> = None;
            let mut ranges_verified = false;

            let head_req = apply_headers(agent.head(url), &headers)?;
            if let Ok(resp) = head_req.call() {
                let status = resp.status().as_u16();
                if (200..300).contains(&status) {
                    total_size = resp
                        .headers()
                        .get("content-length")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.trim().parse::<u64>().ok());
                    ranges_verified = resp
                        .headers()
                        .get("accept-ranges")
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|s| s.to_ascii_lowercase().contains("bytes"));
                }
            }

            if total_size.is_none() || !ranges_verified {
                let get_req = apply_headers(agent.get(url), &headers)?;
                let resp = get_req.header("Range", "bytes=0-0").call().map_err(|e| {
                    Error::Invalid(format!("remote HTTP probe failed for {url}: {e}"))
                })?;
                let status = resp.status().as_u16();
                if status == 401 || status == 403 {
                    return Err(Error::Invalid(format!(
                        "remote server for {url} rejected request with HTTP {status} (authentication required; pass --http-token-file, --http-header, or NECROFS_HTTP_TOKEN)"
                    )));
                }
                if status != 206 {
                    return Err(Error::Invalid(format!(
                        "remote server for {url} does not support HTTP byte-range requests (expected 206 Partial Content, got HTTP {status})"
                    )));
                }
                let parsed_total = resp
                    .headers()
                    .get("content-range")
                    .and_then(|v| v.to_str().ok())
                    .and_then(parse_content_range_total);
                let mut probe = Vec::new();
                resp.into_body()
                    .into_reader()
                    .take(2)
                    .read_to_end(&mut probe)
                    .map_err(|e| Error::Invalid(format!("remote range probe body failed: {e}")))?;
                if probe.len() != 1 {
                    return Err(Error::Invalid(format!(
                        "remote server returned {} bytes for 1-byte range probe",
                        probe.len()
                    )));
                }
                if let Some(t) = parsed_total {
                    total_size = Some(t);
                }
            }

            let size = total_size.filter(|&n| n > 0).ok_or_else(|| {
                Error::Invalid(format!(
                    "could not determine non-zero Content-Length for remote source {url}"
                ))
            })?;

            Ok(Self {
                url: url.to_owned(),
                size,
                agent,
                headers,
                cache: Mutex::new(PageCache::new()),
            })
        }

        pub(crate) fn size(&self) -> u64 {
            self.size
        }

        pub(crate) fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
            if buf.is_empty() {
                return Ok(());
            }
            let end = offset.checked_add(buf.len() as u64).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "remote read overflow")
            })?;
            if end > self.size {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!(
                        "remote read [{offset}..{end}) exceeds {}-byte resource",
                        self.size
                    ),
                ));
            }

            let mut cache = self
                .cache
                .lock()
                .map_err(|_| io::Error::other("remote page cache lock poisoned"))?;

            let mut pos = offset;
            let mut dst_off = 0usize;
            while pos < end {
                let page_idx = pos / PAGE_SIZE;
                let in_page = (pos % PAGE_SIZE) as usize;
                let page_start = page_idx * PAGE_SIZE;
                let page_len = self.size.saturating_sub(page_start).min(PAGE_SIZE) as usize;

                if let Some(page) = cache.get(page_idx) {
                    let take = (page_len - in_page).min(buf.len() - dst_off);
                    buf[dst_off..dst_off + take].copy_from_slice(&page[in_page..in_page + take]);
                    pos += take as u64;
                    dst_off += take;
                    continue;
                }

                // Coalesce contiguous missing pages up to MAX_COALESCE_PAGES within the read span.
                let last_page_needed = (end - 1) / PAGE_SIZE;
                let max_batch_end = (page_idx + MAX_COALESCE_PAGES - 1).min(last_page_needed);
                let mut batch_end = page_idx;
                while batch_end < max_batch_end && !cache.contains(batch_end + 1) {
                    batch_end += 1;
                }
                let fetch_start = page_idx * PAGE_SIZE;
                let fetch_end_excl = ((batch_end + 1) * PAGE_SIZE).min(self.size);
                let fetched = self.fetch_range(fetch_start, fetch_end_excl)?;

                let mut off_in_batch = 0usize;
                for p in page_idx..=batch_end {
                    let p_start = p * PAGE_SIZE;
                    let p_len = self.size.saturating_sub(p_start).min(PAGE_SIZE) as usize;
                    let slice =
                        fetched
                            .get(off_in_batch..off_in_batch + p_len)
                            .ok_or_else(|| {
                                io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "short remote range body",
                                )
                            })?;
                    cache.insert(p, slice.to_vec());
                    off_in_batch += p_len;
                }
            }
            Ok(())
        }

        fn fetch_range(&self, start: u64, end_excl: u64) -> io::Result<Vec<u8>> {
            if end_excl <= start || end_excl > self.size {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid remote HTTP range",
                ));
            }
            let expected = (end_excl - start) as usize;
            let range_hdr = format!("bytes={start}-{}", end_excl - 1);
            let req = apply_headers(self.agent.get(&self.url), &self.headers)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            let resp = req
                .header("Range", &range_hdr)
                .call()
                .map_err(|e| io::Error::other(format!("HTTP Range {range_hdr} failed: {e}")))?;
            let status = resp.status().as_u16();
            if status == 401 || status == 403 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("HTTP Range {range_hdr} rejected with HTTP {status}"),
                ));
            }
            let full_request = start == 0 && end_excl == self.size;
            if status != 206 && !(status == 200 && full_request) {
                return Err(io::Error::other(format!(
                    "HTTP Range {range_hdr} returned unexpected status {status}"
                )));
            }
            if status == 206
                && let Some(cr) = resp
                    .headers()
                    .get("content-range")
                    .and_then(|v| v.to_str().ok())
                && !content_range_matches(cr, start, end_excl - 1)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("server Content-Range {cr:?} disagrees with requested {range_hdr}"),
                ));
            }
            let mut body = Vec::with_capacity(expected);
            resp.into_body()
                .into_reader()
                .take(expected as u64 + 1)
                .read_to_end(&mut body)?;
            if body.len() != expected {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!(
                        "HTTP Range {range_hdr} returned {} bytes, expected {expected}",
                        body.len()
                    ),
                ));
            }
            Ok(body)
        }
    }

    fn parse_content_range_total(header: &str) -> Option<u64> {
        let rest = header.trim().strip_prefix("bytes ")?;
        let (_span, total) = rest.split_once('/')?;
        let total = total.trim();
        if total == "*" {
            return None;
        }
        total.parse::<u64>().ok()
    }

    fn content_range_matches(header: &str, want_start: u64, want_end: u64) -> bool {
        let Some(rest) = header.trim().strip_prefix("bytes ") else {
            return false;
        };
        let Some((span, _total)) = rest.split_once('/') else {
            return false;
        };
        let Some((s, e)) = span.split_once('-') else {
            return false;
        };
        s.trim().parse::<u64>().ok() == Some(want_start)
            && e.trim().parse::<u64>().ok() == Some(want_end)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn parses_and_validates_content_range_headers() {
            assert_eq!(
                parse_content_range_total("bytes 0-0/1048576"),
                Some(1_048_576)
            );
            assert_eq!(parse_content_range_total("bytes 0-0/*"), None);
            assert!(content_range_matches("bytes 0-65535/1048576", 0, 65535));
            assert!(!content_range_matches("bytes 0-100/1048576", 0, 65535));
        }

        #[test]
        fn page_cache_evicts_least_recently_used_entry() {
            let mut cache = PageCache::new();
            for i in 0..MAX_PAGES as u64 {
                cache.insert(i, vec![i as u8]);
            }
            // Touch page 0 so page 1 becomes least recently used.
            assert_eq!(cache.get(0), Some(&[0u8][..]));
            cache.insert(999, vec![99]);
            assert!(cache.contains(0));
            assert!(!cache.contains(1));
            assert!(cache.contains(999));
            assert_eq!(cache.pages.len(), MAX_PAGES);
        }
    }
}

#[cfg(not(feature = "update"))]
mod imp {
    use super::*;
    use crate::error::Error;

    pub(crate) struct RemoteReader;

    impl RemoteReader {
        pub(crate) fn open_with_headers(url: &str, _headers: &[SecretHeader]) -> Result<Self> {
            Err(Error::Usage(format!(
                "remote HTTP/HTTPS source {url} requires building necrofs with the `update` feature enabled"
            )))
        }

        pub(crate) fn size(&self) -> u64 {
            0
        }

        pub(crate) fn read_exact_at(&self, _buf: &mut [u8], _offset: u64) -> io::Result<()> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "remote HTTP/HTTPS support is disabled (enable `update` feature)",
            ))
        }
    }
}

pub(crate) use imp::RemoteReader;

#[cfg(test)]
mod header_tests {
    use super::*;

    #[test]
    fn secret_header_parses_and_redacts_debug_output() {
        let h: SecretHeader = "X-Evidence-Key: super-secret-value".parse().unwrap();
        assert_eq!(h.name, "X-Evidence-Key");
        assert_eq!(h.value.as_bytes(), b"super-secret-value");
        let dbg = format!("{h:?}");
        assert!(dbg.contains("X-Evidence-Key") && dbg.contains("REDACTED"));
        assert!(!dbg.contains("super-secret-value"));

        assert!("NoColon".parse::<SecretHeader>().is_err());
        assert!(": empty-name".parse::<SecretHeader>().is_err());
        assert!("Bad Name: val".parse::<SecretHeader>().is_err());
        assert!("X-Bad: a\r\nb".parse::<SecretHeader>().is_err());
        assert!("X-Bad: a\0b".parse::<SecretHeader>().is_err());
    }

    #[test]
    fn build_http_headers_loads_token_file_and_rejects_empty_or_duplicate_auth() {
        let dir = tempfile::tempdir().unwrap();
        let tok = dir.path().join("token.txt");
        fs::write(&tok, "my-bearer-token-123\n").unwrap();
        let headers = build_http_headers(&["X-Case-Id: 42".parse().unwrap()], Some(&tok)).unwrap();
        assert_eq!(headers.len(), 2);
        assert_eq!(headers[0].name, "X-Case-Id");
        assert_eq!(headers[1].name, "Authorization");
        assert_eq!(headers[1].value.as_bytes(), b"Bearer my-bearer-token-123");

        // Duplicate Authorization with --http-token-file is rejected.
        let dup = build_http_headers(
            &["Authorization: Bearer other".parse().unwrap()],
            Some(&tok),
        );
        assert!(dup.is_err());

        // Empty token file is rejected.
        let empty = dir.path().join("empty.txt");
        fs::write(&empty, "\n").unwrap();
        assert!(read_http_token_file(&empty).is_err());
    }
}
