//! Streaming Shannon entropy, magic-byte MIME identification, and spoofing mismatch checks.

/// Minimum size (bytes) before a high-entropy low-entropy-extension file is flagged.
pub(crate) const HIGH_ENTROPY_MIN_BYTES: u64 = 1024;
/// Shannon entropy threshold (bits/byte, max 8.0) suggesting encryption or packing.
pub(crate) const HIGH_ENTROPY_THRESHOLD: f64 = 7.8;

const LOW_ENTROPY_EXTENSIONS: &[&str] = &[
    "txt", "csv", "log", "sql", "json", "xml", "md", "html", "htm", "c", "h", "rs", "py", "js",
    "ts", "bmp", "wav",
];

const TEXT_EXTENSIONS: &[&str] = &[
    "txt", "csv", "log", "sql", "json", "xml", "md", "html", "htm", "c", "h", "rs", "py", "js",
    "ts",
];

const NON_EXECUTABLE_EXTENSIONS: &[&str] = &[
    "jpg", "jpeg", "png", "gif", "bmp", "wav", "pdf", "txt", "csv", "log", "sql", "json", "xml",
    "md", "html", "htm", "c", "h", "rs", "py", "js", "ts", "doc", "docx", "xls", "xlsx", "ppt",
    "pptx",
];

/// Streaming 256-bin byte histogram computing Shannon entropy in bits/byte (`0.0..=8.0`).
pub(crate) struct EntropyMeter {
    counts: [u64; 256],
    total: u64,
}

impl Default for EntropyMeter {
    fn default() -> Self {
        Self {
            counts: [0u64; 256],
            total: 0,
        }
    }
}

impl EntropyMeter {
    /// Record one chunk of bytes.
    pub(crate) fn update(&mut self, chunk: &[u8]) {
        for &b in chunk {
            self.counts[usize::from(b)] += 1;
        }
        self.total += chunk.len() as u64;
    }

    /// Return Shannon entropy in `[0.0, 8.0]` bits per byte.
    pub(crate) fn entropy(&self) -> f64 {
        if self.total == 0 {
            return 0.0;
        }
        let n = self.total as f64;
        let mut h = 0.0f64;
        for &count in &self.counts {
            if count == 0 {
                continue;
            }
            let p = (count as f64) / n;
            h -= p * p.log2();
        }
        let clamped = h.clamp(0.0, 8.0);
        // Round to 4 decimals so serde_json (without float_roundtrip) round-trips bit-identically
        // across SQLite catalog/progress checkpoints.
        (clamped * 10_000.0).round() / 10_000.0
    }
}

/// Extract the lowercase file extension without leading dot, ignoring NTFS `:stream` suffixes.
pub(crate) fn extension_of(path: &str) -> Option<String> {
    let base = path.rsplit('/').next().unwrap_or(path);
    let trimmed = base.split(':').next().unwrap_or(base);
    let (_, ext) = trimmed.rsplit_once('.')?;
    if ext.is_empty() || ext.contains('%') && ext.len() > 12 {
        return None;
    }
    Some(ext.to_ascii_lowercase())
}

/// Identify a well-known MIME type strictly from leading magic bytes.
pub(crate) fn detect_magic_mime(head: &[u8]) -> Option<&'static str> {
    if head.starts_with(b"MZ") {
        return Some("application/x-dosexec");
    }
    if head.starts_with(b"\x7fELF") {
        return Some("application/x-elf");
    }
    if head.starts_with(&[0xfe, 0xed, 0xfa, 0xcf])
        || head.starts_with(&[0xcf, 0xfa, 0xed, 0xfe])
        || head.starts_with(&[0xfe, 0xed, 0xfa, 0xce])
        || head.starts_with(&[0xce, 0xfa, 0xed, 0xfe])
        || head.starts_with(&[0xca, 0xfe, 0xba, 0xbe])
    {
        return Some("application/x-mach-o");
    }
    if head.starts_with(b"%PDF-") {
        return Some("application/pdf");
    }
    if head.starts_with(&[0xff, 0xd8, 0xff]) {
        return Some("image/jpeg");
    }
    if head.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some("image/png");
    }
    if head.starts_with(b"GIF87a") || head.starts_with(b"GIF89a") {
        return Some("image/gif");
    }
    if head.starts_with(b"BM") && head.len() >= 14 {
        return Some("image/bmp");
    }
    if head.len() >= 12 && &head[0..4] == b"RIFF" && &head[8..12] == b"WAVE" {
        return Some("audio/wav");
    }
    if head.starts_with(b"PK\x03\x04")
        || head.starts_with(b"PK\x05\x06")
        || head.starts_with(b"PK\x07\x08")
    {
        return Some("application/zip");
    }
    if head.starts_with(&[0x1f, 0x8b]) {
        return Some("application/gzip");
    }
    if head.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        return Some("application/zstd");
    }
    if head.starts_with(b"SQLite format 3\0") {
        return Some("application/x-sqlite3");
    }
    None
}

/// Map common extensions to their expected MIME type.
pub(crate) fn extension_mime(path: &str) -> Option<&'static str> {
    let ext = extension_of(path)?;
    match ext.as_str() {
        "txt" | "log" | "md" => Some("text/plain"),
        "csv" => Some("text/csv"),
        "json" => Some("application/json"),
        "xml" => Some("application/xml"),
        "html" | "htm" => Some("text/html"),
        "sql" => Some("application/sql"),
        "c" | "h" => Some("text/x-c"),
        "rs" => Some("text/x-rust"),
        "py" => Some("text/x-python"),
        "js" => Some("application/javascript"),
        "ts" => Some("application/typescript"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "png" => Some("image/png"),
        "gif" => Some("image/gif"),
        "bmp" => Some("image/bmp"),
        "wav" => Some("audio/wav"),
        "pdf" => Some("application/pdf"),
        "zip" => Some("application/zip"),
        "docx" => Some("application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
        "xlsx" => Some("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
        "pptx" => Some("application/vnd.openxmlformats-officedocument.presentationml.presentation"),
        "gz" => Some("application/gzip"),
        "zst" => Some("application/zstd"),
        "exe" | "dll" => Some("application/x-dosexec"),
        "elf" => Some("application/x-elf"),
        "sqlite" | "db" => Some("application/x-sqlite3"),
        _ => None,
    }
}

/// Preferred MIME label combining magic detection (higher priority) with extension fallback.
pub(crate) fn candidate_mime(path: &str, head: &[u8]) -> Option<&'static str> {
    detect_magic_mime(head).or_else(|| extension_mime(path))
}

/// Match a MIME filter pattern such as `image/*` or `application/pdf` (case-insensitive).
pub(crate) fn mime_matches(pattern: &str, actual: &str) -> bool {
    let pat = pattern.to_ascii_lowercase();
    let act = actual.to_ascii_lowercase();
    if pat == "*/*" {
        return true;
    }
    if let Some(prefix) = pat.strip_suffix("/*") {
        return act
            .split_once('/')
            .is_some_and(|(major, _)| major == prefix);
    }
    act == pat
}

/// Flag files carrying normally low-entropy extensions whose content entropy looks encrypted.
pub(crate) fn is_high_entropy_mismatch(path: &str, size: u64, entropy: f64) -> bool {
    if size < HIGH_ENTROPY_MIN_BYTES || entropy < HIGH_ENTROPY_THRESHOLD {
        return false;
    }
    extension_of(path).is_some_and(|ext| LOW_ENTROPY_EXTENSIONS.contains(&ext.as_str()))
}

fn is_executable_mime(mime: &str) -> bool {
    matches!(
        mime,
        "application/x-dosexec" | "application/x-elf" | "application/x-mach-o"
    )
}

/// Flag spoofed extensions contradicted by magic bytes (executables or binary headers).
pub(crate) fn is_ext_mime_mismatch(path: &str, head: &[u8]) -> bool {
    let Some(ext) = extension_of(path) else {
        return false;
    };
    let Some(magic) = detect_magic_mime(head) else {
        return false;
    };
    if NON_EXECUTABLE_EXTENSIONS.contains(&ext.as_str()) && is_executable_mime(magic) {
        return true;
    }
    if TEXT_EXTENSIONS.contains(&ext.as_str()) {
        return true;
    }
    match ext.as_str() {
        "jpg" | "jpeg" => magic != "image/jpeg",
        "png" => magic != "image/png",
        "gif" => magic != "image/gif",
        "bmp" => magic != "image/bmp",
        "wav" => magic != "audio/wav",
        "pdf" => magic != "application/pdf",
        "docx" | "xlsx" | "pptx" | "zip" => magic != "application/zip",
        _ => false,
    }
}
