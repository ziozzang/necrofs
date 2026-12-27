//! Read-only C ABI over the `necrofs` library: JSON text in, JSON text out.
//!
//! Every function takes NUL-terminated UTF-8 strings and returns either a newly allocated
//! NUL-terminated UTF-8 JSON document (free it with [`necrofs_string_free`]) or `NULL` on
//! failure. After a failure, [`necrofs_last_error`] describes it on the same thread as a
//! JSON object `{"code": "...", "message": "..."}`. The header `ffi/include/necrofs.h`
//! documents the same contract for C callers, and `python/necrofs` wraps it with `ctypes`.
//!
//! Only read-only operations are exported: probing, scanning, extracting to separate
//! storage, integrity checking, S.M.A.R.T. page decoding and file hashing. Nothing here
//! writes to a source disk or image.
//!
//! No Rust panic ever crosses the boundary: each entry point runs inside
//! [`std::panic::catch_unwind`] and reports a panic as the error code `PANIC`.

use serde::Deserialize;
use serde::de::DeserializeOwned;
use std::cell::RefCell;
use std::ffi::{CStr, CString, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;

/// Version of the JSON/C contract. Raised only when an existing function or field changes
/// meaning; new functions and new JSON fields do not raise it.
pub const NECROFS_ABI_VERSION: u32 = 1;

const VERSION: &CStr =
    match CStr::from_bytes_with_nul(concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes()) {
        Ok(v) => v,
        Err(_) => c"unknown",
    };

thread_local! {
    static LAST_ERROR: RefCell<Option<CString>> = const { RefCell::new(None) };
}

/// One failure, reported through [`necrofs_last_error`].
#[derive(Debug)]
struct FfiError {
    code: &'static str,
    message: String,
}

impl FfiError {
    fn usage(message: impl Into<String>) -> Self {
        Self {
            code: "USAGE",
            message: message.into(),
        }
    }
}

impl From<necrofs::Error> for FfiError {
    fn from(e: necrofs::Error) -> Self {
        Self {
            code: e.key(),
            message: e.to_string(),
        }
    }
}

impl From<std::io::Error> for FfiError {
    fn from(e: std::io::Error) -> Self {
        necrofs::Error::Io(e).into()
    }
}

type FfiResult<T> = Result<T, FfiError>;

fn store_error(error: Option<FfiError>) {
    let text = error.map(|e| {
        let body = serde_json::json!({ "code": e.code, "message": e.message }).to_string();
        // serde_json escapes control characters, so the text holds no NUL byte; the
        // fallback only guards the invariant without panicking.
        CString::new(body).unwrap_or_else(|_| {
            CString::from(c"{\"code\":\"INTERNAL\",\"message\":\"error text held a NUL byte\"}")
        })
    });
    // `try_with` fails only while the thread is being torn down; there is nobody left to
    // read the error then, so dropping it is correct.
    let _ = LAST_ERROR.try_with(|slot| {
        if let Ok(mut slot) = slot.try_borrow_mut() {
            *slot = text;
        }
    });
}

fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic".to_owned()
    }
}

/// Run `f` with the last error cleared, never letting a panic escape, and turn its JSON
/// value into an owned C string.
fn json_call(f: impl FnOnce() -> FfiResult<serde_json::Value>) -> *mut c_char {
    store_error(None);
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        f().and_then(|value| {
            CString::new(value.to_string())
                .map_err(|_| FfiError::usage("result JSON held a NUL byte"))
        })
    }));
    match outcome {
        Ok(Ok(text)) => text.into_raw(),
        Ok(Err(e)) => {
            store_error(Some(e));
            std::ptr::null_mut()
        }
        Err(payload) => {
            store_error(Some(FfiError {
                code: "PANIC",
                message: format!("internal error: {}", panic_message(payload.as_ref())),
            }));
            std::ptr::null_mut()
        }
    }
}

fn to_json(value: &impl serde::Serialize) -> FfiResult<serde_json::Value> {
    serde_json::to_value(value).map_err(|e| FfiError {
        code: "INTERNAL",
        message: format!("could not encode result as JSON: {e}"),
    })
}

/// Borrow a required C string argument as UTF-8.
///
/// # Safety
///
/// `ptr` must be `NULL` or point to a NUL-terminated string that stays valid and unchanged
/// for the duration of the call.
unsafe fn arg_str<'a>(ptr: *const c_char, name: &str) -> FfiResult<&'a str> {
    if ptr.is_null() {
        return Err(FfiError::usage(format!("{name} must not be NULL")));
    }
    // SAFETY: non-NULL and, by the caller's contract, NUL-terminated and valid for the call.
    let text = unsafe { CStr::from_ptr(ptr) };
    text.to_str()
        .map_err(|_| FfiError::usage(format!("{name} is not valid UTF-8")))
}

/// Parse an optional JSON options object; `NULL`, an empty string and `null` mean defaults.
///
/// # Safety
///
/// Same contract as [`arg_str`].
unsafe fn arg_options<T: DeserializeOwned + Default>(ptr: *const c_char) -> FfiResult<T> {
    if ptr.is_null() {
        return Ok(T::default());
    }
    // SAFETY: forwarded caller contract.
    let text = unsafe { arg_str(ptr, "options_json") }?;
    let text = text.trim();
    if text.is_empty() || text == "null" {
        return Ok(T::default());
    }
    serde_json::from_str(text).map_err(|e| FfiError::usage(format!("invalid options_json: {e}")))
}

/// Options accepted by [`necrofs_scan`].
#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ScanArgs {
    partition: Option<u32>,
    offset: Option<u64>,
    length: Option<u64>,
    only: Vec<String>,
    filters: Vec<String>,
    /// `"full"` (default) or `"quick"`.
    mode: String,
    include_live: bool,
    include_deleted: bool,
    max_entries: Option<usize>,
    catalog: Option<PathBuf>,
}

impl Default for ScanArgs {
    fn default() -> Self {
        Self {
            partition: None,
            offset: None,
            length: None,
            only: Vec::new(),
            filters: Vec::new(),
            mode: "full".to_owned(),
            include_live: true,
            include_deleted: true,
            max_entries: None,
            catalog: None,
        }
    }
}

/// Options accepted by [`necrofs_extract`].
#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ExtractArgs {
    /// Destination folder on storage other than the source. Required.
    target: Option<PathBuf>,
    partition: Option<u32>,
    offset: Option<u64>,
    length: Option<u64>,
    only: Vec<String>,
    filters: Vec<String>,
    include_live: bool,
    include_deleted: bool,
    preserve_paths: bool,
    overwrite: bool,
    verify: bool,
}

impl Default for ExtractArgs {
    fn default() -> Self {
        Self {
            target: None,
            partition: None,
            offset: None,
            length: None,
            only: Vec::new(),
            filters: Vec::new(),
            include_live: true,
            include_deleted: true,
            preserve_paths: true,
            overwrite: false,
            verify: true,
        }
    }
}

/// Options accepted by [`necrofs_check`].
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct CheckArgs {
    partition: Option<u32>,
    offset: Option<u64>,
    length: Option<u64>,
}

fn check_region(partition: Option<u32>, offset: Option<u64>, length: Option<u64>) -> FfiResult<()> {
    if partition.is_some() && (offset.is_some() || length.is_some()) {
        return Err(FfiError::usage(
            "partition cannot be combined with offset or length",
        ));
    }
    Ok(())
}

/// Library version as a static NUL-terminated string (for example `"1.1.0"`).
///
/// The pointer is owned by the library and valid for the life of the process. Never free it.
#[unsafe(no_mangle)]
pub extern "C" fn necrofs_version() -> *const c_char {
    VERSION.as_ptr()
}

/// Version of the JSON/C contract described in `necrofs.h` (currently 1).
#[unsafe(no_mangle)]
pub extern "C" fn necrofs_abi_version() -> u32 {
    NECROFS_ABI_VERSION
}

/// Probe the partition table and filesystems of a disk, partition or image, read-only.
///
/// Returns a JSON `DiskSummary` (`size`, `sector_size`, `container`, `table`, `regions`,
/// `notes`) or `NULL` on failure.
///
/// # Safety
///
/// `source` must be `NULL` or a NUL-terminated UTF-8 string valid for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn necrofs_probe(source: *const c_char) -> *mut c_char {
    json_call(|| {
        // SAFETY: forwarded caller contract.
        let source = unsafe { arg_str(source, "source") }?;
        to_json(&necrofs::disk::probe_disk(source)?)
    })
}

/// Scan a source read-only for live and deleted files.
///
/// `options_json` may be `NULL` or a JSON object with any of: `partition` (number),
/// `offset`/`length` (bytes), `only` (array of paths, names or globs: targeted scan),
/// `filters` (array of `necrofs filter --filter` expressions such as `"kind:deleted"`,
/// `"size>=1024"`, `"ext:pdf"`), `mode` (`"full"` default or `"quick"`), `include_live`,
/// `include_deleted` (booleans, default true), `max_entries` (number) and `catalog` (path
/// of a persistent SQLite catalog for a full scan). Unknown keys are rejected.
///
/// Returns a JSON `ScanReport` (`filesystem`, `source_size`, `entries`, `warnings`,
/// `partial`) or `NULL` on failure.
///
/// # Safety
///
/// `source` and `options_json` must each be `NULL` or a NUL-terminated UTF-8 string valid
/// for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn necrofs_scan(
    source: *const c_char,
    options_json: *const c_char,
) -> *mut c_char {
    json_call(|| {
        // SAFETY: forwarded caller contract.
        let source = unsafe { arg_str(source, "source") }?;
        // SAFETY: forwarded caller contract.
        let args: ScanArgs = unsafe { arg_options(options_json) }?;
        check_region(args.partition, args.offset, args.length)?;
        let quick = match args.mode.as_str() {
            "full" => false,
            "quick" => true,
            other => {
                return Err(FfiError::usage(format!(
                    "mode must be \"full\" or \"quick\", not {other:?}"
                )));
            }
        };
        let opts = necrofs::scan::ScanOptions {
            partition: args.partition,
            offset: args.offset,
            length: args.length,
            include_live: args.include_live,
            include_deleted: args.include_deleted,
            only: args.only,
            quick,
            max_entries: args.max_entries,
            stop_after: None,
            catalog: args.catalog,
            filters: args.filters,
        };
        to_json(&necrofs::scan::scan_image(source, &opts)?)
    })
}

/// Extract matched live and deleted files read-only into a separate destination folder.
///
/// `options_json` is a JSON object with the required `target` (destination folder, which
/// must not lie on the source) and any of: `partition`, `offset`, `length`, `only`,
/// `filters`, `include_live`, `include_deleted` (default true), `preserve_paths` (default
/// true), `overwrite` (default false) and `verify` (default true: read every written file
/// back and compare SHA-256 hashes).
///
/// Returns a JSON `ExtractReport` (`filesystem`, `extracted`, `skipped`, `bytes_written`,
/// `warnings`, `files`, `verify_failures`) or `NULL` on failure. A verification mismatch is
/// reported in the result (`verify_failures` > 0), not as a failure.
///
/// # Safety
///
/// `source` and `options_json` must each be `NULL` or a NUL-terminated UTF-8 string valid
/// for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn necrofs_extract(
    source: *const c_char,
    options_json: *const c_char,
) -> *mut c_char {
    json_call(|| {
        // SAFETY: forwarded caller contract.
        let source = unsafe { arg_str(source, "source") }?;
        // SAFETY: forwarded caller contract.
        let args: ExtractArgs = unsafe { arg_options(options_json) }?;
        check_region(args.partition, args.offset, args.length)?;
        let target = args
            .target
            .filter(|t| !t.as_os_str().is_empty())
            .ok_or_else(|| FfiError::usage("options_json must name a \"target\" folder"))?;
        let opts = necrofs::extract::ExtractOptions {
            partition: args.partition,
            offset: args.offset,
            length: args.length,
            only: args.only,
            include_live: args.include_live,
            include_deleted: args.include_deleted,
            preserve_paths: args.preserve_paths,
            overwrite: args.overwrite,
            filters: args.filters,
            verify: args.verify,
        };
        to_json(&necrofs::extract::extract_files(source, target, &opts)?)
    })
}

/// Check partition-table or filesystem integrity strictly read-only.
///
/// `options_json` may be `NULL` (whole source: partition table first) or a JSON object with
/// `partition` or `offset`/`length`. Returns a JSON `CheckReport` (`filesystem`, `ok`,
/// `repair_supported`, `issues`, `warnings`) or `NULL` on failure. Problems found on the
/// source are reported in the result (`ok` false), not as a failure.
///
/// # Safety
///
/// `source` and `options_json` must each be `NULL` or a NUL-terminated UTF-8 string valid
/// for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn necrofs_check(
    source: *const c_char,
    options_json: *const c_char,
) -> *mut c_char {
    json_call(|| {
        // SAFETY: forwarded caller contract.
        let source = unsafe { arg_str(source, "source") }?;
        // SAFETY: forwarded caller contract.
        let args: CheckArgs = unsafe { arg_options(options_json) }?;
        check_region(args.partition, args.offset, args.length)?;
        let opts = necrofs::check::CheckOptions {
            partition: args.partition,
            offset: args.offset,
            length: args.length,
        };
        to_json(&necrofs::check::check_image(source, &opts)?)
    })
}

/// Split `buf` into a prefix of consecutive pages with the given sizes. The buffer length
/// must equal the sum of the first one, two, ... sizes exactly.
fn pages<'a>(buf: &'a [u8], kind: &str, sizes: &[usize]) -> FfiResult<Vec<&'a [u8]>> {
    let allowed: Vec<usize> = sizes
        .iter()
        .scan(0usize, |total, &size| {
            *total += size;
            Some(*total)
        })
        .collect();
    let count = allowed
        .iter()
        .position(|&n| n == buf.len())
        .map(|i| i + 1)
        .ok_or_else(|| {
            let list: Vec<String> = allowed.iter().map(usize::to_string).collect();
            FfiError::usage(format!(
                "{kind} buffer must be {} bytes long, not {}",
                list.join(" or "),
                buf.len()
            ))
        })?;
    let mut out = Vec::with_capacity(count);
    let mut at = 0usize;
    for &size in sizes.iter().take(count) {
        let page = buf
            .get(at..at + size)
            .ok_or_else(|| FfiError::usage(format!("{kind} buffer is too short")))?;
        out.push(page);
        at += size;
    }
    Ok(out)
}

/// Decode raw S.M.A.R.T. pages captured from a drive.
///
/// `kind` is `"nvme"` or `"ata"`:
///
/// - `"nvme"`: 512 bytes of the SMART / Health Information log page (0x02), optionally
///   followed by the 4096-byte Identify Controller page (4608 bytes in total).
/// - `"ata"`: 512 bytes of SMART READ DATA, optionally followed by 512 bytes of SMART READ
///   THRESHOLDS (1024 bytes in total) and then 512 bytes of IDENTIFY DEVICE (1536 bytes).
///
/// Returns a JSON `SmartReport` or `NULL` on failure. `buf` is only read and not retained.
///
/// # Safety
///
/// `buf` must be `NULL` (only with `len` 0) or point to `len` readable bytes, and `kind`
/// must be `NULL` or a NUL-terminated UTF-8 string, all valid for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn necrofs_smart_decode(
    buf: *const u8,
    len: usize,
    kind: *const c_char,
) -> *mut c_char {
    json_call(|| {
        // SAFETY: forwarded caller contract.
        let kind = unsafe { arg_str(kind, "kind") }?;
        let bytes: &[u8] = if len == 0 {
            &[]
        } else if buf.is_null() {
            return Err(FfiError::usage("buf must not be NULL when len is not 0"));
        } else {
            // SAFETY: non-NULL and, by the caller's contract, `len` readable bytes that are
            // not modified during the call.
            unsafe { std::slice::from_raw_parts(buf, len) }
        };
        let report = match kind.to_ascii_lowercase().as_str() {
            "nvme" => {
                let p = pages(bytes, "nvme", &[512, 4096])?;
                necrofs::smart::decode_nvme_smart(p[0], p.get(1).copied())?
            }
            "ata" => {
                let p = pages(bytes, "ata", &[512, 512, 512])?;
                necrofs::smart::decode_ata_smart(p[0], p.get(1).copied(), p.get(2).copied())?
            }
            other => {
                return Err(FfiError::usage(format!(
                    "kind must be \"nvme\" or \"ata\", not {other:?}"
                )));
            }
        };
        to_json(&report)
    })
}

/// Hash a regular file read-only in one pass: SHA-256, SHA-1, MD5, Shannon entropy and a
/// magic-byte MIME type.
///
/// Returns a JSON `MultiHash` (`sha256`, `sha1`, `md5`, `bytes`, `entropy`, `mime`) or
/// `NULL` on failure.
///
/// # Safety
///
/// `path` must be `NULL` or a NUL-terminated UTF-8 string valid for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn necrofs_hash_file(path: *const c_char) -> *mut c_char {
    json_call(|| {
        // SAFETY: forwarded caller contract.
        let path = unsafe { arg_str(path, "path") }?;
        let file = std::fs::File::open(path)?;
        to_json(&necrofs::forensics::compute_reader_hashes(
            std::io::BufReader::new(file),
        )?)
    })
}

/// The error of the last failed `necrofs_*` call on this thread, as a JSON object
/// `{"code": "...", "message": "..."}`, or `NULL` when the last call succeeded.
///
/// The pointer is owned by the library. It stays valid until the next `necrofs_*` call on
/// the same thread. Never free it; copy it if it must outlive that.
#[unsafe(no_mangle)]
pub extern "C" fn necrofs_last_error() -> *const c_char {
    catch_unwind(|| {
        LAST_ERROR
            .try_with(|slot| {
                slot.try_borrow()
                    .ok()
                    .and_then(|s| s.as_ref().map(|c| c.as_ptr()))
            })
            .ok()
            .flatten()
            .unwrap_or(std::ptr::null())
    })
    .unwrap_or(std::ptr::null())
}

/// Free a string returned by `necrofs_probe`, `necrofs_scan`, `necrofs_extract`,
/// `necrofs_check`, `necrofs_smart_decode` or `necrofs_hash_file`. `NULL` is ignored.
///
/// # Safety
///
/// `ptr` must be `NULL` or a pointer returned by one of those functions that has not been
/// freed yet. Do not pass `necrofs_version()` or `necrofs_last_error()` results.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn necrofs_string_free(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    // SAFETY: by the caller's contract `ptr` came from `CString::into_raw` in `json_call`
    // and is freed exactly once here. Dropping a CString does not panic.
    drop(unsafe { CString::from_raw(ptr) });
}
