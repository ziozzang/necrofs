//! Calls the exported C functions exactly as a C program would: C strings in, owned JSON
//! strings out, `necrofs_last_error` after a failure, `necrofs_string_free` on every result.

mod support;

use necrofs_ffi::*;
use serde_json::Value;
use std::ffi::{CStr, CString, c_char};
use std::fs;
use std::ptr;
use support::{Fixtures, write_fixtures};

fn cstr(s: &str) -> CString {
    CString::new(s).unwrap()
}

/// Read the last error of this thread as JSON, or `None` when there is none.
fn last_error() -> Option<Value> {
    let p = necrofs_last_error();
    if p.is_null() {
        return None;
    }
    // SAFETY: a non-NULL result is a library-owned NUL-terminated string valid until the
    // next necrofs_* call on this thread.
    let text = unsafe { CStr::from_ptr(p) }.to_str().unwrap().to_owned();
    Some(serde_json::from_str(&text).unwrap())
}

/// Take ownership of a result: parse it and free it, or return the last error.
fn take(p: *mut c_char) -> Result<Value, Value> {
    if p.is_null() {
        let err = last_error().expect("a NULL result always sets the last error");
        assert!(
            err["code"].is_string() && err["message"].is_string(),
            "{err}"
        );
        return Err(err);
    }
    assert!(
        necrofs_last_error().is_null(),
        "success clears the last error"
    );
    // SAFETY: a non-NULL result is an owned NUL-terminated string from the library.
    let text = unsafe { CStr::from_ptr(p) }.to_str().unwrap().to_owned();
    // SAFETY: freed exactly once, with the library's own function.
    unsafe { necrofs_string_free(p) };
    Ok(serde_json::from_str(&text).unwrap())
}

fn probe(source: &str) -> Result<Value, Value> {
    let s = cstr(source);
    // SAFETY: valid C string for the call.
    take(unsafe { necrofs_probe(s.as_ptr()) })
}

fn with_opts(
    f: unsafe extern "C" fn(*const c_char, *const c_char) -> *mut c_char,
    source: &str,
    opts: Option<Value>,
) -> Result<Value, Value> {
    let s = cstr(source);
    let o = opts.map(|v| cstr(&v.to_string()));
    let op = o.as_ref().map_or(ptr::null(), |c| c.as_ptr());
    // SAFETY: valid C strings (or NULL options) for the call.
    take(unsafe { f(s.as_ptr(), op) })
}

fn scan(source: &str, opts: Value) -> Result<Value, Value> {
    with_opts(necrofs_scan, source, Some(opts))
}

fn entries(report: &Value) -> &Vec<Value> {
    report["entries"].as_array().expect("entries array")
}

fn has(report: &Value, name: &str, live: bool) -> bool {
    entries(report)
        .iter()
        .any(|e| e["live"] == live && e["name"].as_str().unwrap().eq_ignore_ascii_case(name))
}

fn sha_file(path: &std::path::Path) -> String {
    let p = cstr(path.to_str().unwrap());
    // SAFETY: valid C string.
    let h = take(unsafe { necrofs_hash_file(p.as_ptr()) }).unwrap();
    h["sha256"].as_str().unwrap().to_owned()
}

fn fixtures() -> (tempfile::TempDir, Fixtures) {
    let dir = tempfile::tempdir().unwrap();
    let fx = write_fixtures(dir.path());
    (dir, fx)
}

#[test]
fn version_matches_the_library_and_abi() {
    // SAFETY: static NUL-terminated string.
    let v = unsafe { CStr::from_ptr(necrofs_version()) }
        .to_str()
        .unwrap();
    let manifest = fs::read_to_string(support::workspace_root().join("Cargo.toml")).unwrap();
    let root_version = manifest
        .lines()
        .find_map(|l| l.strip_prefix("version = "))
        .unwrap()
        .trim_matches('"');
    assert_eq!(
        v, root_version,
        "ffi/Cargo.toml version must follow necrofs"
    );
    assert_eq!(necrofs_abi_version(), 1);
    let header =
        fs::read_to_string(support::workspace_root().join("ffi/include/necrofs.h")).unwrap();
    assert!(header.contains("#define NECROFS_ABI_VERSION 1"));
}

#[test]
fn probe_scan_check_and_extract_fat32_partition() {
    let (dir, fx) = fixtures();
    let img = fx.fat32.path_str();
    let before = sha_file(&fx.fat32.path);

    let summary = probe(img).unwrap();
    assert_eq!(summary["table"], "gpt");
    assert_eq!(summary["regions"][0]["fs"], "fat32");
    assert_eq!(summary["regions"][0]["partition"], 1);

    let full = scan(img, serde_json::json!({ "partition": 1 })).unwrap();
    assert_eq!(full["filesystem"], "fat32");
    assert!(has(&full, "report.pdf", true), "{full}");
    assert!(has(&full, "secret.txt", false), "{full}");

    let live_only = scan(
        img,
        serde_json::json!({ "partition": 1, "include_deleted": false }),
    )
    .unwrap();
    assert!(entries(&live_only).iter().all(|e| e["live"] == true));

    let deleted = scan(
        img,
        serde_json::json!({ "partition": 1, "filters": ["kind:deleted"] }),
    )
    .unwrap();
    assert!(!entries(&deleted).is_empty());
    assert!(entries(&deleted).iter().all(|e| e["deleted"] == true));
    assert!(has(&deleted, "secret.txt", false));

    let by_ext = scan(
        img,
        serde_json::json!({ "partition": 1, "filters": ["ext:pdf", "size>=1"] }),
    )
    .unwrap();
    assert_eq!(entries(&by_ext).len(), 1, "{by_ext}");

    let only = scan(
        img,
        serde_json::json!({ "partition": 1, "only": ["report.pdf"] }),
    )
    .unwrap();
    assert_eq!(entries(&only).len(), 1);
    assert_eq!(entries(&only)[0]["size"], fx.fat32.live.data.len());
    assert_eq!(entries(&only)[0]["sha256"], fx.fat32.live.sha256());

    let quick = scan(img, serde_json::json!({ "partition": 1, "mode": "quick" })).unwrap();
    assert!(has(&quick, "report.pdf", true), "{quick}");

    let limited = scan(img, serde_json::json!({ "partition": 1, "max_entries": 1 })).unwrap();
    assert_eq!(entries(&limited).len(), 1);

    // A persistent catalog is written by a full scan and reused by the next one.
    let catalog = dir.path().join("out").join("catalog.sqlite");
    fs::create_dir_all(catalog.parent().unwrap()).unwrap();
    let first = scan(
        img,
        serde_json::json!({ "partition": 1, "catalog": catalog.to_str().unwrap() }),
    )
    .unwrap();
    assert!(catalog.is_file(), "catalog written");
    let again = scan(
        img,
        serde_json::json!({ "partition": 1, "catalog": catalog.to_str().unwrap() }),
    )
    .unwrap();
    assert_eq!(entries(&first).len(), entries(&again).len());

    let whole = with_opts(necrofs_check, img, None).unwrap();
    assert_eq!(whole["filesystem"], "partition_table");
    assert_eq!(whole["ok"], true, "{whole}");
    let part = with_opts(
        necrofs_check,
        img,
        Some(serde_json::json!({ "partition": 1 })),
    )
    .unwrap();
    assert_eq!(part["filesystem"], "fat32");

    let out = dir.path().join("recovered");
    let report = with_opts(
        necrofs_extract,
        img,
        Some(serde_json::json!({
            "partition": 1,
            "target": out.to_str().unwrap(),
            "verify": true,
        })),
    )
    .unwrap();
    assert_eq!(report["verify_failures"], 0, "{report}");
    assert!(report["extracted"].as_u64().unwrap() >= 2, "{report}");
    for expected in [&fx.fat32.live, &fx.fat32.deleted] {
        let file = report["files"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| {
                f["path"]
                    .as_str()
                    .unwrap()
                    .to_ascii_lowercase()
                    .ends_with(expected.name)
            })
            .unwrap_or_else(|| panic!("{} missing in {report}", expected.name));
        assert_eq!(file["verified"], true);
        assert_eq!(file["sha256"], expected.sha256());
        let written = std::path::PathBuf::from(file["output"].as_str().unwrap());
        assert_eq!(fs::read(&written).unwrap(), expected.data);
        assert_eq!(sha_file(&written), expected.sha256());
    }

    // Extracting again without overwrite skips every file that already exists.
    let again = with_opts(
        necrofs_extract,
        img,
        Some(serde_json::json!({
            "partition": 1,
            "target": out.to_str().unwrap(),
            "only": ["report.pdf"],
        })),
    )
    .unwrap();
    assert_eq!(again["extracted"], 0);
    assert_eq!(again["skipped"], 1);

    assert_eq!(before, sha_file(&fx.fat32.path), "source left untouched");
}

#[test]
fn ext4_live_and_deleted_round_trip() {
    let (dir, fx) = fixtures();
    let img = fx.ext4.path_str();
    let before = sha_file(&fx.ext4.path);

    let summary = probe(img).unwrap();
    assert_eq!(summary["regions"][0]["fs"], "ext4", "{summary}");

    let full = scan(img, serde_json::json!({})).unwrap();
    assert!(has(&full, "live.txt", true), "{full}");
    assert!(has(&full, "secret.txt", false), "{full}");

    let out = dir.path().join("ext-out");
    let report = with_opts(
        necrofs_extract,
        img,
        Some(serde_json::json!({ "target": out.to_str().unwrap(), "only": ["live.txt", "secret.txt"] })),
    )
    .unwrap();
    assert_eq!(report["verify_failures"], 0, "{report}");
    for expected in [&fx.ext4.live, &fx.ext4.deleted] {
        let file = report["files"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["path"].as_str().unwrap().ends_with(expected.name))
            .unwrap_or_else(|| panic!("{} missing in {report}", expected.name));
        assert_eq!(file["verified"], true, "{file}");
        let written = fs::read(file["output"].as_str().unwrap()).unwrap();
        assert_eq!(written, expected.data);
    }
    assert_eq!(before, sha_file(&fx.ext4.path), "source left untouched");
}

#[test]
fn smart_decode_nvme_and_ata_pages() {
    let mut log = vec![0u8; 512];
    log[0] = 0x04; // reliability degraded
    log[1..3].copy_from_slice(&315u16.to_le_bytes()); // 42 C
    log[3] = 100;
    log[4] = 10;
    let mut ctrl = vec![0u8; 4096];
    ctrl[4..24].fill(b' ');
    ctrl[4..12].copy_from_slice(b"SN123456");
    ctrl[24..64].fill(b' ');
    ctrl[24..38].copy_from_slice(b"NECRO-NVME-1TB");
    let mut both = log.clone();
    both.extend_from_slice(&ctrl);

    let kind = cstr("nvme");
    // SAFETY: buffers and strings valid for each call.
    let r = take(unsafe { necrofs_smart_decode(log.as_ptr(), log.len(), kind.as_ptr()) }).unwrap();
    assert_eq!(r["status"], "CRITICAL_IMAGING_RECOMMENDED", "{r}");
    // SAFETY: as above.
    let r =
        take(unsafe { necrofs_smart_decode(both.as_ptr(), both.len(), kind.as_ptr()) }).unwrap();
    assert!(r.to_string().contains("NECRO-NVME-1TB"), "{r}");

    // SAFETY: as above.
    let err = take(unsafe { necrofs_smart_decode(log.as_ptr(), 100, kind.as_ptr()) }).unwrap_err();
    assert_eq!(err["code"], "USAGE");
    let other = cstr("scsi");
    // SAFETY: as above.
    let err =
        take(unsafe { necrofs_smart_decode(log.as_ptr(), log.len(), other.as_ptr()) }).unwrap_err();
    assert_eq!(err["code"], "USAGE");
    // SAFETY: NULL buffer with a nonzero length is rejected before any read.
    let err = take(unsafe { necrofs_smart_decode(ptr::null(), 512, kind.as_ptr()) }).unwrap_err();
    assert_eq!(err["code"], "USAGE");

    // ATA: 512 zero bytes are a well-formed (empty) SMART data page or a decode error, but
    // never a crash; either way the call returns cleanly.
    let ata = cstr("ata");
    let page = vec![0u8; 512];
    // SAFETY: as above.
    let res = take(unsafe { necrofs_smart_decode(page.as_ptr(), page.len(), ata.as_ptr()) });
    if let Err(e) = res {
        assert_ne!(e["code"], "PANIC");
    }
}

#[test]
fn hash_file_reports_all_digests() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("hello.txt");
    fs::write(&path, b"hello world").unwrap();
    let p = cstr(path.to_str().unwrap());
    // SAFETY: valid C string.
    let h = take(unsafe { necrofs_hash_file(p.as_ptr()) }).unwrap();
    assert_eq!(h["md5"], "5eb63bbbe01eeed093cb22bb8f5acdc3");
    assert_eq!(h["sha1"], "2aae6c35c94fcfb415dbe95f408b9ce91ee846ed");
    assert_eq!(
        h["sha256"],
        "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
    );
    assert_eq!(h["bytes"], 11);
}

#[test]
fn errors_are_reported_not_panicked() {
    let (dir, fx) = fixtures();
    let img = fx.fat32.path_str();

    // SAFETY: NULL arguments are part of the contract and rejected.
    let err = take(unsafe { necrofs_probe(ptr::null()) }).unwrap_err();
    assert_eq!(err["code"], "USAGE");
    // SAFETY: as above.
    let err = take(unsafe { necrofs_scan(ptr::null(), ptr::null()) }).unwrap_err();
    assert_eq!(err["code"], "USAGE");
    // SAFETY: as above.
    let err = take(unsafe { necrofs_hash_file(ptr::null()) }).unwrap_err();
    assert_eq!(err["code"], "USAGE");

    let missing = dir.path().join("no-such.img");
    let err = probe(missing.to_str().unwrap()).unwrap_err();
    assert_ne!(err["code"], "PANIC");
    assert!(!err["message"].as_str().unwrap().is_empty());

    // Not valid UTF-8.
    let bad = CString::new(vec![0xffu8, 0xfe]).unwrap();
    // SAFETY: NUL-terminated (invalid UTF-8 is rejected).
    let err = take(unsafe { necrofs_probe(bad.as_ptr()) }).unwrap_err();
    assert_eq!(err["code"], "USAGE");

    // Malformed JSON, unknown keys, bad values.
    let s = cstr(img);
    let junk = cstr("{not json");
    // SAFETY: valid C strings.
    let err = take(unsafe { necrofs_scan(s.as_ptr(), junk.as_ptr()) }).unwrap_err();
    assert_eq!(err["code"], "USAGE");
    for opts in [
        serde_json::json!({ "partiton": 1 }),
        serde_json::json!({ "mode": "fast" }),
        serde_json::json!({ "partition": 1, "offset": 0 }),
        serde_json::json!({ "partition": 1, "filters": ["colour:red"] }),
        serde_json::json!({ "partition": 1, "mode": "quick", "catalog": "x.sqlite" }),
    ] {
        let err = scan(img, opts.clone()).unwrap_err();
        assert_eq!(err["code"], "USAGE", "{opts}: {err}");
    }
    let err = with_opts(
        necrofs_extract,
        img,
        Some(serde_json::json!({ "partition": 1 })),
    )
    .unwrap_err();
    assert_eq!(err["code"], "USAGE");
    assert!(err["message"].as_str().unwrap().contains("target"));
    // A whole-disk source without a partition either scans or asks for one; never a panic.
    if let Err(err) = scan(img, serde_json::json!({})) {
        assert_ne!(err["code"], "PANIC", "{err}");
    }

    // Empty and null options mean defaults.
    let empty = cstr("");
    // SAFETY: valid C strings.
    let ok = take(unsafe { necrofs_check(s.as_ptr(), empty.as_ptr()) }).unwrap();
    assert_eq!(ok["filesystem"], "partition_table");
    let null = cstr("null");
    // SAFETY: valid C strings.
    take(unsafe { necrofs_check(s.as_ptr(), null.as_ptr()) }).unwrap();

    // Freeing NULL is a no-op.
    // SAFETY: NULL is explicitly allowed.
    unsafe { necrofs_string_free(ptr::null_mut()) };
}

#[test]
fn last_error_is_per_thread_and_cleared_by_success() {
    // SAFETY: NULL is rejected by contract.
    assert!(unsafe { necrofs_probe(ptr::null()) }.is_null());
    assert!(last_error().is_some());
    let other = std::thread::spawn(|| necrofs_last_error().is_null())
        .join()
        .unwrap();
    assert!(other, "another thread sees no error");
    assert!(
        last_error().is_some(),
        "error still readable on this thread"
    );
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("x");
    fs::write(&path, b"x").unwrap();
    sha_file(&path);
    assert!(last_error().is_none(), "success clears the error");
}
