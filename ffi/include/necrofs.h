/*
 * necrofs.h - read-only C interface to the necrofs library (JSON in, JSON out).
 *
 * Link with the shared library (libnecrofs_ffi.so, libnecrofs_ffi.dylib, necrofs_ffi.dll)
 * or the static library (libnecrofs_ffi.a, necrofs_ffi.lib) built by
 *     cargo build --release -p necrofs-ffi
 * A static link also needs the platform libraries Rust uses; on Linux:
 *     cc app.c -Iffi/include target/release/libnecrofs_ffi.a -lpthread -ldl -lm -lrt -lutil
 *
 * Only read-only operations are offered. No function writes to a source disk or image;
 * necrofs_extract writes recovered files to a separate destination folder only.
 *
 * Strings
 *   - Every string argument is NUL-terminated UTF-8. A required argument that is NULL, or
 *     that is not valid UTF-8, fails with the error code "USAGE".
 *   - options_json is either NULL, an empty string, or a JSON object. Unknown keys fail
 *     with "USAGE", so a misspelt option is never silently ignored.
 *
 * Ownership
 *   - necrofs_probe, necrofs_scan, necrofs_extract, necrofs_check, necrofs_smart_decode and
 *     necrofs_hash_file return a newly allocated JSON document that the caller owns and must
 *     release with necrofs_string_free (never with free()). They return NULL on failure.
 *   - necrofs_version returns a static string. Never free it.
 *   - necrofs_last_error returns a string owned by the library, valid until the next
 *     necrofs_* call on the same thread. Never free it; copy it to keep it.
 *   - Arguments are only read during the call and are never retained.
 *
 * Errors
 *   - On failure a function returns NULL and necrofs_last_error() describes the failure as
 *     {"code": "...", "message": "..."}. Codes include "USAGE" (bad argument or option),
 *     "INVALID_INPUT", "IO_ERROR", "LIVE_SOURCE" (the source is mounted or writable),
 *     "SYSTEM_DISK", "UNSAFE_OUTPUT" (destination on the source), "REGION_REQUIRED" (pick
 *     a partition), "SOURCE_GONE", "RESOURCE_LIMIT" and "PANIC" (an internal defect; the
 *     library caught it and stays usable).
 *   - A successful call clears the last error, so necrofs_last_error() returns NULL.
 *   - The last error is per thread. Calls on different threads do not share state.
 *
 * Threads
 *   - All functions may be called from any thread. Separate calls do not share state
 *     besides the per-thread last error.
 */
#ifndef NECROFS_H
#define NECROFS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Version of the contract in this header. */
#define NECROFS_ABI_VERSION 1

/* Library version, for example "1.2.0". Static string: never free. */
const char *necrofs_version(void);

/* Contract version implemented by the library (compare with NECROFS_ABI_VERSION). */
uint32_t necrofs_abi_version(void);

/*
 * Probe the partition table and filesystems of a disk, partition or image.
 * Result: {"size", "sector_size", "container", "table", "regions": [{"start", "len",
 * "origin", "partition", "label", "fs", "readable"}], "notes"}.
 */
char *necrofs_probe(const char *source);

/*
 * Scan for live and deleted files. options_json keys (all optional):
 *   "partition": number           read this partition of a whole-disk source
 *   "offset", "length": bytes     read a filesystem at this byte range instead
 *   "only": [paths or globs]      targeted scan of matching files only
 *   "filters": [expressions]      CLI filter grammar, all must match: "kind:deleted",
 *                                 "size>=1024", "ext:pdf,docx", "mime:image/x", ...
 *   "mode": "full" | "quick"      default "full"
 *   "include_live", "include_deleted": booleans, default true
 *   "max_entries": number         keep at most this many entries
 *   "catalog": path               keep the full scan's SQLite catalog here (full mode only)
 * Result: {"filesystem", "source_size", "entries": [{"path", "name", "kind", "size",
 * "inode", "deleted", "live", "status", "confidence", "sha256", ...}], "warnings",
 * "partial"}.
 */
char *necrofs_scan(const char *source, const char *options_json);

/*
 * Extract matched files into a separate folder. options_json keys:
 *   "target": path (required)     destination folder, not on the source
 *   "partition", "offset", "length", "only", "filters",
 *   "include_live", "include_deleted"   as for necrofs_scan
 *   "preserve_paths": bool        default true
 *   "overwrite": bool             default false (existing files are skipped)
 *   "verify": bool                default true: read files back and compare SHA-256
 * Result: {"filesystem", "extracted", "skipped", "bytes_written", "warnings",
 * "files": [{"path", "output", "bytes", "deleted", "sha256", "expected_sha256",
 * "verified"}], "verify_failures"}. A verification mismatch is reported in the result.
 */
char *necrofs_extract(const char *source, const char *options_json);

/*
 * Check partition-table or filesystem integrity strictly read-only. options_json: NULL for
 * the whole source, or {"partition"} / {"offset", "length"}.
 * Result: {"filesystem", "ok", "repair_supported", "issues": [{"code", "severity",
 * "repairable", "location", "detail"}], "warnings"}.
 */
char *necrofs_check(const char *source, const char *options_json);

/*
 * Decode raw S.M.A.R.T. pages. kind "nvme": 512-byte log page 0x02, optionally followed by
 * the 4096-byte Identify Controller page. kind "ata": 512-byte SMART data, optionally
 * followed by 512-byte thresholds and then 512-byte IDENTIFY DEVICE. buf may be NULL only
 * when len is 0. Result: a SmartReport JSON object ("status", "temperature_celsius", ...).
 */
char *necrofs_smart_decode(const unsigned char *buf, size_t len, const char *kind);

/*
 * Hash a file read-only: {"sha256", "sha1", "md5", "bytes", "entropy", "mime"}.
 */
char *necrofs_hash_file(const char *path);

/* Last error on this thread as {"code", "message"}, or NULL. Owned by the library. */
const char *necrofs_last_error(void);

/* Free a string returned by the functions above. NULL is ignored. */
void necrofs_string_free(char *s);

#ifdef __cplusplus
}
#endif

#endif /* NECROFS_H */
