# Selecting candidates

Scan, filter and dump accept the same selectors. Repeat `--filter EXPR` to require every predicate. Dedicated flags also combine with AND. Scan stores the full inventory even when its summary is filtered. Filter reads a source-matched catalog or scans in memory. Its JSON `files` array contains the selected candidates.

| Expression | Matching rule |
|---|---|
| `deleted>=TIME`, `deleted<TIME` | Inclusive lower and exclusive upper bounds. Use a UTC date, RFC 3339 instant, or signed Unix seconds. The deletion time falls back to the journal commit time. An unknown time fails a time predicate. |
| `atime>=TIME`, `atime<TIME`, `mtime>=TIME`, `mtime<TIME`, `ctime>=TIME`, `ctime<TIME`, `created>=TIME`, `created<TIME` | MACB timestamp bounds (accessed, modified, metadata-changed, created/birth). Unknown timestamps fail. |
| `size>=BYTES`, `size<=BYTES` | Inclusive logical byte bounds; accepts `KiB`, `MiB`, `GiB`, `TiB`. |
| `ext:pdf,docx` | Case-insensitive comma-separated extension list (leading dot optional). |
| `mime:image/*`, `mime:application/pdf` | Case-insensitive MIME filter matching detected magic bytes or extension fallback. |
| `flag:NAME` | Match a forensic or evidence flag such as `TIMESTOMP_SUSPECT`, `HIGH_ENTROPY_MISMATCH`, `EXT_MIME_MISMATCH`, `HASHSET_MATCH`, or `YARA_MATCH`. |
| `uid:NUMBER` | Exact unsigned numeric UID. Unknown owners fail. |
| `path-prefix:TEXT` | Case-sensitive prefix of the displayed path, including %HH escapes. |
| `kind:NAME` (`state:NAME`) | `live`, `deleted` (`del`), `prev` (`prev_version`, `previous`). |
| `engine:NAME` | live, journal, orphan, carve, auxiliary, directory (FAT and exFAT), snapshot (APFS), checkpoint (APFS), mft (NTFS). |
| `status:NAME` | live, verified, partial, unverified, trimmed_suspect. |

Engine, status, MIME, extension, and flag values are case-insensitive. Quote time and size comparisons in a shell. Unknown keys and invalid values exit 2 before opening the image.

Additional forensic selectors on `scan`, `filter`, and `dump`:
- `--hashset FILE`: select only files whose SHA-256, SHA-1, or MD5 appears in `FILE` (blank lines and `#` comments ignored) and add `HASHSET_MATCH`.
- `--exclude-hashset FILE`: exclude known-good hashes (NSRL-style whitelist).
- `--grep PATTERN` (with optional `--grep-ignore-case`): stream-search candidate file contents without writing files to disk.
- `--rules PATH` (repeatable): evaluate YARA-lite rules against candidate file contents, flag matching files with `YARA_MATCH`, and record rule names in `yara_matches` (combine with `--filter flag:YARA_MATCH` to select only hits).

```sh
necrofs filter --source copy.img --uid 1000
necrofs filter --source copy.img --uid 0
necrofs filter --source copy.img --path-prefix /study/
necrofs filter --source copy.img --path-prefix /recovered/
necrofs filter --source copy.img --deleted-after 2026-11-28
necrofs filter --source copy.img --deleted-before 2026-12-01
necrofs filter --source copy.img --deleted-after 1795824000
necrofs filter --source copy.img --deleted-before 2026-12-01T12:00:00Z
necrofs filter --source copy.img --filter 'deleted>=2026-11-28'
necrofs filter --source copy.img --filter 'deleted<2026-12-01'
necrofs filter --source copy.img --filter 'mtime>=2026-11-28'
necrofs filter --source copy.img --filter 'created>=2026-11-28'
necrofs filter --source copy.img --filter 'size>=1KiB' --filter 'size<=10MiB'
necrofs filter --source copy.img --filter ext:pdf,docx
necrofs filter --source copy.img --filter 'mime:image/*'
necrofs filter --source copy.img --filter flag:TIMESTOMP_SUSPECT
necrofs filter --source copy.img --filter flag:HIGH_ENTROPY_MISMATCH
necrofs filter --source copy.img --filter flag:EXT_MIME_MISMATCH
necrofs filter --source copy.img --hashset iocs.txt --exclude-hashset nsrl.txt
necrofs filter --source copy.img --grep secret --grep-ignore-case
necrofs filter --source copy.img --rules ioc.yar --filter flag:YARA_MATCH
necrofs filter --source copy.img --filter uid:1000
necrofs filter --source copy.img --filter path-prefix:/study/
necrofs filter --source copy.img --filter engine:journal
necrofs filter --source copy.img --filter engine:orphan
necrofs filter --source copy.img --filter engine:carve
necrofs filter --source copy.img --filter engine:auxiliary
necrofs filter --source copy.img --filter status:verified
necrofs filter --source copy.img --filter status:partial
necrofs filter --source copy.img --filter status:unverified
necrofs filter --source copy.img --filter status:trimmed_suspect
necrofs filter --source copy.img --filter engine:journal --filter status:partial
necrofs filter --source copy.img --uid 1000 --path-prefix /study/
necrofs filter --source copy.img --filter kind:live
necrofs filter --source copy.img --filter kind:deleted
necrofs filter --source copy.img --filter kind:prev
necrofs filter --source copy.img --filter engine:live
necrofs filter --source copy.img --filter status:live
necrofs scan --source copy.img --only '*.docx' --json
necrofs dump --source copy.img --only /work/report.pdf --target restored
necrofs dump --source copy.img --archive evidence.tar.zst
```
