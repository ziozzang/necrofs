# Selecting candidates

Scan, filter and dump accept the same selectors. Repeat `--filter EXPR` to require every predicate. Dedicated flags also combine with AND. Scan stores the full inventory even when its summary is filtered. Filter reads a source-matched catalog or scans in memory. Its JSON `files` array contains the selected candidates.

| Expression | Matching rule |
|---|---|
| `deleted>=TIME`, `deleted<TIME` | Inclusive lower and exclusive upper bounds. Use a UTC date, RFC 3339 instant, or signed Unix seconds. The deletion time falls back to the journal commit time. An unknown time fails a time predicate. |
| `uid:NUMBER` | Exact unsigned numeric UID. Unknown owners fail. |
| `path-prefix:TEXT` | Case-sensitive prefix of the displayed path, including %HH escapes. |
| `kind:NAME` (`state:NAME`) | `live`, `deleted` (`del`), `prev` (`prev_version`, `previous`). |
| `engine:NAME` | live, journal, orphan, carve, auxiliary, directory (FAT and exFAT), snapshot (APFS), checkpoint (APFS), mft (NTFS). |
| `status:NAME` | live, verified, partial, unverified, trimmed_suspect. |

Engine and status values are case-insensitive. Quote time expressions in a shell to preserve comparison characters. Unknown keys and invalid values exit 2 before opening the image.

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
```
