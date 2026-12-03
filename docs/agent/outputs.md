# Reading output

Inspect emits geometry, raw feature words and names, risk signals and read-error ranges. --live-tree adds reachable entries and regular-file hashes. Dump places verified candidates in files/ and remaining candidates in files_partial/. Consult the manifest for the engine, status, damaged ranges, deletion time and original mtime. Apply output guards to the catalog and recovery.log.

Damage intervals are [start, end) offsets in bytes within the original logical file. The catalog stores block runs and historical inode and directory evidence. Dump restores original filename bytes and mtime in Unix seconds. A non-UTF-8 output path has output_encoding=percent-bytes. The manifest includes the input and content SHA-256 values. recovery.log records the scan identity and warnings.

Image and block exports preserve each recovered regular file's numeric owner, group, mode and recorded inode timestamps, including subsecond fields. The root of the filesystem contains the manifest and log. A successful export has reread every regular file, including partial candidates. A matching output hash confirms the bytes recorded in the manifest. Consult the recovery status for evidence of damage in the source.

In candidate JSON, the dump manifest and timeline CSV, `name_status` describes the displayed basename. `verified` requires a trusted directory entry from the recorded inode generation's lifetime. `estimated` identifies a proposed basename. `fallback` identifies a generated inode or block label. Check the separate content `status` and `ok` fields before using the bytes. Each JSON `name_hypotheses` entry records a name, evidence tier, ranking weight and source. Weights express precedence and have no statistical calibration. An inferred output path under `/recovered/` includes the block number so two matching basenames remain distinguishable.

Directory recovery restores the original modification time to the precision recorded in the inode, including fractional seconds when the destination filesystem supports them.
