# Reading output

Inspect emits geometry, raw feature words and names, risk signals and read-error ranges. --live-tree adds reachable entries and regular-file hashes. Dump places verified candidates in files/ and remaining candidates in files_partial/. Consult the manifest for the engine, status, damaged ranges, deletion time and original mtime. Apply output guards to the catalog and recovery.log.

Damage intervals are [start, end) offsets in bytes within the original logical file. The catalog stores block runs and historical inode and directory evidence. Dump restores original filename bytes and mtime in Unix seconds. A non-UTF-8 output path has output_encoding=percent-bytes. The manifest includes the input and content SHA-256 values. recovery.log records the scan identity and warnings.
