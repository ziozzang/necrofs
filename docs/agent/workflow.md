# Working with an image

Record the source hash and keep an independent image copy. Use an unmounted image for inspection. Place any recovery output on separate media. Compare the image hash after reading. For the implemented commands and gates, see [progress](../PROGRESS.md). For planned recovery commands and the complete workflow, see [SPEC §6.10](../SPEC.md).

Run `necrofs inspect --source copy.img --json` to read geometry and risk signals. Inspect writes only to stdout/stderr. Pass --target, --catalog, --log or --plugin-work-dir to check a proposed output. SQLite sidecars are checked as well. Exit 20 requires another destination. Exit 22 means the source is mounted read-write. Prefer an unmounted image. A human can request --force-live to inspect an unstable source, which adds LIVE_SOURCE. An image file has unknown discard capability because it does not preserve the hardware queue.

To compare an intact tree with an external inventory, run `necrofs inspect --source before.img --live-tree --json`. This reads reachable files and hashes their bytes up to inode size. Holes and unwritten extents contribute zeros. Paths use reversible %HH escapes for non-ASCII, control and percent bytes. Times are Unix seconds. An absent hash can indicate read errors. For a large image, omit --live-tree when only geometry is needed.

Use `necrofs journal --source deleted.img --json` to inspect the full ring, including checksum failures and uncommitted records. Use `necrofs timeline --source deleted.img --csv` for deletion events, or `--json` for the block map, generation and name evidence. A timeline alone cannot certify that data survived.

Run `necrofs scan --source copy.img --catalog /recovery/case.sqlite --json`, then `necrofs dump --source copy.img --catalog /recovery/case.sqlite --target /recovery/output`. Dump scans automatically if needed. The default catalog is necrofs_catalog.sqlite in the working directory. Use a separate catalog for each image. The parent directory must exist. The output directory may be new or empty. Use --no-preserve-tree for a flat output and --no-verify-hash to skip rereading output bytes. The latter leaves ok false. Scan or dump with --help lists time, uid and path filters.

In stage 4, timeline also reads candidate blocks to report their current survival status. The resulting SHA-256 can be compared with any separately retained pre-deletion hash. Dump restores the original filename bytes even when timeline shows an escaped path.
