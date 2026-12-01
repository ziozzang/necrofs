# Working with an image

Record the source hash and keep an independent image copy. Use an unmounted image for inspection. Place any recovery output on separate media. Compare the image hash after reading. For the implemented commands and gates, see [progress](../PROGRESS.md). For planned recovery commands and the complete workflow, see [SPEC §6.10](../SPEC.md).

Run `necrofs inspect --source copy.img --json` to read geometry and risk signals. Inspect writes only to stdout/stderr. Pass --target, --catalog, --log or --plugin-work-dir to check a proposed output. SQLite sidecars are checked as well. Exit 20 requires another destination. Exit 22 means the source is mounted read-write. Prefer an unmounted image. A human can request --force-live to inspect an unstable source, which adds LIVE_SOURCE. An image file has unknown discard capability because it does not preserve the hardware queue.

To compare an intact tree with an external inventory, run `necrofs inspect --source before.img --live-tree --json`. This reads reachable files and hashes their bytes up to inode size. Holes and unwritten extents contribute zeros. Paths use reversible %HH escapes for non-ASCII, control and percent bytes. Times are Unix seconds. An absent hash can indicate read errors. For a large image, omit --live-tree when only geometry is needed.

Use `necrofs journal --source deleted.img --json` to inspect the full ring, including checksum failures and uncommitted records. Use `necrofs timeline --source deleted.img --csv` for deletion events, or `--json` for the block map, generation and name evidence. A timeline alone cannot certify that data survived.

Run `necrofs scan --source copy.img --catalog /recovery/case.sqlite --json`, then `necrofs dump --source copy.img --catalog /recovery/case.sqlite --target /recovery/output`. Dump scans automatically if needed. The default catalog is necrofs_catalog.sqlite in the working directory. Use a separate catalog for each image. The parent directory must exist. The output directory may be new or empty. Use --no-preserve-tree for a flat output and --no-verify-hash to skip rereading output bytes. The latter leaves ok false. Scan or dump with --help lists time, uid and path filters.

In stage 4, timeline also reads candidate blocks to report their current survival status. The resulting SHA-256 can be compared with any separately retained pre-deletion hash. Dump restores the original filename bytes even when timeline shows an escaped path.

### Dump to a filesystem

```sh
necrofs --agent dump --source copy.img --catalog /recovery/case.sqlite --target recovered.img --target-kind image --dry-run
necrofs dump --source copy.img --catalog /recovery/case.sqlite --target recovered.img --target-kind image --mkfs-option label=RECOVERED
```

For a block device, substitute its actual path for `/dev/loopN` below. Review the first command's target, size and file count before the write.

```sh
necrofs dump --source copy.img --catalog /recovery/case.sqlite --target /dev/loopN --target-kind block --dry-run
necrofs dump --source copy.img --catalog /recovery/case.sqlite --target /dev/loopN --target-kind block --i-understand-this-erases /dev/loopN
```

Both outputs contain a single Ext filesystem starting at byte zero. The block write replaces the leading filesystem-sized region. Bytes beyond that region remain on a larger device. Use `--size` to choose a larger filesystem. Reserve space for the planned image, the full recovery tree and any new catalog on the same filesystem on the image parent filesystem, or on the catalog parent filesystem for a block export. Block export prepares and checks a compact image there before opening the destination for writing. An interrupted device write can leave an incomplete target. Only exit 0 confirms readback. The manifest still distinguishes partial recoveries. [Options and capacity calculation](../SPEC.md#69-dump)
