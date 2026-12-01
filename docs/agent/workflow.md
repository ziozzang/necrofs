# Working with an image

Record the source hash and keep an independent image copy. Use an unmounted image for inspection. Place any recovery output on separate media. Compare the image hash after reading. For the implemented commands and gates, see [progress](../PROGRESS.md). For planned recovery commands and the complete workflow, see [SPEC §6.10](../SPEC.md).

Run `necrofs inspect --source copy.img --json` to read geometry and risk signals. Inspect writes only to stdout/stderr. Pass --target, --catalog, --log or --plugin-work-dir to check a proposed output. SQLite sidecars are checked as well. Exit 20 requires another destination. Exit 22 means the source is mounted read-write. Prefer an unmounted image. A human can request --force-live to inspect an unstable source, which adds LIVE_SOURCE. An image file has unknown discard capability because it does not preserve the hardware queue.
