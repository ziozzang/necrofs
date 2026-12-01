# Decisions

- D01. The supplied review and the initial repository contain no standalone v0.1 specification. SPEC carries all supplied replacement sections 4–6. Earlier requirements referenced only by number remain open pending the original.
- D02. Use an explicit 4 KiB block size for F1/F3/F4. The host's small-filesystem mkfs profile selects 1 KiB. F2 explicitly selects 1 KiB and 128-byte inodes.
- D03. Store before and deleted images and a versioned JSON oracle per variant. The oracle includes full debugfs stat output, normalized data runs (indirect metadata excluded), and the size and SHA-256 of bytes dumped from the unmounted image. The generator refuses replacement. Python, NumPy, SciPy and h5py create real example formats. The rootless harness uses Python's standard library, zstd and e2fsprogs. guestfish is unavailable here; the authorized local sudo path exercises the running kernel.
