# Interpreting evidence

The VERIFIED status requires matching content evidence and every block free. Report damaged byte intervals for PARTIAL. UNVERIFIED means available evidence cannot establish survival. TRIMMED_SUSPECT means all read blocks were zero and the cause is uncertain. EXACT_EXTENT and MAPPED_ORPHAN identify map provenance. Name evidence is recorded separately. A live-tree SHA-256 identifies current bytes.

For a deleted file, VERIFIED combines the recorded deletion, a complete initialized map, allocation history, readable bytes and the supported format checks. A structurally valid replacement value in an unchecked payload can pass all of them. To confirm scientific values, compare content_sha256 with a digest recorded before deletion.

FAT and exFAT keep no journal, so their files are never VERIFIED. RECORDED_RUN means the deleted entry records every cluster; HEURISTIC means the clusters after the first were assumed. Tell the user that such a file is a lead to check, and name the live files in `reused_by` when its status is PARTIAL.

For macOS disks, confidence ranks honestly from highest to lowest: `SNAPSHOT` (APFS immutable snapshot) ≥ `CHECKPOINT` (APFS prior checkpoint) / `EXACT_EXTENT` (HFS+ checksum-verified journal) > `MAPPED_ORPHAN` (leftover unallocated APFS B-tree node, never VERIFIED) > `HEURISTIC`. All-zero reads are flagged `TRIMMED_SUSPECT`, and reused blocks report `PARTIAL` with `reused_by`. Encrypted APFS stops with `ENCRYPTED_APFS`.
