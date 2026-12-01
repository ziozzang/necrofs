# Interpreting evidence

The VERIFIED status requires matching content evidence and every block free. Report damaged byte intervals for PARTIAL. UNVERIFIED means available evidence cannot establish survival. TRIMMED_SUSPECT means all read blocks were zero and the cause is uncertain. EXACT_EXTENT and MAPPED_ORPHAN identify map provenance. Name evidence is recorded separately. A live-tree SHA-256 identifies current bytes.

For a deleted file, VERIFIED combines the recorded deletion, a complete initialized map, allocation history, readable bytes and the supported format checks. A structurally valid replacement value in an unchecked payload can pass all of them. To confirm scientific values, compare content_sha256 with a digest recorded before deletion.
