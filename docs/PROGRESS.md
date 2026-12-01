# Progress

## Stage 0 plan

Scope: fixture producer, oracle format and rootless harness. References: SPEC §§4–6, TESTING §§7.1–7.6 and ONDISK.
Gate: commit kernel-generated F1–F4 S1 images; the harness reports the missing implementation.
1. Test for the four before/after pairs and observe the missing fixture failure.
2. Generate 64 MiB images in a private workspace and capture each pre-deletion map and content hash.
3. Decompress read-only copies, validate hashes and compare inspect with dumpe2fs.
4. Record the expected inspect failure, privileged cleanup and compressed size.
