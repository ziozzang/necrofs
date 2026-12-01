# Recovery engines

Scan and dump use A and B first. A reads historical inode maps by generation. B associates directory entries with the same file lifetime. Timeline shows these journal events.

C reads orphan extent leaves and ext3 indirect blocks. An offset-based fallback name identifies each inferred file. The manifest records the mapping block, its original logical start, and the journal sequence when available. An interior extent leaf yields a fragment. For ext3, C requires a recognizable file prefix where it infers the twelve direct blocks preceding the indirect data.

D examines the remaining free blocks in the replayed allocation bitmap. It recognizes NPY, MAT v5, MATLAB 7.3, HDF5 and line-oriented code. A scalar NPY shape or binary format header can supply a length. Code boundaries depend on adjacency, UTF-8 and zero padding. The analyzer reports MAT variable names when available in its bounded prefix.

C and D mark every result `LOW_CONFIDENCE` and save it under `files_partial/recovered/`. `CONTIG_ASSUMED` flags inferred physical adjacency. `HIGH_STRUCTURAL` describes format and allocation evidence. Every inferred file has `ok: false`. Compare its SHA-256 with an independent digest before using its contents.

E checks unclaimed, block-aligned zlib streams for complete Git blobs. The manifest records the Git object ID (SHA-1 over the header and payload) and SHA-256 of the extracted payload. A Vim swap signature yields one header block as a fragment. Matching output hashes share a `duplicate_group` while each physical source keeps its own record.

Read `name_hypotheses` for the proposed basenames, evidence tiers, weights and sources. The scanner consults journal entries, directory slack, Python caches, MATLAB autosaves, shell history, literal filenames in code and internal declarations. When competing names have identical support across tiers, an inferred file keeps its block name. Catalog table `io_edges` records the referring path, operation and target basename, including references with no matching candidate. The source column can be an offset-based path assigned before naming.

Live trace files must fit in 64 KiB. Recovered scripts contribute at most their first 64 KiB, and free bytecode traces are inspected within the first block. Code references cover common literal calls and shell commands. Git extraction requires contiguous free blocks and limits both compressed and expanded objects to 16 MiB. A computed Git ID identifies the object bytes. Confirm original identity using an independent record. Name inference never upgrades recovery status.

Live SHA256SUMS and .sha256 files can associate a basename with candidate bytes through a full GNU SHA-256 record. Conflicting names retain their evidence. This affects name ranking only.

The scanner follows nested, aligned directory records in merged space. For generation-specific basename clues, a committed transaction must show both a live directory entry and a live regular inode. Residual bytes may predate that generation. Htree index nodes contain routing hashes and block numbers. Name lookup uses the directory entries in the leaves.

A carved file can inherit a residual basename when a free, deleted regular inode still records its exact size and one matching initialized extent. The basename must agree with independent evidence from a filename or module declaration, a matching checksum record, or an identical autosave. Conflicting names keep the fallback path. The released directory inode must still map its first block, and the child deletion and change times must fall on or before the directory deletion time. In a live directory it requires two surviving numbered filenames in the same leaf with the same prefix, digit width and extension as the actual residual name. It does not generate missing numbers. This optional lookup budgets 8,192 record or block inspections and visits up to 256 blocks per removed directory. Source comments such as `# File: reduce.py`, `% @file reduce.m` and `# Module: lab.reduce` also supply estimates. A shebang alone identifies an interpreter. An outdated header can give a wrong basename.
