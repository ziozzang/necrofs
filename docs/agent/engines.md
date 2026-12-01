# Recovery engines

Scan and dump use A and B first. A reads historical inode maps by generation. B associates directory entries with the same file lifetime. Timeline shows these journal events.

C reads orphan extent leaves and ext3 indirect blocks. An offset-based fallback name identifies each inferred file. The manifest records the mapping block, its original logical start, and the journal sequence when available. An interior extent leaf yields a fragment. For ext3, C requires a recognizable file prefix where it infers the twelve direct blocks preceding the indirect data.

D examines the remaining free blocks in the replayed allocation bitmap. It recognizes NPY, MAT v5, MATLAB 7.3, HDF5 and line-oriented code. A scalar NPY shape or binary format header can supply a length. Code boundaries depend on adjacency, UTF-8 and zero padding. The analyzer reports MAT variable names when available in its bounded prefix.

C and D mark every result `LOW_CONFIDENCE` and save it under `files_partial/recovered/`. `CONTIG_ASSUMED` flags inferred physical adjacency. `HIGH_STRUCTURAL` describes format and allocation evidence. Every inferred file has `ok: false`. Compare its SHA-256 with an independent digest before using its contents. E, the editor and development artifact engine, is planned for a later stage.
