//! Read-only Flash-Friendly File System (F2FS) parser and recovery engine.
//!
//! Implemented purely from public F2FS on-disk format documentation (Linux kernel
//! `Documentation/filesystems/f2fs.rst` and Lee et al., "F2FS: A New File System for Flash
//! Storage", USENIX FAST '15). Contains zero GPL source code and adds zero external crates.
//!
//! Supports:
//! - Dual superblocks (`0xF2F52010` at +1024 B and +5120 B, 4 KiB blocks) with optional CRC32.
//! - Dual checkpoint packs (latest valid `checkpoint_ver` for live view, earlier valid pack
//!   for pre-deletion recovery via `Engine::Checkpoint`).
//! - Dual-copy NAT and SIT tables with version bitmaps and checkpoint summary NAT/SIT journals.
//! - Direct data blocks, direct/indirect/double-indirect node trees, inline data, inline
//!   dentries, regular dentry blocks, and transparent LZ4/Zstd compressed clusters.
//! - Full MACB timestamps (`atime`, `mtime`, `ctime`, `crtime`).
//! - Uncollected node-block recovery corroborated by SSA reverse entries (`Engine::Orphan`).
//! - Honest `fscrypt` detection (`F2FS_ENCRYPT_FL` / `F2FS_FEATURE_ENCRYPT` -> `F2FS_ENCRYPTED`).

pub(crate) mod app;
pub(crate) mod checkpoint;
pub(crate) mod layout;
pub(crate) mod nat_sit;
pub(crate) mod node;
pub(crate) mod superblock;
pub(crate) mod volume;

pub(crate) use superblock::probe_head;
pub(crate) use volume::Volume;
