//! Hooks for the zero-dependency robustness (mutation fuzz) harness in `tests/fuzz_all.rs`.
//!
//! Hidden from the documentation and not part of the supported library API: names and
//! signatures may change in any release. Every hook is read-only with respect to its input.

#[cfg(feature = "cli")]
use std::ffi::OsString;

/// Run the command line in `args` (program name first) inside the calling thread.
///
/// Reports that would go to standard output are collected in memory and returned with the
/// exit status, so many cases can run in one process without flooding the terminal. The
/// background update check is never started.
#[cfg(feature = "cli")]
pub fn run_cli_captured(args: &[OsString]) -> (u8, Vec<u8>) {
    /// Clears the capture buffer even when the command panics.
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            crate::STDOUT_CAPTURE.with(|cell| *cell.borrow_mut() = None);
        }
    }
    crate::STDOUT_CAPTURE.with(|cell| *cell.borrow_mut() = Some(Vec::new()));
    let reset = Reset;
    let code = crate::linux_app::run_args(args, false);
    let out = crate::STDOUT_CAPTURE.with(|cell| cell.borrow_mut().take().unwrap_or_default());
    drop(reset);
    (code, out)
}

/// A stand-alone decoder reachable from on-disk data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codec {
    /// Apple LZFSE (`bvx-`/`bvx1`/`bvx2`/`bvxn` blocks) used by APFS/HFS+ decmpfs and DMG.
    Lzfse,
    /// Apple LZVN used by APFS/HFS+ decmpfs and DMG.
    Lzvn,
    /// NTFS LZNT1 compression units.
    Lznt1,
    /// Raw LZO1X stream.
    Lzo1x,
    /// Btrfs LZO framing (per-sector segment headers around LZO1X).
    BtrfsLzo,
    /// Snappy raw blocks used by AFF4.
    Snappy,
    /// LZ4 raw blocks used by AFF4 and F2FS.
    Lz4,
    /// One F2FS compressed cluster with LZ4 payload (header, checksum and payload).
    F2fsLz4Cluster,
}

/// Decode `input` with `codec`, producing at most `max_out` bytes.
///
/// Errors are returned as text; a robust decoder must never panic, loop forever or allocate
/// more than a small multiple of `max_out`.
pub fn decode(codec: Codec, input: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
    match codec {
        Codec::Lzfse => {
            crate::fs_mac::apfs::decmpfs::decode_lzfse(input, max_out).map_err(|e| e.to_string())
        }
        Codec::Lzvn => {
            crate::fs_mac::apfs::decmpfs::decode_lzvn(input, max_out).map_err(|e| e.to_string())
        }
        Codec::Lznt1 => {
            crate::fs_ntfs::lznt1::decompress(input, max_out, max_out).map_err(|e| e.to_string())
        }
        Codec::Lzo1x => {
            crate::fs_btrfs::btree::decompress_lzo1x(input, max_out).map_err(|e| e.to_string())
        }
        Codec::BtrfsLzo => crate::fs_btrfs::btree::decompress_btrfs_lzo(input, max_out, 4096)
            .map_err(|e| e.to_string()),
        Codec::Snappy => crate::disk::container::forensic_codecs::snappy_decompress(input, max_out)
            .map_err(|e| e.to_string()),
        Codec::Lz4 => {
            crate::disk::container::forensic_codecs::lz4_decompress(input, max_out, max_out)
                .map_err(|e| e.to_string())
        }
        Codec::F2fsLz4Cluster => crate::fs_f2fs::node::decompress_cluster(
            crate::fs_f2fs::layout::COMPRESS_ALGO_LZ4,
            input,
            max_out,
            true,
        )
        .map_err(str::to_owned),
    }
}

/// Encode `input` with the crate's own encoder for codecs that have one (seed material).
pub fn encode(codec: Codec, input: &[u8]) -> Option<Vec<u8>> {
    match codec {
        Codec::Snappy => Some(crate::disk::container::forensic_codecs::snappy_compress(
            input,
        )),
        Codec::Lz4 => Some(crate::disk::container::forensic_codecs::lz4_compress(input)),
        _ => None,
    }
}

/// Parse an AFF4 `information.turtle` document; returns the number of triples.
pub fn parse_turtle(input: &str) -> Result<usize, String> {
    crate::disk::container::aff4::fuzz_parse_turtle(input).map_err(|e| e.to_string())
}

/// Parse a ZIP central-directory extra field with every size marked as a ZIP64 sentinel;
/// returns the resolved (uncompressed size, compressed size, local header offset).
pub fn parse_zip64_extra(extra: &[u8]) -> (u64, u64, u64) {
    crate::disk::container::aff4::fuzz_parse_zip64_extra(extra)
}
