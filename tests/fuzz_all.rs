//! Robustness harness: seeded mutation fuzzing of every on-disk parser, with no extra crates.
//!
//! Each target starts from a valid synthetic image built by the existing test helpers
//! (`tests/common/*`, plus builders copied into `tests/fuzz_seeds/*`). Every case applies a
//! few deterministic mutations (bit flips, 0x00/0xFF/random bytes, u16/u32/u64 boundary values
//! at structure offsets, truncation, extension, block splicing and duplication), writes the
//! result to a temporary file and runs the read-only commands in-process: `devices --source`,
//! `inspect --live-tree`, quick and full `scan`, `check` and `dump --only` into a temporary
//! folder (partition tables also `part list` and `--partition 1`). Stand-alone decoders
//! (LZFSE, LZVN, LZNT1, LZO, Snappy, LZ4, Turtle, ZIP64, S.M.A.R.T.) are driven directly.
//!
//! A case fails when it panics (including arithmetic overflow, which debug builds trap), when
//! it runs past its wall-clock budget (a hang), or when one allocation request is larger than
//! the cap below (an on-disk length that was trusted). Every finding names the target, the
//! case number and the mutations so it can be replayed with
//! `NECROFS_FUZZ_TARGET=<name> NECROFS_FUZZ_CASE=<n>`.
//!
//! Environment:
//! - `NECROFS_FUZZ_ITERS`: cases per image target (default 4; decoders run 25x as many).
//! - `NECROFS_FUZZ_SEED`: base seed (default fixed, so CI is deterministic).
//! - `NECROFS_FUZZ_TARGET`: run only targets whose name contains this text.
//! - `NECROFS_FUZZ_CASE`: run only this case number (replay).
//! - `NECROFS_FUZZ_CASE_SECS`: per-case wall-clock budget in seconds (default 60).
//! - `NECROFS_FUZZ_SAVE`: folder to save the bytes of every failing case.
//! - `NECROFS_FUZZ_JOBS`: cases run in parallel per target (default 1).
//! - `NECROFS_FUZZ_VERBOSE`: `1` prints each finding as it happens, `2` also every command.

#[path = "common/containers.rs"]
mod containers;
#[path = "common/ext.rs"]
mod ext;
#[path = "common/fat.rs"]
mod fat;
#[path = "common/mac.rs"]
mod mac;
#[path = "common/ntfs.rs"]
mod ntfs;
#[path = "fuzz_seeds/btrfs.rs"]
mod seed_btrfs;
#[path = "fuzz_seeds/f2fs.rs"]
mod seed_f2fs;
#[path = "fuzz_seeds/forensic.rs"]
mod seed_forensic;
#[path = "fuzz_seeds/smart.rs"]
mod seed_smart;
#[path = "fuzz_seeds/xfs.rs"]
mod seed_xfs;
#[path = "support/mod.rs"]
mod support;

use necrofs::fuzzing::{self, Codec};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    collections::BTreeMap,
    ffi::OsString,
    fs,
    io::Write,
    panic::{self, AssertUnwindSafe},
    path::{Path, PathBuf},
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

// ---------------------------------------------------------------------------------------------
// Allocation audit
// ---------------------------------------------------------------------------------------------

/// One allocation above this size on a fuzz worker is reported as a finding. Seeds are at most
/// a few MiB, and the largest legitimate buffer for them is far below this.
const SOFT_ALLOC_CAP: usize = 256 << 20;
/// An allocation above this size on a fuzz worker is refused so the process does not exhaust
/// the machine; Rust then aborts with "memory allocation failed" after this harness has
/// printed the case that caused it.
const HARD_ALLOC_CAP: usize = 2 << 30;

thread_local! {
    static AUDIT: Cell<bool> = const { Cell::new(false) };
    static LARGEST: Cell<usize> = const { Cell::new(0) };
    static CASE_ID: Cell<(&'static str, u64)> = const { Cell::new(("", 0)) };
}

struct AuditAlloc;

fn note_alloc(size: usize) -> bool {
    let auditing = AUDIT.try_with(Cell::get).unwrap_or(false);
    if !auditing {
        return true;
    }
    let _ = LARGEST.try_with(|l| {
        if size > l.get() {
            l.set(size);
        }
    });
    if size > HARD_ALLOC_CAP {
        let (target, case) = CASE_ID.try_with(Cell::get).unwrap_or(("?", 0));
        let mut buf = [0u8; 256];
        let mut cur = std::io::Cursor::new(&mut buf[..]);
        let _ = write!(
            cur,
            "\nnecrofs fuzz: refusing a {size}-byte allocation in target {target} case {case}\n"
        );
        let n = cur.position() as usize;
        let _ = std::io::stderr().write_all(&buf[..n]);
        // Show where the request came from. Capturing allocates, which re-enters this
        // allocator with small sizes; switch the audit off so that cannot recurse here.
        let _ = AUDIT.try_with(|a| a.set(false));
        let trace = std::backtrace::Backtrace::force_capture().to_string();
        let _ = std::io::stderr().write_all(trace.as_bytes());
        return false;
    }
    true
}

// SAFETY: every method forwards to the system allocator unchanged; the only addition is
// bookkeeping in const-initialised thread-local cells, which never allocate.
unsafe impl GlobalAlloc for AuditAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if !note_alloc(layout.size()) {
            return std::ptr::null_mut();
        }
        // SAFETY: same contract as the caller's.
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if !note_alloc(layout.size()) {
            return std::ptr::null_mut();
        }
        // SAFETY: same contract as the caller's.
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: same contract as the caller's.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if !note_alloc(new_size) {
            return std::ptr::null_mut();
        }
        // SAFETY: same contract as the caller's.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: AuditAlloc = AuditAlloc;

// ---------------------------------------------------------------------------------------------
// Deterministic RNG and mutations
// ---------------------------------------------------------------------------------------------

/// xorshift64* generator: tiny, fast and identical on every platform.
#[derive(Clone)]
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        // SplitMix64 scramble so nearby seeds diverge immediately and the state is never zero.
        let mut z = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        Self((z ^ (z >> 31)) | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }
}

fn name_hash(name: &str) -> u64 {
    name.bytes().fold(0xCBF2_9CE4_8422_2325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01B3)
    })
}

/// Sector-sized windows of the seed that hold any non-zero byte: where the structures are.
fn hot_sectors(seed: &[u8]) -> Vec<usize> {
    seed.chunks(512)
        .enumerate()
        .filter(|(_, c)| c.iter().any(|&b| b != 0))
        .map(|(i, _)| i * 512)
        .collect()
}

fn pick_offset(rng: &mut Rng, len: usize, hot: &[usize], align: usize) -> usize {
    if len == 0 {
        return 0;
    }
    let raw = if !hot.is_empty() && rng.chance(85) {
        hot[rng.below(hot.len())] + rng.below(512)
    } else {
        rng.below(len)
    };
    let at = raw - raw % align.max(1);
    at.min(len.saturating_sub(align.max(1)))
}

fn boundary_value(rng: &mut Rng, width: usize, len: usize) -> u64 {
    let max = if width >= 8 {
        u64::MAX
    } else {
        (1u64 << (width * 8)) - 1
    };
    let half = max / 2;
    let choices = [
        0,
        1,
        2,
        half,
        half + 1,
        max,
        max - 1,
        len as u64,
        (len / 512) as u64,
        (len / 4096) as u64,
        (len as u64).wrapping_add(1),
        1u64 << rng.below(width * 8),
        rng.next(),
    ];
    choices[rng.below(choices.len())] & max
}

fn put_value(buf: &mut [u8], at: usize, width: usize, value: u64, big_endian: bool) {
    let bytes = if big_endian {
        value.to_be_bytes()
    } else {
        value.to_le_bytes()
    };
    let slice = if big_endian {
        &bytes[8 - width..]
    } else {
        &bytes[..width]
    };
    if let Some(dst) = buf.get_mut(at..at + width) {
        dst.copy_from_slice(slice);
    }
}

/// Apply 1..=4 mutations to `seed`, returning the bytes and a description of each change.
fn mutate(seed: &[u8], hot: &[usize], rng: &mut Rng, max_len: usize) -> (Vec<u8>, Vec<String>) {
    let mut data = seed.to_vec();
    let mut log = Vec::new();
    let rounds = 1 + rng.below(4);
    for _ in 0..rounds {
        let len = data.len();
        let kind = rng.below(100);
        if len == 0 {
            data.push(rng.next() as u8);
            log.push("grow empty input by 1 byte".into());
            continue;
        }
        match kind {
            0..=19 => {
                let at = pick_offset(rng, len, hot, 1);
                let bit = rng.below(8);
                data[at] ^= 1 << bit;
                log.push(format!("flip bit {bit} at {at:#x}"));
            }
            20..=34 => {
                let at = pick_offset(rng, len, hot, 1);
                let run = 1 + rng.below(16);
                let value = match rng.below(3) {
                    0 => 0x00,
                    1 => 0xFF,
                    _ => rng.next() as u8,
                };
                let end = (at + run).min(len);
                data[at..end].fill(value);
                log.push(format!("set {:#x}..{end:#x} to {value:#04x}", at));
            }
            35..=69 => {
                let width = [2usize, 4, 8][rng.below(3)];
                let align = if rng.chance(80) { width } else { 1 };
                let at = pick_offset(rng, len, hot, align);
                let value = boundary_value(rng, width, len);
                let be = rng.chance(35);
                put_value(&mut data, at, width, value, be);
                log.push(format!(
                    "write u{} {} {value:#x} at {at:#x}",
                    width * 8,
                    if be { "BE" } else { "LE" }
                ));
            }
            70..=77 => {
                let cut = if rng.chance(60) {
                    let s = rng.below(len / 512 + 1) * 512;
                    s.min(len)
                } else {
                    rng.below(len)
                };
                data.truncate(cut);
                log.push(format!("truncate to {cut:#x}"));
            }
            78..=83 => {
                let extra = [1usize, 511, 512, 4096, 65536][rng.below(5)];
                let extra = extra.min(max_len.saturating_sub(len));
                let fill = if rng.chance(50) { 0 } else { rng.next() as u8 };
                data.resize(len + extra, fill);
                log.push(format!("extend by {extra:#x} bytes of {fill:#04x}"));
            }
            84..=92 => {
                let block = [512usize, 1024, 4096][rng.below(3)];
                if len < block * 2 {
                    continue;
                }
                let blocks = len / block;
                let src = if !hot.is_empty() && rng.chance(70) {
                    (hot[rng.below(hot.len())] / block).min(blocks - 1)
                } else {
                    rng.below(blocks)
                };
                let dst = rng.below(blocks);
                let chunk = data[src * block..(src + 1) * block].to_vec();
                data[dst * block..(dst + 1) * block].copy_from_slice(&chunk);
                log.push(format!("splice {block}-byte block {src} over block {dst}"));
            }
            _ => {
                let block = [512usize, 4096][rng.below(2)];
                if len < block || len + block > max_len {
                    continue;
                }
                let src = pick_offset(rng, len, hot, block);
                let src = src.min(len - block);
                let at = rng.below(len / block + 1) * block;
                let chunk = data[src..src + block].to_vec();
                let tail = data.split_off(at.min(len));
                data.extend_from_slice(&chunk);
                data.extend_from_slice(&tail);
                log.push(format!(
                    "duplicate {block} bytes from {src:#x} inserted at {at:#x}"
                ));
            }
        }
    }
    (data, log)
}

// ---------------------------------------------------------------------------------------------
// Targets
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum Kind {
    /// A filesystem or container: probe, inspect, scans, check and dump.
    Volume { only: &'static str },
    /// A partitioned disk: also `part list`, `--partition 1` and the `second` partition.
    Disk {
        only: &'static str,
        second: &'static str,
    },
    /// A raw S.M.A.R.T. dump file.
    Smart,
    /// A stand-alone decoder.
    Decode(Codec, usize),
    /// AFF4 `information.turtle` text.
    Turtle,
    /// ZIP64 extended-information extra field.
    Zip64,
}

struct Seed {
    bytes: Vec<u8>,
    /// File name inside the case folder; some containers are recognised by extension.
    file: &'static str,
}

struct Target {
    name: &'static str,
    kind: Kind,
    build: fn(&Path) -> Seed,
}

fn seed(bytes: Vec<u8>, file: &'static str) -> Seed {
    Seed { bytes, file }
}

fn ext4_seed(_: &Path) -> Seed {
    seed(ext::build_ext4_image(true).bytes, "ext4.img")
}

/// Turn the synthetic Ext4 image into a classic Ext3 (block maps, no extents, no 64-bit or
/// metadata checksums) or, without the journal flag, an Ext2 image.
fn ext_classic(journal: bool) -> Vec<u8> {
    let mut img = ext::build_ext4_image(true).bytes;
    let bs = ext::BS;
    let rd16 = |b: &[u8], at: usize| u16::from_le_bytes([b[at], b[at + 1]]);
    let rd32 = |b: &[u8], at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
    // Allocate single-indirect blocks from the top of the volume downwards.
    let mut next_free = ext::TOTAL_BLOCKS as usize - 1;
    let table = ext::INODE_TABLE_BLK as usize * bs;
    for idx in 0..ext::INODES_PER_GROUP as usize {
        let at = table + idx * ext::INODE_SIZE as usize;
        let flags = rd32(&img, at + 0x20);
        if flags & 0x0008_0000 == 0 || rd16(&img, at + 0x28) != 0xF30A {
            continue;
        }
        let entries = usize::from(rd16(&img, at + 0x2a)).min(4);
        let mut map: Vec<(u32, u32)> = Vec::new();
        for e in 0..entries {
            let x = at + 0x34 + e * 12;
            let logical = rd32(&img, x);
            let count = u32::from(rd16(&img, x + 4));
            let phys = rd32(&img, x + 8);
            for k in 0..count {
                map.push((logical + k, phys + k));
            }
        }
        img[at + 0x28..at + 0x28 + 60].fill(0);
        let mut indirect: Vec<(u32, u32)> = Vec::new();
        for (logical, phys) in map {
            if logical < 12 {
                let slot = at + 0x28 + logical as usize * 4;
                img[slot..slot + 4].copy_from_slice(&phys.to_le_bytes());
            } else if logical < 12 + (bs as u32 / 4) {
                indirect.push((logical - 12, phys));
            }
        }
        if !indirect.is_empty() {
            let blk = next_free;
            next_free -= 1;
            let off = blk * bs;
            for (i, phys) in indirect {
                let s = off + i as usize * 4;
                img[s..s + 4].copy_from_slice(&phys.to_le_bytes());
            }
            img[at + 0x28 + 48..at + 0x28 + 52].copy_from_slice(&(blk as u32).to_le_bytes());
            let bmap = ext::BLOCK_BITMAP_BLK as usize * bs;
            img[bmap + blk / 8] |= 1 << (blk % 8);
            let blocks = rd32(&img, at + 0x1c) + (bs as u32 / 512);
            img[at + 0x1c..at + 0x20].copy_from_slice(&blocks.to_le_bytes());
        }
        img[at + 0x20..at + 0x24].copy_from_slice(&(flags & !0x0008_0000).to_le_bytes());
    }
    let sb = 1024;
    let compat = if journal { 4u32 } else { 0 };
    img[sb + 0x5c..sb + 0x60].copy_from_slice(&compat.to_le_bytes());
    img[sb + 0x60..sb + 0x64].copy_from_slice(&2u32.to_le_bytes()); // FILETYPE only
    img[sb + 0x64..sb + 0x68].copy_from_slice(&0u32.to_le_bytes()); // no ro_compat
    img[sb + 0xfe..sb + 0x100].copy_from_slice(&0u16.to_le_bytes()); // 32-byte descriptors
    img[sb + 0x3fc..sb + 0x400].fill(0);
    if !journal {
        img[sb + 0xe0..sb + 0xe4].fill(0);
    }
    img
}

fn ext3_seed(_: &Path) -> Seed {
    seed(ext_classic(true), "ext3.img")
}

fn ext2_seed(_: &Path) -> Seed {
    seed(ext_classic(false), "ext2.img")
}

fn fat_image(bits: u8) -> Vec<u8> {
    let mut b = fat::Fat::new(bits);
    let (_, docs) = b.folder(fat::Dir::Root, Some("Documents"), b"DOCUMENT   ", 1);
    b.file(
        docs,
        Some("report final.txt"),
        b"REPORT~1TXT",
        &fat::pattern(5000, 7),
        true,
    );
    b.file(fat::Dir::Root, None, b"README  TXT", b"hello fat", false);
    let gone = b.file(
        fat::Dir::Root,
        Some("deleted photo.jpg"),
        b"DELETE~1JPG",
        &fat::pattern(3000, 9),
        false,
    );
    b.delete(&gone);
    b.img
}

fn fat12_seed(_: &Path) -> Seed {
    seed(fat_image(12), "fat12.img")
}
fn fat16_seed(_: &Path) -> Seed {
    seed(fat_image(16), "fat16.img")
}
fn fat32_seed(_: &Path) -> Seed {
    seed(fat_image(32), "fat32.img")
}

fn exfat_seed(_: &Path) -> Seed {
    let mut x = fat::ExFat::new();
    let (_, photos) = x.folder(x.root, "Photos");
    x.file(photos, "kept.jpg", &fat::pattern(9000, 1), true, false);
    let e = x.file(
        photos,
        "beach 2024.jpg",
        &fat::pattern(3 * 4096 + 17, 2),
        true,
        false,
    );
    x.delete(&e);
    x.file(x.root, "notes.txt", &fat::pattern(2 * 4096, 3), false, true);
    seed(x.img, "exfat.img")
}

fn ntfs_volume() -> Vec<u8> {
    let mut b = ntfs::NtfsBuilder::new("FUZZ");
    let lab = b.add_dir(5, 5, "Lab");
    b.add_resident_file(lab, "notes.txt", b"live resident notes");
    b.add_compressed_file(lab, "archive.txt", &b"compressed ntfs data!\n".repeat(300));
    b.add_file_with_ads(lab, "data.csv", b"a,b\n1,2\n", "Zone.Identifier", b"zone");
    b.add_efs_file(lab, "locked.efs", b"ciphertext");
    b.add_non_resident_file(lab, "big.bin", &ntfs::pattern(9000, 4), 1);
    b.add_deleted_resident(
        lab,
        "memo.txt",
        b"deleted memo",
        Some(("tag", b"ads")),
        Some(1_781_526_000),
    );
    let del = ntfs::pattern(6000, 9);
    let lcn = b.alloc_clusters(2);
    b.write_cluster(lcn, &del[..4096]);
    b.write_cluster(lcn + 1, &del[4096..]);
    b.mark_range(lcn, 2, false);
    b.add_deleted_non_resident(
        lab,
        "results.bin",
        del.len() as u64,
        &[(2, Some(lcn))],
        490,
        Some(1_781_526_100),
        false,
    );
    b.finish()
}

fn ntfs_seed(_: &Path) -> Seed {
    seed(ntfs_volume(), "ntfs.img")
}

fn hfsplus_seed(_: &Path) -> Seed {
    seed(
        mac::build_hfs_image(false, true, false, false).bytes,
        "hfsplus.img",
    )
}
fn hfsx_seed(_: &Path) -> Seed {
    seed(
        mac::build_hfs_image(true, true, false, false).bytes,
        "hfsx.img",
    )
}
fn apfs_seed(_: &Path) -> Seed {
    seed(mac::build_apfs_image(false).bytes, "apfs.img")
}
fn xfs5_seed(_: &Path) -> Seed {
    seed(seed_xfs::image(true), "xfs5.img")
}
fn xfs4_seed(_: &Path) -> Seed {
    seed(seed_xfs::image(false), "xfs4.img")
}

fn btrfs_seed(dir: &Path) -> Seed {
    let path = dir.join("btrfs-seed.img");
    seed_btrfs::write_image(&path);
    let mut bytes = fs::read(&path).unwrap();
    let _ = fs::remove_file(&path);
    // The builder writes a 66 MiB sparse file so the first mirror superblock at 64 MiB
    // exists. Keep only the part that holds data, so each case stays small; the reader
    // then reports the volume as shorter than its superblock says, which is itself a
    // damaged-media path worth exercising.
    let used = bytes.iter().rposition(|&b| b != 0).map_or(0, |p| p + 1);
    let keep = used.div_ceil(1 << 20) << 20;
    if keep < bytes.len() / 2 {
        bytes.truncate(keep);
    }
    seed(bytes, "btrfs.img")
}

fn f2fs_seed(_: &Path) -> Seed {
    seed(seed_f2fs::image(), "f2fs.img")
}

const MIB: usize = 1 << 20;

fn gpt_seed(_: &Path) -> Seed {
    let part = fat_image(16);
    let size = (MIB + part.len()).div_ceil(MIB) * MIB + MIB;
    seed(support::gpt_disk(size, &[(MIB, &part, "data")]), "gpt.img")
}

fn mbr_seed(_: &Path) -> Seed {
    let a = fat_image(12);
    let b = fat_image(12);
    let logical_at = 3 * MIB;
    let size = logical_at + b.len().div_ceil(MIB) * MIB + MIB;
    seed(
        support::mbr_disk(size, (MIB, &a), (logical_at, &b)),
        "mbr.img",
    )
}

/// Small payload for container targets: a FAT12 volume.
fn payload() -> Vec<u8> {
    fat_image(12)
}

fn vhd_fixed_seed(_: &Path) -> Seed {
    seed(containers::build_vhd_fixed(&payload()), "disk.vhd")
}
fn vhd_dynamic_seed(_: &Path) -> Seed {
    seed(
        containers::build_vhd_dynamic(&payload(), 64 * 1024),
        "dyn.vhd",
    )
}
fn vhdx_seed(_: &Path) -> Seed {
    seed(
        containers::build_vhdx(&payload(), MIB, false, false, [0; 16]),
        "disk.vhdx",
    )
}
fn qcow1_seed(_: &Path) -> Seed {
    seed(containers::build_qcow1(&payload(), 12, true), "disk.qcow")
}
fn qcow2_seed(_: &Path) -> Seed {
    seed(
        containers::build_qcow2(&payload(), 14, 3, true, false),
        "disk.qcow2",
    )
}
fn vmdk_seed(_: &Path) -> Seed {
    seed(
        containers::build_vmdk_sparse(&payload(), 16, false),
        "disk.vmdk",
    )
}
fn vmdk_stream_seed(_: &Path) -> Seed {
    seed(
        containers::build_vmdk_sparse(&payload(), 16, true),
        "stream.vmdk",
    )
}
fn vdi_seed(_: &Path) -> Seed {
    seed(
        containers::build_vdi(&payload(), 64 * 1024, false),
        "disk.vdi",
    )
}
fn dmg_seed(_: &Path) -> Seed {
    seed(
        containers::build_dmg(&payload(), 16, true, None),
        "disk.dmg",
    )
}

/// Build a container with `necrofs image create` itself (in-process).
fn created_container(dir: &Path, format: &str, extra: &[&str], file: &'static str) -> Seed {
    let raw = dir.join(format!("{format}-src.img"));
    fs::write(&raw, payload()).unwrap();
    let out = dir.join(file);
    let _ = fs::remove_file(&out);
    let mut args = vec![
        "image",
        "create",
        "--source",
        raw.to_str().unwrap(),
        "--format",
        format,
        "--out",
        out.to_str().unwrap(),
        "--json",
    ];
    args.extend_from_slice(extra);
    let (code, stdout) = cli(&args);
    assert_eq!(
        code,
        0,
        "seed {format}: {}",
        String::from_utf8_lossy(&stdout)
    );
    let bytes = fs::read(&out).unwrap();
    let _ = fs::remove_file(&out);
    let _ = fs::remove_file(&raw);
    seed(bytes, file)
}

fn e01_seed(dir: &Path) -> Seed {
    created_container(dir, "e01", &["--case-number", "FUZZ-1"], "case.E01")
}
fn aff4_seed(dir: &Path) -> Seed {
    created_container(dir, "aff4", &["--compression", "deflate"], "case.aff4")
}
fn aff4_map_seed(_: &Path) -> Seed {
    seed(seed_forensic::aff4_map(&payload()), "map.aff4")
}

fn nvme_seed(_: &Path) -> Seed {
    seed(seed_smart::nvme_dump(), "nvme.bin")
}
fn ata_seed(_: &Path) -> Seed {
    seed(seed_smart::ata_dump(), "ata.bin")
}

fn text_sample() -> Vec<u8> {
    let mut v = b"necrofs robustness sample: ".repeat(20);
    v.extend((0..=255u8).cycle().take(700));
    v
}

fn lzvn_seed(_: &Path) -> Seed {
    seed(mac::encode_lzvn_simple(&text_sample()), "lzvn.bin")
}
fn lzfse_seed(_: &Path) -> Seed {
    seed(mac::encode_lzfse_bvxn(&text_sample()), "lzfse.bin")
}
/// A `bvx1` (FSE-coded) block decoding to "ABCD", followed by the end-of-stream marker.
fn lzfse_v1_seed(_: &Path) -> Seed {
    let mut b = Vec::new();
    b.extend_from_slice(b"bvx1");
    for v in [4u32, 4, 4, 0, 2, 2] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    b.extend_from_slice(&0i32.to_le_bytes());
    for st in [0u16, 256, 512, 768] {
        b.extend_from_slice(&st.to_le_bytes());
    }
    b.extend_from_slice(&0i32.to_le_bytes());
    for st in [0u16, 0, 0] {
        b.extend_from_slice(&st.to_le_bytes());
    }
    let mut freqs = vec![0u16; 20 + 20 + 64 + 256];
    freqs[0] = 64;
    freqs[20] = 64;
    freqs[40] = 256;
    for ch in *b"ABCD" {
        freqs[104 + usize::from(ch)] = 256;
    }
    for f in freqs {
        b.extend_from_slice(&f.to_le_bytes());
    }
    b.extend_from_slice(&[0u8; 4]);
    b.extend_from_slice(b"bvx$");
    seed(b, "lzfse1.bin")
}
/// A `bvx2` (packed-header FSE-coded) block decoding to "ABCD", followed by end-of-stream.
fn lzfse_v2_seed(_: &Path) -> Seed {
    // Encode the 360 frequency entries using Apple's LZFSE v2 prefix code.
    let mut freqs = [0u16; 20 + 20 + 64 + 256];
    freqs[0] = 64;
    freqs[20] = 64;
    freqs[40] = 256;
    for ch in *b"ABCD" {
        freqs[104 + usize::from(ch)] = 256;
    }
    let mut packed_freqs = Vec::new();
    let mut accum: u32 = 0;
    let mut nbits: u32 = 0;
    for &f in &freqs {
        let (bits, code): (u32, u32) = match f {
            0 => (2, 0),
            1 => (2, 2),
            2 => (3, 1),
            3 => (3, 5),
            4..=7 => (5, 3 | ((u32::from(f - 4)) << 3)),
            8..=23 => (8, 7 | ((u32::from(f - 8)) << 4)),
            _ => (14, 15 | ((u32::from(f - 24)) << 4)),
        };
        accum |= code << nbits;
        nbits += bits;
        while nbits >= 8 {
            packed_freqs.push((accum & 0xFF) as u8);
            accum >>= 8;
            nbits -= 8;
        }
    }
    if nbits > 0 {
        packed_freqs.push((accum & 0xFF) as u8);
    }
    let header_size = (32 + packed_freqs.len()) as u64;
    // n_literals=4, n_lit_payload=2, n_matches=4, literal_bits=0 (encoded as 7)
    let pf0: u64 = 4 | (2u64 << 20) | (4u64 << 40) | (7u64 << 60);
    // lit_states=[0, 256, 512, 768], n_lmd_payload=2, lmd_bits=0 (encoded as 7)
    let pf1: u64 = (256u64 << 10) | (512u64 << 20) | (768u64 << 30) | (2u64 << 40) | (7u64 << 60);
    // header_size, l_state=0, m_state=0, d_state=0
    let pf2: u64 = header_size;
    let mut b = Vec::new();
    b.extend_from_slice(b"bvx2");
    b.extend_from_slice(&4u32.to_le_bytes());
    b.extend_from_slice(&pf0.to_le_bytes());
    b.extend_from_slice(&pf1.to_le_bytes());
    b.extend_from_slice(&pf2.to_le_bytes());
    b.extend_from_slice(&packed_freqs);
    b.extend_from_slice(&[0u8; 4]);
    b.extend_from_slice(b"bvx$");
    seed(b, "lzfse2.bin")
}
fn lznt1_seed(_: &Path) -> Seed {
    seed(ntfs::lznt1_compress(&text_sample()), "lznt1.bin")
}
fn lzo_stream() -> Vec<u8> {
    vec![
        21,
        b'A',
        b'B',
        b'C',
        b'D',
        0x60 | (3 << 2),
        0x00,
        1,
        b'E',
        b'F',
        b'G',
        b'H',
        0x11,
        0x00,
        0x00,
    ]
}
fn lzo_seed(_: &Path) -> Seed {
    seed(lzo_stream(), "lzo.bin")
}
fn btrfs_lzo_seed(_: &Path) -> Seed {
    let raw = lzo_stream();
    let mut b = Vec::new();
    b.extend_from_slice(&((8 + raw.len()) as u32).to_le_bytes());
    b.extend_from_slice(&(raw.len() as u32).to_le_bytes());
    b.extend_from_slice(&raw);
    seed(b, "btrfs-lzo.bin")
}
fn snappy_seed(_: &Path) -> Seed {
    seed(
        fuzzing::encode(Codec::Snappy, &text_sample()).unwrap(),
        "snappy.bin",
    )
}
fn lz4_seed(_: &Path) -> Seed {
    seed(
        fuzzing::encode(Codec::Lz4, &text_sample()).unwrap(),
        "lz4.bin",
    )
}
fn f2fs_cluster_seed(_: &Path) -> Seed {
    let payload = fuzzing::encode(Codec::Lz4, &text_sample()).unwrap();
    let mut b = vec![0u8; 20];
    b[0..4].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    let mut crc = 0xF2F5_2010u32;
    for &byte in &payload {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    b[4..8].copy_from_slice(&crc.to_le_bytes());
    b.extend_from_slice(&payload);
    seed(b, "f2fs-cluster.bin")
}
fn turtle_seed(_: &Path) -> Seed {
    let doc = r#"@prefix aff4: <http://aff4.org/Schema#> .
@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .

<aff4://8fcced2b-989f-4f51-bfa2-38d4a4d818fe>
    a aff4:ImageStream ;
    aff4:chunkSize "32768"^^xsd:int ;
    aff4:chunksInSegment "2048"^^xsd:int ;
    aff4:compressionMethod <https://code.google.com/p/snappy/> ;
    aff4:size "1048576"^^xsd:long ;
    aff4:stored <aff4://c215ba20-5648-4209-a793-1f918c723610> ;
    aff4:target <aff4://fcbfdce7-4488-4677-abf6-08bc931e195b> , <aff4://x> .

<aff4://fcbfdce7-4488-4677-abf6-08bc931e195b>
    a aff4:DiskImage, aff4:Image ;
    aff4:caseNumber "CASE \"1\" \u00e9" ;
    aff4:hash "d41d8cd98f00b204e9800998ecf8427e"^^aff4:MD5 ;
    aff4:size "1048576"^^xsd:long .
"#;
    seed(doc.as_bytes().to_vec(), "information.turtle")
}
fn zip64_seed(_: &Path) -> Seed {
    let mut b = Vec::new();
    b.extend_from_slice(&0x5455u16.to_le_bytes());
    b.extend_from_slice(&5u16.to_le_bytes());
    b.extend_from_slice(&[1, 2, 3, 4, 5]);
    b.extend_from_slice(&1u16.to_le_bytes());
    b.extend_from_slice(&24u16.to_le_bytes());
    for v in [1u64 << 33, 1 << 32, 1 << 34] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    seed(b, "zip64-extra.bin")
}

fn targets() -> Vec<Target> {
    let v = |name, only, build| Target {
        name,
        kind: Kind::Volume { only },
        build,
    };
    let d = |name, only, second, build| Target {
        name,
        kind: Kind::Disk { only, second },
        build,
    };
    let c = |name, codec, max, build| Target {
        name,
        kind: Kind::Decode(codec, max),
        build,
    };
    vec![
        v("ext4", "secret.txt", ext4_seed as fn(&Path) -> Seed),
        v("ext3", "secret.txt", ext3_seed),
        v("ext2", "live.txt", ext2_seed),
        v("fat12", "*.jpg", fat12_seed),
        v("fat16", "*.jpg", fat16_seed),
        v("fat32", "*.jpg", fat32_seed),
        v("exfat", "*.jpg", exfat_seed),
        v("ntfs", "memo.txt", ntfs_seed),
        v("hfsplus", "deleted.txt", hfsplus_seed),
        v("hfsx", "deleted.txt", hfsx_seed),
        v("apfs", "live.txt", apfs_seed),
        v("xfs-v5", "secret.txt", xfs5_seed),
        v("xfs-v4", "secret.txt", xfs4_seed),
        v("btrfs", "*.bin", btrfs_seed),
        v("f2fs", "*.txt", f2fs_seed),
        d("gpt", "*.jpg", "1", gpt_seed),
        d("mbr-ebr", "*.jpg", "5", mbr_seed),
        v("vhd-fixed", "*.jpg", vhd_fixed_seed),
        v("vhd-dynamic", "*.jpg", vhd_dynamic_seed),
        v("vhdx", "*.jpg", vhdx_seed),
        v("qcow1", "*.jpg", qcow1_seed),
        v("qcow2", "*.jpg", qcow2_seed),
        v("vmdk-sparse", "*.jpg", vmdk_seed),
        v("vmdk-stream", "*.jpg", vmdk_stream_seed),
        v("vdi", "*.jpg", vdi_seed),
        v("dmg", "*.jpg", dmg_seed),
        v("e01", "*.jpg", e01_seed),
        v("aff4", "*.jpg", aff4_seed),
        v("aff4-map", "*.jpg", aff4_map_seed),
        Target {
            name: "smart-nvme",
            kind: Kind::Smart,
            build: nvme_seed,
        },
        Target {
            name: "smart-ata",
            kind: Kind::Smart,
            build: ata_seed,
        },
        c("lzfse", Codec::Lzfse, 1 << 16, lzfse_seed),
        c("lzfse-v1", Codec::Lzfse, 1 << 16, lzfse_v1_seed),
        c("lzfse-v2", Codec::Lzfse, 1 << 16, lzfse_v2_seed),
        c("lzvn", Codec::Lzvn, 1 << 16, lzvn_seed),
        c("lznt1", Codec::Lznt1, 1 << 16, lznt1_seed),
        c("lzo1x", Codec::Lzo1x, 1 << 16, lzo_seed),
        c("btrfs-lzo", Codec::BtrfsLzo, 1 << 16, btrfs_lzo_seed),
        c("snappy", Codec::Snappy, 1 << 16, snappy_seed),
        c("lz4", Codec::Lz4, 1 << 16, lz4_seed),
        c(
            "f2fs-lz4-cluster",
            Codec::F2fsLz4Cluster,
            1 << 14,
            f2fs_cluster_seed,
        ),
        Target {
            name: "turtle",
            kind: Kind::Turtle,
            build: turtle_seed,
        },
        Target {
            name: "zip64-extra",
            kind: Kind::Zip64,
            build: zip64_seed,
        },
    ]
}

// ---------------------------------------------------------------------------------------------
// Execution
// ---------------------------------------------------------------------------------------------

fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|a| (*a).to_owned()).collect()
}

fn cli(args: &[&str]) -> (u8, Vec<u8>) {
    let mut argv: Vec<OsString> = vec!["necrofs".into()];
    argv.extend(args.iter().map(OsString::from));
    argv.push("--agent".into());
    fuzzing::run_cli_captured(&argv)
}

/// Run every read-only path of `kind` on the case file. Exit codes and output are ignored:
/// only panics, hangs and oversized allocations count.
fn exercise(kind: Kind, file: &Path, work: &Path, bytes: &[u8]) {
    let src = file.to_str().unwrap();
    match kind {
        Kind::Volume { only } | Kind::Disk { only, .. } => {
            let mut runs: Vec<Vec<String>> = vec![
                strings(&["devices", "--source", src]),
                strings(&["check", "--source", src, "--json"]),
            ];
            let regions: Vec<Vec<&str>> = match kind {
                Kind::Disk { second, .. } => {
                    runs.push(strings(&["part", "list", "--source", src, "--json"]));
                    vec![vec!["--partition", "1"], vec!["--partition", second]]
                }
                _ => vec![Vec::new()],
            };
            for (i, region) in regions.iter().enumerate() {
                let path = |name: &str| work.join(format!("{name}-{i}")).display().to_string();
                let with = |args: &[&str]| {
                    let mut v = strings(args);
                    v.extend(strings(region));
                    v
                };
                runs.push(with(&["inspect", "--source", src, "--live-tree", "--json"]));
                runs.push(with(&[
                    "scan",
                    "--quick",
                    "--source",
                    src,
                    "--catalog",
                    &path("quick.sqlite"),
                    "--json",
                ]));
                runs.push(with(&[
                    "scan",
                    "--full",
                    "--source",
                    src,
                    "--catalog",
                    &path("full.sqlite"),
                    "--json",
                ]));
                runs.push(with(&[
                    "dump",
                    "--source",
                    src,
                    "--catalog",
                    &path("dump.sqlite"),
                    "--only",
                    only,
                    "--target",
                    &path("out"),
                    "--json",
                ]));
                if !region.is_empty() {
                    runs.push(with(&["check", "--source", src, "--json"]));
                }
            }
            let verbose = std::env::var("NECROFS_FUZZ_VERBOSE").is_ok_and(|v| v == "2");
            for args in runs {
                let argv: Vec<&str> = args.iter().map(String::as_str).collect();
                let (code, out) = cli(&argv);
                if verbose {
                    let text = String::from_utf8_lossy(&out);
                    let detail = if code == 0 {
                        String::new()
                    } else {
                        text.lines()
                            .last()
                            .unwrap_or("")
                            .chars()
                            .take(300)
                            .collect()
                    };
                    eprintln!("{argv:?} -> {code} {detail}");
                }
            }
        }
        Kind::Smart => {
            let _ = cli(&["smart", "--from-dump", src, "--json"]);
            let _ = necrofs::smart::decode_nvme_smart(
                bytes.get(4096..).unwrap_or(bytes),
                bytes.get(..4096),
            );
            let _ = necrofs::smart::decode_ata_smart(
                bytes.get(512..1024).unwrap_or(bytes),
                bytes.get(1024..),
                bytes.get(..512),
            );
        }
        Kind::Decode(codec, max) => {
            let _ = fuzzing::decode(codec, bytes, max);
        }
        Kind::Turtle => {
            let _ = fuzzing::parse_turtle(&String::from_utf8_lossy(bytes));
        }
        Kind::Zip64 => {
            let _ = fuzzing::parse_zip64_extra(bytes);
        }
    }
}

#[derive(Debug)]
enum Outcome {
    Ok { largest: usize },
    Panic { message: String },
}

thread_local! {
    static PANIC_NOTE: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

fn install_panic_hook() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        let default = panic::take_hook();
        panic::set_hook(Box::new(move |info| {
            if AUDIT.try_with(Cell::get).unwrap_or(false) {
                let location = info
                    .location()
                    .map(|l| format!("{}:{}", l.file(), l.line()))
                    .unwrap_or_default();
                let payload = info
                    .payload()
                    .downcast_ref::<&str>()
                    .map(|s| (*s).to_owned())
                    .or_else(|| info.payload().downcast_ref::<String>().cloned())
                    .unwrap_or_default();
                let _ = PANIC_NOTE.try_with(|n| {
                    *n.borrow_mut() = Some(format!("{location}: {payload}"));
                });
            } else {
                default(info);
            }
        }));
    });
}

struct Finding {
    target: &'static str,
    case: u64,
    what: String,
    mutations: Vec<String>,
}

fn env_u64(name: &str) -> Option<u64> {
    std::env::var(name).ok().and_then(|v| v.trim().parse().ok())
}

fn work_root() -> PathBuf {
    let root = std::env::temp_dir().join(format!("necrofs-fuzz-{}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    root
}

/// Run one case on a worker thread with the wall-clock budget. `None` means it hung.
fn run_case(
    target: &'static str,
    case: u64,
    kind: Kind,
    file: PathBuf,
    work: PathBuf,
    bytes: Vec<u8>,
    budget: Duration,
) -> Option<Outcome> {
    let (tx, rx) = mpsc::channel();
    let spawned = thread::Builder::new()
        .name(format!("fuzz-{target}-{case}"))
        .stack_size(8 << 20)
        .spawn(move || {
            AUDIT.with(|a| a.set(true));
            LARGEST.with(|l| l.set(0));
            CASE_ID.with(|c| c.set((target, case)));
            let result = panic::catch_unwind(AssertUnwindSafe(|| {
                exercise(kind, &file, &work, &bytes);
            }));
            let largest = LARGEST.with(Cell::get);
            AUDIT.with(|a| a.set(false));
            let outcome = match result {
                Ok(()) => Outcome::Ok { largest },
                Err(payload) => {
                    let note = PANIC_NOTE.with(|n| n.borrow_mut().take());
                    let message = note.unwrap_or_else(|| {
                        payload
                            .downcast_ref::<&str>()
                            .map(|s| (*s).to_owned())
                            .or_else(|| payload.downcast_ref::<String>().cloned())
                            .unwrap_or_else(|| "non-string panic".into())
                    });
                    Outcome::Panic { message }
                }
            };
            let _ = tx.send(outcome);
        })
        .expect("spawn fuzz worker");
    match rx.recv_timeout(budget) {
        Ok(outcome) => {
            let _ = spawned.join();
            Some(outcome)
        }
        Err(_) => None,
    }
}

/// Fuzz one target and return its findings and the number of cases run.
fn fuzz_target(t: &Target, iters: u64, root: &Path) -> (u64, Vec<Finding>) {
    install_panic_hook();
    let dir = root.join(t.name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let s = (t.build)(&dir);
    let hot = hot_sectors(&s.bytes);
    let base = env_u64("NECROFS_FUZZ_SEED").unwrap_or(0x6E65_6372_6F66_7321);
    let budget = Duration::from_secs(env_u64("NECROFS_FUZZ_CASE_SECS").unwrap_or(60));
    let only_case = env_u64("NECROFS_FUZZ_CASE");
    let save = std::env::var_os("NECROFS_FUZZ_SAVE").map(PathBuf::from);
    let max_len = (s.bytes.len() * 2).max(1 << 16);
    let jobs = env_u64("NECROFS_FUZZ_JOBS").unwrap_or(1).clamp(1, 64);
    let next = AtomicU64::new(0);
    let ran = AtomicU64::new(0);
    let findings: Mutex<Vec<Finding>> = Mutex::new(Vec::new());
    // Case 0 is the unmodified seed; the rest are mutations. `jobs` threads share the cases.
    thread::scope(|scope| {
        for _ in 0..jobs {
            scope.spawn(|| {
                loop {
                    let case = next.fetch_add(1, Ordering::Relaxed);
                    if case > iters {
                        break;
                    }
                    if only_case.is_some_and(|c| c != case) {
                        continue;
                    }
                    let (bytes, mutations) = if case == 0 {
                        (s.bytes.clone(), vec!["unmodified seed".to_owned()])
                    } else {
                        let mut rng = Rng::new(
                            base ^ name_hash(t.name) ^ case.wrapping_mul(0x9E37_79B9_7F4A_7C15),
                        );
                        mutate(&s.bytes, &hot, &mut rng, max_len)
                    };
                    let work = dir.join(format!("case-{case}"));
                    let _ = fs::remove_dir_all(&work);
                    fs::create_dir_all(&work).unwrap();
                    let file = work.join(s.file);
                    if !matches!(t.kind, Kind::Decode(..) | Kind::Turtle | Kind::Zip64) {
                        fs::write(&file, &bytes).unwrap();
                    }
                    let started = Instant::now();
                    let outcome = run_case(
                        t.name,
                        case,
                        t.kind,
                        file,
                        work.clone(),
                        bytes.clone(),
                        budget,
                    );
                    ran.fetch_add(1, Ordering::Relaxed);
                    let soft_cap = SOFT_ALLOC_CAP.max(bytes.len().saturating_mul(16));
                    let what = match outcome {
                        None => Some(format!("hang: still running after {:?}", started.elapsed())),
                        Some(Outcome::Panic { message }) => Some(format!("panic: {message}")),
                        Some(Outcome::Ok { largest }) if largest > soft_cap => {
                            Some(format!("oversized allocation: {largest} bytes"))
                        }
                        Some(Outcome::Ok { .. }) => None,
                    };
                    let hung = what.as_deref().is_some_and(|w| w.starts_with("hang"));
                    if let Some(what) = what {
                        if let Some(save) = &save {
                            let _ = fs::create_dir_all(save);
                            let _ = fs::write(save.join(format!("{}-{case}.bin", t.name)), &bytes);
                        }
                        if std::env::var_os("NECROFS_FUZZ_VERBOSE").is_some() {
                            eprintln!("FINDING {} case {case}: {what} {mutations:?}", t.name);
                        }
                        findings
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .push(Finding {
                                target: t.name,
                                case,
                                what,
                                mutations,
                            });
                    }
                    // A hung worker keeps running; leave its folder alone.
                    if !hung {
                        let _ = fs::remove_dir_all(&work);
                    }
                }
            });
        }
    });
    let ran = ran.into_inner();
    let findings = findings.into_inner().unwrap_or_else(|e| e.into_inner());
    let _ = fs::remove_dir_all(&dir);
    (ran, findings)
}

fn report(group: &str, results: Vec<(&'static str, u64, Vec<Finding>)>) {
    static LOCK: Mutex<()> = Mutex::new(());
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut failed = Vec::new();
    let mut lines = Vec::new();
    for (name, ran, findings) in results {
        lines.push(format!(
            "  {name:<18} {ran:>7} cases  {} findings",
            findings.len()
        ));
        failed.extend(findings);
    }
    eprintln!("necrofs fuzz [{group}]\n{}", lines.join("\n"));
    if failed.is_empty() {
        return;
    }
    // Group identical panic sites so a single bug does not hide the others.
    let mut by_site: BTreeMap<String, Vec<&Finding>> = BTreeMap::new();
    for f in &failed {
        by_site.entry(f.what.clone()).or_default().push(f);
    }
    let mut text = String::new();
    for (what, list) in &by_site {
        let first = list[0];
        text.push_str(&format!(
            "\n{} x{}: target {} case {} mutations {:?}",
            what,
            list.len(),
            first.target,
            first.case,
            first.mutations
        ));
    }
    panic!("{} robustness findings in [{group}]:{text}", failed.len());
}

fn run_group(group: &str, names: &[&str]) {
    let iters = env_u64("NECROFS_FUZZ_ITERS").unwrap_or(4);
    let filter = std::env::var("NECROFS_FUZZ_TARGET").ok();
    let root = work_root();
    let all = targets();
    let mut results = Vec::new();
    for t in all.iter().filter(|t| names.contains(&t.name)) {
        if filter.as_deref().is_some_and(|f| !t.name.contains(f)) {
            continue;
        }
        let n = match t.kind {
            Kind::Decode(..) | Kind::Turtle | Kind::Zip64 | Kind::Smart => iters * 25,
            _ => iters,
        };
        let (ran, findings) = fuzz_target(t, n, &root);
        results.push((t.name, ran, findings));
    }
    report(group, results);
}

#[test]
fn every_target_has_a_group() {
    let grouped: Vec<&str> = GROUPS.iter().flat_map(|(_, n)| n.iter().copied()).collect();
    for t in targets() {
        assert!(
            grouped.contains(&t.name),
            "target {} is not in any group",
            t.name
        );
    }
}

const GROUPS: &[(&str, &[&str])] = &[
    ("ext", &["ext4", "ext3", "ext2"]),
    ("fat", &["fat12", "fat16", "fat32", "exfat"]),
    ("ntfs", &["ntfs"]),
    ("mac", &["hfsplus", "hfsx", "apfs"]),
    ("xfs", &["xfs-v5", "xfs-v4"]),
    ("btrfs", &["btrfs"]),
    ("f2fs", &["f2fs"]),
    ("tables", &["gpt", "mbr-ebr"]),
    (
        "virtual",
        &[
            "vhd-fixed",
            "vhd-dynamic",
            "vhdx",
            "qcow1",
            "qcow2",
            "vmdk-sparse",
            "vmdk-stream",
            "vdi",
            "dmg",
        ],
    ),
    ("forensic", &["e01", "aff4", "aff4-map"]),
    (
        "decoders",
        &[
            "smart-nvme",
            "smart-ata",
            "lzfse",
            "lzfse-v1",
            "lzfse-v2",
            "lzvn",
            "lznt1",
            "lzo1x",
            "btrfs-lzo",
            "snappy",
            "lz4",
            "f2fs-lz4-cluster",
            "turtle",
            "zip64-extra",
        ],
    ),
];

fn group(name: &str) {
    let names = GROUPS
        .iter()
        .find(|(g, _)| *g == name)
        .map(|(_, n)| *n)
        .unwrap();
    run_group(name, names);
}

#[test]
fn fuzz_ext() {
    group("ext");
}
#[test]
fn fuzz_fat() {
    group("fat");
}
#[test]
fn fuzz_ntfs() {
    group("ntfs");
}
#[test]
fn fuzz_mac() {
    group("mac");
}
#[test]
fn fuzz_xfs() {
    group("xfs");
}
#[test]
fn fuzz_btrfs() {
    group("btrfs");
}
#[test]
fn fuzz_f2fs() {
    group("f2fs");
}
#[test]
fn fuzz_partition_tables() {
    group("tables");
}
#[test]
fn fuzz_virtual_containers() {
    group("virtual");
}
#[test]
fn fuzz_forensic_containers() {
    group("forensic");
}
#[test]
fn fuzz_decoders() {
    group("decoders");
}

#[test]
fn mutations_are_deterministic_and_bounded() {
    let seed: Vec<u8> = (0..8192u32).map(|i| (i % 251) as u8).collect();
    let hot = hot_sectors(&seed);
    for case in 0..200u64 {
        let (a, la) = mutate(&seed, &hot, &mut Rng::new(case), 1 << 16);
        let (b, lb) = mutate(&seed, &hot, &mut Rng::new(case), 1 << 16);
        assert_eq!(a, b);
        assert_eq!(la, lb);
        assert!(a.len() <= 1 << 16);
        assert!(!la.is_empty());
    }
}

/// Deterministic regression tests for every robustness bug found and fixed by this harness.
#[test]
fn regressions_do_not_panic_hang_or_overallocate() {
    let root = work_root().join("regressions");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();

    // 1. AFF4 Turtle parser: escaped multibyte UTF-8 character used to panic on a char boundary.
    assert_eq!(fuzzing::parse_turtle("<a:s> <a:p> \"\\é\" ."), Ok(1));
    assert_eq!(fuzzing::parse_turtle("<a:s> <a:p> \"\\한\" ."), Ok(1));
    assert_eq!(fuzzing::parse_turtle("<a:s> <a:p> \"a\\é\\nb\" ."), Ok(1));

    // 2. LZFSE bvx1/bvx2: huge n_matches with zero-bit/zero-length FSE tables used to hang.
    let mut v1 = lzfse_v1_seed(&root).bytes;
    for bad_matches in [0x0800_0004u32, 0x7fff_0004, u32::MAX] {
        v1[0x10..0x14].copy_from_slice(&bad_matches.to_le_bytes());
        let start = Instant::now();
        assert!(fuzzing::decode(Codec::Lzfse, &v1, 1 << 16).is_err());
        assert!(start.elapsed() < Duration::from_secs(2));
    }
    let mut v2 = lzfse_v2_seed(&root).bytes;
    assert_eq!(
        fuzzing::decode(Codec::Lzfse, &v2, 1 << 16).as_deref(),
        Ok(b"ABCD".as_slice())
    );
    let pf0 = u64::from_le_bytes(v2[8..16].try_into().unwrap());
    let pf0_bad = (pf0 & !(0xFFFFFu64 << 40)) | (0xFFFFFu64 << 40);
    v2[8..16].copy_from_slice(&pf0_bad.to_le_bytes());
    let start = Instant::now();
    assert!(fuzzing::decode(Codec::Lzfse, &v2, 1 << 16).is_err());
    assert!(start.elapsed() < Duration::from_secs(2));

    // 3. HFS+ B-tree ForkReader: claimed logicalSize far larger than mapped extents used to
    // over-allocate before reading (volume header is big-endian at offset 1024; catalogFile at +0x110).
    let mut hfs = hfsplus_seed(&root).bytes;
    hfs[1024 + 0x110..1024 + 0x118].copy_from_slice(&(1u64 << 32).to_be_bytes());
    let hfs_dir = root.join("hfs");
    fs::create_dir_all(&hfs_dir).unwrap();
    let hfs_file = hfs_dir.join("hfsplus.img");
    fs::write(&hfs_file, &hfs).unwrap();
    let outcome = run_case(
        "reg-hfs",
        0,
        Kind::Volume { only: "*" },
        hfs_file,
        hfs_dir.clone(),
        hfs,
        Duration::from_secs(10),
    );
    assert!(matches!(outcome, Some(Outcome::Ok { largest }) if largest < SOFT_ALLOC_CAP));

    // 4. XFS v5: corrupted inode di_size (4 GiB / u64::MAX on a 1 MiB image) used to hang
    // inside live_sha256 and stream_extents.
    let mut xfs = xfs5_seed(&root).bytes;
    put_value(&mut xfs, 0x8a3a, 2, 1, false);
    let xfs_dir = root.join("xfs");
    fs::create_dir_all(&xfs_dir).unwrap();
    let xfs_file = xfs_dir.join("xfs5.img");
    fs::write(&xfs_file, &xfs).unwrap();
    let outcome = run_case(
        "reg-xfs",
        0,
        Kind::Volume { only: "secret.txt" },
        xfs_file,
        xfs_dir.clone(),
        xfs,
        Duration::from_secs(10),
    );
    assert!(matches!(outcome, Some(Outcome::Ok { .. })));

    // 5. NTFS: corrupted $DATA data_size (817 PiB on a small image) used to hang inside
    // live_sha256 and stream_plan.
    let mut ntfs_img = ntfs_seed(&root).bytes;
    put_value(&mut ntfs_img, 0x8700, 8, 0x0b57_af0e_d55c_a76e, false);
    if let Some(b) = ntfs_img.get_mut(0x8926) {
        *b ^= 1 << 7;
    }
    put_value(&mut ntfs_img, 0x4b3c8, 4, 0xffff_fffe, false);
    if let Some(b) = ntfs_img.get_mut(0x9946) {
        *b ^= 1 << 4;
    }
    let ntfs_dir = root.join("ntfs");
    fs::create_dir_all(&ntfs_dir).unwrap();
    let ntfs_file = ntfs_dir.join("ntfs.img");
    fs::write(&ntfs_file, &ntfs_img).unwrap();
    let outcome = run_case(
        "reg-ntfs",
        0,
        Kind::Volume { only: "memo.txt" },
        ntfs_file,
        ntfs_dir.clone(),
        ntfs_img,
        Duration::from_secs(10),
    );
    assert!(matches!(outcome, Some(Outcome::Ok { .. })));

    // 6. FAT / exFAT Table::read: forged cluster count larger than media must be rejected
    // before allocating the in-memory table (patch both main and backup boot sectors).
    let mut exfat = exfat_seed(&root).bytes;
    // exFAT FatLength (offset 84, u32 LE), ClusterHeapOffset (offset 88), ClusterCount (offset 92),
    // and VolumeLength (offset 72, u64 LE).
    let fake_clusters = 100_000_000u32;
    let fake_fat_sectors = 800_000u32;
    for base in [0usize, 12 * 512] {
        exfat[base + 72..base + 80].copy_from_slice(&(2_000_000u64).to_le_bytes());
        exfat[base + 84..base + 88].copy_from_slice(&fake_fat_sectors.to_le_bytes());
        exfat[base + 88..base + 92].copy_from_slice(&(24 + fake_fat_sectors).to_le_bytes());
        exfat[base + 92..base + 96].copy_from_slice(&fake_clusters.to_le_bytes());
    }
    let fat_dir = root.join("exfat");
    fs::create_dir_all(&fat_dir).unwrap();
    let fat_file = fat_dir.join("exfat.img");
    fs::write(&fat_file, &exfat).unwrap();
    let outcome = run_case(
        "reg-exfat",
        0,
        Kind::Volume { only: "*.jpg" },
        fat_file,
        fat_dir.clone(),
        exfat,
        Duration::from_secs(10),
    );
    assert!(matches!(outcome, Some(Outcome::Ok { largest }) if largest < SOFT_ALLOC_CAP));

    // 7. F2FS: corrupted inode i_size (281 TiB on a 26 MiB image) used to hang inside stream_plan.
    let mut f2fs = f2fs_seed(&root).bytes;
    put_value(&mut f2fs, 0x120cef0, 8, 0xffff_ffff_ffff_fffe, false);
    put_value(&mut f2fs, 0x1204016, 2, 0xfffe, false);
    let f2fs_dir = root.join("f2fs");
    fs::create_dir_all(&f2fs_dir).unwrap();
    let f2fs_file = f2fs_dir.join("f2fs.img");
    fs::write(&f2fs_file, &f2fs).unwrap();
    let outcome = run_case(
        "reg-f2fs",
        0,
        Kind::Volume { only: "*.txt" },
        f2fs_file,
        f2fs_dir.clone(),
        f2fs,
        Duration::from_secs(10),
    );
    assert!(matches!(outcome, Some(Outcome::Ok { .. })));

    let _ = fs::remove_dir_all(&root);
}
