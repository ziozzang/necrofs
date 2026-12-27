//! End-to-end integration tests for pure-Rust read-only Btrfs recovery (`v0.8.0`).
//!
//! Builds synthetic Btrfs images from scratch strictly following the public Btrfs On-Disk Format
//! specification (`btrfs.readthedocs.io`). Zero GPL source, zero `mount`/`losetup`/`mkfs`/`sudo`.

use flate2::{Compression, write::ZlibEncoder};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{Seek, SeekFrom, Write},
    path::Path,
    process::Command,
};

const BIN: &str = env!("CARGO_BIN_EXE_necrofs");

// Public Btrfs layout constants (mirrored here independently for test fixture generation).
const SB_PRIMARY: u64 = 0x1_0000; // 64 KiB
const SB_MIRROR1: u64 = 0x400_0000; // 64 MiB
const SB_SIZE: usize = 4096;
const SECTOR: u32 = 4096;
const NODE: usize = 16384;
const NODE_HDR: usize = 0x65;
const IMG_SIZE: u64 = 66 << 20; // 66 MiB sparse file (covers primary SB + mirror1 at 64 MiB)

const ROOT_TREE_ID: u64 = 1;
const EXTENT_TREE_ID: u64 = 2;
const CHUNK_TREE_ID: u64 = 3;
const FS_TREE_ID: u64 = 5;
const SNAP_SUBVOL_ID: u64 = 256;
const FIRST_FREE: u64 = 256;

const KEY_INODE_ITEM: u8 = 1;
const KEY_XATTR_ITEM: u8 = 24;
const KEY_DIR_ITEM: u8 = 84;
const KEY_DIR_INDEX: u8 = 96;
const KEY_EXTENT_DATA: u8 = 108;
const KEY_ROOT_ITEM: u8 = 132;
const KEY_ROOT_REF: u8 = 156;
const KEY_CHUNK_ITEM: u8 = 228;

const BG_DATA: u64 = 1;
const BG_SYSTEM: u64 = 2;
const BG_METADATA: u64 = 4;
const BG_RAID0: u64 = 1 << 3;
const BG_RAID1: u64 = 1 << 4;
const BG_DUP: u64 = 1 << 5;

const CSUM_CRC32C: u16 = 0;
const CSUM_XXHASH64: u16 = 1;
const CSUM_SHA256: u16 = 2;
const CSUM_BLAKE2B: u16 = 3;

const FT_REG: u8 = 1;
const FT_XATTR: u8 = 8;

const EXT_INLINE: u8 = 0;
const EXT_REG: u8 = 1;
const EXT_PREALLOC: u8 = 2;

const COMP_NONE: u8 = 0;
const COMP_ZLIB: u8 = 1;
const COMP_LZO: u8 = 2;
const COMP_ZSTD: u8 = 3;

const ROOT_SUBVOL_RDONLY: u64 = 1;

fn sha256_hex(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

fn xxh64_seed0(data: &[u8]) -> u64 {
    const P1: u64 = 0x9E37_79B1_85EB_CA87;
    const P2: u64 = 0xC2B2_AE3D_27D4_EB4F;
    const P3: u64 = 0x1656_67B1_9E37_79F9;
    const P4: u64 = 0x85EB_CA77_C2B2_AE63;
    const P5: u64 = 0x27D4_EB2F_1656_67C5;
    let round = |acc: u64, input: u64| {
        acc.wrapping_add(input.wrapping_mul(P2))
            .rotate_left(31)
            .wrapping_mul(P1)
    };
    let merge = |acc: u64, val: u64| (acc ^ round(0, val)).wrapping_mul(P1).wrapping_add(P4);
    let len = data.len();
    let mut i = 0;
    let mut h = if len >= 32 {
        let mut v1 = P1.wrapping_add(P2);
        let mut v2 = P2;
        let mut v3 = 0u64;
        let mut v4 = 0u64.wrapping_sub(P1);
        while i + 32 <= len {
            v1 = round(v1, u64::from_le_bytes(data[i..i + 8].try_into().unwrap()));
            v2 = round(
                v2,
                u64::from_le_bytes(data[i + 8..i + 16].try_into().unwrap()),
            );
            v3 = round(
                v3,
                u64::from_le_bytes(data[i + 16..i + 24].try_into().unwrap()),
            );
            v4 = round(
                v4,
                u64::from_le_bytes(data[i + 24..i + 32].try_into().unwrap()),
            );
            i += 32;
        }
        let mut acc = v1
            .rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18));
        acc = merge(acc, v1);
        acc = merge(acc, v2);
        acc = merge(acc, v3);
        acc = merge(acc, v4);
        acc
    } else {
        P5
    };
    h = h.wrapping_add(len as u64);
    while i + 8 <= len {
        let k = round(0, u64::from_le_bytes(data[i..i + 8].try_into().unwrap()));
        h = (h ^ k).rotate_left(27).wrapping_mul(P1).wrapping_add(P4);
        i += 8;
    }
    if i + 4 <= len {
        let k = u64::from(u32::from_le_bytes(data[i..i + 4].try_into().unwrap()));
        h = (h ^ k.wrapping_mul(P1))
            .rotate_left(23)
            .wrapping_mul(P2)
            .wrapping_add(P3);
        i += 4;
    }
    while i < len {
        h = (h ^ u64::from(data[i]).wrapping_mul(P5))
            .rotate_left(11)
            .wrapping_mul(P1);
        i += 1;
    }
    h ^= h >> 33;
    h = h.wrapping_mul(P2);
    h ^= h >> 29;
    h = h.wrapping_mul(P3);
    h ^= h >> 32;
    h
}

fn fill_csum(csum_type: u16, block: &mut [u8]) {
    let mut slot = [0u8; 32];
    match csum_type {
        CSUM_CRC32C => {
            let crc = crc32c::crc32c(&block[0x20..]);
            slot[..4].copy_from_slice(&crc.to_le_bytes());
        }
        CSUM_XXHASH64 => {
            let h = xxh64_seed0(&block[0x20..]);
            slot[..8].copy_from_slice(&h.to_le_bytes());
        }
        CSUM_SHA256 => {
            let d = Sha256::digest(&block[0x20..]);
            slot.copy_from_slice(&d);
        }
        _ => {}
    }
    block[..0x20].copy_from_slice(&slot);
}

fn disk_key(objectid: u64, key_type: u8, offset: u64) -> [u8; 17] {
    let mut k = [0u8; 17];
    k[0..8].copy_from_slice(&objectid.to_le_bytes());
    k[8] = key_type;
    k[9..17].copy_from_slice(&offset.to_le_bytes());
    k
}

fn make_chunk_item(
    length: u64,
    chunk_type: u64,
    stripe_len: u64,
    stripes: &[(u64, u64)],
) -> Vec<u8> {
    let mut v = vec![0u8; 0x30 + stripes.len() * 0x20];
    v[0x00..0x08].copy_from_slice(&length.to_le_bytes());
    v[0x08..0x10].copy_from_slice(&EXTENT_TREE_ID.to_le_bytes());
    v[0x10..0x18].copy_from_slice(&stripe_len.to_le_bytes());
    v[0x18..0x20].copy_from_slice(&chunk_type.to_le_bytes());
    v[0x20..0x24].copy_from_slice(&SECTOR.to_le_bytes());
    v[0x24..0x28].copy_from_slice(&SECTOR.to_le_bytes());
    v[0x28..0x2C].copy_from_slice(&SECTOR.to_le_bytes());
    v[0x2C..0x2E].copy_from_slice(&(stripes.len() as u16).to_le_bytes());
    v[0x2E..0x30].copy_from_slice(&0u16.to_le_bytes());
    for (i, &(devid, off)) in stripes.iter().enumerate() {
        let base = 0x30 + i * 0x20;
        v[base..base + 8].copy_from_slice(&devid.to_le_bytes());
        v[base + 8..base + 16].copy_from_slice(&off.to_le_bytes());
        v[base + 16..base + 32].fill(0x11 + i as u8);
    }
    v
}

#[allow(clippy::too_many_arguments)]
fn make_inode_item(
    generation: u64,
    transid: u64,
    size: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    atime: (i64, u32),
    ctime: (i64, u32),
    mtime: (i64, u32),
    otime: (i64, u32),
) -> Vec<u8> {
    let mut b = vec![0u8; 0xA0];
    b[0x00..0x08].copy_from_slice(&generation.to_le_bytes());
    b[0x08..0x10].copy_from_slice(&transid.to_le_bytes());
    b[0x10..0x18].copy_from_slice(&size.to_le_bytes());
    b[0x18..0x20].copy_from_slice(&size.to_le_bytes());
    b[0x28..0x2C].copy_from_slice(&1u32.to_le_bytes()); // nlink
    b[0x2C..0x30].copy_from_slice(&uid.to_le_bytes());
    b[0x30..0x34].copy_from_slice(&gid.to_le_bytes());
    b[0x34..0x38].copy_from_slice(&mode.to_le_bytes());
    let put_ts = |buf: &mut [u8], at: usize, (sec, nsec): (i64, u32)| {
        buf[at..at + 8].copy_from_slice(&sec.to_le_bytes());
        buf[at + 8..at + 12].copy_from_slice(&nsec.to_le_bytes());
    };
    put_ts(&mut b, 0x70, atime);
    put_ts(&mut b, 0x7C, ctime);
    put_ts(&mut b, 0x88, mtime);
    put_ts(&mut b, 0x94, otime);
    b
}

fn make_dir_item(target_ino: u64, target_type: u8, name: &str, ft: u8) -> Vec<u8> {
    let mut v = vec![0u8; 0x1E + name.len()];
    let loc = disk_key(target_ino, target_type, 0);
    v[0x00..0x11].copy_from_slice(&loc);
    v[0x11..0x19].copy_from_slice(&5u64.to_le_bytes()); // transid
    v[0x19..0x1B].copy_from_slice(&0u16.to_le_bytes()); // data_len
    v[0x1B..0x1D].copy_from_slice(&(name.len() as u16).to_le_bytes());
    v[0x1D] = ft;
    v[0x1E..].copy_from_slice(name.as_bytes());
    v
}

fn make_xattr_item(name: &str, value: &[u8]) -> Vec<u8> {
    let mut v = vec![0u8; 0x1E + name.len() + value.len()];
    v[0x11..0x19].copy_from_slice(&5u64.to_le_bytes());
    v[0x19..0x1B].copy_from_slice(&(value.len() as u16).to_le_bytes());
    v[0x1B..0x1D].copy_from_slice(&(name.len() as u16).to_le_bytes());
    v[0x1D] = FT_XATTR;
    v[0x1E..0x1E + name.len()].copy_from_slice(name.as_bytes());
    v[0x1E + name.len()..].copy_from_slice(value);
    v
}

fn make_inline_extent(generation: u64, ram_bytes: u64, compression: u8, payload: &[u8]) -> Vec<u8> {
    let mut v = vec![0u8; 0x15 + payload.len()];
    v[0x00..0x08].copy_from_slice(&generation.to_le_bytes());
    v[0x08..0x10].copy_from_slice(&ram_bytes.to_le_bytes());
    v[0x10] = compression;
    v[0x14] = EXT_INLINE;
    v[0x15..].copy_from_slice(payload);
    v
}

#[allow(clippy::too_many_arguments)]
fn make_reg_extent(
    generation: u64,
    ram_bytes: u64,
    compression: u8,
    ext_type: u8,
    disk_bytenr: u64,
    disk_num_bytes: u64,
    ext_offset: u64,
    num_bytes: u64,
) -> Vec<u8> {
    let mut v = vec![0u8; 0x35];
    v[0x00..0x08].copy_from_slice(&generation.to_le_bytes());
    v[0x08..0x10].copy_from_slice(&ram_bytes.to_le_bytes());
    v[0x10] = compression;
    v[0x14] = ext_type;
    v[0x15..0x1D].copy_from_slice(&disk_bytenr.to_le_bytes());
    v[0x1D..0x25].copy_from_slice(&disk_num_bytes.to_le_bytes());
    v[0x25..0x2D].copy_from_slice(&ext_offset.to_le_bytes());
    v[0x2D..0x35].copy_from_slice(&num_bytes.to_le_bytes());
    v
}

fn make_root_item(
    generation: u64,
    root_dirid: u64,
    bytenr: u64,
    flags: u64,
    level: u8,
    uuid: [u8; 16],
    parent_uuid: [u8; 16],
) -> Vec<u8> {
    let mut v = vec![0u8; 0x1B7];
    let inode = make_inode_item(
        generation,
        generation,
        0,
        0o040755,
        0,
        0,
        (1, 0),
        (1, 0),
        (1, 0),
        (1, 0),
    );
    v[0..0xA0].copy_from_slice(&inode);
    v[0xA0..0xA8].copy_from_slice(&generation.to_le_bytes());
    v[0xA8..0xB0].copy_from_slice(&root_dirid.to_le_bytes());
    v[0xB0..0xB8].copy_from_slice(&bytenr.to_le_bytes());
    v[0xD0..0xD8].copy_from_slice(&flags.to_le_bytes());
    v[0xEE] = level;
    v[0xEF..0xF7].copy_from_slice(&generation.to_le_bytes());
    v[0xF7..0x107].copy_from_slice(&uuid);
    v[0x107..0x117].copy_from_slice(&parent_uuid);
    v
}

fn make_root_ref(dirid: u64, seq: u64, name: &str) -> Vec<u8> {
    let mut v = vec![0u8; 0x12 + name.len()];
    v[0x00..0x08].copy_from_slice(&dirid.to_le_bytes());
    v[0x08..0x10].copy_from_slice(&seq.to_le_bytes());
    v[0x10..0x12].copy_from_slice(&(name.len() as u16).to_le_bytes());
    v[0x12..].copy_from_slice(name.as_bytes());
    v
}

fn build_leaf(
    fsid: [u8; 16],
    bytenr: u64,
    generation: u64,
    owner: u64,
    csum_type: u16,
    mut items: Vec<([u8; 17], Vec<u8>)>,
) -> Vec<u8> {
    items.sort_by(|a, b| {
        let key_cmp = |k: &[u8; 17]| {
            (
                u64::from_le_bytes(k[0..8].try_into().unwrap()),
                k[8],
                u64::from_le_bytes(k[9..17].try_into().unwrap()),
            )
        };
        key_cmp(&a.0).cmp(&key_cmp(&b.0))
    });
    let mut node = vec![0u8; NODE];
    node[0x20..0x30].copy_from_slice(&fsid);
    node[0x30..0x38].copy_from_slice(&bytenr.to_le_bytes());
    node[0x50..0x58].copy_from_slice(&generation.to_le_bytes());
    node[0x58..0x60].copy_from_slice(&owner.to_le_bytes());
    node[0x60..0x64].copy_from_slice(&(items.len() as u32).to_le_bytes());
    node[0x64] = 0; // leaf

    let mut data_end = NODE;
    for (i, (key, data)) in items.iter().enumerate() {
        data_end -= data.len();
        node[data_end..data_end + data.len()].copy_from_slice(data);
        let rel_off = (data_end - NODE_HDR) as u32;
        let off = NODE_HDR + i * 25;
        node[off..off + 17].copy_from_slice(key);
        node[off + 17..off + 21].copy_from_slice(&rel_off.to_le_bytes());
        node[off + 21..off + 25].copy_from_slice(&(data.len() as u32).to_le_bytes());
    }
    fill_csum(csum_type, &mut node);
    node
}

#[allow(clippy::too_many_arguments)]
fn build_superblock(
    fsid: [u8; 16],
    phys_addr: u64,
    generation: u64,
    root_logical: u64,
    chunk_root_logical: u64,
    total_bytes: u64,
    csum_type: u16,
    label: &str,
    sys_chunk_array: &[u8],
    num_devices: u64,
) -> Vec<u8> {
    let mut sb = vec![0u8; SB_SIZE];
    sb[0x20..0x30].copy_from_slice(&fsid);
    sb[0x30..0x38].copy_from_slice(&phys_addr.to_le_bytes());
    sb[0x40..0x48].copy_from_slice(b"_BHRfS_M");
    sb[0x48..0x50].copy_from_slice(&generation.to_le_bytes());
    sb[0x50..0x58].copy_from_slice(&root_logical.to_le_bytes());
    sb[0x58..0x60].copy_from_slice(&chunk_root_logical.to_le_bytes());
    sb[0x70..0x78].copy_from_slice(&total_bytes.to_le_bytes());
    sb[0x78..0x80].copy_from_slice(&(1u64 << 20).to_le_bytes()); // bytes_used
    sb[0x80..0x88].copy_from_slice(&6u64.to_le_bytes()); // root_dir_objectid
    sb[0x88..0x90].copy_from_slice(&num_devices.to_le_bytes());
    sb[0x90..0x94].copy_from_slice(&SECTOR.to_le_bytes());
    sb[0x94..0x98].copy_from_slice(&(NODE as u32).to_le_bytes());
    sb[0x9C..0xA0].copy_from_slice(&(65536u32).to_le_bytes());
    sb[0xA0..0xA4].copy_from_slice(&(sys_chunk_array.len() as u32).to_le_bytes());
    sb[0xC4..0xC6].copy_from_slice(&csum_type.to_le_bytes());
    sb[0xC6] = 0; // root_level
    sb[0xC7] = 0; // chunk_root_level
    sb[0xC9..0xD1].copy_from_slice(&1u64.to_le_bytes()); // dev_item.devid = 1
    let lb = label.as_bytes();
    sb[0x12B..0x12B + lb.len()].copy_from_slice(lb);
    sb[0x32B..0x32B + sys_chunk_array.len()].copy_from_slice(sys_chunk_array);
    fill_csum(csum_type, &mut sb);
    sb
}

fn write_at(f: &mut File, off: u64, bytes: &[u8]) {
    f.seek(SeekFrom::Start(off)).unwrap();
    f.write_all(bytes).unwrap();
}

struct Expected {
    inline_data: Vec<u8>,
    zlib_data: Vec<u8>,
    zstd_data: Vec<u8>,
    lzo_data: Vec<u8>,
    sparse_data: Vec<u8>,
    clone_data: Vec<u8>,
    snap_deleted_data: Vec<u8>,
    snap_prev_data: Vec<u8>,
    orphan_deleted_data: Vec<u8>,
    fs_leaf_phys: u64,
}

fn build_rich_btrfs_image(path: &Path, csum_type: u16) -> Expected {
    let fsid = [
        0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88,
    ];
    let fs_uuid = [0xAA; 16];
    let snap_uuid = [0xBB; 16];

    // Logical layout:
    //   System/Metadata chunk: logical 0x10_0000 (len 0x10_0000) -> physical 0x10_0000
    //     - 0x10_0000: Chunk Tree leaf
    //     - 0x10_4000: Root Tree leaf
    //     - 0x10_8000: Active FS_TREE (id 5) leaf
    //     - 0x10_C000: Read-only snapshot (id 256) leaf
    //     - 0x11_0000: Unreferenced older-generation orphan CoW leaf (gen 7 < sb gen 10)
    //   Data chunk: logical 0x20_0000 (len 0x20_0000) -> physical 0x20_0000
    //     - 0x20_0000: zlib compressed payload
    //     - 0x20_4000: zstd compressed payload
    //     - 0x20_8000: lzo compressed payload
    //     - 0x20_C000: shared clone/reflink payload (4096 B)
    //     - 0x21_0000: snapshot deleted payload (4096 B)
    //     - 0x21_4000: snapshot prev-version payload (4096 B)
    //     - 0x21_8000: orphan deleted payload (4096 B)
    //     - 0x21_C000: sparse file tail extent (4096 B)

    let chunk_tree_l = 0x10_0000u64;
    let root_tree_l = 0x10_4000u64;
    let fs_tree_l = 0x10_8000u64;
    let snap_tree_l = 0x10_C000u64;
    let orphan_leaf_l = 0x11_0000u64;

    let inline_data = b"tiny inline btrfs note\n".to_vec();
    let zlib_data = b"Zlib compressed Btrfs payload line! ".repeat(200);
    let zstd_data = b"Zstd compressed Btrfs payload line! ".repeat(200);
    let lzo_data = b"ABCDABCDEFGH".to_vec();
    let clone_data = b"Shared reflink/clone bytes across files.\n".repeat(100);
    let snap_deleted_data = b"Deleted from active subvolume, alive in snapshot!\n".repeat(80);
    let snap_prev_data = b"Older version preserved inside snapshot.\n".repeat(80);
    let active_updated_data = b"Newer version currently live in FS_TREE.\n".repeat(80);
    let orphan_deleted_data = b"Orphan CoW leaf file surviving in older gen!\n".repeat(80);
    let sparse_tail = b"Sparse tail after hole.\n".to_vec();
    let mut sparse_data = vec![0u8; 4096];
    sparse_data.extend_from_slice(&sparse_tail);

    let mut zlib_enc = ZlibEncoder::new(Vec::new(), Compression::default());
    zlib_enc.write_all(&zlib_data).unwrap();
    let zlib_comp = zlib_enc.finish().unwrap();
    let zstd_comp = zstd::stream::encode_all(&zstd_data[..], 3).unwrap();

    // Btrfs-framed LZO1X payload matching "ABCDABCDEFGH".
    let lzo_raw_stream: Vec<u8> = vec![
        21,
        b'A',
        b'B',
        b'C',
        b'D', // 4 literals -> state 4
        0x60 | (3 << 2),
        0x00, // M2 short len=4 dist=4 s=0
        1,
        b'E',
        b'F',
        b'G',
        b'H', // state 0 literal len=4
        0x11,
        0x00,
        0x00, // EOF
    ];
    let mut lzo_comp = Vec::new();
    let lzo_total = (4 + 4 + lzo_raw_stream.len()) as u32;
    lzo_comp.extend_from_slice(&lzo_total.to_le_bytes());
    lzo_comp.extend_from_slice(&(lzo_raw_stream.len() as u32).to_le_bytes());
    lzo_comp.extend_from_slice(&lzo_raw_stream);

    // Bootstrap sys_chunk_array holds the SYSTEM/METADATA chunk.
    let meta_chunk = make_chunk_item(0x10_0000, BG_SYSTEM | BG_METADATA, 65536, &[(1, 0x10_0000)]);
    let mut sys_arr = Vec::new();
    sys_arr.extend_from_slice(&disk_key(256, KEY_CHUNK_ITEM, 0x10_0000));
    sys_arr.extend_from_slice(&meta_chunk);

    // Chunk tree holds both the metadata chunk and the data chunk.
    let data_chunk = make_chunk_item(0x20_0000, BG_DATA, 65536, &[(1, 0x20_0000)]);
    let chunk_leaf = build_leaf(
        fsid,
        chunk_tree_l,
        10,
        CHUNK_TREE_ID,
        csum_type,
        vec![
            (disk_key(256, KEY_CHUNK_ITEM, 0x10_0000), meta_chunk),
            (disk_key(256, KEY_CHUNK_ITEM, 0x20_0000), data_chunk),
        ],
    );

    // Root tree enumerates FS_TREE (5) and read-only snapshot (256, named "snap1").
    let root_leaf = build_leaf(
        fsid,
        root_tree_l,
        10,
        ROOT_TREE_ID,
        csum_type,
        vec![
            (
                disk_key(FS_TREE_ID, KEY_ROOT_ITEM, 0),
                make_root_item(10, FIRST_FREE, fs_tree_l, 0, 0, fs_uuid, [0u8; 16]),
            ),
            (
                disk_key(SNAP_SUBVOL_ID, KEY_ROOT_ITEM, 8),
                make_root_item(
                    8,
                    FIRST_FREE,
                    snap_tree_l,
                    ROOT_SUBVOL_RDONLY,
                    0,
                    snap_uuid,
                    fs_uuid,
                ),
            ),
            (
                disk_key(FS_TREE_ID, KEY_ROOT_REF, SNAP_SUBVOL_ID),
                make_root_ref(FIRST_FREE, 1, "snap1"),
            ),
        ],
    );

    // Active FS_TREE (5):
    //   256: /
    //   257: /inline.txt (inline + xattr + explicit MACB timestamps)
    //   258: /zlib.bin (zlib compressed)
    //   259: /zstd.bin (zstd compressed)
    //   260: /lzo.bin (LZO1X compressed)
    //   261: /clone_a.bin (shares disk_bytenr 0x20_C000 with 262)
    //   262: /clone_b.bin (shares disk_bytenr 0x20_C000 with 261)
    //   263: /sparse.bin (4096 B hole + tail extent)
    //   265: /doc.txt (updated version; older version exists in snapshot!)
    let fs_items = vec![
        (
            disk_key(FIRST_FREE, KEY_INODE_ITEM, 0),
            make_inode_item(
                1,
                10,
                0,
                0o040755,
                0,
                0,
                (1700000000, 0),
                (1700000001, 0),
                (1700000002, 0),
                (1699999999, 0),
            ),
        ),
        (
            disk_key(FIRST_FREE, KEY_DIR_ITEM, 1),
            make_dir_item(257, KEY_INODE_ITEM, "inline.txt", FT_REG),
        ),
        (
            disk_key(FIRST_FREE, KEY_DIR_INDEX, 2),
            make_dir_item(258, KEY_INODE_ITEM, "zlib.bin", FT_REG),
        ),
        (
            disk_key(FIRST_FREE, KEY_DIR_INDEX, 3),
            make_dir_item(259, KEY_INODE_ITEM, "zstd.bin", FT_REG),
        ),
        (
            disk_key(FIRST_FREE, KEY_DIR_INDEX, 4),
            make_dir_item(260, KEY_INODE_ITEM, "lzo.bin", FT_REG),
        ),
        (
            disk_key(FIRST_FREE, KEY_DIR_INDEX, 5),
            make_dir_item(261, KEY_INODE_ITEM, "clone_a.bin", FT_REG),
        ),
        (
            disk_key(FIRST_FREE, KEY_DIR_INDEX, 6),
            make_dir_item(262, KEY_INODE_ITEM, "clone_b.bin", FT_REG),
        ),
        (
            disk_key(FIRST_FREE, KEY_DIR_INDEX, 7),
            make_dir_item(263, KEY_INODE_ITEM, "sparse.bin", FT_REG),
        ),
        (
            disk_key(FIRST_FREE, KEY_DIR_INDEX, 8),
            make_dir_item(265, KEY_INODE_ITEM, "doc.txt", FT_REG),
        ),
        // 257 inline.txt with xattr + distinct MACB
        (
            disk_key(257, KEY_INODE_ITEM, 0),
            make_inode_item(
                2,
                10,
                inline_data.len() as u64,
                0o100644,
                1000,
                1000,
                (1700001001, 100),
                (1700001002, 200),
                (1700001003, 300),
                (1700001000, 400),
            ),
        ),
        (
            disk_key(257, KEY_XATTR_ITEM, 1),
            make_xattr_item("user.case", b"20B-btrfs"),
        ),
        (
            disk_key(257, KEY_EXTENT_DATA, 0),
            make_inline_extent(10, inline_data.len() as u64, COMP_NONE, &inline_data),
        ),
        // 258 zlib.bin
        (
            disk_key(258, KEY_INODE_ITEM, 0),
            make_inode_item(
                3,
                10,
                zlib_data.len() as u64,
                0o100644,
                1000,
                1000,
                (1700002001, 0),
                (1700002002, 0),
                (1700002003, 0),
                (1700002000, 0),
            ),
        ),
        (
            disk_key(258, KEY_EXTENT_DATA, 0),
            make_reg_extent(
                10,
                zlib_data.len() as u64,
                COMP_ZLIB,
                EXT_REG,
                0x20_0000,
                zlib_comp.len() as u64,
                0,
                zlib_data.len() as u64,
            ),
        ),
        // 259 zstd.bin
        (
            disk_key(259, KEY_INODE_ITEM, 0),
            make_inode_item(
                4,
                10,
                zstd_data.len() as u64,
                0o100644,
                1000,
                1000,
                (1700003001, 0),
                (1700003002, 0),
                (1700003003, 0),
                (1700003000, 0),
            ),
        ),
        (
            disk_key(259, KEY_EXTENT_DATA, 0),
            make_reg_extent(
                10,
                zstd_data.len() as u64,
                COMP_ZSTD,
                EXT_REG,
                0x20_4000,
                zstd_comp.len() as u64,
                0,
                zstd_data.len() as u64,
            ),
        ),
        // 260 lzo.bin
        (
            disk_key(260, KEY_INODE_ITEM, 0),
            make_inode_item(
                5,
                10,
                lzo_data.len() as u64,
                0o100644,
                1000,
                1000,
                (1700004001, 0),
                (1700004002, 0),
                (1700004003, 0),
                (1700004000, 0),
            ),
        ),
        (
            disk_key(260, KEY_EXTENT_DATA, 0),
            make_reg_extent(
                10,
                lzo_data.len() as u64,
                COMP_LZO,
                EXT_REG,
                0x20_8000,
                lzo_comp.len() as u64,
                0,
                lzo_data.len() as u64,
            ),
        ),
        // 261 & 262 shared clone extent
        (
            disk_key(261, KEY_INODE_ITEM, 0),
            make_inode_item(
                6,
                10,
                clone_data.len() as u64,
                0o100644,
                0,
                0,
                (1700005001, 0),
                (1700005002, 0),
                (1700005003, 0),
                (1700005000, 0),
            ),
        ),
        (
            disk_key(261, KEY_EXTENT_DATA, 0),
            make_reg_extent(
                10,
                clone_data.len() as u64,
                COMP_NONE,
                EXT_REG,
                0x20_C000,
                clone_data.len() as u64,
                0,
                clone_data.len() as u64,
            ),
        ),
        (
            disk_key(262, KEY_INODE_ITEM, 0),
            make_inode_item(
                7,
                10,
                clone_data.len() as u64,
                0o100644,
                0,
                0,
                (1700005011, 0),
                (1700005012, 0),
                (1700005013, 0),
                (1700005010, 0),
            ),
        ),
        (
            disk_key(262, KEY_EXTENT_DATA, 0),
            make_reg_extent(
                10,
                clone_data.len() as u64,
                COMP_NONE,
                EXT_REG,
                0x20_C000,
                clone_data.len() as u64,
                0,
                clone_data.len() as u64,
            ),
        ),
        // 263 sparse.bin (4096 B prealloc hole + tail regular extent)
        (
            disk_key(263, KEY_INODE_ITEM, 0),
            make_inode_item(
                8,
                10,
                sparse_data.len() as u64,
                0o100644,
                0,
                0,
                (1700006001, 0),
                (1700006002, 0),
                (1700006003, 0),
                (1700006000, 0),
            ),
        ),
        (
            disk_key(263, KEY_EXTENT_DATA, 0),
            make_reg_extent(10, 4096, COMP_NONE, EXT_PREALLOC, 0, 0, 0, 4096),
        ),
        (
            disk_key(263, KEY_EXTENT_DATA, 4096),
            make_reg_extent(
                10,
                sparse_tail.len() as u64,
                COMP_NONE,
                EXT_REG,
                0x21_C000,
                sparse_tail.len() as u64,
                0,
                sparse_tail.len() as u64,
            ),
        ),
        // 265 doc.txt (live updated version)
        (
            disk_key(265, KEY_INODE_ITEM, 0),
            make_inode_item(
                9,
                10,
                active_updated_data.len() as u64,
                0o100644,
                1000,
                1000,
                (1700007001, 0),
                (1700007002, 0),
                (1700007003, 0),
                (1700007000, 0),
            ),
        ),
        (
            disk_key(265, KEY_EXTENT_DATA, 0),
            make_reg_extent(
                10,
                active_updated_data.len() as u64,
                COMP_NONE,
                EXT_REG,
                0x21_4000,
                active_updated_data.len() as u64,
                0,
                active_updated_data.len() as u64,
            ),
        ),
    ];
    let fs_leaf = build_leaf(fsid, fs_tree_l, 10, FS_TREE_ID, csum_type, fs_items);

    // Snapshot subvolume (256, "snap1") preserves:
    //   264: /secret.txt (deleted from active FS_TREE!)
    //   265: /doc.txt (older version, different transid/mtime!)
    //   257: /inline.txt (identical to active -> skipped as duplicate)
    let snap_items = vec![
        (
            disk_key(FIRST_FREE, KEY_INODE_ITEM, 0),
            make_inode_item(1, 8, 0, 0o040755, 0, 0, (1, 0), (1, 0), (1, 0), (1, 0)),
        ),
        (
            disk_key(FIRST_FREE, KEY_DIR_INDEX, 1),
            make_dir_item(264, KEY_INODE_ITEM, "secret.txt", FT_REG),
        ),
        (
            disk_key(FIRST_FREE, KEY_DIR_INDEX, 2),
            make_dir_item(265, KEY_INODE_ITEM, "doc.txt", FT_REG),
        ),
        (
            disk_key(FIRST_FREE, KEY_DIR_INDEX, 3),
            make_dir_item(257, KEY_INODE_ITEM, "inline.txt", FT_REG),
        ),
        (
            disk_key(257, KEY_INODE_ITEM, 0),
            make_inode_item(
                2,
                10,
                inline_data.len() as u64,
                0o100644,
                1000,
                1000,
                (1700001001, 100),
                (1700001002, 200),
                (1700001003, 300),
                (1700001000, 400),
            ),
        ),
        (
            disk_key(264, KEY_INODE_ITEM, 0),
            make_inode_item(
                10,
                8,
                snap_deleted_data.len() as u64,
                0o100600,
                1000,
                1000,
                (1700008001, 0),
                (1700008002, 0),
                (1700008003, 0),
                (1700008000, 0),
            ),
        ),
        (
            disk_key(264, KEY_EXTENT_DATA, 0),
            make_reg_extent(
                8,
                snap_deleted_data.len() as u64,
                COMP_NONE,
                EXT_REG,
                0x21_0000,
                snap_deleted_data.len() as u64,
                0,
                snap_deleted_data.len() as u64,
            ),
        ),
        (
            disk_key(265, KEY_INODE_ITEM, 0),
            make_inode_item(
                9,
                8,
                snap_prev_data.len() as u64,
                0o100644,
                1000,
                1000,
                (1700007101, 0),
                (1700007102, 0),
                (1700007103, 0),
                (1700007100, 0),
            ),
        ),
        (
            disk_key(265, KEY_EXTENT_DATA, 0),
            make_reg_extent(
                8,
                snap_prev_data.len() as u64,
                COMP_NONE,
                EXT_REG,
                0x21_4000,
                snap_prev_data.len() as u64,
                0,
                snap_prev_data.len() as u64,
            ),
        ),
    ];
    let snap_leaf = build_leaf(fsid, snap_tree_l, 8, SNAP_SUBVOL_ID, csum_type, snap_items);

    // Unreferenced older-generation orphan CoW leaf (gen 7 < sb gen 10) holding inode 300.
    let orphan_leaf = build_leaf(
        fsid,
        orphan_leaf_l,
        7,
        FS_TREE_ID,
        csum_type,
        vec![
            (
                disk_key(FIRST_FREE, KEY_DIR_INDEX, 9),
                make_dir_item(300, KEY_INODE_ITEM, "orphan.log", FT_REG),
            ),
            (
                disk_key(300, KEY_INODE_ITEM, 0),
                make_inode_item(
                    11,
                    7,
                    orphan_deleted_data.len() as u64,
                    0o100644,
                    1000,
                    1000,
                    (1700009001, 0),
                    (1700009002, 0),
                    (1700009003, 0),
                    (1700009000, 0),
                ),
            ),
            (
                disk_key(300, KEY_EXTENT_DATA, 0),
                make_reg_extent(
                    7,
                    orphan_deleted_data.len() as u64,
                    COMP_NONE,
                    EXT_REG,
                    0x21_8000,
                    orphan_deleted_data.len() as u64,
                    0,
                    orphan_deleted_data.len() as u64,
                ),
            ),
        ],
    );

    let sb_primary = build_superblock(
        fsid,
        SB_PRIMARY,
        10,
        root_tree_l,
        chunk_tree_l,
        IMG_SIZE,
        csum_type,
        "LAB_BTRFS",
        &sys_arr,
        1,
    );
    let sb_mirror1 = build_superblock(
        fsid,
        SB_MIRROR1,
        10,
        root_tree_l,
        chunk_tree_l,
        IMG_SIZE,
        csum_type,
        "LAB_BTRFS",
        &sys_arr,
        1,
    );

    let mut f = File::create(path).unwrap();
    f.set_len(IMG_SIZE).unwrap();
    write_at(&mut f, SB_PRIMARY, &sb_primary);
    write_at(&mut f, SB_MIRROR1, &sb_mirror1);
    write_at(&mut f, chunk_tree_l, &chunk_leaf);
    write_at(&mut f, root_tree_l, &root_leaf);
    write_at(&mut f, fs_tree_l, &fs_leaf);
    write_at(&mut f, snap_tree_l, &snap_leaf);
    write_at(&mut f, orphan_leaf_l, &orphan_leaf);

    write_at(&mut f, 0x20_0000, &zlib_comp);
    write_at(&mut f, 0x20_4000, &zstd_comp);
    write_at(&mut f, 0x20_8000, &lzo_comp);
    write_at(&mut f, 0x20_C000, &clone_data);
    write_at(&mut f, 0x21_0000, &snap_deleted_data);
    write_at(&mut f, 0x21_4000, &snap_prev_data);
    write_at(&mut f, 0x21_8000, &orphan_deleted_data);
    write_at(&mut f, 0x21_C000, &sparse_tail);
    f.sync_all().unwrap();

    Expected {
        inline_data,
        zlib_data,
        zstd_data,
        lzo_data,
        sparse_data,
        clone_data,
        snap_deleted_data,
        snap_prev_data,
        orphan_deleted_data,
        fs_leaf_phys: fs_tree_l,
    }
}

fn run_json(args: &[&str]) -> Value {
    let out = Command::new(BIN).args(args).output().unwrap();
    assert!(
        out.status.success(),
        "command {args:?} failed ({}):\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn btrfs_end_to_end_subvolumes_snapshots_orphans_compression_only_check_and_dump() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("lab.btrfs.img");
    let exp = build_rich_btrfs_image(&img, CSUM_CRC32C);
    let img_s = img.to_str().unwrap();

    // 1. `devices --source` detects readable btrfs with label.
    let dev = run_json(&["devices", "--source", img_s]);
    let whole = &dev["regions"][0];
    assert_eq!(whole["fs"], "btrfs");
    assert_eq!(whole["readable"], true);
    assert_eq!(whole["label"], "LAB_BTRFS");

    // 2. `inspect --live-tree --json`: subvolumes, snapshot, compression, xattrs, MACB, SHA-256.
    let insp = run_json(&["inspect", "--source", img_s, "--live-tree", "--json"]);
    assert_eq!(insp["filesystem"], "btrfs");
    assert_eq!(insp["csum_algo"], "crc32c");
    assert_eq!(insp["superblock_copies"], 2);
    assert_eq!(insp["subvolumes"].as_array().unwrap().len(), 2);
    let live_tree = insp["live_tree"].as_array().unwrap();
    let by_path = |p: &str| {
        live_tree
            .iter()
            .find(|e| e["path"] == p)
            .unwrap_or_else(|| panic!("missing live entry {p}: {live_tree:?}"))
    };
    assert_eq!(
        by_path("/inline.txt")["sha256"],
        sha256_hex(&exp.inline_data)
    );
    assert_eq!(by_path("/inline.txt")["atime"], 1700001001);
    assert_eq!(by_path("/inline.txt")["ctime"], 1700001002);
    assert_eq!(by_path("/inline.txt")["mtime"], 1700001003);
    assert_eq!(by_path("/inline.txt")["crtime"], 1700001000);
    assert_eq!(
        by_path("/inline.txt")["xattrs"],
        serde_json::json!(["user.case"])
    );
    assert_eq!(by_path("/zlib.bin")["sha256"], sha256_hex(&exp.zlib_data));
    assert_eq!(by_path("/zlib.bin")["compressed"], "zlib");
    assert_eq!(by_path("/zstd.bin")["sha256"], sha256_hex(&exp.zstd_data));
    assert_eq!(by_path("/zstd.bin")["compressed"], "zstd");
    assert_eq!(by_path("/lzo.bin")["sha256"], sha256_hex(&exp.lzo_data));
    assert_eq!(by_path("/lzo.bin")["compressed"], "lzo");
    assert_eq!(
        by_path("/sparse.bin")["sha256"],
        sha256_hex(&exp.sparse_data)
    );

    // 3. `scan --full` + `filter --json`: live, snapshot deleted, prev version, orphan, clone flag.
    let catalog = dir.path().join("scan.sqlite");
    let cat_s = catalog.to_str().unwrap();
    let scan = run_json(&[
        "scan",
        "--full",
        "--source",
        img_s,
        "--catalog",
        cat_s,
        "--json",
    ]);
    assert_eq!(scan["filesystem"], "btrfs");
    assert!(scan["deleted_files"].as_u64().unwrap() >= 2);
    assert_eq!(scan["previous_versions"], 1);
    assert_eq!(scan["inferred_from_free_space"], 1);

    let filt = run_json(&["filter", "--source", img_s, "--catalog", cat_s, "--json"]);
    let files = filt["files"].as_array().unwrap();
    let find_file = |p: &str, kind: &str| {
        files
            .iter()
            .find(|f| f["path"] == p && f["kind"] == kind)
            .unwrap_or_else(|| panic!("missing {kind} {p}: {files:?}"))
    };

    let snap_del = find_file("/secret.txt", "DELETED");
    assert_eq!(snap_del["engine"], "snapshot");
    assert_eq!(snap_del["confidence"], "SNAPSHOT");
    assert_eq!(snap_del["status"], "VERIFIED");
    assert_eq!(
        snap_del["content_sha256"],
        sha256_hex(&exp.snap_deleted_data)
    );
    assert_eq!(snap_del["atime"], 1700008001);
    assert_eq!(snap_del["crtime"], 1700008000);

    let snap_prev = find_file("/doc.txt", "PREV_VERSION");
    assert_eq!(snap_prev["engine"], "snapshot");
    assert_eq!(snap_prev["content_sha256"], sha256_hex(&exp.snap_prev_data));

    let orphan = find_file("/orphan.log", "DELETED");
    assert_eq!(orphan["engine"], "orphan");
    assert_eq!(orphan["confidence"], "MAPPED_ORPHAN");
    assert_eq!(orphan["status"], "UNVERIFIED");
    assert_eq!(
        orphan["content_sha256"],
        sha256_hex(&exp.orphan_deleted_data)
    );

    let clone_a = find_file("/clone_a.bin", "LIVE");
    assert!(
        clone_a["flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "CLONED_EXTENT")
    );
    assert_eq!(clone_a["content_sha256"], sha256_hex(&exp.clone_data));

    // 4. `scan --only` + `dump --only`: fast targeted recovery skips full source hash.
    let targeted = run_json(&[
        "scan",
        "--source",
        img_s,
        "--only",
        "secret.txt",
        "--only",
        "zstd.bin",
        "--json",
    ]);
    assert_eq!(targeted["scan_kind"], "targeted");
    assert!(targeted["source_sha256"].is_null());
    assert_eq!(targeted["candidates"], 2);

    let only_out = dir.path().join("only_dump");
    let only_dump = run_json(&[
        "dump",
        "--source",
        img_s,
        "--only",
        "secret.txt",
        "--only",
        "zlib.bin",
        "--target",
        only_out.to_str().unwrap(),
        "--json",
    ]);
    let dump_output_path = |manifest: &Value, base: &Path, path: &str, kind: &str| {
        let rel = manifest["files"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["path"] == path && r["kind"] == kind)
            .unwrap_or_else(|| panic!("missing {kind} {path} in dump manifest: {manifest}"))
            ["output"]
            .as_str()
            .unwrap();
        base.join(rel)
    };
    assert_eq!(
        sha256_hex(
            &fs::read(dump_output_path(
                &only_dump,
                &only_out,
                "/secret.txt",
                "DELETED"
            ))
            .unwrap()
        ),
        sha256_hex(&exp.snap_deleted_data)
    );
    assert_eq!(
        sha256_hex(
            &fs::read(dump_output_path(&only_dump, &only_out, "/zlib.bin", "LIVE")).unwrap()
        ),
        sha256_hex(&exp.zlib_data)
    );

    // 5. Full `dump` verifies SHA-256 of extracted inline, zlib, zstd, lzo, sparse, snapshot, orphan.
    let full_out = dir.path().join("full_dump");
    let full_dump = run_json(&[
        "dump",
        "--source",
        img_s,
        "--catalog",
        cat_s,
        "--target",
        full_out.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        fs::read(dump_output_path(
            &full_dump,
            &full_out,
            "/inline.txt",
            "LIVE"
        ))
        .unwrap(),
        exp.inline_data
    );
    assert_eq!(
        fs::read(dump_output_path(&full_dump, &full_out, "/zlib.bin", "LIVE")).unwrap(),
        exp.zlib_data
    );
    assert_eq!(
        fs::read(dump_output_path(&full_dump, &full_out, "/zstd.bin", "LIVE")).unwrap(),
        exp.zstd_data
    );
    assert_eq!(
        fs::read(dump_output_path(&full_dump, &full_out, "/lzo.bin", "LIVE")).unwrap(),
        exp.lzo_data
    );
    assert_eq!(
        fs::read(dump_output_path(
            &full_dump,
            &full_out,
            "/sparse.bin",
            "LIVE"
        ))
        .unwrap(),
        exp.sparse_data
    );
    assert_eq!(
        fs::read(dump_output_path(
            &full_dump,
            &full_out,
            "/secret.txt",
            "DELETED"
        ))
        .unwrap(),
        exp.snap_deleted_data
    );
    assert_eq!(
        fs::read(dump_output_path(
            &full_dump,
            &full_out,
            "/orphan.log",
            "DELETED"
        ))
        .unwrap(),
        exp.orphan_deleted_data
    );

    // 6. `timeline` & `journal` & `plan`.
    let tl_csv = Command::new(BIN)
        .args(["timeline", "--source", img_s, "--format", "csv"])
        .output()
        .unwrap();
    assert!(tl_csv.status.success());
    let csv_text = String::from_utf8_lossy(&tl_csv.stdout);
    assert!(csv_text.contains("atime,mtime,ctime,crtime"));
    assert!(csv_text.contains("/secret.txt"));
    assert!(csv_text.contains("1700008001,1700008003,1700008002,1700008000"));

    let j = run_json(&["journal", "--source", img_s, "--json"]);
    assert_eq!(j["filesystem"], "btrfs");
    assert_eq!(j["journal"], false);
    assert!(
        j["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap_or("").starts_with("NO_JOURNAL"))
    );

    let pl = run_json(&["plan", "--source", img_s]);
    assert!(
        pl["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w == "NO_JOURNAL")
    );

    // 7. Read-only `check`: clean passes, --repair refuses with BTRFS_REPAIR_UNSUPPORTED.
    let chk_ok = run_json(&["check", "--source", img_s, "--json"]);
    assert_eq!(chk_ok["ok"], true);
    assert_eq!(chk_ok["filesystem"], "btrfs");
    assert_eq!(chk_ok["repair_supported"], false);
    assert_eq!(chk_ok["bytes_written"], 0);

    let refused = Command::new(BIN)
        .args(["check", "--source", img_s, "--repair"])
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(20));
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("BTRFS_REPAIR_UNSUPPORTED"), "{stderr}");
    assert!(stderr.contains("btrfs check"), "{stderr}");

    // 8. Corrupt a byte inside the live FS_TREE leaf -> `check` catches BTRFS_TREE_CHECKSUM_BAD.
    let mut f = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&img)
        .unwrap();
    f.seek(SeekFrom::Start(exp.fs_leaf_phys + 0x100)).unwrap();
    let mut byte = [0u8; 1];
    std::io::Read::read_exact(&mut f, &mut byte).unwrap();
    byte[0] ^= 0xFF;
    f.seek(SeekFrom::Start(exp.fs_leaf_phys + 0x100)).unwrap();
    f.write_all(&byte).unwrap();
    f.sync_all().unwrap();

    let chk_bad = run_json(&["check", "--source", img_s, "--json"]);
    assert_eq!(chk_bad["ok"], false);
    assert!(
        chk_bad["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["code"] == "BTRFS_TREE_CHECKSUM_BAD"),
        "{chk_bad}"
    );
}

#[test]
fn btrfs_mirror_fallback_and_xxhash64_sha256_blake2b_and_raid_profiles() {
    let dir = tempfile::tempdir().unwrap();

    // 1. xxHash64 + corrupted primary superblock falls back to mirror1 at 64 MiB.
    let img_xx = dir.path().join("xxhash.btrfs.img");
    let exp_xx = build_rich_btrfs_image(&img_xx, CSUM_XXHASH64);
    {
        let mut f = fs::OpenOptions::new().write(true).open(&img_xx).unwrap();
        // Flip a byte inside primary superblock body so CRC fails; mirror1 at 64 MiB stays intact.
        write_at(&mut f, SB_PRIMARY + 0x12B, b"X");
        f.sync_all().unwrap();
    }
    let insp_xx = run_json(&[
        "inspect",
        "--source",
        img_xx.to_str().unwrap(),
        "--live-tree",
        "--json",
    ]);
    assert_eq!(insp_xx["csum_algo"], "xxhash64");
    assert_eq!(insp_xx["superblock_source"], "mirror1");
    assert!(insp_xx["warnings"].as_array().unwrap().iter().any(|w| {
        w.as_str()
            .unwrap_or("")
            .starts_with("BTRFS_BACKUP_SUPERBLOCK")
    }));
    assert!(
        insp_xx["live_tree"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["path"] == "/inline.txt" && e["sha256"] == sha256_hex(&exp_xx.inline_data))
    );

    // 2. SHA-256 checksum mode passes check cleanly.
    let img_sha = dir.path().join("sha256.btrfs.img");
    build_rich_btrfs_image(&img_sha, CSUM_SHA256);
    let chk_sha = run_json(&["check", "--source", img_sha.to_str().unwrap(), "--json"]);
    assert_eq!(chk_sha["ok"], true);

    // 3. BLAKE2b emits honest BTRFS_CSUM_UNSUPPORTED warning.
    let img_b2 = dir.path().join("blake2b.btrfs.img");
    build_rich_btrfs_image(&img_b2, CSUM_BLAKE2B);
    let insp_b2 = run_json(&["inspect", "--source", img_b2.to_str().unwrap(), "--json"]);
    assert!(insp_b2["warnings"].as_array().unwrap().iter().any(|w| {
        w.as_str()
            .unwrap_or("")
            .starts_with("BTRFS_CSUM_UNSUPPORTED")
    }));

    // 4. DUP + degraded RAID1 + single-device RAID0 chunk mapping.
    let fsid = [0x42u8; 16];
    let img_raid = dir.path().join("raid.btrfs.img");
    let meta_dup = make_chunk_item(
        0x10_0000,
        BG_SYSTEM | BG_METADATA | BG_DUP,
        65536,
        &[(1, 0x10_0000), (1, 0x20_0000)],
    );
    let data_r1 = make_chunk_item(
        0x10_0000,
        BG_DATA | BG_RAID1,
        65536,
        &[(1, 0x30_0000), (2, 0x30_0000)],
    );
    let data_r0 = make_chunk_item(
        0x2_0000,
        BG_DATA | BG_RAID0,
        0x1_0000,
        &[(1, 0x40_0000), (1, 0x41_0000)],
    );
    let mut sys_arr = Vec::new();
    sys_arr.extend_from_slice(&disk_key(256, KEY_CHUNK_ITEM, 0x10_0000));
    sys_arr.extend_from_slice(&meta_dup);
    let chunk_leaf = build_leaf(
        fsid,
        0x10_0000,
        3,
        CHUNK_TREE_ID,
        CSUM_CRC32C,
        vec![
            (disk_key(256, KEY_CHUNK_ITEM, 0x10_0000), meta_dup),
            (disk_key(256, KEY_CHUNK_ITEM, 0x30_0000), data_r1),
            (disk_key(256, KEY_CHUNK_ITEM, 0x50_0000), data_r0),
        ],
    );
    let r1_payload = b"RAID1 surviving local stripe payload!\n".to_vec();
    let r0_payload = b"RAID0 stripe-0 + stripe-1 test data!\n".to_vec();
    let fs_leaf = build_leaf(
        fsid,
        0x10_8000,
        3,
        FS_TREE_ID,
        CSUM_CRC32C,
        vec![
            (
                disk_key(FIRST_FREE, KEY_INODE_ITEM, 0),
                make_inode_item(1, 3, 0, 0o040755, 0, 0, (1, 0), (1, 0), (1, 0), (1, 0)),
            ),
            (
                disk_key(FIRST_FREE, KEY_DIR_INDEX, 1),
                make_dir_item(257, KEY_INODE_ITEM, "r1.txt", FT_REG),
            ),
            (
                disk_key(FIRST_FREE, KEY_DIR_INDEX, 2),
                make_dir_item(258, KEY_INODE_ITEM, "r0.txt", FT_REG),
            ),
            (
                disk_key(257, KEY_INODE_ITEM, 0),
                make_inode_item(
                    2,
                    3,
                    r1_payload.len() as u64,
                    0o100644,
                    0,
                    0,
                    (1, 0),
                    (1, 0),
                    (1, 0),
                    (1, 0),
                ),
            ),
            (
                disk_key(257, KEY_EXTENT_DATA, 0),
                make_reg_extent(
                    3,
                    r1_payload.len() as u64,
                    COMP_NONE,
                    EXT_REG,
                    0x30_0000,
                    r1_payload.len() as u64,
                    0,
                    r1_payload.len() as u64,
                ),
            ),
            (
                disk_key(258, KEY_INODE_ITEM, 0),
                make_inode_item(
                    3,
                    3,
                    r0_payload.len() as u64,
                    0o100644,
                    0,
                    0,
                    (1, 0),
                    (1, 0),
                    (1, 0),
                    (1, 0),
                ),
            ),
            (
                disk_key(258, KEY_EXTENT_DATA, 0),
                make_reg_extent(
                    3,
                    r0_payload.len() as u64,
                    COMP_NONE,
                    EXT_REG,
                    0x50_0000,
                    r0_payload.len() as u64,
                    0,
                    r0_payload.len() as u64,
                ),
            ),
        ],
    );
    let root_leaf = build_leaf(
        fsid,
        0x10_4000,
        3,
        ROOT_TREE_ID,
        CSUM_CRC32C,
        vec![(
            disk_key(FS_TREE_ID, KEY_ROOT_ITEM, 0),
            make_root_item(3, FIRST_FREE, 0x10_8000, 0, 0, [0x11; 16], [0; 16]),
        )],
    );
    let sb = build_superblock(
        fsid,
        SB_PRIMARY,
        3,
        0x10_4000,
        0x10_0000,
        8 << 20,
        CSUM_CRC32C,
        "RAID_TEST",
        &sys_arr,
        2, // multi-device array
    );
    let mut f = File::create(&img_raid).unwrap();
    f.set_len(8 << 20).unwrap();
    write_at(&mut f, SB_PRIMARY, &sb);
    // Write DUP metadata leaves at both mirror offsets (0x10_xxxx and 0x20_xxxx) and corrupt copy 0!
    write_at(&mut f, 0x10_0000, &chunk_leaf);
    write_at(&mut f, 0x20_0000, &chunk_leaf);
    write_at(&mut f, 0x10_4000, &root_leaf);
    write_at(&mut f, 0x20_4000, &root_leaf);
    write_at(&mut f, 0x10_8000, &fs_leaf);
    write_at(&mut f, 0x20_8000, &fs_leaf);
    write_at(&mut f, 0x10_8000 + 0x90, b"\xFF"); // corrupt first DUP copy of fs_leaf
    write_at(&mut f, 0x30_0000, &r1_payload);
    write_at(&mut f, 0x40_0000, &r0_payload);
    f.sync_all().unwrap();

    let insp_r = run_json(&[
        "inspect",
        "--source",
        img_raid.to_str().unwrap(),
        "--live-tree",
        "--json",
    ]);
    assert!(
        insp_r["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap_or("").starts_with("BTRFS_MISSING_DEVICE"))
    );
    let lt = insp_r["live_tree"].as_array().unwrap();
    assert!(
        lt.iter()
            .any(|e| e["path"] == "/r1.txt" && e["sha256"] == sha256_hex(&r1_payload))
    );
    assert!(
        lt.iter()
            .any(|e| e["path"] == "/r0.txt" && e["sha256"] == sha256_hex(&r0_payload))
    );

    let chk_r = run_json(&["check", "--source", img_raid.to_str().unwrap(), "--json"]);
    assert!(
        chk_r["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["code"] == "BTRFS_CHUNK_MISSING_DEVICE")
    );
}
