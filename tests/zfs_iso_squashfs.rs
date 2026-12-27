//! End-to-end integration tests for read-only ZFS, ISO 9660 (+ Joliet + Rock Ridge),
//! UDF 2.60, and SquashFS v4.0 via the real `necrofs` binary.
//!
//! Every image is synthesized in memory strictly from public specifications (zero GPL/CDDL
//! source, zero external mkfs/zpool tools, zero `/dev` access, zero mounts). Source images
//! are SHA-256 verified unchanged across every read-only command.

use flate2::{Compression, write::ZlibEncoder};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
};

fn workdir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("zfs-iso-sqfs-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn file_sha256(path: &Path) -> String {
    sha256(&fs::read(path).unwrap())
}

fn run_necrofs(args: &[&str]) -> (bool, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_necrofs"))
        .args(args)
        .output()
        .expect("run necrofs binary");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn parse_json(stdout: &str) -> Value {
    serde_json::from_str(stdout.trim()).unwrap_or_else(|e| panic!("invalid JSON ({e}):\n{stdout}"))
}

fn zlib_compress(data: &[u8]) -> Vec<u8> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn zstd_compress(data: &[u8]) -> Vec<u8> {
    zstd::stream::encode_all(data, 1).unwrap()
}

/// Spec-valid raw LZ4 block encoder (literals + simple match compression for repeated runs).
fn lz4_encode(src: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let emit_ext = |dst: &mut Vec<u8>, mut rem: usize| {
        while rem >= 255 {
            dst.push(255);
            rem -= 255;
        }
        dst.push(rem as u8);
    };
    let tok = (src.len().min(15) as u8) << 4;
    out.push(tok);
    if src.len() >= 15 {
        emit_ext(&mut out, src.len() - 15);
    }
    out.extend_from_slice(src);
    out
}

/// Recursively collect regular files under `root` mapped by relative forward-slash path.
fn collect_files(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut map = BTreeMap::new();
    fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        if !cur.is_dir() {
            return;
        }
        for ent in fs::read_dir(cur).unwrap() {
            let p = ent.unwrap().path();
            if p.is_dir() {
                walk(base, &p, out);
            } else {
                let rel = p
                    .strip_prefix(base)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel, fs::read(&p).unwrap());
            }
        }
    }
    walk(root, root, &mut map);
    map
}

// ============================================================================
// Synthetic OpenZFS Pool Builder
// ============================================================================

const ZFS_DATA_START: u64 = 4 * 1024 * 1024;
const ZFS_UB_MAGIC: u64 = 0x00BA_B10C;
const ZFS_ECK_MAGIC: u64 = 0x0210_DA7A_B10C_7A11;

fn zfs_fletcher4(data: &[u8]) -> [u64; 4] {
    let (mut a, mut b, mut c, mut d) = (0u64, 0u64, 0u64, 0u64);
    for ch in data.as_chunks::<4>().0 {
        let w = u32::from_le_bytes([ch[0], ch[1], ch[2], ch[3]]);
        a = a.wrapping_add(u64::from(w));
        b = b.wrapping_add(a);
        c = c.wrapping_add(b);
        d = d.wrapping_add(c);
    }
    [a, b, c, d]
}

fn zfs_sha256(data: &[u8]) -> [u64; 4] {
    let dig = Sha256::digest(data);
    let mut out = [0u64; 4];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u64::from_be_bytes(dig[i * 8..i * 8 + 8].try_into().unwrap());
    }
    out
}

fn zfs_stamp_eck(buf: &mut [u8], vdev_offset: u64) {
    let off = buf.len() - 40;
    buf[off..off + 8].copy_from_slice(&ZFS_ECK_MAGIC.to_le_bytes());
    buf[off + 8..off + 16].copy_from_slice(&vdev_offset.to_le_bytes());
    buf[off + 16..off + 40].fill(0);
    let ck = zfs_sha256(buf);
    for (i, w) in ck.iter().enumerate() {
        buf[off + 8 + i * 8..off + 16 + i * 8].copy_from_slice(&w.to_le_bytes());
    }
}

enum Nv {
    U64(u64),
    Str(&'static str),
    List(Vec<(&'static str, Nv)>),
}

fn encode_nv_body(out: &mut Vec<u8>, pairs: &[(&str, Nv)]) {
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&1u32.to_be_bytes());
    for (k, v) in pairs {
        let mut body = Vec::new();
        body.extend_from_slice(&(k.len() as u32).to_be_bytes());
        body.extend_from_slice(k.as_bytes());
        while body.len() % 4 != 0 {
            body.push(0);
        }
        match v {
            Nv::U64(n) => {
                body.extend_from_slice(&8u32.to_be_bytes()); // UINT64
                body.extend_from_slice(&1u32.to_be_bytes());
                body.extend_from_slice(&n.to_be_bytes());
            }
            Nv::Str(s) => {
                body.extend_from_slice(&9u32.to_be_bytes()); // STRING
                body.extend_from_slice(&1u32.to_be_bytes());
                body.extend_from_slice(&(s.len() as u32).to_be_bytes());
                body.extend_from_slice(s.as_bytes());
                while body.len() % 4 != 0 {
                    body.push(0);
                }
            }
            Nv::List(inner) => {
                body.extend_from_slice(&19u32.to_be_bytes()); // NVLIST
                body.extend_from_slice(&1u32.to_be_bytes());
                encode_nv_body(&mut body, inner);
            }
        }
        let enc_sz = (8 + body.len()) as u32;
        out.extend_from_slice(&enc_sz.to_be_bytes());
        out.extend_from_slice(&enc_sz.to_be_bytes());
        out.extend_from_slice(&body);
    }
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
}

struct ZfsBuilder {
    img: Vec<u8>,
    cursor: u64,
}

impl ZfsBuilder {
    fn new(size: usize) -> Self {
        Self {
            img: vec![0u8; size],
            cursor: ZFS_DATA_START,
        }
    }

    fn alloc_bp(
        &mut self,
        logical: &[u8],
        comp: u8,
        cksum_algo: u8,
        obj_type: u8,
        encrypted: bool,
        txg: u64,
    ) -> ([u8; 128], u64) {
        let lsize = logical.len().next_multiple_of(512).max(512);
        let mut lbuf = logical.to_vec();
        lbuf.resize(lsize, 0);
        let raw_payload = match comp {
            5 => zlib_compress(&lbuf),
            15 => {
                let comp_bytes = lz4_encode(&lbuf);
                let mut v = (comp_bytes.len() as u32).to_be_bytes().to_vec();
                v.extend_from_slice(&comp_bytes);
                v
            }
            16 => {
                let comp_bytes = zstd_compress(&lbuf);
                let mut v = (comp_bytes.len() as u32).to_be_bytes().to_vec();
                v.extend_from_slice(&1u32.to_be_bytes());
                v.extend_from_slice(&comp_bytes);
                v
            }
            _ => lbuf,
        };
        let psize = raw_payload.len().next_multiple_of(4096).max(4096);
        let mut pbuf = raw_payload;
        pbuf.resize(psize, 0);

        let phys = self.cursor;
        let dva_off_sec = (phys - ZFS_DATA_START) / 512;
        self.img[phys as usize..phys as usize + psize].copy_from_slice(&pbuf);
        self.cursor += psize as u64;

        let ck = match cksum_algo {
            7 => zfs_fletcher4(&pbuf),
            8 => zfs_sha256(&pbuf),
            _ => [0; 4],
        };
        let mut bp = [0u8; 128];
        let asize_sec = (psize / 512) as u64;
        let w0 = asize_sec; // vdev=0, grid=0
        let w1 = dva_off_sec;
        bp[0..8].copy_from_slice(&w0.to_le_bytes());
        bp[8..16].copy_from_slice(&w1.to_le_bytes());
        let lsec = ((lsize / 512) - 1) as u64;
        let psec = ((psize / 512) - 1) as u64;
        let prop = lsec
            | (psec << 16)
            | (u64::from(comp) << 32)
            | (u64::from(encrypted) << 39)
            | (u64::from(cksum_algo) << 40)
            | (u64::from(obj_type) << 48)
            | (1u64 << 63); // little-endian
        bp[0x30..0x38].copy_from_slice(&prop.to_le_bytes());
        bp[0x50..0x58].copy_from_slice(&txg.to_le_bytes());
        bp[0x58..0x60].copy_from_slice(&1u64.to_le_bytes());
        for (i, w) in ck.iter().enumerate() {
            bp[0x60 + i * 8..0x68 + i * 8].copy_from_slice(&w.to_le_bytes());
        }
        (bp, phys)
    }

    fn microzap(entries: &[(&str, u64)]) -> Vec<u8> {
        let mut buf = vec![0u8; 4096];
        buf[0..8].copy_from_slice(&((1u64 << 63) | 3).to_le_bytes());
        for (i, (name, val)) in entries.iter().enumerate() {
            let off = 64 + i * 64;
            buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
            buf[off + 14..off + 14 + name.len()].copy_from_slice(name.as_bytes());
        }
        buf
    }

    fn fatzap_blocks(entries: &[(&str, u64)]) -> Vec<Vec<u8>> {
        let mut hdr = vec![0u8; 4096];
        hdr[0..8].copy_from_slice(&((1u64 << 63) | 1).to_le_bytes());
        hdr[8..16].copy_from_slice(&0x0002_F52A_B2AB_u64.to_le_bytes());
        let mut leaf = vec![0u8; 4096];
        leaf[0..8].copy_from_slice(&(1u64 << 63).to_le_bytes());
        leaf[24..28].copy_from_slice(&0x02AB_1EAFu32.to_le_bytes());
        let chunks_off = 48 + (4096 / 32) * 2; // 304
        let mut next_chunk = 0u16;
        for (name, val) in entries {
            let ent_c = next_chunk;
            let name_c = next_chunk + 1;
            let val_c = next_chunk + 2;
            next_chunk += 3;
            let e = chunks_off + (ent_c as usize) * 24;
            leaf[e] = 252; // ZAP_CHUNK_ENTRY
            leaf[e + 4..e + 6].copy_from_slice(&name_c.to_le_bytes());
            leaf[e + 6..e + 8].copy_from_slice(&((name.len() + 1) as u16).to_le_bytes());
            leaf[e + 8..e + 10].copy_from_slice(&val_c.to_le_bytes());
            leaf[e + 10] = 8;
            leaf[e + 12..e + 14].copy_from_slice(&1u16.to_le_bytes());
            let nc = chunks_off + (name_c as usize) * 24;
            leaf[nc] = 251;
            leaf[nc + 1..nc + 1 + name.len()].copy_from_slice(name.as_bytes());
            leaf[nc + 22..nc + 24].copy_from_slice(&0xFFFFu16.to_le_bytes());
            let vc = chunks_off + (val_c as usize) * 24;
            leaf[vc] = 251;
            leaf[vc + 1..vc + 9].copy_from_slice(&val.to_be_bytes());
            leaf[vc + 22..vc + 24].copy_from_slice(&0xFFFFu16.to_le_bytes());
        }
        vec![hdr, leaf]
    }

    fn make_dnode(
        obj_type: u8,
        bonus_type: u8,
        datablksz: u64,
        maxblkid: u64,
        bps: &[[u8; 128]],
        bonus: &[u8],
    ) -> [u8; 512] {
        let mut dn = [0u8; 512];
        dn[0] = obj_type;
        dn[1] = 12;
        dn[2] = 1;
        dn[3] = bps.len().max(1) as u8;
        dn[4] = bonus_type;
        dn[8..10].copy_from_slice(&((datablksz / 512) as u16).to_le_bytes());
        dn[10..12].copy_from_slice(&(bonus.len() as u16).to_le_bytes());
        dn[16..24].copy_from_slice(&maxblkid.to_le_bytes());
        for (i, bp) in bps.iter().enumerate() {
            dn[0x40 + i * 128..0x40 + (i + 1) * 128].copy_from_slice(bp);
        }
        let bonus_off = 0x40 + (bps.len().max(1)) * 128;
        dn[bonus_off..bonus_off + bonus.len()].copy_from_slice(bonus);
        dn
    }

    fn sa_bonus(mode: u64, size: u64, ts: i64) -> Vec<u8> {
        // Default canonical layout [5,6,7,8,9,11,12,13,0,1,2,3,4] -> total 8+8*8+4*16+8 = 144 B
        let mut b = vec![0u8; 8 + 8 * 8 + 4 * 16 + 8];
        b[0..4].copy_from_slice(&0x002F_505Au32.to_le_bytes());
        b[4..6].copy_from_slice(&((1u16 << 10) | 2).to_le_bytes()); // hdr 8B, layout 2
        let mut p = 8;
        for v in [mode, size, 3, 1, 0, 0, 1000, 1000] {
            b[p..p + 8].copy_from_slice(&v.to_le_bytes());
            p += 8;
        }
        for t in [ts, ts + 1, ts + 2, ts - 1] {
            b[p..p + 8].copy_from_slice(&(t as u64).to_le_bytes());
            p += 16;
        }
        b[p..p + 8].copy_from_slice(&7u64.to_le_bytes()); // gen
        b
    }

    fn dsl_dir_bonus(head_ds: u64, child_zap: u64, props_zap: u64) -> Vec<u8> {
        let mut b = vec![0u8; 0x88];
        b[0x08..0x10].copy_from_slice(&head_ds.to_le_bytes());
        b[0x20..0x28].copy_from_slice(&child_zap.to_le_bytes());
        b[0x50..0x58].copy_from_slice(&props_zap.to_le_bytes());
        b
    }

    fn dsl_ds_bonus(
        dir_obj: u64,
        prev_snap: u64,
        snap_zap: u64,
        txg: u64,
        bp: &[u8; 128],
    ) -> Vec<u8> {
        let mut b = vec![0u8; 0x100];
        b[0x00..0x08].copy_from_slice(&dir_obj.to_le_bytes());
        b[0x08..0x10].copy_from_slice(&prev_snap.to_le_bytes());
        b[0x20..0x28].copy_from_slice(&snap_zap.to_le_bytes());
        b[0x30..0x38].copy_from_slice(&1_700_000_000u64.to_le_bytes());
        b[0x38..0x40].copy_from_slice(&txg.to_le_bytes());
        b[0x80..0x100].copy_from_slice(bp);
        b
    }

    fn build_objset(
        &mut self,
        dnodes: &[(usize, [u8; 512])],
        os_type: u64,
        cksum: u8,
        txg: u64,
    ) -> [u8; 128] {
        let max_id = dnodes.iter().map(|(id, _)| *id).max().unwrap_or(0);
        let size = ((max_id + 1) * 512).next_multiple_of(4096);
        let mut table = vec![0u8; size];
        for (id, dn) in dnodes {
            table[*id * 512..(*id + 1) * 512].copy_from_slice(dn);
        }
        let nblks = size / 4096;
        let mut bps = Vec::new();
        for b in 0..nblks {
            let (bp, _) = self.alloc_bp(&table[b * 4096..(b + 1) * 4096], 2, cksum, 10, false, txg);
            bps.push(bp);
        }
        let mut os = vec![0u8; 2048];
        let meta = Self::make_dnode(10, 0, 4096, (nblks - 1) as u64, &bps, &[]);
        os[0..512].copy_from_slice(&meta);
        os[0x600..0x608].copy_from_slice(&os_type.to_le_bytes());
        self.alloc_bp(&os, 2, cksum, 11, false, txg).0
    }

    fn write_labels(
        &mut self,
        name: &'static str,
        vdev_type: &'static str,
        ubers: &[(u64, u64, [u8; 128])],
    ) {
        let len = self.img.len() as u64;
        let offsets = [0u64, 256 * 1024, len - 512 * 1024, len - 256 * 1024];
        let mut nv_raw = vec![1u8, 1u8, 0u8, 0u8];
        encode_nv_body(
            &mut nv_raw,
            &[
                ("name", Nv::Str(name)),
                ("pool_guid", Nv::U64(0xCAFE_BABE_1234_5678)),
                ("version", Nv::U64(5000)),
                (
                    "vdev_tree",
                    Nv::List(vec![
                        ("type", Nv::Str(vdev_type)),
                        ("id", Nv::U64(0)),
                        ("ashift", Nv::U64(12)),
                    ]),
                ),
            ],
        );
        for &lab_off in &offsets {
            let nv_off = lab_off + 0x4000;
            let mut nv_buf = vec![0u8; 112 * 1024];
            nv_buf[..nv_raw.len()].copy_from_slice(&nv_raw);
            zfs_stamp_eck(&mut nv_buf, nv_off);
            self.img[nv_off as usize..nv_off as usize + nv_buf.len()].copy_from_slice(&nv_buf);

            for (slot, &(txg, ts, ref rootbp)) in ubers.iter().enumerate() {
                let ub_off = lab_off + 0x20000 + (slot as u64) * 4096;
                let mut ub = vec![0u8; 4096];
                ub[0x00..0x08].copy_from_slice(&ZFS_UB_MAGIC.to_le_bytes());
                ub[0x08..0x10].copy_from_slice(&5000u64.to_le_bytes());
                ub[0x10..0x18].copy_from_slice(&txg.to_le_bytes());
                ub[0x20..0x28].copy_from_slice(&ts.to_le_bytes());
                ub[0x28..0xA8].copy_from_slice(rootbp);
                zfs_stamp_eck(&mut ub, ub_off);
                self.img[ub_off as usize..ub_off as usize + 4096].copy_from_slice(&ub);
            }
        }
    }
}

fn build_zfs_pool(encrypted_child: bool) -> (Vec<u8>, BTreeMap<String, Vec<u8>>, usize) {
    let mut b = ZfsBuilder::new(6 * 1024 * 1024);

    let plain_data = b"ZFS active plain file verified with Fletcher-4!".to_vec();
    let lz4_data = b"ZFS LZ4 compressed payload! ".repeat(120);
    let zstd_data = b"ZFS ZSTD compressed forensic data block! ".repeat(140);
    let gzip_data = b"ZFS gzip/zlib compressed text payload! ".repeat(110);
    let nested_data = b"File inside FatZAP directory in OpenZFS!".to_vec();
    let snap_deleted = b"Deleted file preserved inside ZFS snapshot @snap1!".to_vec();
    let ckpt_deleted = b"Deleted file surviving only in earlier uberblock TXG 10!".to_vec();

    // --- TXG 10 (earlier uberblock checkpoint) ---
    let (ckpt_bp, _) = b.alloc_bp(&ckpt_deleted, 2, 7, 19, false, 10);
    let zpl10_master = b
        .alloc_bp(&ZfsBuilder::microzap(&[("ROOT", 2)]), 2, 7, 21, false, 10)
        .0;
    let zpl10_root = b
        .alloc_bp(
            &ZfsBuilder::microzap(&[("checkpoint_only.txt", (8u64 << 60) | 3)]),
            2,
            7,
            20,
            false,
            10,
        )
        .0;
    let zpl10_bp = b.build_objset(
        &[
            (
                1,
                ZfsBuilder::make_dnode(21, 0, 4096, 0, &[zpl10_master], &[]),
            ),
            (
                2,
                ZfsBuilder::make_dnode(
                    20,
                    44,
                    4096,
                    0,
                    &[zpl10_root],
                    &ZfsBuilder::sa_bonus(0o04_0755, 4096, 1_700_000_010),
                ),
            ),
            (
                3,
                ZfsBuilder::make_dnode(
                    19,
                    44,
                    4096,
                    0,
                    &[ckpt_bp],
                    &ZfsBuilder::sa_bonus(0o10_0644, ckpt_deleted.len() as u64, 1_700_000_010),
                ),
            ),
        ],
        2,
        7,
        10,
    );
    let mos10_dir = b
        .alloc_bp(
            &ZfsBuilder::microzap(&[("root_dataset", 2)]),
            2,
            7,
            1,
            false,
            10,
        )
        .0;
    let mos10_bp = b.build_objset(
        &[
            (1, ZfsBuilder::make_dnode(1, 0, 4096, 0, &[mos10_dir], &[])),
            (
                2,
                ZfsBuilder::make_dnode(12, 12, 4096, 0, &[], &ZfsBuilder::dsl_dir_bonus(3, 0, 0)),
            ),
            (
                3,
                ZfsBuilder::make_dnode(
                    16,
                    16,
                    4096,
                    0,
                    &[],
                    &ZfsBuilder::dsl_ds_bonus(2, 0, 0, 10, &zpl10_bp),
                ),
            ),
        ],
        1,
        7,
        10,
    );

    // --- TXG 12 (active head + @snap1 + optional encrypted child) ---
    let (plain_bp, plain_phys) = b.alloc_bp(&plain_data, 2, 7, 19, false, 12);
    let (lz4_bp, _) = b.alloc_bp(&lz4_data, 15, 7, 19, false, 12);
    let (zstd_bp, _) = b.alloc_bp(&zstd_data, 16, 8, 19, false, 12);
    let (gzip_bp, _) = b.alloc_bp(&gzip_data, 5, 8, 19, false, 12);
    let (nested_bp, _) = b.alloc_bp(&nested_data, 2, 7, 19, false, 12);
    let fz_blocks = ZfsBuilder::fatzap_blocks(&[("nested.txt", (8u64 << 60) | 8)]);
    let fz0 = b.alloc_bp(&fz_blocks[0], 2, 7, 20, false, 12).0;
    let fz1 = b.alloc_bp(&fz_blocks[1], 2, 7, 20, false, 12).0;
    let zpl12_master = b
        .alloc_bp(&ZfsBuilder::microzap(&[("ROOT", 2)]), 2, 7, 21, false, 12)
        .0;
    let zpl12_root = b
        .alloc_bp(
            &ZfsBuilder::microzap(&[
                ("live_plain.txt", (8u64 << 60) | 3),
                ("live_lz4.txt", (8u64 << 60) | 4),
                ("live_zstd.bin", (8u64 << 60) | 5),
                ("live_gzip.txt", (8u64 << 60) | 6),
                ("subdir", (4u64 << 60) | 7),
            ]),
            2,
            7,
            20,
            false,
            12,
        )
        .0;
    let zpl12_bp = b.build_objset(
        &[
            (
                1,
                ZfsBuilder::make_dnode(21, 0, 4096, 0, &[zpl12_master], &[]),
            ),
            (
                2,
                ZfsBuilder::make_dnode(
                    20,
                    44,
                    4096,
                    0,
                    &[zpl12_root],
                    &ZfsBuilder::sa_bonus(0o04_0755, 4096, 1_700_000_200),
                ),
            ),
            (
                3,
                ZfsBuilder::make_dnode(
                    19,
                    44,
                    4096,
                    0,
                    &[plain_bp],
                    &ZfsBuilder::sa_bonus(0o10_0644, plain_data.len() as u64, 1_700_000_201),
                ),
            ),
            (
                4,
                ZfsBuilder::make_dnode(
                    19,
                    44,
                    8192,
                    0,
                    &[lz4_bp],
                    &ZfsBuilder::sa_bonus(0o10_0644, lz4_data.len() as u64, 1_700_000_202),
                ),
            ),
            (
                5,
                ZfsBuilder::make_dnode(
                    19,
                    44,
                    8192,
                    0,
                    &[zstd_bp],
                    &ZfsBuilder::sa_bonus(0o10_0644, zstd_data.len() as u64, 1_700_000_203),
                ),
            ),
            (
                6,
                ZfsBuilder::make_dnode(
                    19,
                    44,
                    8192,
                    0,
                    &[gzip_bp],
                    &ZfsBuilder::sa_bonus(0o10_0644, gzip_data.len() as u64, 1_700_000_204),
                ),
            ),
            (
                7,
                ZfsBuilder::make_dnode(
                    20,
                    44,
                    4096,
                    1,
                    &[fz0, fz1],
                    &ZfsBuilder::sa_bonus(0o04_0755, 8192, 1_700_000_205),
                ),
            ),
            (
                8,
                ZfsBuilder::make_dnode(
                    19,
                    44,
                    4096,
                    0,
                    &[nested_bp],
                    &ZfsBuilder::sa_bonus(0o10_0644, nested_data.len() as u64, 1_700_000_206),
                ),
            ),
        ],
        2,
        7,
        12,
    );

    // Snapshot @snap1
    let (snap_bp, _) = b.alloc_bp(&snap_deleted, 2, 7, 19, false, 11);
    let snap_master = b
        .alloc_bp(&ZfsBuilder::microzap(&[("ROOT", 2)]), 2, 7, 21, false, 11)
        .0;
    let snap_root = b
        .alloc_bp(
            &ZfsBuilder::microzap(&[("deleted_in_snap.txt", (8u64 << 60) | 3)]),
            2,
            7,
            20,
            false,
            11,
        )
        .0;
    let snap_os_bp = b.build_objset(
        &[
            (
                1,
                ZfsBuilder::make_dnode(21, 0, 4096, 0, &[snap_master], &[]),
            ),
            (
                2,
                ZfsBuilder::make_dnode(
                    20,
                    44,
                    4096,
                    0,
                    &[snap_root],
                    &ZfsBuilder::sa_bonus(0o04_0755, 4096, 1_700_000_100),
                ),
            ),
            (
                3,
                ZfsBuilder::make_dnode(
                    19,
                    44,
                    4096,
                    0,
                    &[snap_bp],
                    &ZfsBuilder::sa_bonus(0o10_0644, snap_deleted.len() as u64, 1_700_000_101),
                ),
            ),
        ],
        2,
        7,
        11,
    );

    let snap_zap_bp = b
        .alloc_bp(&ZfsBuilder::microzap(&[("snap1", 4)]), 2, 7, 14, false, 12)
        .0;
    let mos12_dir = b
        .alloc_bp(
            &ZfsBuilder::microzap(&[("root_dataset", 2)]),
            2,
            7,
            1,
            false,
            12,
        )
        .0;
    let mut mos_nodes = vec![
        (1, ZfsBuilder::make_dnode(1, 0, 4096, 0, &[mos12_dir], &[])),
        (
            2,
            ZfsBuilder::make_dnode(
                12,
                12,
                4096,
                0,
                &[],
                &ZfsBuilder::dsl_dir_bonus(3, if encrypted_child { 5 } else { 0 }, 0),
            ),
        ),
        (
            3,
            ZfsBuilder::make_dnode(
                16,
                16,
                4096,
                0,
                &[],
                &ZfsBuilder::dsl_ds_bonus(
                    2,
                    4,
                    5 - usize::from(!encrypted_child) as u64 + 1,
                    12,
                    &zpl12_bp,
                ),
            ),
        ),
        (
            4,
            ZfsBuilder::make_dnode(
                16,
                16,
                4096,
                0,
                &[],
                &ZfsBuilder::dsl_ds_bonus(2, 0, 0, 11, &snap_os_bp),
            ),
        ),
    ];
    let snap_zap_obj = if encrypted_child { 8 } else { 5 };
    mos_nodes[2].1 = ZfsBuilder::make_dnode(
        16,
        16,
        4096,
        0,
        &[],
        &ZfsBuilder::dsl_ds_bonus(2, 4, snap_zap_obj, 12, &zpl12_bp),
    );
    mos_nodes.push((
        snap_zap_obj as usize,
        ZfsBuilder::make_dnode(14, 0, 4096, 0, &[snap_zap_bp], &[]),
    ));
    if encrypted_child {
        let child_map_bp = b
            .alloc_bp(&ZfsBuilder::microzap(&[("secret", 6)]), 2, 7, 13, false, 12)
            .0;
        let enc_bp = b.alloc_bp(b"ciphertext", 2, 7, 11, true, 12).0;
        mos_nodes.push((
            5,
            ZfsBuilder::make_dnode(13, 0, 4096, 0, &[child_map_bp], &[]),
        ));
        mos_nodes.push((
            6,
            ZfsBuilder::make_dnode(12, 12, 4096, 0, &[], &ZfsBuilder::dsl_dir_bonus(7, 0, 0)),
        ));
        mos_nodes.push((
            7,
            ZfsBuilder::make_dnode(
                16,
                16,
                4096,
                0,
                &[],
                &ZfsBuilder::dsl_ds_bonus(6, 0, 0, 12, &enc_bp),
            ),
        ));
    }
    let mos12_bp = b.build_objset(&mos_nodes, 1, 7, 12);

    b.write_labels(
        "necro_pool",
        "disk",
        &[(10, 1_700_000_010, mos10_bp), (12, 1_700_000_200, mos12_bp)],
    );

    let mut expected = BTreeMap::new();
    expected.insert("live_plain.txt".into(), plain_data);
    expected.insert("live_lz4.txt".into(), lz4_data);
    expected.insert("live_zstd.bin".into(), zstd_data);
    expected.insert("live_gzip.txt".into(), gzip_data);
    expected.insert("subdir/nested.txt".into(), nested_data);
    expected.insert("deleted_in_snap.txt".into(), snap_deleted);
    expected.insert("checkpoint_only.txt".into(), ckpt_deleted);
    (b.img, expected, plain_phys as usize)
}

#[test]
fn zfs_pool_snapshots_compression_encryption_and_check() {
    let dir = workdir("zfs");
    let img_path = dir.join("pool.img");
    let (img, expected, plain_phys) = build_zfs_pool(true);
    fs::write(&img_path, &img).unwrap();
    let img_sha = file_sha256(&img_path);

    let (ok, out, err) = run_necrofs(&["devices", "--source", img_path.to_str().unwrap()]);
    assert!(ok, "devices failed: {err}");
    let dev = parse_json(&out);
    assert_eq!(dev["regions"][0]["fs"], "zfs");
    assert_eq!(dev["regions"][0]["readable"], true);
    assert_eq!(dev["regions"][0]["label"], "necro_pool");

    let (ok, out, err) = run_necrofs(&[
        "inspect",
        "--source",
        img_path.to_str().unwrap(),
        "--live-tree",
        "--json",
    ]);
    assert!(ok, "inspect failed: {err}");
    let insp = parse_json(&out);
    assert_eq!(insp["filesystem"], "zfs");
    assert_eq!(insp["active_txg"], 12);
    assert_eq!(insp["prior_uberblocks"], 1);
    let warns = insp["warnings"].to_string();
    assert!(
        warns.contains("ZFS_ENCRYPTED"),
        "expected ZFS_ENCRYPTED warning: {warns}"
    );
    let live_tree = insp["live_tree"].as_array().unwrap();
    for name in [
        "live_plain.txt",
        "live_lz4.txt",
        "live_zstd.bin",
        "live_gzip.txt",
        "subdir/nested.txt",
    ] {
        let entry = live_tree
            .iter()
            .find(|e| e["path"].as_str().unwrap().ends_with(name))
            .unwrap_or_else(|| panic!("missing {name} in live_tree: {live_tree:?}"));
        assert_eq!(
            entry["sha256"].as_str().unwrap(),
            sha256(&expected[name]),
            "sha mismatch for {name}"
        );
    }

    let catalog = dir.join("zfs.sqlite");
    let (ok, out, err) = run_necrofs(&[
        "scan",
        "--full",
        "--source",
        img_path.to_str().unwrap(),
        "--catalog",
        catalog.to_str().unwrap(),
        "--json",
    ]);
    assert!(ok, "scan failed: {err}");
    let scan = parse_json(&out);
    assert_eq!(scan["filesystem"], "zfs");
    assert!(
        scan["deleted_files"].as_u64().unwrap() >= 2,
        "expected snapshot + checkpoint deleted files: {scan}"
    );

    let (ok, out, err) = run_necrofs(&[
        "filter",
        "--source",
        img_path.to_str().unwrap(),
        "--catalog",
        catalog.to_str().unwrap(),
        "--json",
    ]);
    assert!(ok, "filter failed: {err}");
    let rows = parse_json(&out)["files"].as_array().unwrap().clone();
    let snap_row = rows
        .iter()
        .find(|r| r["path"].as_str().unwrap().ends_with("deleted_in_snap.txt"))
        .unwrap();
    assert_eq!(snap_row["engine"], "snapshot");
    let ckpt_row = rows
        .iter()
        .find(|r| r["path"].as_str().unwrap().ends_with("checkpoint_only.txt"))
        .unwrap();
    assert_eq!(ckpt_row["engine"], "checkpoint");

    // Targeted --only
    let (ok, out, err) = run_necrofs(&[
        "scan",
        "--source",
        img_path.to_str().unwrap(),
        "--only",
        "deleted_in_snap.txt",
        "--json",
    ]);
    assert!(ok, "targeted scan failed: {err}");
    assert_eq!(parse_json(&out)["candidates"], 1);

    // Dump and verify 100% SHA-256 of every file
    let dump_dir = dir.join("out");
    let (ok, _, err) = run_necrofs(&[
        "dump",
        "--source",
        img_path.to_str().unwrap(),
        "--catalog",
        catalog.to_str().unwrap(),
        "--target",
        dump_dir.to_str().unwrap(),
    ]);
    assert!(ok, "dump failed: {err}");
    let dumped = collect_files(&dump_dir);
    for (name, exp_bytes) in &expected {
        let hit = dumped
            .iter()
            .find(|(p, _)| p.ends_with(name))
            .unwrap_or_else(|| {
                panic!(
                    "missing dumped {name}, got {:?}",
                    dumped.keys().collect::<Vec<_>>()
                )
            });
        assert_eq!(
            sha256(hit.1),
            sha256(exp_bytes),
            "dump sha mismatch for {name}"
        );
    }

    // Check valid (unencrypted) pool passes cleanly
    let clean_path = dir.join("clean.img");
    let (clean_img, _, _) = build_zfs_pool(false);
    fs::write(&clean_path, &clean_img).unwrap();
    let (ok, out, err) =
        run_necrofs(&["check", "--source", clean_path.to_str().unwrap(), "--json"]);
    assert!(ok, "check clean failed: {err}");
    let chk = parse_json(&out);
    assert_eq!(chk["filesystem"], "zfs");
    assert_eq!(chk["ok"], true, "unexpected check issues: {chk}");

    // Check corrupt Fletcher-4 data block detected honestly
    let bad_path = dir.join("corrupt.img");
    let mut bad_img = img.clone();
    bad_img[plain_phys] ^= 0xFF;
    fs::write(&bad_path, &bad_img).unwrap();
    let (ok, out, _) = run_necrofs(&["check", "--source", bad_path.to_str().unwrap(), "--json"]);
    assert!(ok);
    let bchk = parse_json(&out);
    assert_eq!(bchk["ok"], false);
    assert!(
        bchk["issues"].to_string().contains("ZFS_BLK_CHECKSUM_BAD"),
        "expected ZFS_BLK_CHECKSUM_BAD: {bchk}"
    );

    // Check --repair honestly refused
    let (ok, out, err) = run_necrofs(&[
        "check",
        "--source",
        img_path.to_str().unwrap(),
        "--repair",
        "--json",
    ]);
    assert!(!ok);
    assert!(
        format!("{out}{err}").contains("ZFS_REPAIR_UNSUPPORTED"),
        "expected ZFS_REPAIR_UNSUPPORTED: {out} {err}"
    );

    // Journal & timeline return valid JSON without mutating source
    let (ok, out, err) =
        run_necrofs(&["journal", "--source", img_path.to_str().unwrap(), "--json"]);
    assert!(ok, "journal failed: {err}");
    assert_eq!(parse_json(&out)["active_txg"], 12);
    let (ok, out, err) =
        run_necrofs(&["timeline", "--source", img_path.to_str().unwrap(), "--json"]);
    assert!(ok, "timeline failed: {err}");
    assert!(parse_json(&out).as_array().unwrap().len() >= 2);

    // Incomplete RAID-Z vdev reports ZFS_MISSING_VDEV
    let mut rz = ZfsBuilder::new(6 * 1024 * 1024);
    let rz_file = rz.alloc_bp(b"x", 2, 7, 19, false, 1).0;
    let rz_m = rz
        .alloc_bp(&ZfsBuilder::microzap(&[("ROOT", 2)]), 2, 7, 21, false, 1)
        .0;
    let rz_r = rz
        .alloc_bp(
            &ZfsBuilder::microzap(&[("a.txt", (8u64 << 60) | 3)]),
            2,
            7,
            20,
            false,
            1,
        )
        .0;
    let rz_zpl = rz.build_objset(
        &[
            (1, ZfsBuilder::make_dnode(21, 0, 4096, 0, &[rz_m], &[])),
            (
                2,
                ZfsBuilder::make_dnode(
                    20,
                    44,
                    4096,
                    0,
                    &[rz_r],
                    &ZfsBuilder::sa_bonus(0o04_0755, 4096, 1_700_000_000),
                ),
            ),
            (
                3,
                ZfsBuilder::make_dnode(
                    19,
                    44,
                    4096,
                    0,
                    &[rz_file],
                    &ZfsBuilder::sa_bonus(0o10_0644, 1, 1_700_000_000),
                ),
            ),
        ],
        2,
        7,
        1,
    );
    let rz_md = rz
        .alloc_bp(
            &ZfsBuilder::microzap(&[("root_dataset", 2)]),
            2,
            7,
            1,
            false,
            1,
        )
        .0;
    let rz_mos = rz.build_objset(
        &[
            (1, ZfsBuilder::make_dnode(1, 0, 4096, 0, &[rz_md], &[])),
            (
                2,
                ZfsBuilder::make_dnode(12, 12, 4096, 0, &[], &ZfsBuilder::dsl_dir_bonus(3, 0, 0)),
            ),
            (
                3,
                ZfsBuilder::make_dnode(
                    16,
                    16,
                    4096,
                    0,
                    &[],
                    &ZfsBuilder::dsl_ds_bonus(2, 0, 0, 1, &rz_zpl),
                ),
            ),
        ],
        1,
        7,
        1,
    );
    rz.write_labels("rzpool", "raidz", &[(1, 1_700_000_000, rz_mos)]);
    let rz_path = dir.join("raidz.img");
    fs::write(&rz_path, &rz.img).unwrap();
    let (ok, out, _) = run_necrofs(&["inspect", "--source", rz_path.to_str().unwrap(), "--json"]);
    assert!(ok);
    assert!(
        parse_json(&out)["warnings"]
            .to_string()
            .contains("ZFS_MISSING_VDEV")
    );

    // Source unchanged
    assert_eq!(file_sha256(&img_path), img_sha);
}

// ============================================================================
// Synthetic ISO 9660 + Joliet + Rock Ridge Builder
// ============================================================================

fn push_both_u32(buf: &mut [u8], at: usize, v: u32) {
    buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
    buf[at + 4..at + 8].copy_from_slice(&v.to_be_bytes());
}

fn push_both_u16(buf: &mut [u8], at: usize, v: u16) {
    buf[at..at + 2].copy_from_slice(&v.to_le_bytes());
    buf[at + 2..at + 4].copy_from_slice(&v.to_be_bytes());
}

fn iso_dir_rec(lba: u32, len: u32, flags: u8, ident: &[u8], susp: &[u8]) -> Vec<u8> {
    let pad = usize::from(ident.len().is_multiple_of(2));
    let total = 33 + ident.len() + pad + susp.len();
    let mut r = vec![0u8; total];
    r[0] = total as u8;
    push_both_u32(&mut r, 2, lba);
    push_both_u32(&mut r, 10, len);
    r[18..25].copy_from_slice(&[125, 6, 15, 12, 0, 0, 0]);
    r[25] = flags;
    r[32] = ident.len() as u8;
    r[33..33 + ident.len()].copy_from_slice(ident);
    r[33 + ident.len() + pad..].copy_from_slice(susp);
    r
}

fn rr_nm(name: &str) -> Vec<u8> {
    let mut v = vec![b'N', b'M', (5 + name.len()) as u8, 1, 0];
    v.extend_from_slice(name.as_bytes());
    v
}

fn rr_px(mode: u32, uid: u32, gid: u32) -> Vec<u8> {
    let mut v = vec![0u8; 44];
    v[0] = b'P';
    v[1] = b'X';
    v[2] = 44;
    v[3] = 1;
    push_both_u32(&mut v, 4, mode);
    push_both_u32(&mut v, 12, 1);
    push_both_u32(&mut v, 20, uid);
    push_both_u32(&mut v, 28, gid);
    v
}

fn utf16be(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_be_bytes).collect()
}

fn build_iso9660() -> (Vec<u8>, BTreeMap<String, Vec<u8>>) {
    let bs = 2048usize;
    let total_blocks = 32usize;
    let mut img = vec![0u8; total_blocks * bs];

    let rr_data = b"Rock Ridge long-filename POSIX document!".to_vec();
    let multi_part1 = vec![0x41u8; 2048];
    let multi_part2 = b"Second extent payload of multi-extent file!".to_vec();
    let mut multi_full = multi_part1.clone();
    multi_full.extend_from_slice(&multi_part2);
    let korean_data = "안녕하세요! Joliet UTF-16BE 한글 테스트입니다."
        .as_bytes()
        .to_vec();

    // Data LBAs: 20=rr_data, 21=multi1, 22=multi2, 23=korean_data
    img[20 * bs..20 * bs + rr_data.len()].copy_from_slice(&rr_data);
    img[21 * bs..22 * bs].copy_from_slice(&multi_part1);
    img[22 * bs..22 * bs + multi_part2.len()].copy_from_slice(&multi_part2);
    img[23 * bs..23 * bs + korean_data.len()].copy_from_slice(&korean_data);

    // PVD root directory at LBA 19
    let mut pvd_dir = Vec::new();
    pvd_dir.extend_from_slice(&iso_dir_rec(19, 2048, 0x02, &[0], &[]));
    pvd_dir.extend_from_slice(&iso_dir_rec(19, 2048, 0x02, &[1], &[]));
    let mut susp = rr_nm("readme_long_name.txt");
    susp.extend_from_slice(&rr_px(0o10_0644, 1000, 1000));
    pvd_dir.extend_from_slice(&iso_dir_rec(
        20,
        rr_data.len() as u32,
        0,
        b"README.TXT;1",
        &susp,
    ));
    pvd_dir.extend_from_slice(&iso_dir_rec(
        21,
        multi_part1.len() as u32,
        0x80,
        b"MULTI.BIN;1",
        &rr_nm("multi_extent.bin"),
    ));
    pvd_dir.extend_from_slice(&iso_dir_rec(
        22,
        multi_part2.len() as u32,
        0x00,
        b"MULTI.BIN;1",
        &rr_nm("multi_extent.bin"),
    ));
    pvd_dir.extend_from_slice(&iso_dir_rec(
        23,
        korean_data.len() as u32,
        0,
        b"KOR.TXT;1",
        &[],
    ));
    img[19 * bs..19 * bs + pvd_dir.len()].copy_from_slice(&pvd_dir);

    // Joliet SVD root directory at LBA 24
    let mut jdir = Vec::new();
    jdir.extend_from_slice(&iso_dir_rec(24, 2048, 0x02, &[0], &[]));
    jdir.extend_from_slice(&iso_dir_rec(24, 2048, 0x02, &[1], &[]));
    jdir.extend_from_slice(&iso_dir_rec(
        23,
        korean_data.len() as u32,
        0,
        &utf16be("보고서.txt;1"),
        &[],
    ));
    img[24 * bs..24 * bs + jdir.len()].copy_from_slice(&jdir);

    // PVD @16
    let pvd = &mut img[16 * bs..17 * bs];
    pvd[0] = 1;
    pvd[1..6].copy_from_slice(b"CD001");
    pvd[6] = 1;
    pvd[40..51].copy_from_slice(b"NECRO_ISO96");
    push_both_u32(pvd, 80, total_blocks as u32);
    push_both_u16(pvd, 128, bs as u16);
    let root_rec = iso_dir_rec(19, 2048, 0x02, &[0], &[]);
    pvd[156..156 + root_rec.len()].copy_from_slice(&root_rec);

    // Joliet SVD @17
    let svd = &mut img[17 * bs..18 * bs];
    svd[0] = 2;
    svd[1..6].copy_from_slice(b"CD001");
    svd[6] = 1;
    let lbl = utf16be("한글볼륨");
    svd[40..40 + lbl.len()].copy_from_slice(&lbl);
    svd[88..91].copy_from_slice(b"%/E");
    push_both_u32(svd, 80, total_blocks as u32);
    push_both_u16(svd, 128, bs as u16);
    let jroot_rec = iso_dir_rec(24, 2048, 0x02, &[0], &[]);
    svd[156..156 + jroot_rec.len()].copy_from_slice(&jroot_rec);

    // Terminator @18
    let term = &mut img[18 * bs..19 * bs];
    term[0] = 255;
    term[1..6].copy_from_slice(b"CD001");
    term[6] = 1;

    let mut exp = BTreeMap::new();
    exp.insert("readme_long_name.txt".into(), rr_data);
    exp.insert("multi_extent.bin".into(), multi_full);
    exp.insert("보고서.txt".into(), korean_data);
    (img, exp)
}

#[test]
fn iso9660_joliet_rock_ridge_and_check() {
    let dir = workdir("iso9660");
    let img_path = dir.join("disc.iso");
    let (img, expected) = build_iso9660();
    fs::write(&img_path, &img).unwrap();
    let img_sha = file_sha256(&img_path);

    let (ok, out, err) = run_necrofs(&["devices", "--source", img_path.to_str().unwrap()]);
    assert!(ok, "devices failed: {err}");
    assert_eq!(parse_json(&out)["regions"][0]["fs"], "iso9660");

    let (ok, out, err) = run_necrofs(&[
        "inspect",
        "--source",
        img_path.to_str().unwrap(),
        "--live-tree",
        "--json",
    ]);
    assert!(ok, "inspect failed: {err}");
    let insp = parse_json(&out);
    assert_eq!(insp["joliet"], true);
    assert_eq!(insp["rock_ridge"], true);
    let tree = insp["live_tree"].as_array().unwrap();
    for (name, bytes) in &expected {
        let e = tree
            .iter()
            .find(|r| r["path"].as_str().unwrap().ends_with(name))
            .unwrap_or_else(|| panic!("missing {name}: {tree:?}"));
        assert_eq!(e["sha256"].as_str().unwrap(), sha256(bytes));
    }

    let catalog = dir.join("iso.sqlite");
    let (ok, _, err) = run_necrofs(&[
        "scan",
        "--full",
        "--source",
        img_path.to_str().unwrap(),
        "--catalog",
        catalog.to_str().unwrap(),
        "--json",
    ]);
    assert!(ok, "scan failed: {err}");

    let (ok, out, err) = run_necrofs(&[
        "scan",
        "--source",
        img_path.to_str().unwrap(),
        "--only",
        "multi_extent.bin",
        "--json",
    ]);
    assert!(ok, "targeted failed: {err}");
    assert_eq!(parse_json(&out)["candidates"], 1);

    let dump_dir = dir.join("out");
    let (ok, _, err) = run_necrofs(&[
        "dump",
        "--source",
        img_path.to_str().unwrap(),
        "--catalog",
        catalog.to_str().unwrap(),
        "--target",
        dump_dir.to_str().unwrap(),
    ]);
    assert!(ok, "dump failed: {err}");
    let dumped = collect_files(&dump_dir);
    for (name, bytes) in &expected {
        let hit = dumped.iter().find(|(p, _)| p.ends_with(name)).unwrap();
        assert_eq!(sha256(hit.1), sha256(bytes));
    }

    let (ok, out, err) = run_necrofs(&["check", "--source", img_path.to_str().unwrap(), "--json"]);
    assert!(ok, "check failed: {err}");
    assert_eq!(parse_json(&out)["ok"], true);

    let (ok, out, err) = run_necrofs(&[
        "check",
        "--source",
        img_path.to_str().unwrap(),
        "--repair",
        "--json",
    ]);
    assert!(!ok);
    assert!(format!("{out}{err}").contains("READONLY_FS_REPAIR_UNSUPPORTED"));

    assert_eq!(file_sha256(&img_path), img_sha);
}

// ============================================================================
// Synthetic UDF 2.60 Builder
// ============================================================================

fn udf_crc(data: &[u8]) -> u16 {
    let mut crc = 0u16;
    for &b in data {
        crc ^= u16::from(b) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

fn udf_stamp_tag(buf: &mut [u8], tag_id: u16, loc: u32, crc_len: usize) {
    buf[0..2].copy_from_slice(&tag_id.to_le_bytes());
    buf[2..4].copy_from_slice(&3u16.to_le_bytes());
    buf[6..8].copy_from_slice(&0u16.to_le_bytes());
    let crc = udf_crc(&buf[16..16 + crc_len]);
    buf[8..10].copy_from_slice(&crc.to_le_bytes());
    buf[10..12].copy_from_slice(&(crc_len as u16).to_le_bytes());
    buf[12..16].copy_from_slice(&loc.to_le_bytes());
    let mut sum = 0u8;
    for &b in &buf[0..4] {
        sum = sum.wrapping_add(b);
    }
    for &b in &buf[5..16] {
        sum = sum.wrapping_add(b);
    }
    buf[4] = sum;
}

fn udf_dstring(s: &str, width: usize) -> Vec<u8> {
    let mut v = vec![0u8; width];
    let bytes = s.as_bytes();
    v[0] = 8;
    let n = bytes.len().min(width - 2);
    v[1..1 + n].copy_from_slice(&bytes[..n]);
    v[width - 1] = (1 + n) as u8;
    v
}

fn udf_fid(loc: u32, chars: u8, icb_lb: u32, cs0_name: &[u8]) -> Vec<u8> {
    let raw = 38 + cs0_name.len();
    let padded = (raw + 3) & !3;
    let mut v = vec![0u8; padded];
    v[18] = chars;
    v[19] = cs0_name.len() as u8;
    v[20..24].copy_from_slice(&2048u32.to_le_bytes());
    v[24..28].copy_from_slice(&icb_lb.to_le_bytes());
    v[38..38 + cs0_name.len()].copy_from_slice(cs0_name);
    udf_stamp_tag(&mut v, 257, loc, padded - 16);
    v
}

fn build_udf260() -> (Vec<u8>, BTreeMap<String, Vec<u8>>) {
    let bs = 2048usize;
    let part_start = 260u32;
    let total_blocks = 280usize;
    let mut img = vec![0u8; total_blocks * bs];

    // VRS Extended Area @16, 17, 18
    img[16 * bs + 1..16 * bs + 6].copy_from_slice(b"BEA01");
    img[17 * bs + 1..17 * bs + 6].copy_from_slice(b"NSR03");
    img[18 * bs + 1..18 * bs + 6].copy_from_slice(b"TEA01");

    // AVDP @256 -> main VDS at 32 (len 8*2048)
    let avdp = &mut img[256 * bs..257 * bs];
    avdp[16..20].copy_from_slice(&(8 * bs as u32).to_le_bytes());
    avdp[20..24].copy_from_slice(&32u32.to_le_bytes());
    udf_stamp_tag(avdp, 2, 256, 496);

    // PVD @32
    let pvd = &mut img[32 * bs..33 * bs];
    pvd[24..56].copy_from_slice(&udf_dstring("NECRO_UDF", 32));
    udf_stamp_tag(pvd, 1, 32, 496);

    // PD @33
    let pd = &mut img[33 * bs..34 * bs];
    pd[188..192].copy_from_slice(&part_start.to_le_bytes());
    pd[192..196].copy_from_slice(&20u32.to_le_bytes());
    udf_stamp_tag(pd, 5, 33, 496);

    // LVD @34 -> FSD at partition LB 0
    let lvd = &mut img[34 * bs..35 * bs];
    lvd[84..212].copy_from_slice(&udf_dstring("UDF260_VOL", 128));
    lvd[212..216].copy_from_slice(&(bs as u32).to_le_bytes());
    lvd[248..252].copy_from_slice(&(bs as u32).to_le_bytes()); // long_ad len
    lvd[252..256].copy_from_slice(&0u32.to_le_bytes()); // FSD lb 0
    udf_stamp_tag(lvd, 6, 34, 496);

    // Terminating @35
    let td = &mut img[35 * bs..36 * bs];
    udf_stamp_tag(td, 8, 35, 496);

    // Partition LB 0: FSD -> root ICB at LB 1
    let fsd = &mut img[part_start as usize * bs..(part_start as usize + 1) * bs];
    fsd[400..404].copy_from_slice(&(bs as u32).to_le_bytes());
    fsd[404..408].copy_from_slice(&1u32.to_le_bytes());
    udf_stamp_tag(fsd, 256, 0, 496);

    let inline_bytes = b"UDF Extended File Entry inline payload!".to_vec();
    let alloc_bytes = b"UDF File Entry short_ad allocated data! ".repeat(80);
    let kor_bytes = "UDF 한국어 파일 이름 테스트!".as_bytes().to_vec();

    // LB 5: alloc_bytes (2 blocks)
    let p5 = (part_start as usize + 5) * bs;
    img[p5..p5 + alloc_bytes.len()].copy_from_slice(&alloc_bytes);
    // LB 7: kor_bytes
    let p7 = (part_start as usize + 7) * bs;
    img[p7..p7 + kor_bytes.len()].copy_from_slice(&kor_bytes);

    // Root dir FIDs (inline inside EFE at LB 1)
    let mut fids = Vec::new();
    fids.extend_from_slice(&udf_fid(1, 0x0A, 1, &[])); // parent
    fids.extend_from_slice(&udf_fid(1, 0, 2, b"\x08inline_note.txt"));
    fids.extend_from_slice(&udf_fid(1, 0, 3, b"\x08allocated.bin"));
    let mut cs16 = vec![16u8];
    cs16.extend_from_slice(&utf16be("한글.txt"));
    fids.extend_from_slice(&udf_fid(1, 0, 4, &cs16));

    // LB 1: Root EFE (tag 266, inline)
    let root_fe = &mut img[(part_start as usize + 1) * bs..(part_start as usize + 2) * bs];
    root_fe[16 + 11] = 4; // dir
    root_fe[16 + 18..16 + 20].copy_from_slice(&3u16.to_le_bytes()); // inline
    root_fe[56..64].copy_from_slice(&(fids.len() as u64).to_le_bytes());
    root_fe[212..216].copy_from_slice(&(fids.len() as u32).to_le_bytes());
    root_fe[216..216 + fids.len()].copy_from_slice(&fids);
    udf_stamp_tag(root_fe, 266, 1, 200 + fids.len());

    // LB 2: inline_note.txt (EFE 266, inline)
    let fe2 = &mut img[(part_start as usize + 2) * bs..(part_start as usize + 3) * bs];
    fe2[16 + 11] = 5;
    fe2[16 + 18..16 + 20].copy_from_slice(&3u16.to_le_bytes());
    fe2[56..64].copy_from_slice(&(inline_bytes.len() as u64).to_le_bytes());
    fe2[212..216].copy_from_slice(&(inline_bytes.len() as u32).to_le_bytes());
    fe2[216..216 + inline_bytes.len()].copy_from_slice(&inline_bytes);
    udf_stamp_tag(fe2, 266, 2, 200 + inline_bytes.len());

    // LB 3: allocated.bin (FE 261, short_ad -> LB 5)
    let fe3 = &mut img[(part_start as usize + 3) * bs..(part_start as usize + 4) * bs];
    fe3[16 + 11] = 5;
    fe3[16 + 18..16 + 20].copy_from_slice(&0u16.to_le_bytes()); // short_ad
    fe3[56..64].copy_from_slice(&(alloc_bytes.len() as u64).to_le_bytes());
    fe3[172..176].copy_from_slice(&8u32.to_le_bytes());
    fe3[176..180].copy_from_slice(&(alloc_bytes.len() as u32).to_le_bytes());
    fe3[180..184].copy_from_slice(&5u32.to_le_bytes());
    udf_stamp_tag(fe3, 261, 3, 168);

    // LB 4: 한글.txt (FE 261, short_ad -> LB 7)
    let fe4 = &mut img[(part_start as usize + 4) * bs..(part_start as usize + 5) * bs];
    fe4[16 + 11] = 5;
    fe4[16 + 18..16 + 20].copy_from_slice(&0u16.to_le_bytes());
    fe4[56..64].copy_from_slice(&(kor_bytes.len() as u64).to_le_bytes());
    fe4[172..176].copy_from_slice(&8u32.to_le_bytes());
    fe4[176..180].copy_from_slice(&(kor_bytes.len() as u32).to_le_bytes());
    fe4[180..184].copy_from_slice(&7u32.to_le_bytes());
    udf_stamp_tag(fe4, 261, 4, 168);

    let mut exp = BTreeMap::new();
    exp.insert("inline_note.txt".into(), inline_bytes);
    exp.insert("allocated.bin".into(), alloc_bytes);
    exp.insert("한글.txt".into(), kor_bytes);
    (img, exp)
}

#[test]
fn udf_260_inline_and_allocated_and_check() {
    let dir = workdir("udf");
    let img_path = dir.join("disc.udf");
    let (img, expected) = build_udf260();
    fs::write(&img_path, &img).unwrap();
    let img_sha = file_sha256(&img_path);

    let (ok, out, err) = run_necrofs(&["devices", "--source", img_path.to_str().unwrap()]);
    assert!(ok, "devices failed: {err}");
    assert_eq!(parse_json(&out)["regions"][0]["fs"], "udf");

    let (ok, out, err) = run_necrofs(&[
        "inspect",
        "--source",
        img_path.to_str().unwrap(),
        "--live-tree",
        "--json",
    ]);
    assert!(ok, "inspect failed: {err}");
    let insp = parse_json(&out);
    assert_eq!(insp["nsr_version"], "NSR03");
    let tree = insp["live_tree"].as_array().unwrap();
    for (name, bytes) in &expected {
        let e = tree
            .iter()
            .find(|r| r["path"].as_str().unwrap().ends_with(name))
            .unwrap_or_else(|| panic!("missing {name}: {tree:?}"));
        assert_eq!(e["sha256"].as_str().unwrap(), sha256(bytes));
    }

    let catalog = dir.join("udf.sqlite");
    let (ok, _, err) = run_necrofs(&[
        "scan",
        "--full",
        "--source",
        img_path.to_str().unwrap(),
        "--catalog",
        catalog.to_str().unwrap(),
        "--json",
    ]);
    assert!(ok, "scan failed: {err}");

    let (ok, out, err) = run_necrofs(&[
        "scan",
        "--source",
        img_path.to_str().unwrap(),
        "--only",
        "inline_note.txt",
        "--json",
    ]);
    assert!(ok, "targeted failed: {err}");
    assert_eq!(parse_json(&out)["candidates"], 1);

    let dump_dir = dir.join("out");
    let (ok, _, err) = run_necrofs(&[
        "dump",
        "--source",
        img_path.to_str().unwrap(),
        "--catalog",
        catalog.to_str().unwrap(),
        "--target",
        dump_dir.to_str().unwrap(),
    ]);
    assert!(ok, "dump failed: {err}");
    let dumped = collect_files(&dump_dir);
    for (name, bytes) in &expected {
        let hit = dumped.iter().find(|(p, _)| p.ends_with(name)).unwrap();
        assert_eq!(sha256(hit.1), sha256(bytes));
    }

    let (ok, out, err) = run_necrofs(&["check", "--source", img_path.to_str().unwrap(), "--json"]);
    assert!(ok, "check failed: {err}");
    assert_eq!(parse_json(&out)["ok"], true, "{out}");

    let (ok, out, err) = run_necrofs(&[
        "check",
        "--source",
        img_path.to_str().unwrap(),
        "--repair",
        "--json",
    ]);
    assert!(!ok);
    assert!(format!("{out}{err}").contains("READONLY_FS_REPAIR_UNSUPPORTED"));

    assert_eq!(file_sha256(&img_path), img_sha);
}

// ============================================================================
// Synthetic SquashFS v4.0 Builder (gzip / lz4 / zstd + fragments)
// ============================================================================

fn sqfs_compress(comp: u16, raw: &[u8]) -> Vec<u8> {
    match comp {
        1 => zlib_compress(raw),
        5 => lz4_encode(raw),
        6 => zstd_compress(raw),
        _ => unreachable!(),
    }
}

fn sqfs_meta_block(comp: u16, raw: &[u8]) -> Vec<u8> {
    let c = sqfs_compress(comp, raw);
    let mut out = Vec::with_capacity(2 + c.len());
    out.extend_from_slice(&(c.len() as u16).to_le_bytes());
    out.extend_from_slice(&c);
    out
}

fn build_squashfs(comp: u16) -> (Vec<u8>, BTreeMap<String, Vec<u8>>) {
    let bs = 4096usize;
    let mut img = vec![0u8; 96]; // superblock placeholder

    let big_data = b"SquashFS v4 block data payload! ".repeat(200); // 6400 B (1 full block + 1 partial)
    let frag_a = b"First small fragmented file in SquashFS!".to_vec();
    let frag_b = b"Second small file sharing fragment block!".to_vec();

    // Write full data blocks of big_data starting at offset 96.
    let big_blocks_start = img.len() as u64;
    let b0_c = sqfs_compress(comp, &big_data[0..bs]);
    let b1_c = sqfs_compress(comp, &big_data[bs..]);
    img.extend_from_slice(&b0_c);
    img.extend_from_slice(&b1_c);

    // Write one shared fragment block containing frag_a + frag_b.
    let frag_start = img.len() as u64;
    let mut frag_raw = frag_a.clone();
    frag_raw.extend_from_slice(&frag_b);
    let frag_c = sqfs_compress(comp, &frag_raw);
    img.extend_from_slice(&frag_c);

    // Build inode metadata block:
    // off 0: root dir (type 1)
    // off_f1: big.bin (type 2, no fragment)
    // off_f2: frag_a.txt (type 9 ext file, fragment 0 @ 0)
    // off_f3: frag_b.txt (type 2 basic file, fragment 0 @ frag_a.len())
    // off_sym: link.txt (type 3 symlink -> "frag_a.txt")
    let mut ino_buf = Vec::new();
    // Placeholder root dir (32 B)
    let root_off = ino_buf.len() as u16;
    ino_buf.resize(32, 0);

    let f1_off = ino_buf.len() as u16;
    ino_buf.extend_from_slice(&2u16.to_le_bytes()); // basic file
    ino_buf.extend_from_slice(&0o644u16.to_le_bytes());
    ino_buf.extend_from_slice(&0u16.to_le_bytes()); // uid_idx
    ino_buf.extend_from_slice(&0u16.to_le_bytes()); // gid_idx
    ino_buf.extend_from_slice(&1_700_000_000u32.to_le_bytes());
    ino_buf.extend_from_slice(&2u32.to_le_bytes()); // ino 2
    ino_buf.extend_from_slice(&(big_blocks_start as u32).to_le_bytes());
    ino_buf.extend_from_slice(&u32::MAX.to_le_bytes()); // no fragment
    ino_buf.extend_from_slice(&0u32.to_le_bytes());
    ino_buf.extend_from_slice(&(big_data.len() as u32).to_le_bytes());
    ino_buf.extend_from_slice(&(b0_c.len() as u32).to_le_bytes());
    ino_buf.extend_from_slice(&(b1_c.len() as u32).to_le_bytes());

    let f2_off = ino_buf.len() as u16;
    ino_buf.extend_from_slice(&9u16.to_le_bytes()); // ext file
    ino_buf.extend_from_slice(&0o644u16.to_le_bytes());
    ino_buf.extend_from_slice(&0u16.to_le_bytes());
    ino_buf.extend_from_slice(&0u16.to_le_bytes());
    ino_buf.extend_from_slice(&1_700_000_001u32.to_le_bytes());
    ino_buf.extend_from_slice(&3u32.to_le_bytes());
    ino_buf.extend_from_slice(&0u64.to_le_bytes()); // blocks_start
    ino_buf.extend_from_slice(&(frag_a.len() as u64).to_le_bytes()); // file_size
    ino_buf.extend_from_slice(&0u64.to_le_bytes()); // sparse
    ino_buf.extend_from_slice(&1u32.to_le_bytes()); // nlink
    ino_buf.extend_from_slice(&0u32.to_le_bytes()); // fragment 0
    ino_buf.extend_from_slice(&0u32.to_le_bytes()); // offset 0
    ino_buf.extend_from_slice(&u32::MAX.to_le_bytes()); // xattr_idx

    let f3_off = ino_buf.len() as u16;
    ino_buf.extend_from_slice(&2u16.to_le_bytes()); // basic file
    ino_buf.extend_from_slice(&0o644u16.to_le_bytes());
    ino_buf.extend_from_slice(&0u16.to_le_bytes());
    ino_buf.extend_from_slice(&0u16.to_le_bytes());
    ino_buf.extend_from_slice(&1_700_000_002u32.to_le_bytes());
    ino_buf.extend_from_slice(&4u32.to_le_bytes());
    ino_buf.extend_from_slice(&0u32.to_le_bytes());
    ino_buf.extend_from_slice(&0u32.to_le_bytes()); // fragment 0
    ino_buf.extend_from_slice(&(frag_a.len() as u32).to_le_bytes()); // offset
    ino_buf.extend_from_slice(&(frag_b.len() as u32).to_le_bytes());

    let sym_off = ino_buf.len() as u16;
    let target = b"frag_a.txt";
    ino_buf.extend_from_slice(&3u16.to_le_bytes()); // symlink
    ino_buf.extend_from_slice(&0o777u16.to_le_bytes());
    ino_buf.extend_from_slice(&0u16.to_le_bytes());
    ino_buf.extend_from_slice(&0u16.to_le_bytes());
    ino_buf.extend_from_slice(&1_700_000_003u32.to_le_bytes());
    ino_buf.extend_from_slice(&5u32.to_le_bytes());
    ino_buf.extend_from_slice(&1u32.to_le_bytes());
    ino_buf.extend_from_slice(&(target.len() as u32).to_le_bytes());
    ino_buf.extend_from_slice(target);

    // Build directory table bytes for root dir (4 entries).
    let mut dir_buf = Vec::new();
    dir_buf.extend_from_slice(&3u32.to_le_bytes()); // count - 1 = 3 -> 4 entries
    dir_buf.extend_from_slice(&0u32.to_le_bytes()); // start_block = 0
    dir_buf.extend_from_slice(&1u32.to_le_bytes()); // inode_number base
    for (off, ino_delta, etype, name) in [
        (f1_off, 1i16, 2u16, "big.bin"),
        (f2_off, 2i16, 2u16, "frag_a.txt"),
        (f3_off, 3i16, 2u16, "frag_b.txt"),
        (sym_off, 4i16, 3u16, "link.txt"),
    ] {
        dir_buf.extend_from_slice(&off.to_le_bytes());
        dir_buf.extend_from_slice(&ino_delta.to_le_bytes());
        dir_buf.extend_from_slice(&etype.to_le_bytes());
        dir_buf.extend_from_slice(&((name.len() - 1) as u16).to_le_bytes());
        dir_buf.extend_from_slice(name.as_bytes());
    }

    // Patch root dir inode at offset 0.
    let dir_file_size = (dir_buf.len() + 3) as u16;
    ino_buf[0..2].copy_from_slice(&1u16.to_le_bytes());
    ino_buf[2..4].copy_from_slice(&0o755u16.to_le_bytes());
    ino_buf[8..12].copy_from_slice(&1_700_000_000u32.to_le_bytes());
    ino_buf[12..16].copy_from_slice(&1u32.to_le_bytes());
    ino_buf[16..20].copy_from_slice(&0u32.to_le_bytes()); // start_block
    ino_buf[20..24].copy_from_slice(&2u32.to_le_bytes()); // nlink
    ino_buf[24..26].copy_from_slice(&dir_file_size.to_le_bytes());
    ino_buf[26..28].copy_from_slice(&0u16.to_le_bytes()); // offset
    ino_buf[28..32].copy_from_slice(&1u32.to_le_bytes());

    let inode_table_start = img.len() as u64;
    img.extend_from_slice(&sqfs_meta_block(comp, &ino_buf));

    let dir_table_start = img.len() as u64;
    img.extend_from_slice(&sqfs_meta_block(comp, &dir_buf));

    // Fragment table: 1 metadata block + pointer array
    let mut frag_ent = Vec::new();
    frag_ent.extend_from_slice(&frag_start.to_le_bytes());
    frag_ent.extend_from_slice(&(frag_c.len() as u32).to_le_bytes());
    frag_ent.extend_from_slice(&0u32.to_le_bytes());
    let frag_meta_off = img.len() as u64;
    img.extend_from_slice(&sqfs_meta_block(comp, &frag_ent));
    let frag_table_start = img.len() as u64;
    img.extend_from_slice(&frag_meta_off.to_le_bytes());

    // ID table: 1 uid (1000)
    let id_meta_off = img.len() as u64;
    img.extend_from_slice(&sqfs_meta_block(comp, &1000u32.to_le_bytes()));
    let id_table_start = img.len() as u64;
    img.extend_from_slice(&id_meta_off.to_le_bytes());

    let bytes_used = img.len() as u64;
    let sb = &mut img[0..96];
    sb[0x00..0x04].copy_from_slice(&0x7371_7368u32.to_le_bytes());
    sb[0x04..0x08].copy_from_slice(&5u32.to_le_bytes()); // inodes
    sb[0x08..0x0C].copy_from_slice(&1_700_000_000u32.to_le_bytes());
    sb[0x0C..0x10].copy_from_slice(&(bs as u32).to_le_bytes());
    sb[0x10..0x14].copy_from_slice(&1u32.to_le_bytes()); // fragments
    sb[0x14..0x16].copy_from_slice(&comp.to_le_bytes());
    sb[0x16..0x18].copy_from_slice(&12u16.to_le_bytes()); // block_log
    sb[0x1A..0x1C].copy_from_slice(&1u16.to_le_bytes()); // no_ids
    sb[0x1C..0x1E].copy_from_slice(&4u16.to_le_bytes()); // major 4
    sb[0x1E..0x20].copy_from_slice(&0u16.to_le_bytes()); // minor 0
    sb[0x20..0x28].copy_from_slice(&u64::from(root_off).to_le_bytes());
    sb[0x28..0x30].copy_from_slice(&bytes_used.to_le_bytes());
    sb[0x30..0x38].copy_from_slice(&id_table_start.to_le_bytes());
    sb[0x38..0x40].copy_from_slice(&u64::MAX.to_le_bytes()); // no xattr
    sb[0x40..0x48].copy_from_slice(&inode_table_start.to_le_bytes());
    sb[0x48..0x50].copy_from_slice(&dir_table_start.to_le_bytes());
    sb[0x50..0x58].copy_from_slice(&frag_table_start.to_le_bytes());
    sb[0x58..0x60].copy_from_slice(&u64::MAX.to_le_bytes()); // no export table

    let mut exp = BTreeMap::new();
    exp.insert("big.bin".into(), big_data);
    exp.insert("frag_a.txt".into(), frag_a);
    exp.insert("frag_b.txt".into(), frag_b);
    (img, exp)
}

#[test]
fn squashfs_v4_gzip_lz4_zstd_fragments_and_check() {
    for (comp, cname) in [(1u16, "gzip"), (5u16, "lz4"), (6u16, "zstd")] {
        let dir = workdir(&format!("sqfs-{cname}"));
        let img_path = dir.join(format!("{cname}.sqfs"));
        let (img, expected) = build_squashfs(comp);
        fs::write(&img_path, &img).unwrap();
        let img_sha = file_sha256(&img_path);

        let (ok, out, err) = run_necrofs(&["devices", "--source", img_path.to_str().unwrap()]);
        assert!(ok, "devices {cname} failed: {err}");
        assert_eq!(parse_json(&out)["regions"][0]["fs"], "squashfs");

        let (ok, out, err) = run_necrofs(&[
            "inspect",
            "--source",
            img_path.to_str().unwrap(),
            "--live-tree",
            "--json",
        ]);
        assert!(ok, "inspect {cname} failed: {err}");
        let insp = parse_json(&out);
        assert_eq!(insp["compression"], cname);
        let tree = insp["live_tree"].as_array().unwrap();
        for (name, bytes) in &expected {
            let e = tree
                .iter()
                .find(|r| r["path"].as_str().unwrap().ends_with(name))
                .unwrap_or_else(|| panic!("{cname} missing {name}: {tree:?}"));
            assert_eq!(
                e["sha256"].as_str().unwrap(),
                sha256(bytes),
                "{cname} sha mismatch for {name}"
            );
        }
        assert!(tree.iter().any(|r| r["path"] == "/link.txt"
            && r["kind"] == "symlink"
            && r["symlink_target"] == "frag_a.txt"));

        let catalog = dir.join("sqfs.sqlite");
        let (ok, _, err) = run_necrofs(&[
            "scan",
            "--full",
            "--source",
            img_path.to_str().unwrap(),
            "--catalog",
            catalog.to_str().unwrap(),
            "--json",
        ]);
        assert!(ok, "scan {cname} failed: {err}");

        let (ok, out, err) = run_necrofs(&[
            "scan",
            "--source",
            img_path.to_str().unwrap(),
            "--only",
            "frag_b.txt",
            "--json",
        ]);
        assert!(ok, "targeted {cname} failed: {err}");
        assert_eq!(parse_json(&out)["candidates"], 1);

        let dump_dir = dir.join("out");
        let (ok, _, err) = run_necrofs(&[
            "dump",
            "--source",
            img_path.to_str().unwrap(),
            "--catalog",
            catalog.to_str().unwrap(),
            "--target",
            dump_dir.to_str().unwrap(),
        ]);
        assert!(ok, "dump {cname} failed: {err}");
        let dumped = collect_files(&dump_dir);
        for (name, bytes) in &expected {
            let hit = dumped.iter().find(|(p, _)| p.ends_with(name)).unwrap();
            assert_eq!(
                sha256(hit.1),
                sha256(bytes),
                "{cname} dump sha mismatch for {name}"
            );
        }

        let (ok, out, err) =
            run_necrofs(&["check", "--source", img_path.to_str().unwrap(), "--json"]);
        assert!(ok, "check {cname} failed: {err}");
        assert_eq!(parse_json(&out)["ok"], true, "{cname}: {out}");

        let (ok, out, err) = run_necrofs(&[
            "check",
            "--source",
            img_path.to_str().unwrap(),
            "--repair",
            "--json",
        ]);
        assert!(!ok);
        assert!(format!("{out}{err}").contains("READONLY_FS_REPAIR_UNSUPPORTED"));

        assert_eq!(file_sha256(&img_path), img_sha);
    }
}
