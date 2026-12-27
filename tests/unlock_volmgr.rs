//! End-to-end integration tests for read-only volume managers and user-key decryption:
//! - LVM2 (linear & multi-PV striped)
//! - Linux mdadm RAID (v1.0/v1.1/v1.2, RAID0, RAID1 healthy & degraded, RAID5 healthy & degraded XOR)
//! - LUKS1 (PBKDF2-SHA256 + AF-split/merge + AES-256-XTS plain64)
//! - LUKS2 (PBKDF2-SHA256 & Argon2id + backup SKUL header + 4096 B sectors + AES-256-XTS plain64)
//! - BitLocker (`-FVE-FS-`, 48-digit recovery password, 0x100000 stretch rounds, AES-CCM, AES-256-XTS)
//! - Stacked GPT partition -> LUKS2 -> Ext4
//!
//! Zero real devices, zero mounts, zero sudo, zero external tools. Secrets are checked to never
//! appear in stdout, stderr, JSON, manifests, or logs.

#[path = "common/ext.rs"]
mod ext;
#[path = "common/fat.rs"]
mod fat;
#[path = "common/ntfs.rs"]
mod ntfs;

// Re-use pure-Rust crypto helpers directly from the crate? Keep crate API clean by implementing
// minimal fixture-side encryption helpers using `sha1`/`sha2` and direct block math? No — we can
// test crypto primitives in unit tests AND write minimal test encoders here using AES/CCM/XTS/PBKDF2/
// Argon2id/AF-split! Wait: we want the integration test to prove the real `necrofs` binary unlocks
// spec-compliant images independently without duplicating 500 lines of crypto. Let's include a tiny
// clean AES-256 + XTS + CCM + PBKDF2 + AF-split + BLAKE2b/Argon2id helper inside `tests/common/crypto_fx.rs`
// OR call a compact helper. Putting `tests/common/volmgr_fx.rs` keeps `tests/unlock_volmgr.rs` super readable!
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

const SECTOR: usize = 512;

fn workdir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("unlock-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn run_with_env(args: &[&str], envs: &[(&str, &str)]) -> (i32, String, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_necrofs"));
    cmd.env("PATH", "")
        .env_remove("NECROFS_PASSPHRASE")
        .env_remove("NECROFS_RECOVERY_KEY")
        .args(args);
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd.output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn run(args: &[&str]) -> (i32, String, String) {
    run_with_env(args, &[])
}

fn run_json(args: &[&str], envs: &[(&str, &str)]) -> Value {
    let (code, stdout, stderr) = run_with_env(args, envs);
    assert_eq!(code, 0, "args={args:?}\nstdout={stdout}\nstderr={stderr}");
    serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("bad JSON for {args:?}: {e}\nstdout={stdout}"))
}

fn write_ro(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    let mut perms = fs::metadata(path).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(path, perms).unwrap();
}

fn find_dumped_file(dir: &Path, name: &str) -> Vec<u8> {
    let manifest: Value =
        serde_json::from_slice(&fs::read(dir.join("manifest.json")).unwrap()).unwrap();
    for entry in manifest["files"].as_array().unwrap() {
        let path_str = entry["path"].as_str().unwrap_or("");
        if path_str.ends_with(name) {
            let rel = entry["output"].as_str().unwrap();
            return fs::read(dir.join(rel)).unwrap();
        }
    }
    panic!("file {name} not found in manifest: {manifest}");
}

fn assert_secret_absent(dir: Option<&Path>, stdout: &str, stderr: &str, secret: &str) {
    assert!(!stdout.contains(secret), "secret leaked to stdout");
    assert!(!stderr.contains(secret), "secret leaked to stderr");
    if let Some(d) = dir {
        for f in ["manifest.json", "recovery.log", "SHA256SUMS"] {
            let p = d.join(f);
            if p.exists() {
                let text = fs::read_to_string(&p).unwrap_or_default();
                assert!(!text.contains(secret), "secret leaked into {f}");
            }
        }
    }
}

// ============================================================================
// Minimal fixture builders for LVM2 and mdadm v1.x
// ============================================================================

fn lvm2_crc32(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xf597_a6cf;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xedb8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

fn build_lvm2_pv(
    pv_uuid: &str,
    total_size: u64,
    pe_start_bytes: u64,
    mda_text: Option<&str>,
    payload: &[u8],
) -> Vec<u8> {
    let mut img = vec![0u8; total_size as usize];
    // LABELONE at sector 1 (offset 512)
    let lh = &mut img[512..1024];
    lh[0..8].copy_from_slice(b"LABELONE");
    lh[8..16].copy_from_slice(&1u64.to_le_bytes()); // sector_xl
    lh[20..24].copy_from_slice(&32u32.to_le_bytes()); // offset_xl
    lh[24..32].copy_from_slice(b"LVM2 001");
    // pv_header at lh[32..] stores the 32-character UUID without hyphens (matching pvcreate).
    let uuid_nodash: Vec<u8> = pv_uuid.bytes().filter(|&b| b != b'-').collect();
    let take_uuid = uuid_nodash.len().min(32);
    lh[32..32 + take_uuid].copy_from_slice(&uuid_nodash[..take_uuid]);
    lh[64..72].copy_from_slice(&total_size.to_le_bytes());
    // data_area[0]
    let data_len = total_size - pe_start_bytes;
    lh[72..80].copy_from_slice(&pe_start_bytes.to_le_bytes());
    lh[80..88].copy_from_slice(&data_len.to_le_bytes());
    // data_area terminator (88..104) is zeros.
    // metadata_area[0] at 104..120
    if mda_text.is_some() {
        lh[104..112].copy_from_slice(&4096u64.to_le_bytes());
        lh[112..120].copy_from_slice(&(64u64 * 1024).to_le_bytes());
    }
    let crc = lvm2_crc32(&lh[20..]);
    lh[16..20].copy_from_slice(&crc.to_le_bytes());

    if let Some(text) = mda_text {
        let mda_len = 64u64 * 1024;
        let txt_bytes = text.as_bytes();
        let txt_crc = lvm2_crc32(txt_bytes);
        let mda = &mut img[4096..4096 + 512];
        mda[4..20].copy_from_slice(b" LVM2 x[5A%r0N*>");
        mda[20..24].copy_from_slice(&1u32.to_le_bytes()); // version
        mda[24..32].copy_from_slice(&4096u64.to_le_bytes()); // start
        mda[32..40].copy_from_slice(&mda_len.to_le_bytes()); // size
        // raw_locn[0]
        mda[40..48].copy_from_slice(&512u64.to_le_bytes()); // rel offset
        mda[48..56].copy_from_slice(&(txt_bytes.len() as u64).to_le_bytes());
        mda[56..60].copy_from_slice(&txt_crc.to_le_bytes());
        mda[60..64].copy_from_slice(&0u32.to_le_bytes());
        let hdr_crc = lvm2_crc32(&mda[4..]);
        mda[0..4].copy_from_slice(&hdr_crc.to_le_bytes());
        let text_start = 4096 + 512;
        img[text_start..text_start + txt_bytes.len()].copy_from_slice(txt_bytes);
    }

    let copy_len = payload.len().min((total_size - pe_start_bytes) as usize);
    img[pe_start_bytes as usize..pe_start_bytes as usize + copy_len]
        .copy_from_slice(&payload[..copy_len]);
    img
}

fn calc_sb_1_csum(sb: &[u8]) -> u32 {
    let mut sum = 0u64;
    let mut pos = 0usize;
    while pos + 4 <= sb.len() {
        let word = if pos == 0xd8 {
            0u32
        } else {
            u32::from_le_bytes([sb[pos], sb[pos + 1], sb[pos + 2], sb[pos + 3]])
        };
        sum = sum.wrapping_add(u64::from(word));
        pos += 4;
    }
    let folded = (sum & 0xffff_ffff).wrapping_add(sum >> 32);
    (folded as u32).wrapping_add((folded >> 32) as u32)
}

#[allow(clippy::too_many_arguments)]
fn build_md_member(
    version: &str,
    uuid: &[u8; 16],
    level: i32,
    layout: u32,
    raid_disks: u32,
    chunk_bytes: u32,
    role: u16,
    events: u64,
    comp_data: &[u8],
) -> Vec<u8> {
    let data_offset_bytes: usize = match version {
        "1.0" => 0,
        _ => 16 * 1024,
    };
    let tail_pad = if version == "1.0" { 16 * 1024 } else { 0 };
    let total_len = data_offset_bytes + comp_data.len() + tail_pad;
    let mut img = vec![0u8; total_len];
    img[data_offset_bytes..data_offset_bytes + comp_data.len()].copy_from_slice(comp_data);

    let sb_off = match version {
        "1.1" => 0usize,
        "1.2" => 4096usize,
        "1.0" => ((total_len / SECTOR).checked_sub(16).unwrap() & !7) * SECTOR,
        _ => panic!("unknown md version"),
    };
    let max_dev = 64u32;
    let sb_len = 256 + (max_dev as usize) * 2;
    let mut sb = vec![0u8; sb_len];
    sb[0x00..0x04].copy_from_slice(&0xa92b_4efcu32.to_le_bytes());
    sb[0x04..0x08].copy_from_slice(&1u32.to_le_bytes());
    sb[0x10..0x20].copy_from_slice(uuid);
    let name = b"necrofs:test";
    sb[0x20..0x20 + name.len()].copy_from_slice(name);
    sb[0x48..0x4c].copy_from_slice(&(level as u32).to_le_bytes());
    sb[0x4c..0x50].copy_from_slice(&layout.to_le_bytes());
    sb[0x50..0x58].copy_from_slice(&((comp_data.len() / SECTOR) as u64).to_le_bytes());
    sb[0x58..0x5c].copy_from_slice(&(chunk_bytes / SECTOR as u32).to_le_bytes());
    sb[0x5c..0x60].copy_from_slice(&raid_disks.to_le_bytes());
    sb[0x80..0x88].copy_from_slice(&((data_offset_bytes / SECTOR) as u64).to_le_bytes());
    sb[0x88..0x90].copy_from_slice(&((comp_data.len() / SECTOR) as u64).to_le_bytes());
    sb[0x90..0x98].copy_from_slice(&((sb_off / SECTOR) as u64).to_le_bytes());
    sb[0xa0..0xa4].copy_from_slice(&u32::from(role).to_le_bytes());
    sb[0xc8..0xd0].copy_from_slice(&events.to_le_bytes());
    sb[0xdc..0xe0].copy_from_slice(&max_dev.to_le_bytes());
    for slot in 0..max_dev as usize {
        let val: u16 = if slot < raid_disks as usize {
            slot as u16
        } else {
            0xffff
        };
        sb[0x100 + slot * 2..0x100 + (slot + 1) * 2].copy_from_slice(&val.to_le_bytes());
    }
    let csum = calc_sb_1_csum(&sb);
    sb[0xd8..0xdc].copy_from_slice(&csum.to_le_bytes());
    img[sb_off..sb_off + sb_len].copy_from_slice(&sb);
    img
}

// ============================================================================
// Pure-Rust fixture encoders for LUKS1 / LUKS2 / BitLocker tests
// (Uses standard specs to synthesize realistic on-disk encrypted images.)
// ============================================================================

#[allow(dead_code)]
mod error {
    #[derive(Debug)]
    pub enum Error {
        Invalid(String),
        Unlock(String),
        ResourceLimit(&'static str),
    }
    impl Error {
        pub fn key(&self) -> &'static str {
            match self {
                Self::Unlock(_) => "UNLOCK_FAILED",
                Self::ResourceLimit(_) => "RESOURCE_LIMIT",
                Self::Invalid(_) => "INVALID_INPUT",
            }
        }
        pub fn code(&self) -> u8 {
            match self {
                Self::Unlock(_) => 20,
                _ => 1,
            }
        }
    }
    impl std::fmt::Display for Error {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::Invalid(s) | Self::Unlock(s) => f.write_str(s),
                Self::ResourceLimit(s) => f.write_str(s),
            }
        }
    }
    pub type Result<T> = std::result::Result<T, Error>;
}

#[allow(dead_code)]
#[path = "../src/disk/volmgr/crypto.rs"]
mod inner_crypto;

mod fx {
    use super::inner_crypto;

    pub struct Xts(inner_crypto::XtsKey);

    impl Xts {
        pub fn new(key: &[u8]) -> Self {
            Self(inner_crypto::XtsKey::new(key).unwrap())
        }
        pub fn encrypt_sector(&self, tweak: u128, data: &mut [u8]) {
            self.0.encrypt_sector(tweak, data).unwrap();
        }
    }

    pub fn pbkdf2_sha256(pass: &[u8], salt: &[u8], iters: u64, out_len: usize) -> Vec<u8> {
        inner_crypto::pbkdf2(inner_crypto::HashAlg::Sha256, pass, salt, iters, out_len)
            .unwrap()
            .as_slice()
            .to_vec()
    }

    pub fn argon2id(
        pass: &[u8],
        salt: &[u8],
        mem_kib: u32,
        passes: u32,
        lanes: u32,
        out_len: usize,
    ) -> Vec<u8> {
        inner_crypto::argon2(
            inner_crypto::Argon2Variant::Argon2id,
            pass,
            salt,
            &[],
            &[],
            mem_kib,
            passes,
            lanes,
            out_len,
        )
        .unwrap()
        .as_slice()
        .to_vec()
    }

    pub fn af_split_sha256(key: &[u8], stripes: usize, seed: &[u8]) -> Vec<u8> {
        inner_crypto::af_split(key, stripes, inner_crypto::HashAlg::Sha256, seed).unwrap()
    }

    pub fn bitlocker_recovery_stretch_key(key: &[u8; 16], salt: &[u8; 16]) -> [u8; 32] {
        *inner_crypto::bitlocker_recovery_stretch_key(key, salt, 0x10_0000)
    }

    pub fn ccm_encrypt_detached(
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        pt: &[u8],
        tag_len: usize,
    ) -> (Vec<u8>, Vec<u8>) {
        inner_crypto::ccm_encrypt_detached(key, nonce, aad, pt, tag_len).unwrap()
    }
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn build_luks1_image(passphrase: &[u8], master_key: &[u8; 64], payload_plain: &[u8]) -> Vec<u8> {
    let keyslot_sector: u32 = 8; // byte 4096
    let stripes: u32 = 4000;
    let mat_len = 64usize * stripes as usize; // 256,000 B
    let mat_sectors = mat_len.div_ceil(SECTOR) as u32; // 500 sectors = 256,000 B
    let payload_offset_sectors: u32 = 1024; // 512 KiB
    let payload_offset = payload_offset_sectors as usize * SECTOR;
    let aligned_payload_len = payload_plain.len().div_ceil(SECTOR) * SECTOR;

    let mut img = vec![0u8; payload_offset + aligned_payload_len];
    img[0..6].copy_from_slice(b"LUKS\xba\xbe");
    img[6..8].copy_from_slice(&1u16.to_be_bytes());
    img[0x08..0x0b].copy_from_slice(b"aes");
    img[0x28..0x33].copy_from_slice(b"xts-plain64");
    img[0x48..0x4e].copy_from_slice(b"sha256");
    img[0x68..0x6c].copy_from_slice(&payload_offset_sectors.to_be_bytes());
    img[0x6c..0x70].copy_from_slice(&64u32.to_be_bytes());

    let mk_salt = [0x33u8; 32];
    let mk_iter = 20u32;
    let mk_digest = fx::pbkdf2_sha256(master_key, &mk_salt, mk_iter as u64, 20);
    img[0x70..0x84].copy_from_slice(&mk_digest);
    img[0x84..0xa4].copy_from_slice(&mk_salt);
    img[0xa4..0xa8].copy_from_slice(&mk_iter.to_be_bytes());
    let uuid = b"11111111-2222-3333-4444-555555555555";
    img[0xa8..0xa8 + uuid.len()].copy_from_slice(uuid);

    // Active keyslot 0
    let slot_salt = [0x55u8; 32];
    let slot_iter = 25u32;
    let base = 0xd0;
    img[base..base + 4].copy_from_slice(&0x00ac_71f3u32.to_be_bytes());
    img[base + 4..base + 8].copy_from_slice(&slot_iter.to_be_bytes());
    img[base + 8..base + 40].copy_from_slice(&slot_salt);
    img[base + 40..base + 44].copy_from_slice(&keyslot_sector.to_be_bytes());
    img[base + 44..base + 48].copy_from_slice(&stripes.to_be_bytes());
    // Remaining slots disabled (0x0000DEAD)
    for i in 1..8usize {
        let b = 0xd0 + i * 48;
        img[b..b + 4].copy_from_slice(&0x0000_deadu32.to_be_bytes());
    }

    let derived = fx::pbkdf2_sha256(passphrase, &slot_salt, slot_iter as u64, 64);
    let mut mat = fx::af_split_sha256(master_key, stripes as usize, b"luks1-slot0");
    mat.resize(mat_sectors as usize * SECTOR, 0);
    let slot_xts = fx::Xts::new(&derived);
    for (idx, sec) in mat.as_chunks_mut::<SECTOR>().0.iter_mut().enumerate() {
        slot_xts.encrypt_sector(idx as u128, sec);
    }
    let mat_off = keyslot_sector as usize * SECTOR;
    img[mat_off..mat_off + mat.len()].copy_from_slice(&mat);

    let mut enc_payload = vec![0u8; aligned_payload_len];
    enc_payload[..payload_plain.len()].copy_from_slice(payload_plain);
    let vol_xts = fx::Xts::new(master_key);
    for (idx, sec) in enc_payload
        .as_chunks_mut::<SECTOR>()
        .0
        .iter_mut()
        .enumerate()
    {
        vol_xts.encrypt_sector(idx as u128, sec);
    }
    img[payload_offset..].copy_from_slice(&enc_payload);
    img
}

fn build_luks2_image(
    pass_pbkdf2: &[u8],
    pass_argon2id: &[u8],
    master_key: &[u8; 64],
    sector_size: usize,
    payload_plain: &[u8],
) -> Vec<u8> {
    let hdr_size: usize = 16384; // 4096 binary + 12288 JSON
    let slot0_off: usize = 32768; // after primary (0..16K) + backup (16K..32K)
    let stripes: usize = 4000;
    let mat_len: usize = 64 * stripes; // 256,000 B (exact multiple of 512)
    let slot1_off: usize = slot0_off + mat_len;
    let payload_off: usize = 1024 * 1024; // 1 MiB
    let aligned_payload_len = payload_plain.len().div_ceil(sector_size) * sector_size;

    let mut img = vec![0u8; payload_off + aligned_payload_len];

    // Keyslot 0: PBKDF2-SHA256
    let salt0 = [0x12u8; 32];
    let iter0 = 20u64;
    let dk0 = fx::pbkdf2_sha256(pass_pbkdf2, &salt0, iter0, 64);
    let mut mat0 = fx::af_split_sha256(master_key, stripes, b"luks2-slot0");
    let xts0 = fx::Xts::new(&dk0);
    for (idx, sec) in mat0.as_chunks_mut::<SECTOR>().0.iter_mut().enumerate() {
        xts0.encrypt_sector(idx as u128, sec);
    }
    img[slot0_off..slot0_off + mat_len].copy_from_slice(&mat0);

    // Keyslot 1: Argon2id (fast test parameters: m=64 KiB, t=2, p=2)
    let salt1 = [0x34u8; 32];
    let dk1 = fx::argon2id(pass_argon2id, &salt1, 64, 2, 2, 64);
    let mut mat1 = fx::af_split_sha256(master_key, stripes, b"luks2-slot1");
    let xts1 = fx::Xts::new(&dk1);
    for (idx, sec) in mat1.as_chunks_mut::<SECTOR>().0.iter_mut().enumerate() {
        xts1.encrypt_sector(idx as u128, sec);
    }
    img[slot1_off..slot1_off + mat_len].copy_from_slice(&mat1);

    // Digest 0 covering both keyslots and segment 0
    let d_salt = [0x78u8; 32];
    let d_iter = 20u64;
    let digest = fx::pbkdf2_sha256(master_key, &d_salt, d_iter, 32);

    let json = serde_json::json!({
        "keyslots": {
            "0": {
                "type": "luks2",
                "key_size": 64,
                "area": {
                    "type": "raw",
                    "offset": slot0_off.to_string(),
                    "size": mat_len.to_string(),
                    "encryption": "aes-xts-plain64",
                    "key_size": 64
                },
                "kdf": {
                    "type": "pbkdf2",
                    "hash": "sha256",
                    "salt": base64_encode(&salt0),
                    "iterations": iter0
                },
                "af": {
                    "type": "luks1",
                    "stripes": stripes,
                    "hash": "sha256"
                }
            },
            "1": {
                "type": "luks2",
                "key_size": 64,
                "area": {
                    "type": "raw",
                    "offset": slot1_off.to_string(),
                    "size": mat_len.to_string(),
                    "encryption": "aes-xts-plain64",
                    "key_size": 64
                },
                "kdf": {
                    "type": "argon2id",
                    "salt": base64_encode(&salt1),
                    "time": 2,
                    "memory": 64,
                    "cpus": 2
                },
                "af": {
                    "type": "luks1",
                    "stripes": stripes,
                    "hash": "sha256"
                }
            }
        },
        "tokens": {},
        "segments": {
            "0": {
                "type": "crypt",
                "offset": payload_off.to_string(),
                "size": "dynamic",
                "iv_tweak": "0",
                "encryption": "aes-xts-plain64",
                "sector_size": sector_size
            }
        },
        "digests": {
            "0": {
                "type": "pbkdf2",
                "keyslots": ["0", "1"],
                "segments": ["0"],
                "hash": "sha256",
                "salt": base64_encode(&d_salt),
                "iterations": d_iter,
                "digest": base64_encode(&digest)
            }
        },
        "config": {
            "json_size": "12288",
            "keyslots_size": "983040"
        }
    });
    let json_bytes = serde_json::to_vec(&json).unwrap();
    assert!(json_bytes.len() < hdr_size - 4096);

    let write_hdr = |buf: &mut [u8], magic: &[u8; 6], hdr_offset: u64, seqid: u64| {
        let h = &mut buf[hdr_offset as usize..hdr_offset as usize + hdr_size];
        h[0..6].copy_from_slice(magic);
        h[6..8].copy_from_slice(&2u16.to_be_bytes());
        h[8..16].copy_from_slice(&(hdr_size as u64).to_be_bytes());
        h[0x10..0x18].copy_from_slice(&seqid.to_be_bytes());
        h[0x18..0x1e].copy_from_slice(b"LABENC");
        h[0x48..0x4e].copy_from_slice(b"sha256");
        h[0x68..0xa8].fill(if hdr_offset == 0 { 0xaa } else { 0xbb });
        let uuid = b"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        h[0xa8..0xa8 + uuid.len()].copy_from_slice(uuid);
        h[0x100..0x108].copy_from_slice(&hdr_offset.to_be_bytes());
        h[4096..4096 + json_bytes.len()].copy_from_slice(&json_bytes);
        let csum = Sha256::digest(&*h);
        h[0x1c0..0x1e0].copy_from_slice(&csum);
    };
    write_hdr(&mut img, b"LUKS\xba\xbe", 0, 1);
    write_hdr(&mut img, b"SKUL\xba\xbe", hdr_size as u64, 1);

    let mut enc_payload = vec![0u8; aligned_payload_len];
    enc_payload[..payload_plain.len()].copy_from_slice(payload_plain);
    let vol_xts = fx::Xts::new(master_key);
    for (idx, sec) in enc_payload.chunks_exact_mut(sector_size).enumerate() {
        vol_xts.encrypt_sector(idx as u128, sec);
    }
    img[payload_off..].copy_from_slice(&enc_payload);
    img
}

fn recovery_password_from_key(raw: &[u8; 16]) -> String {
    (0..8)
        .map(|i| {
            let w = u16::from_le_bytes([raw[i * 2], raw[i * 2 + 1]]) as u32;
            format!("{:06}", w * 11)
        })
        .collect::<Vec<_>>()
        .join("-")
}

fn build_bitlocker_image(
    enc_method: u32,
    include_recovery_protector: bool,
    recovery_key_16: &[u8; 16],
    ntfs_plain: &[u8],
) -> Vec<u8> {
    let vol_size = ntfs_plain.len().div_ceil(SECTOR) * SECTOR;
    let fve_off: usize = 0x10000; // placed in a spare region outside NTFS live clusters? Wait: relocate NTFS header 0..16 to vol_header_offset and place FVE block in appended metadata region after NTFS so NTFS bytes stay untouched!
    let fve_region = 64 * 1024usize;
    let vol_hdr_off = vol_size + fve_region;
    let num_hdr_sectors = 16usize;
    let total_size = vol_hdr_off + num_hdr_sectors * SECTOR;
    let mut img = vec![0u8; total_size];

    let fvek = [0x61u8; 64];
    let vmk = [0x92u8; 32];
    let xts = fx::Xts::new(&fvek);

    // Encrypt full NTFS volume (logical sectors 0..vol_size/512)
    let mut enc_ntfs = vec![0u8; vol_size];
    enc_ntfs[..ntfs_plain.len()].copy_from_slice(ntfs_plain);
    for (idx, sec) in enc_ntfs.as_chunks_mut::<SECTOR>().0.iter_mut().enumerate() {
        xts.encrypt_sector(idx as u128, sec);
    }
    // Store encrypted sectors 0..num_hdr_sectors at vol_header_offset
    img[vol_hdr_off..vol_hdr_off + num_hdr_sectors * SECTOR]
        .copy_from_slice(&enc_ntfs[..num_hdr_sectors * SECTOR]);
    // Store remaining encrypted volume sectors in place
    img[num_hdr_sectors * SECTOR..vol_size].copy_from_slice(&enc_ntfs[num_hdr_sectors * SECTOR..]);

    // Write BitLocker VBR at sector 0
    img[0..3].copy_from_slice(&[0xeb, 0x58, 0x90]);
    img[3..11].copy_from_slice(b"-FVE-FS-");
    img[0x0b..0x0d].copy_from_slice(&512u16.to_le_bytes());
    img[0x1fe..0x200].copy_from_slice(&[0x55, 0xaa]);
    let actual_fve_off = vol_size as u64;
    let _ = fve_off;
    img[0xb0..0xb8].copy_from_slice(&actual_fve_off.to_le_bytes());

    // Build FVE metadata entries
    let mut entries = Vec::new();
    let salt = [0x44u8; 16];
    let prot_type: u16 = if include_recovery_protector {
        0x0800
    } else {
        0x0100 // TPM-only
    };
    let stretch = fx::bitlocker_recovery_stretch_key(recovery_key_16, &salt);
    let mut vmk_datum = Vec::with_capacity(44);
    vmk_datum.extend_from_slice(&44u32.to_le_bytes());
    vmk_datum.extend_from_slice(&1u32.to_le_bytes());
    vmk_datum.extend_from_slice(&0x2000u32.to_le_bytes());
    vmk_datum.extend_from_slice(&vmk);
    let vmk_nonce = [0x11u8; 12];
    let (vmk_ct, vmk_tag) = fx::ccm_encrypt_detached(&stretch, &vmk_nonce, &[], &vmk_datum, 16);

    // Build VMK entry (type 0x0002, value_type 0x0008)
    let mut vmk_body = Vec::new();
    vmk_body.extend_from_slice(&[0xaa; 16]); // guid
    vmk_body.extend_from_slice(&0u64.to_le_bytes()); // filetime
    vmk_body.extend_from_slice(&prot_type.to_le_bytes());
    vmk_body.extend_from_slice(&0u16.to_le_bytes());
    // nested stretch key (value_type 0x0003)
    vmk_body.extend_from_slice(&(8u16 + 20).to_le_bytes());
    vmk_body.extend_from_slice(&0u16.to_le_bytes());
    vmk_body.extend_from_slice(&0x0003u16.to_le_bytes());
    vmk_body.extend_from_slice(&1u16.to_le_bytes());
    vmk_body.extend_from_slice(&0x2000u32.to_le_bytes());
    vmk_body.extend_from_slice(&salt);
    // nested AES-CCM encrypted VMK (value_type 0x0005)
    let ccm_vmk_len = 8 + 12 + 16 + vmk_ct.len();
    vmk_body.extend_from_slice(&(ccm_vmk_len as u16).to_le_bytes());
    vmk_body.extend_from_slice(&0u16.to_le_bytes());
    vmk_body.extend_from_slice(&0x0005u16.to_le_bytes());
    vmk_body.extend_from_slice(&1u16.to_le_bytes());
    vmk_body.extend_from_slice(&vmk_nonce);
    vmk_body.extend_from_slice(&vmk_tag);
    vmk_body.extend_from_slice(&vmk_ct);

    entries.extend_from_slice(&((8 + vmk_body.len()) as u16).to_le_bytes());
    entries.extend_from_slice(&0x0002u16.to_le_bytes());
    entries.extend_from_slice(&0x0008u16.to_le_bytes());
    entries.extend_from_slice(&1u16.to_le_bytes());
    entries.extend_from_slice(&vmk_body);

    // Build FVEK entry (type 0x0003, value_type 0x0005)
    let mut fvek_datum = Vec::with_capacity(12 + 64);
    fvek_datum.extend_from_slice(&76u32.to_le_bytes());
    fvek_datum.extend_from_slice(&1u32.to_le_bytes());
    fvek_datum.extend_from_slice(&enc_method.to_le_bytes());
    fvek_datum.extend_from_slice(&fvek);
    let fvek_nonce = [0x22u8; 12];
    let (fvek_ct, fvek_tag) = fx::ccm_encrypt_detached(&vmk, &fvek_nonce, &[], &fvek_datum, 16);
    let fvek_entry_len = 8 + 12 + 16 + fvek_ct.len();
    entries.extend_from_slice(&(fvek_entry_len as u16).to_le_bytes());
    entries.extend_from_slice(&0x0003u16.to_le_bytes());
    entries.extend_from_slice(&0x0005u16.to_le_bytes());
    entries.extend_from_slice(&1u16.to_le_bytes());
    entries.extend_from_slice(&fvek_nonce);
    entries.extend_from_slice(&fvek_tag);
    entries.extend_from_slice(&fvek_ct);

    // Write FVE metadata block header (64 B) + metadata header (48 B) + entries at actual_fve_off
    let fve = &mut img[actual_fve_off as usize..];
    fve[0..8].copy_from_slice(b"-FVE-FS-");
    fve[0x08..0x0a].copy_from_slice(&64u16.to_le_bytes());
    fve[0x0a..0x0c].copy_from_slice(&2u16.to_le_bytes());
    fve[0x10..0x18].copy_from_slice(&(vol_size as u64).to_le_bytes());
    fve[0x1c..0x20].copy_from_slice(&(num_hdr_sectors as u32).to_le_bytes());
    fve[0x20..0x28].copy_from_slice(&actual_fve_off.to_le_bytes());
    fve[0x38..0x40].copy_from_slice(&(vol_hdr_off as u64).to_le_bytes());

    let meta_size = (48 + entries.len()) as u32;
    fve[64..68].copy_from_slice(&meta_size.to_le_bytes());
    fve[68..72].copy_from_slice(&2u32.to_le_bytes());
    fve[72..76].copy_from_slice(&48u32.to_le_bytes());
    fve[80..96].copy_from_slice(&[0x77; 16]); // volume GUID
    fve[100..104].copy_from_slice(&enc_method.to_le_bytes());
    fve[112..112 + entries.len()].copy_from_slice(&entries);
    img
}

// ============================================================================
// Tests
// ============================================================================

#[test]
fn lvm2_linear_and_striped_lvs_round_trip() {
    let dir = workdir("lvm2");
    let ext_fx = ext::build_ext4_image(true);
    let pe_size_bytes: u64 = 1024 * 1024; // 1 MiB = 2048 sectors
    let pe_start_bytes: u64 = 1024 * 1024;

    // 1. Linear LVM2 PV containing Ext4
    let mda_linear = r#"
vg0 {
    extent_size = 2048
    physical_volumes {
        pv0 {
            id = "PV0000-1111-2222-3333-4444-5555-666666"
            pe_start = 2048
            pe_count = 1
        }
    }
    logical_volumes {
        data {
            segment_count = 1
            segment1 {
                start_extent = 0
                extent_count = 1
                type = "linear"
                stripes = [
                    "pv0", 0
                ]
            }
        }
    }
}
"#;
    let pv_linear = build_lvm2_pv(
        "PV0000-1111-2222-3333-4444-5555-666666",
        pe_start_bytes + pe_size_bytes,
        pe_start_bytes,
        Some(mda_linear),
        &ext_fx.bytes,
    );
    let pv_lin_path = dir.join("lvm_linear.img");
    write_ro(&pv_lin_path, &pv_linear);

    let dev = run_json(&["devices", "--source", pv_lin_path.to_str().unwrap()], &[]);
    let lv_entry = dev["regions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["origin"] == "lvm")
        .expect("devices --source must list LVM LV");
    assert_eq!(lv_entry["label"], "vg0/data");
    assert_eq!(lv_entry["select"], serde_json::json!(["--lv", "vg0/data"]));

    // Without --lv, scan returns REGION_REQUIRED listing vg0/data.
    let (code, _, stderr) = run(&["scan", "--source", pv_lin_path.to_str().unwrap()]);
    assert_eq!(code, 2);
    assert!(stderr.contains("vg0/data"), "{stderr}");

    let out_lin = dir.join("out_linear");
    let cat_lin = dir.join("cat_linear.sqlite");
    let dump = run_json(
        &[
            "dump",
            "--source",
            pv_lin_path.to_str().unwrap(),
            "--lv",
            "vg0/data",
            "--catalog",
            cat_lin.to_str().unwrap(),
            "--target",
            out_lin.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert!(dump["files"].as_array().unwrap().len() >= 2);
    assert_eq!(
        sha256_hex(&find_dumped_file(&out_lin, "live.txt")),
        sha256_hex(&ext_fx.live_data)
    );
    assert_eq!(
        sha256_hex(&find_dumped_file(&out_lin, "secret.txt")),
        sha256_hex(&ext_fx.secret_data)
    );

    // 2. Striped 2-PV LVM2 LV containing FAT32
    let mut f = fat::Fat::new(32);
    let fat_payload = fat::pattern(24 * 1024, 0x33);
    f.file(fat::Dir::Root, None, b"STRIPE  BIN", &fat_payload, false);
    let fat_img = f.img;
    let stripe_size: usize = 8192; // 16 sectors
    let lv_extents_each = (fat_img.len().div_ceil(pe_size_bytes as usize * 2)).max(1) as u64;
    let pv_data_len = lv_extents_each as usize * pe_size_bytes as usize;
    let mut pv0_data = vec![0u8; pv_data_len];
    let mut pv1_data = vec![0u8; pv_data_len];
    for (chunk_idx, chunk) in fat_img.chunks(stripe_size).enumerate() {
        let row = chunk_idx / 2;
        let off = row * stripe_size;
        if chunk_idx % 2 == 0 {
            pv0_data[off..off + chunk.len()].copy_from_slice(chunk);
        } else {
            pv1_data[off..off + chunk.len()].copy_from_slice(chunk);
        }
    }
    let mda_striped = format!(
        r#"
vgstripe {{
    extent_size = 2048
    physical_volumes {{
        pv0 {{
            id = "PVA000-1111-2222-3333-4444-5555-000000"
            pe_start = 2048
            pe_count = {lv_extents_each}
        }}
        pv1 {{
            id = "PVB000-1111-2222-3333-4444-5555-111111"
            pe_start = 2048
            pe_count = {lv_extents_each}
        }}
    }}
    logical_volumes {{
        fast {{
            segment_count = 1
            segment1 {{
                start_extent = 0
                extent_count = {}
                type = "striped"
                stripe_count = 2
                stripe_size = 16
                stripes = [
                    "pv0", 0,
                    "pv1", 0
                ]
            }}
        }}
    }}
}}
"#,
        lv_extents_each * 2
    );
    let pv0_path = dir.join("pv0.img");
    let pv1_path = dir.join("pv1.img");
    write_ro(
        &pv0_path,
        &build_lvm2_pv(
            "PVA000-1111-2222-3333-4444-5555-000000",
            pe_start_bytes + pv_data_len as u64,
            pe_start_bytes,
            Some(&mda_striped),
            &pv0_data,
        ),
    );
    write_ro(
        &pv1_path,
        &build_lvm2_pv(
            "PVB000-1111-2222-3333-4444-5555-111111",
            pe_start_bytes + pv_data_len as u64,
            pe_start_bytes,
            None,
            &pv1_data,
        ),
    );
    let out_stripe = dir.join("out_stripe");
    let cat_stripe = dir.join("cat_stripe.sqlite");
    run_json(
        &[
            "dump",
            "--source",
            pv0_path.to_str().unwrap(),
            "--member",
            pv1_path.to_str().unwrap(),
            "--lv",
            "vgstripe/fast",
            "--catalog",
            cat_stripe.to_str().unwrap(),
            "--target",
            out_stripe.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert_eq!(
        sha256_hex(&find_dumped_file(&out_stripe, "STRIPE.BIN")),
        sha256_hex(&fat_payload)
    );
}

#[test]
fn mdadm_raid0_raid1_raid5_healthy_and_degraded() {
    let dir = workdir("mdadm");
    let ext_fx = ext::build_ext4_image(true);
    let chunk: usize = 8192;

    // RAID 0 v1.2 (2-member striped)
    let uuid0 = [0x09u8; 16];
    let r0_chunks = ext_fx.bytes.len().div_ceil(chunk * 2);
    let r0_comp_len = r0_chunks * chunk;
    let mut r0_d0 = vec![0u8; r0_comp_len];
    let mut r0_d1 = vec![0u8; r0_comp_len];
    for (ci, slice) in ext_fx.bytes.chunks(chunk).enumerate() {
        let off = (ci / 2) * chunk;
        if ci % 2 == 0 {
            r0_d0[off..off + slice.len()].copy_from_slice(slice);
        } else {
            r0_d1[off..off + slice.len()].copy_from_slice(slice);
        }
    }
    let r0_0 = dir.join("r0_0.img");
    let r0_1 = dir.join("r0_1.img");
    write_ro(
        &r0_0,
        &build_md_member("1.2", &uuid0, 0, 0, 2, chunk as u32, 0, 5, &r0_d0),
    );
    write_ro(
        &r0_1,
        &build_md_member("1.2", &uuid0, 0, 0, 2, chunk as u32, 1, 5, &r0_d1),
    );
    let out_r0 = dir.join("out_r0");
    run_json(
        &[
            "dump",
            "--source",
            r0_0.to_str().unwrap(),
            "--member",
            r0_1.to_str().unwrap(),
            "--catalog",
            dir.join("r0.sqlite").to_str().unwrap(),
            "--target",
            out_r0.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert_eq!(
        sha256_hex(&find_dumped_file(&out_r0, "live.txt")),
        sha256_hex(&ext_fx.live_data)
    );
    // Missing member on RAID0 refused honestly.
    let (code, _, stderr) = run(&["inspect", "--source", r0_0.to_str().unwrap()]);
    assert_ne!(code, 0);
    assert!(stderr.contains("RAID0_MISSING_MEMBER"), "{stderr}");

    // RAID 1 v1.0 & v1.1 single-member degraded smoke test
    for ver in ["1.0", "1.1"] {
        let p = dir.join(format!("r1_v{ver}.img"));
        let u = [if ver == "1.0" { 0x10 } else { 0x11 }; 16];
        write_ro(
            &p,
            &build_md_member(ver, &u, 1, 0, 2, 0, 0, 7, &ext_fx.bytes),
        );
        let insp = run_json(&["inspect", "--source", p.to_str().unwrap(), "--json"], &[]);
        assert_eq!(insp["volume"], "mdadm-raid1-degraded");
    }

    // RAID 1 v1.2 (2-member healthy + 1-member degraded)
    let uuid1 = [0x11u8; 16];
    let r1_0 = dir.join("r1_0.img");
    let r1_1 = dir.join("r1_1.img");
    write_ro(
        &r1_0,
        &build_md_member("1.2", &uuid1, 1, 0, 2, 0, 0, 10, &ext_fx.bytes),
    );
    write_ro(
        &r1_1,
        &build_md_member("1.2", &uuid1, 1, 0, 2, 0, 1, 10, &ext_fx.bytes),
    );

    let out_r1_deg = dir.join("out_r1_deg");
    let dump_deg = run_json(
        &[
            "dump",
            "--source",
            r1_0.to_str().unwrap(),
            "--catalog",
            dir.join("r1_deg.sqlite").to_str().unwrap(),
            "--target",
            out_r1_deg.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert!(dump_deg["files"].as_array().unwrap().len() >= 2);
    assert_eq!(
        sha256_hex(&find_dumped_file(&out_r1_deg, "live.txt")),
        sha256_hex(&ext_fx.live_data)
    );
    let insp_deg = run_json(
        &["inspect", "--source", r1_0.to_str().unwrap(), "--json"],
        &[],
    );
    assert_eq!(insp_deg["volume"], "mdadm-raid1-degraded");
    assert!(
        insp_deg["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap_or("").starts_with("RAID_DEGRADED"))
    );

    // Healthy RAID 1
    let insp_r1 = run_json(
        &[
            "inspect",
            "--source",
            r1_0.to_str().unwrap(),
            "--member",
            r1_1.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert_eq!(insp_r1["volume"], "mdadm-raid1");

    // RAID 5 v1.2 left-symmetric (layout=2), 3 disks: healthy AND degraded (missing slot 1!)
    let uuid5 = [0x55u8; 16];
    let stripes = ext_fx.bytes.len().div_ceil(chunk * 2);
    let comp_len = stripes * chunk;
    let mut disks = [
        vec![0u8; comp_len],
        vec![0u8; comp_len],
        vec![0u8; comp_len],
    ];
    for s in 0..stripes {
        let p_disk = 2 - (s % 3);
        let d0_disk = (p_disk + 1) % 3;
        let d1_disk = (p_disk + 2) % 3;
        let dst = s * chunk..(s + 1) * chunk;
        let src0 = s * 2 * chunk;
        let src1 = src0 + chunk;
        let c0 = &ext_fx.bytes[src0..(src0 + chunk).min(ext_fx.bytes.len())];
        disks[d0_disk][s * chunk..s * chunk + c0.len()].copy_from_slice(c0);
        if src1 < ext_fx.bytes.len() {
            let c1 = &ext_fx.bytes[src1..(src1 + chunk).min(ext_fx.bytes.len())];
            disks[d1_disk][s * chunk..s * chunk + c1.len()].copy_from_slice(c1);
        }
        for i in 0..chunk {
            disks[p_disk][s * chunk + i] =
                disks[d0_disk][s * chunk + i] ^ disks[d1_disk][s * chunk + i];
        }
        let _ = dst;
    }
    let r5_paths: Vec<PathBuf> = (0..3)
        .map(|i| {
            let p = dir.join(format!("r5_{i}.img"));
            write_ro(
                &p,
                &build_md_member(
                    "1.2",
                    &uuid5,
                    5,
                    2,
                    3,
                    chunk as u32,
                    i as u16,
                    42,
                    &disks[i],
                ),
            );
            p
        })
        .collect();

    // Healthy 3-member RAID5
    let out_r5 = dir.join("out_r5");
    run_json(
        &[
            "dump",
            "--source",
            r5_paths[0].to_str().unwrap(),
            "--member",
            r5_paths[1].to_str().unwrap(),
            "--member",
            r5_paths[2].to_str().unwrap(),
            "--catalog",
            dir.join("r5.sqlite").to_str().unwrap(),
            "--target",
            out_r5.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert_eq!(
        sha256_hex(&find_dumped_file(&out_r5, "live.txt")),
        sha256_hex(&ext_fx.live_data)
    );
    assert_eq!(
        sha256_hex(&find_dumped_file(&out_r5, "secret.txt")),
        sha256_hex(&ext_fx.secret_data)
    );

    // Degraded 2-member RAID5 (slot 1 missing -> XOR reconstruction!)
    let out_r5_deg = dir.join("out_r5_deg");
    run_json(
        &[
            "dump",
            "--source",
            r5_paths[0].to_str().unwrap(),
            "--member",
            r5_paths[2].to_str().unwrap(),
            "--catalog",
            dir.join("r5_deg.sqlite").to_str().unwrap(),
            "--target",
            out_r5_deg.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert_eq!(
        sha256_hex(&find_dumped_file(&out_r5_deg, "live.txt")),
        sha256_hex(&ext_fx.live_data)
    );
    assert_eq!(
        sha256_hex(&find_dumped_file(&out_r5_deg, "secret.txt")),
        sha256_hex(&ext_fx.secret_data)
    );

    // Only 1 member of 3-disk RAID5 must fail honestly.
    let (code, _, stderr) = run(&["inspect", "--source", r5_paths[0].to_str().unwrap()]);
    assert_ne!(code, 0);
    assert!(stderr.contains("RAID5_INSUFFICIENT_MEMBERS"), "{stderr}");
}

#[test]
fn luks1_and_luks2_pbkdf2_argon2id_unlock_and_refuse_wrong_passphrase() {
    let dir = workdir("luks");
    let ext_fx = ext::build_ext4_image(true);
    let mk = [0x4eu8; 64];

    // 1. LUKS1 (PBKDF2-SHA256 + AES-256-XTS)
    let pass1 = "super-secret-luks1-pass!";
    let wrong1 = "totally-wrong-luks1-pass!";
    let luks1_path = dir.join("luks1.img");
    write_ro(
        &luks1_path,
        &build_luks1_image(pass1.as_bytes(), &mk, &ext_fx.bytes),
    );

    // Missing passphrase -> UNLOCK_FAILED (exit 20)
    let (code, stdout, stderr) = run(&["inspect", "--source", luks1_path.to_str().unwrap()]);
    assert_eq!(code, 20, "stdout={stdout}\nstderr={stderr}");
    assert!(stderr.contains("UNLOCK_FAILED"), "{stderr}");

    // Wrong passphrase -> UNLOCK_FAILED (exit 20), never echoed
    let (code, stdout, stderr) = run(&[
        "inspect",
        "--source",
        luks1_path.to_str().unwrap(),
        "--passphrase",
        wrong1,
    ]);
    assert_eq!(code, 20);
    assert!(stderr.contains("UNLOCK_FAILED"), "{stderr}");
    assert_secret_absent(None, &stdout, &stderr, wrong1);

    // Right passphrase via --passphrase-file -> dump matches 100% SHA-256
    let pw1_file = dir.join("pw1.txt");
    fs::write(&pw1_file, format!("{pass1}\n")).unwrap();
    let out1 = dir.join("out_luks1");
    let (code, stdout, stderr) = run(&[
        "dump",
        "--source",
        luks1_path.to_str().unwrap(),
        "--passphrase-file",
        pw1_file.to_str().unwrap(),
        "--catalog",
        dir.join("luks1.sqlite").to_str().unwrap(),
        "--target",
        out1.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert_secret_absent(Some(&out1), &stdout, &stderr, pass1);
    assert_eq!(
        sha256_hex(&find_dumped_file(&out1, "live.txt")),
        sha256_hex(&ext_fx.live_data)
    );
    assert_eq!(
        sha256_hex(&find_dumped_file(&out1, "secret.txt")),
        sha256_hex(&ext_fx.secret_data)
    );

    // Raw master key via --key-file works too
    let mk_file = dir.join("mk.bin");
    fs::write(&mk_file, mk).unwrap();
    let insp_mk = run_json(
        &[
            "inspect",
            "--source",
            luks1_path.to_str().unwrap(),
            "--key-file",
            mk_file.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert_eq!(insp_mk["volume"], "luks1");

    // 2. LUKS2 (PBKDF2 slot 0 + Argon2id slot 1, 4096 B sectors, AES-256-XTS)
    let pass_pb = "luks2-pbkdf2-key-alpha";
    let pass_ag = "luks2-argon2id-key-beta";
    let wrong2 = "wrong-luks2-candidate-xyz";
    let luks2_bytes = build_luks2_image(
        pass_pb.as_bytes(),
        pass_ag.as_bytes(),
        &mk,
        4096,
        &ext_fx.bytes,
    );
    let luks2_path = dir.join("luks2.img");
    write_ro(&luks2_path, &luks2_bytes);

    let dev2 = run_json(&["devices", "--source", luks2_path.to_str().unwrap()], &[]);
    assert_eq!(dev2["volumes"][0]["kind"], "luks2");
    assert_eq!(dev2["volumes"][0]["active_keyslots"], 2);

    // Wrong passphrase via env var -> UNLOCK_FAILED (exit 20), not echoed
    let (code, stdout, stderr) = run_with_env(
        &["scan", "--source", luks2_path.to_str().unwrap()],
        &[("NECROFS_PASSPHRASE", wrong2)],
    );
    assert_eq!(code, 20);
    assert!(stderr.contains("UNLOCK_FAILED"), "{stderr}");
    assert_secret_absent(None, &stdout, &stderr, wrong2);

    // Right PBKDF2 passphrase via env var
    let out2_pb = dir.join("out_luks2_pb");
    let (code, stdout, stderr) = run_with_env(
        &[
            "dump",
            "--source",
            luks2_path.to_str().unwrap(),
            "--catalog",
            dir.join("luks2_pb.sqlite").to_str().unwrap(),
            "--target",
            out2_pb.to_str().unwrap(),
            "--json",
        ],
        &[("NECROFS_PASSPHRASE", pass_pb)],
    );
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert_secret_absent(Some(&out2_pb), &stdout, &stderr, pass_pb);
    assert_eq!(
        sha256_hex(&find_dumped_file(&out2_pb, "live.txt")),
        sha256_hex(&ext_fx.live_data)
    );

    // Right Argon2id passphrase via env var (also corrupt primary header to test SKUL backup!)
    let mut luks2_corrupt = luks2_bytes.clone();
    luks2_corrupt[4096] ^= 0xff; // breaks primary checksum & JSON while keeping magic LUKS\xba\xbe
    let luks2_bak_path = dir.join("luks2_bak.img");
    write_ro(&luks2_bak_path, &luks2_corrupt);
    let out2_ag = dir.join("out_luks2_ag");
    let (code, stdout, stderr) = run_with_env(
        &[
            "dump",
            "--source",
            luks2_bak_path.to_str().unwrap(),
            "--catalog",
            dir.join("luks2_ag.sqlite").to_str().unwrap(),
            "--target",
            out2_ag.to_str().unwrap(),
            "--json",
        ],
        &[("NECROFS_PASSPHRASE", pass_ag)],
    );
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert_secret_absent(Some(&out2_ag), &stdout, &stderr, pass_ag);
    assert_eq!(
        sha256_hex(&find_dumped_file(&out2_ag, "secret.txt")),
        sha256_hex(&ext_fx.secret_data)
    );

    // 3. Stacked GPT partition 1 -> LUKS2 -> Ext4
    let gpt = ntfs::wrap_gpt(&luks2_bytes);
    let gpt_path = dir.join("gpt_luks2.img");
    write_ro(&gpt_path, &gpt);
    let out_gpt = dir.join("out_gpt_luks2");
    let (code, stdout, stderr) = run_with_env(
        &[
            "dump",
            "--source",
            gpt_path.to_str().unwrap(),
            "--partition",
            "1",
            "--catalog",
            dir.join("gpt_luks2.sqlite").to_str().unwrap(),
            "--target",
            out_gpt.to_str().unwrap(),
            "--json",
        ],
        &[("NECROFS_PASSPHRASE", pass_ag)],
    );
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert_eq!(
        sha256_hex(&find_dumped_file(&out_gpt, "live.txt")),
        sha256_hex(&ext_fx.live_data)
    );
}

#[test]
fn bitlocker_recovery_password_unlock_and_honest_refusals() {
    let dir = workdir("bitlocker");
    let mut b = ntfs::NtfsBuilder::new("SECWIN");
    let payload = b"BITLOCKER-DECRYPTED-NTFS-EVIDENCE-PAYLOAD!".repeat(25);
    b.add_resident_file(5, "hello.txt", b"bitlocker resident hello");
    b.add_non_resident_file(5, "evidence.bin", &payload, 2);
    let ntfs_bytes = b.finish();

    let right_key_16: [u8; 16] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01,
        0x02,
    ];
    let wrong_key_16: [u8; 16] = [0x01; 16];
    let right_pw = recovery_password_from_key(&right_key_16);
    let wrong_pw = recovery_password_from_key(&wrong_key_16);

    let bl_img = build_bitlocker_image(0x8005, true, &right_key_16, &ntfs_bytes);
    let bl_path = dir.join("bitlocker_xts256.img");
    write_ro(&bl_path, &bl_img);

    let dev = run_json(&["devices", "--source", bl_path.to_str().unwrap()], &[]);
    assert_eq!(dev["volumes"][0]["kind"], "bitlocker");
    assert_eq!(dev["volumes"][0]["encryption_method"], "aes-256-xts");
    assert_eq!(dev["volumes"][0]["recovery_protector_count"], 1);

    // Wrong recovery password -> UNLOCK_FAILED (exit 20), never echoed
    let (code, stdout, stderr) = run_with_env(
        &["inspect", "--source", bl_path.to_str().unwrap()],
        &[("NECROFS_RECOVERY_KEY", &wrong_pw)],
    );
    assert_eq!(code, 20);
    assert!(stderr.contains("UNLOCK_FAILED"), "{stderr}");
    assert_secret_absent(None, &stdout, &stderr, &wrong_pw);

    // Right recovery password via --recovery-key-file -> scan & dump NTFS 100% SHA-256 match
    let rk_file = dir.join("recovery.txt");
    fs::write(&rk_file, format!("{right_pw}\n")).unwrap();
    let out_bl = dir.join("out_bl");
    let (code, stdout, stderr) = run(&[
        "dump",
        "--source",
        bl_path.to_str().unwrap(),
        "--recovery-key-file",
        rk_file.to_str().unwrap(),
        "--catalog",
        dir.join("bl.sqlite").to_str().unwrap(),
        "--target",
        out_bl.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert_secret_absent(Some(&out_bl), &stdout, &stderr, &right_pw);
    assert_eq!(
        sha256_hex(&find_dumped_file(&out_bl, "hello.txt")),
        sha256_hex(b"bitlocker resident hello")
    );
    assert_eq!(
        sha256_hex(&find_dumped_file(&out_bl, "evidence.bin")),
        sha256_hex(&payload)
    );

    // TPM-only volume (no 0x0800 recovery protector) refused honestly
    let tpm_path = dir.join("bl_tpm_only.img");
    write_ro(
        &tpm_path,
        &build_bitlocker_image(0x8005, false, &right_key_16, &ntfs_bytes),
    );
    let (code, _, stderr) = run_with_env(
        &["inspect", "--source", tpm_path.to_str().unwrap()],
        &[("NECROFS_RECOVERY_KEY", &right_pw)],
    );
    assert_eq!(code, 20);
    assert!(stderr.contains("UNLOCK_FAILED"), "{stderr}");
    assert!(stderr.contains("recovery-password protector"), "{stderr}");

    // Legacy AES-CBC + Elephant diffuser (0x8001) refused honestly
    let ele_path = dir.join("bl_elephant.img");
    write_ro(
        &ele_path,
        &build_bitlocker_image(0x8001, true, &right_key_16, &ntfs_bytes),
    );
    let (code, _, stderr) = run_with_env(
        &["inspect", "--source", ele_path.to_str().unwrap()],
        &[("NECROFS_RECOVERY_KEY", &right_pw)],
    );
    assert_eq!(code, 20);
    assert!(stderr.contains("UNLOCK_FAILED"), "{stderr}");
    assert!(stderr.contains("0x8001"), "{stderr}");
}
