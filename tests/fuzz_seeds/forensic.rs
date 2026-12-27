//! Seed builder copied verbatim from `tests/forensic_containers.rs` for the robustness harness (`tests/fuzz_all.rs`).
//! The original stays in place so its own tests are untouched; only the builders and their checksum helpers are here.
#![allow(dead_code, clippy::all)]

use flate2::{Compression, write::DeflateEncoder};
use sha2::{Digest, Sha256};
use std::io::Write;

fn sha256_bytes(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                0xedb8_8320 ^ (crc >> 1)
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn adler32(bytes: &[u8]) -> u32 {
    let mut s1 = 1u32;
    let mut s2 = 0u32;
    for &b in bytes {
        s1 = (s1 + u32::from(b)) % 65_521;
        s2 = (s2 + s1) % 65_521;
    }
    (s2 << 16) | s1
}

/// Build a valid protective-MBR + primary/backup GPT disk image containing the given partitions.

/// Build a synthetic `aff4:Map` container splitting `raw` into non-zero 4 KiB mapped ranges
/// backed by a deflate-compressed `ImageStream` plus `aff4://Zero` and unmapped sparse gaps.
fn build_synthetic_aff4_map(raw: &[u8]) -> Vec<u8> {
    let chunk_size = 4096usize;
    let mut stream_data = Vec::new();
    let mut stream_idx = Vec::new();
    let mut map_bytes = Vec::new();
    let mut logical_stream_off = 0u64;
    let mut chunk_counter = 0u64;

    for (blk_idx, slice) in raw.chunks(chunk_size).enumerate() {
        let map_off = (blk_idx * chunk_size) as u64;
        let len = slice.len() as u64;
        if slice.iter().all(|&b| b == 0) {
            if blk_idx % 2 == 0 {
                // Explicit aff4://Zero target (target_id = 1).
                map_bytes.extend_from_slice(&map_off.to_le_bytes());
                map_bytes.extend_from_slice(&len.to_le_bytes());
                map_bytes.extend_from_slice(&0u64.to_le_bytes());
                map_bytes.extend_from_slice(&1u32.to_le_bytes());
            }
            // Odd zero blocks left unmapped (sparse gap -> zeros).
            continue;
        }
        // Raw DEFLATE (RFC 1951) to also exercise raw deflate fallback alongside zlib!
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(slice).unwrap();
        let comp = enc.finish().unwrap();
        let stored = if comp.len() < slice.len() {
            comp
        } else {
            slice.to_vec()
        };
        let bevy_off = stream_data.len() as u64;
        stream_data.extend_from_slice(&stored);
        stream_idx.extend_from_slice(&bevy_off.to_le_bytes());
        stream_idx.extend_from_slice(&(stored.len() as u32).to_le_bytes());

        map_bytes.extend_from_slice(&map_off.to_le_bytes());
        map_bytes.extend_from_slice(&len.to_le_bytes());
        map_bytes.extend_from_slice(&logical_stream_off.to_le_bytes());
        map_bytes.extend_from_slice(&0u32.to_le_bytes());
        logical_stream_off += len;
        chunk_counter += 1;
    }

    let container_urn = "aff4://test-map-container";
    let stream_urn = "aff4://test-map-container/backing";
    let map_urn = "aff4://test-map-container/image";
    let idx_txt = format!("{stream_urn}\naff4://Zero\n");
    let total_size = raw.len();
    let sha256 = sha256_bytes(raw);

    let turtle = format!(
        "@prefix aff4: <http://aff4.org/Schema#> .\n\
         <{container_urn}> a aff4:ZipVolume .\n\
         <{stream_urn}> a aff4:ImageStream ;\n\
             aff4:stored <{container_urn}> ;\n\
             aff4:size {logical_stream_off} ;\n\
             aff4:chunkSize {chunk_size} ;\n\
             aff4:chunksPerSegment {} ;\n\
             aff4:compressionMethod <https://www.ietf.org/rfc/rfc1951.txt> .\n\
         <{map_urn}> a aff4:DiskImage, aff4:Map ;\n\
             aff4:stored <{container_urn}> ;\n\
             aff4:size {total_size} ;\n\
             aff4:hash \"{sha256}\"^^aff4:SHA256 .\n",
        chunk_counter.max(1)
    );

    let desc = format!("{container_urn}\n");
    build_simple_zip(&[
        ("container.description", desc.as_bytes(), 0, false),
        ("backing/00000000", &stream_data, 0, false),
        ("backing/00000000.index", &stream_idx, 0, false),
        ("image/idx", idx_txt.as_bytes(), 0, false),
        ("image/map", &map_bytes, 0, false),
        ("information.turtle", turtle.as_bytes(), 8, false),
    ])
}

/// Build a standard 32-bit ZIP archive for synthetic tests (supports stored & deflate and flags).
fn build_simple_zip(entries: &[(&str, &[u8], u16, bool)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();
    for &(name, data, method, encrypted) in entries {
        let flags: u16 = if encrypted { 1 } else { 0 };
        let comp = match method {
            0 => data.to_vec(),
            8 => {
                let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
                enc.write_all(data).unwrap();
                enc.finish().unwrap()
            }
            _ => panic!("unsupported test zip method"),
        };
        let crc = crc32(data);
        let local_off = out.len() as u32;
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&comp);

        cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&flags.to_le_bytes());
        cd.extend_from_slice(&method.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes()); // extra
        cd.extend_from_slice(&0u16.to_le_bytes()); // comment
        cd.extend_from_slice(&0u16.to_le_bytes()); // disk
        cd.extend_from_slice(&0u16.to_le_bytes()); // int attr
        cd.extend_from_slice(&0u32.to_le_bytes()); // ext attr
        cd.extend_from_slice(&local_off.to_le_bytes());
        cd.extend_from_slice(name.as_bytes());
    }
    let cd_off = out.len() as u32;
    let cd_size = cd.len() as u32;
    out.extend_from_slice(&cd);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// A synthetic AFF4 `aff4:Map` container wrapping `raw`.
pub fn aff4_map(raw: &[u8]) -> Vec<u8> {
    build_synthetic_aff4_map(raw)
}

/// A plain ZIP archive (no AFF4 metadata).
pub fn simple_zip(entries: &[(&str, &[u8], u16, bool)]) -> Vec<u8> {
    build_simple_zip(entries)
}
