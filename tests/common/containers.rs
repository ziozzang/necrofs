//! Synthetic virtual disk container builders for unit and integration tests.
//!
//! Built strictly from public format specifications (Microsoft VHD / `[MS-VHDX]`,
//! QEMU QCOW/QCOW2, VMware VMDK, VirtualBox VDI, Apple UDIF DMG). No external tools,
//! no mounts, no devices, and zero GPL source code.
#![allow(dead_code)]

use flate2::{
    Compression,
    write::{DeflateEncoder, ZlibEncoder},
};
use std::io::Write;

const SECTOR: usize = 512;
const MIB: usize = 1 << 20;

fn vhd_checksum(buf: &[u8], skip: usize) -> u32 {
    let mut sum: u32 = 0;
    for (i, &b) in buf.iter().enumerate() {
        if !(skip..skip + 4).contains(&i) {
            sum = sum.wrapping_add(u32::from(b));
        }
    }
    !sum
}

fn crc32c_zeroed(buf: &[u8], skip: usize) -> u32 {
    let mut crc = crc32c::crc32c(&buf[..skip]);
    crc = crc32c::crc32c_append(crc, &[0u8; 4]);
    crc32c::crc32c_append(crc, &buf[skip + 4..])
}

fn put_be32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_be_bytes());
}
fn put_be64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_be_bytes());
}
fn put_le16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn put_le32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn put_le64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

fn vhd_footer(virtual_size: u64, disk_type: u32, data_offset: u64) -> [u8; 512] {
    let mut f = [0u8; 512];
    f[..8].copy_from_slice(b"conectix");
    put_be32(&mut f, 0x08, 2);
    put_be32(&mut f, 0x0C, 0x0001_0000);
    put_be64(&mut f, 0x10, data_offset);
    f[0x1C..0x20].copy_from_slice(b"ncfs");
    put_be32(&mut f, 0x20, 0x0001_0000);
    f[0x24..0x28].copy_from_slice(b"Wi2k");
    put_be64(&mut f, 0x28, virtual_size);
    put_be64(&mut f, 0x30, virtual_size);
    put_be32(&mut f, 0x3C, disk_type);
    f[0x44..0x54].copy_from_slice(&[0x4E; 16]);
    let sum = vhd_checksum(&f, 0x40);
    put_be32(&mut f, 0x40, sum);
    f
}

/// Build a fixed VHD wrapping `raw`.
pub fn build_vhd_fixed(raw: &[u8]) -> Vec<u8> {
    let padded_len = raw.len().next_multiple_of(SECTOR);
    let mut out = Vec::with_capacity(padded_len + SECTOR);
    out.extend_from_slice(raw);
    out.resize(padded_len, 0);
    out.extend_from_slice(&vhd_footer(padded_len as u64, 2, u64::MAX));
    out
}

/// Build a dynamic VHD wrapping `raw` with sparse all-zero blocks omitted.
pub fn build_vhd_dynamic(raw: &[u8], block_size: usize) -> Vec<u8> {
    let padded_len = raw.len().next_multiple_of(block_size);
    let blocks = padded_len / block_size;
    let footer = vhd_footer(raw.len() as u64, 3, SECTOR as u64);

    let mut dyn_hdr = [0u8; 1024];
    dyn_hdr[..8].copy_from_slice(b"cxsparse");
    put_be64(&mut dyn_hdr, 0x08, u64::MAX);
    let bat_offset = (SECTOR + 1024) as u64;
    put_be64(&mut dyn_hdr, 0x10, bat_offset);
    put_be32(&mut dyn_hdr, 0x18, 0x0001_0000);
    put_be32(&mut dyn_hdr, 0x1C, blocks as u32);
    put_be32(&mut dyn_hdr, 0x20, block_size as u32);
    let sum = vhd_checksum(&dyn_hdr, 0x24);
    put_be32(&mut dyn_hdr, 0x24, sum);

    let bat_bytes = (blocks * 4).next_multiple_of(SECTOR);
    let bitmap_bytes = (block_size / SECTOR).div_ceil(8).next_multiple_of(SECTOR);
    let mut out = Vec::new();
    out.extend_from_slice(&footer);
    out.extend_from_slice(&dyn_hdr);
    let bat_pos = out.len();
    out.resize(bat_pos + bat_bytes, 0xFF);

    for i in 0..blocks {
        let start = i * block_size;
        let end = (start + block_size).min(raw.len());
        let slice = &raw[start..end];
        if slice.iter().all(|&b| b == 0) {
            continue;
        }
        let sector = (out.len() / SECTOR) as u32;
        put_be32(&mut out, bat_pos + i * 4, sector);
        let mut bitmap = vec![0u8; bitmap_bytes];
        let mut block = vec![0u8; block_size];
        block[..slice.len()].copy_from_slice(slice);
        // Mark only non-zero sectors present in the MSB-first sector bitmap to exercise it.
        for s in 0..(block_size / SECTOR) {
            if block[s * SECTOR..(s + 1) * SECTOR].iter().any(|&b| b != 0) {
                bitmap[s / 8] |= 0x80 >> (s % 8);
            }
        }
        out.extend_from_slice(&bitmap);
        out.extend_from_slice(&block);
    }
    out.extend_from_slice(&footer);
    out
}

/// Build a differencing VHD footer (type 4) for honest refusal testing.
pub fn build_vhd_differencing() -> Vec<u8> {
    let mut out = vec![0u8; SECTOR];
    out.extend_from_slice(&vhd_footer(4096, 4, SECTOR as u64));
    out
}

/// Build a dynamic (or fixed) VHDX image wrapping `raw`.
pub fn build_vhdx(
    raw: &[u8],
    block_size: usize,
    fixed: bool,
    has_parent: bool,
    log_guid: [u8; 16],
) -> Vec<u8> {
    let virtual_size = raw.len().max(SECTOR) as u64;
    let logical_sector = 512u32;
    let chunk_ratio = ((1u64 << 23) * u64::from(logical_sector)) / block_size as u64;
    let payload_blocks = virtual_size.div_ceil(block_size as u64);
    let bat_entries = payload_blocks + (payload_blocks - 1) / chunk_ratio;
    let bat_len = (bat_entries * 8).next_multiple_of(MIB as u64);

    let bat_off = MIB as u64;
    let meta_off = bat_off + bat_len;
    let meta_len = MIB as u64;
    let mut data_cursor = meta_off + meta_len;

    let mut out = vec![0u8; data_cursor as usize];
    out[..8].copy_from_slice(b"vhdxfile");

    // Header 1 (seq 1) and Header 2 (seq 2, active).
    for (off, seq) in [(0x1_0000usize, 1u64), (0x2_0000usize, 2u64)] {
        let h = &mut out[off..off + 4096];
        h[..4].copy_from_slice(b"head");
        put_le64(h, 0x08, seq);
        h[0x30..0x40].copy_from_slice(&log_guid);
        put_le16(h, 0x40, 0);
        put_le16(h, 0x42, 1);
        let crc = crc32c_zeroed(h, 0x04);
        put_le32(h, 0x04, crc);
    }

    // Region table 1 & 2.
    let guid_bat: [u8; 16] = [
        0x66, 0x77, 0xc2, 0x2d, 0x23, 0xf6, 0x00, 0x42, 0x9d, 0x64, 0x11, 0x5e, 0x9b, 0xfd, 0x4a,
        0x08,
    ];
    let guid_meta: [u8; 16] = [
        0x06, 0xa2, 0x7c, 0x8b, 0x90, 0x47, 0x9a, 0x4b, 0xb8, 0xfe, 0x57, 0x5f, 0x05, 0x0f, 0x88,
        0x6e,
    ];
    for off in [0x3_0000usize, 0x4_0000usize] {
        let r = &mut out[off..off + 65536];
        r[..4].copy_from_slice(b"regi");
        put_le32(r, 0x08, 2);
        r[0x10..0x20].copy_from_slice(&guid_bat);
        put_le64(r, 0x20, bat_off);
        put_le32(r, 0x28, bat_len as u32);
        put_le32(r, 0x2C, 1);
        r[0x30..0x40].copy_from_slice(&guid_meta);
        put_le64(r, 0x40, meta_off);
        put_le32(r, 0x48, meta_len as u32);
        put_le32(r, 0x4C, 1);
        let crc = crc32c_zeroed(r, 0x04);
        put_le32(r, 0x04, crc);
    }

    // Metadata region.
    let guid_params: [u8; 16] = [
        0x37, 0x67, 0xa1, 0xca, 0x36, 0xfa, 0x43, 0x4d, 0xb3, 0xb6, 0x33, 0xf0, 0xaa, 0x44, 0xe7,
        0x6b,
    ];
    let guid_vsize: [u8; 16] = [
        0x24, 0x42, 0xa5, 0x2f, 0x1b, 0xcd, 0x76, 0x48, 0xb2, 0x11, 0x5d, 0xbe, 0xd8, 0x3b, 0xf4,
        0xb8,
    ];
    let guid_lsec: [u8; 16] = [
        0x1d, 0xbf, 0x41, 0x81, 0x6f, 0xa9, 0x09, 0x47, 0xba, 0x47, 0xf2, 0x33, 0xa8, 0xfa, 0xab,
        0x5f,
    ];
    let m = &mut out[meta_off as usize..(meta_off + meta_len) as usize];
    m[..8].copy_from_slice(b"metadata");
    put_le16(m, 0x0A, 3);
    // Item 0: File Parameters (offset 0x10000, len 8)
    m[0x20..0x30].copy_from_slice(&guid_params);
    put_le32(m, 0x30, 0x1_0000);
    put_le32(m, 0x34, 8);
    put_le32(m, 0x38, 0x04);
    put_le32(m, 0x1_0000, block_size as u32);
    put_le32(m, 0x1_0004, u32::from(fixed) | (u32::from(has_parent) << 1));
    // Item 1: Virtual Disk Size (offset 0x10010, len 8)
    m[0x40..0x50].copy_from_slice(&guid_vsize);
    put_le32(m, 0x50, 0x1_0010);
    put_le32(m, 0x54, 8);
    put_le32(m, 0x58, 0x06);
    put_le64(m, 0x1_0010, virtual_size);
    // Item 2: Logical Sector Size (offset 0x10020, len 4)
    m[0x60..0x70].copy_from_slice(&guid_lsec);
    put_le32(m, 0x70, 0x1_0020);
    put_le32(m, 0x74, 4);
    put_le32(m, 0x78, 0x06);
    put_le32(m, 0x1_0020, logical_sector);

    // Payload blocks and BAT entries.
    for p in 0..payload_blocks as usize {
        let start = p * block_size;
        let end = (start + block_size).min(raw.len());
        let slice = &raw[start..end];
        if !fixed && slice.iter().all(|&b| b == 0) {
            continue; // BAT entry stays 0 = NOT_PRESENT
        }
        let bat_idx = p + p / chunk_ratio as usize;
        let entry = (data_cursor & !0xF_FFFFu64) | 6;
        put_le64(&mut out, bat_off as usize + bat_idx * 8, entry);
        let mut block = vec![0u8; block_size];
        block[..slice.len()].copy_from_slice(slice);
        out.extend_from_slice(&block);
        data_cursor += block_size as u64;
    }
    out
}

/// Build a QCOW2 v3 (or v2) image wrapping `raw` with optional deflate-compressed and zero clusters.
pub fn build_qcow2(
    raw: &[u8],
    cluster_bits: u32,
    version: u32,
    compress_every_other: bool,
    dirty: bool,
) -> Vec<u8> {
    let cluster_size = 1usize << cluster_bits;
    let l2_entries = cluster_size / 8;
    let virtual_size = raw.len() as u64;
    let num_clusters = raw.len().div_ceil(cluster_size);
    let l1_size = num_clusters.div_ceil(l2_entries);

    let l1_offset = cluster_size as u64;
    let l1_clusters = (l1_size * 8).div_ceil(cluster_size).max(1);
    let mut out = vec![0u8; (1 + l1_clusters) * cluster_size];

    out[..4].copy_from_slice(b"QFI\xfb");
    put_be32(&mut out, 0x04, version);
    put_be32(&mut out, 0x14, cluster_bits);
    put_be64(&mut out, 0x18, virtual_size);
    put_be32(&mut out, 0x20, 0);
    put_be32(&mut out, 0x24, l1_size as u32);
    put_be64(&mut out, 0x28, l1_offset);
    if version == 3 {
        put_be64(&mut out, 0x48, u64::from(dirty));
        put_be32(&mut out, 0x60, 4);
        put_be32(&mut out, 0x64, 104);
    }

    let x = 62 - (cluster_bits - 8);
    for l1_idx in 0..l1_size {
        let c_start = l1_idx * l2_entries;
        let c_end = (c_start + l2_entries).min(num_clusters);
        let l2_off = out.len() as u64;
        out.resize(out.len() + cluster_size, 0);
        put_be64(&mut out, l1_offset as usize + l1_idx * 8, l2_off);

        for c in c_start..c_end {
            let start = c * cluster_size;
            let end = (start + cluster_size).min(raw.len());
            let mut cluster = vec![0u8; cluster_size];
            cluster[..end - start].copy_from_slice(&raw[start..end]);
            let l2_idx = c - c_start;
            if cluster.iter().all(|&b| b == 0) {
                // Mark alternating zero clusters explicitly with L2 zero bit or unallocated.
                if c % 2 == 0 {
                    put_be64(&mut out, l2_off as usize + l2_idx * 8, 1);
                }
                continue;
            }
            if compress_every_other && c % 2 == 1 {
                let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
                enc.write_all(&cluster).unwrap();
                let deflated = enc.finish().unwrap();
                let coff = out.len() as u64;
                let nb_sectors = deflated.len().div_ceil(SECTOR).max(1) as u64;
                let padded = (nb_sectors as usize) * SECTOR;
                out.extend_from_slice(&deflated);
                out.resize(out.len() + (padded - deflated.len()), 0);
                let entry = (1u64 << 62) | ((nb_sectors - 1) << x) | coff;
                put_be64(&mut out, l2_off as usize + l2_idx * 8, entry);
            } else {
                let off = out.len() as u64;
                out.extend_from_slice(&cluster);
                put_be64(&mut out, l2_off as usize + l2_idx * 8, off);
            }
        }
    }
    out
}

/// Build a QCOW1 image wrapping `raw` with optional compressed clusters.
pub fn build_qcow1(raw: &[u8], cluster_bits: u32, compress: bool) -> Vec<u8> {
    let cluster_size = 1usize << cluster_bits;
    let l2_bits = 6u32;
    let l2_entries = 1usize << l2_bits;
    let num_clusters = raw.len().div_ceil(cluster_size);
    let l1_size = num_clusters.div_ceil(l2_entries);
    let l1_offset = cluster_size as u64;
    let mut out = vec![0u8; cluster_size * 2];
    out[..4].copy_from_slice(b"QFI\xfb");
    put_be32(&mut out, 0x04, 1);
    put_be64(&mut out, 0x18, raw.len() as u64);
    out[0x20] = cluster_bits as u8;
    out[0x21] = l2_bits as u8;
    put_be32(&mut out, 0x24, 0);
    put_be64(&mut out, 0x28, l1_offset);

    let shift = 63 - cluster_bits;
    for l1_idx in 0..l1_size {
        let l2_off = out.len() as u64;
        out.resize(out.len() + l2_entries * 8, 0);
        put_be64(&mut out, l1_offset as usize + l1_idx * 8, l2_off);
        let c_start = l1_idx * l2_entries;
        let c_end = (c_start + l2_entries).min(num_clusters);
        for c in c_start..c_end {
            let start = c * cluster_size;
            let end = (start + cluster_size).min(raw.len());
            let mut cluster = vec![0u8; cluster_size];
            cluster[..end - start].copy_from_slice(&raw[start..end]);
            if cluster.iter().all(|&b| b == 0) {
                continue;
            }
            let l2_idx = c - c_start;
            if compress {
                let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
                enc.write_all(&cluster).unwrap();
                let deflated = enc.finish().unwrap();
                let coff = out.len() as u64;
                out.extend_from_slice(&deflated);
                let entry = (1u64 << 63) | ((deflated.len() as u64) << shift) | coff;
                put_be64(&mut out, l2_off as usize + l2_idx * 8, entry);
            } else {
                let off = out.len() as u64;
                out.extend_from_slice(&cluster);
                put_be64(&mut out, l2_off as usize + l2_idx * 8, off);
            }
        }
    }
    out
}

/// Build a VMware `monolithicSparse` or `streamOptimized` VMDK wrapping `raw`.
pub fn build_vmdk_sparse(raw: &[u8], grain_sectors: u64, stream_optimized: bool) -> Vec<u8> {
    let grain_bytes = grain_sectors as usize * SECTOR;
    let padded_len = raw.len().next_multiple_of(grain_bytes);
    let capacity = (padded_len / SECTOR) as u64;
    let num_gtes = 512u32;
    let num_grains = padded_len / grain_bytes;
    let gd_entries = num_grains.div_ceil(num_gtes as usize);

    let mut out = vec![0u8; SECTOR];
    let write_hdr = |buf: &mut [u8], gd_off: u64| {
        buf[..4].copy_from_slice(b"KDMV");
        put_le32(buf, 0x04, if stream_optimized { 3 } else { 1 });
        let flags = if stream_optimized {
            (1u32 << 16) | (1u32 << 17) | 1
        } else {
            1
        };
        put_le32(buf, 0x08, flags);
        put_le64(buf, 0x0C, capacity);
        put_le64(buf, 0x14, grain_sectors);
        put_le32(buf, 0x2C, num_gtes);
        put_le64(buf, 0x38, gd_off);
        put_le64(buf, 0x40, 2); // overhead sectors
        put_le16(buf, 0x4D, u16::from(stream_optimized));
    };

    if stream_optimized {
        write_hdr(&mut out[..SECTOR], u64::MAX);
        out.resize(2 * SECTOR, 0); // metadata padding to honor overhead=2
        let mut gd = vec![0u32; gd_entries];
        for (gd_idx, gd_slot) in gd.iter_mut().enumerate().take(gd_entries) {
            let mut gt = vec![0u32; num_gtes as usize];
            let g_start = gd_idx * num_gtes as usize;
            let g_end = (g_start + num_gtes as usize).min(num_grains);
            let mut any = false;
            for g in g_start..g_end {
                let start = g * grain_bytes;
                let end = (start + grain_bytes).min(raw.len());
                let mut grain = vec![0u8; grain_bytes];
                grain[..end - start].copy_from_slice(&raw[start..end]);
                if grain.iter().all(|&b| b == 0) {
                    continue;
                }
                any = true;
                let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
                enc.write_all(&grain).unwrap();
                let z = enc.finish().unwrap();
                let marker_sec = (out.len() / SECTOR) as u32;
                gt[g - g_start] = marker_sec;
                let mut marker = [0u8; 12];
                put_le64(&mut marker, 0, g as u64 * grain_sectors);
                put_le32(&mut marker, 8, z.len() as u32);
                out.extend_from_slice(&marker);
                out.extend_from_slice(&z);
                let rem = out.len() % SECTOR;
                if rem != 0 {
                    out.resize(out.len() + (SECTOR - rem), 0);
                }
            }
            if any {
                let gt_sec = (out.len() / SECTOR) as u32;
                *gd_slot = gt_sec;
                for entry in gt {
                    out.extend_from_slice(&entry.to_le_bytes());
                }
            }
        }
        let gd_sec = (out.len() / SECTOR) as u64;
        for entry in gd {
            out.extend_from_slice(&entry.to_le_bytes());
        }
        let rem = out.len() % SECTOR;
        if rem != 0 {
            out.resize(out.len() + (SECTOR - rem), 0);
        }
        // Footer marker (type 3), footer header, EOS marker (type 0).
        let mut fmarker = [0u8; SECTOR];
        put_le32(&mut fmarker, 12, 3);
        out.extend_from_slice(&fmarker);
        let mut fhdr = [0u8; SECTOR];
        write_hdr(&mut fhdr, gd_sec);
        out.extend_from_slice(&fhdr);
        out.extend_from_slice(&[0u8; SECTOR]);
    } else {
        let gd_sec = 2u64;
        write_hdr(&mut out[..SECTOR], gd_sec);
        out.resize(2 * SECTOR, 0);
        let gd_bytes = (gd_entries * 4).next_multiple_of(SECTOR);
        let gd_pos = out.len();
        out.resize(gd_pos + gd_bytes, 0);
        for gd_idx in 0..gd_entries {
            let gt_sec = (out.len() / SECTOR) as u32;
            put_le32(&mut out, gd_pos + gd_idx * 4, gt_sec);
            let gt_pos = out.len();
            out.resize(gt_pos + num_gtes as usize * 4, 0);
            let g_start = gd_idx * num_gtes as usize;
            let g_end = (g_start + num_gtes as usize).min(num_grains);
            for g in g_start..g_end {
                let start = g * grain_bytes;
                let end = (start + grain_bytes).min(raw.len());
                let mut grain = vec![0u8; grain_bytes];
                grain[..end - start].copy_from_slice(&raw[start..end]);
                if grain.iter().all(|&b| b == 0) {
                    continue;
                }
                let sec = (out.len() / SECTOR) as u32;
                put_le32(&mut out, gt_pos + (g - g_start) * 4, sec);
                out.extend_from_slice(&grain);
            }
        }
    }
    out
}

/// Build a VirtualBox VDI v1.1 image (fixed or dynamic).
pub fn build_vdi(raw: &[u8], block_size: usize, fixed: bool) -> Vec<u8> {
    let padded_len = raw.len().next_multiple_of(block_size);
    let cblocks = padded_len / block_size;
    let map_offset = 512usize;
    let map_bytes = (cblocks * 4).next_multiple_of(SECTOR);
    let data_offset = map_offset + if fixed { 0 } else { map_bytes };

    let mut out = vec![0u8; data_offset];
    let banner = b"<<< Oracle VM VirtualBox Disk Image >>>\n";
    out[..banner.len()].copy_from_slice(banner);
    put_le32(&mut out, 0x40, 0xbeda_107f);
    put_le32(&mut out, 0x44, 0x0001_0001);
    put_le32(&mut out, 0x48, 0x190);
    put_le32(&mut out, 0x4C, if fixed { 2 } else { 1 });
    put_le32(&mut out, 0x154, map_offset as u32);
    put_le32(&mut out, 0x158, data_offset as u32);
    put_le32(&mut out, 0x16C, SECTOR as u32);
    put_le64(&mut out, 0x170, raw.len() as u64);
    put_le32(&mut out, 0x178, block_size as u32);
    put_le32(&mut out, 0x17C, 0);
    put_le32(&mut out, 0x180, cblocks as u32);

    if fixed {
        out.extend_from_slice(raw);
    } else {
        out[map_offset..map_offset + cblocks * 4].fill(0xFF);
        let mut phys = 0u32;
        for i in 0..cblocks {
            let start = i * block_size;
            let end = (start + block_size).min(raw.len());
            let mut block = vec![0u8; block_size];
            block[..end - start].copy_from_slice(&raw[start..end]);
            if block.iter().all(|&b| b == 0) {
                if i % 2 == 0 {
                    put_le32(&mut out, map_offset + i * 4, 0xFFFF_FFFE); // zero marker
                }
                continue;
            }
            put_le32(&mut out, map_offset + i * 4, phys);
            phys += 1;
            out.extend_from_slice(&block);
        }
        put_le32(&mut out, 0x184, phys);
    }
    out
}

fn encode_lzvn_literals(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let take = (data.len() - pos).min(255);
        if take <= 15 {
            out.push(0xE0 | take as u8);
        } else {
            out.push(0xE0);
            out.push((take - 16) as u8);
        }
        out.extend_from_slice(&data[pos..pos + take]);
        pos += take;
    }
    out.push(0x06);
    out
}

fn encode_lzfse_bvxn(data: &[u8]) -> Vec<u8> {
    let lzvn = encode_lzvn_literals(data);
    let mut out = Vec::new();
    out.extend_from_slice(b"bvxn");
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&(lzvn.len() as u32).to_le_bytes());
    out.extend_from_slice(&lzvn);
    out.extend_from_slice(b"bvx$");
    out
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if out.len() % 77 == 76 {
            out.push('\n');
        }
    }
    out
}

/// Build an Apple UDIF DMG wrapping `raw`, mixing raw, zero, zlib (`0x80000005`), and
/// LZFSE (`0x80000007`) chunks (or a custom chunk codec for unsupported-format testing).
pub fn build_dmg(
    raw: &[u8],
    chunk_sectors: usize,
    use_lzfse: bool,
    force_codec: Option<u32>,
) -> Vec<u8> {
    let chunk_bytes = chunk_sectors * SECTOR;
    let total_sectors = raw.len().div_ceil(SECTOR) as u64;
    let mut data_fork = Vec::new();
    let mut entries: Vec<(u32, u64, u64, u64, u64)> = Vec::new();

    let mut sec = 0u64;
    let mut idx = 0usize;
    while sec < total_sectors {
        let remain_sec = total_sectors - sec;
        let this_sec = remain_sec.min(chunk_sectors as u64);
        let byte_start = sec as usize * SECTOR;
        let byte_end = ((sec + this_sec) as usize * SECTOR).min(raw.len());
        let mut plain = vec![0u8; this_sec as usize * SECTOR];
        plain[..byte_end - byte_start].copy_from_slice(&raw[byte_start..byte_end]);
        let _ = chunk_bytes;

        if let Some(codec) = force_codec {
            let off = data_fork.len() as u64;
            data_fork.extend_from_slice(b"fake");
            entries.push((codec, sec, this_sec, off, 4));
            break;
        } else if plain.iter().all(|&b| b == 0) {
            entries.push((0x0000_0000, sec, this_sec, 0, 0));
        } else if idx.is_multiple_of(3) {
            let off = data_fork.len() as u64;
            data_fork.extend_from_slice(&plain);
            entries.push((0x0000_0001, sec, this_sec, off, plain.len() as u64));
        } else if use_lzfse && idx % 3 == 2 {
            let packed = encode_lzfse_bvxn(&plain);
            let off = data_fork.len() as u64;
            data_fork.extend_from_slice(&packed);
            entries.push((0x8000_0007, sec, this_sec, off, packed.len() as u64));
        } else {
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
            enc.write_all(&plain).unwrap();
            let packed = enc.finish().unwrap();
            let off = data_fork.len() as u64;
            data_fork.extend_from_slice(&packed);
            entries.push((0x8000_0005, sec, this_sec, off, packed.len() as u64));
        }
        sec += this_sec;
        idx += 1;
    }
    // Add comment and terminator entries.
    entries.push((0x7FFF_FFFE, 0, 0, 0, 0));
    entries.push((0xFFFF_FFFF, 0, 0, 0, 0));

    let mut mish = vec![0u8; 204 + entries.len() * 40];
    mish[..4].copy_from_slice(b"mish");
    put_be32(&mut mish, 0x04, 1);
    put_be64(&mut mish, 0x08, 0);
    put_be64(&mut mish, 0x10, total_sectors);
    put_be64(&mut mish, 0x18, 0);
    put_be32(&mut mish, 0xC8, entries.len() as u32);
    for (i, &(kind, snum, slen, off, clen)) in entries.iter().enumerate() {
        let base = 204 + i * 40;
        put_be32(&mut mish, base, kind);
        put_be64(&mut mish, base + 0x08, snum);
        put_be64(&mut mish, base + 0x10, slen);
        put_be64(&mut mish, base + 0x18, off);
        put_be64(&mut mish, base + 0x20, clen);
    }

    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>resource-fork</key>
  <dict>
    <key>blkx</key>
    <array>
      <dict>
        <key>Name</key>
        <string>disk</string>
        <key>Data</key>
        <data>
{}
        </data>
      </dict>
    </array>
  </dict>
</dict>
</plist>"#,
        base64_encode(&mish)
    );
    let data_fork_len = data_fork.len() as u64;
    let xml_offset = data_fork_len;
    let xml_bytes = xml.into_bytes();
    let xml_len = xml_bytes.len() as u64;

    let mut koly = [0u8; SECTOR];
    koly[..4].copy_from_slice(b"koly");
    put_be32(&mut koly, 0x04, 4);
    put_be32(&mut koly, 0x08, 512);
    put_be64(&mut koly, 0x18, 0);
    put_be64(&mut koly, 0x20, data_fork_len);
    put_be64(&mut koly, 0xD8, xml_offset);
    put_be64(&mut koly, 0xE0, xml_len);
    put_be64(&mut koly, 0x1EC, total_sectors);

    let mut out = data_fork;
    out.extend_from_slice(&xml_bytes);
    out.extend_from_slice(&koly);
    out
}
