//! Whole-disk images for tests, built byte by byte from the stored Ext fixtures.
//! Nothing here needs a device, a mount, zstd, Python or any other program.
#![allow(dead_code)]
use sha2::{Digest, Sha256};
use std::{fs, io::Read, path::Path};

pub const MIB: usize = 1 << 20;

/// Decompress a stored fixture image.
pub fn fixture(relative: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(relative);
    let packed = fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut decoder = ruzstd::decoding::StreamingDecoder::new(packed.as_slice()).unwrap();
    let mut image = Vec::new();
    decoder.read_to_end(&mut image).unwrap();
    image
}

/// The files a fixture is expected to yield: (absolute path, size, SHA-256).
pub fn expected(relative: &str) -> Vec<(String, u64, String)> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(relative);
    let oracle: serde_json::Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    oracle["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["path"].as_str().unwrap().to_owned(),
                f["size"].as_u64().unwrap(),
                f["sha256"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

pub fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub fn sha256_file(path: &Path) -> String {
    let mut hash = Sha256::new();
    let mut file = fs::File::open(path).unwrap();
    std::io::copy(&mut file, &mut hash).unwrap();
    format!("{:x}", hash.finalize())
}

/// IEEE CRC-32, as GPT uses it.
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                0xedb8_8320 ^ (crc >> 1)
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn put(image: &mut [u8], at: usize, bytes: &[u8]) {
    image[at..at + bytes.len()].copy_from_slice(bytes);
}

/// Write one entry of a boot record at byte `sector_at`, and the boot signature.
pub fn mbr_entry(
    image: &mut [u8],
    sector_at: usize,
    slot: usize,
    kind: u8,
    start: u32,
    count: u32,
) {
    let at = sector_at + 446 + slot * 16;
    image[at + 4] = kind;
    put(image, at + 8, &start.to_le_bytes());
    put(image, at + 12, &count.to_le_bytes());
    put(image, sector_at + 510, &[0x55, 0xaa]);
}

fn gpt_header(my: u64, other: u64, entries_lba: u64, table: &[u8], last_usable: u64) -> Vec<u8> {
    let mut h = vec![0u8; 512];
    put(&mut h, 0, b"EFI PART");
    put(&mut h, 8, &0x0001_0000u32.to_le_bytes());
    put(&mut h, 12, &92u32.to_le_bytes());
    put(&mut h, 24, &my.to_le_bytes());
    put(&mut h, 32, &other.to_le_bytes());
    put(&mut h, 40, &34u64.to_le_bytes());
    put(&mut h, 48, &last_usable.to_le_bytes());
    put(&mut h, 56, &[0x6e; 16]);
    put(&mut h, 72, &entries_lba.to_le_bytes());
    put(&mut h, 80, &128u32.to_le_bytes());
    put(&mut h, 84, &128u32.to_le_bytes());
    put(&mut h, 88, &crc32(table).to_le_bytes());
    let crc = crc32(&h[..92]);
    put(&mut h, 16, &crc.to_le_bytes());
    h
}

/// The "Linux filesystem data" partition type GUID, in its on-disk byte order.
const LINUX_DATA: [u8; 16] = [
    0xaf, 0x3d, 0xc6, 0x0f, 0x83, 0x84, 0x72, 0x47, 0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47, 0x7d, 0xe4,
];

/// A 512-byte-sector disk with a protective MBR, a GPT and its backup. Each partition
/// is (first byte, contents, name) and is placed as given.
pub fn gpt_disk(total: usize, parts: &[(usize, &[u8], &str)]) -> Vec<u8> {
    let mut image = vec![0u8; total];
    let sectors = (total / 512) as u64;
    let mut table = vec![0u8; 128 * 128];
    for (i, (start, contents, name)) in parts.iter().enumerate() {
        put(&mut image, *start, contents);
        let at = i * 128;
        put(&mut table, at, &LINUX_DATA);
        put(&mut table, at + 16, &[i as u8 + 1; 16]);
        put(&mut table, at + 32, &((start / 512) as u64).to_le_bytes());
        let last = (start + contents.len()) / 512 - 1;
        put(&mut table, at + 40, &(last as u64).to_le_bytes());
        for (k, unit) in name.encode_utf16().enumerate() {
            put(&mut table, at + 56 + 2 * k, &unit.to_le_bytes());
        }
    }
    let backup_table = sectors - 33;
    mbr_entry(
        &mut image,
        0,
        0,
        0xee,
        1,
        u32::try_from(sectors - 1).unwrap(),
    );
    put(
        &mut image,
        512,
        &gpt_header(1, sectors - 1, 2, &table, backup_table - 1),
    );
    put(&mut image, 1024, &table);
    put(&mut image, backup_table as usize * 512, &table);
    put(
        &mut image,
        (sectors as usize - 1) * 512,
        &gpt_header(sectors - 1, 1, backup_table, &table, backup_table - 1),
    );
    image
}

/// A 512-byte-sector disk with an MBR: one primary partition and, inside an extended
/// partition, one logical partition. Each is (first byte, contents).
pub fn mbr_disk(total: usize, primary: (usize, &[u8]), logical: (usize, &[u8])) -> Vec<u8> {
    let mut image = vec![0u8; total];
    put(&mut image, primary.0, primary.1);
    put(&mut image, logical.0, logical.1);
    let sector = |bytes: usize| u32::try_from(bytes / 512).unwrap();
    mbr_entry(
        &mut image,
        0,
        0,
        0x83,
        sector(primary.0),
        sector(primary.1.len()),
    );
    // The extended partition starts one megabyte before the logical one and runs to the end.
    let extended = logical.0 - MIB;
    mbr_entry(
        &mut image,
        0,
        1,
        0x05,
        sector(extended),
        sector(total - extended),
    );
    mbr_entry(
        &mut image,
        extended,
        0,
        0x83,
        sector(MIB),
        sector(logical.1.len()),
    );
    image
}

/// The 512-byte footer that turns a raw disk image into a fixed-size VHD, which
/// Windows can attach as a disk. Layout from Microsoft's "Virtual Hard Disk Image
/// Format Specification": big-endian fields and a ones' complement checksum.
pub fn vhd_footer(size: u64) -> [u8; 512] {
    let mut f = [0u8; 512];
    put(&mut f, 0, b"conectix");
    put(&mut f, 8, &2u32.to_be_bytes());
    put(&mut f, 12, &0x0001_0000u32.to_be_bytes());
    put(&mut f, 16, &u64::MAX.to_be_bytes());
    put(&mut f, 28, b"ncfs");
    put(&mut f, 32, &0x0001_0000u32.to_be_bytes());
    put(&mut f, 36, b"Wi2k");
    put(&mut f, 40, &size.to_be_bytes());
    put(&mut f, 48, &size.to_be_bytes());
    // Geometry by the specification's algorithm.
    let total = (size / 512).min(65535 * 16 * 255);
    let (cylinders, heads, per_track) = if total >= 65535 * 16 * 63 {
        (total / 255 / 16, 16u64, 255u64)
    } else {
        let mut per_track = 17u64;
        let mut cyl_times_heads = total / per_track;
        let mut heads = cyl_times_heads.div_ceil(1024).max(4);
        if cyl_times_heads >= heads * 1024 || heads > 16 {
            per_track = 31;
            heads = 16;
            cyl_times_heads = total / per_track;
        }
        if cyl_times_heads >= heads * 1024 {
            per_track = 63;
            heads = 16;
            cyl_times_heads = total / per_track;
        }
        (cyl_times_heads / heads, heads, per_track)
    };
    put(&mut f, 56, &(cylinders as u16).to_be_bytes());
    f[58] = heads as u8;
    f[59] = per_track as u8;
    put(&mut f, 60, &2u32.to_be_bytes());
    put(&mut f, 68, &[0x4e; 16]);
    let sum: u32 = f.iter().map(|&b| u32::from(b)).sum();
    put(&mut f, 64, &(!sum).to_be_bytes());
    f
}

/// Check a recovered folder against the fixture's expected files. Returns the number
/// of files compared. Panics, naming the file, on the first missing or different one.
pub fn verify_dump(dump: &Path, files: &[(String, u64, String)]) -> usize {
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(dump.join("manifest.json")).unwrap()).unwrap();
    let rows = manifest["files"].as_array().unwrap();
    for (path, size, hash) in files {
        let row = rows
            .iter()
            .find(|r| r["path"] == path.as_str())
            .unwrap_or_else(|| panic!("{path} is missing from the manifest"));
        assert_eq!(row["ok"], true, "{path} is not marked ok");
        let output = row["output"].as_str().unwrap();
        let written = output
            .split('/')
            .fold(dump.to_path_buf(), |dir, part| dir.join(part));
        let bytes = fs::read(&written).unwrap_or_else(|e| panic!("{}: {e}", written.display()));
        assert_eq!(bytes.len() as u64, *size, "{path} has the wrong size");
        assert_eq!(&sha256(&bytes), hash, "{path} has different contents");
    }
    files.len()
}
