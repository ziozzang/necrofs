// Whole-disk images assembled byte by byte. No kernel, mount or partitioning tool takes part.
use std::{
    fs::File,
    io::{Seek, SeekFrom, Write},
    path::Path,
};

pub const MIB: u64 = 1 << 20;

/// One partition: starting byte, table entry number, name and fixture image.
pub struct Part {
    pub start: u64,
    pub name: &'static str,
    pub fixture: &'static str,
}

/// Positioned writes through the portable interface.
pub fn put(mut out: &File, bytes: &[u8], at: u64) {
    out.seek(SeekFrom::Start(at)).expect("seek in disk image");
    out.write_all(bytes).expect("write disk image");
}

/// Decompress a fixture image without an external program.
pub fn unpack(fixture: &str, to: &Path) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(fixture);
    let packed = File::open(path).expect("open fixture");
    let mut image = ruzstd::decoding::StreamingDecoder::new(packed).expect("fixture header");
    std::io::copy(&mut image, &mut File::create(to).expect("new image")).expect("unpack fixture");
}

/// Copy each filesystem into place, leaving zeros sparse, and return their lengths.
pub fn fill(disk: &Path, size: u64, parts: &[Part]) -> Vec<u64> {
    let out = File::create_new(disk).expect("new disk image");
    out.set_len(size).expect("disk size");
    let mut lengths = Vec::new();
    for part in parts {
        let unpacked = disk.with_extension("part");
        unpack(part.fixture, &unpacked);
        let bytes = std::fs::read(&unpacked).expect("read partition");
        for (i, chunk) in bytes.chunks(4096).enumerate() {
            if chunk.iter().any(|b| *b != 0) {
                put(&out, chunk, part.start + i as u64 * 4096);
            }
        }
        lengths.push(bytes.len() as u64);
        std::fs::remove_file(unpacked).expect("remove temporary partition");
    }
    lengths
}

fn mbr_entry(kind: u8, start: u32, sectors: u32) -> [u8; 16] {
    let mut e = [0; 16];
    e[4] = kind;
    e[8..12].copy_from_slice(&start.to_le_bytes());
    e[12..].copy_from_slice(&sectors.to_le_bytes());
    e
}

fn sector(at: u64) -> u32 {
    u32::try_from(at / 512).expect("test disk below 2 TiB")
}

/// The first partition is primary. The others are logical drives in one extended partition.
pub fn mbr(disk: &Path, size: u64, parts: &[Part]) {
    let lengths = fill(disk, size, parts);
    let out = File::options()
        .write(true)
        .open(disk)
        .expect("open disk image");
    let mut boot = [0u8; 512];
    boot[510..].copy_from_slice(&[0x55, 0xaa]);
    boot[446..462].copy_from_slice(&mbr_entry(0x83, sector(parts[0].start), sector(lengths[0])));
    if parts.len() > 1 {
        let base = parts[1].start - MIB / 2;
        boot[462..478].copy_from_slice(&mbr_entry(5, sector(base), sector(size - base)));
        for (i, part) in parts.iter().enumerate().skip(1) {
            let here = part.start - MIB / 2;
            let mut link = [0u8; 512];
            link[510..].copy_from_slice(&[0x55, 0xaa]);
            link[446..462].copy_from_slice(&mbr_entry(0x83, sector(MIB / 2), sector(lengths[i])));
            if let Some(next) = parts.get(i + 1) {
                let next = next.start - MIB / 2;
                link[462..478].copy_from_slice(&mbr_entry(5, sector(next - base), sector(MIB)));
            }
            put(&out, &link, here);
        }
    }
    put(&out, &boot, 0);
}

fn crc(bytes: &[u8]) -> [u8; 4] {
    let mut c = flate2::Crc::new();
    c.update(bytes);
    c.sum().to_le_bytes()
}

/// A protective MBR with primary and backup GPT copies.
pub fn gpt(disk: &Path, size: u64, parts: &[Part]) {
    let lengths = fill(disk, size, parts);
    let out = File::options()
        .write(true)
        .open(disk)
        .expect("open disk image");
    let mut boot = [0u8; 512];
    boot[510..].copy_from_slice(&[0x55, 0xaa]);
    boot[446..462].copy_from_slice(&mbr_entry(0xee, 1, sector(size) - 1));
    put(&out, &boot, 0);
    let mut entries = vec![0u8; 128 * 128];
    for (i, part) in parts.iter().enumerate() {
        let e = &mut entries[i * 128..(i + 1) * 128];
        // Linux filesystem data, then any unique identifier.
        e[..16]
            .copy_from_slice(b"\xaf\x3d\xc6\x0f\x83\x84\x72\x47\x8e\x79\x3d\x69\xd8\x47\x7d\xe4");
        e[16] = i as u8 + 1;
        e[32..40].copy_from_slice(&(part.start / 512).to_le_bytes());
        e[40..48].copy_from_slice(&((part.start + lengths[i]) / 512 - 1).to_le_bytes());
        for (at, unit) in part.name.encode_utf16().take(36).enumerate() {
            e[56 + at * 2..58 + at * 2].copy_from_slice(&unit.to_le_bytes());
        }
    }
    let last = size / 512 - 1;
    for (here, other, table) in [(1, last, 2), (last, 1, last - 32)] {
        let mut h = Vec::new();
        h.write_all(b"EFI PART\0\0\x01\0\x5c\0\0\0\0\0\0\0\0\0\0\0")
            .expect("header");
        for n in [here, other, 34, last - 33] {
            h.extend(n.to_le_bytes());
        }
        h.extend([7; 16]);
        h.extend(table.to_le_bytes());
        h.extend(128u32.to_le_bytes());
        h.extend(128u32.to_le_bytes());
        h.extend(crc(&entries));
        let sum = crc(&h);
        h[16..20].copy_from_slice(&sum);
        put(&out, &h, here * 512);
        put(&out, &entries, table * 512);
    }
}

/// Destroy every partition table without touching the filesystems.
pub fn wipe_tables(disk: &Path) {
    let out = File::options()
        .write(true)
        .open(disk)
        .expect("open disk image");
    let size = out.metadata().expect("disk size").len();
    put(&out, &[0; 34 * 512], 0);
    put(&out, &[0; 33 * 512], size - 33 * 512);
}
