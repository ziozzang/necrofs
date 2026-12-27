//! Seed builder copied verbatim from `tests/smart.rs` for the robustness harness (`tests/fuzz_all.rs`).
//! The original stays in place so its own tests are untouched; only the dump builders are here.
#![allow(dead_code, clippy::all)]

fn put_ascii(buf: &mut [u8], off: usize, len: usize, text: &str) {
    buf[off..off + len].fill(b' ');
    let b = text.as_bytes();
    buf[off..off + b.len().min(len)].copy_from_slice(&b[..b.len().min(len)]);
}

struct NvmeFixture<'a> {
    model: &'a str,
    serial: &'a str,
    firmware: &'a str,
    critical_warning: u8,
    temp_kelvin: u16,
    spare: u8,
    spare_threshold: u8,
    percentage_used: u8,
    data_units_written: u128,
    media_errors: u128,
}

fn build_nvme_dump(f: &NvmeFixture<'_>) -> Vec<u8> {
    let mut out = vec![0u8; 4096 + 512];
    let ctrl = &mut out[..4096];
    ctrl[0..2].copy_from_slice(&0x144Du16.to_le_bytes());
    put_ascii(ctrl, 4, 20, f.serial);
    put_ascii(ctrl, 24, 40, f.model);
    put_ascii(ctrl, 64, 8, f.firmware);
    ctrl[73..76].copy_from_slice(&[0x38, 0x25, 0x00]); // IEEE OUI 002538
    ctrl[516..520].copy_from_slice(&1u32.to_le_bytes());
    ctrl[520..522].copy_from_slice(&(1u16 << 2).to_le_bytes()); // DSM/TRIM

    let log = &mut out[4096..];
    log[0] = f.critical_warning;
    log[1..3].copy_from_slice(&f.temp_kelvin.to_le_bytes());
    log[3] = f.spare;
    log[4] = f.spare_threshold;
    log[5] = f.percentage_used;
    log[32..48].copy_from_slice(&1_000_000u128.to_le_bytes());
    log[48..64].copy_from_slice(&f.data_units_written.to_le_bytes());
    log[112..128].copy_from_slice(&12u128.to_le_bytes());
    log[128..144].copy_from_slice(&345u128.to_le_bytes());
    log[144..160].copy_from_slice(&1u128.to_le_bytes());
    log[160..176].copy_from_slice(&f.media_errors.to_le_bytes());
    out
}

fn write_swapped_ascii(buf: &mut [u8], start_word: usize, end_word: usize, text: &str) {
    let total = (end_word - start_word + 1) * 2;
    let mut padded = vec![b' '; total];
    let bytes = text.as_bytes();
    padded[..bytes.len().min(total)].copy_from_slice(&bytes[..bytes.len().min(total)]);
    for (i, chunk) in padded.as_chunks::<2>().0.iter().enumerate() {
        let off = (start_word + i) * 2;
        buf[off] = chunk[1];
        buf[off + 1] = chunk[0];
    }
}

fn set_word(buf: &mut [u8], word: usize, val: u16) {
    let off = word * 2;
    buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
}

fn finalize_checksum(page: &mut [u8]) {
    let sum = page[..511].iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    page[511] = 0u8.wrapping_sub(sum);
}

fn put_attr(page: &mut [u8], slot: usize, id: u8, flags: u16, val: u8, worst: u8, raw: u64) {
    let off = 2 + slot * 12;
    page[off] = id;
    page[off + 1..off + 3].copy_from_slice(&flags.to_le_bytes());
    page[off + 3] = val;
    page[off + 4] = worst;
    let r = raw.to_le_bytes();
    page[off + 5..off + 11].copy_from_slice(&r[..6]);
}

fn put_thresh(page: &mut [u8], slot: usize, id: u8, thresh: u8) {
    let off = 2 + slot * 12;
    page[off] = id;
    page[off + 1] = thresh;
}

struct AtaFixture<'a> {
    model: &'a str,
    serial: &'a str,
    rotation_word: u16,
    trim: bool,
    reallocated_val: u8,
    reallocated_raw: u64,
    pending_raw: u64,
    offline_uncorr_raw: u64,
    temp_c: u64,
    corrupt_checksum: bool,
}

fn build_ata_dump(f: &AtaFixture<'_>) -> Vec<u8> {
    let mut out = vec![0u8; 512 * 3];
    let ident = &mut out[..512];
    write_swapped_ascii(ident, 10, 19, f.serial);
    write_swapped_ascii(ident, 23, 26, "1.0.0A");
    write_swapped_ascii(ident, 27, 46, f.model);
    set_word(ident, 82, 0x0001);
    set_word(ident, 83, 1 << 10);
    set_word(ident, 85, 0x0001);
    set_word(ident, 87, 1 << 8);
    set_word(ident, 106, 0x4000 | (1 << 13) | 3); // 512 B logical / 4096 B physical
    set_word(ident, 108, 0x5000);
    set_word(ident, 109, 0xC500);
    set_word(ident, 110, 0xABCD);
    set_word(ident, 111, 0x1234);
    let sectors: u64 = 1_953_525_168;
    set_word(ident, 100, (sectors & 0xFFFF) as u16);
    set_word(ident, 101, ((sectors >> 16) & 0xFFFF) as u16);
    set_word(ident, 102, ((sectors >> 32) & 0xFFFF) as u16);
    set_word(ident, 103, ((sectors >> 48) & 0xFFFF) as u16);
    if f.trim {
        set_word(ident, 169, 0x0001);
    }
    set_word(ident, 217, f.rotation_word);

    let data = &mut out[512..1024];
    data[0..2].copy_from_slice(&16u16.to_le_bytes());
    put_attr(
        data,
        0,
        0x05,
        0x0033,
        f.reallocated_val,
        f.reallocated_val,
        f.reallocated_raw,
    );
    put_attr(data, 1, 0x09, 0x0032, 98, 98, 1200);
    put_attr(data, 2, 0x0C, 0x0032, 99, 99, 44);
    put_attr(data, 3, 0xC2, 0x0022, 65, 60, f.temp_c);
    put_attr(data, 4, 0xC5, 0x0012, 100, 100, f.pending_raw);
    put_attr(data, 5, 0xC6, 0x0010, 100, 100, f.offline_uncorr_raw);
    put_attr(data, 6, 0xE7, 0x0013, 92, 92, 0);
    put_attr(data, 7, 0xF1, 0x0032, 100, 100, 1_953_125_000); // ~1.0 TB
    finalize_checksum(data);
    if f.corrupt_checksum {
        data[511] = data[511].wrapping_add(1);
    }

    let thresh = &mut out[1024..1536];
    thresh[0..2].copy_from_slice(&16u16.to_le_bytes());
    put_thresh(thresh, 0, 0x05, 10);
    put_thresh(thresh, 1, 0xE7, 10);
    finalize_checksum(thresh);

    out
}

/// A healthy NVMe dump: 4096-byte Identify Controller followed by the 512-byte SMART log.
pub fn nvme_dump() -> Vec<u8> {
    build_nvme_dump(&NvmeFixture {
        model: "Samsung SSD 990 PRO 2TB",
        serial: "S71JNJ0W000001",
        firmware: "4B2QJXD7",
        critical_warning: 0,
        temp_kelvin: 308,
        spare: 100,
        spare_threshold: 10,
        percentage_used: 12,
        data_units_written: 10_000_000,
        media_errors: 0,
    })
}

/// A healthy ATA dump: IDENTIFY DEVICE, SMART data and thresholds (512 bytes each).
pub fn ata_dump() -> Vec<u8> {
    build_ata_dump(&AtaFixture {
        model: "Crucial MX500 1TB",
        serial: "2100E1234567",
        rotation_word: 0x0001,
        trim: true,
        reallocated_val: 100,
        reallocated_raw: 0,
        pending_raw: 0,
        offline_uncorr_raw: 0,
        temp_c: 33,
        corrupt_checksum: false,
    })
}
