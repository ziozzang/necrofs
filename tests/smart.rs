//! Integration tests for `necrofs smart` and S.M.A.R.T. health assessment.
//!
//! Strictly avoids touching real `/dev` devices: feeds synthetic NVMe 2.0 and ATA/ACS-4 binary
//! buffers via `--from-dump`, and checks that regular `.img` files report `NOT_A_PHYSICAL_DISK`
//! with 0 bytes written (including under `--agent`).

use serde_json::Value;
use std::fs;
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_necrofs");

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

fn parse_agent_result(stdout: &[u8]) -> Value {
    let text = String::from_utf8(stdout.to_vec()).unwrap();
    let lines: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(
        lines.len() >= 2,
        "expected start + result NDJSON lines: {text}"
    );
    assert_eq!(lines[0]["event"], "start");
    let last = lines.last().unwrap().clone();
    assert_eq!(last["event"], "result");
    last
}

#[test]
fn nvme_healthy_and_failing_dumps_report_expected_telemetry() {
    let tmp = tempfile::tempdir().unwrap();
    let healthy_path = tmp.path().join("nvme_ok.bin");
    fs::write(
        &healthy_path,
        build_nvme_dump(&NvmeFixture {
            model: "Samsung SSD 990 PRO 2TB",
            serial: "S71JNJ0W000001",
            firmware: "4B2QJXD7",
            critical_warning: 0,
            temp_kelvin: 308, // 35 C
            spare: 100,
            spare_threshold: 10,
            percentage_used: 12,
            data_units_written: 10_000_000, // 5.12 TB
            media_errors: 0,
        }),
    )
    .unwrap();

    let out = Command::new(BIN)
        .args(["smart", "--from-dump"])
        .arg(&healthy_path)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let j: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(j["protocol"], "nvme");
    assert_eq!(j["status"], "HEALTHY");
    assert_eq!(j["supported"], true);
    assert_eq!(j["hardware"]["model"], "Samsung SSD 990 PRO 2TB");
    assert_eq!(j["hardware"]["serial"], "S71JNJ0W000001");
    assert_eq!(j["hardware"]["firmware"], "4B2QJXD7");
    assert_eq!(j["hardware"]["ieee_oui"], "002538");
    assert_eq!(j["hardware"]["media_type"], "ssd");
    assert_eq!(j["hardware"]["trim_supported"], true);
    assert_eq!(j["temperature_celsius"], 35);
    assert_eq!(j["nvme"]["percentage_used"], 12);
    assert!((j["nvme"]["tbw_tb"].as_f64().unwrap() - 5.12).abs() < 1e-6);
    assert!(j.get("advice").is_none());

    // Failing via non-zero media_errors.
    let fail_media = tmp.path().join("nvme_media_err.bin");
    fs::write(
        &fail_media,
        build_nvme_dump(&NvmeFixture {
            model: "Dying NVMe 1TB",
            serial: "FAIL000001",
            firmware: "1.0",
            critical_warning: 0,
            temp_kelvin: 320, // 47 C
            spare: 100,
            spare_threshold: 10,
            percentage_used: 80,
            data_units_written: 5_000_000,
            media_errors: 3,
        }),
    )
    .unwrap();
    let out = Command::new(BIN)
        .args(["--agent", "smart", "--from-dump"])
        .arg(&fail_media)
        .output()
        .unwrap();
    assert!(out.status.success());
    let res = parse_agent_result(&out.stdout);
    assert_eq!(res["ok"], true);
    let summary = &res["summary"];
    assert_eq!(summary["status"], "CRITICAL_IMAGING_RECOMMENDED");
    assert!(
        summary["advice"]
            .as_str()
            .unwrap()
            .contains("necrofs image create")
    );

    // Failing via critical_warning != 0 (human text output).
    let fail_crit = tmp.path().join("nvme_crit_warn.bin");
    fs::write(
        &fail_crit,
        build_nvme_dump(&NvmeFixture {
            model: "Dying NVMe 2",
            serial: "FAIL000002",
            firmware: "1.1",
            critical_warning: 0x04,
            temp_kelvin: 310,
            spare: 5,
            spare_threshold: 10,
            percentage_used: 95,
            data_units_written: 5_000_000,
            media_errors: 0,
        }),
    )
    .unwrap();
    let out = Command::new(BIN)
        .args(["smart", "--from-dump"])
        .arg(&fail_crit)
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("CRITICAL_IMAGING_RECOMMENDED"), "{text}");
    assert!(text.contains("necrofs image create"), "{text}");
}

#[test]
fn ata_healthy_and_failing_dumps_check_attributes_and_checksum() {
    let tmp = tempfile::tempdir().unwrap();

    // Healthy SATA SSD.
    let ssd_path = tmp.path().join("ata_ssd_ok.bin");
    fs::write(
        &ssd_path,
        build_ata_dump(&AtaFixture {
            model: "Crucial MX500 1TB",
            serial: "2100E1234567",
            rotation_word: 0x0001, // SSD
            trim: true,
            reallocated_val: 100,
            reallocated_raw: 0,
            pending_raw: 0,
            offline_uncorr_raw: 0,
            temp_c: 33,
            corrupt_checksum: false,
        }),
    )
    .unwrap();
    let out = Command::new(BIN)
        .args(["smart", "--from-dump"])
        .arg(&ssd_path)
        .arg("--json")
        .output()
        .unwrap();
    assert!(out.status.success());
    let j: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(j["protocol"], "ata");
    assert_eq!(j["status"], "HEALTHY");
    assert_eq!(j["hardware"]["model"], "Crucial MX500 1TB");
    assert_eq!(j["hardware"]["serial"], "2100E1234567");
    assert_eq!(j["hardware"]["wwn"], "5000c500abcd1234");
    assert_eq!(j["hardware"]["media_type"], "ssd");
    assert_eq!(j["hardware"]["trim_supported"], true);
    assert_eq!(j["hardware"]["logical_sector_size"], 512);
    assert_eq!(j["hardware"]["physical_sector_size"], 4096);
    assert_eq!(j["ata"]["data_checksum_ok"], true);
    assert_eq!(j["ata"]["thresholds_checksum_ok"], true);
    assert_eq!(j["temperature_celsius"], 33);

    // Failing HDD with Reallocated_Sector_Ct > 0, Current_Pending_Sector > 0, and bad checksum.
    let hdd_path = tmp.path().join("ata_hdd_fail.bin");
    fs::write(
        &hdd_path,
        build_ata_dump(&AtaFixture {
            model: "ST4000VN008-2DR166",
            serial: "ZDH12345",
            rotation_word: 5980, // HDD RPM
            trim: false,
            reallocated_val: 10, // value <= threshold (10)
            reallocated_raw: 16, // Reallocated_Sector_Ct
            pending_raw: 5,      // Current_Pending_Sector
            offline_uncorr_raw: 2,
            temp_c: 41,
            corrupt_checksum: true,
        }),
    )
    .unwrap();
    let out = Command::new(BIN)
        .args(["smart", "--from-dump"])
        .arg(&hdd_path)
        .arg("--json")
        .output()
        .unwrap();
    assert!(out.status.success());
    let j: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(j["status"], "CRITICAL_IMAGING_RECOMMENDED");
    assert_eq!(j["hardware"]["media_type"], "hdd");
    assert_eq!(j["hardware"]["rotation_rate_rpm"], 5980);
    assert_eq!(j["hardware"]["trim_supported"], false);
    assert_eq!(j["ata"]["data_checksum_ok"], false);
    assert_eq!(j["ata"]["reallocated_sectors"], 16);
    assert_eq!(j["ata"]["current_pending_sectors"], 5);
    assert_eq!(j["ata"]["offline_uncorrectable_sectors"], 2);
    assert!(
        j["advice"]
            .as_str()
            .unwrap()
            .contains("necrofs image create")
    );
}

#[test]
fn regular_image_reports_not_a_physical_disk_read_only_and_works_in_agent_mode() {
    let tmp = tempfile::tempdir().unwrap();
    let img = tmp.path().join("evidence.img");
    let content = vec![0xA5u8; 4096];
    fs::write(&img, &content).unwrap();

    let out = Command::new(BIN)
        .args(["smart", "--source"])
        .arg(&img)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let j: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(j["supported"], false);
    assert_eq!(j["status"], "UNSUPPORTED");
    assert_eq!(j["reason_code"], "NOT_A_PHYSICAL_DISK");
    assert_eq!(j["hardware"]["capacity_bytes"], 4096);

    // Same under --agent.
    let agent_out = Command::new(BIN)
        .args(["--agent", "smart", "--source"])
        .arg(&img)
        .output()
        .unwrap();
    assert!(agent_out.status.success());
    let res = parse_agent_result(&agent_out.stdout);
    assert_eq!(res["ok"], true);
    assert_eq!(res["summary"]["reason_code"], "NOT_A_PHYSICAL_DISK");

    // Verify 0 bytes modified.
    assert_eq!(fs::read(&img).unwrap(), content);
}

#[test]
fn devices_smart_conflicts_with_source_and_watch() {
    let out = Command::new(BIN)
        .args(["devices", "--smart", "--watch"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));

    let out = Command::new(BIN)
        .args(["devices", "--smart", "--source", "foo.img"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}
