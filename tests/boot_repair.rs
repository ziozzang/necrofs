//! Integration tests for `necrofs boot check` and `necrofs boot repair`.
//!
//! Covers:
//! - Linux GPT + ESP (FAT32) + Root (Ext4): stale UUID & PARTUUID across systemd-boot,
//!   GRUB, and `/etc/fstab` -> detected -> dry-run writes 0 bytes -> repaired in place ->
//!   `boot check` ok + real `/sbin/fsck.vfat -n` & `/sbin/e2fsck -fn` exit 0.
//! - Windows GPT + ESP (FAT32) + OS (NTFS): BCD `regf` hive with stale Disk/Partition GUIDs
//!   (both direct and 16-byte-prefixed device element blobs) -> detected -> repaired via
//!   `--out-image` keeping source SHA-256 unchanged -> `boot check` ok + valid `regf` checksum
//!   + real `/sbin/fsck.vfat -n` exit 0.
//! - Windows BCD missing `bootmgfw.efi` -> honestly unrepairable.
//! - MBR missing active boot flag (repaired) & multiple active flags (refused as ambiguous).
//! - Corrupt PE `.efi` header (bad magic & wrong subsystem) & GPT missing Protective MBR.
//! - All safety gates (`--agent`, dry-run, single flag, wrong spelling, container refusal,
//!   existing `--out-image`, `--backup` + `--no-backup`).
//!
//! Never touches real `/dev`, `mount`, `losetup`, or `sudo`.

#[path = "common/containers.rs"]
mod containers;

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::process::Command;

const MIB: u64 = 1 << 20;

fn run(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_necrofs"))
        .env("PATH", "")
        .env("NECROFS_NO_UPDATE_CHECK", "1")
        .args(args)
        .output()
        .expect("run necrofs");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn sha256_file(path: &Path) -> String {
    let data = fs::read(path).expect("read file");
    format!("{:x}", Sha256::digest(&data))
}

fn blank_disk(path: &Path, size: u64) {
    let f = File::create(path).expect("create disk");
    f.set_len(size).expect("size disk");
}

fn must_ok(args: &[&str]) -> String {
    let (code, stdout, stderr) = run(args);
    assert_eq!(
        code, 0,
        "command {args:?} failed (exit={code}):\nstdout={stdout}\nstderr={stderr}"
    );
    stdout
}

fn extract_partition_slice(disk: &Path, part_num: u32, out_slice: &Path) {
    let stdout = must_ok(&["part", "list", "--source", disk.to_str().unwrap(), "--json"]);
    let rep: Value = serde_json::from_str(&stdout).unwrap();
    let p = rep["partitions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["number"].as_u64() == Some(u64::from(part_num)))
        .expect("partition exists");
    let start = p["start_byte"].as_u64().unwrap();
    let len = p["size_bytes"].as_u64().unwrap();
    let mut src = File::open(disk).unwrap();
    src.seek(SeekFrom::Start(start)).unwrap();
    let mut dst = File::create(out_slice).unwrap();
    std::io::copy(&mut src.take(len), &mut dst).unwrap();
    dst.sync_all().unwrap();
}

fn assert_fsck(tool: &str, args: &[&str], slice: &Path, label: &str) {
    assert!(Path::new(tool).exists(), "missing OS checker {tool}");
    let out = Command::new(tool)
        .args(args)
        .arg(slice)
        .output()
        .expect("run fsck");
    assert!(
        out.status.success(),
        "{tool} {args:?} failed for {label} (status={:?}):\nstdout={}\nstderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn put_bytes(disk: &Path, part: u32, dest: &str, bytes: &[u8], tmp: &Path) {
    let pstr = part.to_string();
    let local = tmp.join("upload.bin");
    fs::write(&local, bytes).unwrap();
    let disk_s = disk.to_str().unwrap();
    must_ok(&[
        "fs",
        "put",
        "--source",
        disk_s,
        "--partition",
        &pstr,
        "--file",
        local.to_str().unwrap(),
        "--dest",
        dest,
        "--overwrite",
        "--allow-write",
        "--i-understand-this-erases",
        disk_s,
        "--json",
    ]);
}

fn mkdir(disk: &Path, part: u32, path: &str) {
    let pstr = part.to_string();
    let disk_s = disk.to_str().unwrap();
    must_ok(&[
        "fs",
        "mkdir",
        "--source",
        disk_s,
        "--partition",
        &pstr,
        "--path",
        path,
        "--allow-write",
        "--i-understand-this-erases",
        disk_s,
        "--json",
    ]);
}

/// Build a minimal valid PE32+ EFI_APPLICATION image (`MZ`, `e_lfanew=0x40`, `PE\0\0`, x64, subsystem=10).
fn make_valid_efi_pe(machine: u16, subsystem: u16) -> Vec<u8> {
    let mut b = vec![0u8; 0x200];
    b[0..2].copy_from_slice(b"MZ");
    b[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    b[0x40..0x44].copy_from_slice(b"PE\0\0");
    // COFF header (20 bytes at 0x44..0x58)
    b[0x44..0x46].copy_from_slice(&machine.to_le_bytes());
    b[0x54..0x56].copy_from_slice(&0xF0u16.to_le_bytes()); // SizeOfOptionalHeader = 240
    // Optional header PE32+ (at 0x58)
    b[0x58..0x5A].copy_from_slice(&0x020Bu16.to_le_bytes());
    b[0x58 + 68..0x58 + 70].copy_from_slice(&subsystem.to_le_bytes());
    b
}

/// Encode a canonical GUID string into UEFI/Windows mixed-endian 16-byte binary form.
fn guid_bytes(text: &str) -> [u8; 16] {
    let parts: Vec<&str> = text.split('-').collect();
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&u32::from_str_radix(parts[0], 16).unwrap().to_le_bytes());
    out[4..6].copy_from_slice(&u16::from_str_radix(parts[1], 16).unwrap().to_le_bytes());
    out[6..8].copy_from_slice(&u16::from_str_radix(parts[2], 16).unwrap().to_le_bytes());
    for i in 0..2 {
        out[8 + i] = u8::from_str_radix(&parts[3][i * 2..i * 2 + 2], 16).unwrap();
    }
    for i in 0..6 {
        out[10 + i] = u8::from_str_radix(&parts[4][i * 2..i * 2 + 2], 16).unwrap();
    }
    out
}

fn regf_checksum(data: &[u8]) -> u32 {
    let mut sum = 0u32;
    for chunk in data[0..0x1FC].as_chunks::<4>().0 {
        sum ^= u32::from_le_bytes(*chunk);
    }
    match sum {
        0xFFFF_FFFF => 0xFFFF_FFFE,
        0x0000_0000 => 0x0000_0001,
        v => v,
    }
}

struct HiveBuilder {
    buf: Vec<u8>,
}

impl HiveBuilder {
    fn new() -> Self {
        let mut buf = vec![0u8; 0x3000]; // 4 KiB header + 8 KiB hbin
        buf[0..4].copy_from_slice(b"regf");
        buf[0x04..0x08].copy_from_slice(&7u32.to_le_bytes()); // seq1
        buf[0x08..0x0C].copy_from_slice(&7u32.to_le_bytes()); // seq2
        buf[0x14..0x18].copy_from_slice(&1u32.to_le_bytes()); // major
        buf[0x18..0x1C].copy_from_slice(&5u32.to_le_bytes()); // minor
        buf[0x24..0x28].copy_from_slice(&0x20u32.to_le_bytes()); // root cell offset
        buf[0x28..0x2C].copy_from_slice(&0x2000u32.to_le_bytes()); // hbin length
        // hbin header at 0x1000
        buf[0x1000..0x1004].copy_from_slice(b"hbin");
        buf[0x1008..0x100C].copy_from_slice(&0x2000u32.to_le_bytes());
        Self { buf }
    }

    fn alloc_cell(&mut self, cursor: &mut usize, body: &[u8]) -> u32 {
        let raw_len = (4 + body.len()).next_multiple_of(8);
        let rel = *cursor as u32;
        let abs = 0x1000 + *cursor;
        let neg = -(raw_len as i32);
        self.buf[abs..abs + 4].copy_from_slice(&neg.to_le_bytes());
        self.buf[abs + 4..abs + 4 + body.len()].copy_from_slice(body);
        *cursor += raw_len;
        rel
    }

    fn make_nk(&mut self, cursor: &mut usize, name: &str, subkeys: &[u32], values: &[u32]) -> u32 {
        let sub_list = if subkeys.is_empty() {
            0xFFFF_FFFFu32
        } else {
            let mut l = Vec::with_capacity(4 + subkeys.len() * 4);
            l.extend_from_slice(b"li");
            l.extend_from_slice(&(subkeys.len() as u16).to_le_bytes());
            for &s in subkeys {
                l.extend_from_slice(&s.to_le_bytes());
            }
            self.alloc_cell(cursor, &l)
        };
        let val_list = if values.is_empty() {
            0xFFFF_FFFFu32
        } else {
            let mut l = Vec::with_capacity(values.len() * 4);
            for &v in values {
                l.extend_from_slice(&v.to_le_bytes());
            }
            self.alloc_cell(cursor, &l)
        };
        let mut nk = vec![0u8; 0x4C + name.len()];
        nk[0..2].copy_from_slice(b"nk");
        nk[0x02..0x04].copy_from_slice(&0x0020u16.to_le_bytes()); // ASCII compressed name
        nk[0x14..0x18].copy_from_slice(&(subkeys.len() as u32).to_le_bytes());
        nk[0x1C..0x20].copy_from_slice(&sub_list.to_le_bytes());
        nk[0x24..0x28].copy_from_slice(&(values.len() as u32).to_le_bytes());
        nk[0x28..0x2C].copy_from_slice(&val_list.to_le_bytes());
        nk[0x48..0x4A].copy_from_slice(&(name.len() as u16).to_le_bytes());
        nk[0x4C..].copy_from_slice(name.as_bytes());
        self.alloc_cell(cursor, &nk)
    }

    fn make_vk(&mut self, cursor: &mut usize, name: &str, data_type: u32, payload: &[u8]) -> u32 {
        let data_off = self.alloc_cell(cursor, payload);
        let mut vk = vec![0u8; 0x14 + name.len()];
        vk[0..2].copy_from_slice(b"vk");
        vk[0x02..0x04].copy_from_slice(&(name.len() as u16).to_le_bytes());
        vk[0x04..0x08].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        vk[0x08..0x0C].copy_from_slice(&data_off.to_le_bytes());
        vk[0x0C..0x10].copy_from_slice(&data_type.to_le_bytes());
        vk[0x10..0x12].copy_from_slice(&0x0001u16.to_le_bytes()); // ASCII name
        vk[0x14..].copy_from_slice(name.as_bytes());
        self.alloc_cell(cursor, &vk)
    }

    fn utf16z(s: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity((s.len() + 1) * 2);
        for u in s.encode_utf16() {
            out.extend_from_slice(&u.to_le_bytes());
        }
        out.extend_from_slice(&[0, 0]);
        out
    }

    fn bcd_device_blob(disk_guid: &str, part_guid: &str, prefixed: bool) -> Vec<u8> {
        let base = if prefixed { 0x10 } else { 0 };
        let mut b = vec![0u8; base + 0x38];
        b[base..base + 4].copy_from_slice(&2u32.to_le_bytes()); // Type = Partition
        b[base + 0x10..base + 0x20].copy_from_slice(&guid_bytes(part_guid));
        b[base + 0x24..base + 0x28].copy_from_slice(&0u32.to_le_bytes()); // Style = GPT
        b[base + 0x28..base + 0x38].copy_from_slice(&guid_bytes(disk_guid));
        b
    }

    fn build_windows_bcd(
        bootmgr_disk_guid: &str,
        bootmgr_part_guid: &str,
        os_disk_guid: &str,
        os_part_guid: &str,
    ) -> Vec<u8> {
        let mut hb = Self::new();
        // Reserve 0x80 bytes at 0x20 for the root nk cell.
        let root_slot = 0x20usize;
        let mut cur = root_slot + 0x80;

        // Bootmgr object: prefixed 16-byte wrapper in Element 11000001.
        let bm_dev = Self::bcd_device_blob(bootmgr_disk_guid, bootmgr_part_guid, true);
        let bm_dev_vk = hb.make_vk(&mut cur, "Element", 3, &bm_dev);
        let bm_dev_k = hb.make_nk(&mut cur, "11000001", &[], &[bm_dev_vk]);
        let bm_path_vk = hb.make_vk(
            &mut cur,
            "Element",
            1,
            &Self::utf16z(r"\EFI\Microsoft\Boot\bootmgfw.efi"),
        );
        let bm_path_k = hb.make_nk(&mut cur, "12000002", &[], &[bm_path_vk]);
        let bm_desc_vk = hb.make_vk(
            &mut cur,
            "Element",
            1,
            &Self::utf16z("Windows Boot Manager"),
        );
        let bm_desc_k = hb.make_nk(&mut cur, "12000004", &[], &[bm_desc_vk]);
        let bm_elems = hb.make_nk(&mut cur, "Elements", &[bm_dev_k, bm_path_k, bm_desc_k], &[]);
        let bm_obj = hb.make_nk(
            &mut cur,
            "{9dea862c-5cdd-4e70-acc1-f32b344d4795}",
            &[bm_elems],
            &[],
        );

        // OS loader object: direct DeviceType=2 blob in Element 21000001.
        let os_dev = Self::bcd_device_blob(os_disk_guid, os_part_guid, false);
        let os_dev_vk = hb.make_vk(&mut cur, "Element", 3, &os_dev);
        let os_dev_k = hb.make_nk(&mut cur, "21000001", &[], &[os_dev_vk]);
        let os_path_vk = hb.make_vk(
            &mut cur,
            "Element",
            1,
            &Self::utf16z(r"\Windows\system32\winload.efi"),
        );
        let os_path_k = hb.make_nk(&mut cur, "12000002", &[], &[os_path_vk]);
        let os_desc_vk = hb.make_vk(&mut cur, "Element", 1, &Self::utf16z("Windows 11"));
        let os_desc_k = hb.make_nk(&mut cur, "12000004", &[], &[os_desc_vk]);
        let os_elems = hb.make_nk(&mut cur, "Elements", &[os_dev_k, os_path_k, os_desc_k], &[]);
        let os_obj = hb.make_nk(
            &mut cur,
            "{11111111-2222-3333-4444-555555555555}",
            &[os_elems],
            &[],
        );

        let objects_k = hb.make_nk(&mut cur, "Objects", &[bm_obj, os_obj], &[]);
        // Write root nk directly at root_slot (0x20).
        let sub_list = {
            let mut l = Vec::new();
            l.extend_from_slice(b"li");
            l.extend_from_slice(&1u16.to_le_bytes());
            l.extend_from_slice(&objects_k.to_le_bytes());
            hb.alloc_cell(&mut cur, &l)
        };
        let name = "BCD00000000";
        let mut root_nk = vec![0u8; 0x4C + name.len()];
        root_nk[0..2].copy_from_slice(b"nk");
        root_nk[0x02..0x04].copy_from_slice(&0x0020u16.to_le_bytes());
        root_nk[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
        root_nk[0x1C..0x20].copy_from_slice(&sub_list.to_le_bytes());
        root_nk[0x48..0x4A].copy_from_slice(&(name.len() as u16).to_le_bytes());
        root_nk[0x4C..].copy_from_slice(name.as_bytes());
        let abs = 0x1000 + root_slot;
        hb.buf[abs..abs + 4].copy_from_slice(&(-0x80i32).to_le_bytes());
        hb.buf[abs + 4..abs + 4 + root_nk.len()].copy_from_slice(&root_nk);

        let csum = regf_checksum(&hb.buf);
        hb.buf[0x1FC..0x200].copy_from_slice(&csum.to_le_bytes());
        hb.buf
    }
}

fn setup_gpt_disk(disk: &Path, p2_fs: &str) {
    blank_disk(disk, 64 * MIB);
    let ds = disk.to_str().unwrap();
    must_ok(&[
        "part",
        "init",
        "--source",
        ds,
        "--scheme",
        "gpt",
        "--no-backup",
        "--allow-write",
        "--i-understand-this-erases",
        ds,
        "--json",
    ]);
    must_ok(&[
        "part",
        "add",
        "--source",
        ds,
        "--start",
        "1MiB",
        "--size",
        "40MiB",
        "--type",
        "efi",
        "--name",
        "ESP",
        "--no-backup",
        "--allow-write",
        "--i-understand-this-erases",
        ds,
        "--json",
    ]);
    must_ok(&[
        "part",
        "add",
        "--source",
        ds,
        "--start",
        "41MiB",
        "--size",
        "20MiB",
        "--type",
        if p2_fs == "ntfs" { "windows" } else { "linux" },
        "--name",
        if p2_fs == "ntfs" { "OS" } else { "ROOT" },
        "--no-backup",
        "--allow-write",
        "--i-understand-this-erases",
        ds,
        "--json",
    ]);
    must_ok(&[
        "part",
        "format",
        "--source",
        ds,
        "--partition",
        "1",
        "--fs",
        "fat32",
        "--label",
        "EFI",
        "--no-backup",
        "--allow-write",
        "--i-understand-this-erases",
        ds,
        "--json",
    ]);
    // Restore GPT EFI System Partition type GUID after `part format` updates it to msdata.
    must_ok(&[
        "part",
        "edit",
        "--source",
        ds,
        "--partition",
        "1",
        "--type",
        "efi",
        "--no-backup",
        "--allow-write",
        "--i-understand-this-erases",
        ds,
        "--json",
    ]);
    must_ok(&[
        "part",
        "format",
        "--source",
        ds,
        "--partition",
        "2",
        "--fs",
        p2_fs,
        "--label",
        if p2_fs == "ntfs" { "WIN" } else { "ROOT" },
        "--no-backup",
        "--allow-write",
        "--i-understand-this-erases",
        ds,
        "--json",
    ]);
}

#[test]
fn linux_gpt_esp_ext4_uuid_repair_and_os_fsck() {
    let tmp = tempfile::tempdir().unwrap();
    let disk = tmp.path().join("linux.img");
    let ds = disk.to_str().unwrap();
    setup_gpt_disk(&disk, "ext4");

    mkdir(&disk, 1, "/EFI");
    mkdir(&disk, 1, "/EFI/BOOT");
    mkdir(&disk, 1, "/EFI/ubuntu");
    mkdir(&disk, 1, "/loader");
    mkdir(&disk, 1, "/loader/entries");
    put_bytes(
        &disk,
        1,
        "/EFI/BOOT/BOOTX64.EFI",
        &make_valid_efi_pe(0x8664, 10),
        tmp.path(),
    );

    let old_uuid = "11111111-2222-3333-4444-555555555555";
    let old_partuuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    let old_esp_uuid = "DEAD-BEEF";

    put_bytes(
        &disk,
        1,
        "/loader/entries/linux.conf",
        format!(
            "title Test Linux\nlinux /vmlinuz\noptions root=PARTUUID={old_partuuid} rootwait rw\n"
        )
        .as_bytes(),
        tmp.path(),
    );
    put_bytes(
        &disk,
        1,
        "/EFI/ubuntu/grub.cfg",
        format!("search --no-floppy --fs-uuid --set=root {old_uuid}\n").as_bytes(),
        tmp.path(),
    );

    mkdir(&disk, 2, "/etc");
    mkdir(&disk, 2, "/boot");
    mkdir(&disk, 2, "/boot/grub");
    put_bytes(
        &disk,
        2,
        "/etc/fstab",
        format!("UUID={old_uuid} / ext4 defaults 0 1\nUUID={old_esp_uuid} /boot/efi vfat umask=0077 0 2\n").as_bytes(),
        tmp.path(),
    );
    put_bytes(
        &disk,
        2,
        "/boot/grub/grub.cfg",
        format!(
            "search --fs-uuid --set=root {old_uuid}\nlinux /vmlinuz root=UUID={old_uuid} ro quiet\n"
        )
        .as_bytes(),
        tmp.path(),
    );

    // `boot check` detects all 3 mismatch families (and works in --agent mode).
    let chk_out = must_ok(&["--agent", "boot", "check", "--source", ds]);
    let chk_line = chk_out.lines().last().unwrap();
    let chk_ev: Value = serde_json::from_str(chk_line).unwrap();
    let chk = &chk_ev["summary"];
    assert_eq!(
        chk["ok"],
        Value::Bool(false),
        "expected boot check failure: {chk}"
    );
    let codes: Vec<&str> = chk["issues"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["code"].as_str().unwrap())
        .collect();
    assert!(
        codes.contains(&"LINUX_FSTAB_UUID_MISMATCH"),
        "codes={codes:?}"
    );
    assert!(
        codes.contains(&"LINUX_GRUB_UUID_MISMATCH"),
        "codes={codes:?}"
    );
    assert!(
        codes.contains(&"LINUX_LOADER_UUID_MISMATCH"),
        "codes={codes:?}"
    );

    // Dry run writes 0 bytes.
    let sha_before = sha256_file(&disk);
    let dry_out = must_ok(&["boot", "repair", "--source", ds, "--dry-run", "--json"]);
    let dry: Value = serde_json::from_str(&dry_out).unwrap();
    assert_eq!(dry["plan"]["applied"], Value::Bool(false));
    assert_eq!(dry["plan"]["bytes_written"], Value::from(0));
    assert_eq!(dry["plan"]["kernel_notified"], Value::Bool(false));
    assert_eq!(sha256_file(&disk), sha_before);

    // Apply in-place repair with double confirmation and automatic .nfpart backup.
    let rep_out = must_ok(&[
        "boot",
        "repair",
        "--source",
        ds,
        "--allow-write",
        "--i-understand-this-erases",
        ds,
        "--json",
    ]);
    let rep: Value = serde_json::from_str(&rep_out).unwrap();
    assert_eq!(rep["plan"]["applied"], Value::Bool(true), "rep={rep}");
    assert_eq!(rep["plan"]["kernel_notified"], Value::Bool(false));
    assert_eq!(rep["ok"], Value::Bool(true), "rep={rep}");
    let backup_path = rep["plan"]["backup_path"].as_str().unwrap();
    let bkp_bytes = fs::read(backup_path).unwrap();
    assert_eq!(&bkp_bytes[..8], b"NFPART01");

    // Re-check via CLI and library API.
    let after_out = must_ok(&["boot", "check", "--source", ds, "--json"]);
    let after: Value = serde_json::from_str(&after_out).unwrap();
    assert_eq!(after["ok"], Value::Bool(true), "after={after}");
    let lib_rep = necrofs::api::boot::check_boot(&disk).unwrap();
    assert!(lib_rep.ok, "lib_rep={lib_rep:?}");

    // Real OS filesystem checkers must both pass with exit 0!
    let esp_slice = tmp.path().join("esp.img");
    let root_slice = tmp.path().join("root.img");
    extract_partition_slice(&disk, 1, &esp_slice);
    extract_partition_slice(&disk, 2, &root_slice);
    assert_fsck("/sbin/fsck.vfat", &["-n"], &esp_slice, "repaired Linux ESP");
    assert_fsck(
        "/sbin/e2fsck",
        &["-fn"],
        &root_slice,
        "repaired Linux Ext4 root",
    );
}

#[test]
fn windows_gpt_esp_ntfs_bcd_repair_out_image() {
    let tmp = tempfile::tempdir().unwrap();
    let disk = tmp.path().join("windows.img");
    let repaired = tmp.path().join("windows-repaired.img");
    let ds = disk.to_str().unwrap();
    let rs = repaired.to_str().unwrap();
    setup_gpt_disk(&disk, "ntfs");

    mkdir(&disk, 1, "/EFI");
    mkdir(&disk, 1, "/EFI/Microsoft");
    mkdir(&disk, 1, "/EFI/Microsoft/Boot");
    put_bytes(
        &disk,
        1,
        "/EFI/Microsoft/Boot/bootmgfw.efi",
        &make_valid_efi_pe(0x8664, 10),
        tmp.path(),
    );

    let stale_disk = "00000001-0002-0003-0405-060708090A0B";
    let stale_esp = "10000001-0002-0003-0405-060708090A0B";
    let stale_os = "20000001-0002-0003-0405-060708090A0B";
    let bcd = HiveBuilder::build_windows_bcd(stale_disk, stale_esp, stale_disk, stale_os);
    assert_eq!(
        u32::from_le_bytes(bcd[0x1FC..0x200].try_into().unwrap()),
        regf_checksum(&bcd)
    );
    put_bytes(&disk, 1, "/EFI/Microsoft/Boot/BCD", &bcd, tmp.path());

    let src_sha = sha256_file(&disk);
    let chk_out = must_ok(&["boot", "check", "--source", ds, "--json"]);
    let chk: Value = serde_json::from_str(&chk_out).unwrap();
    assert_eq!(chk["ok"], Value::Bool(false), "chk={chk}");
    let codes: Vec<&str> = chk["issues"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["code"].as_str().unwrap())
        .collect();
    assert!(codes.contains(&"BCD_DISK_GUID_MISMATCH"), "codes={codes:?}");
    assert!(
        codes.contains(&"BCD_PARTITION_GUID_MISMATCH"),
        "codes={codes:?}"
    );

    // Repair to --out-image; source SHA-256 must stay identical.
    let rep_out = must_ok(&[
        "boot",
        "repair",
        "--source",
        ds,
        "--out-image",
        rs,
        "--json",
    ]);
    let rep: Value = serde_json::from_str(&rep_out).unwrap();
    assert_eq!(rep["plan"]["applied"], Value::Bool(true), "rep={rep}");
    assert_eq!(rep["plan"]["kernel_notified"], Value::Bool(false));
    assert_eq!(rep["ok"], Value::Bool(true), "rep={rep}");
    assert_eq!(
        sha256_file(&disk),
        src_sha,
        "source image must remain untouched"
    );

    let after_out = must_ok(&["boot", "check", "--source", rs, "--json"]);
    let after: Value = serde_json::from_str(&after_out).unwrap();
    assert_eq!(after["ok"], Value::Bool(true), "after={after}");

    // Verify repaired BCD hive checksum, seq1 == seq2, and exact patched GUIDs directly via dump.
    let dump_dir = tmp.path().join("esp_dump");
    let catalog = tmp.path().join("esp.sqlite");
    must_ok(&[
        "dump",
        "--source",
        rs,
        "--partition",
        "1",
        "--catalog",
        catalog.to_str().unwrap(),
        "--target",
        dump_dir.to_str().unwrap(),
        "--only",
        "*BCD",
        "--json",
    ]);
    let manifest: Value =
        serde_json::from_slice(&fs::read(dump_dir.join("manifest.json")).unwrap()).unwrap();
    let bcd_entry = manifest["files"]
        .as_array()
        .or_else(|| manifest.as_array())
        .unwrap()
        .iter()
        .find(|e| {
            e["path"]
                .as_str()
                .is_some_and(|p| p.to_ascii_lowercase().ends_with("/bcd"))
        })
        .expect("BCD present in dump manifest");
    let saved = bcd_entry["output"]
        .as_str()
        .or_else(|| bcd_entry["recovered_path"].as_str())
        .or_else(|| bcd_entry["output_path"].as_str())
        .unwrap();
    let dumped_path = if Path::new(saved).is_absolute() {
        std::path::PathBuf::from(saved)
    } else {
        dump_dir.join(saved)
    };
    let dumped_bcd = fs::read(dumped_path).unwrap();
    assert_eq!(&dumped_bcd[0..4], b"regf");
    assert_eq!(dumped_bcd[0x04..0x08], dumped_bcd[0x08..0x0C]);
    assert_eq!(
        u32::from_le_bytes(dumped_bcd[0x1FC..0x200].try_into().unwrap()),
        regf_checksum(&dumped_bcd)
    );
    let actual_disk_guid = guid_bytes(after["disk_guid"].as_str().unwrap());
    let actual_esp_guid = guid_bytes(after["partitions"][0]["part_guid"].as_str().unwrap());
    let actual_os_guid = guid_bytes(after["partitions"][1]["part_guid"].as_str().unwrap());
    assert!(
        dumped_bcd.windows(16).any(|w| w == actual_disk_guid),
        "repaired BCD missing actual GPT Disk GUID"
    );
    assert!(
        dumped_bcd.windows(16).any(|w| w == actual_esp_guid),
        "repaired BCD missing actual ESP Partition GUID"
    );
    assert!(
        dumped_bcd.windows(16).any(|w| w == actual_os_guid),
        "repaired BCD missing actual OS Partition GUID"
    );

    // Real /sbin/fsck.vfat -n on repaired ESP exits 0.
    let esp_slice = tmp.path().join("win_esp.img");
    extract_partition_slice(&repaired, 1, &esp_slice);
    assert_fsck(
        "/sbin/fsck.vfat",
        &["-n"],
        &esp_slice,
        "repaired Windows ESP",
    );
}

#[test]
fn mbr_flags_corrupt_pe_and_missing_protective_mbr() {
    let tmp = tempfile::tempdir().unwrap();

    // 1. MBR missing active flag (single bootable FAT32 partition -> repairable).
    let mbr_disk = tmp.path().join("mbr.img");
    let ms = mbr_disk.to_str().unwrap();
    blank_disk(&mbr_disk, 48 * MIB);
    must_ok(&[
        "part",
        "init",
        "--source",
        ms,
        "--scheme",
        "mbr",
        "--no-backup",
        "--allow-write",
        "--i-understand-this-erases",
        ms,
        "--json",
    ]);
    must_ok(&[
        "part",
        "add",
        "--source",
        ms,
        "--start",
        "1MiB",
        "--size",
        "40MiB",
        "--type",
        "fat32",
        "--no-backup",
        "--allow-write",
        "--i-understand-this-erases",
        ms,
        "--json",
    ]);
    must_ok(&[
        "part",
        "format",
        "--source",
        ms,
        "--partition",
        "1",
        "--fs",
        "fat32",
        "--no-backup",
        "--allow-write",
        "--i-understand-this-erases",
        ms,
        "--json",
    ]);

    let chk1: Value =
        serde_json::from_str(&must_ok(&["boot", "check", "--source", ms, "--json"])).unwrap();
    assert_eq!(chk1["ok"], Value::Bool(false));
    assert!(
        chk1["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["code"] == "MBR_NO_ACTIVE_PARTITION" && i["repairable"] == true)
    );

    let rep1: Value = serde_json::from_str(&must_ok(&[
        "boot",
        "repair",
        "--source",
        ms,
        "--allow-write",
        "--i-understand-this-erases",
        ms,
        "--json",
    ]))
    .unwrap();
    assert_eq!(rep1["ok"], Value::Bool(true), "rep1={rep1}");
    assert_eq!(rep1["plan"]["applied"], Value::Bool(true));

    // Multiple active flags -> flagged and unrepairable.
    let multi_mbr = tmp.path().join("multi-mbr.img");
    let mms = multi_mbr.to_str().unwrap();
    blank_disk(&multi_mbr, 16 * MIB);
    must_ok(&[
        "part",
        "init",
        "--source",
        mms,
        "--scheme",
        "mbr",
        "--no-backup",
        "--allow-write",
        "--i-understand-this-erases",
        mms,
        "--json",
    ]);
    must_ok(&[
        "part",
        "add",
        "--source",
        mms,
        "--start",
        "1MiB",
        "--size",
        "4MiB",
        "--type",
        "linux",
        "--no-backup",
        "--allow-write",
        "--i-understand-this-erases",
        mms,
        "--json",
    ]);
    must_ok(&[
        "part",
        "add",
        "--source",
        mms,
        "--start",
        "5MiB",
        "--size",
        "4MiB",
        "--type",
        "linux",
        "--no-backup",
        "--allow-write",
        "--i-understand-this-erases",
        mms,
        "--json",
    ]);
    let mut f = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&multi_mbr)
        .unwrap();
    f.seek(SeekFrom::Start(446)).unwrap();
    f.write_all(&[0x80]).unwrap();
    f.seek(SeekFrom::Start(446 + 16)).unwrap();
    f.write_all(&[0x80]).unwrap();
    f.sync_all().unwrap();
    let chk_m: Value =
        serde_json::from_str(&must_ok(&["boot", "check", "--source", mms, "--json"])).unwrap();
    assert!(
        chk_m["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["code"] == "MBR_MULTIPLE_ACTIVE_PARTITIONS" && i["repairable"] == false)
    );

    // 2. Corrupt PE bootloader (wrong subsystem) + missing Protective MBR + BCD missing bootmgfw.
    let bad_efi = tmp.path().join("bad-efi.img");
    let bs = bad_efi.to_str().unwrap();
    setup_gpt_disk(&bad_efi, "ntfs");
    mkdir(&bad_efi, 1, "/EFI");
    mkdir(&bad_efi, 1, "/EFI/BOOT");
    mkdir(&bad_efi, 1, "/EFI/Microsoft");
    mkdir(&bad_efi, 1, "/EFI/Microsoft/Boot");
    put_bytes(
        &bad_efi,
        1,
        "/EFI/BOOT/BOOTX64.EFI",
        &make_valid_efi_pe(0x8664, 3),
        tmp.path(),
    );
    let bcd = HiveBuilder::build_windows_bcd(
        "00000001-0002-0003-0405-060708090A0B",
        "10000001-0002-0003-0405-060708090A0B",
        "00000001-0002-0003-0405-060708090A0B",
        "20000001-0002-0003-0405-060708090A0B",
    );
    put_bytes(&bad_efi, 1, "/EFI/Microsoft/Boot/BCD", &bcd, tmp.path());
    // Wipe LBA 0 (Protective MBR).
    let mut bf = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&bad_efi)
        .unwrap();
    bf.seek(SeekFrom::Start(0)).unwrap();
    bf.write_all(&[0u8; 512]).unwrap();
    bf.sync_all().unwrap();

    let chk_b: Value =
        serde_json::from_str(&must_ok(&["boot", "check", "--source", bs, "--json"])).unwrap();
    let codes: Vec<&str> = chk_b["issues"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["code"].as_str().unwrap())
        .collect();
    assert!(codes.contains(&"ESP_BOOTLOADER_CORRUPT"), "codes={codes:?}");
    assert!(codes.contains(&"MBR_PROTECTIVE_MISSING"), "codes={codes:?}");
    assert!(codes.contains(&"BCD_MISSING_BOOTMGFW"), "codes={codes:?}");

    // Repair restores missing Protective MBR (0xEE + 0x55AA) while keeping unrepairable issues refused.
    let bad_repaired = tmp.path().join("bad-efi-repaired.img");
    let brs = bad_repaired.to_str().unwrap();
    let rep_b: Value = serde_json::from_str(&must_ok(&[
        "boot",
        "repair",
        "--source",
        bs,
        "--out-image",
        brs,
        "--json",
    ]))
    .unwrap();
    assert_eq!(rep_b["plan"]["applied"], Value::Bool(true));
    assert!(
        rep_b["plan"]["refused"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["code"] == "BCD_MISSING_BOOTMGFW")
    );
    let mut lba0 = [0u8; 512];
    File::open(&bad_repaired)
        .unwrap()
        .read_exact(&mut lba0)
        .unwrap();
    assert_eq!(&lba0[510..512], &[0x55, 0xAA]);
    assert_eq!(lba0[446 + 4], 0xEE);
}

#[test]
fn boot_repair_safety_gates() {
    let tmp = tempfile::tempdir().unwrap();
    let disk = tmp.path().join("raw.img");
    let ds = disk.to_str().unwrap();
    blank_disk(&disk, 8 * MIB);
    must_ok(&[
        "part",
        "init",
        "--source",
        ds,
        "--scheme",
        "gpt",
        "--no-backup",
        "--allow-write",
        "--i-understand-this-erases",
        ds,
        "--json",
    ]);
    let orig_sha = sha256_file(&disk);

    // Default (no flags) = dry-run, 0 bytes written.
    let dry: Value =
        serde_json::from_str(&must_ok(&["boot", "repair", "--source", ds, "--json"])).unwrap();
    assert_eq!(dry["plan"]["mode"], "dry_run");
    assert_eq!(dry["plan"]["applied"], Value::Bool(false));
    assert_eq!(dry["plan"]["bytes_written"], Value::from(0));
    assert_eq!(sha256_file(&disk), orig_sha);

    // Single write flag refused (exit 22).
    let (c, _, _) = run(&["boot", "repair", "--source", ds, "--allow-write"]);
    assert_eq!(c, 22);
    let (c, _, _) = run(&[
        "boot",
        "repair",
        "--source",
        ds,
        "--i-understand-this-erases",
        ds,
    ]);
    assert_eq!(c, 22);
    // Mismatched confirmation spelling refused (exit 22).
    let (c, _, _) = run(&[
        "boot",
        "repair",
        "--source",
        ds,
        "--allow-write",
        "--i-understand-this-erases",
        "wrong.img",
    ]);
    assert_eq!(c, 22);

    // --agent refuses write flags and --out-image (exit 22, HUMAN_REQUIRED).
    let (c, out, _) = run(&[
        "--agent",
        "boot",
        "repair",
        "--source",
        ds,
        "--allow-write",
        "--i-understand-this-erases",
        ds,
    ]);
    assert_eq!(c, 22);
    assert!(out.contains("HUMAN_REQUIRED"), "out={out}");
    let out_copy = tmp.path().join("copy.img");
    let (c, out, _) = run(&[
        "--agent",
        "boot",
        "repair",
        "--source",
        ds,
        "--out-image",
        out_copy.to_str().unwrap(),
    ]);
    assert_eq!(c, 22);
    assert!(out.contains("HUMAN_REQUIRED"), "out={out}");

    // Existing --out-image refused (exit 20).
    fs::write(&out_copy, b"exists").unwrap();
    let (c, _, _) = run(&[
        "boot",
        "repair",
        "--source",
        ds,
        "--out-image",
        out_copy.to_str().unwrap(),
    ]);
    assert_eq!(c, 20);

    // --backup + --no-backup refused (exit 2).
    let (c, _, _) = run(&[
        "boot",
        "repair",
        "--source",
        ds,
        "--backup",
        tmp.path().join("b.nfpart").to_str().unwrap(),
        "--no-backup",
    ]);
    assert_eq!(c, 2);

    // Read-only container (VHD): boot check succeeds, boot repair refuses (READONLY_CONTAINER, exit 20).
    let vhd = tmp.path().join("disk.vhd");
    let raw_bytes = fs::read(&disk).unwrap();
    fs::write(&vhd, containers::build_vhd_fixed(&raw_bytes)).unwrap();
    let vs = vhd.to_str().unwrap();
    let (c, _, err) = run(&["boot", "check", "--source", vs, "--json"]);
    assert_eq!(c, 0, "container boot check failed: {err}");
    let (c, _, err) = run(&[
        "boot",
        "repair",
        "--source",
        vs,
        "--out-image",
        tmp.path().join("v.img").to_str().unwrap(),
    ]);
    assert_eq!(c, 20);
    assert!(err.contains("READONLY_CONTAINER"), "err={err}");
}

#[test]
fn mbr_windows_bcd_signature_and_offset_repair() {
    let tmp = tempfile::tempdir().unwrap();
    let disk = tmp.path().join("mbr-win.img");
    let repaired = tmp.path().join("mbr-win-repaired.img");
    let ds = disk.to_str().unwrap();
    let rs = repaired.to_str().unwrap();
    blank_disk(&disk, 64 * MIB);
    must_ok(&[
        "part",
        "init",
        "--source",
        ds,
        "--scheme",
        "mbr",
        "--no-backup",
        "--allow-write",
        "--i-understand-this-erases",
        ds,
        "--json",
    ]);
    must_ok(&[
        "part",
        "add",
        "--source",
        ds,
        "--start",
        "1MiB",
        "--size",
        "40MiB",
        "--type",
        "efi",
        "--no-backup",
        "--allow-write",
        "--i-understand-this-erases",
        ds,
        "--json",
    ]);
    must_ok(&[
        "part",
        "add",
        "--source",
        ds,
        "--start",
        "41MiB",
        "--size",
        "20MiB",
        "--type",
        "ntfs",
        "--no-backup",
        "--allow-write",
        "--i-understand-this-erases",
        ds,
        "--json",
    ]);
    must_ok(&[
        "part",
        "format",
        "--source",
        ds,
        "--partition",
        "1",
        "--fs",
        "fat32",
        "--no-backup",
        "--allow-write",
        "--i-understand-this-erases",
        ds,
        "--json",
    ]);
    must_ok(&[
        "part",
        "format",
        "--source",
        ds,
        "--partition",
        "2",
        "--fs",
        "ntfs",
        "--no-backup",
        "--allow-write",
        "--i-understand-this-erases",
        ds,
        "--json",
    ]);
    // Set MBR signature (0x12345678) and mark p1 active (0x80) and type 0xEF.
    {
        let mut f = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&disk)
            .unwrap();
        f.seek(SeekFrom::Start(440)).unwrap();
        f.write_all(&0x1234_5678u32.to_le_bytes()).unwrap();
        f.seek(SeekFrom::Start(446)).unwrap();
        f.write_all(&[0x80]).unwrap();
        f.seek(SeekFrom::Start(446 + 4)).unwrap();
        f.write_all(&[0xEF]).unwrap();
        f.sync_all().unwrap();
    }
    mkdir(&disk, 1, "/EFI");
    mkdir(&disk, 1, "/EFI/Microsoft");
    mkdir(&disk, 1, "/EFI/Microsoft/Boot");
    put_bytes(
        &disk,
        1,
        "/EFI/Microsoft/Boot/bootmgfw.efi",
        &make_valid_efi_pe(0x8664, 10),
        tmp.path(),
    );
    // Build MBR BCD pointing to stale signature 0xCAFEBABE and wrong offset 0x0020_0000.
    let mut hb = HiveBuilder::new();
    let root_slot = 0x20usize;
    let mut cur = root_slot + 0x80;
    let mut dev_blob = vec![0u8; 0x38];
    dev_blob[0..4].copy_from_slice(&2u32.to_le_bytes()); // Type = Partition
    dev_blob[0x10..0x18].copy_from_slice(&(2u64 * MIB).to_le_bytes()); // stale offset
    dev_blob[0x24..0x28].copy_from_slice(&1u32.to_le_bytes()); // Style = MBR
    dev_blob[0x28..0x2C].copy_from_slice(&0xCAFE_BABEu32.to_le_bytes()); // stale sig
    let os_dev_vk = hb.make_vk(&mut cur, "Element", 3, &dev_blob);
    let os_dev_k = hb.make_nk(&mut cur, "21000001", &[], &[os_dev_vk]);
    let os_path_vk = hb.make_vk(
        &mut cur,
        "Element",
        1,
        &HiveBuilder::utf16z(r"\Windows\system32\winload.exe"),
    );
    let os_path_k = hb.make_nk(&mut cur, "12000002", &[], &[os_path_vk]);
    let os_elems = hb.make_nk(&mut cur, "Elements", &[os_dev_k, os_path_k], &[]);
    let os_obj = hb.make_nk(
        &mut cur,
        "{22222222-3333-4444-5555-666666666666}",
        &[os_elems],
        &[],
    );
    let objects_k = hb.make_nk(&mut cur, "Objects", &[os_obj], &[]);
    let sub_list = {
        let mut l = Vec::new();
        l.extend_from_slice(b"li");
        l.extend_from_slice(&1u16.to_le_bytes());
        l.extend_from_slice(&objects_k.to_le_bytes());
        hb.alloc_cell(&mut cur, &l)
    };
    let name = "BCD00000000";
    let mut root_nk = vec![0u8; 0x4C + name.len()];
    root_nk[0..2].copy_from_slice(b"nk");
    root_nk[0x02..0x04].copy_from_slice(&0x0020u16.to_le_bytes());
    root_nk[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
    root_nk[0x1C..0x20].copy_from_slice(&sub_list.to_le_bytes());
    root_nk[0x48..0x4A].copy_from_slice(&(name.len() as u16).to_le_bytes());
    root_nk[0x4C..].copy_from_slice(name.as_bytes());
    let abs = 0x1000 + root_slot;
    hb.buf[abs..abs + 4].copy_from_slice(&(-0x80i32).to_le_bytes());
    hb.buf[abs + 4..abs + 4 + root_nk.len()].copy_from_slice(&root_nk);
    let csum = regf_checksum(&hb.buf);
    hb.buf[0x1FC..0x200].copy_from_slice(&csum.to_le_bytes());
    put_bytes(&disk, 1, "/EFI/Microsoft/Boot/BCD", &hb.buf, tmp.path());

    let chk: Value =
        serde_json::from_str(&must_ok(&["boot", "check", "--source", ds, "--json"])).unwrap();
    let codes: Vec<&str> = chk["issues"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["code"].as_str().unwrap())
        .collect();
    assert!(
        codes.contains(&"BCD_MBR_SIGNATURE_MISMATCH"),
        "codes={codes:?}"
    );
    assert!(
        codes.contains(&"BCD_PARTITION_GUID_MISMATCH"),
        "codes={codes:?}"
    );

    let rep: Value = serde_json::from_str(&must_ok(&[
        "boot",
        "repair",
        "--source",
        ds,
        "--out-image",
        rs,
        "--json",
    ]))
    .unwrap();
    assert_eq!(rep["ok"], Value::Bool(true), "rep={rep}");
    assert_eq!(rep["plan"]["applied"], Value::Bool(true));
}

#[test]
fn corrupt_pe_magic_and_ambiguous_linux_root_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let disk = tmp.path().join("ambig.img");
    let ds = disk.to_str().unwrap();
    blank_disk(&disk, 72 * MIB);
    must_ok(&[
        "part",
        "init",
        "--source",
        ds,
        "--scheme",
        "gpt",
        "--no-backup",
        "--allow-write",
        "--i-understand-this-erases",
        ds,
        "--json",
    ]);
    must_ok(&[
        "part",
        "add",
        "--source",
        ds,
        "--start",
        "1MiB",
        "--size",
        "40MiB",
        "--type",
        "efi",
        "--no-backup",
        "--allow-write",
        "--i-understand-this-erases",
        ds,
        "--json",
    ]);
    must_ok(&[
        "part",
        "add",
        "--source",
        ds,
        "--start",
        "41MiB",
        "--size",
        "12MiB",
        "--type",
        "linux",
        "--no-backup",
        "--allow-write",
        "--i-understand-this-erases",
        ds,
        "--json",
    ]);
    must_ok(&[
        "part",
        "add",
        "--source",
        ds,
        "--start",
        "53MiB",
        "--size",
        "12MiB",
        "--type",
        "linux",
        "--no-backup",
        "--allow-write",
        "--i-understand-this-erases",
        ds,
        "--json",
    ]);
    must_ok(&[
        "part",
        "format",
        "--source",
        ds,
        "--partition",
        "1",
        "--fs",
        "fat32",
        "--no-backup",
        "--allow-write",
        "--i-understand-this-erases",
        ds,
        "--json",
    ]);
    must_ok(&[
        "part",
        "edit",
        "--source",
        ds,
        "--partition",
        "1",
        "--type",
        "efi",
        "--no-backup",
        "--allow-write",
        "--i-understand-this-erases",
        ds,
        "--json",
    ]);
    must_ok(&[
        "part",
        "format",
        "--source",
        ds,
        "--partition",
        "2",
        "--fs",
        "ext4",
        "--no-backup",
        "--allow-write",
        "--i-understand-this-erases",
        ds,
        "--json",
    ]);
    must_ok(&[
        "part",
        "format",
        "--source",
        ds,
        "--partition",
        "3",
        "--fs",
        "ext4",
        "--no-backup",
        "--allow-write",
        "--i-understand-this-erases",
        ds,
        "--json",
    ]);
    mkdir(&disk, 1, "/EFI");
    mkdir(&disk, 1, "/EFI/BOOT");
    put_bytes(
        &disk,
        1,
        "/EFI/BOOT/BOOTX64.EFI",
        b"not a PE executable at all!",
        tmp.path(),
    );
    mkdir(&disk, 2, "/etc");
    put_bytes(
        &disk,
        2,
        "/etc/fstab",
        b"UUID=11111111-2222-3333-4444-555555555555 / ext4 defaults 0 1\n",
        tmp.path(),
    );

    let chk: Value =
        serde_json::from_str(&must_ok(&["boot", "check", "--source", ds, "--json"])).unwrap();
    let issues = chk["issues"].as_array().unwrap();
    assert!(
        issues
            .iter()
            .any(|i| i["code"] == "ESP_BOOTLOADER_CORRUPT" && i["repairable"] == false)
    );
    assert!(
        issues
            .iter()
            .any(|i| i["code"] == "LINUX_FSTAB_UUID_MISMATCH" && i["repairable"] == false)
    );
    let plan = necrofs::api::boot::plan_boot_repair(&disk).unwrap();
    assert!(
        plan.actions.is_empty(),
        "ambiguous repairs must not be planned: {plan:?}"
    );
    assert_eq!(plan.refused.len(), 2);
}

#[test]
fn boot_repair_shadow_overlay_and_check_overlay() {
    let tmp = tempfile::tempdir().unwrap();
    let disk = tmp.path().join("linux-ovl.img");
    let ovl = tmp.path().join("bootfix.ovl");
    let ds = disk.to_str().unwrap();
    let os = ovl.to_str().unwrap();
    setup_gpt_disk(&disk, "ext4");

    mkdir(&disk, 1, "/EFI");
    mkdir(&disk, 1, "/EFI/BOOT");
    mkdir(&disk, 1, "/loader");
    mkdir(&disk, 1, "/loader/entries");
    put_bytes(
        &disk,
        1,
        "/EFI/BOOT/BOOTX64.EFI",
        &make_valid_efi_pe(0x8664, 10),
        tmp.path(),
    );
    let old_uuid = "11111111-2222-3333-4444-555555555555";
    let old_partuuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    put_bytes(
        &disk,
        1,
        "/loader/entries/linux.conf",
        format!(
            "title Test Linux\nlinux /vmlinuz\noptions root=PARTUUID={old_partuuid} rootwait rw\n"
        )
        .as_bytes(),
        tmp.path(),
    );
    mkdir(&disk, 2, "/etc");
    put_bytes(
        &disk,
        2,
        "/etc/fstab",
        format!("UUID={old_uuid} / ext4 defaults 0 1\n").as_bytes(),
        tmp.path(),
    );

    // Incompatible flag combinations fail with exit 2.
    for extra in [
        vec!["--out-image", tmp.path().join("x.img").to_str().unwrap()],
        vec!["--allow-write"],
        vec!["--no-backup"],
    ] {
        let mut args = vec!["boot", "repair", "--source", ds, "--shadow-overlay", os];
        args.extend(extra);
        let (code, _, _) = run(&args);
        assert_eq!(code, 2, "expected usage error for {args:?}");
    }

    let sha_before = sha256_file(&disk);
    let rep: Value = serde_json::from_str(&must_ok(&[
        "boot",
        "repair",
        "--source",
        ds,
        "--shadow-overlay",
        os,
        "--json",
    ]))
    .unwrap();
    assert_eq!(rep["ok"], Value::Bool(true), "repair={rep}");
    assert_eq!(rep["plan"]["mode"], "shadow_overlay");
    assert_eq!(rep["plan"]["applied"], Value::Bool(false));
    assert_eq!(rep["plan"]["kernel_notified"], Value::Bool(false));
    assert!(rep["plan"]["shadow_overlay"].is_string());
    assert_eq!(rep["post_check"]["ok"], Value::Bool(true));
    assert_eq!(sha256_file(&disk), sha_before, "source must stay untouched");

    // Plain check still sees broken boot; --overlay check sees repaired boot.
    let raw_chk: Value =
        serde_json::from_str(&must_ok(&["boot", "check", "--source", ds, "--json"])).unwrap();
    assert_eq!(raw_chk["ok"], Value::Bool(false));

    let ovl_chk: Value = serde_json::from_str(&must_ok(&[
        "boot",
        "check",
        "--source",
        ds,
        "--overlay",
        os,
        "--json",
    ]))
    .unwrap();
    assert_eq!(ovl_chk["ok"], Value::Bool(true), "ovl_chk={ovl_chk}");
    assert_eq!(ovl_chk["issues"].as_array().unwrap().len(), 0);

    let insp: Value = serde_json::from_str(&must_ok(&[
        "overlay",
        "inspect",
        "--source",
        ds,
        "--overlay",
        os,
        "--json",
    ]))
    .unwrap();
    assert!(insp["range_count"].as_u64().unwrap() > 0);
}
