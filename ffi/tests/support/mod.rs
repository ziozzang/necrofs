//! Synthetic evidence images for the C ABI, C and Python tests. Built byte by byte in
//! memory from the shared builders in `tests/common`; no mkfs, mount or real device.
#![allow(dead_code)]

#[path = "../../../tests/common/ext.rs"]
mod ext;
#[path = "../../../tests/common/fat.rs"]
mod fat;

use std::fs::{self, File};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// One file the tests expect to find and recover.
pub struct Expected {
    pub name: &'static str,
    pub data: Vec<u8>,
}

impl Expected {
    pub fn sha256(&self) -> String {
        necrofs::forensics::compute_hashes(&self.data).sha256
    }

    fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "name": self.name,
            "size": self.data.len(),
            "sha256": self.sha256(),
        })
    }
}

/// A written image and what is on it.
pub struct Image {
    pub path: PathBuf,
    /// Partition number to pass, or `None` for a bare filesystem image.
    pub partition: Option<u32>,
    pub live: Expected,
    pub deleted: Expected,
}

impl Image {
    pub fn path_str(&self) -> &str {
        self.path.to_str().expect("fixture paths are UTF-8")
    }

    fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "path": self.path_str(),
            "partition": self.partition,
            "live": self.live.json(),
            "deleted": self.deleted.json(),
        })
    }
}

pub struct Fixtures {
    /// GPT disk whose partition 1 is FAT32 with a live and a deleted file.
    pub fat32: Image,
    /// Bare Ext4 filesystem image with a live and two deleted files.
    pub ext4: Image,
}

impl Fixtures {
    /// The manifest the Python tests read (`NECROFS_TEST_FIXTURES`).
    pub fn manifest(&self) -> serde_json::Value {
        serde_json::json!({ "fat32": self.fat32.json(), "ext4": self.ext4.json() })
    }

    pub fn write_manifest(&self, dir: &Path) -> PathBuf {
        let path = dir.join("fixtures.json");
        fs::write(&path, self.manifest().to_string()).expect("write fixture manifest");
        path
    }
}

/// Write both images into `dir`.
pub fn write_fixtures(dir: &Path) -> Fixtures {
    fs::create_dir_all(dir).expect("create fixture folder");
    let (fat_bytes, live, deleted) = fat32_volume();
    let fat_path = dir.join("fat32_gpt.img");
    write_gpt_disk(&fat_path, 1024 * 1024, &fat_bytes, "FFITEST");
    let ext = ext::build_ext4_image(true);
    let ext_path = dir.join("ext4.img");
    fs::write(&ext_path, &ext.bytes).expect("write ext4 image");
    Fixtures {
        fat32: Image {
            path: fat_path,
            partition: Some(1),
            live: Expected {
                name: "report.pdf",
                data: live,
            },
            deleted: Expected {
                name: "secret.txt",
                data: deleted,
            },
        },
        ext4: Image {
            path: ext_path,
            partition: None,
            live: Expected {
                name: "live.txt",
                data: ext.live_data,
            },
            deleted: Expected {
                name: "secret.txt",
                data: ext.secret_data,
            },
        },
    }
}

/// Find a library Cargo built for this test or example.
///
/// `cargo test` does not always copy the cdylib and staticlib up into the profile folder
/// (`target/<profile>/`), so a file there can be older than the sources. Instead every
/// place Cargo writes them is searched (`target/<profile>/`, `deps/` in the classic layout,
/// `build/necrofs-ffi/<hash>/out/` in the build-dir layout) and the newest file wins: Cargo
/// rebuilds the library before running this test whenever a source changed, so the newest
/// copy is always built from the current sources.
fn artifact(name: &str) -> PathBuf {
    let exe = std::env::current_exe().expect("current executable path");
    let profile = exe
        .ancestors()
        .skip(1)
        .find(|d| d.join(".cargo-lock").is_file())
        .or_else(|| exe.parent().and_then(Path::parent))
        .expect("test executable sits below the profile folder")
        .to_path_buf();
    let mut candidates = vec![profile.join(name), profile.join("deps").join(name)];
    if let Ok(units) = fs::read_dir(profile.join("build").join("necrofs-ffi")) {
        candidates.extend(units.flatten().map(|u| u.path().join("out").join(name)));
    }
    candidates
        .into_iter()
        .filter_map(|p| {
            let modified = p.metadata().ok()?.modified().ok()?;
            Some((modified, p))
        })
        .max_by_key(|(modified, _)| *modified)
        .map(|(_, p)| p)
        .unwrap_or_else(|| profile.join(name))
}

/// Path of the shared library (`libnecrofs_ffi.so`, `.dylib`, or `necrofs_ffi.dll`).
pub fn cdylib_path() -> PathBuf {
    artifact(&format!(
        "{}necrofs_ffi{}",
        std::env::consts::DLL_PREFIX,
        std::env::consts::DLL_SUFFIX
    ))
}

/// Path of the static library (`libnecrofs_ffi.a` or `necrofs_ffi.lib`).
pub fn staticlib_path() -> PathBuf {
    let name = if cfg!(all(windows, target_env = "msvc")) {
        "necrofs_ffi.lib"
    } else {
        "libnecrofs_ffi.a"
    };
    artifact(name)
}

/// The workspace root (the folder holding the `necrofs` Cargo.toml).
pub fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("ffi/ sits in the workspace root")
        .to_path_buf()
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

const GPT_BASIC_DATA_GUID: [u8; 16] = [
    0xa2, 0xa0, 0xd0, 0xeb, 0xe5, 0xb9, 0x33, 0x44, 0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99, 0xc7,
];

/// A GPT disk with one Basic Data partition holding `part_bytes` at `part_start`.
fn write_gpt_disk(path: &Path, part_start: u64, part_bytes: &[u8], part_name: &str) -> u64 {
    let part_end_aligned =
        (part_start + part_bytes.len() as u64).div_ceil(1024 * 1024) * 1024 * 1024;
    let disk_size = part_end_aligned + 1024 * 1024;
    let mut f = File::create(path).expect("create synthetic GPT disk");
    f.set_len(disk_size).expect("set disk length");
    f.seek(SeekFrom::Start(part_start)).unwrap();
    f.write_all(part_bytes).unwrap();

    let last_lba = disk_size / 512 - 1;
    let mut mbr = [0u8; 512];
    mbr[510..512].copy_from_slice(&[0x55, 0xaa]);
    mbr[446 + 4] = 0xee;
    mbr[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    mbr[446 + 12..446 + 16].copy_from_slice(&(last_lba.min(u32::MAX as u64) as u32).to_le_bytes());
    f.seek(SeekFrom::Start(0)).unwrap();
    f.write_all(&mbr).unwrap();

    let mut entries = vec![0u8; 128 * 128];
    let e = &mut entries[..128];
    e[0..16].copy_from_slice(&GPT_BASIC_DATA_GUID);
    e[16] = 1;
    e[17] = 0x42;
    let start_lba = part_start / 512;
    let end_lba = start_lba + (part_bytes.len() as u64).div_ceil(512) - 1;
    e[32..40].copy_from_slice(&start_lba.to_le_bytes());
    e[40..48].copy_from_slice(&end_lba.to_le_bytes());
    for (j, unit) in part_name.encode_utf16().take(36).enumerate() {
        e[56 + j * 2..58 + j * 2].copy_from_slice(&unit.to_le_bytes());
    }
    let entries_crc = crc32(&entries);
    for (hdr_lba, alt_lba, table_lba) in [(1u64, last_lba, 2u64), (last_lba, 1u64, last_lba - 32)] {
        let mut h = [0u8; 512];
        h[0..8].copy_from_slice(b"EFI PART");
        h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        h[12..16].copy_from_slice(&92u32.to_le_bytes());
        h[24..32].copy_from_slice(&hdr_lba.to_le_bytes());
        h[32..40].copy_from_slice(&alt_lba.to_le_bytes());
        h[40..48].copy_from_slice(&34u64.to_le_bytes());
        h[48..56].copy_from_slice(&(last_lba - 33).to_le_bytes());
        h[56..72].copy_from_slice(&[0x11; 16]);
        h[72..80].copy_from_slice(&table_lba.to_le_bytes());
        h[80..84].copy_from_slice(&128u32.to_le_bytes());
        h[84..88].copy_from_slice(&128u32.to_le_bytes());
        h[88..92].copy_from_slice(&entries_crc.to_le_bytes());
        let h_crc = crc32(&h[..92]);
        h[16..20].copy_from_slice(&h_crc.to_le_bytes());
        f.seek(SeekFrom::Start(hdr_lba * 512)).unwrap();
        f.write_all(&h).unwrap();
        f.seek(SeekFrom::Start(table_lba * 512)).unwrap();
        f.write_all(&entries).unwrap();
    }
    f.flush().unwrap();
    disk_size
}

/// FAT32 volume with live `report.pdf` and deleted `secret.txt`, FSInfo kept consistent so
/// a read-only check is clean.
fn fat32_volume() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut vol = fat::Fat::new(32);
    let live_data = b"%PDF-1.7\nnecrofs C ABI live fixture payload\n".to_vec();
    let del_data = b"deleted evidence for the necrofs C ABI and Python bindings\n".to_vec();
    vol.file(
        fat::Dir::Root,
        Some("report.pdf"),
        b"REPORT  PDF",
        &live_data,
        false,
    );
    let secret = vol.file(
        fat::Dir::Root,
        Some("secret.txt"),
        b"SECRET  TXT",
        &del_data,
        false,
    );
    vol.delete(&secret);
    let fat_off = vol.fat_offset(0);
    let mut free_count = 0u32;
    let mut next_free = 0xffff_ffffu32;
    for c in 2..vol.clusters + 2 {
        let at = fat_off + c as usize * 4;
        let val = u32::from_le_bytes(vol.img[at..at + 4].try_into().unwrap()) & 0x0fff_ffff;
        if val == 0 {
            free_count += 1;
            if next_free == 0xffff_ffff {
                next_free = c;
            }
        }
    }
    vol.img[71..82].copy_from_slice(b"NO NAME    ");
    vol.img[6 * 512 + 71..6 * 512 + 82].copy_from_slice(b"NO NAME    ");
    for fsinfo_sec in [1usize, 7] {
        let base = fsinfo_sec * 512;
        vol.img[base + 488..base + 492].copy_from_slice(&free_count.to_le_bytes());
        vol.img[base + 492..base + 496].copy_from_slice(&next_free.to_le_bytes());
    }
    (vol.img, live_data, del_data)
}
