//! Large-directory NTFS `$I30` B-tree split, root-promotion, height-2 split, deletion,
//! rebalancing, and refusal tests.
//!
//! Includes both:
//! - A real `/sbin/mkntfs -F -Q` + `/usr/bin/ntfsfix -n` 85-file single-directory stress test
//!   (runs when those tools are installed).
//! - Cross-platform synthetic tests (using `tests/common/ntfs_fmt.rs`) verifying height >= 2
//!   B-tree splits, full on-disk invariant checks, internal-node deletion, leaf merge/rebalance,
//!   slot reuse, emptying/removing a large directory, and zero-bytes-written refusal on disk full.
//!
//! Never touches real `/dev` devices and never runs `mount`, `losetup`, or `sudo`.

#[path = "common/ntfs_fmt.rs"]
mod ntfs_fmt;

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::Command;

const MIB: u64 = 1 << 20;

fn find_tool(name: &str) -> Option<PathBuf> {
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let p = dir.join(name);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    #[cfg(unix)]
    for dir in ["/sbin", "/usr/sbin", "/bin", "/usr/bin"] {
        let p = Path::new(dir).join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn necrofs() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_necrofs"));
    cmd.env("NECROFS_NO_UPDATE_CHECK", "1");
    cmd
}

fn run(args: &[&str]) -> (i32, String, String) {
    let out = necrofs().args(args).output().expect("run necrofs");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn run_json(args: &[&str]) -> Value {
    let (code, stdout, stderr) = run(args);
    assert_eq!(code, 0, "args={args:?}\nstdout={stdout}\nstderr={stderr}");
    serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("bad json ({e}): {stdout}"))
}

fn sha256_bytes(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn sha256_file(path: &Path) -> String {
    sha256_bytes(&fs::read(path).expect("read file for sha256"))
}

fn pattern(seed: usize, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| ((seed.wrapping_mul(73) ^ i.wrapping_mul(31)).wrapping_add(i / 17)) as u8)
        .collect()
}

fn apply_put(img: &Path, local: &Path, dest: &str, overwrite: bool) -> Value {
    let img_s = img.to_str().unwrap();
    let mut args = vec![
        "fs",
        "put",
        "--source",
        img_s,
        "--file",
        local.to_str().unwrap(),
        "--dest",
        dest,
        "--allow-write",
        "--i-understand-this-erases",
        img_s,
        "--json",
    ];
    if overwrite {
        args.push("--overwrite");
    }
    run_json(&args)
}

fn apply_mkdir(img: &Path, path: &str) -> Value {
    let img_s = img.to_str().unwrap();
    run_json(&[
        "fs",
        "mkdir",
        "--source",
        img_s,
        "--path",
        path,
        "--allow-write",
        "--i-understand-this-erases",
        img_s,
        "--json",
    ])
}

fn apply_rm(img: &Path, path: &str) -> Value {
    let img_s = img.to_str().unwrap();
    run_json(&[
        "fs",
        "rm",
        "--source",
        img_s,
        "--path",
        path,
        "--allow-write",
        "--i-understand-this-erases",
        img_s,
        "--json",
    ])
}

fn check_ok(img: &Path, label: &str) {
    let rep = run_json(&["check", "--source", img.to_str().unwrap(), "--json"]);
    assert_eq!(rep["ok"], true, "necrofs check failed ({label}): {rep}");
}

fn assert_ntfsfix_ok(img: &Path, label: &str) {
    let Some(ntfsfix) = find_tool("ntfsfix") else {
        return;
    };
    let out = Command::new(ntfsfix)
        .args(["-n", img.to_str().unwrap()])
        .output()
        .expect("run ntfsfix -n");
    assert!(
        out.status.success(),
        "ntfsfix -n failed ({label}, code {:?})\nstdout={}\nstderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

fn scan_dump_live_hashes(dir: &Path, img: &Path, tag: &str) -> BTreeMap<String, String> {
    let catalog = dir.join(format!("{tag}.sqlite"));
    let out = dir.join(format!("{tag}_dump"));
    let _ = run_json(&[
        "scan",
        "--source",
        img.to_str().unwrap(),
        "--catalog",
        catalog.to_str().unwrap(),
        "--full",
        "--json",
    ]);
    let _ = run_json(&[
        "dump",
        "--source",
        img.to_str().unwrap(),
        "--catalog",
        catalog.to_str().unwrap(),
        "--target",
        out.to_str().unwrap(),
        "--json",
    ]);
    let manifest: Value =
        serde_json::from_slice(&fs::read(out.join("manifest.json")).expect("read manifest"))
            .expect("parse manifest");
    let entries = manifest["files"].as_array().expect("manifest files");
    let mut map = BTreeMap::new();
    for entry in entries {
        if entry["kind"].as_str() != Some("LIVE") {
            continue;
        }
        if let (Some(path), Some(rel)) = (entry["path"].as_str(), entry["output"].as_str()) {
            let norm = if path.starts_with('/') {
                path.to_owned()
            } else {
                format!("/{path}")
            };
            let sha = sha256_file(&out.join(rel));
            if let Some(expected) = entry["content_sha256"].as_str() {
                assert_eq!(sha, expected, "manifest sha256 mismatch for {norm}");
            }
            map.insert(norm, sha);
        }
    }
    map
}

// ===========================================================================
// Minimal on-disk NTFS `$I30` B-tree inspector for invariant verification
// ===========================================================================

fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(b[at..at + 2].try_into().unwrap())
}
fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
fn le64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

fn unseal(buf: &mut [u8], what: &str) {
    let usa_off = usize::from(le16(buf, 4));
    let count = usize::from(le16(buf, 6));
    assert!(count >= 2, "{what}: invalid usa_count {count}");
    let usn = le16(buf, usa_off);
    for i in 0..count - 1 {
        let tail = (i + 1) * 512 - 2;
        assert_eq!(le16(buf, tail), usn, "{what}: USA mismatch at sector {i}");
        buf[tail] = buf[usa_off + 2 + i * 2];
        buf[tail + 1] = buf[usa_off + 3 + i * 2];
    }
}

fn decode_runs(rl: &[u8]) -> Vec<(u64, u64, Option<u64>)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut vcn = 0u64;
    let mut prev_lcn = 0i64;
    while pos < rl.len() && rl[pos] != 0 {
        let hdr = rl[pos];
        pos += 1;
        let lf = (hdr & 0x0F) as usize;
        let of = (hdr >> 4) as usize;
        let mut len_b = [0u8; 8];
        len_b[..lf].copy_from_slice(&rl[pos..pos + lf]);
        let len = u64::from_le_bytes(len_b);
        pos += lf;
        let lcn = if of == 0 {
            None
        } else {
            let mut off_b = [if rl[pos + of - 1] & 0x80 != 0 {
                0xFF
            } else {
                0
            }; 8];
            off_b[..of].copy_from_slice(&rl[pos..pos + of]);
            pos += of;
            prev_lcn += i64::from_le_bytes(off_b);
            Some(prev_lcn as u64)
        };
        out.push((vcn, len, lcn));
        vcn += len;
    }
    out
}

fn read_stream(
    img: &[u8],
    cluster: usize,
    runs: &[(u64, u64, Option<u64>)],
    off: usize,
    len: usize,
) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut pos = off;
    let end = off + len;
    while pos < end {
        let vcn = (pos / cluster) as u64;
        let (rv, rl, lcn) = runs
            .iter()
            .copied()
            .find(|&(rv, rl, _)| vcn >= rv && vcn < rv + rl)
            .expect("stream offset mapped");
        let run_end = ((rv + rl) as usize) * cluster;
        let take = (end - pos).min(run_end - pos);
        if let Some(l) = lcn {
            let abs = (l as usize + (vcn - rv) as usize) * cluster + (pos % cluster);
            out[pos - off..pos - off + take].copy_from_slice(&img[abs..abs + take]);
        }
        pos += take;
    }
    out
}

fn find_attr<'a>(rec: &'a [u8], ty: u32, name: &str) -> Option<&'a [u8]> {
    let want: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut pos = usize::from(le16(rec, 0x14));
    let used = (le32(rec, 0x18) as usize).min(rec.len());
    while pos + 8 <= used {
        let aty = le32(rec, pos);
        if aty == 0xFFFF_FFFF {
            break;
        }
        let alen = le32(rec, pos + 4) as usize;
        let nlen = usize::from(rec[pos + 9]);
        let noff = usize::from(le16(rec, pos + 0x0A));
        let aname = &rec[pos + noff..pos + noff + nlen * 2];
        if aty == ty && aname == want.as_slice() {
            return Some(&rec[pos..pos + alen]);
        }
        pos += alen;
    }
    None
}

fn parse_node_entries(area: &[u8]) -> Vec<(String, Option<u64>, bool)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let len = usize::from(le16(area, pos + 8));
        let klen = usize::from(le16(area, pos + 10));
        let flags = le16(area, pos + 12);
        let sub = if flags & 1 != 0 {
            Some(le64(area, pos + len - 8))
        } else {
            None
        };
        let is_last = flags & 2 != 0;
        let name = if is_last {
            String::new()
        } else {
            let key = &area[pos + 0x10..pos + 0x10 + klen];
            let n = usize::from(key[0x40]);
            let units: Vec<u16> = key[0x42..0x42 + n * 2]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            String::from_utf16(&units).unwrap()
        };
        out.push((name, sub, is_last));
        pos += len;
        if is_last {
            break;
        }
    }
    out
}

struct TreeReport {
    height: usize,
    root_keys: Vec<String>,
    internal_block_keys: Vec<String>,
    leaf_blocks: usize,
    internal_blocks: usize,
    all_keys: BTreeSet<String>,
}

fn inspect_dir_btree(img_path: &Path, dir_name: &str) -> TreeReport {
    let img = fs::read(img_path).unwrap();
    let bps = usize::from(le16(&img, 0x0B));
    let spc = usize::from(img[0x0D]);
    let cluster = bps * spc;
    let mft_lcn = le64(&img, 0x30) as usize;
    let raw_rs = img[0x40] as i8;
    let rec_size = if raw_rs < 0 {
        1usize << (-raw_rs as u32)
    } else {
        raw_rs as usize * cluster
    };

    let mut rec0 = img[mft_lcn * cluster..mft_lcn * cluster + rec_size].to_vec();
    unseal(&mut rec0, "rec0");
    let mft_data = find_attr(&rec0, 0x80, "").expect("mft data");
    let mft_runs = decode_runs(&mft_data[usize::from(le16(mft_data, 0x20))..]);
    let mft_size = le64(mft_data, 0x30) as usize;
    let total_recs = mft_size / rec_size;

    let load_rec = |n: usize| -> Vec<u8> {
        let mut r = read_stream(&img, cluster, &mft_runs, n * rec_size, rec_size);
        assert_eq!(&r[0..4], b"FILE", "rec {n} magic");
        unseal(&mut r, &format!("rec {n}"));
        r
    };

    // Load $UpCase (record 10).
    let up_rec = load_rec(10);
    let up_data = find_attr(&up_rec, 0x80, "").expect("upcase data");
    let up_runs = decode_runs(&up_data[usize::from(le16(up_data, 0x20))..]);
    let up_bytes = read_stream(&img, cluster, &up_runs, 0, 131_072);
    let upcase: Vec<u16> = up_bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    let collate = |a: &str, b: &str| {
        let au: Vec<u16> = a.encode_utf16().collect();
        let bu: Vec<u16> = b.encode_utf16().collect();
        au.iter()
            .map(|&u| upcase[usize::from(u)])
            .cmp(bu.iter().map(|&u| upcase[usize::from(u)]))
            .then_with(|| au.cmp(&bu))
    };

    // Locate `dir_name` record by scanning live directory records with matching $FILE_NAME.
    let mut dir_rec = None;
    for n in 24..total_recs {
        let raw = read_stream(&img, cluster, &mft_runs, n * rec_size, rec_size);
        if &raw[0..4] != b"FILE" {
            continue;
        }
        let mut r = raw;
        unseal(&mut r, &format!("scan rec {n}"));
        let flags = le16(&r, 0x16);
        if flags & 0x03 != 0x03 {
            continue;
        }
        if let Some(fna) = find_attr(&r, 0x30, "") {
            let voff = usize::from(le16(fna, 0x14));
            let vlen = le32(fna, 0x10) as usize;
            let v = &fna[voff..voff + vlen];
            let nl = usize::from(v[0x40]);
            let units: Vec<u16> = v[0x42..0x42 + nl * 2]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            if String::from_utf16(&units).ok().as_deref() == Some(dir_name) {
                dir_rec = Some(r);
                break;
            }
        }
    }
    let dir_rec = dir_rec.unwrap_or_else(|| panic!("directory '{dir_name}' not found"));

    let ir = find_attr(&dir_rec, 0x90, "$I30").expect("$INDEX_ROOT:$I30");
    let ir_voff = usize::from(le16(ir, 0x14));
    let ir_vlen = le32(ir, 0x10) as usize;
    let irv = &ir[ir_voff..ir_voff + ir_vlen];
    let block_size = le32(irv, 8) as usize;
    let root_eoff = le32(irv, 0x10) as usize;
    let root_ilen = le32(irv, 0x14) as usize;
    let root_large = irv[0x1C] & 1 != 0;
    assert!(root_large, "expected '{dir_name}' to have LARGE_INDEX set");
    let root_entries = parse_node_entries(&irv[0x10 + root_eoff..0x10 + root_ilen]);

    let ia = find_attr(&dir_rec, 0xA0, "$I30").expect("$INDEX_ALLOCATION:$I30");
    let ia_runs = decode_runs(&ia[usize::from(le16(ia, 0x20))..]);
    let bm_attr = find_attr(&dir_rec, 0xB0, "$I30").expect("$BITMAP:$I30");
    let bm = if bm_attr[8] == 0 {
        let off = usize::from(le16(bm_attr, 0x14));
        let len = le32(bm_attr, 0x10) as usize;
        bm_attr[off..off + len].to_vec()
    } else {
        let b_runs = decode_runs(&bm_attr[usize::from(le16(bm_attr, 0x20))..]);
        let b_size = le64(bm_attr, 0x30) as usize;
        read_stream(&img, cluster, &b_runs, 0, b_size)
    };
    let vcn_unit = if block_size >= cluster { cluster } else { 512 } as u64;
    let vcn_step = (block_size as u64) / vcn_unit;

    struct WalkCtx<'a> {
        img: &'a [u8],
        cluster: usize,
        block_size: usize,
        vcn_unit: u64,
        vcn_step: u64,
        ia_runs: &'a [(u64, u64, Option<u64>)],
        collate: &'a dyn Fn(&str, &str) -> std::cmp::Ordering,
        visited_slots: BTreeSet<u64>,
        leaf_depths: BTreeSet<usize>,
        leaf_blocks: usize,
        internal_blocks: usize,
        internal_block_keys: Vec<String>,
        all_keys: BTreeSet<String>,
    }

    impl WalkCtx<'_> {
        fn walk(&mut self, vcn: u64, depth: usize, lo: Option<&str>, hi: Option<&str>) {
            let slot = vcn / self.vcn_step;
            assert!(
                self.visited_slots.insert(slot),
                "duplicate visit of VCN {vcn}"
            );
            let mut raw = read_stream(
                self.img,
                self.cluster,
                self.ia_runs,
                (vcn * self.vcn_unit) as usize,
                self.block_size,
            );
            assert_eq!(&raw[0..4], b"INDX", "VCN {vcn} magic");
            unseal(&mut raw, &format!("INDX VCN {vcn}"));
            assert_eq!(le64(&raw, 0x10), vcn, "VCN field mismatch");
            let eoff = le32(&raw, 0x18) as usize;
            let ilen = le32(&raw, 0x1C) as usize;
            let alloc = le32(&raw, 0x20) as usize;
            assert!(ilen <= alloc && 0x18 + alloc <= raw.len());
            let is_internal = raw[0x24] & 1 != 0;
            let entries = parse_node_entries(&raw[0x18 + eoff..0x18 + ilen]);
            assert!(entries.last().unwrap().2, "missing END entry");

            let mut prev_key: Option<String> = lo.map(str::to_owned);
            for (i, (name, sub, is_last)) in entries.iter().enumerate() {
                assert_eq!(
                    sub.is_some(),
                    is_internal,
                    "VCN {vcn} entry {i} subnode flag disagrees with node flags={is_internal}"
                );
                if !is_last {
                    if let Some(ref p) = prev_key {
                        assert_eq!(
                            (self.collate)(p, name),
                            std::cmp::Ordering::Less,
                            "VCN {vcn} out-of-order key '{p}' vs '{name}'"
                        );
                    }
                    if let Some(h) = hi {
                        assert_eq!(
                            (self.collate)(name, h),
                            std::cmp::Ordering::Less,
                            "VCN {vcn} key '{name}' >= upper bound '{h}'"
                        );
                    }
                    assert!(self.all_keys.insert(name.clone()), "duplicate key '{name}'");
                    if is_internal {
                        self.internal_block_keys.push(name.clone());
                    }
                    prev_key = Some(name.clone());
                }
                if let Some(child) = sub {
                    let child_lo = if i == 0 {
                        lo
                    } else {
                        Some(entries[i - 1].0.as_str())
                    };
                    let child_hi = if *is_last { hi } else { Some(name.as_str()) };
                    self.walk(*child, depth + 1, child_lo, child_hi);
                }
            }
            if is_internal {
                self.internal_blocks += 1;
                assert!(entries.len() >= 2, "internal VCN {vcn} must have >= 1 key");
            } else {
                self.leaf_blocks += 1;
                self.leaf_depths.insert(depth);
            }
        }
    }

    let mut ctx = WalkCtx {
        img: &img,
        cluster,
        block_size,
        vcn_unit,
        vcn_step,
        ia_runs: &ia_runs,
        collate: &collate,
        visited_slots: BTreeSet::new(),
        leaf_depths: BTreeSet::new(),
        leaf_blocks: 0,
        internal_blocks: 0,
        internal_block_keys: Vec::new(),
        all_keys: BTreeSet::new(),
    };

    let mut root_keys = Vec::new();
    let mut prev_key: Option<String> = None;
    for (i, (name, sub, is_last)) in root_entries.iter().enumerate() {
        assert!(sub.is_some(), "large root entry {i} missing subnode VCN");
        if !is_last {
            if let Some(ref p) = prev_key {
                assert_eq!(
                    collate(p, name),
                    std::cmp::Ordering::Less,
                    "root out-of-order key '{p}' vs '{name}'"
                );
            }
            assert!(
                ctx.all_keys.insert(name.clone()),
                "duplicate root key '{name}'"
            );
            root_keys.push(name.clone());
            prev_key = Some(name.clone());
        }
        let child_lo = if i == 0 {
            None
        } else {
            Some(root_entries[i - 1].0.as_str())
        };
        let child_hi = if *is_last { None } else { Some(name.as_str()) };
        ctx.walk(sub.unwrap(), 1, child_lo, child_hi);
    }

    assert_eq!(
        ctx.leaf_depths.len(),
        1,
        "all leaves must share the same depth, got {:?}",
        ctx.leaf_depths
    );
    // Verify $BITMAP:$I30 matches the exact set of reachable slots.
    let mut bitmap_slots = BTreeSet::new();
    for (bi, &byte) in bm.iter().enumerate() {
        for bit in 0..8 {
            if byte & (1 << bit) != 0 {
                bitmap_slots.insert((bi * 8 + bit) as u64);
            }
        }
    }
    assert_eq!(
        bitmap_slots, ctx.visited_slots,
        "$BITMAP:$I30 bits mismatch reachable INDX slots"
    );

    TreeReport {
        height: *ctx.leaf_depths.iter().next().unwrap(),
        root_keys,
        internal_block_keys: ctx.internal_block_keys,
        leaf_blocks: ctx.leaf_blocks,
        internal_blocks: ctx.internal_blocks,
        all_keys: ctx.all_keys,
    }
}

// ===========================================================================
// Tests
// ===========================================================================

#[test]
fn ntfs_real_mkntfs_85_files_large_dir_promote_split_rm_overwrite() {
    let Some(mkntfs) = find_tool("mkntfs") else {
        eprintln!("skipping: /sbin/mkntfs not installed");
        return;
    };
    let Some(ntfsfix) = find_tool("ntfsfix") else {
        eprintln!("skipping: /usr/bin/ntfsfix not installed");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("mkntfs_bigdir.img");
    let f = File::create(&img).unwrap();
    f.set_len(64 * MIB).unwrap();
    f.sync_all().unwrap();

    let out = Command::new(&mkntfs)
        .args(["-F", "-Q", "-L", "LARGEDIR", img.to_str().unwrap()])
        .output()
        .expect("run mkntfs");
    assert!(
        out.status.success(),
        "mkntfs failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let nf = Command::new(&ntfsfix)
        .args(["-n", img.to_str().unwrap()])
        .output()
        .expect("run ntfsfix -n");
    assert!(nf.status.success(), "initial ntfsfix failed");
    check_ok(&img, "initial mkntfs");

    let _ = apply_mkdir(&img, "/bigdir");

    // Build 85 filenames in pseudo-shuffled order with a mix of resident, non-resident,
    // upper/lower ASCII, and Korean UTF-16 names.
    let mut specs: Vec<(String, Vec<u8>)> = Vec::with_capacity(85);
    for i in 0..85usize {
        let name = match i % 5 {
            0 => format!("보고서_{i:02}_최종검토자료.txt"),
            1 => format!("Alpha_{i:02}_Document_Record.bin"),
            2 => format!("사진_가나다_{i:02}_원본파일.dat"),
            3 => format!("log_entry_{i:02}_payload_data.log"),
            _ => format!("ZETA_{i:02}_ARCHIVE_ITEM.txt"),
        };
        let len = match i % 4 {
            0 => 120 + i,              // resident
            1 => 4096 + i * 13,        // non-resident (~2 clusters)
            2 => 20 + (i * 7) % 180,   // resident
            _ => 9000 + (i % 5) * 512, // non-resident (3 clusters)
        };
        specs.push((name, pattern(i + 1, len)));
    }
    // Deterministic permutation so inserts hit front, middle, and back of leaves.
    let mut expected: BTreeMap<String, String> = BTreeMap::new();
    let mut expanded_count = 0usize;
    let payload_path = dir.path().join("payload.bin");
    for step in 0..85usize {
        let idx = (step * 37) % 85;
        let (ref name, ref bytes) = specs[idx];
        fs::write(&payload_path, bytes).unwrap();
        let dest = format!("/bigdir/{name}");
        let r = apply_put(&img, &payload_path, &dest, false);
        assert_eq!(r["applied"], true, "put {dest} failed: {r}");
        if r["dir_expanded"] == true {
            expanded_count += 1;
        }
        expected.insert(dest, sha256_bytes(bytes));
    }
    assert!(
        expanded_count >= 3,
        "expected promotion + multiple splits (dir_expanded count >= 3), got {expanded_count}"
    );

    let before_rm = inspect_dir_btree(&img, "bigdir");
    assert!(
        before_rm.leaf_blocks >= 3,
        "expected >= 3 INDX leaf blocks for 85 files, got {}",
        before_rm.leaf_blocks
    );
    assert!(
        !before_rm.root_keys.is_empty(),
        "expected promoted keys in $INDEX_ROOT"
    );
    assert_eq!(before_rm.all_keys.len(), 85);

    // Delete 15 files: ALL promoted keys in $INDEX_ROOT first, then leaf entries.
    let mut to_delete: Vec<String> = before_rm.root_keys.clone();
    for (name, _) in &specs {
        if to_delete.len() >= 15 {
            break;
        }
        if !to_delete.contains(name) {
            to_delete.push(name.clone());
        }
    }
    to_delete.truncate(15);
    assert_eq!(to_delete.len(), 15);
    for name in &to_delete {
        let dest = format!("/bigdir/{name}");
        let r = apply_rm(&img, &dest);
        assert_eq!(r["applied"], true, "rm {dest} failed: {r}");
        assert!(expected.remove(&dest).is_some());
    }
    assert_eq!(expected.len(), 70);

    // Overwrite 5 remaining files (resident <-> non-resident mix, including promoted keys).
    let after_rm = inspect_dir_btree(&img, "bigdir");
    let mut to_overwrite: Vec<String> = after_rm.root_keys.iter().take(2).cloned().collect();
    for key in expected.keys() {
        if to_overwrite.len() >= 5 {
            break;
        }
        let leaf = key.strip_prefix("/bigdir/").unwrap().to_owned();
        if !to_overwrite.contains(&leaf) {
            to_overwrite.push(leaf);
        }
    }
    for (i, name) in to_overwrite.iter().enumerate() {
        let new_len = if i % 2 == 0 {
            12 * 1024 + i * 77
        } else {
            96 + i
        };
        let new_bytes = pattern(500 + i, new_len);
        fs::write(&payload_path, &new_bytes).unwrap();
        let dest = format!("/bigdir/{name}");
        let r = apply_put(&img, &payload_path, &dest, true);
        assert_eq!(r["overwritten"], true, "overwrite {dest} failed: {r}");
        expected.insert(dest, sha256_bytes(&new_bytes));
    }

    let final_tree = inspect_dir_btree(&img, "bigdir");
    assert_eq!(final_tree.all_keys.len(), 70);

    assert_ntfsfix_ok(&img, "mkntfs 85-file post-rm-overwrite");
    check_ok(&img, "mkntfs 85-file post-rm-overwrite");

    let dumped = scan_dump_live_hashes(dir.path(), &img, "mkntfs_bigdir");
    for (path, hash) in &expected {
        assert_eq!(
            dumped.get(path).map(String::as_str),
            Some(hash.as_str()),
            "missing or SHA-256 mismatch for {path}"
        );
    }
    for name in &to_delete {
        let path = format!("/bigdir/{name}");
        assert!(
            !dumped.contains_key(&path),
            "deleted file lingered in dump: {path}"
        );
    }
    assert_eq!(
        dumped.keys().filter(|k| k.starts_with("/bigdir/")).count(),
        70
    );
}

#[test]
fn ntfs_synthetic_large_dir_height2_split_and_rebalance() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("synth_huge.img");
    let opts = ntfs_fmt::NtfsFmt {
        size_bytes: 32 << 20,
        mft_records: 64,
        ..Default::default()
    };
    fs::write(&img, ntfs_fmt::format(&opts)).unwrap();
    check_ok(&img, "initial synth");
    assert_ntfsfix_ok(&img, "initial synth");

    let _ = apply_mkdir(&img, "/huge");
    let payload_path = dir.path().join("item.bin");
    let mut expected: BTreeMap<String, String> = BTreeMap::new();

    // Long ~55-char UTF-16 names (~176-byte $I30 entries => ~22 entries/leaf, ~4 keys/root)
    // so 115 files reliably triggers height >= 2 (splitting $INDEX_ROOT itself into internal INDX blocks)!
    let count = 115usize;
    let mut names = Vec::with_capacity(count);
    for i in 0..count {
        let name = if i % 3 == 0 {
            format!("한글긴파일이름_테스트문서_영역_{i:03}_추가식별자정보포함.dat")
        } else {
            format!("long_directory_entry_sample_file_name_index_{i:03}_payload.bin")
        };
        names.push(name);
    }

    for step in 0..count {
        let idx = (step * 43) % count;
        let name = &names[idx];
        let bytes = pattern(100 + idx, if idx.is_multiple_of(5) { 5000 } else { 180 });
        fs::write(&payload_path, &bytes).unwrap();
        let dest = format!("/huge/{name}");
        let r = apply_put(&img, &payload_path, &dest, false);
        assert_eq!(r["applied"], true, "put {dest}: {r}");
        expected.insert(dest, sha256_bytes(&bytes));
    }

    let tree = inspect_dir_btree(&img, "huge");
    assert!(
        tree.height >= 2,
        "expected height >= 2 (split $INDEX_ROOT), got height={} leaves={} internal={}",
        tree.height,
        tree.leaf_blocks,
        tree.internal_blocks
    );
    assert!(
        tree.internal_blocks >= 2,
        "expected >= 2 internal INDX blocks, got {}",
        tree.internal_blocks
    );
    assert!(!tree.internal_block_keys.is_empty());
    assert_eq!(tree.all_keys.len(), count);
    check_ok(&img, "synth height>=2 after insert");
    assert_ntfsfix_ok(&img, "synth height>=2 after insert");

    // Delete root keys, internal INDX block keys, and an entire range of sorted keys to force
    // leaf emptying + merge/borrow rebalancing.
    let mut sorted_names: Vec<String> = tree.all_keys.iter().cloned().collect();
    sorted_names.sort();
    let mut to_delete: Vec<String> = Vec::new();
    for k in tree.root_keys.iter().chain(tree.internal_block_keys.iter()) {
        if !to_delete.contains(k) {
            to_delete.push(k.clone());
        }
    }
    // Also delete a contiguous run of 35 sorted entries to guarantee emptying at least one leaf block.
    for k in sorted_names.iter().skip(10).take(35) {
        if !to_delete.contains(k) {
            to_delete.push(k.clone());
        }
    }
    for name in &to_delete {
        let dest = format!("/huge/{name}");
        let r = apply_rm(&img, &dest);
        assert_eq!(r["applied"], true, "rm {dest}: {r}");
        assert!(expected.remove(&dest).is_some());
    }

    let after_del = inspect_dir_btree(&img, "huge");
    assert_eq!(after_del.all_keys.len(), expected.len());
    check_ok(&img, "synth height>=2 after delete & rebalance");
    assert_ntfsfix_ok(&img, "synth height>=2 after delete & rebalance");

    // Overwrite 5 remaining entries (including root/internal keys if present).
    let mut ov_list: Vec<String> = after_del
        .root_keys
        .iter()
        .chain(after_del.internal_block_keys.iter())
        .take(3)
        .cloned()
        .collect();
    for k in &after_del.all_keys {
        if ov_list.len() >= 5 {
            break;
        }
        if !ov_list.contains(k) {
            ov_list.push(k.clone());
        }
    }
    for (i, name) in ov_list.iter().enumerate() {
        let bytes = pattern(800 + i, 4500 + i * 256);
        fs::write(&payload_path, &bytes).unwrap();
        let dest = format!("/huge/{name}");
        let r = apply_put(&img, &payload_path, &dest, true);
        assert_eq!(r["overwritten"], true);
        expected.insert(dest, sha256_bytes(&bytes));
    }

    // Re-insert 10 fresh files (exercises reusing cleared $BITMAP:$I30 slots).
    for i in 0..10usize {
        let name = format!("reused_slot_inserted_entry_{i:02}_after_delete.txt");
        let bytes = pattern(900 + i, 250 + i * 500);
        fs::write(&payload_path, &bytes).unwrap();
        let dest = format!("/huge/{name}");
        let r = apply_put(&img, &payload_path, &dest, false);
        assert_eq!(r["applied"], true);
        expected.insert(dest, sha256_bytes(&bytes));
    }

    let final_tree = inspect_dir_btree(&img, "huge");
    assert_eq!(final_tree.all_keys.len(), expected.len());
    check_ok(&img, "synth height>=2 final");
    assert_ntfsfix_ok(&img, "synth height>=2 final");

    let dumped = scan_dump_live_hashes(dir.path(), &img, "synth_huge");
    for (path, hash) in &expected {
        assert_eq!(
            dumped.get(path).map(String::as_str),
            Some(hash.as_str()),
            "SHA-256 mismatch for {path}"
        );
    }
    for name in &to_delete {
        let path = format!("/huge/{name}");
        assert!(!dumped.contains_key(&path), "deleted file lingered: {path}");
    }
}

#[test]
fn ntfs_large_dir_empty_after_delete_all_and_rmdir() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("clear_me.img");
    fs::write(&img, ntfs_fmt::format(&ntfs_fmt::NtfsFmt::default())).unwrap();

    let _ = apply_mkdir(&img, "/clear_me");
    let lp = dir.path().join("c.bin");
    fs::write(&lp, b"small").unwrap();

    let names: Vec<String> = (0..40)
        .map(|i| format!("entry_{i:02}_very_long_directory_test_file_name.txt"))
        .collect();
    for name in &names {
        let _ = apply_put(&img, &lp, &format!("/clear_me/{name}"), false);
    }
    let tree = inspect_dir_btree(&img, "clear_me");
    assert!(tree.leaf_blocks >= 2, "expected split into >= 2 leaves");

    for name in &names {
        let r = apply_rm(&img, &format!("/clear_me/{name}"));
        assert_eq!(r["applied"], true);
    }
    let emptied = inspect_dir_btree(&img, "clear_me");
    assert_eq!(emptied.all_keys.len(), 0);
    assert_eq!(emptied.leaf_blocks, 1);
    check_ok(&img, "emptied large dir");
    assert_ntfsfix_ok(&img, "emptied large dir");

    let r_dir = apply_rm(&img, "/clear_me");
    assert_eq!(r_dir["applied"], true);
    check_ok(&img, "after rmdir large dir");
    assert_ntfsfix_ok(&img, "after rmdir large dir");
}

#[test]
fn ntfs_large_dir_disk_full_refusal_writes_zero_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("tight.img");
    let opts = ntfs_fmt::NtfsFmt {
        size_bytes: 2 << 20,
        mft_records: 96,
        ..Default::default()
    };
    fs::write(&img, ntfs_fmt::format(&opts)).unwrap();
    let _ = apply_mkdir(&img, "/tight");

    let small = dir.path().join("s.bin");
    fs::write(&small, b"tiny").unwrap();

    // First promote /tight to INDX VCN 0 while space is available.
    for i in 0..10 {
        let name = format!("seed_{i:02}_long_name_for_index_entry_padding.txt");
        let _ = apply_put(&img, &small, &format!("/tight/{name}"), false);
    }
    assert!(inspect_dir_btree(&img, "tight").leaf_blocks >= 1);

    // Fill all remaining free clusters with filler files in root.
    for sz_c in [32usize, 8, 2, 1] {
        let fp = dir.path().join(format!("pad_{sz_c}.bin"));
        fs::write(&fp, vec![0x55u8; sz_c * 4096]).unwrap();
        for j in 0..32 {
            let (code, _, _) = run(&[
                "fs",
                "put",
                "--source",
                img.to_str().unwrap(),
                "--file",
                fp.to_str().unwrap(),
                "--dest",
                &format!("/pad_{sz_c}_{j}.bin"),
                "--allow-write",
                "--i-understand-this-erases",
                img.to_str().unwrap(),
            ]);
            if code != 0 {
                break;
            }
        }
    }

    // Now insert resident files into /tight until the leaf INDX block needs to split with 0 free clusters.
    let mut hit_refusal = false;
    for i in 10..60 {
        let name = format!("fill_{i:02}_very_long_name_to_force_indx_split_0123456789abcdef.txt");
        let before = sha256_file(&img);
        let (code, _, err) = run(&[
            "fs",
            "put",
            "--source",
            img.to_str().unwrap(),
            "--file",
            small.to_str().unwrap(),
            "--dest",
            &format!("/tight/{name}"),
            "--allow-write",
            "--i-understand-this-erases",
            img.to_str().unwrap(),
        ]);
        if code != 0 {
            assert_eq!(code, 20, "expected exit 20, got {code}: {err}");
            assert!(
                err.contains("INSUFFICIENT_SPACE") || err.contains("NTFS_MFT_FULL"),
                "unexpected refusal message: {err}"
            );
            assert_eq!(
                sha256_file(&img),
                before,
                "image modified on split out-of-space refusal"
            );
            hit_refusal = true;
            break;
        }
    }
    assert!(
        hit_refusal,
        "expected INSUFFICIENT_SPACE refusal on full disk split"
    );
    check_ok(&img, "post refusal check");
    assert_ntfsfix_ok(&img, "post refusal ntfsfix");
}

#[test]
fn ntfs_real_mkntfs_cluster_1k_and_8k_large_dir() {
    let Some(mkntfs) = find_tool("mkntfs") else {
        eprintln!("skipping: /sbin/mkntfs not installed");
        return;
    };
    let Some(ntfsfix) = find_tool("ntfsfix") else {
        eprintln!("skipping: /usr/bin/ntfsfix not installed");
        return;
    };
    for cluster_size in [1024usize, 8192usize] {
        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join(format!("mkntfs_c{cluster_size}.img"));
        let f = File::create(&img).unwrap();
        f.set_len(64 * MIB).unwrap();
        f.sync_all().unwrap();
        let out = Command::new(&mkntfs)
            .args([
                "-F",
                "-Q",
                "-c",
                &cluster_size.to_string(),
                "-L",
                "CLUSTERTEST",
                img.to_str().unwrap(),
            ])
            .output()
            .expect("run mkntfs");
        assert!(
            out.status.success(),
            "mkntfs -c {cluster_size} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let _ = apply_mkdir(&img, "/cdir");
        let lp = dir.path().join("p.bin");
        let mut expected = BTreeMap::new();
        for i in 0..45usize {
            let name = format!("cluster_{cluster_size}_file_{i:02}_padding_name.txt");
            let bytes = pattern(cluster_size + i, if i % 3 == 0 { 9000 } else { 150 });
            fs::write(&lp, &bytes).unwrap();
            let dest = format!("/cdir/{name}");
            let r = apply_put(&img, &lp, &dest, false);
            assert_eq!(r["applied"], true, "c={cluster_size} put {dest}: {r}");
            expected.insert(dest, sha256_bytes(&bytes));
        }
        let tree = inspect_dir_btree(&img, "cdir");
        assert!(
            tree.leaf_blocks >= 2,
            "c={cluster_size}: expected >= 2 leaves, got {}",
            tree.leaf_blocks
        );
        assert_eq!(tree.all_keys.len(), 45);
        // Remove 5 entries including promoted root keys.
        let mut rm_list: Vec<String> = tree.root_keys.clone();
        for k in &tree.all_keys {
            if rm_list.len() >= 5 {
                break;
            }
            if !rm_list.contains(k) {
                rm_list.push(k.clone());
            }
        }
        for name in &rm_list {
            let dest = format!("/cdir/{name}");
            let r = apply_rm(&img, &dest);
            assert_eq!(r["applied"], true);
            expected.remove(&dest);
        }
        let nf = Command::new(&ntfsfix)
            .args(["-n", img.to_str().unwrap()])
            .output()
            .expect("run ntfsfix -n");
        assert!(
            nf.status.success(),
            "ntfsfix -n failed for cluster={cluster_size}\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&nf.stdout),
            String::from_utf8_lossy(&nf.stderr),
        );
        check_ok(&img, &format!("mkntfs cluster={cluster_size}"));
        let dumped = scan_dump_live_hashes(dir.path(), &img, &format!("c{cluster_size}"));
        for (path, hash) in &expected {
            assert_eq!(
                dumped.get(path).map(String::as_str),
                Some(hash.as_str()),
                "c={cluster_size} mismatch for {path}"
            );
        }
    }
}
