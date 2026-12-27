//! Complete synthetic NTFS 3.1 volume formatter for write-path tests.
//!
//! Produces every system file a real formatter creates (`$MFT` with a non-resident `$BITMAP`,
//! `$MFTMirr`, an empty all-`0xFF` `$LogFile`, `$Volume`, `$AttrDef`, the root directory with a
//! large `$I30` index, `$Bitmap`, `$Boot`, `$BadClus:$Bad`, `$Secure`, a full 128 KiB `$UpCase`
//! table, and `$Extend`) so that `ntfsfix -n` accepts the result. Built strictly from public
//! NTFS on-disk format documentation; no `mkntfs`, `mount`, `losetup`, `sudo`, or real devices.
#![allow(dead_code)]

pub const SECTOR: usize = 512;
pub const CLUSTER: usize = 4096;
pub const REC: usize = 1024;
pub const INDX: usize = 4096;
const LOGFILE_CLUSTERS: usize = 64;
const MIRR_LCN: u64 = 2;
const MFT_LCN: u64 = 4;
const FT_BASE: u64 = 0x01DB_0000_0000_0000;

/// Formatter options.
#[derive(Clone, Debug)]
pub struct NtfsFmt {
    pub size_bytes: usize,
    pub mft_records: usize,
    pub dirty: bool,
    pub dirty_logfile: bool,
    /// Extra MFT records (from 16 upward) marked in use in `$MFT:$BITMAP` without contents.
    pub fill_mft_bitmap: bool,
    /// Mark all remaining data clusters used in `$Bitmap` so `$MFT` cannot grow.
    pub fill_lcn_bitmap: bool,
    pub label: String,
    pub serial: u64,
}

impl Default for NtfsFmt {
    fn default() -> Self {
        Self {
            size_bytes: 16 << 20,
            mft_records: 128,
            dirty: false,
            dirty_logfile: false,
            fill_mft_bitmap: false,
            fill_lcn_bitmap: false,
            label: "NECRO".into(),
            serial: 0x1234_5678_9ABC_DEF0,
        }
    }
}

pub fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// Simple BMP uppercase mapping used to build `$UpCase`.
pub fn upcase_unit(u: u16) -> u16 {
    if (0xD800..0xE000).contains(&u) {
        return u;
    }
    let Some(c) = char::from_u32(u32::from(u)) else {
        return u;
    };
    let mut up = c.to_uppercase();
    match (up.next(), up.next()) {
        (Some(x), None) if (x as u32) <= 0xFFFF => x as u32 as u16,
        _ => u,
    }
}

pub fn upcase_table() -> Vec<u8> {
    let mut out = Vec::with_capacity(131_072);
    for u in 0..=0xFFFFu16 {
        out.extend_from_slice(&upcase_unit(u).to_le_bytes());
    }
    out
}

fn collate(a: &str, b: &str) -> std::cmp::Ordering {
    let au: Vec<u16> = a.encode_utf16().map(upcase_unit).collect();
    let bu: Vec<u16> = b.encode_utf16().map(upcase_unit).collect();
    au.cmp(&bu)
}

/// Apply an Update Sequence Array to a multi-sector record buffer.
pub fn seal(buf: &mut [u8], usa_off: usize, usn: u16) {
    let sectors = buf.len() / 512;
    buf[4..6].copy_from_slice(&(usa_off as u16).to_le_bytes());
    buf[6..8].copy_from_slice(&((sectors + 1) as u16).to_le_bytes());
    buf[usa_off..usa_off + 2].copy_from_slice(&usn.to_le_bytes());
    for i in 0..sectors {
        let tail = (i + 1) * 512 - 2;
        let slot = usa_off + 2 + i * 2;
        let orig = [buf[tail], buf[tail + 1]];
        buf[slot..slot + 2].copy_from_slice(&orig);
        buf[tail..tail + 2].copy_from_slice(&usn.to_le_bytes());
    }
}

fn signed_min(v: i64) -> Vec<u8> {
    let raw = v.to_le_bytes();
    let mut n = 8;
    while n > 1 {
        let top = raw[n - 1];
        let prev_neg = raw[n - 2] & 0x80 != 0;
        if (top == 0 && !prev_neg) || (top == 0xFF && prev_neg) {
            n -= 1;
        } else {
            break;
        }
    }
    raw[..n].to_vec()
}

/// Encode a runlist of `(length, Some(lcn) | None)` runs.
pub fn encode_runs(runs: &[(u64, Option<u64>)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut prev = 0i64;
    for &(len, lcn) in runs {
        let lb = signed_min(len as i64);
        match lcn {
            Some(l) => {
                let ob = signed_min(l as i64 - prev);
                prev = l as i64;
                out.push(((ob.len() as u8) << 4) | lb.len() as u8);
                out.extend_from_slice(&lb);
                out.extend_from_slice(&ob);
            }
            None => {
                out.push(lb.len() as u8);
                out.extend_from_slice(&lb);
            }
        }
    }
    out.push(0);
    out
}

pub fn attr_res(ty: u32, name: &str, id: u16, flags_res: u8, value: &[u8]) -> Vec<u8> {
    let nm = utf16le(name);
    let name_off = 0x18usize;
    let val_off = (name_off + nm.len()).next_multiple_of(8);
    let total = (val_off + value.len()).next_multiple_of(8);
    let mut a = vec![0u8; total];
    a[0..4].copy_from_slice(&ty.to_le_bytes());
    a[4..8].copy_from_slice(&(total as u32).to_le_bytes());
    a[9] = (nm.len() / 2) as u8;
    a[0x0A..0x0C].copy_from_slice(&(name_off as u16).to_le_bytes());
    a[0x0E..0x10].copy_from_slice(&id.to_le_bytes());
    a[0x10..0x14].copy_from_slice(&(value.len() as u32).to_le_bytes());
    a[0x14..0x16].copy_from_slice(&(val_off as u16).to_le_bytes());
    a[0x16] = flags_res;
    a[name_off..name_off + nm.len()].copy_from_slice(&nm);
    a[val_off..val_off + value.len()].copy_from_slice(value);
    a
}

pub fn attr_nonres(
    ty: u32,
    name: &str,
    id: u16,
    runs: &[(u64, Option<u64>)],
    data_size: u64,
    init_size: u64,
) -> Vec<u8> {
    let nm = utf16le(name);
    let clusters: u64 = runs.iter().map(|r| r.0).sum();
    let name_off = 0x40usize;
    let run_off = (name_off + nm.len()).next_multiple_of(8);
    let rb = encode_runs(runs);
    let total = (run_off + rb.len()).next_multiple_of(8);
    let mut a = vec![0u8; total];
    a[0..4].copy_from_slice(&ty.to_le_bytes());
    a[4..8].copy_from_slice(&(total as u32).to_le_bytes());
    a[8] = 1;
    a[9] = (nm.len() / 2) as u8;
    a[0x0A..0x0C].copy_from_slice(&(name_off as u16).to_le_bytes());
    a[0x0E..0x10].copy_from_slice(&id.to_le_bytes());
    a[0x10..0x18].copy_from_slice(&0u64.to_le_bytes());
    a[0x18..0x20].copy_from_slice(&(clusters.saturating_sub(1) as i64).to_le_bytes());
    a[0x20..0x22].copy_from_slice(&(run_off as u16).to_le_bytes());
    a[0x28..0x30].copy_from_slice(&(clusters * CLUSTER as u64).to_le_bytes());
    a[0x30..0x38].copy_from_slice(&data_size.to_le_bytes());
    a[0x38..0x40].copy_from_slice(&init_size.to_le_bytes());
    a[name_off..name_off + nm.len()].copy_from_slice(&nm);
    a[run_off..run_off + rb.len()].copy_from_slice(&rb);
    a
}

pub fn std_info(attrs: u32) -> Vec<u8> {
    let mut b = vec![0u8; 72];
    for i in 0..4 {
        b[i * 8..i * 8 + 8].copy_from_slice(&FT_BASE.to_le_bytes());
    }
    b[0x20..0x24].copy_from_slice(&attrs.to_le_bytes());
    b
}

pub fn file_name(
    parent: u64,
    pseq: u16,
    name: &str,
    ns: u8,
    alloc: u64,
    size: u64,
    attrs: u32,
) -> Vec<u8> {
    let nm = utf16le(name);
    let mut b = vec![0u8; 0x42 + nm.len()];
    let pref = parent | (u64::from(pseq) << 48);
    b[0..8].copy_from_slice(&pref.to_le_bytes());
    for i in 0..4 {
        b[8 + i * 8..16 + i * 8].copy_from_slice(&FT_BASE.to_le_bytes());
    }
    b[0x28..0x30].copy_from_slice(&alloc.to_le_bytes());
    b[0x30..0x38].copy_from_slice(&size.to_le_bytes());
    b[0x38..0x3C].copy_from_slice(&attrs.to_le_bytes());
    b[0x40] = (nm.len() / 2) as u8;
    b[0x41] = ns;
    b[0x42..].copy_from_slice(&nm);
    b
}

pub fn index_entry(rec: u64, seq: u16, key: &[u8]) -> Vec<u8> {
    let len = (0x10 + key.len()).next_multiple_of(8);
    let mut e = vec![0u8; len];
    let r = rec | (u64::from(seq) << 48);
    e[0..8].copy_from_slice(&r.to_le_bytes());
    e[8..10].copy_from_slice(&(len as u16).to_le_bytes());
    e[10..12].copy_from_slice(&(key.len() as u16).to_le_bytes());
    e[0x10..0x10 + key.len()].copy_from_slice(key);
    e
}

pub fn end_entry(subnode: Option<u64>) -> Vec<u8> {
    match subnode {
        Some(vcn) => {
            let mut e = vec![0u8; 24];
            e[8..10].copy_from_slice(&24u16.to_le_bytes());
            e[12..14].copy_from_slice(&3u16.to_le_bytes());
            e[16..24].copy_from_slice(&vcn.to_le_bytes());
            e
        }
        None => {
            let mut e = vec![0u8; 16];
            e[8..10].copy_from_slice(&16u16.to_le_bytes());
            e[12..14].copy_from_slice(&2u16.to_le_bytes());
            e
        }
    }
}

pub fn index_root(indexed_type: u32, collation: u32, entries: &[Vec<u8>], large: bool) -> Vec<u8> {
    let body: Vec<u8> = entries.concat();
    let total = 0x10 + body.len();
    let mut v = vec![0u8; 0x10 + total];
    v[0..4].copy_from_slice(&indexed_type.to_le_bytes());
    v[4..8].copy_from_slice(&collation.to_le_bytes());
    v[8..12].copy_from_slice(&(INDX as u32).to_le_bytes());
    v[12] = 1;
    v[0x10..0x14].copy_from_slice(&0x10u32.to_le_bytes());
    v[0x14..0x18].copy_from_slice(&(total as u32).to_le_bytes());
    v[0x18..0x1C].copy_from_slice(&(total as u32).to_le_bytes());
    v[0x1C] = u8::from(large);
    v[0x20..].copy_from_slice(&body);
    v
}

pub fn indx_block(vcn: u64, entries: &[Vec<u8>]) -> Vec<u8> {
    let mut b = vec![0u8; INDX];
    b[0..4].copy_from_slice(b"INDX");
    b[0x10..0x18].copy_from_slice(&vcn.to_le_bytes());
    let body: Vec<u8> = entries.concat();
    let first = 0x28usize; // relative to 0x18 -> entries at 0x40 (after 18-byte USA at 0x28)
    b[0x18..0x1C].copy_from_slice(&(first as u32).to_le_bytes());
    b[0x1C..0x20].copy_from_slice(&((first + body.len()) as u32).to_le_bytes());
    b[0x20..0x24].copy_from_slice(&((INDX - 0x18) as u32).to_le_bytes());
    b[0x40..0x40 + body.len()].copy_from_slice(&body);
    seal(&mut b, 0x28, 1);
    b
}

fn mft_record(rec: u64, seq: u16, flags: u16, attrs: &[Vec<u8>]) -> Vec<u8> {
    let mut b = vec![0u8; REC];
    b[0..4].copy_from_slice(b"FILE");
    b[0x10..0x12].copy_from_slice(&seq.to_le_bytes());
    let links = u16::from(attrs.iter().any(|a| a[0] == 0x30));
    b[0x12..0x14].copy_from_slice(&links.to_le_bytes());
    b[0x14..0x16].copy_from_slice(&0x38u16.to_le_bytes());
    b[0x16..0x18].copy_from_slice(&flags.to_le_bytes());
    b[0x1C..0x20].copy_from_slice(&(REC as u32).to_le_bytes());
    b[0x28..0x2A].copy_from_slice(&(attrs.len() as u16).to_le_bytes());
    b[0x2C..0x30].copy_from_slice(&(rec as u32).to_le_bytes());
    let mut pos = 0x38;
    for a in attrs {
        assert!(pos + a.len() + 8 <= REC, "record {rec} overflow");
        b[pos..pos + a.len()].copy_from_slice(a);
        pos += a.len();
    }
    b[pos..pos + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    pos += 8;
    b[0x18..0x1C].copy_from_slice(&(pos as u32).to_le_bytes());
    seal(&mut b, 0x30, 1);
    b
}

/// `$AttrDef` table (public attribute definitions).
fn attrdef() -> Vec<u8> {
    let defs: &[(&str, u32, u32, u32, u64, i64)] = &[
        ("$STANDARD_INFORMATION", 0x10, 0, 0x40, 0x30, 0x48),
        ("$ATTRIBUTE_LIST", 0x20, 0, 0x80, 0, -1),
        ("$FILE_NAME", 0x30, 1, 0x42, 0x44, 0x242),
        ("$OBJECT_ID", 0x40, 0, 0x40, 0, 0x100),
        ("$SECURITY_DESCRIPTOR", 0x50, 0, 0x80, 0, -1),
        ("$VOLUME_NAME", 0x60, 0, 0x40, 2, 0x100),
        ("$VOLUME_INFORMATION", 0x70, 0, 0x40, 0xC, 0xC),
        ("$DATA", 0x80, 0, 0, 0, -1),
        ("$INDEX_ROOT", 0x90, 0, 0x40, 0, -1),
        ("$INDEX_ALLOCATION", 0xA0, 0, 0x80, 0, -1),
        ("$BITMAP", 0xB0, 0, 0x80, 0, -1),
        ("$REPARSE_POINT", 0xC0, 0, 0x80, 0, 0x4000),
        ("$EA_INFORMATION", 0xD0, 0, 0x40, 8, 8),
        ("$EA", 0xE0, 0, 0, 0, 0x10000),
        ("$LOGGED_UTILITY_STREAM", 0x100, 0, 0x80, 0, 0x10000),
    ];
    let mut out = vec![0u8; 0xA00];
    for (i, &(name, ty, coll, flags, min, max)) in defs.iter().enumerate() {
        let o = i * 0xA0;
        let nm = utf16le(name);
        out[o..o + nm.len()].copy_from_slice(&nm);
        out[o + 0x80..o + 0x84].copy_from_slice(&ty.to_le_bytes());
        out[o + 0x88..o + 0x8C].copy_from_slice(&coll.to_le_bytes());
        out[o + 0x8C..o + 0x90].copy_from_slice(&flags.to_le_bytes());
        out[o + 0x90..o + 0x98].copy_from_slice(&min.to_le_bytes());
        out[o + 0x98..o + 0xA0].copy_from_slice(&max.to_le_bytes());
    }
    out
}

/// A non-clean restart page (current layout per public docs) used for dirty-log refusal tests.
fn dirty_rstr_page() -> Vec<u8> {
    let mut b = vec![0u8; 4096];
    b[0..4].copy_from_slice(b"RSTR");
    b[0x10..0x14].copy_from_slice(&4096u32.to_le_bytes());
    b[0x14..0x18].copy_from_slice(&4096u32.to_le_bytes());
    b[0x18..0x1A].copy_from_slice(&0x30u16.to_le_bytes());
    b[0x1A..0x1C].copy_from_slice(&1i16.to_le_bytes());
    b[0x1C..0x1E].copy_from_slice(&1i16.to_le_bytes());
    let ra = 0x30;
    b[ra..ra + 8].copy_from_slice(&0x1000u64.to_le_bytes());
    b[ra + 8..ra + 10].copy_from_slice(&1u16.to_le_bytes());
    b[ra + 0x0A..ra + 0x0C].copy_from_slice(&0xFFFFu16.to_le_bytes());
    b[ra + 0x0C..ra + 0x0E].copy_from_slice(&0u16.to_le_bytes());
    b[ra + 0x0E..ra + 0x10].copy_from_slice(&0u16.to_le_bytes());
    b[ra + 0x16..ra + 0x18].copy_from_slice(&0x30u16.to_le_bytes());
    seal(&mut b, 0x1E, 1);
    b
}

fn bm_set(bm: &mut [u8], lcn: u64, n: u64) {
    for c in lcn..lcn + n {
        bm[(c / 8) as usize] |= 1 << (c % 8);
    }
}

fn put_clusters(img: &mut [u8], lcn: u64, data: &[u8]) {
    let o = lcn as usize * CLUSTER;
    img[o..o + data.len()].copy_from_slice(data);
}

/// Format a fresh NTFS volume image of `opts.size_bytes` bytes.
pub fn format(opts: &NtfsFmt) -> Vec<u8> {
    let size = opts.size_bytes;
    assert!(size.is_multiple_of(CLUSTER));
    let mut img = vec![0u8; size];
    let total_sectors = (size / SECTOR - 1) as u64;
    let nr_clusters = total_sectors / 8;
    let bm_bytes = (nr_clusters.div_ceil(8)).next_multiple_of(8) as usize;
    let mut bm = vec![0u8; bm_bytes.next_multiple_of(CLUSTER)];

    let mut next = MFT_LCN;
    let mut alloc = |n: u64| {
        let s = next;
        next += n;
        s
    };
    let mft_clusters = (opts.mft_records * REC).div_ceil(CLUSTER) as u64;
    let mft_lcn = alloc(mft_clusters);
    let mftbm_lcn = alloc(1);
    let log_lcn = alloc(LOGFILE_CLUSTERS as u64);
    let attrdef_lcn = alloc(1);
    let root_indx_lcn = alloc(1);
    let bm_clusters = (bm_bytes.div_ceil(CLUSTER)) as u64;
    let bitmap_lcn = alloc(bm_clusters);
    let upcase_lcn = alloc(32);
    assert_eq!(mft_lcn, MFT_LCN);

    bm_set(&mut bm, 0, 2);
    bm_set(&mut bm, MIRR_LCN, 1);
    bm_set(&mut bm, MFT_LCN, next - MFT_LCN);
    if opts.fill_lcn_bitmap {
        bm_set(&mut bm, 0, nr_clusters);
    }
    // Padding bits past the end of the volume are set (never allocatable).
    for c in nr_clusters..(bm_bytes as u64 * 8) {
        bm[(c / 8) as usize] |= 1 << (c % 8);
    }

    // File contents.
    let mut log = vec![0xFFu8; LOGFILE_CLUSTERS * CLUSTER];
    if opts.dirty_logfile {
        let p = dirty_rstr_page();
        log[..4096].copy_from_slice(&p);
        log[4096..8192].copy_from_slice(&p);
    }
    put_clusters(&mut img, log_lcn, &log);
    let ad = attrdef();
    put_clusters(&mut img, attrdef_lcn, &ad);
    let up = upcase_table();
    put_clusters(&mut img, upcase_lcn, &up);
    let mut mftbm = vec![0u8; CLUSTER];
    bm_set(&mut mftbm, 0, 16);
    if opts.fill_mft_bitmap {
        bm_set(&mut mftbm, 16, opts.mft_records as u64 - 16);
    }
    put_clusters(&mut img, mftbm_lcn, &mftbm);

    let sys = 0x06u32;
    let mft_bytes = (opts.mft_records * REC) as u64;
    let mftbm_size = (opts.mft_records.div_ceil(8)).next_multiple_of(8) as u64;
    let fname = |name: &str, alloc: u64, size: u64, attrs: u32| {
        file_name(5, 5, name, 3, alloc, size, attrs)
    };
    type RecSpec = (u64, u16, u16, Vec<Vec<u8>>, Option<Vec<u8>>);
    let mut recs: Vec<RecSpec> = Vec::new();
    let c = CLUSTER as u64;
    // (rec, seq, flags, attrs, fn value for root index)
    let fn_mft = fname("$MFT", mft_clusters * c, mft_bytes, sys);
    recs.push((
        0,
        1,
        1,
        vec![
            attr_res(0x10, "", 0, 0, &std_info(sys)),
            attr_res(0x30, "", 1, 1, &fn_mft),
            attr_nonres(
                0x80,
                "",
                2,
                &[(mft_clusters, Some(MFT_LCN))],
                mft_bytes,
                mft_bytes,
            ),
            attr_nonres(0xB0, "", 3, &[(1, Some(mftbm_lcn))], mftbm_size, mftbm_size),
        ],
        Some(fn_mft),
    ));
    let fn_mirr = fname("$MFTMirr", c, 4096, sys);
    recs.push((
        1,
        1,
        1,
        vec![
            attr_res(0x10, "", 0, 0, &std_info(sys)),
            attr_res(0x30, "", 1, 1, &fn_mirr),
            attr_nonres(0x80, "", 2, &[(1, Some(MIRR_LCN))], 4096, 4096),
        ],
        Some(fn_mirr),
    ));
    let log_size = (LOGFILE_CLUSTERS * CLUSTER) as u64;
    let fn_log = fname("$LogFile", log_size, log_size, sys);
    recs.push((
        2,
        2,
        1,
        vec![
            attr_res(0x10, "", 0, 0, &std_info(sys)),
            attr_res(0x30, "", 1, 1, &fn_log),
            attr_nonres(
                0x80,
                "",
                2,
                &[(LOGFILE_CLUSTERS as u64, Some(log_lcn))],
                log_size,
                log_size,
            ),
        ],
        Some(fn_log),
    ));
    let mut vinfo = vec![0u8; 12];
    vinfo[8] = 3;
    vinfo[9] = 1;
    if opts.dirty {
        vinfo[10] = 1;
    }
    let fn_vol = fname("$Volume", 0, 0, sys);
    recs.push((
        3,
        3,
        1,
        vec![
            attr_res(0x10, "", 0, 0, &std_info(sys)),
            attr_res(0x30, "", 1, 1, &fn_vol),
            attr_res(0x60, "", 2, 0, &utf16le(&opts.label)),
            attr_res(0x70, "", 3, 0, &vinfo),
            attr_res(0x80, "", 4, 0, &[]),
        ],
        Some(fn_vol),
    ));
    let fn_ad = fname("$AttrDef", c, ad.len() as u64, sys);
    recs.push((
        4,
        4,
        1,
        vec![
            attr_res(0x10, "", 0, 0, &std_info(sys)),
            attr_res(0x30, "", 1, 1, &fn_ad),
            attr_nonres(
                0x80,
                "",
                2,
                &[(1, Some(attrdef_lcn))],
                ad.len() as u64,
                ad.len() as u64,
            ),
        ],
        Some(fn_ad),
    ));
    let fn_root = file_name(5, 5, ".", 3, 0, 0, 0x1000_0006);
    // root record is filled in after the index is built
    let fn_bm = fname("$Bitmap", bm_clusters * c, bm_bytes as u64, sys);
    recs.push((
        6,
        6,
        1,
        vec![
            attr_res(0x10, "", 0, 0, &std_info(sys)),
            attr_res(0x30, "", 1, 1, &fn_bm),
            attr_nonres(
                0x80,
                "",
                2,
                &[(bm_clusters, Some(bitmap_lcn))],
                bm_bytes as u64,
                bm_bytes as u64,
            ),
        ],
        Some(fn_bm),
    ));
    let fn_boot = fname("$Boot", 8192, 8192, sys);
    recs.push((
        7,
        7,
        1,
        vec![
            attr_res(0x10, "", 0, 0, &std_info(sys)),
            attr_res(0x30, "", 1, 1, &fn_boot),
            attr_nonres(0x80, "", 2, &[(2, Some(0))], 8192, 8192),
        ],
        Some(fn_boot),
    ));
    let fn_bad = fname("$BadClus", 0, 0, sys);
    let vol_bytes = nr_clusters * c;
    recs.push((
        8,
        8,
        1,
        vec![
            attr_res(0x10, "", 0, 0, &std_info(sys)),
            attr_res(0x30, "", 1, 1, &fn_bad),
            attr_res(0x80, "", 2, 0, &[]),
            attr_nonres(
                0x80,
                "$Bad",
                3,
                &[(nr_clusters, None)],
                vol_bytes,
                vol_bytes,
            ),
        ],
        Some(fn_bad),
    ));
    let fn_sec = fname("$Secure", 0, 0, sys);
    recs.push((
        9,
        9,
        9,
        vec![
            attr_res(0x10, "", 0, 0, &std_info(sys)),
            attr_res(0x30, "", 1, 1, &fn_sec),
            attr_res(0x80, "$SDS", 2, 0, &[]),
            attr_res(
                0x90,
                "$SDH",
                3,
                0,
                &index_root(0, 0x12, &[end_entry(None)], false),
            ),
            attr_res(
                0x90,
                "$SII",
                4,
                0,
                &index_root(0, 0x10, &[end_entry(None)], false),
            ),
        ],
        Some(fn_sec),
    ));
    let fn_up = fname("$UpCase", 32 * c, 131_072, sys);
    recs.push((
        10,
        10,
        1,
        vec![
            attr_res(0x10, "", 0, 0, &std_info(sys)),
            attr_res(0x30, "", 1, 1, &fn_up),
            attr_nonres(0x80, "", 2, &[(32, Some(upcase_lcn))], 131_072, 131_072),
        ],
        Some(fn_up),
    ));
    let fn_ext = fname("$Extend", 0, 0, 0x1000_0006);
    recs.push((
        11,
        11,
        3,
        vec![
            attr_res(0x10, "", 0, 0, &std_info(sys)),
            attr_res(0x30, "", 1, 1, &fn_ext),
            attr_res(
                0x90,
                "$I30",
                2,
                0,
                &index_root(0x30, 1, &[end_entry(None)], false),
            ),
        ],
        Some(fn_ext),
    ));
    for r in 12..16u64 {
        recs.push((
            r,
            r as u16,
            1,
            vec![
                attr_res(0x10, "", 0, 0, &std_info(sys)),
                attr_res(0x80, "", 1, 0, &[]),
            ],
            None,
        ));
    }

    // Root directory index (all system names in one INDX leaf block at VCN 0).
    let mut names: Vec<(String, u64, u16, Vec<u8>)> = recs
        .iter()
        .filter_map(|(r, s, _, _, f)| f.as_ref().map(|f| (name_of(f), *r, *s, f.clone())))
        .collect();
    names.push((".".into(), 5, 5, fn_root.clone()));
    names.sort_by(|a, b| collate(&a.0, &b.0));
    let mut entries: Vec<Vec<u8>> = names
        .iter()
        .map(|(_, r, s, f)| index_entry(*r, *s, f))
        .collect();
    entries.push(end_entry(None));
    put_clusters(&mut img, root_indx_lcn, &indx_block(0, &entries));
    let mut ibm = vec![0u8; 8];
    ibm[0] = 1;
    recs.push((
        5,
        5,
        3,
        vec![
            attr_res(0x10, "", 0, 0, &std_info(sys)),
            attr_res(0x30, "", 1, 1, &fn_root),
            attr_res(
                0x90,
                "$I30",
                2,
                0,
                &index_root(0x30, 1, &[end_entry(Some(0))], true),
            ),
            attr_nonres(0xA0, "$I30", 3, &[(1, Some(root_indx_lcn))], c, c),
            attr_res(0xB0, "$I30", 4, 0, &ibm),
        ],
        None,
    ));

    for (r, s, f, attrs, _) in &recs {
        let b = mft_record(*r, *s, *f, attrs);
        let off = MFT_LCN as usize * CLUSTER + *r as usize * REC;
        img[off..off + REC].copy_from_slice(&b);
    }
    // $MFTMirr copy of records 0..4.
    let src = MFT_LCN as usize * CLUSTER;
    let mirror = img[src..src + 4 * REC].to_vec();
    put_clusters(&mut img, MIRR_LCN, &mirror);
    put_clusters(&mut img, bitmap_lcn, &bm[..bm_bytes]);

    // Boot sector + backup in the last sector.
    let mut boot = vec![0u8; SECTOR];
    boot[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
    boot[3..11].copy_from_slice(b"NTFS    ");
    boot[0x0B..0x0D].copy_from_slice(&512u16.to_le_bytes());
    boot[0x0D] = 8;
    boot[0x15] = 0xF8;
    boot[0x18..0x1A].copy_from_slice(&63u16.to_le_bytes());
    boot[0x1A..0x1C].copy_from_slice(&255u16.to_le_bytes());
    boot[0x24] = 0x80;
    boot[0x26] = 0x80;
    boot[0x28..0x30].copy_from_slice(&total_sectors.to_le_bytes());
    boot[0x30..0x38].copy_from_slice(&MFT_LCN.to_le_bytes());
    boot[0x38..0x40].copy_from_slice(&MIRR_LCN.to_le_bytes());
    boot[0x40] = 0xF6;
    boot[0x44] = 1;
    boot[0x48..0x50].copy_from_slice(&opts.serial.to_le_bytes());
    boot[0x1FE] = 0x55;
    boot[0x1FF] = 0xAA;
    img[..SECTOR].copy_from_slice(&boot);
    let last = size - SECTOR;
    img[last..].copy_from_slice(&boot);
    img
}

fn name_of(fn_val: &[u8]) -> String {
    let n = fn_val[0x40] as usize;
    let units: Vec<u16> = fn_val[0x42..0x42 + 2 * n]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    String::from_utf16_lossy(&units)
}

/// Build a minimal BitLocker volume header (`-FVE-FS-`) of `size` bytes.
pub fn bitlocker(size: usize) -> Vec<u8> {
    let mut b = vec![0u8; size];
    b[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
    b[3..11].copy_from_slice(b"-FVE-FS-");
    b[0x1FE] = 0x55;
    b[0x1FF] = 0xAA;
    b
}
