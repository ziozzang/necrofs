//! Pure-Rust SQLite 3 forensic parser & deleted-record carver.
//!
//! Public domain format reference: https://www.sqlite.org/fileformat2.html
//! Extracts `sqlite_master` table schemas, live table counts, and deleted/superseded records from:
//! - `FREELIST` trunk and leaf pages
//! - `UNALLOCATED_CELL` gaps and freeblocks inside table B-tree leaf pages
//! - `WAL_FRAME` write-ahead log (`-wal`) superseded/deleted frames

use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};

const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const WAL_MAGIC_LE: &[u8; 4] = &[0x37, 0x7F, 0x06, 0x82];
const WAL_MAGIC_BE: &[u8; 4] = &[0x37, 0x7F, 0x06, 0x83];
const MAX_PAGES_WALK: usize = 65_536;
const MAX_RECOVERED_PER_DB: usize = 4_096;
const MAX_WAL_FRAMES: usize = 16_384;
const MAX_OVERFLOW_BYTES: usize = 64 * 1024;

/// Provenance explaining where a deleted or superseded SQLite record was recovered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SqliteProvenance {
    Freelist,
    UnallocatedCell,
    WalFrame,
}

impl SqliteProvenance {
    /// Short uppercase label matching JSON serialization.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Freelist => "FREELIST",
            Self::UnallocatedCell => "UNALLOCATED_CELL",
            Self::WalFrame => "WAL_FRAME",
        }
    }
}

/// Summary of one table extracted from `sqlite_master`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SqliteTableInfo {
    pub name: String,
    pub root_page: u32,
    pub columns: Vec<String>,
    pub live_rows: usize,
}

/// One deleted or superseded record recovered from SQLite structures.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct SqliteRecoveredRecord {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub table: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rowid: Option<i64>,
    pub provenance: SqliteProvenance,
    pub page_number: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wal_frame: Option<u32>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub stale_wal_salt: bool,
    pub values: Vec<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub row_map: Option<BTreeMap<String, Value>>,
}

/// Complete forensic analysis result for one SQLite database (plus optional sibling `-wal`).
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct SqliteArtifact {
    pub path: String,
    pub deleted: bool,
    pub page_size: u32,
    pub page_count: u32,
    pub encoding: &'static str,
    pub freelist_page_count: u32,
    pub wal_present: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wal_path: Option<String>,
    pub wal_frames: usize,
    pub tables: Vec<SqliteTableInfo>,
    pub recovered_records: Vec<SqliteRecoveredRecord>,
}

#[derive(Clone, Debug)]
struct TableSchema {
    name: String,
    root_page: u32,
    columns: Vec<String>,
    integer_pk_col: Option<usize>,
}

#[derive(Clone, Debug)]
struct LiveRow {
    rowid: i64,
    values: Vec<Value>,
}

struct DbView<'a> {
    data: &'a [u8],
    page_size: usize,
    reserved: usize,
    page_count: u32,
    encoding: u32,
}

impl<'a> DbView<'a> {
    fn page(&self, page_no: u32) -> Option<&'a [u8]> {
        if page_no == 0 || page_no > self.page_count {
            return None;
        }
        let start = (page_no as usize - 1).checked_mul(self.page_size)?;
        let end = start.checked_add(self.page_size)?;
        self.data.get(start..end)
    }

    fn usable_size(&self) -> usize {
        self.page_size.saturating_sub(self.reserved)
    }
}

/// Parse a SQLite 3 database file and optional sibling `-wal` file strictly read-only.
pub fn parse(
    path: &str,
    deleted: bool,
    db_bytes: &[u8],
    wal: Option<(&str, &[u8])>,
) -> Option<SqliteArtifact> {
    if db_bytes.len() < 100 || db_bytes.get(0..16)? != SQLITE_MAGIC {
        return None;
    }
    let raw_page_size = u16::from_be_bytes(*db_bytes.get(16..)?.first_chunk()?);
    let page_size: usize = if raw_page_size == 1 {
        65_536
    } else {
        usize::from(raw_page_size)
    };
    if !page_size.is_power_of_two() || !(512..=65_536).contains(&page_size) {
        return None;
    }
    let reserved = usize::from(db_bytes[20]);
    if reserved >= page_size.saturating_sub(480) {
        return None;
    }
    let header_pages = be32(db_bytes, 28).unwrap_or(0);
    let actual_pages = (db_bytes.len() / page_size) as u32;
    let page_count = if header_pages == 0 || header_pages > actual_pages {
        actual_pages
    } else {
        header_pages
    };
    if page_count == 0 {
        return None;
    }
    let first_freelist = be32(db_bytes, 32).unwrap_or(0);
    let freelist_page_count = be32(db_bytes, 36).unwrap_or(0);
    let encoding = be32(db_bytes, 56).unwrap_or(1);
    let encoding_name = match encoding {
        2 => "UTF-16le",
        3 => "UTF-16be",
        _ => "UTF-8",
    };

    let db = DbView {
        data: db_bytes,
        page_size,
        reserved,
        page_count,
        encoding,
    };

    // 1. Parse WAL frames if a sibling -wal file was supplied.
    let mut wal_frames_parsed: Vec<WalFrame<'_>> = Vec::new();
    let mut latest_wal_pages: HashMap<u32, &[u8]> = HashMap::new();
    if let Some((_, wal_bytes)) = wal {
        wal_frames_parsed = parse_wal(wal_bytes, page_size);
        for frame in &wal_frames_parsed {
            latest_wal_pages.insert(frame.page_number, frame.page_data);
        }
    }

    // Helper returning the latest page image (WAL if present, otherwise main DB).
    let latest_page = |pno: u32| -> Option<&[u8]> {
        latest_wal_pages.get(&pno).copied().or_else(|| db.page(pno))
    };

    // 2. Parse `sqlite_master` from page 1 (checking both main DB and latest WAL page 1).
    let mut schemas = parse_sqlite_master(&db, &latest_page);
    if let Some(p1_main) = db.page(1) {
        let main_schemas = parse_sqlite_master_from_page(&db, p1_main, &|pno| db.page(pno));
        for s in main_schemas {
            if !schemas.iter().any(|cur| cur.name == s.name) {
                schemas.push(s);
            }
        }
    }

    // 3. Walk every live table B-tree to map page numbers -> table schema and collect live rows.
    let mut page_to_schema: HashMap<u32, usize> = HashMap::new();
    let mut live_by_page_main: HashMap<u32, Vec<LiveRow>> = HashMap::new();
    let mut live_by_page_latest: HashMap<u32, Vec<LiveRow>> = HashMap::new();
    let mut table_infos: Vec<SqliteTableInfo> = Vec::new();

    for (idx, schema) in schemas.iter().enumerate() {
        let mut pages_main = Vec::new();
        collect_table_pages(&db, schema.root_page, &|pno| db.page(pno), &mut pages_main);
        for &pno in &pages_main {
            page_to_schema.insert(pno, idx);
            if let Some(pg) = db.page(pno) {
                let rows = parse_leaf_cells(&db, pno, pg, &|p| db.page(p));
                if !rows.is_empty() {
                    live_by_page_main.insert(pno, rows);
                }
            }
        }
        let mut pages_latest = Vec::new();
        collect_table_pages(&db, schema.root_page, &latest_page, &mut pages_latest);
        let mut live_count = 0usize;
        for &pno in &pages_latest {
            page_to_schema.entry(pno).or_insert(idx);
            if let Some(pg) = latest_page(pno) {
                let rows = parse_leaf_cells(&db, pno, pg, &latest_page);
                live_count += rows.len();
                if !rows.is_empty() {
                    live_by_page_latest.insert(pno, rows);
                }
            }
        }
        table_infos.push(SqliteTableInfo {
            name: schema.name.clone(),
            root_page: schema.root_page,
            columns: schema.columns.clone(),
            live_rows: live_count,
        });
    }

    // Build global set of live row signatures to avoid falsely labeling intact live rows as deleted.
    let mut live_sigs: HashSet<(u32, String)> = HashSet::new();
    for (&pno, rows) in &live_by_page_latest {
        for r in rows {
            live_sigs.insert((pno, row_signature(&r.values)));
        }
    }

    let mut recovered: Vec<SqliteRecoveredRecord> = Vec::new();
    let mut seen_recovered: HashSet<(SqliteProvenance, u32, Option<i64>, String)> = HashSet::new();

    // 4. Recover deleted rows from UNALLOCATED_CELL gaps and freeblocks in live table leaf pages.
    let mut leaf_pages_to_scan: HashSet<u32> = HashSet::new();
    leaf_pages_to_scan.extend(live_by_page_main.keys().copied());
    leaf_pages_to_scan.extend(page_to_schema.keys().copied());
    for pno in leaf_pages_to_scan {
        if recovered.len() >= MAX_RECOVERED_PER_DB {
            break;
        }
        let Some(pg) = db.page(pno) else { continue };
        let schema = page_to_schema.get(&pno).map(|&i| &schemas[i]);
        let live_rows = live_by_page_latest.get(&pno);
        for rec in carve_leaf_unallocated(
            &db,
            pno,
            pg,
            schema,
            live_rows,
            SqliteProvenance::UnallocatedCell,
            None,
            false,
        ) {
            push_recovered(&mut recovered, &mut seen_recovered, rec);
        }
    }

    // 5. Recover deleted rows from FREELIST trunk & leaf pages.
    if first_freelist != 0 {
        let mut freelist_pages = Vec::new();
        collect_freelist_pages(&db, first_freelist, &mut freelist_pages);
        for pno in freelist_pages {
            if recovered.len() >= MAX_RECOVERED_PER_DB {
                break;
            }
            let Some(pg) = db.page(pno) else { continue };
            for rec in carve_freelist_page(&db, pno, pg, &schemas) {
                push_recovered(&mut recovered, &mut seen_recovered, rec);
            }
        }
    }

    // 6. Recover deleted/superseded rows from WAL frames (and main DB pages overwritten by WAL).
    if !wal_frames_parsed.is_empty() {
        let wal_page_nums: HashSet<u32> = wal_frames_parsed.iter().map(|f| f.page_number).collect();

        // First: compare main DB pages against latest WAL image for superseded rows.
        for &pno in &wal_page_nums {
            if let Some(main_rows) = live_by_page_main.get(&pno) {
                let schema = page_to_schema.get(&pno).map(|&i| &schemas[i]);
                for r in main_rows {
                    let sig = row_signature(&r.values);
                    if !live_sigs.contains(&(pno, sig)) {
                        push_recovered(
                            &mut recovered,
                            &mut seen_recovered,
                            make_record(
                                schema,
                                Some(r.rowid),
                                SqliteProvenance::WalFrame,
                                pno,
                                Some(0),
                                false,
                                r.values.clone(),
                            ),
                        );
                    }
                }
            }
        }

        // Second: walk every WAL frame for rows missing from the latest state of that page
        // (or carrying a stale WAL salt from an earlier checkpoint cycle) + unallocated gaps.
        for frame in &wal_frames_parsed {
            if recovered.len() >= MAX_RECOVERED_PER_DB {
                break;
            }
            let pno = frame.page_number;
            let schema = page_to_schema.get(&pno).map(|&i| &schemas[i]);
            let hdr_off = if pno == 1 { 100 } else { 0 };
            if frame.page_data.get(hdr_off) == Some(&0x0D) {
                let rows = parse_leaf_cells(&db, pno, frame.page_data, &|p| latest_page(p));
                for r in rows {
                    let sig = row_signature(&r.values);
                    if frame.stale_salt || !live_sigs.contains(&(pno, sig)) {
                        push_recovered(
                            &mut recovered,
                            &mut seen_recovered,
                            make_record(
                                schema,
                                Some(r.rowid),
                                SqliteProvenance::WalFrame,
                                pno,
                                Some(frame.frame_index),
                                frame.stale_salt,
                                r.values,
                            ),
                        );
                    }
                }
                let live_rows = live_by_page_latest.get(&pno);
                for rec in carve_leaf_unallocated(
                    &db,
                    pno,
                    frame.page_data,
                    schema,
                    live_rows,
                    SqliteProvenance::WalFrame,
                    Some(frame.frame_index),
                    frame.stale_salt,
                ) {
                    push_recovered(&mut recovered, &mut seen_recovered, rec);
                }
            }
        }
    }

    Some(SqliteArtifact {
        path: path.to_owned(),
        deleted,
        page_size: page_size as u32,
        page_count,
        encoding: encoding_name,
        freelist_page_count,
        wal_present: wal.is_some(),
        wal_path: wal.map(|(p, _)| p.to_owned()),
        wal_frames: wal_frames_parsed.len(),
        tables: table_infos,
        recovered_records: recovered,
    })
}

struct WalFrame<'a> {
    frame_index: u32,
    page_number: u32,
    stale_salt: bool,
    page_data: &'a [u8],
}

fn parse_wal(wal: &[u8], expected_page_size: usize) -> Vec<WalFrame<'_>> {
    if wal.len() < 32 {
        return Vec::new();
    }
    if !wal.starts_with(WAL_MAGIC_LE) && !wal.starts_with(WAL_MAGIC_BE) {
        return Vec::new();
    }
    let page_size = be32(wal, 8).unwrap_or(0) as usize;
    if page_size != expected_page_size || !page_size.is_power_of_two() {
        return Vec::new();
    }
    let hdr_salt1 = be32(wal, 16).unwrap_or(0);
    let hdr_salt2 = be32(wal, 20).unwrap_or(0);

    let frame_stride = 24usize.saturating_add(page_size);
    let mut pos = 32usize;
    let mut idx = 1u32;
    let mut frames = Vec::new();
    while pos.saturating_add(frame_stride) <= wal.len() && frames.len() < MAX_WAL_FRAMES {
        let page_number = be32(wal, pos).unwrap_or(0);
        let salt1 = be32(wal, pos + 8).unwrap_or(0);
        let salt2 = be32(wal, pos + 12).unwrap_or(0);
        if page_number > 0 {
            frames.push(WalFrame {
                frame_index: idx,
                page_number,
                stale_salt: salt1 != hdr_salt1 || salt2 != hdr_salt2,
                page_data: &wal[pos + 24..pos + frame_stride],
            });
        }
        pos += frame_stride;
        idx = idx.saturating_add(1);
    }
    frames
}

fn parse_sqlite_master<'a>(
    db: &DbView<'_>,
    get_page: &impl Fn(u32) -> Option<&'a [u8]>,
) -> Vec<TableSchema> {
    let Some(p1) = get_page(1) else {
        return Vec::new();
    };
    parse_sqlite_master_from_page(db, p1, get_page)
}

fn parse_sqlite_master_from_page<'a>(
    db: &DbView<'_>,
    p1: &'a [u8],
    get_page: &impl Fn(u32) -> Option<&'a [u8]>,
) -> Vec<TableSchema> {
    let mut pages = Vec::new();
    collect_table_pages_from(db, 1, p1, get_page, &mut pages);
    let mut schemas = Vec::new();
    for pno in pages {
        let Some(pg) = (if pno == 1 { Some(p1) } else { get_page(pno) }) else {
            continue;
        };
        for row in parse_leaf_cells(db, pno, pg, get_page) {
            if row.values.len() < 5 {
                continue;
            }
            let obj_type = row.values[0].as_str().unwrap_or("");
            let name = row.values[1].as_str().unwrap_or("");
            let root_page = row.values[3].as_i64().unwrap_or(0);
            let sql = row.values[4].as_str().unwrap_or("");
            if obj_type == "table"
                && !name.is_empty()
                && !name.starts_with("sqlite_")
                && root_page > 0
                && let Ok(rp) = u32::try_from(root_page)
            {
                let (columns, integer_pk_col) = parse_create_table_columns(sql);
                schemas.push(TableSchema {
                    name: name.to_owned(),
                    root_page: rp,
                    columns,
                    integer_pk_col,
                });
            }
        }
    }
    schemas
}

fn collect_table_pages<'a>(
    db: &DbView<'_>,
    root_page: u32,
    get_page: &impl Fn(u32) -> Option<&'a [u8]>,
    out_leaves: &mut Vec<u32>,
) {
    if let Some(pg) = get_page(root_page) {
        collect_table_pages_from(db, root_page, pg, get_page, out_leaves);
    }
}

fn collect_table_pages_from<'a>(
    db: &DbView<'_>,
    start_pno: u32,
    start_page: &'a [u8],
    get_page: &impl Fn(u32) -> Option<&'a [u8]>,
    out_leaves: &mut Vec<u32>,
) {
    let mut stack = vec![start_pno];
    let mut visited = HashSet::new();
    while let Some(pno) = stack.pop() {
        if visited.len() >= MAX_PAGES_WALK || !visited.insert(pno) {
            continue;
        }
        let Some(pg) = (if pno == start_pno {
            Some(start_page)
        } else {
            get_page(pno)
        }) else {
            continue;
        };
        let hdr_off = if pno == 1 { 100 } else { 0 };
        let Some(&page_type) = pg.get(hdr_off) else {
            continue;
        };
        match page_type {
            0x0D => out_leaves.push(pno),
            0x05 => {
                let Some(cell_count) = be16(pg, hdr_off + 3).map(usize::from) else {
                    continue;
                };
                if let Some(right_child) = be32(pg, hdr_off + 8)
                    && right_child > 0
                {
                    stack.push(right_child);
                }
                let ptr_base = hdr_off + 12;
                let max_cells = cell_count.min(pg.len().saturating_sub(ptr_base) / 2);
                for i in 0..max_cells {
                    if let Some(cell_off) = be16(pg, ptr_base + i * 2).map(usize::from)
                        && let Some(left_child) = be32(pg, cell_off)
                        && left_child > 0
                    {
                        stack.push(left_child);
                    }
                }
            }
            _ => {}
        }
    }
    let _ = db;
}

fn collect_freelist_pages(db: &DbView<'_>, first_trunk: u32, out: &mut Vec<u32>) {
    let mut trunk = first_trunk;
    let mut visited = HashSet::new();
    while trunk != 0 && visited.len() < MAX_PAGES_WALK && visited.insert(trunk) {
        let Some(pg) = db.page(trunk) else {
            break;
        };
        let next_trunk = be32(pg, 0).unwrap_or(0);
        let leaf_count = be32(pg, 4).unwrap_or(0) as usize;
        let max_leaves = leaf_count.min(pg.len().saturating_sub(8) / 4);
        for i in 0..max_leaves {
            if out.len() >= MAX_PAGES_WALK {
                return;
            }
            if let Some(leaf_pno) = be32(pg, 8 + i * 4)
                && leaf_pno > 0
                && leaf_pno <= db.page_count
                && visited.insert(leaf_pno)
            {
                out.push(leaf_pno);
            }
        }
        // Trunk pages themselves may retain prior B-tree bytes after the leaf array.
        out.push(trunk);
        trunk = next_trunk;
    }
}

fn parse_leaf_cells<'a>(
    db: &DbView<'_>,
    pno: u32,
    pg: &[u8],
    get_page: &impl Fn(u32) -> Option<&'a [u8]>,
) -> Vec<LiveRow> {
    let hdr_off = if pno == 1 { 100 } else { 0 };
    if pg.get(hdr_off) != Some(&0x0D) {
        return Vec::new();
    }
    let Some(cell_count) = be16(pg, hdr_off + 3).map(usize::from) else {
        return Vec::new();
    };
    let ptr_base = hdr_off + 8;
    let usable = db.usable_size().min(pg.len());
    let max_cells = cell_count.min(usable.saturating_sub(ptr_base) / 2);
    let max_local = usable.saturating_sub(35);
    let min_local = usable.saturating_sub(12).saturating_mul(32) / 255 - 23;

    let mut rows = Vec::new();
    for i in 0..max_cells {
        let Some(cell_off) = be16(pg, ptr_base + i * 2).map(usize::from) else {
            continue;
        };
        if cell_off >= usable {
            continue;
        }
        let Some((payload_len_u64, n1)) = read_varint(&pg[cell_off..usable]) else {
            continue;
        };
        let Some((rowid_u64, n2)) = read_varint(&pg[cell_off + n1..usable]) else {
            continue;
        };
        let payload_len = match usize::try_from(payload_len_u64) {
            Ok(v) if v <= MAX_OVERFLOW_BYTES => v,
            _ => continue,
        };
        let body_start = cell_off + n1 + n2;
        if body_start > usable {
            continue;
        }
        let payload = if payload_len <= max_local {
            let Some(end) = body_start.checked_add(payload_len).filter(|&e| e <= usable) else {
                continue;
            };
            pg[body_start..end].to_vec()
        } else {
            let m = min_local;
            let k = m + ((payload_len - m) % (usable.saturating_sub(4).max(1)));
            let local_len = if k <= max_local { k } else { m };
            let Some(local_end) = body_start
                .checked_add(local_len)
                .filter(|&e| e + 4 <= usable)
            else {
                continue;
            };
            let mut full = Vec::with_capacity(payload_len);
            full.extend_from_slice(&pg[body_start..local_end]);
            let mut next_ovf = be32(pg, local_end).unwrap_or(0);
            let mut ovf_visited = HashSet::new();
            while full.len() < payload_len && next_ovf != 0 && ovf_visited.insert(next_ovf) {
                let Some(ovf_pg) = get_page(next_ovf) else {
                    break;
                };
                if ovf_pg.len() < 4 {
                    break;
                }
                let next = be32(ovf_pg, 0).unwrap_or(0);
                let chunk_cap = usable.min(ovf_pg.len()).saturating_sub(4);
                let take = (payload_len - full.len()).min(chunk_cap);
                full.extend_from_slice(&ovf_pg[4..4 + take]);
                next_ovf = next;
            }
            if full.len() != payload_len {
                continue;
            }
            full
        };
        if let Some((values, consumed)) = parse_record(&payload, db.encoding)
            && consumed == payload.len()
        {
            rows.push(LiveRow {
                rowid: rowid_u64 as i64,
                values,
            });
        }
    }
    rows
}

#[allow(clippy::too_many_arguments)]
fn carve_leaf_unallocated(
    db: &DbView<'_>,
    pno: u32,
    pg: &[u8],
    schema: Option<&TableSchema>,
    live_rows: Option<&Vec<LiveRow>>,
    provenance: SqliteProvenance,
    wal_frame: Option<u32>,
    stale_wal_salt: bool,
) -> Vec<SqliteRecoveredRecord> {
    let hdr_off = if pno == 1 { 100 } else { 0 };
    if pg.get(hdr_off) != Some(&0x0D) {
        return Vec::new();
    }
    let usable = db.usable_size().min(pg.len());
    let first_fb = be16(pg, hdr_off + 1).map(usize::from).unwrap_or(0);
    let cell_count = be16(pg, hdr_off + 3).map(usize::from).unwrap_or(0);
    let raw_content_start = be16(pg, hdr_off + 5).map(usize::from).unwrap_or(0);
    let content_start = if raw_content_start == 0 {
        65_536
    } else {
        raw_content_start
    }
    .min(usable);
    let ptr_end = (hdr_off + 8).saturating_add(cell_count.saturating_mul(2));

    let live_set: HashSet<String> = live_rows
        .map(|rows| rows.iter().map(|r| row_signature(&r.values)).collect())
        .unwrap_or_default();

    let mut out = Vec::new();

    // Region A: unallocated gap between cell pointer array and cell content area.
    if ptr_end < content_start && content_start <= usable {
        let gap = &pg[ptr_end..content_start];
        for (rowid, values) in scan_region_for_records(gap, db.encoding, schema, false) {
            if !live_set.contains(&row_signature(&values)) {
                out.push(make_record(
                    schema,
                    rowid,
                    provenance,
                    pno,
                    wal_frame,
                    stale_wal_salt,
                    values,
                ));
            }
        }
    }

    // Region B: freeblock linked list (first 4 bytes overwritten by [next_fb, fb_size]).
    let mut fb = first_fb;
    let mut visited = HashSet::new();
    while fb >= hdr_off + 8 && fb + 4 <= usable && visited.insert(fb) {
        let next_fb = be16(pg, fb).map(usize::from).unwrap_or(0);
        let fb_size = be16(pg, fb + 2).map(usize::from).unwrap_or(0);
        if fb_size >= 6 {
            let fb_end = fb.saturating_add(fb_size).min(usable);
            let slice = &pg[fb + 4..fb_end];
            // First try exact intact records inside the freeblock.
            let mut found = scan_region_for_records(slice, db.encoding, schema, true);
            // If SQLite's 4-byte freeblock header clobbered payload_len/rowid/hdr_len/st[0],
            // attempt schema-guided suffix serial-type recovery.
            if found.is_empty()
                && let Some(sch) = schema
                && let Some(values) = recover_freeblock_with_schema(slice, sch, db.encoding)
            {
                found.push((None, values));
            }
            for (rowid, values) in found {
                if !live_set.contains(&row_signature(&values)) {
                    out.push(make_record(
                        schema,
                        rowid,
                        provenance,
                        pno,
                        wal_frame,
                        stale_wal_salt,
                        values,
                    ));
                }
            }
        }
        fb = next_fb;
    }

    out
}

fn carve_freelist_page(
    db: &DbView<'_>,
    pno: u32,
    pg: &[u8],
    schemas: &[TableSchema],
) -> Vec<SqliteRecoveredRecord> {
    let mut out = Vec::new();
    let usable = db.usable_size().min(pg.len());
    let slice = &pg[..usable];

    if slice.first() == Some(&0x0D) {
        let rows = parse_leaf_cells(db, pno, slice, &|p| db.page(p));
        for r in rows {
            let schema = match_schema_by_values(schemas, &r.values);
            out.push(make_record(
                schema,
                Some(r.rowid),
                SqliteProvenance::Freelist,
                pno,
                None,
                false,
                r.values,
            ));
        }
        // Also scan any unallocated gap or freeblocks inside the freed leaf page.
        out.extend(carve_leaf_unallocated(
            db,
            pno,
            slice,
            None,
            None,
            SqliteProvenance::Freelist,
            None,
            false,
        ));
    }

    if out.is_empty() {
        // Fallback: header was zeroed or repurposed; carve plausible intact cells/records directly.
        for (rowid, values) in scan_region_for_records(slice, db.encoding, None, false) {
            let schema = match_schema_by_values(schemas, &values);
            out.push(make_record(
                schema,
                rowid,
                SqliteProvenance::Freelist,
                pno,
                None,
                false,
                values,
            ));
        }
    }
    out
}

fn match_schema_by_values<'a>(
    schemas: &'a [TableSchema],
    values: &[Value],
) -> Option<&'a TableSchema> {
    let matches: Vec<&TableSchema> = schemas
        .iter()
        .filter(|s| s.columns.len() == values.len())
        .collect();
    (matches.len() == 1).then(|| matches[0])
}

/// Scan an unallocated byte slice for plausible SQLite table cells `(payload_len, rowid, record)`
/// or standalone records `(hdr_len, serial_types..., body)`.
fn scan_region_for_records(
    region: &[u8],
    encoding: u32,
    schema: Option<&TableSchema>,
    allow_bare_record: bool,
) -> Vec<(Option<i64>, Vec<Value>)> {
    let mut results = Vec::new();
    let expected_cols = schema.map(|s| s.columns.len());
    let mut pos = 0usize;
    while pos + 4 < region.len() && results.len() < 512 {
        if region[pos] == 0 {
            pos += 1;
            continue;
        }
        // Attempt 1: full B-tree table leaf cell: payload_len + rowid + record.
        if let Some((plen_u64, n1)) = read_varint(&region[pos..])
            && plen_u64 >= 3
            && plen_u64 <= region.len() as u64
            && let Some((rowid_u64, n2)) = read_varint(&region[pos + n1..])
        {
            let plen = plen_u64 as usize;
            let rec_start = pos + n1 + n2;
            if let Some(rec_end) = rec_start.checked_add(plen).filter(|&e| e <= region.len())
                && let Some((values, consumed)) =
                    parse_record(&region[rec_start..rec_end], encoding)
                && consumed == plen
                && is_plausible_record(&values, expected_cols)
            {
                results.push((Some(rowid_u64 as i64), values));
                pos = rec_end;
                continue;
            }
        }
        // Attempt 2: bare SQLite record (useful when freeblock header overwrote payload_len + rowid).
        if allow_bare_record
            && let Some((values, consumed)) = parse_record(&region[pos..], encoding)
            && consumed >= 3
            && is_plausible_record(&values, expected_cols)
        {
            results.push((None, values));
            pos += consumed;
            continue;
        }
        pos += 1;
    }
    results
}

/// Recover a deleted cell inside a freeblock where SQLite's 4-byte `(next_fb, fb_size)` header
/// overwrote `[payload_len, rowid, hdr_len, first_serial_type(s)]`.
fn recover_freeblock_with_schema(
    after_fb_hdr: &[u8],
    schema: &TableSchema,
    encoding: u32,
) -> Option<Vec<Value>> {
    let col_count = schema.columns.len();
    if col_count < 2 || after_fb_hdr.len() < 2 {
        return None;
    }
    // Try skipping 0..col_count leading serial types that may have been clobbered by the 4-byte header.
    for missing in 1..col_count {
        let rem_cols = col_count - missing;
        let mut serials = Vec::with_capacity(rem_cols);
        let mut hdr_pos = 0usize;
        let mut ok = true;
        for _ in 0..rem_cols {
            let Some((st, n)) = read_varint(&after_fb_hdr[hdr_pos..]) else {
                ok = false;
                break;
            };
            if matches!(st, 10 | 11) || st > 65_536 {
                ok = false;
                break;
            }
            serials.push(st);
            hdr_pos += n;
        }
        if !ok {
            continue;
        }
        // Compute remaining payload body size and ensure it fits inside the freeblock.
        let mut body_pos = hdr_pos;
        let mut tail_vals = Vec::with_capacity(rem_cols);
        let mut valid_body = true;
        for &st in &serials {
            match decode_value(st, &after_fb_hdr[body_pos..], encoding) {
                Some((v, used)) => {
                    tail_vals.push(v);
                    body_pos += used;
                }
                None => {
                    valid_body = false;
                    break;
                }
            }
        }
        if !valid_body || body_pos > after_fb_hdr.len() {
            continue;
        }
        // Require the freeblock to match tightly (at most 3 bytes of trailing slack/fragmentation).
        if after_fb_hdr.len() - body_pos > 3 {
            continue;
        }
        // Reject trivial all-null/all-zero guesses.
        let has_content = tail_vals.iter().any(|v| match v {
            Value::String(s) => !s.is_empty(),
            Value::Number(_) => true,
            _ => false,
        });
        if !has_content || !is_plausible_record(&tail_vals, None) {
            continue;
        }
        let mut full = vec![Value::Null; missing];
        full.extend(tail_vals);
        return Some(full);
    }
    None
}

fn is_plausible_record(values: &[Value], expected_cols: Option<usize>) -> bool {
    if values.is_empty() {
        return false;
    }
    if let Some(want) = expected_cols
        && values.len() != want
    {
        return false;
    }
    let mut text_chars = 0usize;
    let mut printable_chars = 0usize;
    let mut non_null_or_zero = false;
    for v in values {
        match v {
            Value::String(s) => {
                if !s.is_empty() {
                    non_null_or_zero = true;
                }
                for ch in s.chars() {
                    text_chars += 1;
                    if !ch.is_control() || matches!(ch, '\n' | '\r' | '\t') {
                        printable_chars += 1;
                    }
                }
            }
            Value::Number(_) => non_null_or_zero = true,
            Value::Null => {}
            _ => {}
        }
    }
    if !non_null_or_zero {
        return false;
    }
    // Require at least one string column to avoid random numeric false positives when schema is unknown.
    if expected_cols.is_none() && text_chars < 3 {
        return false;
    }
    if text_chars > 0 && printable_chars * 10 < text_chars * 9 {
        return false;
    }
    true
}

fn parse_record(payload: &[u8], encoding: u32) -> Option<(Vec<Value>, usize)> {
    let (hdr_len_u64, n) = read_varint(payload)?;
    let hdr_len = usize::try_from(hdr_len_u64).ok()?;
    if hdr_len < n || hdr_len > payload.len() {
        return None;
    }
    let mut hpos = n;
    let mut serials = Vec::new();
    while hpos < hdr_len {
        let (st, used) = read_varint(&payload[hpos..hdr_len])?;
        if matches!(st, 10 | 11) {
            return None;
        }
        serials.push(st);
        hpos += used;
        if serials.len() > 256 {
            return None;
        }
    }
    if serials.is_empty() {
        return None;
    }
    let mut bpos = hdr_len;
    let mut values = Vec::with_capacity(serials.len());
    for st in serials {
        let (val, used) = decode_value(st, &payload[bpos..], encoding)?;
        values.push(val);
        bpos += used;
    }
    Some((values, bpos))
}

fn decode_value(serial_type: u64, src: &[u8], encoding: u32) -> Option<(Value, usize)> {
    match serial_type {
        0 => Some((Value::Null, 0)),
        1 => {
            let v = i8::from_be_bytes([*src.first()?]);
            Some((Value::from(i64::from(v)), 1))
        }
        2 => {
            let v = i16::from_be_bytes(*src.first_chunk()?);
            Some((Value::from(i64::from(v)), 2))
        }
        3 => {
            let b = src.get(..3)?;
            let raw = (i32::from(b[0]) << 24) | (i32::from(b[1]) << 16) | (i32::from(b[2]) << 8);
            Some((Value::from(i64::from(raw >> 8)), 3))
        }
        4 => {
            let v = i32::from_be_bytes(*src.first_chunk()?);
            Some((Value::from(i64::from(v)), 4))
        }
        5 => {
            let b = src.get(..6)?;
            let mut raw = 0i64;
            for &byte in b {
                raw = (raw << 8) | i64::from(byte);
            }
            if raw & (1i64 << 47) != 0 {
                raw |= !((1i64 << 48) - 1);
            }
            Some((Value::from(raw), 6))
        }
        6 => {
            let v = i64::from_be_bytes(*src.first_chunk()?);
            Some((Value::from(v), 8))
        }
        7 => {
            let v = f64::from_be_bytes(*src.first_chunk()?);
            Some((
                serde_json::Number::from_f64(v).map_or(Value::Null, Value::Number),
                8,
            ))
        }
        8 => Some((Value::from(0i64), 0)),
        9 => Some((Value::from(1i64), 0)),
        st if st >= 12 && st % 2 == 0 => {
            let len = usize::try_from((st - 12) / 2).ok()?;
            let raw = src.get(..len)?;
            let mut hex = String::with_capacity(len.min(32) * 2);
            for &b in raw.iter().take(32) {
                use std::fmt::Write as _;
                let _ = write!(hex, "{b:02x}");
            }
            if len > 32 {
                hex.push_str("...");
            }
            Some((Value::String(format!("blob:{hex}")), len))
        }
        st if st >= 13 && st % 2 == 1 => {
            let len = usize::try_from((st - 13) / 2).ok()?;
            let raw = src.get(..len)?;
            let text = match encoding {
                2 => {
                    let units: Vec<u16> = raw
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|c| u16::from_le_bytes(*c))
                        .collect();
                    String::from_utf16_lossy(&units)
                }
                3 => {
                    let units: Vec<u16> = raw
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|c| u16::from_be_bytes(*c))
                        .collect();
                    String::from_utf16_lossy(&units)
                }
                _ => std::str::from_utf8(raw).ok()?.to_owned(),
            };
            Some((Value::String(text), len))
        }
        _ => None,
    }
}

fn read_varint(bytes: &[u8]) -> Option<(u64, usize)> {
    let mut val = 0u64;
    for (i, &b) in bytes.iter().take(9).enumerate() {
        if i == 8 {
            val = (val << 8) | u64::from(b);
            return Some((val, 9));
        }
        val = (val << 7) | u64::from(b & 0x7F);
        if b & 0x80 == 0 {
            return Some((val, i + 1));
        }
    }
    None
}

fn parse_create_table_columns(sql: &str) -> (Vec<String>, Option<usize>) {
    let Some(open) = sql.find('(') else {
        return (Vec::new(), None);
    };
    let Some(close) = sql.rfind(')') else {
        return (Vec::new(), None);
    };
    if close <= open {
        return (Vec::new(), None);
    }
    let body = &sql[open + 1..close];
    let mut cols = Vec::new();
    let mut int_pk = None;
    let mut depth = 0usize;
    let mut start = 0usize;
    for (i, ch) in body.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                process_column_def(&body[start..i], &mut cols, &mut int_pk);
                start = i + 1;
            }
            _ => {}
        }
    }
    process_column_def(&body[start..], &mut cols, &mut int_pk);
    (cols, int_pk)
}

fn process_column_def(def: &str, cols: &mut Vec<String>, int_pk: &mut Option<usize>) {
    let trimmed = def.trim();
    if trimmed.is_empty() {
        return;
    }
    let upper = trimmed.to_ascii_uppercase();
    for kw in [
        "PRIMARY KEY",
        "UNIQUE",
        "CHECK",
        "FOREIGN KEY",
        "CONSTRAINT",
    ] {
        if upper.starts_with(kw)
            && upper
                .as_bytes()
                .get(kw.len())
                .is_some_and(|b| b.is_ascii_whitespace() || *b == b'(')
        {
            return;
        }
    }
    let name = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next().unwrap_or("")
    } else if let Some(rest) = trimmed.strip_prefix('`') {
        rest.split('`').next().unwrap_or("")
    } else if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        trimmed.split_whitespace().next().unwrap_or("")
    };
    if name.is_empty() {
        return;
    }
    if upper.contains("INTEGER") && upper.contains("PRIMARY") && upper.contains("KEY") {
        *int_pk = Some(cols.len());
    }
    cols.push(name.to_owned());
}

fn make_record(
    schema: Option<&TableSchema>,
    rowid: Option<i64>,
    provenance: SqliteProvenance,
    page_number: u32,
    wal_frame: Option<u32>,
    stale_wal_salt: bool,
    mut values: Vec<Value>,
) -> SqliteRecoveredRecord {
    // Substitute SQLite's rowid placeholder for INTEGER PRIMARY KEY columns when known.
    if let (Some(sch), Some(rid)) = (schema, rowid)
        && let Some(pk_idx) = sch.integer_pk_col
        && pk_idx < values.len()
        && values[pk_idx].is_null()
    {
        values[pk_idx] = Value::from(rid);
    }
    let row_map = schema.and_then(|s| {
        if s.columns.len() != values.len() {
            return None;
        }
        let mut m = BTreeMap::new();
        for (col, val) in s.columns.iter().zip(values.iter()) {
            m.insert(col.clone(), val.clone());
        }
        Some(m)
    });
    SqliteRecoveredRecord {
        table: schema.map(|s| s.name.clone()),
        rowid,
        provenance,
        page_number,
        wal_frame,
        stale_wal_salt,
        values,
        row_map,
    }
}

fn push_recovered(
    out: &mut Vec<SqliteRecoveredRecord>,
    seen: &mut HashSet<(SqliteProvenance, u32, Option<i64>, String)>,
    rec: SqliteRecoveredRecord,
) {
    if out.len() >= MAX_RECOVERED_PER_DB {
        return;
    }
    let sig = row_signature(&rec.values);
    if seen.insert((rec.provenance, rec.page_number, rec.rowid, sig)) {
        out.push(rec);
    }
}

fn row_signature(values: &[Value]) -> String {
    serde_json::to_string(values).unwrap_or_default()
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(*b.get(at..)?.first_chunk()?))
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(*b.get(at..)?.first_chunk()?))
}
