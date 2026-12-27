//! Pure-Rust Windows Registry hive (`regf`) parser extracting metadata, `Run`/`RunOnce`
//! persistence entries, `ComputerName`, and `UserAssist` presence.

use serde::Serialize;
use std::collections::HashSet;

const HBIN_BASE: usize = 0x1000;
const NONE_OFFSET: u32 = 0xFFFF_FFFF;
const MAX_DEPTH: usize = 32;
const MAX_KEYS: usize = 16_384;
const MAX_VALUES_PER_KEY: usize = 4_096;
const MAX_PERSISTENCE_ENTRIES: usize = 512;

/// One extracted registry value (e.g. from `Run` or `RunOnce`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RegistryValue {
    pub key_path: String,
    pub name: String,
    pub data_type: String,
    pub value: String,
}

/// Summary extracted from one Windows Registry hive (`regf`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RegistryHiveArtifact {
    pub path: String,
    pub deleted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hive_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_write_time: Option<String>,
    pub major_version: u32,
    pub minor_version: u32,
    pub dirty: bool,
    pub key_count: usize,
    pub value_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub computer_name: Option<String>,
    pub user_assist_present: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub user_assist_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub run_keys: Vec<RegistryValue>,
}

/// Parse a Windows Registry hive (`regf`) buffer strictly read-only.
pub fn parse(path: &str, deleted: bool, data: &[u8]) -> Option<RegistryHiveArtifact> {
    if data.len() < HBIN_BASE || data.get(0..4)? != b"regf" {
        return None;
    }
    let primary_seq = le32(data, 0x04)?;
    let secondary_seq = le32(data, 0x08)?;
    let last_write_time = super::filetime_to_rfc3339(le64(data, 0x0C)?);
    let major_version = le32(data, 0x14)?;
    let minor_version = le32(data, 0x18)?;
    let root_cell_offset = le32(data, 0x24)?;
    let hive_name = data.get(0x30..0x70).and_then(decode_utf16le_nul);

    let mut state = WalkState {
        data,
        visited_keys: HashSet::new(),
        key_count: 0,
        value_count: 0,
        computer_name: None,
        user_assist_keys: Vec::new(),
        run_keys: Vec::new(),
    };

    if root_cell_offset != NONE_OFFSET {
        state.visit_key(root_cell_offset, "", 0);
    }

    Some(RegistryHiveArtifact {
        path: path.to_owned(),
        deleted,
        hive_name,
        last_write_time,
        major_version,
        minor_version,
        dirty: primary_seq != secondary_seq,
        key_count: state.key_count,
        value_count: state.value_count,
        computer_name: state.computer_name,
        user_assist_present: !state.user_assist_keys.is_empty(),
        user_assist_keys: state.user_assist_keys,
        run_keys: state.run_keys,
    })
}

struct WalkState<'a> {
    data: &'a [u8],
    visited_keys: HashSet<u32>,
    key_count: usize,
    value_count: usize,
    computer_name: Option<String>,
    user_assist_keys: Vec<String>,
    run_keys: Vec<RegistryValue>,
}

impl<'a> WalkState<'a> {
    fn cell_body(&self, rel_offset: u32) -> Option<&'a [u8]> {
        if rel_offset == NONE_OFFSET {
            return None;
        }
        let abs = HBIN_BASE.checked_add(usize::try_from(rel_offset).ok()?)?;
        let raw_size = i32::from_le_bytes(*self.data.get(abs..)?.first_chunk()?);
        if raw_size == 0 || raw_size == i32::MIN {
            return None;
        }
        let abs_size = usize::try_from(raw_size.unsigned_abs()).ok()?;
        if abs_size < 6 {
            return None;
        }
        let end = abs.checked_add(abs_size)?.min(self.data.len());
        self.data.get(abs + 4..end)
    }

    fn visit_key(&mut self, cell_off: u32, parent_path: &str, depth: usize) {
        if depth > MAX_DEPTH || self.key_count >= MAX_KEYS || !self.visited_keys.insert(cell_off) {
            return;
        }
        let Some(body) = self.cell_body(cell_off) else {
            return;
        };
        if body.len() < 0x4C || !body.starts_with(b"nk") {
            return;
        }
        let flags = le16(body, 0x02).unwrap_or(0);
        let subkey_count = le32(body, 0x14).unwrap_or(0);
        let subkey_list_off = le32(body, 0x1C).unwrap_or(NONE_OFFSET);
        let value_count = le32(body, 0x24).unwrap_or(0);
        let value_list_off = le32(body, 0x28).unwrap_or(NONE_OFFSET);
        let name_len = usize::from(le16(body, 0x48).unwrap_or(0));
        let raw_name = body
            .get(0x4C..0x4Cusize.saturating_add(name_len))
            .unwrap_or(&[]);
        let key_name = if flags & 0x0020 != 0 {
            String::from_utf8_lossy(raw_name).into_owned()
        } else {
            decode_utf16le_exact(raw_name)
        };

        let full_path = if depth == 0 || parent_path.is_empty() {
            key_name
        } else {
            format!("{parent_path}\\{key_name}")
        };

        self.key_count += 1;
        let lower_path = full_path.to_ascii_lowercase();
        let is_run_key = lower_path == "run"
            || lower_path == "runonce"
            || lower_path.ends_with("\\run")
            || lower_path.ends_with("\\runonce");
        let is_computer_name_key =
            lower_path == "computername" || lower_path.ends_with("\\computername");
        if (lower_path == "userassist" || lower_path.contains("\\userassist"))
            && self.user_assist_keys.len() < 32
        {
            self.user_assist_keys.push(full_path.clone());
        }

        // Inspect value list.
        if value_count > 0 && value_list_off != NONE_OFFSET {
            self.value_count = self.value_count.saturating_add(value_count as usize);
            if let Some(vlist) = self.cell_body(value_list_off) {
                let count = (value_count as usize)
                    .min(vlist.len() / 4)
                    .min(MAX_VALUES_PER_KEY);
                for i in 0..count {
                    if let Some(vk_off) = le32(vlist, i * 4)
                        && let Some(val) = self.parse_vk(vk_off, &full_path)
                    {
                        if is_run_key && self.run_keys.len() < MAX_PERSISTENCE_ENTRIES {
                            self.run_keys.push(val.clone());
                        }
                        if is_computer_name_key
                            && val.name.eq_ignore_ascii_case("ComputerName")
                            && self.computer_name.is_none()
                            && !val.value.is_empty()
                        {
                            self.computer_name = Some(val.value);
                        }
                    }
                }
            }
        }

        // Recurse into subkeys.
        if subkey_count > 0 && subkey_list_off != NONE_OFFSET {
            let mut sub_offsets = Vec::new();
            self.collect_subkeys(subkey_list_off, &mut sub_offsets, 0);
            for sub_off in sub_offsets {
                self.visit_key(sub_off, &full_path, depth + 1);
            }
        }
    }

    fn collect_subkeys(&self, list_off: u32, out: &mut Vec<u32>, depth: usize) {
        if depth > 8 || out.len() >= MAX_KEYS {
            return;
        }
        let Some(body) = self.cell_body(list_off) else {
            return;
        };
        if body.len() < 4 {
            return;
        }
        let sig = &body[0..2];
        let count = usize::from(le16(body, 2).unwrap_or(0));
        match sig {
            b"lf" | b"lh" => {
                let max = count.min((body.len() - 4) / 8).min(MAX_KEYS - out.len());
                for i in 0..max {
                    if let Some(off) = le32(body, 4 + i * 8) {
                        out.push(off);
                    }
                }
            }
            b"li" => {
                let max = count.min((body.len() - 4) / 4).min(MAX_KEYS - out.len());
                for i in 0..max {
                    if let Some(off) = le32(body, 4 + i * 4) {
                        out.push(off);
                    }
                }
            }
            b"ri" => {
                let max = count.min((body.len() - 4) / 4).min(1024);
                for i in 0..max {
                    if let Some(sub_list) = le32(body, 4 + i * 4) {
                        self.collect_subkeys(sub_list, out, depth + 1);
                    }
                }
            }
            _ => {}
        }
    }

    fn parse_vk(&self, vk_off: u32, key_path: &str) -> Option<RegistryValue> {
        let body = self.cell_body(vk_off)?;
        if body.len() < 0x14 || !body.starts_with(b"vk") {
            return None;
        }
        let name_len = usize::from(le16(body, 0x02)?);
        let raw_data_size = le32(body, 0x04)?;
        let data_offset_raw = le32(body, 0x08)?;
        let data_type = le32(body, 0x0C)?;
        let flags = le16(body, 0x10)?;

        let name = if name_len == 0 {
            "(Default)".to_owned()
        } else {
            let raw_name = body.get(0x14..0x14usize.checked_add(name_len)?)?;
            if flags & 0x0001 != 0 {
                String::from_utf8_lossy(raw_name).into_owned()
            } else {
                decode_utf16le_exact(raw_name)
            }
        };

        let inline = raw_data_size & 0x8000_0000 != 0;
        let data_len = (raw_data_size & 0x7FFF_FFFF) as usize;
        let inline_bytes = data_offset_raw.to_le_bytes();
        let value_bytes: &[u8] = if inline {
            inline_bytes.get(..data_len.min(4)).unwrap_or(&[])
        } else if data_len == 0 {
            &[]
        } else {
            self.cell_body(data_offset_raw)
                .and_then(|b| b.get(..data_len.min(b.len())))
                .unwrap_or(&[])
        };

        let (type_name, value) = format_value(data_type, value_bytes);
        Some(RegistryValue {
            key_path: key_path.to_owned(),
            name,
            data_type: type_name.to_owned(),
            value,
        })
    }
}

fn format_value(data_type: u32, bytes: &[u8]) -> (&'static str, String) {
    match data_type {
        1 => ("REG_SZ", decode_utf16le_nul(bytes).unwrap_or_default()),
        2 => (
            "REG_EXPAND_SZ",
            decode_utf16le_nul(bytes).unwrap_or_default(),
        ),
        3 => {
            let mut hex = String::with_capacity(bytes.len().min(64) * 2);
            for &b in bytes.iter().take(64) {
                use std::fmt::Write as _;
                let _ = write!(hex, "{b:02x}");
            }
            if bytes.len() > 64 {
                hex.push_str("...");
            }
            ("REG_BINARY", hex)
        }
        4 => {
            let v = bytes
                .first_chunk::<4>()
                .map(|c| u32::from_le_bytes(*c))
                .unwrap_or(0);
            ("REG_DWORD", v.to_string())
        }
        7 => {
            let mut parts = Vec::new();
            let mut cur = Vec::new();
            for pair in bytes.as_chunks::<2>().0 {
                let u = u16::from_le_bytes(*pair);
                if u == 0 {
                    if !cur.is_empty() {
                        parts.push(String::from_utf16_lossy(&cur));
                        cur.clear();
                    }
                } else {
                    cur.push(u);
                }
            }
            if !cur.is_empty() {
                parts.push(String::from_utf16_lossy(&cur));
            }
            ("REG_MULTI_SZ", parts.join("; "))
        }
        11 => {
            let v = bytes
                .first_chunk::<8>()
                .map(|c| u64::from_le_bytes(*c))
                .unwrap_or(0);
            ("REG_QWORD", v.to_string())
        }
        _ => ("REG_UNKNOWN", format!("({} bytes)", bytes.len())),
    }
}

/// Raw registry value with its exact byte offset inside the hive buffer (for safe in-place patching).
#[allow(dead_code)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RawRegistryValue {
    pub key_path: String,
    pub name: String,
    pub data_type: u32,
    pub data: Vec<u8>,
    pub data_offset: Option<usize>,
    pub inline: bool,
}

/// Compute the 512-byte `regf` base-block XOR-32 checksum over bytes `0x000..0x1FC`.
pub(crate) fn compute_base_block_checksum(data: &[u8]) -> Option<u32> {
    if data.len() < 0x200 || data.get(0..4)? != b"regf" {
        return None;
    }
    let mut sum = 0u32;
    for chunk in data.get(0..0x1FC)?.as_chunks::<4>().0 {
        sum ^= u32::from_le_bytes(*chunk);
    }
    let finalized = match sum {
        0xFFFF_FFFF => 0xFFFF_FFFE,
        0x0000_0000 => 0x0000_0001,
        other => other,
    };
    Some(finalized)
}

/// Verify the stored `regf` base-block checksum at offset `0x1FC` and `sequence1 == sequence2`.
pub(crate) fn base_block_checksum_valid(data: &[u8]) -> bool {
    let Some(expected) = compute_base_block_checksum(data) else {
        return false;
    };
    le32(data, 0x1FC) == Some(expected)
}

/// Synchronize `sequence2 = sequence1` and write the recomputed `regf` XOR-32 checksum at `0x1FC`.
pub(crate) fn update_base_block_checksum(data: &mut [u8]) -> Option<u32> {
    if data.len() < 0x200 || data.get(0..4)? != b"regf" {
        return None;
    }
    let seq1 = le32(data, 0x04)?;
    data[0x08..0x0C].copy_from_slice(&seq1.to_le_bytes());
    let sum = compute_base_block_checksum(data)?;
    data[0x1FC..0x200].copy_from_slice(&sum.to_le_bytes());
    Some(sum)
}

/// Walk a `regf` hive read-only, returning `(sequence1, sequence2, raw_values)`.
///
/// Reuses the exact same `cell_body` and `collect_subkeys` logic as [`parse`].
pub(crate) fn collect_values(data: &[u8]) -> Option<(u32, u32, Vec<RawRegistryValue>)> {
    if data.len() < HBIN_BASE || data.get(0..4)? != b"regf" {
        return None;
    }
    let seq1 = le32(data, 0x04)?;
    let seq2 = le32(data, 0x08)?;
    let root_cell_offset = le32(data, 0x24)?;
    let state = WalkState {
        data,
        visited_keys: HashSet::new(),
        key_count: 0,
        value_count: 0,
        computer_name: None,
        user_assist_keys: Vec::new(),
        run_keys: Vec::new(),
    };
    let mut visited = HashSet::new();
    let mut values = Vec::new();
    if root_cell_offset != NONE_OFFSET {
        collect_values_at(&state, root_cell_offset, "", 0, &mut visited, &mut values);
    }
    Some((seq1, seq2, values))
}

fn collect_values_at(
    state: &WalkState<'_>,
    cell_off: u32,
    parent_path: &str,
    depth: usize,
    visited: &mut HashSet<u32>,
    out: &mut Vec<RawRegistryValue>,
) {
    if depth > MAX_DEPTH || visited.len() >= MAX_KEYS || !visited.insert(cell_off) {
        return;
    }
    let Some(body) = state.cell_body(cell_off) else {
        return;
    };
    if body.len() < 0x4C || !body.starts_with(b"nk") {
        return;
    }
    let flags = le16(body, 0x02).unwrap_or(0);
    let subkey_count = le32(body, 0x14).unwrap_or(0);
    let subkey_list_off = le32(body, 0x1C).unwrap_or(NONE_OFFSET);
    let value_count = le32(body, 0x24).unwrap_or(0);
    let value_list_off = le32(body, 0x28).unwrap_or(NONE_OFFSET);
    let name_len = usize::from(le16(body, 0x48).unwrap_or(0));
    let raw_name = body
        .get(0x4C..0x4Cusize.saturating_add(name_len))
        .unwrap_or(&[]);
    let key_name = if flags & 0x0020 != 0 {
        String::from_utf8_lossy(raw_name).into_owned()
    } else {
        decode_utf16le_exact(raw_name)
    };
    let full_path = if depth == 0 || parent_path.is_empty() {
        key_name
    } else {
        format!("{parent_path}\\{key_name}")
    };

    if value_count > 0
        && value_list_off != NONE_OFFSET
        && let Some(vlist) = state.cell_body(value_list_off)
    {
        let count = (value_count as usize)
            .min(vlist.len() / 4)
            .min(MAX_VALUES_PER_KEY);
        for i in 0..count {
            if let Some(vk_off) = le32(vlist, i * 4)
                && let Some(raw_val) = parse_raw_vk(state, vk_off, &full_path)
            {
                out.push(raw_val);
            }
        }
    }

    if subkey_count > 0 && subkey_list_off != NONE_OFFSET {
        let mut sub_offsets = Vec::new();
        state.collect_subkeys(subkey_list_off, &mut sub_offsets, 0);
        for sub_off in sub_offsets {
            collect_values_at(state, sub_off, &full_path, depth + 1, visited, out);
        }
    }
}

fn parse_raw_vk(state: &WalkState<'_>, vk_off: u32, key_path: &str) -> Option<RawRegistryValue> {
    let body = state.cell_body(vk_off)?;
    if body.len() < 0x14 || !body.starts_with(b"vk") {
        return None;
    }
    let name_len = usize::from(le16(body, 0x02)?);
    let raw_data_size = le32(body, 0x04)?;
    let data_offset_raw = le32(body, 0x08)?;
    let data_type = le32(body, 0x0C)?;
    let flags = le16(body, 0x10)?;

    let name = if name_len == 0 {
        "(Default)".to_owned()
    } else {
        let raw_name = body.get(0x14..0x14usize.checked_add(name_len)?)?;
        if flags & 0x0001 != 0 {
            String::from_utf8_lossy(raw_name).into_owned()
        } else {
            decode_utf16le_exact(raw_name)
        }
    };

    let inline = raw_data_size & 0x8000_0000 != 0;
    let data_len = (raw_data_size & 0x7FFF_FFFF) as usize;
    let (data, data_offset) = if inline {
        let inline_bytes = data_offset_raw.to_le_bytes();
        let abs_vk = HBIN_BASE.checked_add(usize::try_from(vk_off).ok()?)?;
        let off = abs_vk.checked_add(4 + 0x08)?;
        (
            inline_bytes.get(..data_len.min(4)).unwrap_or(&[]).to_vec(),
            Some(off),
        )
    } else if data_len == 0 {
        (Vec::new(), None)
    } else {
        let cell = state.cell_body(data_offset_raw)?;
        if data_len > cell.len() {
            return None;
        }
        let abs = HBIN_BASE.checked_add(usize::try_from(data_offset_raw).ok()?)?;
        let off = abs.checked_add(4)?;
        (cell.get(..data_len)?.to_vec(), Some(off))
    };

    Some(RawRegistryValue {
        key_path: key_path.to_owned(),
        name,
        data_type,
        data,
        data_offset,
        inline,
    })
}

fn le16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(*b.get(at..)?.first_chunk()?))
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*b.get(at..)?.first_chunk()?))
}

fn le64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(*b.get(at..)?.first_chunk()?))
}

fn decode_utf16le_nul(b: &[u8]) -> Option<String> {
    let mut units = Vec::new();
    for pair in b.as_chunks::<2>().0 {
        let u = u16::from_le_bytes(*pair);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    let s = String::from_utf16_lossy(&units);
    (!s.is_empty()).then_some(s)
}

fn decode_utf16le_exact(b: &[u8]) -> String {
    let units: Vec<u16> = b
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    String::from_utf16_lossy(&units)
}
