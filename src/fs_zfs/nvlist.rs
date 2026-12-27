//! Safe bounded XDR `nvlist` parser for OpenZFS vdev labels.
//!
//! Format follows the public OpenZFS / Solaris packed XDR nvlist specification
//! (`NV_ENCODE_XDR = 1`, big-endian 4-byte aligned fields). Zero GPL/CDDL source.

use super::invalid;
use crate::error::Result;
use std::collections::BTreeMap;

const MAX_NV_DEPTH: usize = 8;
const MAX_NV_PAIRS: usize = 2048;

const DATA_TYPE_BOOLEAN: u32 = 1;
const DATA_TYPE_BYTE: u32 = 2;
const DATA_TYPE_INT16: u32 = 3;
const DATA_TYPE_UINT16: u32 = 4;
const DATA_TYPE_INT32: u32 = 5;
const DATA_TYPE_UINT32: u32 = 6;
const DATA_TYPE_INT64: u32 = 7;
const DATA_TYPE_UINT64: u32 = 8;
const DATA_TYPE_STRING: u32 = 9;
const DATA_TYPE_BYTE_ARRAY: u32 = 10;
const DATA_TYPE_INT16_ARRAY: u32 = 11;
const DATA_TYPE_UINT16_ARRAY: u32 = 12;
const DATA_TYPE_INT32_ARRAY: u32 = 13;
const DATA_TYPE_UINT32_ARRAY: u32 = 14;
const DATA_TYPE_INT64_ARRAY: u32 = 15;
const DATA_TYPE_UINT64_ARRAY: u32 = 16;
const DATA_TYPE_STRING_ARRAY: u32 = 17;
const DATA_TYPE_NVLIST: u32 = 19;
const DATA_TYPE_NVLIST_ARRAY: u32 = 20;
const DATA_TYPE_BOOLEAN_VALUE: u32 = 21;
const DATA_TYPE_INT8: u32 = 22;
const DATA_TYPE_UINT8: u32 = 23;
const DATA_TYPE_BOOLEAN_ARRAY: u32 = 24;
const DATA_TYPE_INT8_ARRAY: u32 = 25;
const DATA_TYPE_UINT8_ARRAY: u32 = 26;
const DATA_TYPE_DOUBLE: u32 = 27;

pub(crate) type NvList = BTreeMap<String, NvValue>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum NvValue {
    Bool(bool),
    U64(u64),
    I64(i64),
    Str(String),
    Bytes(Vec<u8>),
    NvList(NvList),
    NvListArray(Vec<NvList>),
    Skipped,
}

impl NvValue {
    pub(crate) fn as_u64(&self) -> Option<u64> {
        match self {
            Self::U64(v) => Some(*v),
            Self::I64(v) => u64::try_from(*v).ok(),
            _ => None,
        }
    }

    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub(crate) fn as_nvlist(&self) -> Option<&NvList> {
        match self {
            Self::NvList(m) => Some(m),
            _ => None,
        }
    }

    pub(crate) fn as_nvlist_array(&self) -> Option<&[NvList]> {
        match self {
            Self::NvListArray(v) => Some(v.as_slice()),
            _ => None,
        }
    }
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|&e| e <= self.buf.len())
            .ok_or_else(|| invalid("truncated ZFS XDR nvlist"))?;
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn align4(&mut self) -> Result<()> {
        let rem = self.pos % 4;
        if rem != 0 {
            let _ = self.take(4 - rem)?;
        }
        Ok(())
    }

    fn u32_be(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64_be(&mut self) -> Result<u64> {
        let b = self.take(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn xdr_string(&mut self) -> Result<String> {
        let len = self.u32_be()? as usize;
        if len > 65_536 {
            return Err(invalid("ZFS nvlist string exceeds safety bound"));
        }
        let raw = self.take(len)?;
        self.align4()?;
        Ok(String::from_utf8_lossy(raw).into_owned())
    }
}

/// Parse a packed XDR nvlist from a vdev label (`[encoding, endian, r1, r2, ...]`).
pub(crate) fn parse_packed_nvlist(raw: &[u8]) -> Result<NvList> {
    if raw.len() < 12 {
        return Err(invalid("ZFS packed nvlist too short"));
    }
    if raw[0] != 1 {
        return Err(invalid(format!(
            "unsupported ZFS nvlist encoding {} (expected XDR = 1)",
            raw[0]
        )));
    }
    // Trim trailing zio_eck_t (40 B) if present; XDR terminator (8 zero bytes) stops parsing earlier.
    let body = &raw[4..];
    let mut cur = Cursor { buf: body, pos: 0 };
    parse_nvlist_inner(&mut cur, 0)
}

fn parse_nvlist_inner(cur: &mut Cursor<'_>, depth: usize) -> Result<NvList> {
    if depth > MAX_NV_DEPTH {
        return Err(invalid("ZFS nvlist nesting exceeds safety bound"));
    }
    let _version = cur.u32_be()?;
    let _flag = cur.u32_be()?;
    let mut map = NvList::new();
    for _ in 0..MAX_NV_PAIRS {
        let encoded_size = cur.u32_be()?;
        let decoded_size = cur.u32_be()?;
        if encoded_size == 0 && decoded_size == 0 {
            return Ok(map);
        }
        if encoded_size < 16 {
            return Err(invalid("invalid ZFS nvpair encoded_size"));
        }
        let pair_start = cur.pos.saturating_sub(8);
        let pair_end = pair_start
            .checked_add(encoded_size as usize)
            .filter(|&e| e <= cur.buf.len())
            .ok_or_else(|| invalid("ZFS nvpair extends past nvlist buffer"))?;
        let name = cur.xdr_string()?;
        let data_type = cur.u32_be()?;
        let nelem = cur.u32_be()?;
        let val = match data_type {
            DATA_TYPE_BOOLEAN => NvValue::Bool(true),
            DATA_TYPE_BOOLEAN_VALUE => NvValue::Bool(cur.u32_be()? != 0),
            DATA_TYPE_BYTE | DATA_TYPE_UINT8 | DATA_TYPE_UINT16 | DATA_TYPE_UINT32 => {
                NvValue::U64(u64::from(cur.u32_be()?))
            }
            DATA_TYPE_INT8 | DATA_TYPE_INT16 | DATA_TYPE_INT32 => {
                NvValue::I64(i64::from(cur.u32_be()? as i32))
            }
            DATA_TYPE_UINT64 => NvValue::U64(cur.u64_be()?),
            DATA_TYPE_INT64 => NvValue::I64(cur.u64_be()? as i64),
            DATA_TYPE_STRING => NvValue::Str(cur.xdr_string()?),
            DATA_TYPE_BYTE_ARRAY | DATA_TYPE_UINT8_ARRAY => {
                let len = cur.u32_be()? as usize;
                let raw = cur.take(len)?;
                cur.align4()?;
                NvValue::Bytes(raw.to_vec())
            }
            DATA_TYPE_NVLIST => NvValue::NvList(parse_nvlist_inner(cur, depth + 1)?),
            DATA_TYPE_NVLIST_ARRAY => {
                let count = (nelem as usize).min(256);
                let mut items = Vec::with_capacity(count);
                for _ in 0..count {
                    items.push(parse_nvlist_inner(cur, depth + 1)?);
                }
                NvValue::NvListArray(items)
            }
            DATA_TYPE_INT8_ARRAY
            | DATA_TYPE_INT16_ARRAY
            | DATA_TYPE_UINT16_ARRAY
            | DATA_TYPE_INT32_ARRAY
            | DATA_TYPE_UINT32_ARRAY
            | DATA_TYPE_BOOLEAN_ARRAY
            | DATA_TYPE_INT64_ARRAY
            | DATA_TYPE_UINT64_ARRAY
            | DATA_TYPE_STRING_ARRAY
            | DATA_TYPE_DOUBLE => {
                cur.pos = pair_end;
                NvValue::Skipped
            }
            _ => {
                cur.pos = pair_end;
                NvValue::Skipped
            }
        };
        // Always advance to encoded_size boundary so padded/skipped fields stay synchronized.
        cur.pos = pair_end;
        map.insert(name, val);
    }
    Err(invalid("ZFS nvlist exceeded maximum pair count"))
}

/// Helper to encode a minimal packed XDR nvlist (for unit and integration tests).
#[cfg(test)]
pub(crate) fn encode_packed_nvlist(pairs: &[(&str, NvValue)]) -> Vec<u8> {
    let mut out = vec![1u8, 1u8, 0u8, 0u8]; // XDR encoding, LE flag
    encode_nvlist_body(&mut out, pairs);
    out
}

#[cfg(test)]
fn encode_nvlist_body(out: &mut Vec<u8>, pairs: &[(&str, NvValue)]) {
    out.extend_from_slice(&0u32.to_be_bytes()); // version
    out.extend_from_slice(&1u32.to_be_bytes()); // NV_UNIQUE_NAME
    for (name, val) in pairs {
        let mut body = Vec::new();
        let nb = name.as_bytes();
        body.extend_from_slice(&(nb.len() as u32).to_be_bytes());
        body.extend_from_slice(nb);
        while body.len() % 4 != 0 {
            body.push(0);
        }
        match val {
            NvValue::Bool(b) => {
                body.extend_from_slice(&DATA_TYPE_BOOLEAN_VALUE.to_be_bytes());
                body.extend_from_slice(&1u32.to_be_bytes());
                body.extend_from_slice(&u32::from(*b).to_be_bytes());
            }
            NvValue::U64(v) => {
                body.extend_from_slice(&DATA_TYPE_UINT64.to_be_bytes());
                body.extend_from_slice(&1u32.to_be_bytes());
                body.extend_from_slice(&v.to_be_bytes());
            }
            NvValue::I64(v) => {
                body.extend_from_slice(&DATA_TYPE_INT64.to_be_bytes());
                body.extend_from_slice(&1u32.to_be_bytes());
                body.extend_from_slice(&v.to_be_bytes());
            }
            NvValue::Str(s) => {
                let sb = s.as_bytes();
                body.extend_from_slice(&DATA_TYPE_STRING.to_be_bytes());
                body.extend_from_slice(&1u32.to_be_bytes());
                body.extend_from_slice(&(sb.len() as u32).to_be_bytes());
                body.extend_from_slice(sb);
                while body.len() % 4 != 0 {
                    body.push(0);
                }
            }
            NvValue::Bytes(raw) => {
                body.extend_from_slice(&DATA_TYPE_UINT8_ARRAY.to_be_bytes());
                body.extend_from_slice(&(raw.len() as u32).to_be_bytes());
                body.extend_from_slice(&(raw.len() as u32).to_be_bytes());
                body.extend_from_slice(raw);
                while body.len() % 4 != 0 {
                    body.push(0);
                }
            }
            NvValue::NvList(inner) => {
                body.extend_from_slice(&DATA_TYPE_NVLIST.to_be_bytes());
                body.extend_from_slice(&1u32.to_be_bytes());
                let vec: Vec<(&str, NvValue)> =
                    inner.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
                encode_nvlist_body(&mut body, &vec);
            }
            NvValue::NvListArray(arr) => {
                body.extend_from_slice(&DATA_TYPE_NVLIST_ARRAY.to_be_bytes());
                body.extend_from_slice(&(arr.len() as u32).to_be_bytes());
                for item in arr {
                    let vec: Vec<(&str, NvValue)> =
                        item.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
                    encode_nvlist_body(&mut body, &vec);
                }
            }
            NvValue::Skipped => continue,
        }
        let encoded_size = (8 + body.len()) as u32;
        out.extend_from_slice(&encoded_size.to_be_bytes());
        out.extend_from_slice(&encoded_size.to_be_bytes());
        out.extend_from_slice(&body);
    }
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_nested_vdev_label_nvlist() {
        let mut tree = NvList::new();
        tree.insert("type".into(), NvValue::Str("disk".into()));
        tree.insert("ashift".into(), NvValue::U64(12));
        let encoded = encode_packed_nvlist(&[
            ("name", NvValue::Str("tank".into())),
            ("pool_guid", NvValue::U64(0x1234_5678_9ABC_DEF0)),
            ("vdev_tree", NvValue::NvList(tree)),
        ]);
        let parsed = parse_packed_nvlist(&encoded).unwrap();
        assert_eq!(parsed.get("name").and_then(NvValue::as_str), Some("tank"));
        assert_eq!(
            parsed.get("pool_guid").and_then(NvValue::as_u64),
            Some(0x1234_5678_9ABC_DEF0)
        );
        assert_eq!(
            parsed
                .get("vdev_tree")
                .and_then(NvValue::as_nvlist)
                .and_then(|t| t.get("ashift"))
                .and_then(NvValue::as_u64),
            Some(12)
        );
    }
}
