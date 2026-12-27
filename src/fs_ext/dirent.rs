use super::{layout::*, volume::invalid};
use crate::error::Result;

/// Decode a single directory block, skipping index records and checksum tails.
pub(super) fn entries(
    bytes: &[u8],
    block_size: u32,
    typed: bool,
    max_ino: u32,
) -> Result<Vec<(u32, String)>> {
    Ok(typed_entries(bytes, block_size, typed, max_ino)?
        .into_iter()
        .map(|(i, n, _)| (i, n))
        .collect())
}

/// Read valid directory entries together with their stored type.
pub(crate) fn typed_entries(
    mut bytes: &[u8],
    block_size: u32,
    typed: bool,
    max_ino: u32,
) -> Result<Vec<(u32, String, u8)>> {
    let mut result = Vec::new();
    while !bytes.is_empty() {
        let ino = le32(bytes, DE_INODE)?;
        let raw = le16(bytes, DE_RECORD)?;
        let length = if block_size == 65536 && raw == u16::MAX {
            65536
        } else {
            usize::from(raw)
        };
        let name_len = if typed {
            usize::from(field::<1>(bytes, DE_NAME_LEN)?[0])
        } else {
            usize::from(le16(bytes, DE_NAME_LEN)?)
        };
        if length < DE_NAME + name_len
            || !length.is_multiple_of(4)
            || length > bytes.len()
            || ino > max_ino
        {
            return Err(invalid(
                "invalid directory record length, name length or inode number",
            ));
        }
        let (entry, rest) = bytes.split_at(length);
        bytes = rest;
        // Unused records include the checksum tail and htree interior-node disguise.
        if ino == 0 {
            continue;
        }
        let name = entry
            .get(DE_NAME..DE_NAME + name_len)
            .ok_or_else(|| invalid("truncated directory name"))?;
        if name.is_empty() || name.contains(&0) || name.contains(&b'/') {
            return Err(invalid("invalid directory name"));
        }
        if name == b"." || name == b".." {
            continue;
        }
        let label = escaped(name);
        result.push((ino, label, if typed { entry[7] } else { 0 }));
    }
    Ok(result)
}

/// Encode pathname bytes in the reversible form used by reports and file verification.
pub(crate) fn escaped(bytes: &[u8]) -> String {
    let mut label = String::new();
    for &byte in bytes {
        if (0x20..0x7f).contains(&byte) && byte != b'%' {
            label.push(char::from(byte));
        } else {
            label.push_str(&format!("%{byte:02X}"));
        }
    }
    label
}

/// Follow aligned record boundaries, including older deletions nested inside a merged record.
/// An invalid child ends only that span. Htree routing entries contain hashes, not names.
pub(super) fn slack(mut bytes: &[u8], typed: bool, max_ino: u32) -> Vec<(u32, String)> {
    let mut out = Vec::new();
    if bytes.get(DX_INFO_LENGTH) == Some(&8)
        && bytes.get(DX_RESERVED..DX_RESERVED + 4) == Some(&[0; 4])
        && bytes.get(DE_NAME..DE_NAME + 1) == Some(b".")
        && bytes.get(DX_DOTDOT_NAME..DX_DOTDOT_NAME + 2) == Some(b"..")
        && le16(bytes, DE_RECORD).ok() == Some(12)
    {
        return out;
    }
    let mut spans = Vec::new();
    while let Some((owner, length, n)) = shape(bytes, typed) {
        // A full-block empty entry can disguise an htree interior node.
        if !(owner == 0
            && n == 0
            && length == bytes.len()
            && le16(bytes, DE_NAME).is_ok_and(|limit| {
                usize::from(limit) == (length - DE_NAME) / 8
                    || usize::from(limit) + 1 == (length - DE_NAME) / 8
            }))
        {
            spans.push(&bytes[(DE_NAME + n).next_multiple_of(4)..length]);
        }
        while let Some(tail) = spans.pop() {
            let Some((ino, span, n)) = shape(tail, typed) else {
                continue;
            };
            let name = &tail[DE_NAME..DE_NAME + n];
            let kind = if typed { tail[DE_FILE_TYPE] } else { 0 };
            if ino == 0
                || ino > max_ino
                || kind > 7
                || name.is_empty()
                || name.contains(&0)
                || name.contains(&b'/')
                || name == b"."
                || name == b".."
            {
                continue;
            }
            if kind <= 1 {
                let label = escaped(name);
                if label.len() <= 255 {
                    out.push((ino, label));
                }
            }
            spans.push(&tail[span..]);
            spans.push(&tail[(DE_NAME + n).next_multiple_of(4)..span]);
        }
        bytes = &bytes[length..];
    }
    out
}

pub(crate) fn shape(bytes: &[u8], typed: bool) -> Option<(u32, usize, usize)> {
    let ino = le32(bytes, DE_INODE).ok()?;
    let raw = le16(bytes, DE_RECORD).ok()?;
    let length = if bytes.len() == 65536 && raw == u16::MAX {
        65536
    } else {
        usize::from(raw)
    };
    let n = if typed {
        usize::from(*bytes.get(DE_NAME_LEN)?)
    } else {
        usize::from(le16(bytes, DE_NAME_LEN).ok()?)
    };
    (n <= 255 && length >= DE_NAME + n && length.is_multiple_of(4) && length <= bytes.len())
        .then_some((ino, length, n))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn htree_hashes_and_block_pointers_do_not_supply_names() {
        let mut block = [0u8; 128];
        block[4..6].copy_from_slice(&128u16.to_le_bytes());
        block[8..10].copy_from_slice(&15u16.to_le_bytes()); // dx limit
        block[10..12].copy_from_slice(&1u16.to_le_bytes()); // dx count
        // The routing bytes would also decode as an aligned, regular-file dirent.
        block[12..14].copy_from_slice(&120u16.to_le_bytes());
        block[14..16].copy_from_slice(&[4, 1]);
        block[16..20].copy_from_slice(b"bait");
        assert!(slack(&block, true, 100_000).is_empty());
    }

    fn entry(block: &mut [u8], at: usize, ino: u32, span: u16, name: &[u8]) {
        block[at..at + 4].copy_from_slice(&ino.to_le_bytes());
        block[at + 4..at + 6].copy_from_slice(&span.to_le_bytes());
        block[at + 6] = name.len() as u8;
        block[at + 7] = 1;
        block[at + 8..at + 8 + name.len()].copy_from_slice(name);
    }

    #[test]
    fn nested_slack_with_broken_child_preserves_next_sibling() {
        let mut block = [0; 64];
        entry(&mut block, 0, 11, 64, b"a");
        entry(&mut block, 12, 12, 36, b"b");
        entry(&mut block, 24, 13, 24, b"c");
        entry(&mut block, 36, 14, 3, b"x");
        entry(&mut block, 48, 15, 16, b"d");
        assert_eq!(
            slack(&block, true, 20),
            [(12, "b".into()), (13, "c".into()), (15, "d".into())]
        );
    }

    #[test]
    fn htree_root_routing_bytes_are_skipped() {
        let mut block = [0; 128];
        entry(&mut block, 0, 11, 12, b".");
        entry(&mut block, 12, 2, 24, b"..");
        entry(&mut block, 36, 15, 92, b"x");
        entry(&mut block, 48, 16, 80, b"bait");
        assert_eq!(slack(&block, true, 20), [(16, "bait".into())]);
        block[DX_INFO_LENGTH] = 8;
        assert!(slack(&block, true, 20).is_empty());
    }

    #[test]
    fn full_64k_record_needs_nonzero_length() {
        let mut block = vec![0; 65536];
        entry(&mut block, 8, 12, 12, b"x");
        assert!(entries(&block, 65536, true, 20).is_err());
        assert!(slack(&block, true, 20).is_empty());
        block[4..6].copy_from_slice(&u16::MAX.to_le_bytes());
        assert!(entries(&block, 65536, true, 20).is_ok());
        assert_eq!(slack(&block, true, 20), [(12, "x".into())]);
    }

    #[test]
    fn zero_record_cannot_loop() {
        assert!(entries(&[0; 32], 4096, true, 16).is_err());
    }
    #[test]
    fn untyped_slack_rejects_oversize_raw_and_escaped_names() {
        for (size, byte, valid) in [(256usize, b'x', false), (90, 255, false), (255, b'a', true)] {
            let mut block = vec![0; 512];
            block[4..6].copy_from_slice(&512u16.to_le_bytes());
            block[8..12].copy_from_slice(&2u32.to_le_bytes());
            block[12..14].copy_from_slice(&504u16.to_le_bytes());
            block[14..16].copy_from_slice(&(size as u16).to_le_bytes());
            block[16..16 + size].fill(byte);
            assert_eq!(slack(&block, false, 16).len(), usize::from(valid));
        }
    }
}
