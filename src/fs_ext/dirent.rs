use super::{layout::*, volume::invalid};
use crate::error::Result;

/// Decode a single directory block, skipping index records and checksum tails.
pub(super) fn entries(
    mut bytes: &[u8],
    block_size: u32,
    typed: bool,
    max_ino: u32,
) -> Result<Vec<(u32, String)>> {
    let mut result = Vec::new();
    while !bytes.is_empty() {
        let ino = le32(bytes, DE_INODE)?;
        let raw = le16(bytes, DE_RECORD)?;
        let length = if block_size == 65536 && (raw == 0 || raw == u16::MAX) {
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
        let mut label = String::new();
        for &byte in name {
            if (0x20..0x7f).contains(&byte) && byte != b'%' {
                label.push(char::from(byte));
            } else {
                label.push_str(&format!("%{byte:02X}"));
            }
        }
        result.push((ino, label));
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn zero_record_cannot_loop() {
        assert!(entries(&[0; 32], 4096, true, 16).is_err());
    }
}
