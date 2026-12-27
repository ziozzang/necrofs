//! exFAT directory entry sets (exFAT specification sections 6 and 7).
use super::{byte, dir::component, layout::*, le16, le32, le64};

/// One file or directory entry set, live or deleted.
pub(crate) struct Entry {
    pub at: Option<u64>,
    pub name: String,
    /// SetChecksum and NameHash both match (InUse bits restored for a deleted set).
    pub name_whole: bool,
    pub name_note: String,
    pub deleted: bool,
    pub directory: bool,
    pub first_cluster: u32,
    /// DataLength: the size of the file.
    pub size: u64,
    /// ValidDataLength: bytes past it were never written and read as zeros.
    pub valid: u64,
    /// The clusters are one contiguous run and the FAT does not describe them.
    pub no_fat_chain: bool,
    pub atime: Option<i64>,
    pub mtime: Option<i64>,
    pub crtime: Option<i64>,
    /// The timestamp carries a valid UTC offset.
    pub utc: bool,
}

/// Where the allocation bitmap or up-case table is kept (root directory only).
#[derive(Clone, Copy, Default)]
pub(crate) struct Stream {
    pub first_cluster: u32,
    pub length: u64,
    pub checksum: u32,
}

#[derive(Default)]
pub(crate) struct Listing {
    pub entries: Vec<Entry>,
    pub label: Option<String>,
    pub bitmaps: Vec<Stream>,
    pub upcase: Option<Stream>,
    /// File entries whose secondary entries do not form a set.
    pub broken_sets: usize,
}

/// The volume's up-case table, or the ASCII rule when it cannot be read.
pub(crate) struct Upcase(Option<Vec<u16>>);

impl Upcase {
    pub(crate) fn ascii() -> Self {
        Self(None)
    }

    /// Expand a stored table (section 7.2.5): 0xFFFF followed by a count maps that many
    /// characters to themselves. At most 65,536 characters are mapped.
    pub(crate) fn decode(raw: &[u8]) -> Self {
        let mut map: Vec<u16> = Vec::new();
        let mut units = raw
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c));
        while let Some(u) = units.next() {
            if map.len() >= 0x1_0000 {
                break;
            }
            if u == 0xffff
                && let Some(count) = units.next()
            {
                for _ in 0..count {
                    if map.len() >= 0x1_0000 {
                        break;
                    }
                    map.push(map.len() as u16);
                }
            } else {
                map.push(u);
            }
        }
        Self(Some(map))
    }

    pub(super) fn known(&self) -> bool {
        self.0.is_some()
    }

    fn up(&self, u: u16) -> u16 {
        match &self.0 {
            Some(map) => map.get(usize::from(u)).copied().unwrap_or(u),
            None if (0x61..=0x7a).contains(&u) => u - 0x20,
            None => u,
        }
    }

    /// Section 7.6.4: NameHash over the up-cased name, low byte then high byte.
    pub(crate) fn name_hash(&self, name: &[u16]) -> u16 {
        let mut hash = 0u16;
        for &u in name {
            let up = self.up(u);
            hash = hash.rotate_right(1).wrapping_add(up & 0xff);
            hash = hash.rotate_right(1).wrapping_add(up >> 8);
        }
        hash
    }
}

/// Section 7.2.2: the table checksum uses the boot checksum's rotation over every byte.
pub(crate) fn table_checksum(raw: &[u8]) -> u32 {
    raw.iter().fold(0u32, |sum, &b| {
        sum.rotate_right(1).wrapping_add(u32::from(b))
    })
}

/// Section 6.3.3: SetChecksum over every entry of the set, skipping its own two bytes.
pub(crate) fn set_checksum(set: &[u8]) -> u16 {
    set.iter().enumerate().fold(0u16, |sum, (i, &b)| {
        if i == 2 || i == 3 {
            sum
        } else {
            sum.rotate_right(1).wrapping_add(u16::from(b))
        }
    })
}

/// Section 7.4.8: bits 0-4 two-second units, 5-10 minutes, 11-15 hours, 16-20 day,
/// 21-24 month, 25-31 years since 1980. The UTC offset byte (7.4.10) has bit 7 set when
/// valid and a signed 7-bit count of 15-minute steps.
pub(super) fn timestamp(stamp: u32, ten_ms: u8, offset: u8) -> (Option<i64>, bool) {
    let year = 1980 + (stamp >> 25) as i32;
    let month = (stamp >> 21) & 0x0f;
    let day = (stamp >> 16) & 0x1f;
    let hour = (stamp >> 11) & 0x1f;
    let minute = (stamp >> 5) & 0x3f;
    let second = (stamp & 0x1f) * 2 + u32::from(ten_ms.min(199)) / 100;
    let local = chrono::NaiveDate::from_ymd_opt(year, month, day)
        .and_then(|d| d.and_hms_opt(hour, minute, second))
        .map(|t| t.and_utc().timestamp());
    if offset & 0x80 != 0 {
        // Sign-extend the low seven bits.
        let steps = i64::from(((offset << 1) as i8) >> 1);
        (local.map(|t| t - steps * 15 * 60), true)
    } else {
        (local, false)
    }
}

/// Parse an exFAT directory held in `buf`. Stops at an end-of-directory entry.
pub(crate) fn parse(buf: &[u8], offset: &dyn Fn(usize) -> Option<u64>, upcase: &Upcase) -> Listing {
    let mut listing = Listing::default();
    let count = buf.len() / DIR_ENTRY;
    let entry = |i: usize| buf.get(i * DIR_ENTRY..(i + 1) * DIR_ENTRY);
    let mut i = 0usize;
    while i < count {
        let Some(e) = entry(i) else { break };
        let kind = byte(e, EX_TYPE).unwrap_or(0);
        match kind {
            0x00 => break,
            EX_BITMAP => listing.bitmaps.push(Stream {
                first_cluster: le32(e, EX_FIRST_CLUSTER).unwrap_or(0),
                length: le64(e, EX_DATA_LENGTH).unwrap_or(0),
                checksum: 0,
            }),
            EX_UPCASE => {
                listing.upcase = Some(Stream {
                    first_cluster: le32(e, EX_FIRST_CLUSTER).unwrap_or(0),
                    length: le64(e, EX_DATA_LENGTH).unwrap_or(0),
                    checksum: le32(e, EX_UPCASE_CHECKSUM).unwrap_or(0),
                })
            }
            EX_LABEL => {
                let n = usize::from(byte(e, EX_LABEL_LENGTH).unwrap_or(0)).min(11);
                let units: Vec<u16> = (0..n)
                    .filter_map(|k| le16(e, EX_LABEL_CHARS + 2 * k))
                    .collect();
                let text = String::from_utf16_lossy(&units);
                listing.label = (!text.trim().is_empty()).then(|| text.trim().to_owned());
            }
            k if k & 0x7f == EX_FILE & 0x7f => match set(buf, i, count, offset, upcase) {
                Some((found, used)) => {
                    listing.entries.push(found);
                    i += used;
                    continue;
                }
                None => listing.broken_sets += 1,
            },
            _ => {}
        }
        i += 1;
    }
    listing
}

/// Read the entry set whose file entry is at index `i`. Returns the entry and the number
/// of directory entries it spans.
fn set(
    buf: &[u8],
    i: usize,
    count: usize,
    offset: &dyn Fn(usize) -> Option<u64>,
    upcase: &Upcase,
) -> Option<(Entry, usize)> {
    let file = buf.get(i * DIR_ENTRY..(i + 1) * DIR_ENTRY)?;
    let deleted = byte(file, EX_TYPE)? & EX_IN_USE == 0;
    let secondary = usize::from(byte(file, EX_SECONDARY_COUNT)?);
    // Section 7.4: a stream extension and at least one name, at most 17 secondaries.
    if !(2..=18).contains(&secondary) || i + secondary >= count {
        return None;
    }
    let raw = buf.get(i * DIR_ENTRY..(i + 1 + secondary) * DIR_ENTRY)?;
    let stream = raw.get(DIR_ENTRY..2 * DIR_ENTRY)?;
    let in_use = |t: u8| t & EX_IN_USE != 0;
    let stream_type = byte(stream, EX_TYPE)?;
    if stream_type & 0x7f != EX_STREAM & 0x7f || in_use(stream_type) == deleted {
        return None;
    }
    let name_len = usize::from(byte(stream, EX_NAME_LENGTH)?);
    let name_entries = name_len.div_ceil(EX_NAME_PER_ENTRY);
    if name_len == 0 || name_entries + 1 > secondary {
        return None;
    }
    let mut units = Vec::with_capacity(name_len);
    for k in 0..name_entries {
        let e = raw.get((2 + k) * DIR_ENTRY..(3 + k) * DIR_ENTRY)?;
        let t = byte(e, EX_TYPE)?;
        if t & 0x7f != EX_NAME & 0x7f || in_use(t) == deleted {
            return None;
        }
        for c in 0..EX_NAME_PER_ENTRY {
            if units.len() < name_len {
                units.push(le16(e, EX_NAME_CHARS + 2 * c)?);
            }
        }
    }
    // Restore the InUse bits that deletion cleared, then compare the set checksum.
    let mut restored = raw.to_vec();
    if deleted {
        for k in 0..=secondary {
            if let Some(t) = restored.get_mut(k * DIR_ENTRY) {
                *t |= EX_IN_USE;
            }
        }
    }
    let checksum_ok = le16(file, EX_SET_CHECKSUM)? == set_checksum(&restored);
    let hash_ok = upcase.name_hash(&units) == le16(stream, EX_NAME_HASH)?;
    let flags = byte(stream, EX_FLAGS)?;
    let size = le64(stream, EX_DATA_LENGTH)?;
    let valid = le64(stream, EX_VALID_LENGTH)?.min(size);
    let first_cluster = le32(stream, EX_FIRST_CLUSTER)?;
    let (crtime, _) = timestamp(
        le32(file, EX_CREATED)?,
        byte(file, EX_CREATED_10MS)?,
        byte(file, EX_CREATED_UTC)?,
    );
    let (mtime, utc) = timestamp(
        le32(file, EX_MODIFIED)?,
        byte(file, EX_MODIFIED_10MS)?,
        byte(file, EX_MODIFIED_UTC)?,
    );
    let (atime, _) = timestamp(le32(file, EX_ACCESSED)?, 0, byte(file, EX_ACCESSED_UTC)?);
    let name = String::from_utf16_lossy(&units);
    let note = format!(
        "{} exFAT entry set: set checksum {}, name hash {}{}",
        if deleted { "deleted" } else { "live" },
        if checksum_ok { "matches" } else { "differs" },
        if hash_ok { "matches" } else { "differs" },
        if upcase.known() {
            ""
        } else {
            " (up-case table unreadable; ASCII rule used)"
        }
    );
    Some((
        Entry {
            at: offset(i * DIR_ENTRY),
            name: component(name.as_bytes()),
            name_whole: checksum_ok && hash_ok,
            name_note: note,
            deleted,
            directory: le16(file, EX_ATTRIBUTES)? & 0x10 != 0,
            first_cluster,
            size,
            valid,
            no_fat_chain: flags & EX_NO_FAT_CHAIN != 0,
            atime,
            mtime,
            crtime,
            utc,
        },
        1 + secondary,
    ))
}
