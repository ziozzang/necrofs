//! FAT12/16/32 directory entries with VFAT long names (fatgen103 sections 6 and 7).
use super::{byte, layout::*, le16, le32};

/// One short entry and the long name in front of it, live or deleted.
pub(crate) struct Entry {
    /// Byte offset of the short entry within the selected range, when known.
    pub at: Option<u64>,
    /// Escaped path component (see `component`).
    pub name: String,
    /// The name is complete: a live short name, or a long name whose checksum matched.
    pub name_whole: bool,
    /// How the name was read, for the name evidence.
    pub name_note: String,
    pub deleted: bool,
    pub directory: bool,
    pub first_cluster: u32,
    pub size: u64,
    pub atime: Option<i64>,
    /// Last write time as stored (local time of the writer, zone unknown), as if it were UTC.
    pub mtime: Option<i64>,
    pub crtime: Option<i64>,
}

/// What a directory held besides files.
#[derive(Default)]
pub(crate) struct Listing {
    pub entries: Vec<Entry>,
    pub label: Option<String>,
    /// Long-name entries that matched no short entry.
    pub orphan_long_names: usize,
    /// The first two entries are "." and "..", as in every FAT subdirectory.
    pub has_dots: bool,
}

/// Escape one name for a catalog path: printable ASCII stays, every other byte of the
/// UTF-8 or OEM bytes becomes %XX, as Ext names are written. "/" and "%" are escaped too.
pub(super) fn component(bytes: &[u8]) -> String {
    let mut out = String::new();
    for &b in bytes {
        if (0x20..0x7f).contains(&b) && b != b'%' && b != b'/' {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    if out.is_empty() || out == "." || out == ".." {
        // A name that cannot stand as a path component keeps a visible stand-in.
        out = out.replace('.', "%2E");
        if out.is_empty() {
            out.push_str("%00");
        }
    }
    out
}

/// fatgen103 section 7: the checksum of an 11-byte short name kept in each long entry.
pub(crate) fn short_checksum(name: &[u8; 11]) -> u8 {
    name.iter()
        .fold(0u8, |sum, &b| sum.rotate_right(1).wrapping_add(b))
}

/// "BASE.EXT" bytes from the 11 stored bytes, with spaces removed.
fn short_name(raw: &[u8; 11]) -> Vec<u8> {
    let base = raw.get(..8).unwrap_or_default();
    let ext = raw.get(8..).unwrap_or_default();
    let trim = |s: &[u8]| -> Vec<u8> {
        let end = s.iter().rposition(|&c| c != b' ').map_or(0, |p| p + 1);
        s.get(..end).unwrap_or_default().to_vec()
    };
    let mut out = trim(base);
    let ext = trim(ext);
    if !ext.is_empty() {
        out.push(b'.');
        out.extend(ext);
    }
    out
}

/// fatgen103 section 6: date bits 15-9 year since 1980, 8-5 month, 4-0 day; time bits
/// 15-11 hours, 10-5 minutes, 4-0 two-second units. Returns seconds as if the local time
/// were UTC, or None for an impossible date.
pub(super) fn dos_time(date: u16, time: u16) -> Option<i64> {
    let year = 1980 + i32::from(date >> 9);
    let month = u32::from((date >> 5) & 0x0f);
    let day = u32::from(date & 0x1f);
    let hour = u32::from(time >> 11);
    let minute = u32::from((time >> 5) & 0x3f);
    let second = u32::from(time & 0x1f) * 2;
    let d = chrono::NaiveDate::from_ymd_opt(year, month, day)?;
    let t = chrono::NaiveTime::from_hms_opt(hour, minute, second)?;
    Some(d.and_time(t).and_utc().timestamp())
}

struct Long {
    order: u8,
    checksum: u8,
    units: [u16; 13],
}

fn long_units(e: &[u8]) -> Option<[u16; 13]> {
    let mut units = [0u16; 13];
    let spots = (0..5)
        .map(|i| LFN_NAME1 + 2 * i)
        .chain((0..6).map(|i| LFN_NAME2 + 2 * i))
        .chain((0..2).map(|i| LFN_NAME3 + 2 * i));
    for (slot, at) in units.iter_mut().zip(spots) {
        *slot = le16(e, at)?;
    }
    Some(units)
}

/// Join long entries (stored last part first) into a name, checking the terminator and
/// padding rules of section 7. Returns None when the parts do not form one name.
fn join_long(parts: &[Long]) -> Option<Vec<u16>> {
    let mut name = Vec::new();
    let mut ended = false;
    for part in parts.iter().rev() {
        for &u in &part.units {
            if ended {
                if u != 0xffff && u != 0 {
                    return None;
                }
            } else if u == 0 {
                ended = true;
            } else {
                name.push(u);
            }
        }
    }
    // Every part but the last must be full; the last one holds the rest.
    (!name.is_empty() && name.len() <= 255 && name.len().div_ceil(13) == parts.len())
        .then_some(name)
}

/// fatgen103 section 6: characters a short name may begin with.
fn legal_first(c: u8) -> bool {
    c.is_ascii_uppercase()
        || c.is_ascii_digit()
        || c >= 0x80 && c != DIR_DELETED
        || b"$%'-_@~`!(){}^#&".contains(&c)
}

fn utf8(units: &[u16]) -> Vec<u8> {
    String::from_utf16_lossy(units).into_bytes()
}

/// Parse a directory held in `buf`. `offset` maps an index into `buf` to its byte
/// offset in the selected range. Stops at the end marker (first name byte 0).
pub(crate) fn parse(buf: &[u8], offset: &dyn Fn(usize) -> Option<u64>) -> Listing {
    let mut listing = Listing::default();
    let mut longs: Vec<Long> = Vec::new();
    for (index, e) in buf.as_chunks::<DIR_ENTRY>().0.iter().enumerate() {
        let Some(first) = byte(e, DIR_NAME) else {
            break;
        };
        let attr = byte(e, DIR_ATTR).unwrap_or(0);
        if first == 0 {
            break;
        }
        if index == 0 {
            listing.has_dots = e.get(..11) == Some(b".          ") && attr & ATTR_DIRECTORY != 0;
        }
        if attr & ATTR_LONG_NAME_MASK == ATTR_LONG_NAME {
            // A long entry with a type or cluster field set belongs to no name (section 7).
            match (byte(e, LFN_TYPE), le16(e, LFN_CLUSTER), long_units(e)) {
                (Some(0), Some(0), Some(units)) => longs.push(Long {
                    order: first,
                    checksum: byte(e, LFN_CHECKSUM).unwrap_or(0),
                    units,
                }),
                _ => {
                    listing.orphan_long_names += usize::from(!longs.is_empty());
                    longs.clear();
                }
            }
            continue;
        }
        let parts = std::mem::take(&mut longs);
        let Some(raw) = e.get(..11).and_then(|r| <[u8; 11]>::try_from(r).ok()) else {
            continue;
        };
        if attr & ATTR_VOLUME_ID != 0 {
            if first != DIR_DELETED && listing.label.is_none() {
                let text = String::from_utf8_lossy(&short_name(&raw)).replace('.', "");
                listing.label = (!text.trim().is_empty()).then(|| text.trim().to_owned());
            }
            listing.orphan_long_names += usize::from(!parts.is_empty());
            continue;
        }
        if raw.starts_with(b".") && (raw == *b".          " || raw == *b"..         ") {
            continue;
        }
        let deleted = first == DIR_DELETED;
        let mut stored = raw;
        if first == DIR_KANJI_E5 {
            stored[0] = DIR_DELETED;
        }
        let chk = parts.first().map(|p| p.checksum);
        let same_checksum = parts.iter().all(|p| Some(p.checksum) == chk);
        let mut name_whole = !deleted;
        let mut note = String::new();
        let mut name = None;
        if !parts.is_empty() && same_checksum {
            let joined = join_long(&parts);
            if deleted {
                // The first short-name byte is lost, and the checksum is a one-to-one
                // function of it: exactly one value always matches. That value is
                // evidence only when it is a legal first character, and the name counts
                // as whole only when it is also the one the long name begins with.
                let found = chk.and_then(|chk| {
                    (0u8..=0xff).find(|&c| {
                        let mut probe = raw;
                        probe[0] = c;
                        short_checksum(&probe) == chk
                    })
                });
                if let (Some(units), Some(c)) = (joined, found.filter(|&c| legal_first(c))) {
                    stored[0] = c;
                    let expected = units
                        .iter()
                        .filter_map(|&u| char::from_u32(u32::from(u)))
                        .find(|ch| !matches!(ch, ' ' | '.'))
                        .filter(char::is_ascii)
                        .map(|ch| ch.to_ascii_uppercase());
                    name_whole = expected.is_some_and(|e| {
                        e as u32 == u32::from(c) || (!e.is_ascii_alphanumeric() && c == b'_')
                    });
                    name = Some(utf8(&units));
                    note = format!(
                        "deleted long-name entries ({} parts) whose checksum fits the short name {}{}",
                        parts.len(),
                        component(&short_name(&stored)),
                        if name_whole {
                            ""
                        } else {
                            "; its first character does not follow from the long name, so the pairing is a guess"
                        }
                    );
                } else {
                    listing.orphan_long_names += 1;
                }
            } else {
                // A live name: the order numbers must count down from the last-part flag.
                let n = parts.len();
                let orders_ok = parts.iter().enumerate().all(|(i, p)| {
                    let want = (n - i) as u8 | if i == 0 { LFN_LAST } else { 0 };
                    p.order == want
                });
                match joined {
                    Some(units) if orders_ok && chk == Some(short_checksum(&stored)) => {
                        name = Some(utf8(&units));
                        note = "long-name entries with matching checksum".into();
                    }
                    _ => listing.orphan_long_names += 1,
                }
            }
        } else if !parts.is_empty() {
            listing.orphan_long_names += 1;
        }
        let name = match name {
            Some(n) => n,
            None => {
                let mut short = short_name(&stored);
                if deleted && let Some(c) = short.first_mut() {
                    // The first character is gone; "_" stands for it.
                    *c = b'_';
                    note = "deleted short name; its first character is lost and shown as _".into();
                } else {
                    note = "short name".into();
                }
                short
            }
        };
        let cluster_hi = u32::from(le16(e, DIR_CLUSTER_HI).unwrap_or(0));
        let cluster_lo = u32::from(le16(e, DIR_CLUSTER_LO).unwrap_or(0));
        let date = le16(e, DIR_WRITE_DATE).unwrap_or(0);
        let time = le16(e, DIR_WRITE_TIME).unwrap_or(0);
        let access_date = le16(e, DIR_ACCESS_DATE).unwrap_or(0);
        let create_date = le16(e, DIR_CREATE_DATE).unwrap_or(0);
        let create_time = le16(e, DIR_CREATE_TIME).unwrap_or(0);
        listing.entries.push(Entry {
            at: offset(index * DIR_ENTRY),
            name: component(&name),
            name_whole,
            name_note: note,
            deleted,
            directory: attr & ATTR_DIRECTORY != 0,
            first_cluster: (cluster_hi << 16) | cluster_lo,
            size: u64::from(le32(e, DIR_SIZE).unwrap_or(0)),
            atime: dos_time(access_date, 0),
            mtime: dos_time(date, time),
            crtime: dos_time(create_date, create_time),
        });
    }
    listing
}
