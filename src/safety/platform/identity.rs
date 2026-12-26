//! Decide whether the disk in front of us is the disk an earlier run worked on.
//!
//! Device names are useless for this: they change when a disk is plugged in again.
//! Serial numbers help, but some USB enclosures report none, or the same made-up one
//! for every disk. So the judgment also uses the size, the sector size and a hash of
//! what the disk holds at its start and in the chosen filesystem's superblock. When the
//! evidence does not settle it, the answer is `Unsure` and a person has to confirm.
use crate::{error::Result, safety::reader::BlockReader};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// What is remembered about a disk between runs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DiskIdentity {
    pub model: Option<String>,
    pub serial: Option<String>,
    pub size_bytes: u64,
    pub sector_size: u32,
    /// SHA-256 of the first megabyte and of the selected superblock, when it was read.
    pub content: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Sameness {
    /// Same size, same contents where sampled, and the same believable serial number.
    Same,
    /// Size, sector size or sampled contents differ.
    Different,
    /// Nothing contradicts it, but nothing proves it. Ask before continuing old work.
    Unsure,
}

/// A serial number that can tell two disks apart: present, not blank, not one repeated
/// character and not a well-known placeholder.
pub(crate) fn believable_serial(serial: Option<&str>) -> bool {
    let Some(serial) = serial.map(str::trim) else {
        return false;
    };
    let mut distinct: Vec<char> = serial.chars().collect();
    distinct.sort_unstable();
    distinct.dedup();
    serial.len() >= 4
        && distinct.len() >= 3
        && !["0123456789", "123456789", "0123456789ABCDEF", "DEFAULT"]
            .iter()
            .any(|placeholder| placeholder.starts_with(&serial.to_ascii_uppercase()))
}

/// Compare the remembered disk with the one present now.
pub(crate) fn same_disk(before: &DiskIdentity, now: &DiskIdentity) -> Sameness {
    if before.size_bytes != now.size_bytes || before.sector_size != now.sector_size {
        return Sameness::Different;
    }
    let contents_match = match (&before.content, &now.content) {
        (Some(a), Some(b)) if a != b => return Sameness::Different,
        (Some(_), Some(_)) => true,
        _ => false,
    };
    let serials_match = believable_serial(before.serial.as_deref())
        && believable_serial(now.serial.as_deref())
        && before.serial.as_deref().map(str::trim) == now.serial.as_deref().map(str::trim);
    if contents_match && serials_match {
        Sameness::Same
    } else {
        Sameness::Unsure
    }
}

/// What can be said about the source that is open now. Model and serial come from the
/// system's own listing, when it lists this device; an image file has neither.
pub(crate) fn describe(
    path: &std::path::Path,
    size_bytes: u64,
    sector_size: u32,
    content: Option<String>,
) -> DiskIdentity {
    let listed = super::devices(false)
        .ok()
        .and_then(|all| all.into_iter().find(|d| d.source == path));
    DiskIdentity {
        model: listed.as_ref().and_then(|d| d.model.clone()),
        serial: listed.as_ref().and_then(|d| d.serial.clone()),
        size_bytes,
        sector_size,
        content,
    }
}

/// Bytes hashed from the start of the disk.
const HEAD: u64 = 1 << 20;

/// Hash the first megabyte of the opened source and, when given, the 1024-byte
/// superblock of the filesystem that starts at `filesystem_start`. Reads at most
/// about one megabyte. Fails when those bytes cannot be read.
pub(crate) fn content(reader: &BlockReader, filesystem_start: Option<u64>) -> Result<String> {
    let mut hash = Sha256::new();
    let mut buffer = vec![0u8; reader.length.min(HEAD) as usize];
    reader.read_shared(0, &mut buffer)?;
    hash.update(&buffer);
    if let Some(at) = filesystem_start.and_then(|start| start.checked_add(1024))
        && at.checked_add(1024).is_some_and(|end| end <= reader.length)
    {
        let mut superblock = [0u8; 1024];
        reader.read_shared(at, &mut superblock)?;
        hash.update(superblock);
    }
    Ok(format!("{:x}", hash.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(serial: Option<&str>, size: u64, content: Option<&str>) -> DiskIdentity {
        DiskIdentity {
            model: Some("Disk".into()),
            serial: serial.map(Into::into),
            size_bytes: size,
            sector_size: 512,
            content: content.map(Into::into),
        }
    }

    #[test]
    fn only_matching_contents_with_a_believable_serial_count_as_the_same_disk() {
        let base = id(Some("WD-WX41A"), 1000, Some("aa"));
        assert_eq!(same_disk(&base, &base.clone()), Sameness::Same);
        // Renamed device, same everything else: the name is not part of the identity.
        assert_eq!(
            same_disk(&base, &id(Some(" WD-WX41A "), 1000, Some("aa"))),
            Sameness::Same
        );
        for different in [
            id(Some("WD-WX41A"), 1001, Some("aa")),
            id(Some("WD-WX41A"), 1000, Some("bb")),
            DiskIdentity {
                sector_size: 4096,
                ..base.clone()
            },
        ] {
            assert_eq!(same_disk(&base, &different), Sameness::Different);
        }
        for unsure in [
            id(None, 1000, Some("aa")),
            id(Some("OTHER-99"), 1000, Some("aa")),
            id(Some("WD-WX41A"), 1000, None),
        ] {
            assert_eq!(same_disk(&base, &unsure), Sameness::Unsure);
        }
        // An enclosure that gives every disk the same placeholder proves nothing.
        let fake = id(Some("0123456789"), 1000, Some("aa"));
        assert_eq!(same_disk(&fake, &fake.clone()), Sameness::Unsure);
    }

    #[test]
    fn placeholders_and_blanks_are_not_believable_serials() {
        for bad in [
            None,
            Some(""),
            Some("   "),
            Some("0000000000"),
            Some("123456789"),
            Some("AB"),
        ] {
            assert!(!believable_serial(bad), "{bad:?}");
        }
        for good in ["S3Z9NB0K", "WD-WX41A", "ZL2B9XYZ"] {
            assert!(believable_serial(Some(good)), "{good}");
        }
    }
}
