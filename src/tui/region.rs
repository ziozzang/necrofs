//! Regions of a disk as the target screen shows them. The parser in `crate::disk` finds them from
//! the disk's own bytes. This file only words, checks and arranges them.
use super::lang::Lang;
pub(super) use super::link::{FsKind, Origin, Region};

/// Wording for a filesystem kind, and whether it can be scanned.
pub(super) fn describe(fs: FsKind, l: Lang) -> (&'static str, bool) {
    let name = match fs {
        FsKind::Encrypted => l.t("encrypt"),
        FsKind::Unknown => l.t("unknown"),
        other => other.name(),
    };
    (name, fs.readable())
}

pub(super) fn origin(o: Origin, l: Lang) -> String {
    match o {
        Origin::Whole => l.t("whole").into(),
        Origin::Mbr(n) | Origin::Gpt(n) => n.to_string(),
        Origin::Found => l.t("found").into(),
    }
}

/// Unassigned space between regions, from 1 MiB up.
pub(super) fn gaps(rows: &[Region], size: u64) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let mut at = 0u64;
    let mut parts: Vec<_> = rows
        .iter()
        .filter(|r| r.origin != Origin::Whole || rows.len() == 1)
        .map(|r| (r.start, r.len))
        .collect();
    parts.sort_unstable();
    for (start, len) in parts.into_iter().chain([(size, 0)]) {
        if start > at && start - at >= 1 << 20 {
            out.push((at, start - at));
        }
        at = at.max(start.saturating_add(len));
    }
    out
}

#[cfg(test)]
#[allow(dead_code)]
#[path = "../../tests/common/disk.rs"]
pub(super) mod images;

#[cfg(test)]
mod tests {
    use super::*;
    const MIB: u64 = 1 << 20;

    #[test]
    fn unassigned_space_is_measured_between_regions() {
        let r = |start, len| Region {
            start: start * MIB,
            len: len * MIB,
            origin: Origin::Found,
            label: None,
            fs: FsKind::Unknown,
        };
        assert_eq!(
            gaps(&[r(1, 4), r(5, 2), r(10, 1)], 20 * MIB),
            [(0, MIB), (7 * MIB, 3 * MIB), (11 * MIB, 9 * MIB)]
        );
        assert_eq!(gaps(&[], 100), []);
    }
}
