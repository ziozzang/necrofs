//! Decide whether source storage may be read, from facts any operating system can supply.
//! A platform lists every use of the storage that holds the source (`Use`). The decision,
//! its wording and the report are the same everywhere.
use crate::error::{Error, Result};
use serde::Serialize;

/// How an accepted source is attached to this system.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Access {
    /// Nothing that overlaps the selected bytes is in use. The normal case for recovery.
    Unmounted,
    /// Overlapping storage is mounted, and every such filesystem is itself read-only.
    ReadOnlyMount,
}

impl Access {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Unmounted => "unmounted",
            Self::ReadOnlyMount => "read_only_mount",
        }
    }
}

/// Whether a filesystem on the source's storage can write to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Writable {
    /// The filesystem itself is read-only (Linux: `ro` in the super options).
    No,
    /// The filesystem is read-write, whatever this particular view of it allows.
    Yes,
    /// The platform cannot tell. Treated like `Yes`.
    // macOS always learns the mode from the mount table, so it never builds this one.
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    Unknown,
}

/// One use of the storage that holds the source: a mounted volume, or a filesystem the
/// kernel has active without a visible mount.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Use {
    /// Where the user finds it: a mount point, drive letter or volume name.
    pub place: String,
    /// The platform's name for the device, for the message only.
    pub device: String,
    pub fs_type: String,
    pub writable: Writable,
    /// This view is read-only although the filesystem may not be (a read-only bind mount).
    pub view_read_only: bool,
    /// The mount was made without replaying the journal.
    pub journal_replay_disabled: bool,
    /// The use can touch the selected bytes. Platforms answer `true` unless they can prove
    /// that it cannot.
    pub overlaps_selection: bool,
    /// Commands the user can run to release it, already quoted. The tool never runs them.
    pub release: Vec<String>,
}

/// Accept unmounted storage and storage whose every overlapping filesystem is read-only.
/// Anything writable or undeterminable is refused (exit code 22) with where, why and what
/// the user can do. `undetermined` carries reasons the platform could not even list uses.
pub(crate) fn judge(uses: &[Use], undetermined: &[String]) -> Result<Access> {
    let mut reasons: Vec<String> = undetermined.to_vec();
    let mut actions = Vec::new();
    for u in uses.iter().filter(|u| u.overlaps_selection) {
        let place = format!("{} (device {}, {})", u.place, u.device, u.fs_type);
        match u.writable {
            Writable::No => continue,
            Writable::Yes if u.view_read_only => reasons.push(format!(
                "{place}: this mount point is a read-only view, but the filesystem itself is still read-write. Writes can reach it through another mount of the same filesystem."
            )),
            Writable::Yes => reasons.push(format!("{place}: the filesystem is mounted read-write.")),
            Writable::Unknown => reasons.push(format!(
                "{place}: the system has a filesystem active on it, but whether it is writable cannot be determined (for example a mount in a container or another mount namespace)."
            )),
        }
        actions.extend(u.release.iter().cloned());
    }
    if reasons.is_empty() {
        return Ok(if uses.iter().any(|u| u.overlaps_selection) {
            Access::ReadOnlyMount
        } else {
            Access::Unmounted
        });
    }
    actions.dedup();
    actions.push(
        "Safest: work on the unmounted disk, or copy it to an image and scan the copy.".into(),
    );
    Err(Error::Live(format!(
        "source storage is writable or its state cannot be determined. necrofs reads only storage that cannot change underneath it and never unmounts or remounts anything.\n  - {}\nWhat you can do:\n  * {}",
        reasons.join("\n  - "),
        actions.join("\n  * ")
    )))
}

/// Warnings about how an accepted source is attached.
pub(crate) fn warnings(uses: &[Use]) -> Vec<String> {
    let mut warnings = Vec::new();
    if uses.iter().any(|u| u.overlaps_selection) {
        warnings.push("READ_ONLY_MOUNT".to_string());
    }
    for u in uses.iter().filter(|u| !u.overlaps_selection) {
        warnings.push(format!(
            "SAME_DISK_IN_USE {} is in use on another part of this disk that does not overlap the selected bytes",
            u.place
        ));
    }
    warnings
}

/// The warning for output accepted on the source's own disk, outside the selected bytes.
pub(crate) fn same_disk_output(output: &std::path::Path) -> String {
    format!(
        "SAME_DISK_OUTPUT {} is on the same disk as the source, outside the selected bytes. A failing disk can lose both; prefer separate storage.",
        output.display()
    )
}

/// Every warning about an accepted source: how it is attached, plus advisories collected
/// while output paths were checked. Sorted, each once.
pub(crate) fn attached(uses: &[Use], advisories: &[String]) -> Vec<String> {
    let mut all = warnings(uses);
    all.extend(advisories.iter().cloned());
    all.sort();
    all.dedup();
    all
}

/// Describe the selected bytes and every use of the source's storage for a report.
/// `region` is the chosen byte range of the source, `None` for the whole source.
pub(crate) fn state(
    decision: &Result<Access>,
    region: Option<(u64, u64)>,
    uses: &[Use],
) -> serde_json::Value {
    serde_json::json!({
        "access": decision.as_ref().map_or("refused", |access| access.as_str()),
        "offset": region.map_or(0, |(start, _)| start),
        "length": region.map(|(_, len)| len),
        "uses": uses,
    })
}

/// What changed between two looks at the same source.
pub(crate) fn recheck(before: &[Use], now: &[Use], undetermined: &[String]) -> Result<()> {
    let changed = before != now;
    match judge(now, undetermined) {
        Err(Error::Live(detail)) if changed => Err(Error::Live(format!(
            "the source became writable or undeterminable while it was being read; the results were discarded.\n{detail}"
        ))),
        Err(e) => Err(e),
        Ok(_) if changed => Err(Error::Live(
            "the mount state of the source changed while it was being read; the results were discarded. A mount made meanwhile can replay the journal. Leave the source alone and run the command again."
                .into(),
        )),
        Ok(_) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn volume(writable: Writable, overlaps: bool) -> Use {
        Use {
            place: "E:".into(),
            device: "disk 2".into(),
            fs_type: "ntfs".into(),
            writable,
            view_read_only: false,
            journal_replay_disabled: false,
            overlaps_selection: overlaps,
            release: vec!["mountvol E: /p".into()],
        }
    }

    #[test]
    fn the_decision_needs_no_operating_system() {
        assert_eq!(judge(&[], &[]).unwrap(), Access::Unmounted);
        assert_eq!(
            judge(&[volume(Writable::No, true)], &[]).unwrap(),
            Access::ReadOnlyMount
        );
        assert_eq!(
            judge(&[volume(Writable::Yes, false)], &[]).unwrap(),
            Access::Unmounted
        );
        for state in [Writable::Yes, Writable::Unknown] {
            let error = judge(&[volume(state, true)], &[]).unwrap_err();
            assert_eq!(error.code(), 22);
            assert!(error.to_string().contains("E: (device disk 2, ntfs)"));
            assert!(error.to_string().contains("mountvol E: /p"));
        }
        let error = judge(&[], &["the volume list is unavailable".into()]).unwrap_err();
        assert_eq!(error.code(), 22);
        assert_eq!(warnings(&[volume(Writable::No, true)]), ["READ_ONLY_MOUNT"]);
        assert!(warnings(&[volume(Writable::Yes, false)])[0].starts_with("SAME_DISK_IN_USE E:"));
        let report = state(
            &judge(&[], &[]),
            Some((512, 1024)),
            &[volume(Writable::No, false)],
        );
        assert_eq!(report["access"], "unmounted");
        assert_eq!(
            (&report["offset"], &report["length"]),
            (&512.into(), &1024.into())
        );
        assert_eq!(report["uses"][0]["place"], "E:");
        assert_eq!(
            state(&judge(&[volume(Writable::Yes, true)], &[]), None, &[])["access"],
            "refused"
        );
        let notes = attached(
            &[volume(Writable::No, true)],
            &[
                same_disk_output("out".as_ref()),
                same_disk_output("out".as_ref()),
            ],
        );
        assert_eq!(notes.len(), 2);
        assert!(notes[1].starts_with("SAME_DISK_OUTPUT out"));
        let before = [volume(Writable::No, true)];
        assert!(recheck(&before, &before, &[]).is_ok());
        assert_eq!(recheck(&[], &before, &[]).unwrap_err().code(), 22);
        assert_eq!(
            recheck(&before, &[volume(Writable::Yes, true)], &[])
                .unwrap_err()
                .code(),
            22
        );
    }
}
