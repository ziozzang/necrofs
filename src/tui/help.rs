//! Built-in help and the list of scan warnings.
use super::{app::Page, lang::Lang, text};

/// The whole page is one text, so a translation can order it as it needs.
pub(super) const TEXT: &str = "\
Steps
  1. Choose a target: open a disk or image on the left, then an ext range
     on the right.
  2. Scan (F2): quick reads the journal, full also searches free space.
  3. Look at files (F3) and mark them with the space bar.
  4. Recover (F5) into a new folder on a different disk.

The disk is read directly and read-only. It is never mounted.
Do not use or mount the source disk until recovery is finished.

Keys
  F1 ? help          F2 s scan         F3 v view contents
  F4 f filter        F5 x recover      F6 t timeline
  F7 / find name     F8 u clear marks  F9 m menu
  F10 q quit         c choose target   l tree/list
  o sort             w scan warnings   L Korean/English
  i forensic cols    g image / rescue  k check / R repair
  U unlock encrypted   D diff images     A OS artifacts
  O quick find file    B boot check      h disk health
  M sector map         E edit metadata
  Tab other panel    Enter open        Backspace parent folder
  Space, Insert mark    + - mark, unmark by pattern    * invert
  n N next, previous match    r reread folders and disks
  p partition editor (on target screen, writes to disk only)

Without function keys, press Esc and then a digit. Esc 5 = F5, Esc 0 = F10

States
  verif  deletion record, disk blocks and file format all pass
  part   some ranges were reused or not found
  unver  not enough evidence for the original content
  zeros  every byte reads as zero, possibly discarded by an SSD

Verified does not mean compared with a hash from before the deletion.
Compare with one if you have it.

In the viewer
  Tab text/hex    d next damaged range    Home End first, last
  ! before a line marks damage. 0 marks ranges filled with zeros.";

pub(super) fn page(l: Lang) -> Page {
    Page {
        title: l.t("Help").into(),
        lines: l.t(TEXT).lines().map(str::to_owned).collect(),
        top: 0,
    }
}

/// Each warning with the glossary's explanation of its code.
pub(super) fn warnings(all: &[String], l: Lang) -> Vec<String> {
    if all.is_empty() {
        return vec![l.t("No warnings.").into()];
    }
    let mut lines = Vec::new();
    let mut explained = std::collections::BTreeSet::new();
    for w in all {
        lines.push(text::show(w.as_bytes()));
        let code = w.split_whitespace().next().unwrap_or("");
        if explained.insert(code)
            && let Some(meaning) = crate::agent::explanation(code)
        {
            lines.extend(
                text::wrap(meaning, 64)
                    .into_iter()
                    .map(|t| format!("    {t}")),
            );
        }
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn help_fits_a_standard_screen() {
        for l in Lang::all() {
            for line in page(l).lines {
                assert!(text::width(&line) <= 74, "{line}");
            }
        }
    }
}
