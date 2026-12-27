//! Shared path normalization and glob matching for `wipe` and targeted `--only` scans.

/// Exact glob matcher supporting `*` (non-`/`), `**` (any, with `**/` matching zero or more
/// directory segments), and `?` (single non-`/`). Runs in `O(p * t)` time and `O(t)` memory.
pub(crate) fn glob_match(pattern: &str, text: &str) -> bool {
    #[derive(Clone, Copy)]
    enum Tok {
        Lit(char),
        AnyNonSlash,
        Star,
        DoubleStar,
        DoubleStarSlash,
    }
    let raw: Vec<char> = pattern.chars().collect();
    let mut toks = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        match raw[i] {
            '*' => {
                let mut stars = 0usize;
                while i < raw.len() && raw[i] == '*' {
                    stars += 1;
                    i += 1;
                }
                if stars >= 2 {
                    if i < raw.len() && raw[i] == '/' {
                        toks.push(Tok::DoubleStarSlash);
                        i += 1;
                    } else {
                        toks.push(Tok::DoubleStar);
                    }
                } else {
                    toks.push(Tok::Star);
                }
            }
            '?' => {
                toks.push(Tok::AnyNonSlash);
                i += 1;
            }
            c => {
                toks.push(Tok::Lit(c));
                i += 1;
            }
        }
    }
    let t: Vec<char> = text.chars().collect();
    let mut dp = vec![false; t.len() + 1];
    dp[0] = true;
    for tok in toks {
        let mut next = vec![false; t.len() + 1];
        match tok {
            Tok::Lit(c) => {
                for j in 0..t.len() {
                    if dp[j] && t[j] == c {
                        next[j + 1] = true;
                    }
                }
            }
            Tok::AnyNonSlash => {
                for j in 0..t.len() {
                    if dp[j] && t[j] != '/' {
                        next[j + 1] = true;
                    }
                }
            }
            Tok::Star => {
                for j in 0..=t.len() {
                    if dp[j] {
                        next[j] = true;
                    }
                    if j > 0 && next[j - 1] && t[j - 1] != '/' {
                        next[j] = true;
                    }
                }
            }
            Tok::DoubleStar => {
                let mut seen = false;
                for j in 0..=t.len() {
                    seen |= dp[j];
                    next[j] = seen;
                }
            }
            Tok::DoubleStarSlash => {
                // Matches either empty (zero directory segments) or anything ending with '/'.
                let mut seen = false;
                for j in 0..=t.len() {
                    if dp[j] {
                        next[j] = true;
                        seen = true;
                    } else if seen && j > 0 && t[j - 1] == '/' {
                        next[j] = true;
                    }
                }
            }
        }
        dp = next;
    }
    dp[t.len()]
}

/// Normalize a path string to start with `/` and have no repeated trailing slash.
pub(crate) fn normalize_path(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return "/".into();
    }
    let trimmed = trimmed.strip_prefix("./").unwrap_or(trimmed);
    let with_slash = if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    };
    let collapsed = with_slash.trim_end_matches('/');
    if collapsed.is_empty() {
        "/".into()
    } else {
        collapsed.to_owned()
    }
}

/// Normalize Unicode text to NFC when non-ASCII so macOS NFD filenames match NFC patterns.
fn fold_nfc(text: &str) -> String {
    if text.is_ascii() {
        text.to_owned()
    } else {
        crate::fs_mac::compose_unicode_nfc(text)
    }
}

/// Match a candidate absolute path against user-supplied path or glob patterns.
///
/// Patterns without `/` match either the full root-level path or the basename component.
/// Patterns containing `/` match against the full normalized path.
/// Both pattern and path are normalized to Unicode NFC for Hangul/combining parity.
pub(crate) fn path_matches(patterns: &[String], path: &str, case_insensitive: bool) -> bool {
    if patterns.is_empty() {
        return false;
    }
    let norm = fold_nfc(&normalize_path(path));
    let base = norm.rsplit('/').next().unwrap_or(norm.as_str()).to_owned();
    let cmp_path = if case_insensitive {
        norm.to_ascii_lowercase()
    } else {
        norm
    };
    let cmp_base = if case_insensitive {
        base.to_ascii_lowercase()
    } else {
        base
    };
    for raw in patterns {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let nfc = fold_nfc(trimmed);
        let pat = if case_insensitive {
            nfc.to_ascii_lowercase()
        } else {
            nfc
        };
        if pat.contains('/') {
            let full_pat = normalize_path(&pat);
            if glob_match(&full_pat, &cmp_path) {
                return true;
            }
        } else if glob_match(&pat, &cmp_base)
            || glob_match(&format!("/{pat}"), &cmp_path)
            || glob_match(&pat, cmp_path.trim_start_matches('/'))
        {
            return true;
        }
    }
    false
}

/// Match a candidate path against `--only` patterns. Returns `true` when `only` is empty.
pub(crate) fn only_matches(only: &[String], path: &str, case_insensitive: bool) -> bool {
    if only.is_empty() {
        return true;
    }
    path_matches(only, path, case_insensitive)
}

/// True when `pattern` is an exact path (no `*` or `?` wildcards and has a path component).
pub(crate) fn is_exact_path(pattern: &str) -> bool {
    let trimmed = pattern.trim();
    !trimmed.is_empty() && !trimmed.contains(['*', '?']) && trimmed.contains('/')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_exact_basename_glob_and_nfc_nfd() {
        let p = |s: &str| vec![s.to_owned()];
        assert!(path_matches(
            &p("/work/report.pdf"),
            "/work/report.pdf",
            false
        ));
        assert!(path_matches(
            &p("work/report.pdf"),
            "/work/report.pdf",
            false
        ));
        assert!(path_matches(
            &p("./work/report.pdf"),
            "/work/report.pdf",
            false
        ));
        assert!(path_matches(&p("report.pdf"), "/work/report.pdf", false));
        assert!(path_matches(&p("*.docx"), "/a/b/thesis.docx", false));
        assert!(path_matches(&p("**/secret.*"), "/secret.txt", false));
        assert!(path_matches(&p("**/secret.*"), "/a/b/secret.pdf", false));
        assert!(path_matches(&p("Report.PDF"), "/work/report.pdf", true));
        assert!(!path_matches(&p("Report.PDF"), "/work/report.pdf", false));
        // Hangul NFD vs NFC parity.
        let nfd = "\u{1107}\u{1169}\u{1100}\u{1169}\u{1109}\u{1165}.txt";
        assert!(path_matches(
            &p("보고서.txt"),
            &format!("/docs/{nfd}"),
            false
        ));
        assert!(path_matches(&p(nfd), "/docs/보고서.txt", false));
        assert!(is_exact_path("/work/report.pdf"));
        assert!(is_exact_path("work/report.pdf"));
        assert!(!is_exact_path("report.pdf"));
        assert!(!is_exact_path("**/secret.*"));
    }
}
