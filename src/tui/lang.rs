//! Languages of the screen. The code holds English, and every other language is a table of
//! translations. To add one, write its table and list it in `LANGUAGES`. Only what a person reads
//! on the screen is translated: reports, catalogs, manifests and exit codes never are.
mod de;
mod es;
mod fr;
mod ja;
mod ko;
mod pt;
mod zh;

use crate::{fs_ext::history::Engine, safety::platform::console::Unicode};
use std::{collections::HashMap, sync::OnceLock};

struct Language {
    /// ISO 639 code, the first part of a tag such as ko-KR.
    code: &'static str,
    /// Its name in the language itself.
    name: &'static str,
    table: &'static [(&'static str, &'static str)],
    index: OnceLock<HashMap<&'static str, &'static str>>,
}

const fn language(
    code: &'static str,
    name: &'static str,
    table: &'static [(&'static str, &'static str)],
) -> Language {
    Language {
        code,
        name,
        table,
        index: OnceLock::new(),
    }
}

/// English comes first and is the answer whenever nothing else fits.
static LANGUAGES: [Language; 8] = [
    language("en", "English", &[]),
    language("ko", "한국어", ko::TABLE),
    language("zh", "简体中文", zh::TABLE),
    language("ja", "日本語", ja::TABLE),
    language("fr", "Français", fr::TABLE),
    language("de", "Deutsch", de::TABLE),
    language("pt", "Português", pt::TABLE),
    language("es", "Español", es::TABLE),
];

/// Values of --lang: follow the system, or one of the languages.
pub(crate) fn choices() -> Vec<&'static str> {
    std::iter::once("auto")
        .chain(LANGUAGES.iter().map(|l| l.code))
        .collect()
}

/// Position in `LANGUAGES`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Lang(usize);

/// The language a tag such as ko-KR or ko_KR.UTF-8 names, if it is translated. kok-IN is not Korean.
fn tagged(tag: &str) -> Option<Lang> {
    let code = tag.split(['-', '_', '.', '@']).next()?;
    LANGUAGES
        .iter()
        .position(|l| l.code.eq_ignore_ascii_case(code))
        .map(Lang)
}

/// What the environment and the system say about language and characters.
pub(super) struct Locale {
    pub lang: Lang,
    /// The terminal can show characters outside ASCII.
    pub unicode: bool,
}

/// Follow the system language. `preferred` lists the user's display languages where the system has
/// such a setting, and is empty on Linux.
///
/// LC_ALL and LC_MESSAGES win because only a person sets them. The display language comes before
/// LANG, which macOS terminals and some Windows shells fill in from the region instead.
/// LANGUAGE then refines any choice except the neutral C locale, as gettext does.
pub(super) fn locale(
    get: impl Fn(&str) -> Option<String>,
    preferred: &[String],
    unicode: Unicode,
) -> Locale {
    let first = |keys: &[&str]| {
        keys.iter()
            .find_map(|key| get(key).filter(|v| !v.is_empty()))
    };
    let neutral = |tag: &str| matches!(tag.split('.').next(), Some("C" | "POSIX"));
    let tag = first(&["LC_ALL", "LC_MESSAGES"])
        .or_else(|| preferred.first().cloned())
        .or_else(|| first(&["LANG"]))
        .filter(|tag| !neutral(tag));
    let wanted = tag.and_then(|tag| match first(&["LANGUAGE"]) {
        Some(list) => list.split(':').find_map(tagged),
        None => tagged(&tag),
    });
    let declared = first(&["LC_ALL", "LC_CTYPE", "LANG"]).map(|v| {
        let v = v.to_ascii_uppercase();
        v.contains("UTF-8") || v.contains("UTF8")
    });
    let unicode = match unicode {
        Unicode::Always => true,
        Unicode::UnlessDenied => declared.unwrap_or(true),
        Unicode::IfDeclared => declared.unwrap_or(false),
    };
    Locale {
        lang: wanted.filter(|_| unicode).unwrap_or(Lang::EN),
        unicode,
    }
}

impl Lang {
    pub(super) const EN: Self = Self(0);
    #[cfg(test)]
    pub(super) const KO: Self = Self(1);
    #[cfg(test)]
    pub(super) const ZH: Self = Self(2);
    #[cfg(test)]
    pub(super) const JA: Self = Self(3);
    #[cfg(test)]
    pub(super) const FR: Self = Self(4);
    #[cfg(test)]
    pub(super) const DE: Self = Self(5);
    #[cfg(test)]
    pub(super) const PT: Self = Self(6);
    #[cfg(test)]
    pub(super) const ES: Self = Self(7);

    #[cfg(test)]
    pub(super) fn all() -> impl Iterator<Item = Self> {
        (0..LANGUAGES.len()).map(Self)
    }

    /// Look up a registered language by code or locale tag (such as `fr`, `ES`, or `pt_BR.UTF-8`).
    /// Returns `None` for `"auto"` or any language without a registered table.
    pub(super) fn from_code(code: &str) -> Option<Self> {
        if code.eq_ignore_ascii_case("auto") {
            return None;
        }
        tagged(code)
    }

    /// A language named with --lang. None for auto.
    pub(super) fn chosen(code: &str) -> Option<Self> {
        Self::from_code(code)
    }

    pub(super) fn next(self) -> Self {
        Self((self.0 + 1) % LANGUAGES.len())
    }

    pub(super) fn name(self) -> &'static str {
        LANGUAGES[self.0].name
    }

    pub(super) fn code(self) -> &'static str {
        LANGUAGES[self.0].code
    }

    /// Translate a text of the screen, or return it unchanged when it has no translation.
    pub(super) fn t(self, english: &'static str) -> &'static str {
        let language = &LANGUAGES[self.0];
        if language.table.is_empty() {
            return english;
        }
        let index = language
            .index
            .get_or_init(|| language.table.iter().copied().collect());
        index.get(english).copied().unwrap_or(english)
    }

    /// Translate a short text whose English words also mean something else, such as the health
    /// badge "OK" beside the button "OK". The key names the place before a colon, and English
    /// shows what follows it.
    pub(super) fn tag(self, key: &'static str) -> &'static str {
        let english = key.split_once(':').map_or(key, |(_, shown)| shown);
        let language = &LANGUAGES[self.0];
        if language.table.is_empty() {
            return english;
        }
        let index = language
            .index
            .get_or_init(|| language.table.iter().copied().collect());
        index.get(key).copied().unwrap_or(english)
    }

    /// Column heading for file lifecycle kind (up to 4 cols: EN `Kind`, KO `구분`, ZH `类型`, JA `種別`, FR `Type`, DE `Art`, PT/ES `Tipo`).
    pub(super) fn file_kind_header(self) -> &'static str {
        match self.code() {
            "ko" => "구분",
            "zh" => "类型",
            "ja" => "種別",
            "fr" => "Type",
            "de" => "Art",
            "pt" | "es" => "Tipo",
            _ => "Kind",
        }
    }

    /// Up to four columns for file lifecycle kind in lists.
    pub(super) fn kind_short(self, kind: &str) -> &'static str {
        self.t(match kind {
            "LIVE" => "LIVE",
            "PREV_VERSION" => "PREV",
            _ => "DEL",
        })
    }

    /// Up to six columns for the list.
    pub(super) fn state(self, status: &str) -> &'static str {
        self.t(match status {
            "LIVE" => "ok",
            "VERIFIED" => "verif",
            "PARTIAL" => "part",
            "TRIMMED_SUSPECT" => "zeros",
            _ => "unver",
        })
    }

    pub(super) fn state_long(self, status: &str) -> &'static str {
        self.t(match status {
            "LIVE" => "live: intact file currently present on the disk",
            "VERIFIED" => "verified: deletion record, blocks and format all pass",
            "PARTIAL" => "partial: some ranges were reused or not found",
            "TRIMMED_SUSPECT" => "zeros: every byte reads as zero, possibly trimmed",
            _ => "unverified: not enough evidence for the original content",
        })
    }

    pub(super) fn engine(self, engine: Engine) -> &'static str {
        match engine {
            Engine::Journal => self.t("journal"),
            Engine::Orphan => self.t("orphan map"),
            Engine::Carve => self.t("free space contents"),
            Engine::Auxiliary => self.t("Git/Vim trace"),
            Engine::Directory => self.t("FAT/exFAT directory entry"),
            Engine::Snapshot => self.t("APFS snapshot"),
            Engine::Checkpoint => self.t("APFS checkpoint"),
            Engine::Mft => self.t("NTFS MFT record"),
            Engine::Live => self.t("live filesystem"),
        }
    }

    pub(super) fn phase(self, name: &str) -> &str {
        match name {
            "source_hash_bytes" => self.t("Hash the whole source"),
            "journal_blocks" => self.t("Read journal blocks"),
            "journal_transaction_headers" => self.t("Check transactions"),
            "metadata_groups" => self.t("Read filesystem layout"),
            "journal_candidates" => self.t("Check files from the journal"),
            "orphan_map_blocks" => self.t("Search for orphan maps"),
            "free_block_sweep" => self.t("Search free space"),
            "superblock_search" => self.t("Search the disk for ext"),
            "fat_directories" => self.t("Read folders"),
            "fat_candidates" => self.t("Check deleted files"),
            "hfs_catalog" => self.t("Read HFS+ catalog"),
            "hfs_journal" => self.t("Read HFS+ journal"),
            "hfs_candidates" => self.t("Check HFS+ journal candidates"),
            "apfs_volumes" => self.t("Read APFS volumes"),
            "apfs_checkpoints" => self.t("Scan APFS checkpoints"),
            "apfs_orphans" => self.t("Scan leftover APFS nodes"),
            "apfs_candidates" => self.t("Check APFS candidates"),
            "btrfs_trees" => self.t("Read Btrfs subvolumes"),
            "btrfs_orphans" => self.t("Scan orphan Btrfs leaves"),
            "btrfs_candidates" => self.t("Check Btrfs candidates"),
            "ntfs_mft" => self.t("Read MFT records"),
            "ntfs_candidates" => self.t("Check deleted MFT records"),
            "f2fs_candidates" => self.t("Check F2FS candidates"),
            "zfs_candidates" => self.t("Check ZFS candidates"),
            "iso_candidates" => self.t("Read ISO 9660 files"),
            "udf_candidates" => self.t("Read UDF files"),
            "squashfs_candidates" => self.t("Read SquashFS files"),
            "image_bytes" => self.t("Copy the source"),
            "rescue_priority" => self.t("Rescue priority ranges"),
            "rescue_copy" => self.t("Rescue fast copy"),
            "rescue_trim" => self.t("Rescue trim bad edges"),
            "rescue_scrape" => self.t("Rescue reverse scrape"),
            "rescue_retry" => self.t("Rescue retry bad sectors"),
            "dump_files" => self.t("Write recovered files"),
            "verify_files" => self.t("Read back and verify"),
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(pairs: &[(&str, &str)], preferred: &[&str], unicode: Unicode) -> (&'static str, bool) {
        let preferred: Vec<String> = preferred.iter().map(|s| (*s).to_owned()).collect();
        let get = |k: &str| pairs.iter().find(|p| p.0 == k).map(|p| p.1.to_owned());
        let l = locale(get, &preferred, unicode);
        (l.lang.code(), l.unicode)
    }

    #[test]
    fn linux_follows_the_locale_variables() {
        let linux = |pairs: &[(&str, &str)]| at(pairs, &[], Unicode::IfDeclared);
        for (pairs, expected) in [
            (&[("LANG", "ko_KR.UTF-8")][..], ("ko", true)),
            (&[("LANG", "ko.utf8")], ("ko", true)),
            (&[("LANG", "zh_CN.UTF-8")], ("zh", true)),
            (&[("LANG", "zh_SG.utf8")], ("zh", true)),
            (&[("LANG", "ja_JP.UTF-8")], ("ja", true)),
            (&[("LANG", "fr_FR.UTF-8")], ("fr", true)),
            (&[("LANG", "de_DE.UTF-8")], ("de", true)),
            (&[("LANG", "de_AT.utf8")], ("de", true)),
            (&[("LANG", "pt_BR.UTF-8")], ("pt", true)),
            (&[("LANG", "pt_PT.UTF-8")], ("pt", true)),
            (&[("LANG", "es_ES.UTF-8")], ("es", true)),
            (&[("LANG", "es_MX.UTF-8")], ("es", true)),
            (&[("LANG", "en_US.UTF-8")], ("en", true)),
            // Konkani shares the first two letters only.
            (&[("LANG", "kok_IN.UTF-8")], ("en", true)),
            // A language without a translation.
            (&[("LANG", "sv_SE.UTF-8")], ("en", true)),
            // Non-UTF-8 encodings cannot display translated text safely.
            (&[("LANG", "zh_CN.GBK")], ("en", false)),
            (&[("LANG", "ja_JP.EUC-JP")], ("en", false)),
            (
                &[("LC_ALL", "C.UTF-8"), ("LANG", "ko_KR.UTF-8")],
                ("en", true),
            ),
            (
                &[("LC_MESSAGES", "en_US.UTF-8"), ("LANG", "ko_KR.UTF-8")],
                ("en", true),
            ),
            (&[("LC_ALL", ""), ("LANG", "ko_KR.UTF-8")], ("ko", true)),
            (
                &[("LANG", "en_US.UTF-8"), ("LANGUAGE", "ko:en")],
                ("ko", true),
            ),
            (
                &[("LANG", "ko_KR.UTF-8"), ("LANGUAGE", "en_US:ko")],
                ("en", true),
            ),
            (
                &[("LANG", "ko_KR.UTF-8"), ("LANGUAGE", "fr:ko")],
                ("fr", true),
            ),
            (&[("LANG", "ko_KR.UTF-8"), ("LANGUAGE", "fr")], ("fr", true)),
            (
                &[("LANG", "ko_KR.UTF-8"), ("LANGUAGE", "it:ko")],
                ("ko", true),
            ),
            (&[("LANG", "ko_KR.UTF-8"), ("LANGUAGE", "it")], ("en", true)),
            // LANGUAGE has no say in the neutral locale.
            (&[("LANG", "C.UTF-8"), ("LANGUAGE", "ko")], ("en", true)),
            // Hangul cannot be printed here.
            (&[("LANG", "ko_KR.eucKR")], ("en", false)),
            // sudo may remove every variable.
            (&[], ("en", false)),
            (&[("LANGUAGE", "ko")], ("en", false)),
        ] {
            assert_eq!(linux(pairs), expected, "{pairs:?}");
        }
    }

    #[test]
    fn macos_and_windows_follow_the_display_language() {
        let mac = |pairs: &[(&str, &str)], preferred: &[&str]| {
            at(pairs, preferred, Unicode::UnlessDenied)
        };
        assert_eq!(mac(&[], &["ko-KR", "en-US"]), ("ko", true));
        assert_eq!(mac(&[], &["zh-CN", "en-US"]), ("zh", true));
        assert_eq!(mac(&[], &["ja-JP", "ko-KR"]), ("ja", true));
        // Only the first preference counts as the system language.
        assert_eq!(mac(&[], &["sv-SE", "ko-KR"]), ("en", true));
        // The terminal wrote LANG from the region Korea, but the system speaks English.
        assert_eq!(mac(&[("LANG", "ko_KR.UTF-8")], &["en-KR"]), ("en", true));
        assert_eq!(mac(&[("LANG", "en_US.UTF-8")], &["ko-KR"]), ("ko", true));
        assert_eq!(mac(&[("LC_ALL", "en_US.UTF-8")], &["ko-KR"]), ("en", true));
        assert_eq!(mac(&[("LC_CTYPE", "UTF-8")], &["ko-KR"]), ("ko", true));
        // The setting could not be read, as may happen with sudo.
        assert_eq!(mac(&[], &[]), ("en", true));
        assert_eq!(mac(&[("LANG", "ko_KR.UTF-8")], &[]), ("ko", true));

        let windows = |preferred: &[&str]| at(&[], preferred, Unicode::Always);
        assert_eq!(windows(&["ko-KR"]), ("ko", true));
        assert_eq!(windows(&["zh-CN"]), ("zh", true));
        assert_eq!(windows(&["ja-JP"]), ("ja", true));
        assert_eq!(windows(&["kok-IN"]), ("en", true));
        assert_eq!(windows(&["en-US", "ko-KR"]), ("en", true));
        assert_eq!(windows(&["fr-FR"]), ("fr", true));
        assert_eq!(windows(&["de-DE"]), ("de", true));
        assert_eq!(windows(&["pt-BR"]), ("pt", true));
        assert_eq!(windows(&["es-ES"]), ("es", true));
        assert_eq!(windows(&[]), ("en", true));
    }

    #[test]
    fn a_language_can_be_named_and_an_absent_translation_is_english() {
        assert_eq!(
            choices(),
            ["auto", "en", "ko", "zh", "ja", "fr", "de", "pt", "es"]
        );
        assert_eq!(Lang::chosen("ko"), Some(Lang::KO));
        assert_eq!(Lang::chosen("zh"), Some(Lang::ZH));
        assert_eq!(Lang::chosen("ja"), Some(Lang::JA));
        assert_eq!(Lang::from_code("fr"), Some(Lang::FR));
        assert_eq!(Lang::from_code("DE"), Some(Lang::DE));
        assert_eq!(Lang::from_code("pt_BR.UTF-8"), Some(Lang::PT));
        assert_eq!(Lang::from_code("es-ES"), Some(Lang::ES));
        assert_eq!(Lang::from_code("en"), Some(Lang::EN));
        assert_eq!(Lang::from_code("zz"), None);
        assert_eq!(Lang::chosen("auto"), None);
        assert_eq!(
            Lang::KO.t("a text nobody translated"),
            "a text nobody translated"
        );
        assert_eq!(Lang::KO.t("Find"), "찾기");
        assert_eq!(Lang::ZH.t("Find"), "查找");
        assert_eq!(Lang::JA.t("Find"), "検索");
        assert_eq!(Lang::FR.t("Help"), "Aide");
        assert_eq!(Lang::DE.t("Help"), "Hilfe");
        assert_eq!(Lang::PT.t("Help"), "Ajuda");
        assert_eq!(Lang::ES.t("Help"), "Ayuda");
        assert_eq!(Lang::EN.t("Find"), "Find");
    }

    /// The string literal at the start of `s`, with its escapes undone.
    fn literal(s: &str) -> Option<String> {
        let mut out = String::new();
        let mut chars = s.trim_start().strip_prefix('"')?.chars();
        loop {
            match chars.next()? {
                '"' => return Some(out),
                '\\' => out.push(chars.next()?),
                c => out.push(c),
            }
        }
    }

    #[test]
    fn every_text_of_the_screen_is_translated_and_no_row_is_left_over() {
        let code = [
            include_str!("app.rs"),
            include_str!("engine.rs"),
            include_str!("mod.rs"),
            include_str!("lang.rs"),
            include_str!("link.rs"),
            include_str!("preview.rs"),
            include_str!("region.rs"),
            include_str!("trace.rs"),
            include_str!("view.rs"),
            include_str!("help.rs"),
            include_str!("model.rs"),
            include_str!("meta_ui.rs"),
            include_str!("part_ui.rs"),
            include_str!("map_ui.rs"),
            include_str!("tools.rs"),
        ]
        .map(|file| {
            file.split("#[cfg(test)]\nmod tests {")
                .next()
                .unwrap_or(file)
        });
        let mut used = std::collections::BTreeSet::from([crate::tui::help::TEXT.to_owned()]);
        for file in code {
            for call in [".t(", ".say(", "field(", ".tag("] {
                used.extend(file.split(call).skip(1).filter_map(literal));
            }
        }
        use crate::tui::app::{Action, KEYS, MENUS};
        used.extend(KEYS.iter().map(|k| k.1.to_owned()));
        for (title, entries) in MENUS {
            used.insert(title.to_owned());
            // The language entry shows the name of the next language instead.
            used.extend(
                entries
                    .iter()
                    .filter(|e| e.0 != Action::Language)
                    .map(|e| e.1.to_owned()),
            );
        }
        for status in ["LIVE", "VERIFIED", "PARTIAL", "TRIMMED_SUSPECT", ""] {
            used.insert(Lang::EN.state(status).to_owned());
            used.insert(Lang::EN.state_long(status).to_owned());
        }
        for kind in ["LIVE", "DELETED", "PREV_VERSION"] {
            used.insert(Lang::EN.kind_short(kind).to_owned());
        }
        for language in LANGUAGES.iter().skip(1) {
            let table: std::collections::BTreeSet<_> =
                language.table.iter().map(|r| r.0.to_owned()).collect();
            assert_eq!(table.len(), language.table.len(), "a text is listed twice");
            let missing: Vec<_> = used.difference(&table).collect();
            let unused: Vec<_> = table.difference(&used).collect();
            assert!(
                missing.is_empty() && unused.is_empty(),
                "{}: missing {missing:#?}, unused {unused:#?}",
                language.code
            );
        }
        // Check column width budgets across every language, including English.
        use crate::tui::text;
        for l in Lang::all() {
            assert!(
                text::width(l.file_kind_header()) <= 4,
                "{}: file_kind_header {}",
                l.code(),
                l.file_kind_header()
            );
            for kind in ["LIVE", "DELETED", "PREV_VERSION"] {
                let s = l.kind_short(kind);
                assert!(text::width(s) <= 4, "{}: kind_short {s}", l.code());
            }
            for status in ["LIVE", "VERIFIED", "PARTIAL", "TRIMMED_SUSPECT", ""] {
                let s = l.state(status);
                assert!(text::width(s) <= 6, "{}: state {s}", l.code());
            }
            for badge in ["health:OK", "health:WARN", "health:CRIT"] {
                let s = l.tag(badge);
                assert!(text::width(s) <= 4, "{}: {badge} -> {s}", l.code());
            }
            let banner = format!("! {} (g)", l.t("Make an image before scanning"));
            assert!(
                text::width(&banner) <= 36,
                "{}: banner too wide ({}): {banner}",
                l.code(),
                text::width(&banner)
            );
            for (i, &(_, label)) in KEYS.iter().enumerate() {
                let limit = if i == 9 { 5 } else { 6 };
                let s = l.t(label);
                assert!(
                    text::width(s) <= limit,
                    "{}: F{} key {label} -> {s} ({} > {limit})",
                    l.code(),
                    i + 1,
                    text::width(s)
                );
            }
            for line in l.t(crate::tui::help::TEXT).lines() {
                assert!(
                    text::width(line) <= 74,
                    "{}: help line too wide ({}): {line}",
                    l.code(),
                    text::width(line)
                );
            }
        }
    }
}
