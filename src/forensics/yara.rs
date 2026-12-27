//! Pure-Rust YARA-lite rule parser and bounded-memory streaming matcher.
//!
//! Zero external crates and zero GPL source. Supports a practical subset of YARA syntax:
//! - Optional `//` line and `/* ... */` block comments
//! - `rule <Name> [: <tag> ...] { [meta: ...] [strings: ...] condition: ... }`
//! - `meta:` key/value pairs (`"string"`, integer, `true`, `false`)
//! - `strings:` literal patterns (`"..."` with `nocase`, `ascii`, `wide`) and hex patterns
//!   with full-byte (`??`) or nibble (`4?`, `?A`) wildcards (`{ 4D 5A ?? 00 }`)
//! - `condition:` boolean expressions using `and`, `or`, `not`, parentheses, `$id`,
//!   `true`, `false`, and quantifiers (`all`/`any`/`none`/`<N>`) over `them`, `($prefix*)`,
//!   or explicit lists `($a, $b, ...)`

use crate::error::{Error, Result};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::{Path, PathBuf},
};

/// Maximum single compiled pattern byte length (1 MiB) to bound streaming overlap memory.
const MAX_PATTERN_BYTES: usize = 1024 * 1024;
/// Maximum rule file size accepted (16 MiB).
const MAX_RULE_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Metadata describing one loaded YARA-lite rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct YaraRuleMeta {
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub meta: BTreeMap<String, String>,
}

/// One matched rule reported by [`RuleSet::scan_bytes`] or streaming evaluation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct YaraMatch {
    pub rule: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub meta: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matched_strings: Vec<String>,
}

#[derive(Clone, Debug)]
enum CompiledPattern {
    /// Raw ASCII/byte sequence (with optional ASCII case folding).
    Bytes { data: Vec<u8>, nocase: bool },
    /// UTF-16LE encoded sequence (with optional case folding on ASCII/Unicode chars).
    Wide { data: Vec<u8>, nocase: bool },
    /// Masked hex sequence: `(mask, expected)` where `byte & mask == expected`.
    Hex { bytes: Vec<(u8, u8)> },
}

impl CompiledPattern {
    fn len(&self) -> usize {
        match self {
            Self::Bytes { data, .. } | Self::Wide { data, .. } => data.len(),
            Self::Hex { bytes } => bytes.len(),
        }
    }

    fn matches_at(&self, haystack: &[u8]) -> bool {
        match self {
            Self::Bytes {
                data,
                nocase: false,
            }
            | Self::Wide {
                data,
                nocase: false,
            } => haystack.len() >= data.len() && &haystack[..data.len()] == data.as_slice(),
            Self::Bytes { data, nocase: true } => {
                haystack.len() >= data.len()
                    && haystack[..data.len()]
                        .iter()
                        .zip(data.iter())
                        .all(|(h, n)| h.to_ascii_lowercase() == *n)
            }
            Self::Wide { data, nocase: true } => {
                if haystack.len() < data.len() || !data.len().is_multiple_of(2) {
                    return false;
                }
                let pairs = data.len() / 2;
                for i in 0..pairs {
                    let h_lo = haystack[i * 2];
                    let h_hi = haystack[i * 2 + 1];
                    let n_lo = data[i * 2];
                    let n_hi = data[i * 2 + 1];
                    if n_hi == 0 && n_lo.is_ascii() {
                        if h_hi != 0 || h_lo.to_ascii_lowercase() != n_lo {
                            return false;
                        }
                    } else if h_lo != n_lo || h_hi != n_hi {
                        return false;
                    }
                }
                true
            }
            Self::Hex { bytes } => {
                haystack.len() >= bytes.len()
                    && haystack[..bytes.len()]
                        .iter()
                        .zip(bytes.iter())
                        .all(|(b, (mask, val))| (b & mask) == *val)
            }
        }
    }

    fn contains_in(&self, haystack: &[u8]) -> bool {
        let len = self.len();
        if len == 0 {
            return true;
        }
        if haystack.len() < len {
            return false;
        }
        let limit = haystack.len() - len;
        let mut i = 0;
        while i <= limit {
            if self.matches_at(&haystack[i..i + len]) {
                return true;
            }
            i += 1;
        }
        false
    }
}

#[derive(Clone, Debug)]
struct StringDecl {
    id: String,
    patterns: Vec<CompiledPattern>,
}

#[derive(Clone, Debug)]
enum Quantifier {
    All,
    Any,
    None,
    Count(usize),
}

#[derive(Clone, Debug)]
enum StringSet {
    Them,
    Indices(Vec<usize>),
}

#[derive(Clone, Debug)]
enum CondExpr {
    Bool(bool),
    StringRef(usize),
    Not(Box<CondExpr>),
    And(Box<CondExpr>, Box<CondExpr>),
    Or(Box<CondExpr>, Box<CondExpr>),
    Of {
        quantifier: Quantifier,
        set: StringSet,
    },
}

impl CondExpr {
    fn eval(&self, matched: &[bool]) -> bool {
        match self {
            Self::Bool(b) => *b,
            Self::StringRef(idx) => matched.get(*idx).copied().unwrap_or(false),
            Self::Not(inner) => !inner.eval(matched),
            Self::And(a, b) => a.eval(matched) && b.eval(matched),
            Self::Or(a, b) => a.eval(matched) || b.eval(matched),
            Self::Of { quantifier, set } => {
                let (total, hits) = match set {
                    StringSet::Them => (matched.len(), matched.iter().filter(|&&m| m).count()),
                    StringSet::Indices(indices) => (
                        indices.len(),
                        indices
                            .iter()
                            .filter(|&&i| matched.get(i).copied().unwrap_or(false))
                            .count(),
                    ),
                };
                match quantifier {
                    Quantifier::All => total > 0 && hits == total,
                    Quantifier::Any => hits >= 1,
                    Quantifier::None => hits == 0,
                    Quantifier::Count(n) => hits >= *n,
                }
            }
        }
    }
}

#[derive(Clone, Debug)]
struct CompiledRule {
    meta: YaraRuleMeta,
    strings: Vec<StringDecl>,
    condition: CondExpr,
}

/// Compiled collection of YARA-lite rules.
#[derive(Clone, Debug, Default)]
pub struct RuleSet {
    rules: Vec<CompiledRule>,
    max_pat_len: usize,
}

impl RuleSet {
    /// Parse one or more YARA-lite rules from source text.
    pub fn parse(source: &str) -> Result<Self> {
        let mut set = Self::default();
        set.append_source(source, "<input>")?;
        Ok(set)
    }

    /// Load and compile rules from one or more file paths (in order).
    pub fn from_paths(paths: &[PathBuf]) -> Result<Self> {
        let mut set = Self::default();
        for path in paths {
            set.load_file(path)?;
        }
        Ok(set)
    }

    /// Load and append rules from a single file path.
    pub fn load_file(&mut self, path: &Path) -> Result<()> {
        let meta = fs::metadata(path).map_err(|e| {
            Error::Invalid(format!("cannot stat rules file {}: {e}", path.display()))
        })?;
        if meta.len() > MAX_RULE_FILE_BYTES {
            return Err(Error::Usage(format!(
                "rules file {} exceeds maximum allowed size ({} bytes)",
                path.display(),
                MAX_RULE_FILE_BYTES
            )));
        }
        let text = fs::read_to_string(path).map_err(|e| {
            Error::Invalid(format!("cannot read rules file {}: {e}", path.display()))
        })?;
        self.append_source(&text, &path.display().to_string())
    }

    fn append_source(&mut self, source: &str, label: &str) -> Result<()> {
        let mut parser = Parser::new(source, label);
        let parsed = parser.parse_rules()?;
        let mut seen: BTreeSet<String> = self.rules.iter().map(|r| r.meta.name.clone()).collect();
        for rule in parsed {
            if !seen.insert(rule.meta.name.clone()) {
                return Err(Error::Usage(format!(
                    "{label}: duplicate rule name {:?}",
                    rule.meta.name
                )));
            }
            for s in &rule.strings {
                for p in &s.patterns {
                    self.max_pat_len = self.max_pat_len.max(p.len());
                }
            }
            self.rules.push(rule);
        }
        Ok(())
    }

    /// Number of compiled rules.
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// True when no rules are loaded.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Metadata for every loaded rule (in declaration order).
    pub fn metadata(&self) -> Vec<YaraRuleMeta> {
        self.rules.iter().map(|r| r.meta.clone()).collect()
    }

    /// Create a bounded-memory streaming matcher over this rule set.
    pub fn matcher(&self) -> RuleSetMatcher<'_> {
        let state = self
            .rules
            .iter()
            .map(|r| vec![false; r.strings.len()])
            .collect();
        RuleSetMatcher {
            ruleset: self,
            state,
            tail: Vec::new(),
        }
    }

    /// Scan an in-memory byte slice and return detailed rule matches in declaration order.
    pub fn scan_bytes(&self, data: &[u8]) -> Vec<YaraMatch> {
        let mut m = self.matcher();
        m.update(data);
        m.finish()
    }

    /// Scan an in-memory byte slice and return only matched rule names in declaration order.
    pub fn match_names(&self, data: &[u8]) -> Vec<String> {
        self.scan_bytes(data).into_iter().map(|m| m.rule).collect()
    }
}

/// Bounded-memory streaming matcher implementing [`io::Write`].
pub struct RuleSetMatcher<'a> {
    ruleset: &'a RuleSet,
    state: Vec<Vec<bool>>,
    tail: Vec<u8>,
}

impl RuleSetMatcher<'_> {
    /// Feed the next contiguous chunk of bytes into all rules.
    pub fn update(&mut self, chunk: &[u8]) {
        if self.ruleset.rules.is_empty() || chunk.is_empty() {
            return;
        }
        let overlap = self.ruleset.max_pat_len.saturating_sub(1);
        let combined_storage;
        let hay: &[u8] = if self.tail.is_empty() {
            chunk
        } else {
            let mut buf = Vec::with_capacity(self.tail.len() + chunk.len());
            buf.extend_from_slice(&self.tail);
            buf.extend_from_slice(chunk);
            combined_storage = buf;
            &combined_storage
        };

        for (rule, matched) in self.ruleset.rules.iter().zip(self.state.iter_mut()) {
            for (decl, hit) in rule.strings.iter().zip(matched.iter_mut()) {
                if *hit {
                    continue;
                }
                if decl.patterns.iter().any(|p| p.contains_in(hay)) {
                    *hit = true;
                }
            }
        }

        if overlap == 0 {
            self.tail.clear();
        } else {
            let keep = overlap.min(hay.len());
            let new_tail = hay[hay.len() - keep..].to_vec();
            self.tail = new_tail;
        }
    }

    /// Finalize conditions and return all matched rules in declaration order.
    pub fn finish(self) -> Vec<YaraMatch> {
        let mut out = Vec::new();
        for (rule, matched) in self.ruleset.rules.iter().zip(self.state.iter()) {
            if rule.condition.eval(matched) {
                let matched_strings = rule
                    .strings
                    .iter()
                    .zip(matched.iter())
                    .filter(|&(_, &hit)| hit)
                    .map(|(decl, _)| decl.id.clone())
                    .collect();
                out.push(YaraMatch {
                    rule: rule.meta.name.clone(),
                    tags: rule.meta.tags.clone(),
                    meta: rule.meta.meta.clone(),
                    matched_strings,
                });
            }
        }
        out
    }

    /// Finalize conditions and return only matched rule names.
    pub fn finish_names(self) -> Vec<String> {
        self.finish().into_iter().map(|m| m.rule).collect()
    }
}

impl io::Write for RuleSetMatcher<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Parser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    label: &'a str,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str, label: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            label,
        }
    }

    fn err(&self, msg: impl Into<String>) -> Error {
        let prefix = &self.src[..self.pos.min(self.src.len())];
        let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
        let col = prefix
            .rfind('\n')
            .map_or(prefix.len(), |i| prefix.len() - i - 1)
            + 1;
        Error::Usage(format!("{}:{line}:{col}: {}", self.label, msg.into()))
    }

    fn skip_ws_and_comments(&mut self) -> Result<()> {
        loop {
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
                self.pos += 1;
            }
            if self.pos + 1 < self.bytes.len() && &self.bytes[self.pos..self.pos + 2] == b"//" {
                self.pos += 2;
                while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                    self.pos += 1;
                }
                continue;
            }
            if self.pos + 1 < self.bytes.len() && &self.bytes[self.pos..self.pos + 2] == b"/*" {
                self.pos += 2;
                let mut closed = false;
                while self.pos + 1 < self.bytes.len() {
                    if &self.bytes[self.pos..self.pos + 2] == b"*/" {
                        self.pos += 2;
                        closed = true;
                        break;
                    }
                    self.pos += 1;
                }
                if !closed {
                    return Err(self.err("unterminated block comment"));
                }
                continue;
            }
            break;
        }
        Ok(())
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn eat_byte(&mut self, expected: u8) -> bool {
        if self.peek() == Some(expected) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<()> {
        self.skip_ws_and_comments()?;
        if self.eat_byte(expected) {
            Ok(())
        } else {
            Err(self.err(format!("expected '{}'", expected as char)))
        }
    }

    fn parse_ident(&mut self) -> Result<String> {
        self.skip_ws_and_comments()?;
        let start = self.pos;
        if let Some(b) = self.peek()
            && (b.is_ascii_alphabetic() || b == b'_')
        {
            self.pos += 1;
        } else {
            return Err(self.err("expected identifier"));
        }
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        Ok(self.src[start..self.pos].to_owned())
    }

    fn parse_string_id(&mut self, allow_wildcard: bool) -> Result<String> {
        self.skip_ws_and_comments()?;
        if !self.eat_byte(b'$') {
            return Err(self.err("expected string identifier starting with '$'"));
        }
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        let mut id = format!("${}", &self.src[start..self.pos]);
        if allow_wildcard && self.eat_byte(b'*') {
            id.push('*');
        }
        if id == "$" {
            return Err(self.err("empty string identifier '$'"));
        }
        Ok(id)
    }

    fn parse_quoted_string(&mut self) -> Result<Vec<u8>> {
        self.skip_ws_and_comments()?;
        if !self.eat_byte(b'"') {
            return Err(self.err("expected quoted string literal"));
        }
        let mut out = Vec::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let Some(esc) = self.peek() else {
                        return Err(self.err("unterminated escape sequence"));
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'0' => out.push(0),
                        b'x' => {
                            let h1 = self.next_hex_digit()?;
                            let h2 = self.next_hex_digit()?;
                            out.push((h1 << 4) | h2);
                        }
                        other => {
                            return Err(self.err(format!(
                                "unsupported escape sequence '\\{}'",
                                other as char
                            )));
                        }
                    }
                }
                b'\n' | b'\r' => return Err(self.err("newline inside quoted string literal")),
                other => out.push(other),
            }
            if out.len() > MAX_PATTERN_BYTES {
                return Err(self.err(format!(
                    "string literal exceeds maximum pattern size ({MAX_PATTERN_BYTES} bytes)"
                )));
            }
        }
        Err(self.err("unterminated string literal"))
    }

    fn next_hex_digit(&mut self) -> Result<u8> {
        let Some(b) = self.peek() else {
            return Err(self.err("unexpected EOF in hex sequence"));
        };
        self.pos += 1;
        hex_nibble(b).ok_or_else(|| self.err(format!("invalid hex digit '{}'", b as char)))
    }

    fn parse_hex_pattern(&mut self) -> Result<CompiledPattern> {
        self.expect_byte(b'{')?;
        let mut bytes = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.eat_byte(b'}') {
                break;
            }
            let Some(c1) = self.peek() else {
                return Err(self.err("unterminated hex pattern '}'"));
            };
            self.pos += 1;
            let Some(c2) = self.peek() else {
                return Err(self.err("incomplete hex byte in pattern"));
            };
            if c2.is_ascii_whitespace() || c2 == b'}' {
                return Err(self.err("odd number of hex digits in pattern"));
            }
            self.pos += 1;
            let (mask_hi, val_hi) = parse_nibble_wildcard(c1).ok_or_else(|| {
                self.err(format!("invalid hex token '{}{}'", c1 as char, c2 as char))
            })?;
            let (mask_lo, val_lo) = parse_nibble_wildcard(c2).ok_or_else(|| {
                self.err(format!("invalid hex token '{}{}'", c1 as char, c2 as char))
            })?;
            bytes.push(((mask_hi << 4) | mask_lo, (val_hi << 4) | val_lo));
            if bytes.len() > MAX_PATTERN_BYTES {
                return Err(self.err(format!(
                    "hex pattern exceeds maximum size ({MAX_PATTERN_BYTES} bytes)"
                )));
            }
        }
        if bytes.is_empty() {
            return Err(self.err("empty hex pattern"));
        }
        Ok(CompiledPattern::Hex { bytes })
    }

    fn peek_keyword(&mut self, kw: &str) -> Result<bool> {
        self.skip_ws_and_comments()?;
        let rest = &self.src[self.pos..];
        if !rest.starts_with(kw) {
            return Ok(false);
        }
        let after = rest.as_bytes().get(kw.len()).copied();
        Ok(after.is_none_or(|b| !b.is_ascii_alphanumeric() && b != b'_'))
    }

    fn peek_section(&mut self) -> Result<Option<&'static str>> {
        self.skip_ws_and_comments()?;
        for kw in ["meta", "strings", "condition"] {
            let rest = &self.src[self.pos..];
            if let Some(after) = rest.strip_prefix(kw) {
                let mut probe = after;
                while let Some(ch) = probe.bytes().next() {
                    if ch.is_ascii_whitespace() {
                        probe = &probe[1..];
                    } else {
                        break;
                    }
                }
                if probe.starts_with(':') {
                    return Ok(Some(kw));
                }
            }
        }
        Ok(None)
    }

    fn parse_rules(&mut self) -> Result<Vec<CompiledRule>> {
        let mut rules = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.pos >= self.bytes.len() {
                break;
            }
            rules.push(self.parse_rule()?);
        }
        if rules.is_empty() {
            return Err(self.err("rules file contains no rules"));
        }
        Ok(rules)
    }

    fn parse_rule(&mut self) -> Result<CompiledRule> {
        let kw = self.parse_ident()?;
        if kw != "rule" {
            return Err(self.err(format!("expected 'rule', found '{kw}'")));
        }
        let name = self.parse_ident()?;
        let mut tags = Vec::new();
        self.skip_ws_and_comments()?;
        if self.eat_byte(b':') {
            loop {
                self.skip_ws_and_comments()?;
                if self.peek() == Some(b'{') {
                    break;
                }
                tags.push(self.parse_ident()?);
            }
        }
        self.expect_byte(b'{')?;

        let mut meta = BTreeMap::new();
        let mut strings: Vec<StringDecl> = Vec::new();
        let mut string_index: BTreeMap<String, usize> = BTreeMap::new();
        let mut condition: Option<CondExpr> = None;

        while let Some(sec) = self.peek_section()? {
            self.pos += sec.len();
            self.expect_byte(b':')?;
            match sec {
                "meta" => {
                    while self.peek_section()?.is_none() {
                        self.skip_ws_and_comments()?;
                        if self.peek() == Some(b'}') {
                            break;
                        }
                        let key = self.parse_ident()?;
                        self.expect_byte(b'=')?;
                        let val = self.parse_meta_value()?;
                        meta.insert(key, val);
                    }
                }
                "strings" => {
                    while self.peek_section()?.is_none() {
                        self.skip_ws_and_comments()?;
                        if self.peek() == Some(b'}') {
                            break;
                        }
                        let id = self.parse_string_id(false)?;
                        if string_index.contains_key(&id) {
                            return Err(self.err(format!("duplicate string identifier '{id}'")));
                        }
                        self.expect_byte(b'=')?;
                        let decl = self.parse_string_rhs(id.clone())?;
                        string_index.insert(id, strings.len());
                        strings.push(decl);
                    }
                }
                "condition" => {
                    if condition.is_some() {
                        return Err(self.err("duplicate 'condition:' section"));
                    }
                    let expr = self.parse_or(&strings, &string_index)?;
                    condition = Some(expr);
                }
                _ => unreachable!(),
            }
        }

        self.expect_byte(b'}')?;
        let condition = condition
            .ok_or_else(|| self.err(format!("rule '{name}' missing 'condition:' section")))?;

        Ok(CompiledRule {
            meta: YaraRuleMeta { name, tags, meta },
            strings,
            condition,
        })
    }

    fn parse_meta_value(&mut self) -> Result<String> {
        self.skip_ws_and_comments()?;
        match self.peek() {
            Some(b'"') => {
                let bytes = self.parse_quoted_string()?;
                Ok(String::from_utf8_lossy(&bytes).into_owned())
            }
            Some(b'-') | Some(b'0'..=b'9') => {
                let start = self.pos;
                if self.peek() == Some(b'-') {
                    self.pos += 1;
                }
                while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                    self.pos += 1;
                }
                let text = &self.src[start..self.pos];
                text.parse::<i64>()
                    .map(|n| n.to_string())
                    .map_err(|_| self.err(format!("invalid integer meta value '{text}'")))
            }
            _ => {
                let ident = self.parse_ident()?;
                if ident == "true" || ident == "false" {
                    Ok(ident)
                } else {
                    Err(self.err(format!("invalid meta value '{ident}'")))
                }
            }
        }
    }

    fn parse_string_rhs(&mut self, id: String) -> Result<StringDecl> {
        self.skip_ws_and_comments()?;
        if self.peek() == Some(b'{') {
            let pat = self.parse_hex_pattern()?;
            return Ok(StringDecl {
                id,
                patterns: vec![pat],
            });
        }
        let raw = self.parse_quoted_string()?;
        if raw.is_empty() {
            return Err(self.err(format!("string '{id}' must not be empty")));
        }
        let mut nocase = false;
        let mut ascii = false;
        let mut wide = false;
        loop {
            self.skip_ws_and_comments()?;
            if self.peek().is_none_or(|b| !b.is_ascii_alphabetic()) {
                break;
            }
            let saved = self.pos;
            let word = self.parse_ident()?;
            match word.as_str() {
                "nocase" => nocase = true,
                "ascii" => ascii = true,
                "wide" => wide = true,
                "condition" | "strings" | "meta" if self.peek_after_ws() == Some(b':') => {
                    self.pos = saved;
                    break;
                }
                other => {
                    return Err(self.err(format!(
                        "unsupported string modifier '{other}' for '{id}' (supported: nocase, ascii, wide)"
                    )));
                }
            }
        }
        if !ascii && !wide {
            ascii = true;
        }
        let mut patterns = Vec::new();
        if ascii {
            let data = if nocase {
                raw.iter().map(u8::to_ascii_lowercase).collect()
            } else {
                raw.clone()
            };
            patterns.push(CompiledPattern::Bytes { data, nocase });
        }
        if wide {
            let mut data = Vec::with_capacity(raw.len() * 2);
            if let Ok(text) = std::str::from_utf8(&raw) {
                for ch in text.chars() {
                    let target = if nocase && ch.is_ascii() {
                        ch.to_ascii_lowercase()
                    } else {
                        ch
                    };
                    let mut buf = [0u16; 2];
                    for unit in target.encode_utf16(&mut buf) {
                        data.extend_from_slice(&unit.to_le_bytes());
                    }
                }
            } else {
                for &b in &raw {
                    let lo = if nocase { b.to_ascii_lowercase() } else { b };
                    data.push(lo);
                    data.push(0);
                }
            }
            if data.len() > MAX_PATTERN_BYTES {
                return Err(self.err(format!(
                    "wide string '{id}' exceeds maximum pattern size ({MAX_PATTERN_BYTES} bytes)"
                )));
            }
            patterns.push(CompiledPattern::Wide { data, nocase });
        }
        Ok(StringDecl { id, patterns })
    }

    fn peek_after_ws(&self) -> Option<u8> {
        let mut p = self.pos;
        while p < self.bytes.len() && self.bytes[p].is_ascii_whitespace() {
            p += 1;
        }
        self.bytes.get(p).copied()
    }

    fn parse_or(
        &mut self,
        strings: &[StringDecl],
        index: &BTreeMap<String, usize>,
    ) -> Result<CondExpr> {
        let mut lhs = self.parse_and(strings, index)?;
        while self.peek_keyword("or")? {
            self.pos += 2;
            let rhs = self.parse_and(strings, index)?;
            lhs = CondExpr::Or(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_and(
        &mut self,
        strings: &[StringDecl],
        index: &BTreeMap<String, usize>,
    ) -> Result<CondExpr> {
        let mut lhs = self.parse_not(strings, index)?;
        while self.peek_keyword("and")? {
            self.pos += 3;
            let rhs = self.parse_not(strings, index)?;
            lhs = CondExpr::And(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_not(
        &mut self,
        strings: &[StringDecl],
        index: &BTreeMap<String, usize>,
    ) -> Result<CondExpr> {
        if self.peek_keyword("not")? {
            self.pos += 3;
            let inner = self.parse_not(strings, index)?;
            return Ok(CondExpr::Not(Box::new(inner)));
        }
        self.parse_primary(strings, index)
    }

    fn parse_primary(
        &mut self,
        strings: &[StringDecl],
        index: &BTreeMap<String, usize>,
    ) -> Result<CondExpr> {
        self.skip_ws_and_comments()?;
        if self.eat_byte(b'(') {
            let expr = self.parse_or(strings, index)?;
            self.expect_byte(b')')?;
            return Ok(expr);
        }
        if self.peek() == Some(b'$') {
            let id = self.parse_string_id(false)?;
            let idx = index
                .get(&id)
                .copied()
                .ok_or_else(|| self.err(format!("undefined string identifier '{id}'")))?;
            return Ok(CondExpr::StringRef(idx));
        }
        if self.peek().is_some_and(|b| b.is_ascii_digit()) {
            let start = self.pos;
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
            let num: usize = self.src[start..self.pos]
                .parse()
                .map_err(|_| self.err("invalid quantifier integer"))?;
            return self.parse_of_tail(Quantifier::Count(num), strings, index);
        }
        let ident = self.parse_ident()?;
        match ident.as_str() {
            "true" => Ok(CondExpr::Bool(true)),
            "false" => Ok(CondExpr::Bool(false)),
            "all" => self.parse_of_tail(Quantifier::All, strings, index),
            "any" => self.parse_of_tail(Quantifier::Any, strings, index),
            "none" => self.parse_of_tail(Quantifier::None, strings, index),
            other => Err(self.err(format!("unexpected token '{other}' in condition"))),
        }
    }

    fn parse_of_tail(
        &mut self,
        quantifier: Quantifier,
        strings: &[StringDecl],
        index: &BTreeMap<String, usize>,
    ) -> Result<CondExpr> {
        let of_kw = self.parse_ident()?;
        if of_kw != "of" {
            return Err(self.err(format!("expected 'of', found '{of_kw}'")));
        }
        self.skip_ws_and_comments()?;
        if self.peek() == Some(b'(') {
            self.pos += 1;
            let mut indices = Vec::new();
            loop {
                self.skip_ws_and_comments()?;
                let id = self.parse_string_id(true)?;
                if let Some(prefix) = id.strip_suffix('*') {
                    let mut matched_any = false;
                    for (idx, decl) in strings.iter().enumerate() {
                        if decl.id.starts_with(prefix) {
                            matched_any = true;
                            if !indices.contains(&idx) {
                                indices.push(idx);
                            }
                        }
                    }
                    if !matched_any {
                        return Err(self.err(format!("no strings match wildcard '{id}'")));
                    }
                } else {
                    let idx = index
                        .get(&id)
                        .copied()
                        .ok_or_else(|| self.err(format!("undefined string identifier '{id}'")))?;
                    if !indices.contains(&idx) {
                        indices.push(idx);
                    }
                }
                self.skip_ws_and_comments()?;
                if self.eat_byte(b',') {
                    continue;
                }
                self.expect_byte(b')')?;
                break;
            }
            return Ok(CondExpr::Of {
                quantifier,
                set: StringSet::Indices(indices),
            });
        }
        let target = self.parse_ident()?;
        if target != "them" {
            return Err(self.err(format!(
                "expected 'them' or '($...)' after 'of', found '{target}'"
            )));
        }
        if strings.is_empty() {
            return Err(self.err("'of them' used in rule with no strings"));
        }
        Ok(CondExpr::Of {
            quantifier,
            set: StringSet::Them,
        })
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_nibble_wildcard(b: u8) -> Option<(u8, u8)> {
    if b == b'?' {
        Some((0x0, 0x0))
    } else {
        hex_nibble(b).map(|v| (0xF, v))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_matches_ascii_nocase_wide_hex_and_quantifiers() {
        let rules = RuleSet::parse(
            r#"
            // Sample detection rule
            rule DemoRule : marker test {
                meta:
                    description = "Combined test rule"
                    severity = "high"
                    score = 9
                    enabled = true
                strings:
                    $a = "SecretNeedle" nocase ascii
                    $w = "WideFlag" wide nocase
                    $h = { 4D 5A ?? 00 4? }
                    $k1 = "alpha"
                    $k2 = "beta"
                    $k3 = "gamma"
                condition:
                    $a and $w and $h and 2 of ($k*) and not false
            }
            "#,
        )
        .unwrap();

        let mut payload = Vec::new();
        payload.extend_from_slice(b"prefix secretneedle mid ");
        for ch in "wIdEfLaG".encode_utf16() {
            payload.extend_from_slice(&ch.to_le_bytes());
        }
        payload.extend_from_slice(&[0x4d, 0x5a, 0x99, 0x00, 0x47]);
        payload.extend_from_slice(b" alpha gamma");

        let hits = rules.scan_bytes(&payload);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule, "DemoRule");
        assert_eq!(hits[0].tags, vec!["marker", "test"]);
        assert_eq!(
            hits[0].meta.get("description").map(String::as_str),
            Some("Combined test rule")
        );
        assert!(hits[0].matched_strings.contains(&"$a".to_owned()));
        assert!(hits[0].matched_strings.contains(&"$w".to_owned()));
        assert!(hits[0].matched_strings.contains(&"$h".to_owned()));

        // Chunk-boundary streaming yields identical result.
        let mut matcher = rules.matcher();
        for chunk in payload.chunks(3) {
            matcher.update(chunk);
        }
        assert_eq!(matcher.finish_names(), vec!["DemoRule"]);

        // Missing one required term fails the condition.
        let missing = b"secretneedle alpha beta";
        assert!(rules.match_names(missing).is_empty());
    }

    #[test]
    fn supports_all_any_none_and_rejects_bad_syntax() {
        let rules = RuleSet::parse(
            r#"
            rule AllRule {
                strings:
                    $x = "one"
                    $y = "two"
                condition:
                    all of them
            }
            rule AnyRule {
                strings:
                    $x = "one"
                    $y = "zzz"
                condition:
                    any of them
            }
            rule NoneRule {
                strings:
                    $bad = "forbidden"
                condition:
                    none of them
            }
            "#,
        )
        .unwrap();
        assert_eq!(
            rules.match_names(b"one and two"),
            vec!["AllRule", "AnyRule", "NoneRule"]
        );
        assert_eq!(rules.match_names(b"one forbidden"), vec!["AnyRule"]);

        assert!(RuleSet::parse("rule Bad { condition: $missing }").is_err());
        assert!(RuleSet::parse("rule Bad { strings: $a = { 4D 5 } condition: $a }").is_err());
        assert!(RuleSet::parse("rule Bad { strings: $a = \"x\" badmod condition: $a }").is_err());
    }
}
