//! Native pre-saturation 2-stage BM25F ranking, punctuation-safe code lexing,
//! Ronin corpus-frequency identifier splitting, PR/issue boilerplate stripping,
//! deterministic query-class routing, and zero-drift float64 accumulation (`W1.1`).
//!
//! Strictly synchronous and zero-tokio.

use std::collections::{BTreeMap, BTreeSet};

use pano_core::{FileId, NodeId};
use pano_storage::FileBm25Stats;

/// Drop tokens longer than 64 bytes (`RemoveLong(64)`) to ignore base64 and minified blobs.
pub const MAX_TOKEN_LEN: usize = 64;

/// Default BM25F term-frequency saturation parameter `k1`.
pub const DEFAULT_BM25F_K1: f64 = 1.2;

/// Coarse file classification matching `file_bm25_stats.file_kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum FileKind {
    Code = 0,
    Test = 1,
    Other = 2,
    Config = 3,
    Doc = 4,
    Generated = 5,
}

impl FileKind {
    /// Decode from `file_bm25_stats.file_kind` (`0..=5`).
    #[must_use]
    pub const fn from_u8(raw: u8) -> Self {
        match raw {
            0 => Self::Code,
            1 => Self::Test,
            2 => Self::Other,
            3 => Self::Config,
            4 => Self::Doc,
            5 => Self::Generated,
            _ => Self::Other,
        }
    }

    /// Deterministic ranking multiplier per file kind.
    ///
    /// Ordering: `Code (1.00) > Test (0.85) > Other (0.60) > Config (0.35) > Doc (0.30) > Generated (0.15)`.
    #[must_use]
    pub const fn multiplier(self) -> f64 {
        match self {
            Self::Code => 1.00,
            Self::Test => 0.85,
            Self::Other => 0.60,
            Self::Config => 0.35,
            Self::Doc => 0.30,
            Self::Generated => 0.15,
        }
    }

    /// Deterministic path-based fallback when `file_bm25_stats` is absent (e.g., legacy v18 DB).
    #[must_use]
    pub fn from_path(rel_path: &str, is_test: bool, is_generated: bool) -> Self {
        let lower = rel_path.to_ascii_lowercase();
        let base = lower.rsplit('/').next().unwrap_or(&lower);
        let segs: Vec<&str> = lower.split('/').collect();

        if is_generated
            || base.ends_with(".pb.go")
            || base.ends_with(".min.js")
            || base.ends_with(".min.css")
            || base.contains(".generated.")
            || base.contains("_generated.")
            || base.ends_with(".lock")
            || base == "package-lock.json"
            || base == "pnpm-lock.yaml"
            || segs
                .iter()
                .any(|&s| matches!(s, "vendor" | "node_modules" | "dist" | "build" | "generated"))
        {
            return Self::Generated;
        }

        if is_test
            || base.ends_with("_test.go")
            || base.ends_with("_test.rs")
            || base.ends_with("_test.py")
            || base.starts_with("test_")
            || base.contains(".test.")
            || base.contains(".spec.")
            || segs
                .iter()
                .any(|&s| matches!(s, "test" | "tests" | "__tests__" | "spec" | "specs"))
        {
            return Self::Test;
        }

        if base.ends_with(".md")
            || base.ends_with(".mdx")
            || base.ends_with(".rst")
            || base.ends_with(".txt")
            || base.ends_with(".adoc")
            || base.starts_with("readme")
            || base.starts_with("changelog")
            || base.starts_with("license")
            || segs
                .iter()
                .any(|&s| matches!(s, "doc" | "docs" | "docs_src" | "documentation"))
        {
            return Self::Doc;
        }

        if base.ends_with(".toml")
            || base.ends_with(".yaml")
            || base.ends_with(".yml")
            || base.ends_with(".json")
            || base.ends_with(".ini")
            || base.ends_with(".cfg")
            || base.ends_with(".conf")
            || base.ends_with(".xml")
            || base.ends_with(".properties")
            || base.starts_with(".env")
            || base == "dockerfile"
            || base.starts_with("dockerfile.")
            || base == "makefile"
            || base == ".gitignore"
        {
            return Self::Config;
        }

        if let Some((_, ext)) = base.rsplit_once('.')
            && matches!(
                ext,
                "rs" | "go"
                    | "py"
                    | "pyi"
                    | "ts"
                    | "tsx"
                    | "mts"
                    | "cts"
                    | "js"
                    | "jsx"
                    | "mjs"
                    | "cjs"
                    | "java"
                    | "kt"
                    | "kts"
                    | "c"
                    | "h"
                    | "cc"
                    | "cpp"
                    | "cxx"
                    | "hpp"
                    | "hh"
                    | "cs"
                    | "rb"
                    | "php"
                    | "swift"
                    | "scala"
                    | "ex"
                    | "exs"
                    | "erl"
                    | "hrl"
                    | "lua"
                    | "luau"
                    | "zig"
                    | "hs"
                    | "ml"
                    | "mli"
                    | "sh"
                    | "bash"
                    | "zsh"
                    | "tla"
                    | "spock"
                    | "lean"
                    | "sql"
                    | "graphql"
                    | "gql"
                    | "proto"
                    | "svelte"
                    | "vue"
                    | "dart"
                    | "r"
                    | "pas"
                    | "ets"
            )
        {
            return Self::Code;
        }

        Self::Other
    }
}

/// Deterministic query class used to route BM25F field weights.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QueryClass {
    StackTrace,
    ProgramEntity,
    NaturalLanguage,
}

/// Pre-saturation BM25F field weights and length-normalization parameters (`b`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Bm25fParams {
    pub k1: f64,
    pub w_path: f64,
    pub b_path: f64,
    pub w_symbol: f64,
    pub b_symbol: f64,
    pub w_sigdoc: f64,
    pub b_sigdoc: f64,
    pub w_content: f64,
    pub b_content: f64,
    /// Relative weight factor for split sub-token fields (always kept strictly separate from exact fields).
    pub split_field_scale: f64,
    /// Bonus multiplier when adjacent/compound exact query tokens match verbatim.
    pub phrase_bonus: f64,
}

impl Bm25fParams {
    /// Base pre-saturation BM25F defaults (`k1 = 1.2`).
    #[must_use]
    pub const fn base() -> Self {
        Self {
            k1: DEFAULT_BM25F_K1,
            w_path: 3.0,
            b_path: 0.40,
            w_symbol: 2.5,
            b_symbol: 0.50,
            w_sigdoc: 1.5,
            b_sigdoc: 0.60,
            w_content: 1.0,
            b_content: 0.75,
            split_field_scale: 0.65,
            phrase_bonus: 0.0,
        }
    }

    /// Route parameters for a classified [`QueryClass`].
    #[must_use]
    pub const fn for_class(class: QueryClass) -> Self {
        let mut p = Self::base();
        match class {
            QueryClass::StackTrace => {
                p.w_path = 4.2;
                p.w_symbol = 3.5;
                p.phrase_bonus = 0.25;
            }
            QueryClass::ProgramEntity => {
                p.w_symbol = 4.0;
                p.w_path = 3.2;
                p.phrase_bonus = 0.35;
            }
            QueryClass::NaturalLanguage => {
                p.w_sigdoc = 2.2;
                p.w_symbol = 2.6;
                p.w_content = 1.2;
                p.phrase_bonus = 0.10;
            }
        }
        p
    }
}

/// Returns true when optional doc-comment-only light suffix stemming is enabled (`PANO_DOC_STEM=1`).
#[must_use]
pub fn doc_stem_enabled() -> bool {
    std::env::var("PANO_DOC_STEM")
        .ok()
        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes" | "YES"))
}

/// Optional light suffix stemmer applied ONLY to prose words (`>= 5` chars) in `sigdoc`.
///
/// Never apply this to code symbols or file paths.
#[must_use]
pub fn doc_light_stem(word: &str) -> String {
    let lower = word.to_ascii_lowercase();
    if lower.len() < 5 || !lower.bytes().all(|b| b.is_ascii_alphabetic()) {
        return lower;
    }
    if let Some(base) = lower.strip_suffix("tion")
        && base.len() >= 4
    {
        return base.to_string();
    }
    if let Some(base) = lower.strip_suffix("ing")
        && base.len() >= 3
    {
        return base.to_string();
    }
    if let Some(base) = lower.strip_suffix("ed")
        && base.len() >= 3
    {
        return base.to_string();
    }
    if let Some(base) = lower.strip_suffix("es")
        && base.len() >= 4
        && (base.ends_with("ch")
            || base.ends_with("sh")
            || base.ends_with('x')
            || base.ends_with('z')
            || base.ends_with("ss"))
    {
        return base.to_string();
    }
    if let Some(base) = lower.strip_suffix('s')
        && base.len() >= 4
        && !(lower.ends_with("ss") || lower.ends_with("us") || lower.ends_with("is"))
    {
        return base.to_string();
    }
    lower
}

/// Strip common PR and issue template headings, labels, and boilerplate checklists
/// before tokenizing long natural-language queries (`>= 6` words or multi-line).
#[must_use]
pub fn strip_pr_issue_boilerplate(query: &str) -> String {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let word_count = trimmed.split_whitespace().count();
    if !trimmed.contains('\n') && word_count < 6 {
        return trimmed.to_string();
    }

    const TEMPLATE_HEADINGS: &[&str] = &[
        "description",
        "summary",
        "steps to reproduce",
        "how to reproduce",
        "reproduction",
        "reproduction steps",
        "expected behavior",
        "expected behaviour",
        "actual behavior",
        "actual behaviour",
        "current behavior",
        "current behaviour",
        "environment",
        "system information",
        "additional context",
        "context",
        "motivation",
        "screenshots",
        "checklist",
        "related issues",
        "proposed solution",
        "test plan",
    ];
    const CHECKLIST_NOISE: &[&str] = &[
        "i have searched",
        "existing issues",
        "code of conduct",
        "contributing guidelines",
        "latest version",
        "i agree to",
    ];

    let mut kept_lines: Vec<String> = Vec::new();
    for raw_line in trimmed.lines() {
        let mut line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        // Strip markdown heading markers (`#`, `##`, `###`).
        let is_heading = line.starts_with('#');
        if is_heading {
            line = line.trim_start_matches('#').trim();
            let heading_norm = line.trim_end_matches(':').trim().to_ascii_lowercase();
            if TEMPLATE_HEADINGS.contains(&heading_norm.as_str()) {
                continue;
            }
        }

        // Strip markdown checklist bullets (`- [x]`, `- [ ]`, `* [x]`, `* [ ]`).
        let had_checkbox = line.starts_with("- [x]")
            || line.starts_with("- [X]")
            || line.starts_with("- [ ]")
            || line.starts_with("* [x]")
            || line.starts_with("* [X]")
            || line.starts_with("* [ ]");
        if had_checkbox {
            line = line[5..].trim();
            let lower = line.to_ascii_lowercase();
            if line.is_empty() || CHECKLIST_NOISE.iter().any(|n| lower.contains(n)) {
                continue;
            }
        }

        // Strip inline template label prefixes (`Expected Behavior: ...`, `Environment: ...`)
        // while preserving any substantive content after the colon.
        let lower_line = line.to_ascii_lowercase();
        let mut stripped_inline = false;
        for &heading in TEMPLATE_HEADINGS {
            if lower_line == heading || lower_line == format!("{heading}:") {
                stripped_inline = true;
                line = "";
                break;
            }
            let prefix_colon = format!("{heading}:");
            if lower_line.starts_with(&prefix_colon) {
                line = line[prefix_colon.len()..].trim();
                stripped_inline = true;
                break;
            }
        }
        if stripped_inline && line.is_empty() {
            continue;
        }

        if !line.is_empty() {
            kept_lines.push(line.to_string());
        }
    }

    // Also strip single-line inline boilerplate markers (`## Description ... ## Steps to Reproduce ...`).
    let joined = if kept_lines.is_empty() {
        trimmed.to_string()
    } else {
        kept_lines.join(" ")
    };

    if !trimmed.contains('\n') {
        let mut out = joined;
        for marker in [
            "### Steps to Reproduce",
            "## Steps to Reproduce",
            "## Description",
            "## Summary",
            "Expected Behavior:",
            "Actual Behavior:",
            "Environment:",
            "- [x]",
            "- [X]",
            "- [ ]",
        ] {
            out = replace_ascii_case_insensitive(&out, marker, " ");
        }
        let collapsed: Vec<&str> = out.split_whitespace().collect();
        if collapsed.is_empty() {
            return trimmed.to_string();
        }
        return collapsed.join(" ");
    }

    let collapsed: Vec<&str> = joined.split_whitespace().collect();
    if collapsed.is_empty() {
        trimmed.to_string()
    } else {
        collapsed.join(" ")
    }
}

fn replace_ascii_case_insensitive(haystack: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() {
        return haystack.to_string();
    }
    let h_low = haystack.to_ascii_lowercase();
    let n_low = needle.to_ascii_lowercase();
    let mut out = String::with_capacity(haystack.len());
    let mut pos = 0usize;
    while let Some(rel) = h_low[pos..].find(&n_low) {
        let idx = pos + rel;
        out.push_str(&haystack[pos..idx]);
        out.push_str(replacement);
        pos = idx + needle.len();
    }
    out.push_str(&haystack[pos..]);
    out
}

/// Punctuation-safe code lexer with `RemoveLong(64)`.
///
/// Preserves exact code punctuation tokens (`::`, `->`, `.`, `/`, `_`, `$`, `@`, `C++`,
/// `/v1/users/{id}`, `@app.get`, `foo::bar->baz`) without losing compound symbol tokens,
/// while dropping tokens longer than [`MAX_TOKEN_LEN`] (64 bytes).
#[must_use]
pub fn lex_code_tokens(input: &str) -> Vec<String> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace()
            || matches!(
                b,
                b'(' | b')' | b'[' | b']' | b',' | b';' | b'"' | b'\'' | b'`' | b'?' | b'!'
                    | b'*' | b'=' | b'|' | b'&' | b'<'
            )
        {
            i += 1;
            continue;
        }
        // Standalone `>` is a delimiter unless part of `->` (handled inside token scan).
        if b == b'>' {
            i += 1;
            continue;
        }
        // Standalone `{` or `}` outside a route/path token is a delimiter.
        if b == b'{' || b == b'}' {
            i += 1;
            continue;
        }

        let start = i;
        let mut inside_path = b == b'/';
        while i < len {
            let c = bytes[i];
            if c.is_ascii_whitespace()
                || matches!(
                    c,
                    b'(' | b')' | b'[' | b']' | b',' | b';' | b'"' | b'\'' | b'`' | b'?' | b'!'
                        | b'*' | b'=' | b'|' | b'&' | b'<'
                )
            {
                break;
            }
            if c == b'>' {
                // Keep `->` inside compound token (`foo::bar->baz`).
                if i > start && bytes[i - 1] == b'-' {
                    i += 1;
                    continue;
                }
                break;
            }
            if c == b'{' || c == b'}' {
                if inside_path {
                    i += 1;
                    continue;
                }
                break;
            }
            if c == b'/' {
                inside_path = true;
            }
            i += 1;
        }

        let raw = &input[start..i];
        // Trim stray outer punctuation that isn't part of code syntax (`foo.` or `:bar:` at prose end),
        // while keeping leading `/`, `@`, `$`, `_`, and trailing `++` (`C++`) or `}` (`/v1/users/{id}`).
        let trimmed = trim_outer_prose_punct(raw);
        if trimmed.is_empty() || trimmed.len() > MAX_TOKEN_LEN {
            continue;
        }
        // Require at least one alphanumeric byte so bare punctuation like `---` or `::` alone is dropped.
        if !trimmed.bytes().any(|c| c.is_ascii_alphanumeric()) {
            continue;
        }
        out.push(trimmed.to_string());
    }

    out
}

fn trim_outer_prose_punct(mut s: &str) -> &str {
    loop {
        let before = s;
        if let Some(rest) = s.strip_prefix(':') {
            // Keep `::path`? Usually leading single `:` is prose; drop single leading `:`.
            if !rest.starts_with(':') {
                s = rest;
            }
        }
        if let Some(rest) = s.strip_prefix('.') {
            if !rest.starts_with('/') {
                s = rest;
            }
        }
        if let Some(rest) = s.strip_suffix('.') {
            s = rest;
        }
        if let Some(rest) = s.strip_suffix(':') {
            if !rest.ends_with(':') {
                s = rest;
            }
        }
        if s == before {
            break;
        }
    }
    s
}

/// Convert a punctuation-bearing code token into an FTS5-safe term or phrase.
///
/// Never emits raw operators (`::`, `->`, `@`, `$`, `/`, `{`, `}`, `+`) that would
/// cause SQLite FTS5 syntax errors.
#[must_use]
pub fn sanitize_fts5_term(tok: &str) -> Option<String> {
    if tok.len() > MAX_TOKEN_LEN {
        return None;
    }
    let parts: Vec<&str> = tok
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|p| !p.is_empty())
        .collect();
    if parts.is_empty() {
        return None;
    }
    if parts.len() == 1 {
        let p = parts[0].to_ascii_lowercase();
        if p.len() >= 2 && p.len() <= MAX_TOKEN_LEN {
            Some(p)
        } else {
            None
        }
    } else {
        let joined = parts.join(" ").to_ascii_lowercase();
        if joined.len() <= MAX_TOKEN_LEN {
            Some(format!("\"{joined}\""))
        } else {
            parts
                .into_iter()
                .find(|p| p.len() >= 2 && p.len() <= MAX_TOKEN_LEN)
                .map(|p| p.to_ascii_lowercase())
        }
    }
}

/// Deterministic identifier sub-token splitter handling camelCase, PascalCase,
/// ALL-CAPS acronyms (`HTTPServer -> http, server`), snake_case, kebab-case,
/// punctuation boundaries, and digit boundaries (`v2Handler -> v, 2, handler`).
#[must_use]
pub fn split_identifier_deterministic(ident: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = ident.chars().collect();

    for (i, &ch) in chars.iter().enumerate() {
        if !ch.is_ascii_alphanumeric() {
            if !cur.is_empty() {
                if cur.len() <= MAX_TOKEN_LEN {
                    out.push(std::mem::take(&mut cur));
                } else {
                    cur.clear();
                }
            }
            continue;
        }

        let prev = if i > 0 { Some(chars[i - 1]) } else { None };
        let next = chars.get(i + 1).copied();

        let prev_lower = prev.is_some_and(|c| c.is_ascii_lowercase());
        let prev_upper = prev.is_some_and(|c| c.is_ascii_uppercase());
        let prev_digit = prev.is_some_and(|c| c.is_ascii_digit());
        let next_lower = next.is_some_and(|c| c.is_ascii_lowercase());

        let cur_upper = ch.is_ascii_uppercase();
        let cur_digit = ch.is_ascii_digit();
        let cur_alpha = ch.is_ascii_alphabetic();

        let split_before = !cur.is_empty()
            && ((cur_upper && (prev_lower || prev_digit || (prev_upper && next_lower)))
                || (cur_digit && !prev_digit)
                || (cur_alpha && prev_digit));

        if split_before {
            if cur.len() <= MAX_TOKEN_LEN {
                out.push(std::mem::take(&mut cur));
            } else {
                cur.clear();
            }
        }
        cur.push(ch.to_ascii_lowercase());
    }
    if !cur.is_empty() && cur.len() <= MAX_TOKEN_LEN {
        out.push(cur);
    }
    out
}

/// Corpus-frequency-backed `Ronin`-style lowercase unigram identifier splitter.
///
/// Splits glued lowercase identifiers like `authmiddleware -> ["auth", "middleware"]`
/// or `getuserbyid -> ["get", "user", "by", "id"]` when constituent pieces appear in the
/// repository symbol vocabulary with sufficient frequency.
#[derive(Debug, Clone, Default)]
pub struct RoninVocab {
    /// Deterministic sorted map of lowercase sub-token -> corpus frequency.
    freq: BTreeMap<String, u32>,
    /// Minimum corpus frequency required for a piece to participate in unigram splitting.
    min_freq: u32,
}

impl RoninVocab {
    /// Build a Ronin vocabulary from an iterator of repository symbol names/paths.
    #[must_use]
    pub fn from_corpus_symbols<'a>(symbols: impl IntoIterator<Item = &'a str>) -> Self {
        let mut freq: BTreeMap<String, u32> = BTreeMap::new();
        let mut total_tokens = 0u64;
        for sym in symbols {
            for tok in split_identifier_deterministic(sym) {
                if tok.len() >= 2 && tok.len() <= MAX_TOKEN_LEN && tok.bytes().all(|b| b.is_ascii_alphabetic()) {
                    *freq.entry(tok).or_insert(0) += 1;
                    total_tokens += 1;
                }
            }
        }
        let min_freq = if total_tokens >= 60 { 2 } else { 1 };
        Self { freq, min_freq }
    }

    /// Construct directly from an explicit frequency table (sorted deterministically).
    #[must_use]
    pub fn from_frequencies(freq: BTreeMap<String, u32>, min_freq: u32) -> Self {
        Self {
            freq,
            min_freq: min_freq.max(1),
        }
    }

    /// Override the minimum corpus frequency threshold.
    #[must_use]
    pub const fn with_min_freq(mut self, min_freq: u32) -> Self {
        self.min_freq = if min_freq == 0 { 1 } else { min_freq };
        self
    }

    /// Lookup corpus frequency of a lowercase token.
    #[must_use]
    pub fn frequency(&self, token: &str) -> u32 {
        self.freq.get(token).copied().unwrap_or(0)
    }

    /// Split `ident` using deterministic camel/snake/acronym/digit splitting PLUS
    /// Ronin unigram splitting on glued lowercase runs (`len >= 6`).
    #[must_use]
    pub fn split(&self, ident: &str) -> Vec<String> {
        let base_parts = split_identifier_deterministic(ident);
        let mut out = Vec::with_capacity(base_parts.len());
        for part in base_parts {
            if part.len() >= 6 && part.bytes().all(|b| b.is_ascii_lowercase()) {
                if let Some(pieces) = self.split_glued_lowercase(&part) {
                    out.extend(pieces);
                    continue;
                }
            }
            out.push(part);
        }
        out
    }

    /// Exact deterministic DP segmentation maximizing corpus log-frequency over pieces
    /// of length `>= 2` whose corpus frequency is `>= self.min_freq`.
    fn split_glued_lowercase(&self, word: &str) -> Option<Vec<String>> {
        let n = word.len();
        if !(6..=MAX_TOKEN_LEN).contains(&n) || self.freq.is_empty() {
            return None;
        }
        let whole_freq = self.frequency(word);

        // `dp[i]` holds `(best_score, prev_index)` for prefix `word[..i]`.
        let mut dp: Vec<Option<(f64, usize)>> = vec![None; n + 1];
        dp[0] = Some((0.0, 0));

        for i in 0..n {
            let Some((prefix_score, _)) = dp[i] else {
                continue;
            };
            for j in (i + 2)..=n {
                // Exclude the unsplit whole word from DP transitions so we only find true splits.
                if i == 0 && j == n {
                    continue;
                }
                let piece = &word[i..j];
                let f = self.frequency(piece);
                if f < self.min_freq {
                    continue;
                }
                // Short 2-char pieces must be well-attested or common code words to avoid
                // shredding normal English words (`middleware` -> `mi` + ...).
                if piece.len() == 2 && f < self.min_freq.max(2) && !is_common_code_bigram(piece) {
                    continue;
                }
                // Score favors high corpus frequency and fewer, longer meaningful pieces.
                let piece_len = piece.len() as f64;
                let piece_score = (f64::from(f) + 1.0).ln() + piece_len * 0.35 - 0.85;
                let cand = prefix_score + piece_score;
                let better = match dp[j] {
                    None => true,
                    Some((cur, prev)) => {
                        cand > cur + 1e-12 || ((cand - cur).abs() <= 1e-12 && i < prev)
                    }
                };
                if better {
                    dp[j] = Some((cand, i));
                }
            }
        }

        let (best_split_score, _) = dp[n]?;

        // Reconstruct split pieces in source order.
        let mut pieces = Vec::new();
        let mut cur = n;
        while cur > 0 {
            let (_, prev) = dp[cur]?;
            pieces.push(word[prev..cur].to_string());
            cur = prev;
        }
        pieces.reverse();
        if pieces.len() < 2 {
            return None;
        }

        // Do not split a well-attested atomic corpus word unless the pieces strongly dominate.
        if whole_freq >= self.min_freq {
            let unsplit_score = (f64::from(whole_freq) + 1.0).ln() + (n as f64) * 0.55;
            if best_split_score <= unsplit_score {
                return None;
            }
        }

        Some(pieces)
    }
}

fn is_common_code_bigram(s: &str) -> bool {
    matches!(
        s,
        "by" | "id"
            | "to"
            | "in"
            | "is"
            | "of"
            | "on"
            | "or"
            | "at"
            | "as"
            | "fn"
            | "db"
            | "io"
            | "fs"
            | "ip"
            | "ui"
            | "os"
            | "go"
            | "js"
            | "ts"
            | "py"
            | "rs"
            | "tx"
            | "rx"
            | "ok"
            | "kv"
            | "v1"
            | "v2"
    )
}

/// Deterministic query-class router (`StackTrace`, `ProgramEntity`, `NaturalLanguage`).
#[must_use]
pub fn classify_query(raw_query: &str) -> QueryClass {
    let trimmed = raw_query.trim();
    if trimmed.is_empty() {
        return QueryClass::NaturalLanguage;
    }
    let lower = trimmed.to_ascii_lowercase();

    // 1. StackTrace detection.
    if trimmed.contains("Traceback")
        || lower.contains("traceback (most recent call last)")
        || lower.contains("panicked at")
        || lower.contains("panic:")
        || lower.contains("stack backtrace:")
        || lower.contains("nullpointerexception")
        || lower.contains("segmentation fault")
        || trimmed.contains("SIGSEGV")
        || lower.contains(".py\", line ")
        || has_file_line_reference(trimmed)
    {
        return QueryClass::StackTrace;
    }

    // 2. ProgramEntity detection.
    let tokens = lex_code_tokens(trimmed);
    if tokens.is_empty() {
        return QueryClass::NaturalLanguage;
    }

    let first_low = tokens[0].to_ascii_lowercase();
    let nl_question_start = trimmed.ends_with('?')
        || matches!(
            first_low.as_str(),
            "how"
                | "what"
                | "where"
                | "why"
                | "when"
                | "which"
                | "who"
                | "explain"
                | "describe"
                | "show"
                | "does"
                | "do"
                | "is"
                | "are"
                | "can"
        );

    let entity_tokens = tokens.iter().filter(|t| is_program_entity_token(t)).count();
    let has_strong_syntax = trimmed.contains("::")
        || trimmed.contains("->")
        || tokens.iter().any(|t| {
            t.starts_with('/')
                || t.starts_with('@')
                || t.starts_with('$')
                || t.ends_with("++")
                || is_file_path_token(t)
        });

    if !nl_question_start && (has_strong_syntax || (entity_tokens > 0 && tokens.len() <= 5)) {
        return QueryClass::ProgramEntity;
    }
    if entity_tokens > 0 && entity_tokens * 2 >= tokens.len() && tokens.len() <= 4 {
        return QueryClass::ProgramEntity;
    }
    if !nl_question_start && tokens.len() <= 2 {
        return QueryClass::ProgramEntity;
    }

    QueryClass::NaturalLanguage
}

fn has_file_line_reference(text: &str) -> bool {
    const EXTS: &[&str] = &[
        ".rs:", ".go:", ".py:", ".ts:", ".tsx:", ".js:", ".jsx:", ".java:", ".kt:", ".cpp:",
        ".cc:", ".c:", ".h:", ".hpp:", ".cs:", ".rb:", ".php:", ".swift:", ".scala:",
    ];
    for ext in EXTS {
        let mut search = text;
        while let Some(pos) = search.find(ext) {
            let after = &search[pos + ext.len()..];
            if after.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
                return true;
            }
            search = after;
        }
    }
    // Check `at <file>:<line>` pattern.
    let lower = text.to_ascii_lowercase();
    let mut search = lower.as_str();
    while let Some(pos) = search.find("at ") {
        let after = &search[pos + 3..];
        let tok = after.split_whitespace().next().unwrap_or("");
        if let Some((left, right)) = tok.rsplit_once(':')
            && !left.is_empty()
            && right
                .trim_end_matches(|c: char| !c.is_ascii_digit())
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_digit())
            && (left.contains('.') || left.contains('/'))
        {
            return true;
        }
        search = after;
    }
    false
}

fn is_file_path_token(tok: &str) -> bool {
    if tok.contains('/') && tok.len() >= 3 {
        return true;
    }
    if let Some((stem, ext)) = tok.rsplit_once('.')
        && !stem.is_empty()
        && matches!(
            ext.to_ascii_lowercase().as_str(),
            "rs" | "go"
                | "py"
                | "ts"
                | "tsx"
                | "js"
                | "jsx"
                | "java"
                | "kt"
                | "c"
                | "h"
                | "cpp"
                | "hpp"
                | "cs"
                | "rb"
                | "php"
                | "toml"
                | "yaml"
                | "yml"
                | "json"
                | "sql"
                | "md"
        )
    {
        return true;
    }
    false
}

fn is_program_entity_token(tok: &str) -> bool {
    if tok.contains("::")
        || tok.contains("->")
        || tok.starts_with('/')
        || tok.starts_with('@')
        || tok.starts_with('$')
        || tok.ends_with("++")
        || is_file_path_token(tok)
    {
        return true;
    }
    crate::rank_signals::is_identifier_shaped_token(tok)
}

/// Separate exact and sub-token fields for one BM25F document (file or AST symbol span).
///
/// HARD INVARIANT: exact tokens (`path_exact`, `symbol_exact`) and split sub-tokens
/// (`path_split`, `symbol_split`) live in strictly separate fields and are NEVER mixed.
#[derive(Debug, Clone)]
pub struct Bm25fDocument {
    pub file_id: FileId,
    pub node_id: NodeId,
    pub file_kind: FileKind,
    /// Case-folded exact path segments & normalized full path/basename.
    pub path_exact: Vec<String>,
    /// Split path sub-tokens (camel/snake/acronym/Ronin).
    pub path_split: Vec<String>,
    /// Case-folded exact symbol names & qualified segments.
    pub symbol_exact: Vec<String>,
    /// Split symbol sub-tokens (camel/snake/acronym/Ronin).
    pub symbol_split: Vec<String>,
    /// Signature and docstring tokens (optional `PANO_DOC_STEM` applies ONLY here).
    pub sigdoc: Vec<String>,
    /// Source body content tokens.
    pub content: Vec<String>,
    /// Optional pre-computed SQLite `file_bm25_stats` lengths (`[path, symbol, sigdoc, content]`).
    pub stored_lengths: Option<[u32; 4]>,
}

impl Bm25fDocument {
    /// Build a document from raw path, symbol names, signature/doc prose, and body text
    /// while strictly separating exact and split fields.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        file_id: FileId,
        node_id: NodeId,
        rel_path: &str,
        symbols: &[&str],
        sigdoc_text: &str,
        content_text: &str,
        file_kind: FileKind,
        vocab: &RoninVocab,
        doc_stem: bool,
        stored_stats: Option<&FileBm25Stats>,
    ) -> Self {
        let mut path_exact = Vec::new();
        let mut path_split = Vec::new();
        let norm_path = rel_path.trim().to_ascii_lowercase();
        if !norm_path.is_empty() && norm_path.len() <= MAX_TOKEN_LEN {
            path_exact.push(norm_path.clone());
        }
        for seg in norm_path.split('/') {
            if seg.is_empty() || seg.len() > MAX_TOKEN_LEN {
                continue;
            }
            path_exact.push(seg.to_string());
            if let Some((stem, _)) = seg.rsplit_once('.')
                && !stem.is_empty()
            {
                path_exact.push(stem.to_string());
            }
            for sub in vocab.split(seg) {
                if sub.len() >= 2 && sub.len() <= MAX_TOKEN_LEN {
                    path_split.push(sub);
                }
            }
        }

        let mut symbol_exact = Vec::new();
        let mut symbol_split = Vec::new();
        for &sym in symbols {
            for tok in lex_code_tokens(sym) {
                let low = tok.to_ascii_lowercase();
                if low.len() <= MAX_TOKEN_LEN {
                    symbol_exact.push(low.clone());
                }
                // Also record individual exact `::` / `.` / `->` components in `symbol_exact`
                // (without splitting camelCase/snake_case inside exact field!).
                if low.contains("::") || low.contains('.') || low.contains("->") {
                    for seg in low
                        .split([':', '.', '-', '>'])
                        .filter(|s| !s.is_empty() && s.len() <= MAX_TOKEN_LEN)
                    {
                        symbol_exact.push(seg.to_string());
                    }
                }
                for sub in vocab.split(&tok) {
                    if sub.len() >= 2 && sub.len() <= MAX_TOKEN_LEN {
                        symbol_split.push(sub);
                    }
                }
            }
        }

        let mut sigdoc = Vec::new();
        for tok in lex_code_tokens(sigdoc_text) {
            for sub in vocab.split(&tok) {
                if sub.len() < 2 || sub.len() > MAX_TOKEN_LEN {
                    continue;
                }
                if doc_stem && sub.len() >= 5 && sub.bytes().all(|b| b.is_ascii_alphabetic()) {
                    sigdoc.push(doc_light_stem(&sub));
                } else {
                    sigdoc.push(sub);
                }
            }
        }

        let mut content = Vec::new();
        for tok in lex_code_tokens(content_text) {
            let low = tok.to_ascii_lowercase();
            if low.len() >= 2 && low.len() <= MAX_TOKEN_LEN {
                content.push(low);
            }
            for sub in split_identifier_deterministic(&tok) {
                if sub.len() >= 2 && sub.len() <= MAX_TOKEN_LEN {
                    content.push(sub);
                }
            }
        }

        let (eff_kind, stored_lengths) = match stored_stats {
            Some(st) => (
                FileKind::from_u8(st.file_kind),
                Some([st.len_path, st.len_symbol, st.len_sigdoc, st.len_content]),
            ),
            None => (file_kind, None),
        };

        Self {
            file_id,
            node_id,
            file_kind: eff_kind,
            path_exact,
            path_split,
            symbol_exact,
            symbol_split,
            sigdoc,
            content,
            stored_lengths,
        }
    }

    fn field_lengths(&self) -> [f64; 6] {
        let pe = self.path_exact.len().max(1) as f64;
        let ps = self.path_split.len().max(1) as f64;
        let se = self.symbol_exact.len().max(1) as f64;
        let ss = self.symbol_split.len().max(1) as f64;
        let sd = self.sigdoc.len().max(1) as f64;
        let ct = self.content.len().max(1) as f64;
        match self.stored_lengths {
            Some([lp, ls, lsd, lc]) => [
                f64::from(lp.max(1)),
                ps.max(f64::from(lp.max(1))),
                f64::from(ls.max(1)),
                ss.max(f64::from(ls.max(1))),
                f64::from(lsd.max(1)),
                f64::from(lc.max(1)),
            ],
            None => [pe, ps, se, ss, sd, ct],
        }
    }
}

/// Prepared query representation with strictly separated exact, split, and sigdoc terms.
#[derive(Debug, Clone)]
pub struct PreparedQuery {
    pub raw: String,
    pub stripped: String,
    pub class: QueryClass,
    pub params: Bm25fParams,
    /// Ordered exact tokens as they appeared in the query (for adjacent-phrase bonus).
    pub ordered_exact: Vec<String>,
    /// Lexicographically sorted unique exact terms (match ONLY exact fields).
    pub exact_terms: Vec<String>,
    /// Lexicographically sorted unique split sub-terms (match ONLY split + content fields).
    pub split_terms: Vec<String>,
    /// Lexicographically sorted unique sigdoc terms (with optional `PANO_DOC_STEM`).
    pub sigdoc_terms: Vec<String>,
    /// Lexicographically sorted union of all terms for corpus DF lookup.
    pub all_sorted_terms: Vec<String>,
}

impl PreparedQuery {
    /// Strip PR/issue boilerplate (when long NL), classify the query, and extract
    /// strictly separated exact, split, and sigdoc term lists in deterministic order.
    #[must_use]
    pub fn prepare(raw_query: &str, vocab: &RoninVocab, doc_stem: bool) -> Self {
        let stripped = strip_pr_issue_boilerplate(raw_query);
        let class = classify_query(&stripped);
        let params = Bm25fParams::for_class(class);

        let raw_tokens = lex_code_tokens(&stripped);
        let mut ordered_exact = Vec::with_capacity(raw_tokens.len());
        let mut exact_set: BTreeSet<String> = BTreeSet::new();
        let mut split_set: BTreeSet<String> = BTreeSet::new();
        let mut sigdoc_set: BTreeSet<String> = BTreeSet::new();

        for tok in raw_tokens {
            let low = tok.to_ascii_lowercase();
            if low.len() <= MAX_TOKEN_LEN {
                ordered_exact.push(low.clone());
                exact_set.insert(low.clone());
                if low.contains("::") || low.contains('.') || low.contains("->") {
                    for seg in low
                        .split([':', '.', '-', '>'])
                        .filter(|s| s.len() >= 2 && s.len() <= MAX_TOKEN_LEN)
                    {
                        exact_set.insert(seg.to_string());
                    }
                }
            }
            for sub in vocab.split(&tok) {
                if sub.len() < 2 || sub.len() > MAX_TOKEN_LEN {
                    continue;
                }
                split_set.insert(sub.clone());
                if doc_stem && sub.len() >= 5 && sub.bytes().all(|b| b.is_ascii_alphabetic()) {
                    sigdoc_set.insert(doc_light_stem(&sub));
                } else {
                    sigdoc_set.insert(sub);
                }
            }
        }

        let mut all_set: BTreeSet<String> = BTreeSet::new();
        for t in exact_set.iter().chain(&split_set).chain(&sigdoc_set) {
            all_set.insert(t.clone());
        }

        Self {
            raw: raw_query.to_string(),
            stripped,
            class,
            params,
            ordered_exact,
            exact_terms: exact_set.into_iter().collect(),
            split_terms: split_set.into_iter().collect(),
            sigdoc_terms: sigdoc_set.into_iter().collect(),
            all_sorted_terms: all_set.into_iter().collect(),
        }
    }
}

/// Corpus-level BM25F statistics (`N`, average field lengths, and sorted `df(term)` map).
#[derive(Debug, Clone)]
pub struct Bm25fCorpusStats {
    pub doc_count: usize,
    /// Average lengths for `[path_exact, path_split, symbol_exact, symbol_split, sigdoc, content]`.
    pub avg_lens: [f64; 6],
    /// Deterministic sorted map `term -> document_frequency`.
    pub df: BTreeMap<String, usize>,
}

impl Bm25fCorpusStats {
    /// Compute corpus averages and document frequencies deterministically from a slice of documents,
    /// optionally overridden by SQLite `file_bm25_stats` / `file_content_vocab` counts.
    #[must_use]
    pub fn from_documents(
        docs: &[Bm25fDocument],
        corpus_override: Option<(usize, [f64; 4])>,
        external_df: Option<&BTreeMap<String, usize>>,
    ) -> Self {
        // Sort document indices by `(file_id, node_id)` ascending so `avg_lens` has 0 float64 drift.
        let mut order: Vec<usize> = (0..docs.len()).collect();
        order.sort_by_key(|&i| (docs[i].file_id, docs[i].node_id));

        let mut sums = [0.0f64; 6];
        let mut df: BTreeMap<String, usize> = BTreeMap::new();
        for &idx in &order {
            let d = &docs[idx];
            let lens = d.field_lengths();
            for f in 0..6 {
                sums[f] += lens[f];
            }
            let mut doc_terms: BTreeSet<&str> = BTreeSet::new();
            for t in d
                .path_exact
                .iter()
                .chain(&d.path_split)
                .chain(&d.symbol_exact)
                .chain(&d.symbol_split)
                .chain(&d.sigdoc)
                .chain(&d.content)
            {
                doc_terms.insert(t.as_str());
            }
            for t in doc_terms {
                *df.entry(t.to_string()).or_insert(0) += 1;
            }
        }

        let n_local = docs.len().max(1);
        let mut avg_lens = [1.0f64; 6];
        for f in 0..6 {
            avg_lens[f] = (sums[f] / (n_local as f64)).max(1.0);
        }

        let mut doc_count = n_local;
        if let Some((n_ext, ext_avgs)) = corpus_override
            && n_ext > 0
        {
            doc_count = n_ext.max(docs.len());
            avg_lens[0] = ext_avgs[0].max(1.0);
            avg_lens[1] = avg_lens[1].max(ext_avgs[0].max(1.0));
            avg_lens[2] = ext_avgs[1].max(1.0);
            avg_lens[3] = avg_lens[3].max(ext_avgs[1].max(1.0));
            avg_lens[4] = ext_avgs[2].max(1.0);
            avg_lens[5] = ext_avgs[3].max(1.0);
        }

        if let Some(ext) = external_df {
            for (term, &count) in ext {
                if count > 0 {
                    df.entry(term.clone())
                        .and_modify(|e| *e = (*e).max(count))
                        .or_insert(count);
                }
            }
        }

        Self {
            doc_count: doc_count.max(1),
            avg_lens,
            df,
        }
    }

    /// Standard BM25+ / Lucene smooth IDF: `ln(1.0 + (N - df + 0.5) / (df + 0.5))`.
    #[must_use]
    pub fn idf(&self, term: &str) -> f64 {
        let n = self.doc_count.max(1) as f64;
        let df = self.df.get(term).copied().unwrap_or(0).min(self.doc_count) as f64;
        (1.0 + (n - df + 0.5) / (df + 0.5)).ln().max(0.0)
    }
}

/// Scored document output from native pre-saturation BM25F.
#[derive(Debug, Clone, PartialEq)]
pub struct Bm25fScore {
    pub file_id: FileId,
    pub node_id: NodeId,
    pub score: f64,
    pub file_kind: FileKind,
    pub matched_exact_terms: usize,
    pub matched_split_terms: usize,
}

/// Score a batch of documents using pre-saturation BM25F with **0 float64 drift**.
///
/// Guarantees bit-for-bit identical `score.to_bits()` regardless of input slice order:
/// 1. Documents are sorted ascending by `(file_id, node_id)` before any accumulation.
/// 2. Query terms are iterated in strictly lexicographical order (`BTreeSet` / sorted `Vec`).
/// 3. Fields are summed in fixed order (`PathExact`, `PathSplit`, `SymbolExact`, `SymbolSplit`, `SigDoc`, `Content`).
/// 4. Exact and split fields are NEVER mixed and NO Tsallis `q-log` saturation is ever applied.
#[must_use]
pub fn score_documents(
    query: &PreparedQuery,
    docs: &[Bm25fDocument],
    corpus: &Bm25fCorpusStats,
) -> Vec<Bm25fScore> {
    if docs.is_empty() || query.all_sorted_terms.is_empty() {
        return Vec::new();
    }

    // Sort indices deterministically by `(file_id, node_id)` ascending.
    let mut order: Vec<usize> = (0..docs.len()).collect();
    order.sort_by_key(|&i| (docs[i].file_id, docs[i].node_id));

    let p = query.params;
    let exact_set: BTreeSet<&str> = query.exact_terms.iter().map(String::as_str).collect();
    let split_set: BTreeSet<&str> = query.split_terms.iter().map(String::as_str).collect();
    let sigdoc_set: BTreeSet<&str> = query.sigdoc_terms.iter().map(String::as_str).collect();

    let mut results = Vec::with_capacity(docs.len());

    for &idx in &order {
        let doc = &docs[idx];
        let lens = doc.field_lengths();

        // Build per-field TF maps strictly separated (exact vs split never mixed!).
        let tf_path_exact = count_tf(&doc.path_exact);
        let tf_path_split = count_tf(&doc.path_split);
        let tf_sym_exact = count_tf(&doc.symbol_exact);
        let tf_sym_split = count_tf(&doc.symbol_split);
        let tf_sigdoc = count_tf(&doc.sigdoc);
        let tf_content = count_tf(&doc.content);

        // Precompute field length normalization denominators once per doc.
        let norm_pe = 1.0 - p.b_path + p.b_path * (lens[0] / corpus.avg_lens[0].max(1.0));
        let norm_ps = 1.0 - p.b_path + p.b_path * (lens[1] / corpus.avg_lens[1].max(1.0));
        let norm_se = 1.0 - p.b_symbol + p.b_symbol * (lens[2] / corpus.avg_lens[2].max(1.0));
        let norm_ss = 1.0 - p.b_symbol + p.b_symbol * (lens[3] / corpus.avg_lens[3].max(1.0));
        let norm_sd = 1.0 - p.b_sigdoc + p.b_sigdoc * (lens[4] / corpus.avg_lens[4].max(1.0));
        let norm_ct = 1.0 - p.b_content + p.b_content * (lens[5] / corpus.avg_lens[5].max(1.0));

        let mut score = 0.0f64;
        let mut matched_exact_terms = 0usize;
        let mut matched_split_terms = 0usize;

        // Iterate query terms strictly in lexicographical order -> 0 float64 drift.
        for term in &query.all_sorted_terms {
            let t = term.as_str();
            let mut tf_tilde = 0.0f64;

            if exact_set.contains(t) {
                let pe = tf_path_exact.get(t).copied().unwrap_or(0);
                if pe > 0 {
                    tf_tilde += p.w_path * (f64::from(pe) / norm_pe);
                }
                let se = tf_sym_exact.get(t).copied().unwrap_or(0);
                if se > 0 {
                    tf_tilde += p.w_symbol * (f64::from(se) / norm_se);
                }
                if pe > 0 || se > 0 {
                    matched_exact_terms += 1;
                }
            }

            if split_set.contains(t) {
                let ps = tf_path_split.get(t).copied().unwrap_or(0);
                if ps > 0 {
                    tf_tilde += (p.w_path * p.split_field_scale) * (f64::from(ps) / norm_ps);
                }
                let ss = tf_sym_split.get(t).copied().unwrap_or(0);
                if ss > 0 {
                    tf_tilde += (p.w_symbol * p.split_field_scale) * (f64::from(ss) / norm_ss);
                }
                let ct = tf_content.get(t).copied().unwrap_or(0);
                if ct > 0 {
                    tf_tilde += p.w_content * (f64::from(ct) / norm_ct);
                }
                if ps > 0 || ss > 0 || ct > 0 {
                    matched_split_terms += 1;
                }
            }

            if sigdoc_set.contains(t) {
                let sd = tf_sigdoc.get(t).copied().unwrap_or(0);
                if sd > 0 {
                    tf_tilde += p.w_sigdoc * (f64::from(sd) / norm_sd);
                }
            }

            if tf_tilde > 0.0 {
                let idf = corpus.idf(t);
                // Standard pre-saturation BM25F: linear `tf_tilde` summed across fields,
                // then saturated ONCE via `tf_tilde / (k1 + tf_tilde)`.
                score += idf * (tf_tilde / (p.k1 + tf_tilde));
            }
        }

        // Adjacent-phrase / compound exact identifier bonus for `ProgramEntity` (and stack traces).
        if score > 0.0 && p.phrase_bonus > 0.0 && !query.ordered_exact.is_empty() {
            let mut bonus_hits = 0usize;
            for tok in &query.ordered_exact {
                if (tok.contains("::") || tok.contains("->") || tok.starts_with('/') || tok.contains('_'))
                    && (tf_sym_exact.contains_key(tok.as_str()) || tf_path_exact.contains_key(tok.as_str()))
                {
                    bonus_hits += 1;
                }
            }
            if query.ordered_exact.len() >= 2 {
                for pair in query.ordered_exact.windows(2) {
                    let joined_snake = format!("{}_{}", pair[0], pair[1]);
                    let joined_compact = format!("{}{}", pair[0], pair[1]);
                    if tf_sym_exact.contains_key(joined_snake.as_str())
                        || tf_sym_exact.contains_key(joined_compact.as_str())
                        || has_adjacent_pair(&doc.symbol_split, &pair[0], &pair[1])
                    {
                        bonus_hits += 1;
                    }
                }
            }
            if bonus_hits > 0 {
                score *= 1.0 + p.phrase_bonus * (bonus_hits.min(3) as f64 / 3.0);
            }
        }

        // Apply deterministic `file_kind` multiplier.
        score *= doc.file_kind.multiplier();

        if score > 0.0 {
            results.push(Bm25fScore {
                file_id: doc.file_id,
                node_id: doc.node_id,
                score,
                file_kind: doc.file_kind,
                matched_exact_terms,
                matched_split_terms,
            });
        }
    }

    // Sort deterministically by `(score desc, file_id asc, node_id asc)`.
    results.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| a.file_id.cmp(&b.file_id))
            .then_with(|| a.node_id.cmp(&b.node_id))
    });
    results
}

fn count_tf(tokens: &[String]) -> BTreeMap<&str, u32> {
    let mut tf: BTreeMap<&str, u32> = BTreeMap::new();
    for t in tokens {
        *tf.entry(t.as_str()).or_insert(0) += 1;
    }
    tf
}

fn has_adjacent_pair(tokens: &[String], a: &str, b: &str) -> bool {
    tokens.windows(2).any(|w| w[0] == a && w[1] == b)
}

/// Compute `MaxIDF = max_{t in q} ln(1 + (N - df(t) + 0.5) / (df(t) + 0.5))` in deterministic
/// lexicographical term order.
#[must_use]
pub fn compute_max_idf(terms: &[String], doc_count: usize, df_map: &BTreeMap<String, usize>) -> f64 {
    if terms.is_empty() {
        return 0.0;
    }
    let n = doc_count.max(1) as f64;
    let sorted: BTreeSet<&str> = terms.iter().map(String::as_str).collect();
    let mut max_idf = 0.0f64;
    for t in sorted {
        let df = df_map.get(t).copied().unwrap_or(0).min(doc_count.max(1)) as f64;
        let idf = (1.0 + (n - df + 0.5) / (df + 0.5)).ln().max(0.0);
        if idf > max_idf {
            max_idf = idf;
        }
    }
    max_idf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn k1_bm25f_1000_runs_zero_float64_drift_shuffled_inputs() {
        let vocab = RoninVocab::from_corpus_symbols([
            "auth_middleware",
            "jwt_auth",
            "cors_middleware",
            "verify_token",
            "token_parser",
            "user_service",
            "get_user_by_id",
        ]);
        let base_docs = vec![
            Bm25fDocument::build(
                FileId(1),
                NodeId(10),
                "src/auth/middleware.rs",
                &["AuthMiddleware", "verify_token", "auth_handler"],
                "Verify bearer JWT authentication tokens in HTTP middleware",
                "pub fn verify_token(req: Request) -> Result<Claims> { check_auth(req) }",
                FileKind::Code,
                &vocab,
                false,
                None,
            ),
            Bm25fDocument::build(
                FileId(2),
                NodeId(20),
                "src/users/service.rs",
                &["UserService", "get_user_by_id"],
                "Fetch user record by id using authentication context",
                "pub fn get_user_by_id(id: u64) -> User { db.find_user(id) }",
                FileKind::Code,
                &vocab,
                false,
                None,
            ),
            Bm25fDocument::build(
                FileId(3),
                NodeId(30),
                "tests/auth_test.rs",
                &["test_auth_middleware"],
                "Test JWT token verification middleware",
                "#[test] fn test_auth_middleware() { verify_token(mock_req()); }",
                FileKind::Test,
                &vocab,
                false,
                None,
            ),
            Bm25fDocument::build(
                FileId(4),
                NodeId(40),
                "docs/auth.md",
                &[],
                "Authentication middleware architecture and token verification guide",
                "The auth middleware validates JWT tokens on every request.",
                FileKind::Doc,
                &vocab,
                false,
                None,
            ),
            Bm25fDocument::build(
                FileId(5),
                NodeId(50),
                "src/generated/auth.pb.go",
                &["AuthToken"],
                "Generated protobuf auth token",
                "type AuthToken struct { Token string }",
                FileKind::Generated,
                &vocab,
                false,
                None,
            ),
        ];

        let query = PreparedQuery::prepare("authmiddleware verify_token jwt", &vocab, false);
        let baseline_corpus = Bm25fCorpusStats::from_documents(&base_docs, None, None);
        let baseline = score_documents(&query, &base_docs, &baseline_corpus);
        assert!(!baseline.is_empty());
        let expected_bits: Vec<(FileId, NodeId, u64)> = baseline
            .iter()
            .map(|s| (s.file_id, s.node_id, s.score.to_bits()))
            .collect();

        // Deterministic xorshift64 Fisher-Yates shuffle across 1,000 runs.
        let mut seed = 0x517c_c1b7_2722_0a95u64;
        let mut docs = base_docs;
        for run in 0..1000 {
            for i in (1..docs.len()).rev() {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                let j = (seed as usize) % (i + 1);
                docs.swap(i, j);
            }
            let corpus = Bm25fCorpusStats::from_documents(&docs, None, None);
            let scored = score_documents(&query, &docs, &corpus);
            let got_bits: Vec<(FileId, NodeId, u64)> = scored
                .iter()
                .map(|s| (s.file_id, s.node_id, s.score.to_bits()))
                .collect();
            assert_eq!(got_bits, expected_bits, "float64 drift detected on run {run}");
        }
    }

    #[test]
    fn k1_ronin_splits_glued_lowercase_and_preserves_exact_punctuation() {
        // 1. Ronin glued lowercase splitting backed by corpus frequencies.
        let mut freq = BTreeMap::new();
        freq.insert("auth".to_string(), 10);
        freq.insert("middleware".to_string(), 8);
        freq.insert("get".to_string(), 20);
        freq.insert("user".to_string(), 15);
        freq.insert("by".to_string(), 12);
        freq.insert("id".to_string(), 25);
        let vocab = RoninVocab::from_frequencies(freq, 2);

        assert_eq!(vocab.split("authmiddleware"), vec!["auth", "middleware"]);
        assert_eq!(vocab.split("getuserbyid"), vec!["get", "user", "by", "id"]);
        assert_eq!(vocab.split("HTTPServer"), vec!["http", "server"]);

        // 2. Punctuation-safe lexer + RemoveLong(64).
        let long_blob = "a".repeat(80);
        let expr = format!(
            "foo::bar->baz() @app.get(\"/v1/users/{{id}}\") C++ $env_var {long_blob}"
        );
        let toks = lex_code_tokens(&expr);
        assert!(toks.contains(&"foo::bar->baz".to_string()), "{toks:?}");
        assert!(toks.contains(&"@app.get".to_string()), "{toks:?}");
        assert!(toks.contains(&"/v1/users/{id}".to_string()), "{toks:?}");
        assert!(toks.contains(&"C++".to_string()), "{toks:?}");
        assert!(toks.contains(&"$env_var".to_string()), "{toks:?}");
        assert!(!toks.iter().any(|t| t.len() > MAX_TOKEN_LEN), "{toks:?}");

        // 3. file_kind multiplier ordering: code > test > other > config > doc > generated.
        assert!(FileKind::Code.multiplier() > FileKind::Test.multiplier());
        assert!(FileKind::Test.multiplier() > FileKind::Other.multiplier());
        assert!(FileKind::Other.multiplier() > FileKind::Config.multiplier());
        assert!(FileKind::Config.multiplier() > FileKind::Doc.multiplier());
        assert!(FileKind::Doc.multiplier() > FileKind::Generated.multiplier());

        let identical_docs: Vec<Bm25fDocument> = [
            (FileId(1), "src/router.rs", FileKind::Code),
            (FileId(2), "tests/router_test.rs", FileKind::Test),
            (FileId(3), "config/router.toml", FileKind::Config),
            (FileId(4), "docs/router.md", FileKind::Doc),
            (FileId(5), "gen/router.pb.go", FileKind::Generated),
        ]
        .into_iter()
        .map(|(fid, path, kind)| {
            Bm25fDocument::build(
                fid,
                NodeId(fid.raw()),
                path,
                &["dispatch_route"],
                "Dispatch HTTP route",
                "fn dispatch_route() {}",
                kind,
                &vocab,
                false,
                None,
            )
        })
        .collect();
        let q = PreparedQuery::prepare("dispatch_route", &vocab, false);
        let corpus = Bm25fCorpusStats::from_documents(&identical_docs, None, None);
        let scores = score_documents(&q, &identical_docs, &corpus);
        let kinds: Vec<FileKind> = scores.iter().map(|s| s.file_kind).collect();
        assert_eq!(
            kinds,
            vec![
                FileKind::Code,
                FileKind::Test,
                FileKind::Config,
                FileKind::Doc,
                FileKind::Generated
            ]
        );

        // 4. PR/issue boilerplate stripper.
        let pr_query = "## Description\n\n### Steps to Reproduce\n1. Call verify_token\n\nExpected Behavior: returns valid claims\nActual Behavior: panic in src/auth.rs:42\n\n- [x] I have searched existing issues\n- [ ] Check token expiry";
        let stripped = strip_pr_issue_boilerplate(pr_query);
        assert!(!stripped.contains("Description"), "{stripped}");
        assert!(!stripped.contains("Steps to Reproduce"), "{stripped}");
        assert!(!stripped.contains("I have searched existing issues"), "{stripped}");
        assert!(stripped.contains("verify_token"), "{stripped}");
        assert!(stripped.contains("src/auth.rs:42"), "{stripped}");
        assert_eq!(classify_query(&stripped), QueryClass::StackTrace);
        assert_eq!(classify_query("foo::bar->baz()"), QueryClass::ProgramEntity);
        assert_eq!(
            classify_query("how does authentication middleware verify bearer tokens?"),
            QueryClass::NaturalLanguage
        );

        // 5. Optional doc-comment-only stemmer never touches short words or symbols.
        assert_eq!(doc_light_stem("authenticating"), "authenticat");
        assert_eq!(doc_light_stem("validated"), "validat");
        assert_eq!(doc_light_stem("validation"), "valida");
        assert_eq!(doc_light_stem("api"), "api");
    }
}
