//! Pure, backend-independent ranking signals used by [`crate::QueryEngine::find`].
//!
//! Every helper here is a generic IR or code-structure rule. None of them knows
//! about any particular repository, framework or symbol name:
//!
//! - [`light_stem`]: conservative English suffix stripping so `routes`, `routing` and
//!   `router` share one stem (`rout`), and `dependencies` / `dependency` /
//!   `dependent` share `depend`.
//! - [`PathTerms`]: the stemmed words of a file's basename and directory segments, so a
//!   query word can match the file that is *named* after it (`server` -> `mcp/server.go`).
//! - [`is_module_head`]: the principal entity of a file (`req` in `request.js`,
//!   `Context` in `context.go`), i.e. a top-level definition whose name is the file stem
//!   or a prefix of it.
//! - [`fts_or_query`]: a BM25-friendly FTS5 `OR` query of stemmed prefix terms.

use std::collections::HashSet;

pub use crate::bm25f::{
    FileKind, QueryClass, RoninVocab, classify_query, doc_light_stem, doc_stem_enabled,
    lex_code_tokens, split_identifier_deterministic, strip_pr_issue_boilerplate,
};

/// Split an identifier into lowercase words preserving source order and ALL-CAPS acronym
/// boundaries:
/// - `OpenRPC` -> `["open", "rpc"]`
/// - `HTTPBearer` -> `["http", "bearer"]`
/// - `JSON` -> `["json"]`
/// - `FromRequestParts` -> `["from", "request", "parts"]`
/// - `isBuiltIn` -> `["is", "built", "in"]`
/// - `BUILT_IN_NODES` -> `["built", "in", "nodes"]`
/// - `OAuth2PasswordBearer` -> `["oauth2", "password", "bearer"]`
#[must_use]
pub fn split_identifier_words_ordered(ident: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = ident.chars().collect();
    for (i, &ch) in chars.iter().enumerate() {
        if !ch.is_ascii_alphanumeric() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            continue;
        }
        let prev_lower_or_digit = i > 0 && (chars[i - 1].is_ascii_lowercase() || chars[i - 1].is_ascii_digit());
        let next_lower = i + 1 < chars.len() && chars[i + 1].is_ascii_lowercase();
        let prev_upper = i > 0 && chars[i - 1].is_ascii_uppercase();
        // Split on:
        // 1. `lower/digit -> Upper` (`OpenRPC` at `R`, `OAuth2Password` at `P`, `isBuiltIn` at `B`/`I`), OR
        // 2. End of multi-letter ALL-CAPS acronym before `Upper + lower` (`HTTPBearer` at `B`,
        //    requiring `cur.len() >= 2` so `OAuth2` stays `oauth2` rather than `["o", "auth2"]`!).
        let split_before = ch.is_ascii_uppercase()
            && !cur.is_empty()
            && (prev_lower_or_digit || (prev_upper && next_lower && cur.len() >= 2));
        if split_before {
            out.push(std::mem::take(&mut cur));
        }
        cur.push(ch.to_ascii_lowercase());
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// True when `tok` looks like a concrete code identifier rather than plain lowercase prose
/// (`isBuiltIn`, `BUILT_IN_NOTE`, `run_asr`, `KnowledgeEditor`, `WebhookOutcome.NOT_OURS`,
/// `HTTPBearer`).
#[must_use]
pub fn is_identifier_shaped_token(tok: &str) -> bool {
    if tok.len() < 3 || tok.starts_with('/') {
        return false;
    }
    if tok.contains('_') && tok.chars().any(|c| c.is_ascii_alphabetic()) {
        return true;
    }
    if (tok.contains('.') || tok.contains("::"))
        && !tok.ends_with('.')
        && tok.chars().any(|c| c.is_ascii_alphabetic())
    {
        return true;
    }
    let has_upper = tok.chars().any(|c| c.is_ascii_uppercase());
    let has_lower = tok.chars().any(|c| c.is_ascii_lowercase());
    if has_upper && has_lower {
        // Multi-word camelCase or PascalCase (`isBuiltIn`, `FormatThread`, `HTTPBearer`).
        let words = split_identifier_words_ordered(tok);
        if words.len() >= 2 {
            return true;
        }
    }
    false
}

/// Strip a regular English plural suffix (`layers -> layer`, `routes -> route`, `entries -> entry`,
/// `boxes -> box`) without stripping derivational `-er`/`-e` endings. Returns `None` when the word
/// is not plural-shaped or too short.
#[must_use]
pub fn depluralize(lower: &str) -> Option<String> {
    if lower.len() <= 4 || !lower.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    if let Some(base) = lower.strip_suffix("ies")
        && base.len() >= 3
    {
        return Some(format!("{base}y"));
    }
    if let Some(base) = lower.strip_suffix("sses") {
        return Some(format!("{base}ss"));
    }
    if lower.ends_with("ss") || lower.ends_with("us") || lower.ends_with("is") {
        return None;
    }
    if let Some(base) = lower.strip_suffix("es").filter(|b| {
        b.len() >= 3
            && (b.ends_with("ch") || b.ends_with("sh") || b.ends_with('x') || b.ends_with('z'))
    }) {
        return Some(base.to_string());
    }
    if let Some(base) = lower.strip_suffix('s')
        && base.len() >= 4
    {
        return Some(base.to_string());
    }
    None
}

/// Conservative English suffix stripper for ASCII words (lowercased first).
///
/// Non-alphabetic tokens and words of 3 bytes or fewer are returned lowercased and unchanged.
#[must_use]
pub fn light_stem(word: &str) -> String {
    let w = word.to_ascii_lowercase();
    if w.len() <= 3 || !w.bytes().all(|b| b.is_ascii_alphabetic()) {
        return w;
    }
    let mut s = w.clone();

    // 1. Plural / inflectional endings.
    if let Some(base) = s.strip_suffix("ies") {
        if base.len() >= 3 {
            s = format!("{base}y");
        }
    } else if let Some(base) = s.strip_suffix("sses") {
        s = format!("{base}ss");
    } else if s.ends_with("ss") || s.ends_with("us") || s.ends_with("is") {
        // `class`, `status`, `analysis` are not plurals.
    } else if let Some(base) = s.strip_suffix("es").filter(|b| {
        b.len() >= 3
            && (b.ends_with("ch") || b.ends_with("sh") || b.ends_with('x') || b.ends_with('z'))
    }) {
        // `matches` -> `match`, `boxes` -> `box`.
        s = base.to_string();
    } else if let Some(base) = s.strip_suffix('s') {
        // `routes` -> `route`, `tokens` -> `token`; short words (`cors`, `uses`) stay.
        if base.len() >= 4 {
            s = base.to_string();
        }
    }

    // 2. Derivational / verbal endings (one pass, longest first).
    const SUFFIXES: &[(&str, usize)] = &[
        ("ations", 4),
        ("ation", 4),
        ("ition", 4),
        ("ings", 3),
        ("ing", 3),
        ("ers", 3),
        ("er", 3),
        ("ed", 3),
        ("ly", 4),
    ];
    for &(suf, min_rest) in SUFFIXES {
        if let Some(base) = s.strip_suffix(suf) {
            if base.len() >= min_rest {
                s = base.to_string();
                break;
            }
        }
    }
    // `injection` -> `inject`, `session` stays a 4+ char stem.
    if let Some(base) = s.strip_suffix("ion") {
        if base.len() >= 4 && (base.ends_with('t') || base.ends_with('s')) {
            s = base.to_string();
        }
    }
    // `dependency` / `dependent` / `dependant` -> `depend`.
    for suf in ["ency", "ancy", "ent", "ant"] {
        if let Some(base) = s.strip_suffix(suf) {
            if base.len() >= 5 {
                s = base.to_string();
                break;
            }
        }
    }
    // `y` after a consonant: `dependency` handled above; `query` -> `queri`? keep `y`.
    // Trailing silent `e`: `route` -> `rout`, `handle` -> `handl`, `middleware` -> `middlewar`.
    if s.len() >= 5 {
        if let Some(base) = s.strip_suffix('e') {
            s = base.to_string();
        }
    }
    // Doubled final consonant after stripping (`running` -> `runn` -> `run`).
    let b = s.as_bytes();
    if s.len() >= 4 && b[b.len() - 1] == b[b.len() - 2] && !matches!(b[b.len() - 1], b'l' | b's' | b'z')
    {
        s.pop();
    }
    s
}

/// Stemmed basename and directory words of one repository-relative file path.
#[derive(Debug, Clone, Default)]
pub struct PathTerms {
    /// Whole basename without extension, lowercased (`sidecar_savings`).
    pub stem_raw: String,
    /// Basename without extension, identifier words concatenated and stemmed (`sidecarsaving`).
    pub stem_joined: String,
    /// Stemmed identifier words of the basename (`["sidecar", "saving"]`).
    pub stem_words: Vec<String>,
    /// Stemmed words of the immediate parent directory (`["saving"]` for `internal/savings/events.go`).
    pub immediate_dir_words: Vec<String>,
    /// Stemmed directory segment words (`["internal", "persist"]`).
    pub dir_words: Vec<String>,
}

/// How strongly a query word matches a file path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PathMatch {
    /// A non-immediate ancestor directory segment word equals the stemmed query word.
    Dir = 1,
    /// The immediate parent directory word equals the stemmed query word (`internal/savings/events.go`).
    ImmediateDir = 2,
    /// The query word is a prefix of the basename (`app` vs `application.js`).
    StemPrefix = 3,
    /// One identifier word of the basename equals the stemmed query word.
    BasenameWord = 4,
    /// The whole basename stem equals the stemmed query word (`routing.py` vs `routes`).
    Stem = 5,
}

impl PathTerms {
    /// Tokenize `rel_path` into stemmed basename and directory words.
    ///
    /// For module-index files (`mod.rs`, `lib.rs`, `__init__.py`, `index.ts`, `index.js`, …),
    /// the parent directory IS the module name, so it is promoted to `stem_raw` / `stem_words`.
    #[must_use]
    pub fn new(rel_path: &str) -> Self {
        let lower = rel_path.to_ascii_lowercase();
        let (dir, base) = lower.rsplit_once('/').unwrap_or(("", lower.as_str()));
        let mut stem_raw = base.split('.').next().unwrap_or(base).to_string();
        let mut eff_dir = dir;
        if matches!(stem_raw.as_str(), "mod" | "__init__" | "index") && !dir.is_empty() {
            let (parent_dir, parent_name) = dir.rsplit_once('/').unwrap_or(("", dir));
            if !parent_name.is_empty() && !matches!(parent_name, "src" | "lib" | "pkg" | "internal") {
                stem_raw = parent_name.to_string();
                eff_dir = parent_dir;
            }
        }
        let words: Vec<String> = split_identifier_words_ordered(&stem_raw)
            .into_iter()
            .filter(|w| !w.is_empty())
            .collect();
        let stem_words: Vec<String> = words.iter().map(|w| light_stem(w)).collect();
        let stem_joined = light_stem(&words.concat());
        let immediate_dir = eff_dir.rsplit('/').next().unwrap_or("");
        let immediate_dir_words: Vec<String> = split_identifier_words_ordered(immediate_dir)
            .into_iter()
            .filter(|w| w.len() >= 2)
            .map(|w| light_stem(&w))
            .collect();
        let dir_words = eff_dir
            .split('/')
            .flat_map(split_identifier_words_ordered)
            .filter(|w| w.len() >= 2)
            .map(|w| light_stem(&w))
            .collect();
        Self {
            stem_raw,
            stem_joined,
            stem_words,
            immediate_dir_words,
            dir_words,
        }
    }

    /// Strongest match of the stemmed query word `stem` (raw lowercase `raw`) on this path.
    #[must_use]
    pub fn match_word(&self, raw: &str, stem: &str) -> Option<PathMatch> {
        if raw.len() < 2 {
            return None;
        }
        if self.stem_joined == stem || self.stem_raw == raw {
            return Some(PathMatch::Stem);
        }
        if self.stem_words.len() > 1
            && self.stem_words.iter().any(|w| w == stem || w == raw)
        {
            return Some(PathMatch::BasenameWord);
        }
        if stem.len() < 3 {
            return None;
        }
        if raw.len() >= 3 && self.stem_raw.len() > raw.len() && self.stem_raw.starts_with(raw) {
            return Some(PathMatch::StemPrefix);
        }
        if self.immediate_dir_words.iter().any(|w| w == stem) {
            return Some(PathMatch::ImmediateDir);
        }
        if self.dir_words.iter().any(|w| w == stem) {
            return Some(PathMatch::Dir);
        }
        None
    }
}

/// True when a node named `name` (with `qualified_name`) is the principal entity of the
/// file whose basename stem is `stem_raw`: a top-level symbol whose name equals the stem
/// or is a prefix of it (`req` in `request.js`, `Context` in `context.go`, `app` in
/// `application.js`).
#[must_use]
pub fn is_module_head(name: &str, qualified_name: &str, stem_raw: &str) -> bool {
    let n = name.to_ascii_lowercase();
    if n.len() < 2 || stem_raw.is_empty() {
        return false;
    }
    let top_level = qualified_name == name
        || !(qualified_name.contains('.') || qualified_name.contains("::"));
    if !top_level {
        return false;
    }
    let stem_compact: String = stem_raw.chars().filter(|c| *c != '_' && *c != '-').collect();
    n == stem_compact || (n.len() >= 3 && stem_compact.starts_with(&n))
}

/// English words that frame a natural-language question but name nothing in code.
/// They are dropped only in natural-language mode (see [`is_natural_language_query`]).
pub const NL_FRAMING_WORDS: &[&str] = &[
    "explain", "describe", "implement", "implements", "implemented", "implementation",
    "implementing", "handles", "handled", "between", "during", "internally",
    "internal", "mechanism", "mechanisms", "support", "supports", "supported", "provide",
    "provides", "its", "their", "they", "them", "there", "here", "we", "you", "our", "your",
    "my", "via", "using", "should", "would", "could", "has", "have", "had", "happen",
    "happens", "get", "gets", "make", "makes", "different", "various", "all", "any", "each",
    "some", "then", "than", "also", "only", "just", "so", "if", "else", "out", "up", "way",
    "ways", "after", "before", "while", "own", "inside", "within", "through", "across",
    "system", "systems",
];

/// True when the raw query reads like a natural-language question rather than a symbol bag.
#[must_use]
pub fn is_natural_language_query(input: &str, tokens: &[String]) -> bool {
    let t = input.trim();
    if t.ends_with('?') {
        return true;
    }
    let first = tokens.first().map(|s| s.to_ascii_lowercase()).unwrap_or_default();
    if matches!(
        first.as_str(),
        "how" | "what" | "where" | "why" | "when" | "which" | "who" | "explain" | "describe"
            | "show" | "does" | "do" | "is" | "are" | "can"
    ) {
        return true;
    }
    tokens.len() >= 7
}

/// How completely a query names one multi-word identifier (`notification bell` ->
/// `NotificationBell`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompoundMatch {
    /// Distinct query tokens that name a word of the identifier (always `>= 2`).
    pub covered: usize,
    /// Words in the identifier.
    pub words: usize,
    /// Phrases of the query that the identifier spells out: each is the position of the first of two
    /// neighbouring query tokens that are also neighbouring words of the identifier, in order.
    pub phrases: Vec<usize>,
}

/// Match the words of `name` against `query_words`: `(token position, stem)` of each plain query
/// word. Returns `None` unless at least two distinct tokens each name a word of `name`.
#[must_use]
pub fn compound_name_match(name: &str, query_words: &[(usize, String)]) -> Option<CompoundMatch> {
    let words = split_identifier_words_ordered(name);
    if words.len() < 2 {
        return None;
    }
    let hits: Vec<Option<usize>> = words
        .iter()
        .map(|w| {
            let stem = light_stem(w);
            query_words.iter().find(|(_, q)| *q == stem).map(|(ti, _)| *ti)
        })
        .collect();
    let covered = hits.iter().flatten().collect::<HashSet<_>>().len();
    if covered < 2 {
        return None;
    }
    let phrases = hits
        .windows(2)
        .filter_map(|pair| match pair {
            [Some(a), Some(b)] if *b == a + 1 => Some(*a),
            _ => None,
        })
        .collect();
    Some(CompoundMatch {
        covered,
        words: words.len(),
        phrases,
    })
}

/// Build a BM25-friendly FTS5 query: `OR` of stemmed prefix terms (`rout* OR middlewar*`).
///
/// Only plain ASCII alphanumeric words of 3+ bytes are used, so the query can never be an
/// FTS5 syntax error. Returns `None` when no usable term remains.
#[must_use]
pub fn fts_or_query(words: &[String]) -> Option<String> {
    let mut seen = HashSet::new();
    let mut terms = Vec::new();
    for w in words {
        for part in split_identifier_words_ordered(w) {
            if part.len() < 3 || !part.bytes().all(|b| b.is_ascii_alphanumeric()) {
                continue;
            }
            let stem = light_stem(&part);
            let term = if stem.len() >= 4 && stem != part {
                format!("{stem}*")
            } else {
                part.clone()
            };
            if seen.insert(term.clone()) {
                terms.push(term);
            }
        }
    }
    if terms.is_empty() {
        None
    } else {
        Some(terms.join(" OR "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stems_share_roots() {
        assert_eq!(light_stem("routes"), light_stem("routing"));
        assert_eq!(light_stem("router"), light_stem("routing"));
        assert_eq!(light_stem("route"), "rout");
        assert_eq!(light_stem("dependencies"), "depend");
        assert_eq!(light_stem("dependency"), "depend");
        assert_eq!(light_stem("dependant"), "depend");
        assert_eq!(light_stem("depends"), "depend");
        assert_eq!(light_stem("logger"), light_stem("logging"));
        assert_eq!(light_stem("tokens"), "token");
        assert_eq!(light_stem("counting"), "count");
        assert_eq!(light_stem("injection"), "inject");
        assert_eq!(light_stem("middlewares"), light_stem("middleware"));
        assert_eq!(light_stem("handlers"), light_stem("handle"));
    }

    #[test]
    fn stems_keep_non_plurals() {
        assert_eq!(light_stem("class"), "class");
        assert_eq!(light_stem("status"), "status");
        assert_eq!(light_stem("cors"), "cors");
        assert_eq!(light_stem("api"), "api");
        assert_eq!(light_stem("client"), "client");
        assert_eq!(light_stem("x509"), "x509");
    }

    #[test]
    fn acronym_aware_identifier_splitting() {
        assert_eq!(split_identifier_words_ordered("OpenRPC"), vec!["open", "rpc"]);
        assert_eq!(split_identifier_words_ordered("HTTPBearer"), vec!["http", "bearer"]);
        assert_eq!(split_identifier_words_ordered("JSON"), vec!["json"]);
        assert_eq!(
            split_identifier_words_ordered("FromRequestParts"),
            vec!["from", "request", "parts"]
        );
        assert_eq!(split_identifier_words_ordered("isBuiltIn"), vec!["is", "built", "in"]);
        assert_eq!(
            split_identifier_words_ordered("BUILT_IN_NODES"),
            vec!["built", "in", "nodes"]
        );
        assert_eq!(
            split_identifier_words_ordered("OAuth2PasswordBearer"),
            vec!["oauth2", "password", "bearer"]
        );
        assert!(is_identifier_shaped_token("isBuiltIn"));
        assert!(is_identifier_shaped_token("BUILT_IN_NOTE"));
        assert!(is_identifier_shaped_token("run_asr"));
        assert!(is_identifier_shaped_token("HTTPBearer"));
        assert!(is_identifier_shaped_token("WebhookOutcome.NOT_OURS"));
        assert!(!is_identifier_shaped_token("notification"));
        assert!(!is_identifier_shaped_token("handler"));
    }

    #[test]
    fn compound_names_need_two_distinct_query_words() {
        let query: Vec<(usize, String)> = ["notification", "bell", "component", "row", "update"]
            .iter()
            .enumerate()
            .map(|(i, w)| (i, light_stem(w)))
            .collect();
        assert_eq!(
            compound_name_match("NotificationBell", &query),
            Some(CompoundMatch { covered: 2, words: 2, phrases: vec![0] })
        );
        assert_eq!(
            compound_name_match("bell_row_height", &query),
            Some(CompoundMatch { covered: 2, words: 3, phrases: vec![] })
        );
        // One-word names, one covered word and the same word twice are not compound matches.
        assert_eq!(compound_name_match("Update", &query), None);
        assert_eq!(compound_name_match("LiveUpdate", &query), None);
        assert_eq!(compound_name_match("bellBell", &query), None);
    }

    #[test]
    fn path_terms_match_named_files() {
        let p = PathTerms::new("internal/mcp/server.go");
        assert_eq!(p.match_word("server", &light_stem("server")), Some(PathMatch::Stem));
        assert_eq!(p.match_word("mcp", &light_stem("mcp")), Some(PathMatch::ImmediateDir));
        assert_eq!(p.match_word("internal", &light_stem("internal")), Some(PathMatch::Dir));
        assert_eq!(p.match_word("start", &light_stem("start")), None);
        let r = PathTerms::new("fastapi/routing.py");
        assert_eq!(r.match_word("routes", &light_stem("routes")), Some(PathMatch::Stem));
        let a = PathTerms::new("lib/application.js");
        assert_eq!(a.match_word("app", &light_stem("app")), Some(PathMatch::StemPrefix));
        let s = PathTerms::new("internal/persistence/sidecar_savings.go");
        assert_eq!(s.match_word("savings", &light_stem("savings")), Some(PathMatch::BasenameWord));
    }

    #[test]
    fn module_head_detection() {
        assert!(is_module_head("req", "req", "request"));
        assert!(is_module_head("Context", "Context", "context"));
        assert!(is_module_head("app", "app", "application"));
        assert!(!is_module_head("send", "send", "response"));
        assert!(!is_module_head("res", "createApp::res", "response"));
        assert!(!is_module_head("r", "r", "router"));
    }

    #[test]
    fn nl_detection_and_fts_query() {
        let toks: Vec<String> = ["How", "does", "routing", "work"].iter().map(|s| s.to_string()).collect();
        assert!(is_natural_language_query("How does routing work", &toks));
        let bag: Vec<String> = ["app", "handle"].iter().map(|s| s.to_string()).collect();
        assert!(!is_natural_language_query("app handle", &bag));
        let q = fts_or_query(&["routing".into(), "middleware".into(), "a\"b".into()]).unwrap();
        assert_eq!(q, "rout* OR middlewar*");
        assert!(fts_or_query(&["x".into()]).is_none());
    }
}
