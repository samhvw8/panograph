//! Pure local usage telemetry domain types, path hashing, and secret scrubbing (`pano-core::telemetry`).
//!
//! Zero filesystem I/O and zero async dependencies by architectural invariant.
//! Actual POSIX `O_APPEND` writes, `O(1)` ring rotation, RAM batching, and JSONL aggregation
//! live in `pano-storage::telemetry`.

use std::path::Path;

use serde::{Deserialize, Serialize};

/// Schema version for local `usage.jsonl` telemetry records.
pub const TELEMETRY_SCHEMA_VERSION: u8 = 1;

/// Maximum length in Unicode scalar values for a scrubbed query snippet.
pub const MAX_TELEMETRY_QUERY_CHARS: usize = 120;

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

/// Compact, privacy-safe usage event (~140 bytes serialized JSONL, strictly `< 512` bytes).
///
/// Never carries source code bodies, raw `$HOME` paths, env values, or secrets.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetryEvent {
    /// Unix timestamp in seconds.
    pub ts: u64,
    /// Telemetry record schema version (`1`).
    pub v: u8,
    /// Event source (`"cli"`, `"mcp"`, or `"hook"`).
    pub src: String,
    /// Operation name (`"find"`, `"blast"`, `"simulate"`, `"check"`, `"map"`, `"index"`,
    /// `"sync"`, `"viz"`, `"setup"`, `"hook_session"`, `"hook_prompt"`, `"hook_pre_tool"`).
    pub op: String,
    /// Calling agent harness when known (e.g. `"claude"`, `"agy"`, `"omp"`, `"codex"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    /// Privacy-safe repo tag: `"<8-hex-blake3>:<basename>"` (never raw absolute paths).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    /// Measured wall-clock latency in milliseconds (rounded to 0.01 ms).
    pub ms: f64,
    /// Index freshness mode (`"fresh"`, `"delta"`, `"ro"`, `"stale"`, `"not_synced"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fresh: Option<String>,
    /// Number of returned matches/hits (`Some(0)` surfaces retrieval misses).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hits: Option<usize>,
    /// Output payload byte length.
    pub bytes: usize,
    /// Number of symbol bodies deduplicated by MCP `@seen`.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub seen_saved: usize,
    /// Selector predicates/operators exercised by the query.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preds: Vec<String>,
    /// Optional secret-scrubbed query snippet (`<= 120` chars).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub q: Option<String>,
}

impl TelemetryEvent {
    /// Round latency to 0.01 ms for compact JSONL serialization.
    #[must_use]
    pub fn round_ms(ms: f64) -> f64 {
        if !ms.is_finite() || ms < 0.0 {
            0.0
        } else {
            (ms * 100.0).round() / 100.0
        }
    }
}

/// Compute a privacy-safe repo identifier `"<8-hex-blake3>:<basename>"` without exposing `$HOME`.
#[must_use]
pub fn repo_telemetry_tag(repo_root: &Path) -> String {
    let raw = repo_root.to_string_lossy();
    let hash = blake3::hash(raw.as_bytes());
    let hex = hash.to_hex();
    let prefix = &hex[..8];
    let base = repo_root
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("repo");
    let clean_base: String = base
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(32)
        .collect();
    let label = if clean_base.is_empty() {
        "repo"
    } else {
        clean_base.as_str()
    };
    format!("{prefix}:{label}")
}

/// Extract Panograph Selector Algebra predicates and operators used in a query string.
#[must_use]
pub fn extract_query_predicates(query: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut push = |tok: &str| {
        if !out.iter().any(|existing: &String| existing == tok) {
            out.push(tok.to_string());
        }
    };
    for pred in [
        "sym:",
        "file:",
        "kind:",
        "lang:",
        "pkg:",
        "in:",
        "~test:",
        "exported:",
        "contract:",
        "dead:",
        "changed:",
        "lines:",
        "depth:",
        "budget:",
    ] {
        if query.contains(pred) {
            push(pred);
        }
    }
    if query.contains("~>") {
        push("~>");
    }
    if query.contains("->") {
        push("->");
    }
    if query.contains("<-") {
        push("<-");
    }
    if query.contains('&') {
        push("&");
    }
    if query.contains('|') {
        push("|");
    }
    if query
        .split_whitespace()
        .any(|t| t.starts_with('!') && t.len() > 1)
    {
        push("!");
    }
    out
}

/// Scrub secrets, credentials, URL userinfo/query strings, `KEY=VALUE` assignments, and
/// high-entropy tokens (`>= 24` chars) before writing a query snippet into `usage.jsonl`.
#[must_use]
pub fn scrub_telemetry_query(raw: &str) -> String {
    let collapsed: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        return String::new();
    }

    let tokens: Vec<&str> = collapsed.split(' ').collect();
    let mut scrubbed: Vec<String> = Vec::with_capacity(tokens.len());
    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i];
        // Redact `Bearer <token>` (case-insensitive)
        if tok.eq_ignore_ascii_case("bearer") && i + 1 < tokens.len() {
            scrubbed.push("Bearer".to_string());
            scrubbed.push("[REDACTED]".to_string());
            i += 2;
            continue;
        }
        scrubbed.push(scrub_single_token(tok));
        i += 1;
    }

    let joined = scrubbed.join(" ");
    truncate_chars_exact(&joined, MAX_TELEMETRY_QUERY_CHARS)
}

fn scrub_single_token(tok: &str) -> String {
    // Strip surrounding quotes while preserving token inspection
    let trimmed = tok.trim_matches(|c| matches!(c, '"' | '\'' | ',' | ';' | '(' | ')'));
    if trimmed.is_empty() {
        return tok.to_string();
    }

    // 1. URLs: redact userinfo (`://user:pass@host`) and query strings (`?a=1&b=2`)
    if let Some(scheme_idx) = trimmed.find("://") {
        let mut s = trimmed.to_string();
        let after_scheme = scheme_idx + 3;
        let path_start = s[after_scheme..]
            .find(['/', '?', '#'])
            .map(|p| after_scheme + p)
            .unwrap_or(s.len());
        if let Some(at_rel) = s[after_scheme..path_start].rfind('@') {
            let at_abs = after_scheme + at_rel;
            s = format!("{}[REDACTED]{}", &s[..after_scheme], &s[at_abs..]);
        }
        if let Some(q_idx) = s.find('?') {
            let frag = s[q_idx..].find('#').map(|f| &s[q_idx + f..]).unwrap_or("");
            s = format!("{}?[REDACTED]{frag}", &s[..q_idx]);
        }
        return s;
    }

    // 2. Known secret prefixes (`sk-...`, `ghp_...`, `github_pat_...`, `AKIA...`, `xox...`, JWT)
    if has_secret_prefix(trimmed) {
        return "[REDACTED]".to_string();
    }

    // 3. `KEY=VALUE` assignments (keep CLI `--flag=val` safe only if value isn't secret;
    //    redact all env-style `KEY=VAL` assignments unconditionally).
    if let Some((lhs, rhs)) = trimmed.split_once('=')
        && !lhs.is_empty()
        && !rhs.is_empty()
        && !lhs.starts_with('-')
        && lhs
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.'))
    {
        return format!("{lhs}=[REDACTED]");
    }
    if let Some((lhs, rhs)) = trimmed.split_once('=')
        && lhs.starts_with("--")
        && (has_secret_prefix(rhs)
            || is_high_entropy_token(rhs)
            || lhs.to_ascii_lowercase().contains("token")
            || lhs.to_ascii_lowercase().contains("secret")
            || lhs.to_ascii_lowercase().contains("key")
            || lhs.to_ascii_lowercase().contains("pass"))
    {
        return format!("{lhs}=[REDACTED]");
    }

    // 4. High-entropy opaque tokens >= 24 chars
    if is_high_entropy_token(trimmed) {
        return "[REDACTED]".to_string();
    }

    tok.to_string()
}

fn has_secret_prefix(s: &str) -> bool {
    let prefixes = [
        "sk-",
        "sk_live_",
        "sk_test_",
        "pk_live_",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "glpat-",
        "AKIA",
        "ASIA",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "xoxs-",
        "AIza",
    ];
    if prefixes
        .iter()
        .any(|p| s.starts_with(p) && s.len() >= p.len() + 6)
    {
        return true;
    }
    // JWT (`eyJ... . eyJ...`)
    s.starts_with("eyJ") && s.matches('.').count() >= 2 && s.len() >= 24
}

fn is_high_entropy_token(s: &str) -> bool {
    if s.len() < 24 {
        return false;
    }
    // Do not redact file paths, Rust/C++ qualified symbols, or Panograph selector predicates.
    if s.contains('/') || s.contains('\\') || s.contains("::") || s.contains(':') {
        return false;
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+' | '=' | '.'))
    {
        return false;
    }
    // Long pure-hex digest (>= 32 hex chars)
    if s.len() >= 32 && s.chars().all(|c| c.is_ascii_hexdigit()) {
        return true;
    }
    // Mixed character classes (digits + letters) without snake_case/camelCase natural identifiers:
    let digits = s.chars().filter(char::is_ascii_digit).count();
    let uppers = s.chars().filter(char::is_ascii_uppercase).count();
    let lowers = s.chars().filter(char::is_ascii_lowercase).count();
    let distinct_classes =
        usize::from(digits > 0) + usize::from(uppers > 0) + usize::from(lowers > 0);
    // Require at least 3 digits + mixed case (or 3 classes + >= 10 distinct chars) so ordinary
    // long PascalCase/snake_case symbol names like `sync_worktree_overlay_with_options` stay intact!
    if distinct_classes == 3 && digits >= 3 {
        let mut seen = [false; 128];
        let mut uniq = 0usize;
        for b in s.bytes() {
            if (b as usize) < 128 && !seen[b as usize] {
                seen[b as usize] = true;
                uniq += 1;
            }
        }
        return uniq >= 10;
    }
    false
}

fn truncate_chars_exact(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let out: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        out
    } else {
        s.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrub_redacts_secrets_and_preserves_code_symbols() {
        assert_eq!(
            scrub_telemetry_query("Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig123456"),
            "Bearer [REDACTED]"
        );
        assert_eq!(
            scrub_telemetry_query("find sk-proj-abc1234567890XYZ"),
            "find [REDACTED]"
        );
        assert_eq!(
            scrub_telemetry_query("ghp_1234567890abcdefghij1234567890"),
            "[REDACTED]"
        );
        assert_eq!(
            scrub_telemetry_query("github_pat_11ABC_1234567890abcdef"),
            "[REDACTED]"
        );
        assert_eq!(
            scrub_telemetry_query("API_KEY=supersecretvalue file:src/auth.ts"),
            "API_KEY=[REDACTED] file:src/auth.ts"
        );
        assert_eq!(
            scrub_telemetry_query("https://alice:pw123@api.example.com/v1/orders?token=xyz"),
            "https://[REDACTED]@api.example.com/v1/orders?[REDACTED]"
        );
        assert_eq!(
            scrub_telemetry_query("aB3dE6gH9jK2mN5pQ8rS1tU4vW7"),
            "[REDACTED]"
        );
        // Normal long identifiers & selectors MUST remain intact for zero-hit diagnostics:
        assert_eq!(
            scrub_telemetry_query("sync_worktree_overlay_with_options file:crates/pano-resolve/*"),
            "sync_worktree_overlay_with_options file:crates/pano-resolve/*"
        );
        assert_eq!(
            scrub_telemetry_query("QueryEngine::blast ~> resolve_symbol_targets"),
            "QueryEngine::blast ~> resolve_symbol_targets"
        );
    }

    #[test]
    fn repo_tag_never_exposes_home_path() {
        let tag = repo_telemetry_tag(Path::new("/Users/secretuser/work/my-app"));
        assert!(tag.ends_with(":my-app"));
        assert!(!tag.contains("secretuser"));
        assert_eq!(tag.split(':').next().unwrap().len(), 8);
    }

    #[test]
    fn predicate_extraction_finds_selector_ops() {
        let preds = extract_query_predicates("file:src/*.rs & kind:fn !dead:true foo ~> bar");
        assert!(preds.contains(&"file:".to_string()));
        assert!(preds.contains(&"kind:".to_string()));
        assert!(preds.contains(&"dead:".to_string()));
        assert!(preds.contains(&"~>".to_string()));
        assert!(preds.contains(&"&".to_string()));
        assert!(preds.contains(&"!".to_string()));
    }
}
